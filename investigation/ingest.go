package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var sourceName = regexp.MustCompile(`^(proxy-host-([0-9]+)_access\.log)((?:[.-][0-9][0-9.-]*)?)(\.gz)?$`)

const batchSize = 128
const anchorBytes = 256

type checkpoint struct {
	ID, Anchor, Prefix, Family string
	Generation, Position, Seen int64
	Complete, Discarding       bool
	prior                      *checkpoint
}

const cpFields = "id,generation,position,anchor,prefix,family,seen,complete,discarding"

func scanCheckpoint(row scanner) (checkpoint, error) {
	var c checkpoint
	e := row.Scan(&c.ID, &c.Generation, &c.Position, &c.Anchor, &c.Prefix, &c.Family, &c.Seen, &c.Complete, &c.Discarding)
	return c, e
}

type Metrics struct {
	Indexed, Malformed, Expired, Bytes, DroppedNotifications atomic.Int64
	LastScan, LastProgress, Errors, Files                    atomic.Int64
	Pressure                                                 atomic.Bool
}

type Ingestor struct {
	firewall *firewall
	db       *Store
	root     *os.Root
	geo      Geo
	metrics  *Metrics
	notify   *Notifier
	updates  *Broadcast

	allowed           map[string]bool
	archives, enabled bool
	backfill          int64
	round             int
	archive           *archiveSource
}

type archiveSource struct {
	file   *os.File
	gzip   *gzip.Reader
	buf    *bufio.Reader
	id     string
	anchor []byte
}

func (a *archiveSource) Close() {
	a.gzip.Close()
	a.file.Close()
}

func (i *Ingestor) run(ctx context.Context) {
	if i.root != nil {
		defer i.root.Close()
	}
	defer func() {
		if i.archive != nil {
			i.archive.Close()
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	maintenance := time.NewTicker(20 * time.Second)
	defer maintenance.Stop()
	for {
		if i.enabled && i.root != nil {
			if err := i.poll(ctx, time.Now()); err != nil && ctx.Err() == nil {
				i.metrics.Errors.Add(1)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case now := <-maintenance.C:
			if _, err := i.db.maintain(ctx, now); err != nil && ctx.Err() == nil {
				i.metrics.Errors.Add(1)
			}
		}
	}
}

func (i *Ingestor) poll(ctx context.Context, now time.Time) error {
	d, err := i.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	// Restrict directory metadata held at a time, even for pathological mounts.
	entries, err := d.ReadDir(8192)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	cfg := i.db.settingsNow()
	max := int64(cfg.DatabaseMiB) << 20
	pressure := i.db.diskBytes() > max*7/8
	i.metrics.Pressure.Store(pressure)
	i.metrics.LastScan.Store(now.Unix())
	if pressure {
		return nil
	}
	var active, rotated []string
	for _, entry := range entries {
		m := sourceName.FindStringSubmatch(entry.Name())
		if m == nil || !entry.Type().IsRegular() || (len(i.allowed) > 0 && !i.allowed[m[2]]) {
			continue
		}
		if m[3] == "" && m[4] == "" {
			active = append(active, m[0])
			continue
		}
		// Plain renamed log files must be followed even with archive backfill disabled.
		if m[4] == "" || i.archives {
			rotated = append(rotated, m[0])
		}
	}
	i.metrics.Files.Store(int64(len(active) + len(rotated)))
	var first error
	list := append(active, rotated...)
	next := i.round
	count := 0
	for checked := 0; checked < len(list) && count < 12; checked++ {
		if e := ctx.Err(); e != nil {
			return e
		}
		if i.db.diskBytes() > max*7/8 {
			break
		}
		name := list[next%len(list)]
		next++
		worked, e := i.readSource(ctx, name, now, cfg)
		if e != nil && !os.IsNotExist(e) && first == nil {
			first = e
		}
		if worked {
			count++
		}
	}
	i.round = next
	return first
}

func fingerprint(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func bytesAt(f *os.File, start int64, n int) []byte {
	b := make([]byte, n)
	got, _ := f.ReadAt(b, start)
	return b[:got]
}

func checkpointAnchor(f *os.File, position int64) []byte {
	n := min(int64(anchorBytes), position)
	return bytesAt(f, position-n, int(n))
}

func (i *Ingestor) readSource(ctx context.Context, name string, now time.Time, cfg Settings) (bool, error) {
	m := sourceName.FindStringSubmatch(name)
	if m == nil {
		return false, nil
	}
	f, err := i.root.OpenFile(name, logOpenFlags, 0)
	if err != nil {
		return false, err
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	id, err := fileID(f, info)
	if err != nil {
		return false, err
	}
	compressed := m[4] != ""
	rotated := m[3] != "" || compressed
	if compressed {
		id += ":gzip"
	}
	cp, err := scanCheckpoint(i.db.reader.QueryRowContext(ctx, "SELECT "+cpFields+" FROM checkpoint WHERE id=?", id))
	initial := errors.Is(err, sql.ErrNoRows)
	if err != nil && !initial {
		return false, err
	}
	if initial {
		cp = checkpoint{ID: id, Family: m[1], Generation: 1}
	}
	if compressed && cp.Complete {
		return false, nil
	}
	if compressed && i.archive != nil && i.archive.id != id {
		return false, nil
	}
	var input *bufio.Reader
	var recent []byte
	if compressed {
		if i.archive == nil {
			gz, e := gzip.NewReader(f)
			if e != nil {
				return false, e
			}
			a := &archiveSource{file: f, gzip: gz, buf: bufio.NewReaderSize(gz, maxLine), id: id}
			f = nil
			i.archive = a
			prefix, _ := a.buf.Peek(anchorBytes)
			cp.Prefix = fingerprint(prefix)
			if initial && len(prefix) == anchorBytes {
				if e = i.findOverlap(ctx, &cp, nil, a.buf); e != nil {
					i.archive.Close()
					i.archive = nil
					return false, e
				}

			} else if cp.Position > 0 {
				if _, e = io.CopyN(io.Discard, a.buf, cp.Position); e != nil {
					i.archive.Close()
					i.archive = nil
					return false, e
				}

			}
		}
		input = i.archive.buf
		recent = i.archive.anchor
	} else {
		if !initial && (info.Size() < cp.Position || fingerprint(checkpointAnchor(f, cp.Position)) != cp.Anchor) {
			prior := cp
			prior.ID = id + ":old:" + strconv.FormatInt(prior.Generation, 10)
			cp = checkpoint{ID: id, Family: m[1], Generation: cp.Generation + 1, prior: &prior}
			initial = true
		}
		if initial {
			prefix := bytesAt(f, 0, anchorBytes)
			if len(prefix) == anchorBytes {
				cp.Prefix = fingerprint(prefix)
			}
			if rotated {
				if err = i.findOverlap(ctx, &cp, f, nil); err != nil {
					return false, err
				}
				if cp.Position == 0 && !i.archives {
					return false, nil
				}
			}
			if info.Size()-cp.Position > i.backfill {
				cp.Position = info.Size() - i.backfill
				cp.Discarding = true
			}
		}
		if cp.Position == info.Size() {
			if initial && cp.Position > 0 {
				cp.Anchor = fingerprint(checkpointAnchor(f, cp.Position))
				cp.Seen = now.Unix()
				return true, i.commit(ctx, cp, nil, cfg, now, 0, 0, 0)
			}
			return false, nil
		}
		if cp.Prefix == "" && info.Size() >= anchorBytes {
			cp.Prefix = fingerprint(bytesAt(f, 0, anchorBytes))
		}
		if _, err = f.Seek(cp.Position, io.SeekStart); err != nil {
			return false, err
		}
		recent = checkpointAnchor(f, cp.Position)
		input = bufio.NewReaderSize(f, maxLine)
	}
	start := cp.Position
	batch := make([]parsed, 0, batchSize)
	var malformed, expired int64
	cut := now.AddDate(0, 0, -cfg.RetentionDays).Unix()
	for range batchSize {
		if cp.Position-start >= 256<<10 {
			break
		}
		if compressed && cp.Position >= i.backfill {
			cp.Complete = true
			break
		}
		line, readErr := input.ReadSlice('\n')
		if errors.Is(readErr, io.EOF) {
			if compressed {
				cp.Position += int64(len(line))
				cp.Complete = true
			}
			break
		}
		if readErr != nil && !errors.Is(readErr, bufio.ErrBufferFull) {
			if compressed {
				i.archive.Close()
				i.archive = nil
			}
			return false, readErr
		}
		cp.Position += int64(len(line))
		if len(line) >= anchorBytes {
			recent = append(recent[:0], line[len(line)-anchorBytes:]...)
		} else {
			recent = append(recent, line...)
			if len(recent) > anchorBytes {
				recent = recent[len(recent)-anchorBytes:]
			}
		}
		if cp.Discarding || readErr != nil {
			if !cp.Discarding {
				malformed++
			}
			cp.Discarding = readErr != nil
			continue
		}
		r, ip, e := parseLine(line[:len(line)-1], cfg)
		if e != nil {
			malformed++
			continue
		}
		if r.Time < cut || r.Time > now.Add(10*time.Minute).Unix() {
			expired++
			continue
		}
		i.geo.enrich(&r, ip)
		batch = append(batch, parsed{r, ip})

	}
	if cp.Position == start && !cp.Complete {
		return false, nil
	}
	if !compressed {
		recent = checkpointAnchor(f, cp.Position)
	}
	cp.Anchor = fingerprint(recent)
	cp.Seen = now.Unix()
	err = i.commit(ctx, cp, batch, cfg, now, malformed, expired, cp.Position-start)
	if compressed {
		if err != nil || cp.Complete {
			i.archive.Close()
			i.archive = nil
		} else {

			i.archive.anchor = recent
		}
	}
	return true, err
}

// Only inherit an offset when both the source prefix and bytes immediately
// before the saved boundary match. Distinct identical requests retain their offsets.
func (i *Ingestor) findOverlap(ctx context.Context, c *checkpoint, f *os.File, g *bufio.Reader) error {
	if c.Prefix == "" {
		return nil
	}
	old, err := scanCheckpoint(i.db.reader.QueryRowContext(ctx, "SELECT "+cpFields+" FROM checkpoint WHERE family=? AND prefix=? AND id<>? AND complete=0 ORDER BY position DESC LIMIT 1", c.Family, c.Prefix, c.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if f != nil {
		if old.Anchor == fingerprint(checkpointAnchor(f, old.Position)) {
			c.Position, c.Discarding = old.Position, old.Discarding
		}
		return nil
	}
	// Gzip has no random seek. Reopen once on a mismatch so unique archived lines
	// are still processed. Checkpointing is in uncompressed byte coordinates.
	if old.Position <= 0 || old.Position > i.backfill {
		return nil
	}
	n := min(int64(anchorBytes), old.Position)
	if _, err = io.CopyN(io.Discard, g, old.Position-n); err == nil {
		buf := make([]byte, n)
		if _, err = io.ReadFull(g, buf); err == nil && old.Anchor == fingerprint(buf) {
			c.Position, c.Discarding = old.Position, old.Discarding
			i.archive.anchor = buf
			return nil
		}
	}
	if _, err = i.archive.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = i.archive.gzip.Reset(i.archive.file); err != nil {
		return err
	}
	i.archive.buf.Reset(i.archive.gzip)
	return nil
}

type parsed struct {
	request Request
	ip      netip.Addr
}

func (i *Ingestor) commit(ctx context.Context, cp checkpoint, rows []parsed, cfg Settings, now time.Time, malformed, expired, bytes int64) error {
	tx, err := i.db.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var queued bool
	var candidates map[string]bool
	if i.firewall != nil && i.firewall.observe.Load() {
		candidates = make(map[string]bool)
	}
	_, enabled := i.notify.stats(ctx)
	cfg.WebhookEnabled = enabled > 0 && i.notify.key != nil
	cfg.WebhookSeverity = 1
	cfg.WebhookEvents = []string{"security", "watchlist"}
	if len(rows) > 0 {
		w, err := watches(ctx, tx)
		if err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, insertSQL)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, entry := range rows {
			r := entry.request
			var matched []Watch
			for _, watch := range w {
				if watch.matches(r, entry.ip) {
					matched = append(matched, watch)
				}
			}
			ind := classify(r, matched)
			if err = insertRequest(ctx, stmt, &r, entry.ip); err != nil {
				return err
			}
			win, err := windowSignals(ctx, tx, r, cfg)
			if err != nil {
				return err
			}
			ind = append(ind, win...)
			for _, signal := range ind {
				r.Indicators = append(r.Indicators, signal.rule)
				e, err := recordEvent(ctx, tx, r, signal, cfg, now.Unix())
				if err != nil {
					return err
				}
				if e != nil {
					kind, body := securityWebhook(*e, false)
					count, enqueueErr := i.notify.enqueue(ctx, tx, kind, e.Severity, body, "")
					if enqueueErr != nil {
						i.metrics.DroppedNotifications.Add(1)
					}
					queued = queued || count > 0
				}
			}
			if len(ind) > 0 {
				if candidates != nil && len(candidates) < 128 && !r.Internal && r.Time >= now.Unix()-3600 {
					candidates[r.IP] = true
				}
				js, _ := json.Marshal(r.Indicators)
				if _, err = tx.ExecContext(ctx, "UPDATE requests SET indicators=? WHERE id=?", string(js), r.ID); err != nil {
					return err
				}
			}
			for _, watch := range matched {
				if _, err = tx.ExecContext(ctx, "INSERT INTO matches VALUES(?,?)", r.ID, watch.ID); err != nil {
					return err
				}
			}
		}
	}
	if cp.prior != nil {
		if err = writeCheckpoint(ctx, tx, *cp.prior); err != nil {
			return err
		}
	}
	if err = writeCheckpoint(ctx, tx, cp); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	for ip := range candidates {
		i.firewall.queueDetection(ip)
	}
	i.metrics.Malformed.Add(malformed)
	i.metrics.Expired.Add(expired)
	i.metrics.Bytes.Add(bytes)
	if len(rows) > 0 {
		i.metrics.Indexed.Add(int64(len(rows)))
		i.metrics.LastProgress.Store(now.Unix())
		if i.updates != nil {
			i.updates.publish()
		}
	}
	if queued {
		i.notify.signal()
	}
	return nil
}

func writeCheckpoint(ctx context.Context, tx *sql.Tx, cp checkpoint) error {
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO checkpoint("+cpFields+") VALUES(?,?,?,?,?,?,?,?,?)",
		cp.ID, cp.Generation, cp.Position, cp.Anchor, cp.Prefix, cp.Family, cp.Seen, cp.Complete, cp.Discarding)
	return err
}

func allowedHosts(value string) map[string]bool {
	m := map[string]bool{}
	for _, v := range strings.Split(value, ",") {
		if strings.TrimSpace(v) != "" {
			m[strings.TrimSpace(v)] = true
		}
	}
	return m
}
