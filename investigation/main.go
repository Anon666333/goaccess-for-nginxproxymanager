package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := openStore(env("INVESTIGATION_DATA", "./data"))
	if err != nil {
		return err
	}
	defer db.writer.Close()
	defer db.reader.Close()
	metrics := &Metrics{}
	notify, err := openNotifier(db, metrics, os.Getenv("INVESTIGATION_WEBHOOK_URL"), os.Getenv("INVESTIGATION_WEBHOOK_URLS"), os.Getenv("INVESTIGATION_WEBHOOK_PRIVATE_IP"))
	if err != nil {
		log.Print("Webhook configuration unavailable: ", err)
	}
	s := newServer(db, metrics, notify)
	s.user, s.password, s.edgeKey = os.Getenv("BASIC_AUTH_USERNAME"), os.Getenv("BASIC_AUTH_PASSWORD"), os.Getenv("INVESTIGATION_EDGE_KEY")
	s.authRequired = s.edgeKey == "" || strings.EqualFold(os.Getenv("BASIC_AUTH"), "true")
	if err = invalidAuthConfiguration(s); err != nil {
		return err
	}
	format := env("LOG_TYPE", "NPM")
	s.ingestionEnabled = s.authRequired && (format == "" || format == "NPM" || format == "NPM+R" || format == "NPM+ALL")
	s.archives = strings.EqualFold(os.Getenv("INVESTIGATION_ARCHIVES"), "true")
	logRoot := env("INVESTIGATION_LOG_DIR", "/opt/log")
	var root *os.Root
	if s.ingestionEnabled {
		root, err = os.OpenRoot(logRoot)
		if err != nil {
			metrics.Errors.Add(1)
			log.Print("NPM log directory is unavailable")
		}
	}
	geo := Geo{}
	if p := os.Getenv("INVESTIGATION_CITY_DB"); p != "" {
		geo.city, err = maxminddb.Open(p)
		if err != nil {
			log.Print("City database is unavailable")
		} else {
			defer geo.city.Close()
		}
	}
	if p := os.Getenv("INVESTIGATION_ASN_DB"); p != "" {
		geo.asn, err = maxminddb.Open(p)
		if err != nil {
			log.Print("ASN database is unavailable")
		} else {
			defer geo.asn.Close()
		}
	}
	s.firewall.geo = geo
	ingestor := &Ingestor{firewall: s.firewall, db: db, root: root, geo: geo, metrics: metrics, notify: notify, updates: s.updates,
		allowed: allowedHosts(os.Getenv("INCLUDE_PROXY_HOSTS")), archives: s.archives, enabled: s.ingestionEnabled,
		backfill: int64(envNumber("INVESTIGATION_BACKFILL_MIB", 32, 1, 256)) << 20}
	addr := "127.0.0.1:" + strconv.Itoa(envNumber("INVESTIGATION_PORT", 7881, 1024, 65535))
	server := &http.Server{Addr: addr, Handler: s, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 40 * time.Second, MaxHeaderBytes: 12 << 10,
		BaseContext: func(_ net.Listener) context.Context { return ctx }}
	serveErr := make(chan error, 1)
	var bg sync.WaitGroup
	bg.Go(func() { ingestor.run(ctx) })
	bg.Go(func() { notify.run(ctx) })
	if s.authRequired {
		bg.Go(func() { s.firewall.run(ctx) })
	}
	go func() { serveErr <- server.ListenAndServe() }()
	log.Print("Investigation HTTP service listening on ", addr)
	select {
	case <-ctx.Done():
	case err = <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
	bg.Wait()
	return err
}
