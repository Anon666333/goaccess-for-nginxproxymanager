# GoAccess Traffic Monitor 0.4.10

Traffic Monitor adds a retained request history and passive security investigations to GoAccess for Nginx Proxy Manager. Overview and Analytics query the retained request index directly. GoAccess 1.12 continues to serve the standalone `/analytics/` compatibility path and optional `/redirection/` and `/error/` reports.

## Deploy on Portainer

Use [compose.portainer.yml](../compose.portainer.yml) as the stack. Before creating or updating the stack:

1. Set `BASIC_AUTH_USERNAME`, `BASIC_AUTH_PASSWORD`, and `NPM_LOG_DIR` in Portainer's stack environment. Set `GOACCESS_BIND_IP` to the host interface address if connecting from another machine. The default binds to loopback. Set `GOACCESS_IMAGE` to a published version or immutable image digest if selecting a different build. A version tag in the Compose file is usable once the release workflow has published it. To evaluate source before release, build the image locally and point the stack to the resulting tag.
2. Confirm the container user (UID and GID 10001) has read and directory traversal access to the directory configured in `NPM_LOG_DIR` and its files. A normal readable directory and readable log files are sufficient. Keep the stack mount read-only.
3. Start the stack and open port 7880 on the configured host interface. Use an HTTPS reverse proxy when sending Basic credentials or API tokens over a network. The stack uses a named application-data volume.

The stack specifies 0.5 CPU, 512 MiB memory, a memory+swap limit of 512 MiB, and 64 PIDs. It drops Linux capabilities, runs as UID 10001, uses container health checks, and rotates JSON container logs. No Docker socket or additional service is required. Set `TZ=America/Toronto` for GoAccess; the request index respects the UTC offset in each NPM timestamp, and the frontend displays dates in the browser's timezone.

For a local image, run `docker build -t goaccess-traffic:local .`. Adapt only the host port and log mount for a different machine. Named storage retains settings, credential digests, security groups, and request history.

## Ingestion and analytics

Nginx listens on 7880. The Go request service and the GoAccess WebSocket listeners bind to container loopback. The original format-specific shell functions still configure GoAccess. The additional index supports the NPM proxy-host access format. NPM errors, fallback, redirects, and the upstream Traefik, Caddy, custom, standard Nginx, and NCSA formats have aggregate support as provided by GoAccess and do not populate the request index.

The index discovers supported files in the top level of `/opt/log`, reads them in bounded batches, and stores requests and byte checkpoints in one SQLite transaction. Active and recognizable numeric/date rotation names are supported, including inode-preserving rename, replacement, and detectable copy-truncation. Optional gzip import uses a bounded decompressed offset and resumes after restart. A resumed gzip member must be decompressed up to its saved offset once per reopen. Retention and backfill bounds can exclude old log entries independently.

The `Client` field is the IP recorded by NPM. To retain real visitor addresses through Cloudflare or another proxy, verify NPM's real-IP behavior and limit trusted sources to your actual proxy networks. Requests to the monitoring server cannot supply a visitor IP via a forwarded header. Internal-network CIDRs classify recorded IPs only. Addresses may be shared between users, proxies, VPN clients, or NAT clients. Geographic data is approximate and read locally from the configured MMDBs, including ASN organization when present.

## Configuration

The Portainer stack defaults to UTC. Set `GOACCESS_TZ` in the stack environment to use a different IANA time zone.

Use **Settings** for runtime changes. The defaults are 30 days of indexed requests, a 512 MiB request database budget, 100 live feed rows, and a 15-minute observed-visitor window. Settings also accept internal CIDRs, a query-key allowlist, security thresholds, and webhook eligibility. Watch entries are managed on **Watchlist**. Settings save to SQLite and survive a restart.

| Environment variable | Default or behavior |
| --- | --- |
| `BASIC_AUTH` | The supplied stack enables it and requires nonempty credentials. Legacy deployments without Basic auth can open the aggregate report. The request index and investigation API require Basic authentication to be configured. |
| `GOACCESS_BIND_IP` | Host interface for the published port. Defaults to loopback. |
| `NPM_LOG_DIR` | Required absolute host path for the read-only NPM log mount. |
| `BASIC_AUTH_USERNAME`, `BASIC_AUTH_PASSWORD` | Dashboard operator credentials. Restart after changing. |
| `INVESTIGATION_REQUIRE_AUTH` | When true, refuse to start with Basic authentication disabled. Enabled in the supplied stack. |
| `INVESTIGATION_DATA` | `/opt/data/requests` in the image. Directory must be writable by the container user. |
| `INVESTIGATION_LOG_DIR` | `/opt/log`. The bundled GoAccess reader continues to use `/opt/log`. |
| `INVESTIGATION_ARCHIVES` | False. Enables supported archived NPM inputs for the request index. |
| `INVESTIGATION_BACKFILL_MIB` | 32, range 1–256. Maximum initial bytes per plain source or decompressed gzip archive. |
| `INVESTIGATION_CITY_DB`, `INVESTIGATION_ASN_DB` | Bundled local GeoLite2 databases by default. Mount newer operator-provided copies as read-only if overriding. |
| `INVESTIGATION_WEBHOOK_URL` | Unset. Legacy HTTPS destination. Imported on the first startup on the new schema. |
| `INVESTIGATION_WEBHOOK_URLS` | Legacy comma-separated HTTPS destinations. Import supports up to four unique destinations across both URL settings. |
| `INVESTIGATION_WEBHOOK_PRIVATE_IP` | Unset. Explicitly allows one RFC 1918 or IPv6 ULA destination for a local automation server. |
| `LOG_TYPE`, `INCLUDE_PROXY_HOSTS` | Existing format and NPM host controls. The index honors the NPM host allowlist. |
| `SKIP_ARCHIVED_LOGS` | Legacy GoAccess archive behavior. The stack disables legacy and request-index archive backfill by default. |
| `PROCESSING_THREADS`, `KEEP_LAST`, `PERSIST`, `RESTORE`, `DB_PATH` | Aggregate engine controls. The stack uses one thread, 30 days, and persistent storage under `/opt/data/goaccess`. |
| `INVESTIGATION_PORT`, `INVESTIGATION_EDGE_KEY` | Internal development controls. Leave these unset in the container. Nginx uses the loopback default and the entry point generates the shared edge key. |

The [upstream configuration reference](../README.md#additional-environment-information) lists remaining legacy options. Aggregate GoAccess drops URL query strings by default. The request index discards query values unless the parameter name is explicitly allowlisted and rejects common credential-like names even when allowlisted. Settings can opt into referrer origins and individually allowlisted campaign labels. An explicitly allowlisted public referrer URL can retain its exact path. The index discards referrer queries, fragments, and credentials, and collects no bodies, cookies, authorization headers, or arbitrary forwarded headers. Avoid putting secrets in paths or user-agent strings at the source.

## Investigate requests

**Live Activity** uses SSE to signal committed data and fetches a bounded current page. Use Pause, choose a refresh interval, or open a request's details. **Requests** combines URL filters and provides a bounded streamed CSV export. **Visitors** and **Services** show retained totals, breakdowns, and request history. Recently seen visitors are estimated from retained source addresses within the active window. The directory, request filters, and event views have shareable URLs. Enter comma-separated IPv4 or IPv6 addresses and CIDRs in **Exclude IPs and CIDRs** to hide them throughout an investigation. Remove individual exclusions from the filter chips. Stored requests and security events remain available when you remove the filters.

**Security** groups signals by recorded IP, service, and rule and lets an operator open the supporting request and acknowledge the group. A group records the detection timestamp, its first and last matching activity, and the occurrence count. New activity after an idle cooldown can reopen an acknowledged group. Rules cover repeated 401/403/404 responses, failed POST activity around an authentication route, endpoint diversity near failed responses, known-sensitive paths, high request rates, unique endpoint/service count, scanner-like agent strings, unusual methods, and watchlist matches. These signals describe observations that warrant investigation. Watchlist kinds support an exact IP, CIDR, and glob patterns for domains, paths, and user agents. Watches match new indexed requests. Editing or creating a watch does not rescan history.

Open a visitor or service to view its profile. The profile selection is temporary. Filters you explicitly apply follow you through the dashboard, and each view uses the criteria relevant to its data. Use **Save filter** in the dashboard toolbar to name a set of criteria. Select a saved filter to apply, edit, or delete it from any dashboard screen. Saved filters are shared by dashboard operators and stored in the SQLite data volume. They survive restarts and are available from other browsers that connect to the same GoAccess instance. GoAccess imports older browser presets when that browser next opens the dashboard. The active selection is tracked per tab.

## Firewall integration

The optional Firewall page manages Cloudflare IP Access Rules for selected accounts and zones. It includes a trusted allowlist, scheduled expiration, dry-run automation, audit history, and optional AbuseIPDB and upstream security activity. See the [setup, permissions, deployment and REST API guide](firewall.md).

## API and automation

Create an integration credential in Settings and select the smallest set of read scopes needed. The credential is shown once, is stored as a SHA-256 digest, and can be revoked. Send it in the `Authorization: Bearer …` header. Basic operator authentication protects settings and browser mutations with same-origin checks and an explicit action header. A dedicated [firewall:write credential](firewall.md#rest-api) permits the documented firewall API mutations.

| GET path under `/api/v1` | Scope | Common options |
| --- | --- | --- |
| `/summary` | summary | Retained totals, active estimate, top lists and recent events |
| `/recent`, `/requests` | requests | Request filters described below |
| `/visitors`, `/visitor`, `/visitor-breakdown` | visitors | Visitor search or `ip` for profile. Breakdowns accept `group=services`, `endpoints`, `browsers`, `systems`, or `agents`. |
| `/services`, `/service`, `/service-breakdown` | services | Domain search or `service` for profile. Breakdowns accept `group=visitors` or `endpoints`. |
| `/events`, `/event` | security | `ip`, `service`, `rule`, `severity`, `ack`, or event `id` |
| `/matches` | watchlist | Optional `watch` ID and request filters |
| `/health` | health | Index counters, storage, Go memory, version and enabled capabilities |
| `/export` | export | Request filters, with a 10,000-row cap |
| `/stream` | live | SSE event named `requests`, followed by a filtered refresh using read access |

List responses have an `items` array and a `more` boolean. Use `limit` (1–500, default 50) and `offset` (0–100000). `/recent` also respects the configured live feed size. Request filters include `from` and `to` (RFC3339), `ip`, `cidr`, `service`, `endpoint`, `search` (target substring), `method`, `status`, `category`, `country`, `asn`, `provider`, `agent` (substring), `browser`, `os`, `internal`, `indicator`, `id`, and `watch`. Sort values are `newest`, `oldest`, `size`, and `status`. For integrations consuming in insertion order, use `sort=stream&after=<last-id>`. CSV export uses the same filters and guards against spreadsheet formula execution.

Example request, with the credential provided via your environment or secret manager:

```sh
curl --fail --get 'https://traffic.example.net/api/v1/requests' \
  -H "Authorization: Bearer $GOACCESS_API_TOKEN" \
  --data-urlencode 'service=docs.example.net' --data 'category=4&limit=50'
```

## Native analytics and notifications

In Overview, select an interval, traffic spike, service, status code, or country to investigate its supporting requests and security activity. Analytics adds traffic, audience, acquisition, and investigation sections. Shareable URLs preserve filters as you move between related pages. Use the filtered export in Requests for up to 10,000 rows. [REST analytics and metric definitions](analytics-api.md)

Settings manages authenticated HTTP(S) webhook destinations, including local n8n, persistent delivery, individual testing, and failures. [Configuration, Docker networking, migration, and delivery details](webhooks.md)

## Reverse proxy

Set the upstream to port 7880 and preserve the original Host header. Keep SSE unbuffered, allow at least 110 seconds upstream read time, and forward WebSocket Upgrade/Connection on aggregate report paths. The live connection reconnects automatically. Keep this service behind HTTPS when accessed outside a trusted local connection. The built-in container readiness URL is restricted to loopback.

## Storage, maintenance, and rollback

Indexed request and aggregate storage are independent. Size pressure pauses request ingestion and triggers bounded retention deletion and SQLite incremental vacuum/WAL checkpointing. The budget accounts for the database, WAL, and SQLite side files. A write transaction or a preexisting oversized file may temporarily exceed the nominal target; this is an application-managed budget rather than a filesystem quota. The GoAccess aggregate data and optional legacy archive staging have separate usage. Keep archive staging disabled on constrained hosts. A deployment can impose a filesystem quota if a hard combined ceiling is required.

To back up, stop the stack cleanly and back up the named volume, including all SQLite side files and GoAccess aggregate data. Protect backups as sensitive logs. Restore with the stack stopped into a volume writable by UID 10001. For rollback, record the previous image digest before updating. Restore the matching snapshot if an older image cannot open the newer schema. Leave the log mount read-only during backup, recovery, or rollback.

If the index is empty, confirm `LOG_TYPE`, read permission, the Settings log count, NPM's access log filename, and event time relative to retention. Malformed rows are counted without logging their contents. If only the aggregate report is empty, examine GoAccess's startup output and relevant upstream format options. If browser pages work but live updates fail, check the stream and WebSocket handling at your reverse proxy.

## Migration and legacy GoAccess

Schema 5 adds attribution columns and durable webhook tables. It preserves indexed requests, settings, tokens, watchlists, and Cloudflare state. Existing requests keep their previous data. New referrer and campaign dimensions cannot be recovered from already indexed rows. Previous aggregate data in the GoAccess storage directory remains readable through its standalone report. Preserve that directory and the request volume when upgrading. Preserve the existing Cloudflare encryption key and the new webhook key when backing up.

GoAccess remains necessary for separate redirect and error reports, alternate log formats, aggregate-only time periods, and some upstream-specific settings. The original GoAccess process still reads configured NPM inputs, so the release keeps both processes and their storage. Native analysis uses SQLite and the app no longer embeds or links the standalone report.

## Scope and upstream synchronization

Advanced indexing covers the standard NPM `proxy-host-<id>_access.log` format and recognized rotations in the mount root. GeoIP accuracy depends on the database age. Browser and OS names come from common user-agent signatures. Physically overwritten or deleted bytes cannot be recovered, and an indistinguishable overwrite cannot be proven from log text alone. Rotate by rename and let NPM reopen the file where available. Past security-window counts are based on requests in ingestion order, so a late archive import may produce incomplete historical detections. Webhook delivery is optional and stored in SQLite. Watchlist and notification changes apply to subsequent indexing, and only retained evidence can be opened.

Fetch `upstream`, review its changes and licenses, then merge upstream into the fork's `main`. For a shallow clone, first run `git fetch --unshallow upstream`. The original engine assets and most format scripts remain in their upstream paths. The Go application and frontend are under `investigation/`. Revalidate both report paths and the restricted image before tagging a release. The GitHub workflow runs browser journeys and performance checks before building the release platforms. Each architecture image is smoke-tested and scanned before it is pushed. The common version tag is published after all architecture jobs pass. Never push to the upstream remote.

The wrapper retains Xavier's MIT license. GoAccess remains under Gerardo Orellana's MIT license and is shipped with its license notice. This product includes GeoLite Data created by MaxMind. GeoLite snapshots have separate terms and should be kept current. See the [GeoLite agreement](https://www.maxmind.com/en/geolite/eula) and [GoAccess source](https://github.com/allinurl/goaccess).
