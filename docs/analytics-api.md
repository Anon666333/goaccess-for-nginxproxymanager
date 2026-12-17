# Native analytics API and metric definitions

Create a read credential in **Settings → API credentials**. Send `Authorization: Bearer …` to `/api/v1`. Existing read scopes and endpoints retain their permissions. Webhook configuration use the operator login and the existing same-origin mutation checks.

| GET path | Required scope | Parameters |
| --- | --- | --- |
| `/analytics` | `analytics` | `section=overview\|traffic\|audience\|acquisition\|activity`, or one `dimension`. Supports investigation filters and chart intervals. |
| `/webhooks/health` | `webhooks:read` | Destination names, health timestamps, queue limits and counts. URLs, secrets, and internal host approvals are excluded from scoped responses. |
| `/webhooks/deliveries` | `webhooks:read` | Filter by `destination` ID and `state=queued\|delivered\|failed\|cancelled`. `limit` caps at 100 and `offset` defaults to zero. |
| `/webhooks/audit` | Operator | Most recent 100 webhook configuration and manual delivery actions. |

Analytics uses a default rolling seven-day period ending at the current server time. Pass inclusive `from` and `to` timestamps in RFC3339 format. The API uses second-resolution NPM timestamps. The frontend displays the timeline in the viewer's local timezone. Time buckets align to UTC boundaries. Weekly buckets align to the Unix epoch's Thursday. The hour-of-day histogram is UTC and aggregates matching hours across the selected dates. Set `interval=15m`, `1h`, `1d`, or `1w` with at most 400 buckets in a chart. Omit the interval for automatic hourly or daily bucketing.

Valid dimensions are `timeline`, `hour`, `service`, `ip`, `endpoint`, `method`, `status`, `country`, `asn`, `provider`, `browser`, `os`, `device`, `bot`, `resource`, `referrer_host`, `referrer`, `campaign`, `campaign_source`, and `campaign_medium`. Paginate dimension results with `limit` and `offset`. Use `metric=requests`, `visitors`, `bytes`, or `flagged` to sort a dimension. The report returns its applied bounds, an aggregate total, and grouped requests, unique IPs, recorded bytes, flagged requests, and country-level security group counts. A timeline response includes recorded buckets. The frontend fills temporal gaps between those buckets. Overview returns the previous equal period when the retained index reaches its start. Earlier ingested data does not guarantee continuous or complete log coverage.

Use the same filters for Analytics, Requests, request CSV, visitor/service results, and evidence-based Security views. Use `exclude` with up to 32 comma-separated IPv4 and IPv6 addresses or CIDRs. Each exclusion removes matching records from aggregates, listings, drilldowns, and CSV exports. The browser carries them through investigation URLs and exposes individual removal controls. Exclusions affect queries only. The `target_search` alias preserves target-URL substring filters in visitor and service directories. Additional filters include `device`, `bot`, `resource`, `referrer_host`, `referrer`, `campaign`, `campaign_source`, `campaign_medium`, `hour` (two-digit UTC hour), `flagged=true`, `severity=1|2|3`, and `firewall=blocked|no_matching_block|unknown|unconfigured`. Use `country=_unknown`, `provider=_unknown`, or `asn=_unknown` to investigate records without those attributes. Firewall status uses the last fresh SQLite snapshot of managed Cloudflare IP Access Rules, including CIDR matches. It describes the currently observed rule inventory. Cloudflare activity counts come from the provider separately. [Base request filters and scopes](traffic-monitor.md#api-and-automation)

```sh
curl --fail --get 'https://traffic.example.net/api/v1/analytics' \
  -H "Authorization: Bearer $GOACCESS_API_TOKEN" \
  --data 'section=activity&interval=1h&country=BE&status=403' \
  --data-urlencode 'exclude=192.0.2.7,198.51.100.0/24,2001:db8::/32' \
  --data-urlencode 'from=2026-12-01T13:00:00Z' \
  --data-urlencode 'to=2026-12-01T17:59:59Z'

curl --fail --get 'https://traffic.example.net/api/v1/webhooks/deliveries' \
  -H "Authorization: Bearer $GOACCESS_API_TOKEN" \
  --data 'state=failed&limit=25'
```

## Coverage and interpretation

| Value | How it is measured |
| --- | --- |
| Requests | Retained successfully parsed NPM proxy-host request lines, including responses with errors. Log processing counters in Settings describe the current process lifetime and include invalid and expired input independently. |
| Unique visitors | Distinct recorded source IPs, including addresses used by bots, NATs, proxies, and VPNs. The same IP can appear in multiple groups. |
| Recently observed IPs | Distinct IPs during the configured active window intersected with the selected range. Activity is inferred from observed requests. |
| Requests per second | Selected request count divided by elapsed seconds in the selected period. |
| Bandwidth | Sum of NPM's recorded `Length` values, excluding unavailable lengths. Historical zero-length values can be ambiguous. `UnknownSize` counts those and newly observed missing lengths. |
| Static requests, bots, devices | Filename and user-agent heuristics. These are classifications, with unknown values retained. |
| Country and ASN | Local GeoLite data at time of intake. IP-based geolocation is approximate. Unmapped IPs and traffic excluded from GeoIP resolution remain visible in the country breakdown. |
| Flagged requests | Requests carrying at least one persisted security signal. |
| Country security groups | Distinct security groups whose latest retained supporting request matches the selected filters. This can differ from the count of flagged requests or from historical occurrences. |
| Referrers | Optional HTTP(S) origin and hostname from the NPM referrer field. Paths are retained only when they exactly match a public URL entered in Settings. Referrer queries, fragments, and embedded credentials are discarded. |
| Campaign attribution | `utm_campaign`, `utm_source`, and `utm_medium` from incoming request queries when individually enabled in the query-key allowlist. Use non-secret labels. Attribution is present only when it was collected at intake. |
| Response time and reverse hostname | Unavailable from the standard NPM proxy-host access format. No reverse DNS lookups are made for visitors. |

Country geometry is bundled locally and served by the application. No visitor data is sent to a map provider. The simplified Natural Earth map has limited detail for very small regions. The country table includes observations for regions without a bundled shape. [Made with Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/)
