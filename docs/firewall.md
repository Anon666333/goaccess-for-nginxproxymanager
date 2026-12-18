# Cloudflare Firewall

Traffic Monitor uses Cloudflare IP Access Rules at the account and zone levels. An account rule applies across its zones. A zone rule applies to one zone. Cloudflare supports individual IPv4 and IPv6 addresses, IPv4 /16 and /24, and IPv6 /32, /48 and /64 with this API. Select the narrowest scope and address range that meets your needs. [Cloudflare IP Access Rules API](https://developers.cloudflare.com/api/firewall/access-rules/)

Firewall shows applicable IP and CIDR blocks exposed by the selected endpoints, including externally created IP Access Rules. It supports up to 12 managed scopes and bounds each synchronization to 100 pages. A scope exceeding the synchronization budget is reported as unverified. It displays last verified time and identifies unverified results after failures. Custom WAF rules, IP lists, country/ASN rules, challenges, and rate-limit policies are outside the IP block inventory. Manage external rules in Cloudflare. GeoIP country, ASN, and provider use the existing MaxMind databases for single IPs. Ranges can span multiple networks and are displayed without a single location.

## Portainer and credentials

1. Back up the Traffic Monitor data volume and record the running image digest. Set `GOACCESS_IMAGE` in Portainer to a verified tag or digest. For a checkout-based validation image, build it with `docker build -t traffic-monitor:local .` and select that tag on the Portainer host.
2. Enable dashboard authentication. Generate 32 random bytes as hex, for example with `openssl rand -hex 32`, and set `INVESTIGATION_FIREWALL_KEY` as a private stack variable. Preserve that key separately from the named volume during backup and restore. The database encrypts the provider credentials with AES-256-GCM. The encrypted credentials require the deployment key to decrypt after restart.
3. Set `INVESTIGATION_FIREWALL_ADMIN_IPS` to administrator IPs and CIDRs separated by commas. The configured internal network ranges and the trusted IP allowlist also protect matching targets. Confirm that Nginx Proxy Manager records the end visitor’s IP from trusted Cloudflare proxies before enabling automation.
4. Create a custom Cloudflare API token with resources restricted to the intended accounts and zones. Add **Account Settings Read** for account discovery and **Zone Read** for zone discovery. Grant **Account Firewall Access Rules Read** for inventory access, or **Account Firewall Access Rules Edit** (Write in the API reference) for creating and removing IP Access Rules. For upstream security events, add zone **Analytics Read** for the intended zones. The integration uses bearer tokens. [Cloudflare token creation](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) · [Permission names](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)
5. In **Settings → Cloudflare Firewall**, enter the token, choose **Discover accounts and zones**, select the managed resources, and save. Saving verifies that the token can list IP Access Rules in each newly selected scope. Cloudflare verifies write permission when a write is requested. Use **Firewall → Synchronize** and check scope health. Refresh the page to load the worker's results.

With the integration disabled, the existing NPM index and aggregate GoAccess report operate normally. The existing non-root image, 0.5 CPU and 512 MiB limits, read-only log mount and SQLite data volume cover the integration. Remove managed blocks before deselecting a scope, and keep a token with the necessary access available to reconcile temporary rules.

## Blocks and automation

A temporary rule lives in Cloudflare until GoAccess can remove it. Expirations survive restarts through SQLite. Downtime, expired credentials, an unavailable Cloudflare API, and large expiration backlogs can delay removal. After recovery the worker verifies each rule's ID, target, mode and ownership marker before deleting it. If someone changes a rule in Cloudflare so it no longer matches the recorded ownership, manage the changed rule in Cloudflare. Bulk UI operations show the outcome per target. Automated cleanup queues a durable job and retries on later worker cycles.

Automation is disabled by default. First create a rule in **Firewall → Automation** with dry run checked. Choose a scope, block duration (60 seconds through 365 days or **Permanent**), window (60 through 3,600 seconds), cooldown, and hourly and daily limits. Enable the rule, then enable automation evaluation in Settings. The rule mode uses all or any conditions. Numeric conditions are minimums. Request rate is measured as requests per minute across the chosen window. Severity uses 1 for low, 2 for medium and 3 for high. Occurrences count signaled requests in the window. Failed authentication counts failed POSTs to recognized auth paths. Detection names match the indicator shown in Security. Country uses the recorded country value, ASN uses digits, provider is case-insensitive, and agent matching uses Go regular expressions. The window is bounded to the latest 2,000 observations from the address. Rules require two signaled requests and at least medium detected severity even when a reputation condition or an OR condition matches.

Use **Execution history** to review dry-run matches and rule reasons. **Disable automation** stops evaluation and future automated writes once the current operation releases the firewall worker. **Remove automated blocks** queues removal of GoAccess-owned automated rules after confirmation. Review the audit and synchronization status for progress. A trusted entry protects future operations. To remove an existing block, use its explicit unblock action or the Cloudflare console.

On **Firewall → Automation**, turn rule evaluation and automatic AbuseIPDB lookups on or off independently. The page shows whether enabled rules can attempt Cloudflare blocks and summarizes recent automatic evaluations, including skipped rules and provider errors. Expand the match count in **Recent automatic evaluations** or the IP preview to see what each condition required and what the evaluator observed. Rules stopped by the local evidence check show the prerequisite instead. Permanent automatic blocks have no expiration. Pausing evaluation leaves them in place until you unblock the IP or remove automated blocks. Recent evaluations and queue counters reset when the process restarts. Matches and block attempts remain in **Execution history**. Use **Preview an IP** to check retained evidence, cached reputation, rule conditions and limits without changing Cloudflare rules. Use **Look up with AbuseIPDB** to refresh reputation when the cache has no fresh score and then preview again.

## AbuseIPDB and upstream activity

Create an API key in your [AbuseIPDB account](https://www.abuseipdb.com/account/api) and enter it in Settings. Set the cache age and daily lookup budget within your plan's quota. Manual lookups reuse unexpired cache entries. Automatic lookups for suspicious public IPs are opt-in and disclose the address to AbuseIPDB. The lookup sends the IP and a 90-day report window. API quota pauses follow AbuseIPDB rate-limit headers. Reputation output includes confidence, report count, last report and lookup time. Reputation can supplement local evidence when evaluating a rule. [AbuseIPDB API](https://docs.abuseipdb.com/)

Enable **Cloudflare Security Events** to query a managed zone's latest hour of blocked and challenged traffic. Cloudflare may sample events and limit available datasets or queries by plan. Grouped counts require a plan with the aggregated dataset. Recent events can still be available without grouped counts. The page keeps Security Events and action count estimates separate from Nginx observations and Cloudflare block configuration. If the API denies the query, check zone Analytics Read and plan support. [Cloudflare Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) · [Firewall Events GraphQL example](https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/)

## Access rules

In **Settings → Cloudflare Firewall**, select the zones you want to manage. Grant the existing token **Zone WAF Edit** for those zones in addition to its IP rule permissions. An account selection alone does not include its zones. **Firewall → Access rules** also opens from existing Country restrictions bookmarks.

1. Choose **New access rule**. Select one, several or all managed zones. For one zone, you can supply exact hosts or a leading wildcard. `*.example.org` includes nested subdomains and excludes the apex.
2. Choose **Block**, **Managed Challenge** or **Interactive Challenge**. **Matching visitors** targets visitors matching any selected country, continent, network, city or region. **Everyone except matches** targets everyone else, including unknown locations when no other match applies. For a province, select its country inside **Regions, cities and networks** and enter the region code. Selecting the entire country as a separate match would include all its regions. City names are exact. IP geolocation is approximate.
3. Narrow the rule to paths and methods. Entries within a field are alternatives. A request must satisfy each populated coverage field. Use `/admin` for an exact path and `/admin/*` for a prefix. Omit query strings. Avoid challenges on APIs, sync clients and webhooks.
4. Exclude paths, IPs, CIDR networks, countries or Cloudflare verified bots. **Add trusted IPs** copies the current list once. Later changes to Trusted IPs do not update existing Cloudflare expressions. Exceptions only affect this rule. A different rule can still block the request. Keep secret webhook URLs out of expressions, which are sent to Cloudflare and recorded in audit history.
5. **Preview impact** estimates matches from up to 50,000 recent public requests per zone in the last seven days. Expand up to 25 matching requests. This local check never contacts Cloudflare. It excludes traffic stopped before the origin, cannot identify verified bots, and uses local geolocation. Missing fields count as unmatched. The webhook estimate counts paths containing `webhook`. Overlap warnings compare known GoAccess rules and can miss conflicts with other Cloudflare rules.
6. **Review & save** runs [Cloudflare validation](https://developers.cloudflare.com/ruleset-engine/rulesets-api/dry-run/) for every selected zone. Availability depends on the zone, permissions, and remaining quota. Review the expressions, including your own access, before confirming. Each zone receives a separate [custom rule](https://developers.cloudflare.com/waf/custom-rules/). Writes can succeed independently. Check the result per zone before retrying.

The dashboard counts all custom rules against the five-rule Free allowance. Only recognized GoAccess rules have management controls. **Combine in editor** offers a merged draft for compatible positive matches with the same action, coverage and exceptions within one zone. Review it before updating. To change enforcement, edit, disable, enable or remove the rule. Existing country rules remain in place. Pausing IP automation, cleaning up IP blocks or deselecting a zone leaves its custom rules active. Reselect a zone to manage its rules again. Access rule changes require an operator login.

## REST API

All paths below live under `/api/v1/firewall`. Grant the integration credential `firewall:read` for GET requests or `firewall:write` for the listed mutations. Existing read scopes retain their previous behavior. The operator uses the existing login, same-origin checks and `X-Investigation-Action: 1` for browser changes. Send mutation JSON with `Content-Type: application/json`.

| Method and path | Scope | Input and result |
| --- | --- | --- |
| GET `/blocks` | firewall:read | `search`, `scope`, `origin`, `sort=target`, `offset`. Returns confirmed `Items`, unverified `LastKnown`, and per-scope health. |
| GET `/status` | firewall:read | `ip` checks an address and its containing ranges across managed scopes. `ips` checks up to 100 comma-separated addresses and returns a `States` map. Each state is `blocked`, `no_matching_block`, `unknown`, `unconfigured`, or `excluded`. |
| POST `/blocks` | firewall:write | `Target`, optional `Kind` and `Scope`, optional `Reason`, and optional `Duration` in seconds. Omitted duration is permanent. |
| PATCH `/blocks` | firewall:write | `Kind`, `Scope`, `ID`, optional `Reason`, and optional `Expires` (Unix seconds or zero for permanent). |
| DELETE `/blocks` | firewall:write | JSON with `Kind`, `Scope`, and the Cloudflare block `ID` from inventory. |
| GET / POST `/reputation` | firewall:read / firewall:write | GET `ip` returns the cache. POST `{"Target":"8.8.8.8"}` requests a lookup when needed. |
| GET / POST / DELETE `/trusted` | firewall:read / firewall:write | POST accepts `Target` and `Reason`. DELETE accepts `Target`. |
| GET `/rules`, `/executions` | firewall:read | Automation rules and execution history. Use `offset` for history. |
| GET `/automation` | firewall:read | Automation controls, queue counters and up to 25 recent automatic evaluations since restart. |
| GET `/automation-preview` | firewall:read | `ip` previews rule outcomes using retained evidence and cached reputation. |
| GET `/audit` | firewall:read | Audit entries, paginated in increments of 100 with `offset`. |
| GET `/health` | firewall:read | Configured scopes, last verified time, errors, automation and cleanup status. |
| GET `/activity` | firewall:read | `scope` is a managed zone ID. Requires upstream activity to be enabled. |

Settings, rule editing, manual synchronization, emergency disable and cleanup are operator actions. A busy worker or an upstream rate limit can return HTTP 429. Recheck health and audit history after an ambiguous mutation response before issuing another request. Firewall read results reflect the last complete successful synchronization in each healthy scope. External changes between synchronizations can affect actual enforcement.

## Block and edit from an investigation

**Block** next to a visitor submits a permanent block and updates the visitor to **Blocked**. The action appears after GoAccess verifies that no matching block exists in the managed scopes. GoAccess uses the first managed account by default or the sole managed zone when there is one. **Default scope for blocking** in Settings overrides that choice. Use **Block options** to choose a different scope, set a temporary duration, or add a reason. If you manage several zones without an account or a saved default, choose the zone under **Block options**.

Use **Edit block** on GoAccess-managed rules to change or clear the reason, update the expiration, or make a temporary block permanent. GoAccess checks that the original Cloudflare rule is still active and owns its current marker. It then saves the reason and expiration together in SQLite. Cloudflare continues to enforce the original rule. Reasons and expiration are GoAccess metadata. External rules are read-only in these controls.

A request to create a block with `POST /api/v1/firewall/blocks` may omit both scope fields to use the same default as the UI. Omitted duration defaults to permanent. To edit, send `PATCH /api/v1/firewall/blocks` with `Kind`, `Scope`, and `ID` using the existing `firewall:write` scope. Set `Reason` to an empty string to clear it. Set `Expires` to a future Unix timestamp in seconds or to zero for a permanent block. An omitted field keeps its current value.

Firewall inventory, audit, and activity reads accept the same `exclude` parameter as traffic analytics. A CIDR rule is hidden if an exclusion covers its entire target. With exclusions applied, Cloudflare activity action counts are calculated from the returned recent matching sample.

## Webhooks

In **Settings → Webhooks**, add an approved destination, enable it, and select the desired types. The per-destination minimum severity applies to security and watchlist events. Cloudflare lifecycle and automation events use the selected event types. Existing event payloads keep their fields and gain a stable delivery ID. [Webhook configuration and delivery](webhooks.md)

- `firewall.blocked`
- `firewall.unblocked`
- `firewall.expired`
- `firewall.automation_triggered`
- `firewall.dry_run`
- `firewall.sync_failed`
- `firewall.reputation_threshold`

Firewall events include `type`, `actor`, `scope`, `target`, `reason`, and a Unix `timestamp`. The last event signals a score crossing 80. Automation trigger and dry-run delivery also require the rule’s notification option. Use `body.type` to route events in n8n or Theta, then use a scoped API credential for follow-up reads and explicitly authorized changes. The audit log persists results independently of the bounded SQLite delivery queue.
