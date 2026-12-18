# Traffic Monitor release notes

## 0.4.10

- Expand Country Restrictions into Access Rules. Target locations, networks, hostnames, paths and HTTP methods, with exceptions for trusted IPs, countries, paths and verified bots.
- Choose a block or challenge, preview the impact on recent traffic and validate the rule with Cloudflare before saving.
- Edit, disable or combine compatible rules, review possible overlaps and track the Free plan allowance per zone.

## 0.4.9

- Choose permanent IP blocks in firewall automation rules. Existing durations stay unchanged.
- Expand automatic evaluations and IP previews to compare each condition with the observed traffic.
- Manage Cloudflare country restrictions for all managed zones, one zone or specific hostnames. Grant Zone WAF Edit on the intended zones to enable changes.

## 0.4.8

- Create and edit firewall automation rules in place. Failed saves keep the draft open.
- Choose named conditions, severity levels and time presets, with contextual help and custom durations.
- Simplify navigation, filters and tables across desktop and mobile layouts.

## 0.4.7

- Store saved filters in the GoAccess data volume so dashboard operators can use them across browsers and service restarts.
- Import existing browser presets when that browser opens the updated dashboard.

## 0.4.6

- Make saved filters available throughout the dashboard and migrate existing per-screen filters into the shared list.
- Carry explicitly applied filters through navigation while keeping visitor and service drill-downs temporary.

## 0.4.5

- Keep visitor and service drill-downs scoped to the investigation and add named filters that can be saved, edited, and reused in the same browser.
- Add Firewall automation controls, recent evaluation outcomes, and a preview for individual IPs.

## 0.4.4

- Use neutral slate surfaces and blue accents in both themes, with stronger contrast for text, controls, and keyboard focus.

## 0.4.3

- Group navigation by operator task and provide a keyboard-accessible menu on phones.
- Bring request evidence and security indicators forward, simplify filters, and show each request as a readable record on phones.
- Preserve security view filters when returning from an indicator, and link Firewall directly to its integration settings.

## 0.4.2

- Show confirmed Cloudflare blocks in visitor rows and default new blocks to a managed account.
- Add a metric selector, labeled axes, and drill-downs to the traffic chart. Add a numeric legend, country totals, and pan controls to the map.

## 0.4.1

- Restored the original GoAccess favicon in the native application. The icon comes from the bundled GoAccess 1.12 HTML generator.

## 0.4.0

- Added removable IPv4, IPv6, and CIDR exclusions to investigation URLs, aggregates, results, and exports.
- Added inline permanent blocking with a default scope, optional temporary durations and reasons, and in-place editing for GoAccess-managed rules.

## 0.3.2

- Fixed the legacy test-all endpoint so it tracks results by stable event ID after delivery history is pruned.

## 0.3.1

- Pinned the release BuildKit and QEMU images to Docker Hub-verified digests pulled from the public registry cache. This addresses Docker Hub authorization and rate-limit failures during multi-architecture publication.

## 0.3.0

- Replaced the embedded Overview report with native SQLite dashboards, a locally hosted geographic map, URL-based investigations, and scoped analytics APIs.
- Added optional referrer-origin and campaign-label capture. Deployment retains the standalone GoAccess engine for upstream-compatible reports and aggregate history.
- Added administrator-managed webhook destinations with local Docker HTTP support, encrypted credentials, signing, per-destination event policies, persistent retries, and delivery auditing.
- Upgraded to SQLite schema 5. Retain the data volume and back up the new webhook key alongside the existing Cloudflare encryption key. See the [upgrade guide](traffic-monitor.md#migration-and-legacy-goaccess) and [webhook setup](webhooks.md).

## 0.2.0

- Added optional Cloudflare IP Access Rule management in the existing Settings and Firewall views, with account and zone discovery, external rule inventory, and synchronization health.
- Added contextual block and unblock controls, restart-safe temporary rules, a trusted IP and CIDR allowlist, and guarded bulk operations.
- Added opt-in security automation with dry-run history, bounded evaluation, rate limits, and emergency controls.
- Added optional AbuseIPDB enrichment and plan-dependent Cloudflare upstream security activity.
- Added firewall-scoped credentials, audit history, and webhook events.
- Migrated the request database to schema 3. Preserve the existing volume and the firewall encryption key when upgrading. See the [Firewall guide](firewall.md) for deployment, permissions and API details.
