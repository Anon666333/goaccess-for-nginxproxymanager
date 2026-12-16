# Traffic Monitor release notes

## 0.2.0

- Added optional Cloudflare IP Access Rule management in the existing Settings and Firewall views, with account and zone discovery, external rule inventory, and synchronization health.
- Added contextual block and unblock controls, restart-safe temporary rules, a trusted IP and CIDR allowlist, and guarded bulk operations.
- Added opt-in security automation with dry-run history, bounded evaluation, rate limits, and emergency controls.
- Added optional AbuseIPDB enrichment and plan-dependent Cloudflare upstream security activity.
- Added firewall-scoped credentials, audit history, and webhook events.
- Migrated the request database to schema 3. Preserve the existing volume and the firewall encryption key when upgrading. See the [Firewall guide](firewall.md) for deployment, permissions and API details.
