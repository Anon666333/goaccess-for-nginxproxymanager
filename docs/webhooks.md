# Webhook destinations and delivery

Open **Settings → Webhooks** using the Traffic Monitor administrator login. Add a name and URL, select the destination's event types and minimum security severity, and enable it. The destination can be edited, paused, tested, or deleted from Settings. Pausing holds pending events until the destination is enabled or the events expire. Deleting removes that destination and its delivery history. Changing the URL cancels undelivered attempts to the previous recipient. Configuration changes are recorded without URLs, payloads, or credentials.

For authentication, enter one custom header per line, such as `Authorization: Bearer …`. Webhook signing is optional. The signature is `X-GoAccess-Signature: sha256=<hex>`, computed over the exact request body using HMAC-SHA256 and the configured secret. Use constant-time signature comparison in the destination. Incoming payloads include an `event_id` and the same value in `X-GoAccess-Event-ID`. Deduplicate on that value before acting. Security and watchlist payloads retain their existing group IDs and timestamps. Cloudflare events retain their existing fields and names. [Cloudflare event names](firewall.md#webhooks)

The application encrypts each destination URL, its authentication headers, and its signing secret in SQLite using AES-256-GCM. It creates a restricted `webhook.key` in the request-data directory. Back up the key alongside the database. The UI and health API show redacted destination details. Paste a replacement URL or secret to change it. Empty replacement fields keep the stored value.

## Local n8n over a shared Docker network

1. Attach **both** services to the same existing Docker network. In Portainer, create a private bridge network under **Networks** or use an existing network. In Compose, you can create it once with `docker network create automation_backend`.
2. Merge the following network declarations into the two stacks. Attach each service under its existing definition and keep any networks it already needs. The example retains the default network.
3. In n8n, add a **Webhook** node with method **POST** and path `goaccess-security`. Activate the workflow and use its production path. Configure Header Auth if desired.
4. Add `http://n8n:5678/webhook/goaccess-security` in Traffic Monitor. Set **Approved hostname or IP** to `n8n` and enable **Allow HTTP for this private destination**. If the network has a stable subnet, specify it in **Restrict to private CIDR**.
5. Use **Send test** and refresh delivery history. The n8n execution should show `body.type` equal to `test`. Route normal events by `body.type`. For retained security evidence, use `body.request_id` with the scoped requests API.

Merge these declarations into the respective Compose stacks.

```yaml
# Traffic Monitor stack
services:
  goaccess:
    networks:
      - default
      - automation_backend
networks:
  automation_backend:
    external: true
    name: automation_backend
```

```yaml
# n8n stack
services:
  n8n:
    networks:
      default: {}
      automation_backend:
        aliases:
          - n8n
networks:
  automation_backend:
    external: true
    name: automation_backend
```

The port in the webhook URL is n8n's container port. Docker resolves the service or alias again after container recreation. This route needs no public DNS record, published n8n port, Docker socket, reverse proxy, Cloudflare, or certificate. HTTPS uses the container's normal certificate trust, including hostname validation. [Docker networking](https://docs.docker.com/compose/how-tos/networking/) · [n8n Webhook node](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/)

## Network and delivery policy

HTTP requires a matching approved hostname or IP and a private address. HTTPS can use public destinations. To use HTTPS for a private destination, approve the exact hostname or IP. The optional private CIDR narrows that approval. DNS answers are checked on each outbound connection and the client dials the checked address. The application rejects loopback, link-local, metadata and other prohibited ranges, mixed authorized and unauthorized DNS answers, unsupported schemes, URL credentials, new URLs with queries, and unapproved ports. Redirects and proxy environment settings are disabled for webhook requests. [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

Deliveries are at least once within configured capacity, retention, and retry limits. An acknowledged POST followed by a restart or local commit failure can be delivered again. A full queue may drop new delivery work without blocking ingestion. Health reports the queue depth and failed deliveries. A test is a single attempt. Other events retry connection failures, timeouts, HTTP 408, 429, and server errors using capped exponential backoff. Other HTTP failures can be inspected and retried manually. Manual retries preserve the event ID. History shows HTTP status and a redacted result. The receiver's response body is discarded. The defaults are two parallel deliveries, 1,024 pending deliveries, and 14 days of retention. Settings supports one to four concurrent deliveries and up to 16 destinations.

## Upgrade and precedence

The first startup on the new schema imports up to four unique legacy HTTPS URLs from `INVESTIGATION_WEBHOOK_URL` and `INVESTIGATION_WEBHOOK_URLS`. The import copies the previous enable switch, event types, minimum severity, and optional exact private IP approval. Embedded query strings in previously configured URLs are preserved encrypted for compatibility. The import runs once per application database. SQLite destinations are authoritative afterward, including deletions. Updating the legacy variables after that point does not change database destinations. Keep a backup of the prior stack configuration until the imported destinations have been verified.
