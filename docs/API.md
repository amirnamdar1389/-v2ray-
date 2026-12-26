# V2PORTAL administrative API

The JSON API is served by the same Flask application as the panel. It is
intended for server-to-server integrations, not for public purchase pages.

## Authentication and scopes

Create a token in the authenticated **API tokens** page (`/api-tokens`). The
raw token is shown once; only `HMAC-SHA256(raw token, installation secret)` is
stored. Send it in the `Authorization` header:

```bash
curl -H "Authorization: Bearer v2p_REPLACE_ME" \
  https://panel.example.com/api/admin/stats
```

- `read`: GET endpoints and other read-only operations.
- `write`: all read operations plus create, update, delete and payment-review
  operations. It cannot apply/remove services or configure TLS.
- `admin`: write access plus the restricted TLS and WireGuard service
  operations (`apply`, `remove`, TLS configure/renew, and apply flags).
- Missing, malformed or revoked tokens return `401` with a JSON `error`.
- A read token attempting a write, or a non-admin token attempting a privileged
  operation, returns `403`.
- Malformed JSON, wrong content type, invalid values and database constraint
  failures return `400` with a JSON `error`.
- Browser session cookies are not a substitute for an API token on these
  endpoints. Browser forms continue to require CSRF tokens.

Do not put tokens in URLs, logs, source code or chat. Rotate a token by
revoking it and creating a replacement.

## Core endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/admin/stats` | User, inbound, WireGuard and order counts |
| GET/POST | `/api/admin/users` | Paginated list (`page`, `per_page`, `q`, `status`, `group_id`) or create users |
| GET/PATCH/DELETE | `/api/admin/users/<id>` | Read, update or delete a user |
| POST | `/api/admin/users/bulk` | Bounded bulk user action |
| GET/POST | `/api/admin/inbounds` | Paginated list or create Xray inbounds; responses redact credentials/settings |
| PATCH/PUT | `/api/admin/inbounds/<id>` | Update inbound metadata; response is redacted |
| GET/POST | `/api/admin/orders` | Paginated list or create orders; payment references/admin notes are redacted |
| POST | `/api/admin/orders/<id>/approve` | Approve an eligible order |
| POST | `/api/admin/orders/<id>/reject` | Reject an order |
| POST | `/api/admin/orders/<id>/payment` | Verify or reject card-to-card payment |
| GET | `/api/admin/server` | Read-only server telemetry and cached update state |
| GET | `/api/admin/updates` | Cached update notification |
| POST | `/api/admin/updates/check` | Fetch the configured GitHub branch tip |
| GET | `/api/admin/tls` | Certificate/helper status |
| POST | `/api/admin/tls/configure` | Configure a DNS name or IP through the root helper |
| POST | `/api/admin/tls/renew` | Renew the configured certificate |

Example user creation:

```bash
curl -X POST https://panel.example.com/api/admin/users \
  -H "Authorization: Bearer v2p_WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"username":"alice","plan_id":1,"language":"en","status":"active"}'
```

## Server and update responses

`/api/admin/server` returns CPU/load, memory, disk, uptime, network addresses,
Xray readiness, TLS readiness and WireGuard availability. It deliberately does
not return environment secrets. `/api/admin/updates` returns `available`,
`version`, `url`, `checked_at`, `error`, `current_version`, `installed_revision`
and `repository_ref`.

The update checker calls the GitHub API for the branch in
`V2PORTAL_REPO_REF` (default `main`). The installer stores the source commit in
`V2PORTAL_INSTALLED_REVISION`; a different remote SHA produces an update
notification. The daily systemd timer is disabled when
`V2PORTAL_UPDATE_CHECK=0`. Network checks do not run while rendering ordinary
web requests.

## Health, readiness and diagnostics

```text
GET /api/health
GET /api/health/readiness
GET /api/admin/diagnostics                 (read)
GET /api/admin/xray/validate               (read)
POST /api/admin/xray/rebuild               (admin)
```

`/api/health` always describes the current process and local checks. Readiness
returns `503` when the database or generated Xray JSON is not ready. Both include
`live_server_connectivity: not_tested`; a healthy panel response is not proof of
an Xray connection, WireGuard handshake or ACME certificate. Diagnostics never
returns environment secrets. Rebuild is atomic and uses the fixed root helper
for reload; it does not perform a live client connection test.

List endpoints accept `page` (starting at 1) and `per_page` (1–100, default
100). Responses include `count` for the returned rows, `total`, `page`,
`per_page`, and `pages`.

## Groups, usage and subscription events

```text
GET/POST   /api/admin/groups
PATCH/PUT/DELETE /api/admin/groups/<id>
GET/PUT/POST /api/admin/users/<id>/groups      {"group_ids":[1,2]} for writes
POST       /api/admin/users/bulk/group        {"group_id":1,"user_ids":[2,3],"action":"add"}
GET/POST   /api/admin/users/<id>/usage
GET        /api/admin/users/<id>/subscription-events
```

Usage creation accepts `amount_gb`, optional `reason`, and `enforce_limit` (default
`true`). A positive limit can mark an active user `expired` when reached; zero
is unlimited. The same quota boundary applies to user edits, bulk enable/renew
and CSV imports, and is checked again before subscription or Xray access is
generated. Usage responses include used/limit/remaining/percent and recent
ledger entries. Subscription events are recorded for view, JSON, download, QR
and WireGuard downloads.

## Order tracking and CSV

```text
GET /track/<order-token>                 public HTML, sanitized
GET /api/track/<order-token>             public JSON, sanitized
GET /api/admin/orders/<id>/tracking      authenticated metadata/history
GET /api/admin/users/export?status=active&group_id=1
POST /api/admin/users/import             {"csv":"...", "commit":false}
```

Order tokens are high-entropy secrets. Public order/history responses never
include bank references or administrator notes. CSV export is bounded to 5000
rows, omits subscription tokens and escapes spreadsheet formulas. CSV import
accepts at most 500 rows and requires a `username` column. `commit:false` is a
validation-only dry-run; `commit:true` creates/updates only after all rows pass
validation. Invalid input returns `400` and does not intentionally commit the
batch.

## TLS

```bash
curl -X POST https://panel.example.com/api/admin/tls/configure \
  -H "Authorization: Bearer v2p_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"domain":"panel.example.com","email":"admin@example.com"}'
```

The request is executed only by the fixed root helper after strict identifier
validation. DNS and public HTTP-01 reachability are prerequisites. IP
certificates use the same dedicated webroot/short-lived flow in the panel helper
and installer; Certbot 5.4+ is required. A successful helper response still
should be checked in `/tls` and with the certificate expiry shown there. No
certificate is issued by the test suite; a live ACME check requires a public
server and reachable HTTP-01 endpoint.

## WireGuard

WireGuard is managed separately from Xray inbounds. List endpoints return
metadata and public keys, never private keys or preshared keys:

```text
GET  /api/admin/wireguard/servers
POST /api/admin/wireguard/servers
GET  /api/admin/wireguard/servers/<id>
PATCH /api/admin/wireguard/servers/<id>
DELETE /api/admin/wireguard/servers/<id>
POST /api/admin/wireguard/servers/<id>/apply
GET  /api/admin/wireguard/peers?server_id=<id>
POST /api/admin/wireguard/peers
POST /api/admin/wireguard/peers/<id>/toggle
POST /api/admin/wireguard/peers/<id>/rotate
DELETE /api/admin/wireguard/peers/<id>
GET  /api/admin/wireguard/peers/<id>/config   (admin scope required)
```

Example server creation:

```bash
curl -X POST https://panel.example.com/api/admin/wireguard/servers \
  -H "Authorization: Bearer v2p_WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"name":"vpn-one","listen_port":32123,"address":"10.66.0.1/24","endpoint":"vpn.example.com","enabled":true}'
```

The server and peer keys are generated with X25519. A peer receives a unique
address in the server network. The client config endpoint returns a private
`.conf`; protect it like a password. Set a public Endpoint and allow the
corresponding UDP port in the firewall before testing a client handshake.
`apply: true` requires an `admin` token and invokes the restricted root helper
when apply support is enabled; otherwise the config is written for later
administrative application. A `write` token receives `403` if it sets an apply
flag.

For an active user, `/api/subscription/<subscription-token>` additionally
returns a `wireguard` array containing only that user's peer configurations and
download URLs. `/s/<subscription-token>/wireguard/<peer-id>` downloads the same
client config. Subscription tokens are secrets and must be rotated if exposed.

## Card-to-card review

A public card-to-card order starts with `payment_status=pending`. An
administrator must call the payment review endpoint with a bank reference
before approval:

```bash
curl -X POST https://panel.example.com/api/admin/orders/42/payment \
  -H "Authorization: Bearer v2p_WRITE_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"action":"verify","reference":"bank-reference-123"}'
```

`action` can be `verify` or `reject`. The service rejects approval while a
card-to-card payment is unverified. This does not claim bank confirmation or
automatic payment processing.

## Signed webhooks

Configure webhooks at `/capabilities` or through the authenticated settings API:

```text
GET  /api/admin/settings
POST /api/admin/settings
GET  /api/admin/webhooks/events
POST /api/admin/webhooks/prune
POST /api/webhooks/<provider>             (signed public receiver)
```

`POST /api/admin/settings` accepts the ordinary settings fields plus
`webhook_enabled`, `webhook_url`, `webhook_events`, `webhook_secret`,
`webhook_ttl_seconds`, `webhook_retention_events`, and
`webhook_retention_days`. The response contains `secret_configured` but never
the secret itself. The destination must be HTTPS without userinfo, query
parameters or fragments. A secret must contain 32–512 characters; an empty
secret preserves the existing value.

Outbound order events use these headers:

```text
X-V2Portal-Event: order.created
X-V2Portal-Event-ID: random-event-id
X-V2Portal-Timestamp: 2026-01-01T00:00:00+00:00
X-V2Portal-Signature: hex-HMAC-SHA256
```

The signature is HMAC-SHA256 of `timestamp + "." + raw_body` using UTF-8 and
the configured secret. Outbound payloads contain order metadata, not payment
references or administrator notes. Delivery status/HTTP status is available in
the event audit; a mocked delivery is not proof of a real receiver.

The public receiver verifies the signature, requires an event ID of 8–200
allowed characters, enforces the timestamp TTL (30–3600 seconds), applies a
rate limit, and stores event IDs in `webhook_replays` for replay protection.
Duplicate IDs return `409`, bad signatures `401`, stale timestamps `408`, and
rate limiting `429`. The receiver records an authenticated event; it does not
execute arbitrary commands. Retention cleanup preserves active replay guards.

See [CAPABILITIES.md](CAPABILITIES.md) for the complete 30-item map and
[OPERATIONS.md](OPERATIONS.md) for target-server validation and the Xray reload
fix.
