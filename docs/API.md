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
| GET/POST | `/api/admin/users` | List or create users |
| GET/PATCH/DELETE | `/api/admin/users/<id>` | Read, update or delete a user |
| POST | `/api/admin/users/bulk` | Bounded bulk user action |
| GET/POST | `/api/admin/inbounds` | List or create Xray inbounds |
| PATCH/PUT | `/api/admin/inbounds/<id>` | Update inbound metadata |
| GET/POST | `/api/admin/orders` | List or create orders |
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
