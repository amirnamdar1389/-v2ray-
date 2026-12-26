# V2PORTAL

A private Xray administration panel with SQLite, a bilingual responsive UI,
subscriptions, sales orders and an optional Telegram sales bot.

> **Scope:** this repository includes a working core plus 30 concrete specialized
> capabilities documented in [docs/CAPABILITIES.md](docs/CAPABILITIES.md). Local
> tests cover generation, routing, database behavior and signatures; live
> Xray/WireGuard/ACME connectivity still requires target-server validation.
> Payment-gateway automation, custom billing providers and additional modules
> can be added without changing the installer or database location.

## Implemented features

- One-command installation on Ubuntu/Debian with `systemd`.
- Xray core installation for x86_64, ARM64 and 32-bit ARM/x86.
- SHA-256 verification of the Xray archive when GitHub publishes a digest;
  an explicit `V2PORTAL_XRAY_SHA256` can also be supplied.
- SQLite database with idempotent migrations and WAL mode.
- Admin login with hashed passwords, CSRF protection, login rate limiting,
  secure session cookies and security headers.
- Dashboard, users, plans, orders, settings and audit log.
- Administrative password/session controls, login logs, scoped API tokens,
  Bearer-protected JSON endpoints, CSV exports and SQLite backups.
- Bulk user/order actions, credential rotation and per-user notes/tags.
- Black/white monochrome dark and light themes with Persian and English labels.
- Black/white subscription landing page with copyable links, Base64 download,
  local SVG QR code and per-user WireGuard peer downloads.
- User status/level management: pending, active, disabled and expired.
- VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, mixed and Dokodemo-door
  inbound configuration generation.
- TCP, WebSocket, gRPC, HTTPUpgrade and XHTTP stream settings where
  supported by the installed Xray version.
- TLS and REALITY stream settings. A REALITY server needs `privateKey`,
  `dest`, `serverNames` and `shortIds`; client links also need `publicKey`
  and `shortId`. REALITY uses TCP, gRPC or XHTTP (not WebSocket).
- Random high ports for inbound credentials, with collision checks.
- Per-user credentials and subscription tokens.
- Base64 subscription endpoint and JSON subscription endpoint.
- Public purchase page and admin approval workflow.
- Optional Telegram long-polling bot with plans, purchase requests, order
  status, subscription delivery, support and admin order commands.
- Persian and English UI and bot messages; RTL/LTR layouts.
- Local Vazirmatn font files and inline SVG icons (no icon font dependency).
- Nginx reverse proxy and optional Certbot/Let's Encrypt configuration for
  DNS names and IP identifiers (see the certificate notes below).
- Atomic Xray config replacement and `xray run -test` validation when the
  binary is available.
- Non-destructive upgrades: code is updated while SQLite data is preserved.
- Server telemetry, cached GitHub revision notifications and a daily update timer.
- Panel-managed DNS/TLS through a restricted privileged helper.
- WireGuard server/peer management, X25519 keys, wg-quick configs and per-user
  client configuration downloads.
- Manual card-to-card payment verification before order activation.
- Component health/readiness, diagnostics, Xray validation and fixed-helper reload.
- Paginated API lists, group management, usage ledger/quota enforcement and
  subscription access events.
- Private order tracking with sanitized status history.
- Filtered CSV export and dry-run/commit CSV import.
- Signed outbound webhooks and a signed inbound receiver with timestamp TTL,
  rate limiting and replay protection.

See [the 30-capability map](docs/CAPABILITIES.md) and the
[operations runbook](docs/OPERATIONS.md) for implementation and validation
boundaries.

## Requirements

- Ubuntu 22.04/24.04 or Debian 12+ with `systemd` and `apt`.
- Root access for installation.
- A public server IP for direct panel access, or a DNS domain for Nginx.
- Outbound HTTPS access to GitHub, PyPI, Let's Encrypt (for certificate
  issuance) and (for Telegram) api.telegram.org.

## One-command installation

After this repository is merged to `main`:

```bash
curl -fsSL https://raw.githubusercontent.com/amirnamdar1389/-v2ray-/main/install.sh | sudo bash
```

For the current preview branch, select that branch explicitly:

```bash
curl -fsSL https://raw.githubusercontent.com/amirnamdar1389/-v2ray-/refs/heads/arena/979903bc-v2ray/install.sh | sudo env V2PORTAL_REF=arena/979903bc-v2ray bash
```

The installer can also be run from a local clone:

```bash
sudo bash install.sh
```

### Domain and HTTPS

Point the DNS `A`/`AAAA` record for `panel.example.com` to the server, then:

```bash
sudo env \
  V2PORTAL_DOMAIN=panel.example.com \
  V2PORTAL_ENABLE_TLS=1 \
  V2PORTAL_ACME_EMAIL=admin@example.com \
  bash install.sh
```

### IP addresses and short-lived certificates

An IP identifier can be supplied instead of a DNS name:

```bash
sudo env \
  V2PORTAL_IP_ADDRESS=192.0.2.10 \
  V2PORTAL_ENABLE_TLS=1 \
  V2PORTAL_ACME_EMAIL=admin@example.com \
  bash install.sh
```

IP issuance requires a publicly reachable HTTP-01 endpoint and **Certbot 5.4+**
(`V2PORTAL_CERTBOT_BIN` can select a newer binary). The installer uses webroot
validation with the `shortlived` profile, configures Nginx to use the Certbot
live certificate paths, installs a root-owned reload hook, and schedules
`certbot renew` twice daily. Let's Encrypt IP certificates use that profile and
are valid for **160 hours**, so renewal and public reachability are essential.
This is installer support, not a claim that live ACME issuance or production
TLS has been tested here; use a staging dry run before relying on it.

Without a domain or IP identifier, the panel listens on port **9091** by
default. To choose a random panel port instead:

```bash
sudo env V2PORTAL_PANEL_PORT=random bash install.sh
```

### Telegram bot

Create a bot with Bot Father and pass its token and numeric admin IDs:

```bash
sudo env \
  V2PORTAL_TELEGRAM_TOKEN='123456:replace-with-bot-token' \
  V2PORTAL_TELEGRAM_ADMIN_IDS='123456789,987654321' \
  bash install.sh
```

Bot commands:

- `/start` — menu
- `/plans` — active plans
- `/buy <plan_id>` — create a manual purchase request
- `/buy <plan_id> card` — create a card-to-card request awaiting bank-reference verification
- Admin: `/pay <order_id> <bank_reference>` — verify a card-to-card payment before approval
- `/my` or `/status` — own status and subscription
- `/support` — configured support link
- `/lang fa` or `/lang en` — message language
- Admin: `/orders`, `/approve <order_id>`, `/reject <order_id>`, `/users`

**Payments are manual in this core.** The public page and bot create a pending
order; an administrator approves it and the subscription is delivered. No
payment gateway is fabricated or implied. Add gateway-specific webhook and
signature verification before enabling automated delivery.

## First login and important paths

The installer prints the initial username and password once. They are also
stored in a root-only file:

```text
/etc/v2portal/initial-credentials.txt
```

Other paths:

```text
/opt/v2portal                         application source and virtualenv
/etc/v2portal/config.env              root-only runtime configuration
/var/lib/v2portal/v2portal.sqlite3     SQLite database
/var/lib/v2portal/xray/config.json     generated Xray configuration
/usr/local/bin/v2portal                operator CLI
```

Default panel URL: `http://SERVER_IP:9091`. If a domain or IP identifier is
configured, use the corresponding HTTPS URL after TLS is issued (IPv6 URLs use
brackets, for example `https://[2001:db8::10]`).

## Management and upgrades

```bash
v2portal status
v2portal restart
v2portal logs 100
v2portal update-check
v2portal wireguard-status
v2portal tls-status
sudo /opt/v2portal/install.sh --upgrade
```

`--upgrade` preserves `/var/lib/v2portal` and `/etc/v2portal/config.env`.
Back up the database before upgrading:

```bash
sqlite3 /var/lib/v2portal/v2portal.sqlite3 \
  ".backup '/root/v2portal-backup.sqlite3'"
```

To update Xray independently:

```bash
sudo env V2PORTAL_XRAY_FORCE_UPDATE=1 V2PORTAL_XRAY_VERSION=latest \
  bash /opt/v2portal/install.sh --upgrade
```

## Subscription URLs

For an active user:

```text
/s/TOKEN                 base64-encoded newline-separated client links (legacy raw)
/s/TOKEN/view            black/white HTML landing page with copy/download actions
/s/TOKEN/download        Base64 text attachment
/s/TOKEN/qr.svg          locally generated SVG QR for the private subscription URL
/api/subscription/TOKEN  JSON with links, groups, usage, WireGuard and QR URLs
```

The token can be rotated from the user detail page. Disabled, pending and
expired users cannot read their subscription. Dokodemo-door is generated as
an Xray inbound but has no standard client subscription link; mixed inbounds
can be consumed through HTTP/SOCKS-compatible clients. Public order tracking is
available at `/track/ORDER_TOKEN` and `/api/track/ORDER_TOKEN`; it never exposes
bank references or administrator notes.

## Server, updates, TLS and WireGuard

This revision adds real administrative modules rather than a feature-count
claim:

- `/server` shows hostname, platform, CPU/load, memory, disk, uptime, network
  addresses and service readiness. It does not expose passwords or private keys.
- `/updates` compares the installed Git revision with the configured GitHub
  branch. The installer records `V2PORTAL_INSTALLED_REVISION` and installs a
  daily `v2portal-update.timer`; an administrator can also choose **Check now**.
- `/tls` manages a DNS name and ACME email through the fixed root helper
  `/usr/local/sbin/v2portal-tls`. DNS must point to the server and HTTP-01 must
  be publicly reachable. The installer's separate IP webroot flow remains
  available for IP identifiers. A panel action is not a claim that a live ACME
  certificate was issued in a test environment.
- `/wireguard` creates real X25519 keys, server/peer addresses, AllowedIPs and
  wg-quick configuration. Peers can be linked to users and their client
  `.conf` files can be downloaded. The installer installs `wireguard` and
  `wireguard-tools`; applying a server uses the restricted
  `/usr/local/sbin/v2portal-wireguard` helper and a per-server systemd unit.
  Open the selected UDP port in the host/cloud firewall and set a public
  Endpoint before distributing a client configuration.

WireGuard is a separate kernel interface, not an Xray inbound. Private keys are
never included in administrative list payloads. The database and staging
configuration are protected files; keep backups encrypted and off-server.
Configuration generation and key validation are tested locally. A live kernel
interface, firewall, and client handshake still require testing on the target
server with `wg`/`wg-quick` and a real client.

No third-party tunnel provider (Cloudflare Tunnel, FRP, Tailscale, etc.) is
silently enabled or represented as connected. WireGuard is the implemented
tunnel in this revision; a provider-specific tunnel needs its own credentials,
webhook/configuration and an explicit installation step.

## API and card-to-card orders

Administrative Bearer tokens are created at `/api-tokens`; only their HMAC hash
is stored. `read`, `write`, and privileged `admin` scopes are separated so a
normal write token cannot apply root services. See [docs/API.md](docs/API.md)
for authentication, scopes, examples,
server/update/TLS/WireGuard endpoints and error behavior.

The public purchase form supports manual review and card-to-card orders. A
card-to-card order remains `pending` until an administrator records a verified
bank reference at `/orders`; approval is rejected by the service until that
verification exists. This is an auditable manual workflow, not an automatic
bank integration or a fabricated payment confirmation.

The interface footer includes the requested brand text: **طراحی و توسعه دهنده تیم پورتال نامدار، فتحی**.

## Security and operations notes

- Keep `/etc/v2portal/config.env` and the initial credentials file private.
- Use HTTPS for production and keep the certificate renewal path reachable.
  The default direct listener is `0.0.0.0:9091`; restrict it with UFW/cloud
  firewall if Nginx is used.
- If UFW is active, allow the Xray high-port range (`20000:45000`) for both
  TCP and UDP as required by your inbound design.
- SQLite is appropriate for a single-server panel. Use PostgreSQL if you need
  multiple application replicas; the current installer intentionally uses one
  SQLite file.
- The bot uses Telegram long polling, not a public webhook. Keep the bot token
  in the root-only environment file.
- Xray configuration is validated before replacement. If validation fails,
  the previous working configuration is left in place.
- Reload uses the fixed root-only `/usr/local/sbin/v2portal-xray` helper through
  restricted sudoers. The panel user does not call `systemctl` directly; a
  failed helper restart is reported instead of being shown as a successful
  reload. See [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Development and tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
bash -n install.sh
```

Tests use temporary SQLite databases and do not require Xray or Telegram.

## License

Application code: MIT (see `LICENSE`). Xray is a separate project with its own
license. Vazirmatn font files are distributed under the SIL Open Font License;
see `static/fonts/LICENSE.txt`.
