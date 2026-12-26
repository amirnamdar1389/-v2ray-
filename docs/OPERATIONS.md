# Operations and server-failure runbook

## What was wrong in the reviewed reload path

The panel runs as the unprivileged `v2portal` user. The previous Xray reload
implementation called `systemctl restart v2portal-xray.service` directly. That
can write a valid new JSON file while the restart fails because the panel user
cannot manage the system service. The UI could then appear successful even
though the running Xray process still used the old configuration.

This revision installs a fixed root helper at
`/usr/local/sbin/v2portal-xray` and grants only that helper through the existing
restricted sudoers file. The panel calls:

```text
sudo -n /usr/local/sbin/v2portal-xray restart
```

The helper accepts only `restart` or `status`, validates the fixed config file,
runs `xray run -test` when the binary exists, restarts only
`v2portal-xray.service`, and checks that the unit is active. It does not accept
an arbitrary command or config path. The installer relaxes `NoNewPrivileges`
and `RestrictSUIDSGID` only when a sudo helper is enabled; the source unit stays
hardened by default.

**This is a code-level diagnosis and a locally tested helper invocation, not a
claim that the target server has been restarted or a client has connected.**

## Quick triage on the target server

Run these as root or with the appropriate operator privileges:

```bash
systemctl --no-pager --full status v2portal.service v2portal-xray.service
journalctl -u v2portal.service -u v2portal-xray.service -n 200 --no-pager
sudo /usr/local/sbin/v2portal-xray status
python3 -m json.tool /var/lib/v2portal/xray/config.json >/dev/null
/usr/local/bin/xray run -test -c /var/lib/v2portal/xray/config.json
```

If the panel is unreachable, check the configured bind/port and Nginx first:

```bash
ss -ltnp | grep -E '(:9091|nginx)'
nginx -t
curl -i http://127.0.0.1:9091/api/health
curl -i http://127.0.0.1:9091/api/health/readiness
```

`/api/health` is liveness/local inspection. `/api/health/readiness` additionally
requires a readable generated config with an `inbounds` array. Neither endpoint
opens an Xray connection or performs a WireGuard handshake.

For Xray, distinguish these states:

1. **Config invalid:** `xray run -test` fails; do not replace a known-good config.
2. **Config valid, unit inactive:** inspect `journalctl` and the fixed helper.
3. **Unit active, client cannot connect:** check public host/port, firewall,
   inbound credentials, transport/security and the real client.
4. **Client connects but no traffic:** test routing/DNS and the destination;
   panel health cannot diagnose that network path.

For WireGuard, configuration generation is separate from kernel state:

```bash
wg show
sudo /usr/local/sbin/v2portal-wireguard status SERVER_ID
```

A peer `.conf` download proves that a file was generated, not that a handshake
happened. Verify the UDP port, public Endpoint, AllowedIPs and a real client.

For TLS/ACME, inspect the certificate and renewal state rather than inferring it
from a panel action:

```bash
certbot certificates
systemctl list-timers --all | grep certbot
```

No live ACME issuance was performed by the automated tests.

## Health and diagnostics API

```bash
curl -fsS https://panel.example.com/api/health
curl -fsS https://panel.example.com/api/health/readiness
curl -fsS -H 'Authorization: Bearer READ_TOKEN' \
  https://panel.example.com/api/admin/diagnostics
curl -fsS -H 'Authorization: Bearer READ_TOKEN' \
  https://panel.example.com/api/admin/xray/validate
```

The diagnostics response explicitly reports `live_server_connectivity:
not_tested` unless a separate live check is implemented. Administrative
responses redact inbound UUIDs, passwords, nested settings, webhook secrets,
payment references and administrator notes where appropriate.

## Webhook operations

Configure an HTTPS destination at `/capabilities` or with the authenticated
`/api/admin/settings` endpoint. A secret of at least 32 characters is required;
blank secret fields preserve the existing value. URLs with userinfo, query
parameters or fragments are rejected so credentials cannot be accidentally
returned by settings APIs.

Outbound requests use:

```text
Content-Type: application/json
X-V2Portal-Event: order.created
X-V2Portal-Event-ID: random-event-id
X-V2Portal-Timestamp: ISO-8601-UTC
X-V2Portal-Signature: hex-HMAC-SHA256
```

The signature input is `timestamp + "." + raw_request_body`, encoded as UTF-8,
using the configured secret. Receivers must compare signatures with a constant
time operation and enforce their own timestamp/event-ID checks.

The panel receiver is `POST /api/webhooks/<provider>`. It requires the same
signed headers, rejects stale timestamps and duplicate event IDs, and applies a
per-provider/IP rate limit. It records an event; it does not execute arbitrary
commands. `webhook_replays` preserves event IDs for the replay window even when
audit retention removes old rows.

## Performance and migration notes

- SQLite uses WAL, busy timeout and separate index creation after migrations.
- Schema version is 4. Tracking backfill uses set-based SQL rather than a
  per-order startup loop.
- Admin list endpoints are bounded with `page` and `per_page` (maximum 100).
- CSV import is limited to 500 rows and defaults to dry-run.
- Webhook event retention has both day and count limits; replay guards expire
  independently.
- The QR renderer is local (`qrcode` SVG); no external image service receives
  subscription tokens.

## Branch installation and upgrade

For this review branch:

```bash
curl -fsSL https://raw.githubusercontent.com/amirnamdar1389/-v2ray-/refs/heads/arena/979903bc-v2ray/install.sh \
  | sudo env V2PORTAL_REF=arena/979903bc-v2ray bash
```

Upgrade while preserving the existing data directory:

```bash
curl -fsSL https://raw.githubusercontent.com/amirnamdar1389/-v2ray-/refs/heads/arena/979903bc-v2ray/install.sh \
  | sudo env V2PORTAL_REF=arena/979903bc-v2ray bash -s -- --upgrade
```

Back up `/var/lib/v2portal/v2portal.sqlite3` before an upgrade. The installer
installs the new Xray helper and sudoers rule; if services are managed manually,
run `systemctl daemon-reload` and restart the panel/Xray units as root.

## Explicitly not validated here

No live Xray client connection, WireGuard kernel interface/handshake, Nginx
production proxy, Certbot/ACME issuance, automatic bank payment confirmation,
third-party tunnel provider or self-updating behavior was validated in this
sandbox. Those require the target server and real credentials/clients.
