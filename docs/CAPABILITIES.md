# V2PORTAL — 30 specialized capabilities

This is an implementation checklist, not a list of menu labels. Each item has a
service/route and an automated local test or smoke check in
`tests/test_capabilities.py` (with existing protocol/helper tests where
applicable). “Local” means configuration generation, database behavior, HTTP
routing, signatures and fakes. It does **not** mean a live Xray connection,
WireGuard handshake, ACME issuance or production payment confirmation was
performed in the development sandbox.

| # | Capability | Concrete implementation | Local verification / remaining live check |
| --- | --- | --- | --- |
| 1 | Component-aware health | `GET /api/health` reports database, generated config, binary and optional tools separately. | `test_health_diagnostics_validation_and_inbound_redaction`; live process check on target. |
| 2 | Readiness gate | `GET /api/health/readiness` returns 200 only when panel DB and generated config are ready, otherwise 503. | Same test; readiness is not a tunnel handshake. |
| 3 | Administrative diagnostics bundle | `GET /api/admin/diagnostics` combines health, Xray validation and non-secret telemetry. | Same test; no live connectivity claim. |
| 4 | Generated Xray validation | `GET /api/admin/xray/validate` builds config without replacing it and optionally runs `xray run -test`. | Protocol tests plus capability test; target Xray binary test required for live validation. |
| 5 | Atomic Xray rebuild and fixed-helper reload | `POST /api/admin/xray/rebuild` (admin) writes atomically and uses `v2portal-xray` instead of unprivileged `systemctl`. | Fake-helper reload test; actual root helper/systemd test required on target. |
| 6 | Inbound secret redaction | Inbound list/create/update responses omit `uuid`, `password` and `settings_json`; only a configured flag remains. | Redaction assertions in capability test. |
| 7 | Paginated users | `GET /api/admin/users?page=1&per_page=100` returns total/page/pages and bounded rows. | Pagination assertions. |
| 8 | Paginated orders | `GET /api/admin/orders?page=1&per_page=100`; sensitive payment reference/admin note are redacted. | Pagination and redaction tests. |
| 9 | Paginated inbounds | `GET /api/admin/inbounds?page=1&per_page=100`. | Pagination/smoke test. |
| 10 | Group, status and text filtering | User list supports `group_id`, `status`, `q`; export supports status/group filters. | Group-filter and CSV tests. |
| 11 | User group CRUD | `GET/POST /api/admin/groups`, `PATCH/PUT/DELETE /api/admin/groups/<id>`. | Create/read/update/delete test. |
| 12 | Group membership management | Per-user `PUT /api/admin/users/<id>/groups` and bounded bulk add/remove at `/api/admin/users/bulk/group`. | Assignment, bulk add/remove tests. |
| 13 | Usage ledger | `POST /api/admin/users/<id>/usage` appends an immutable usage event with amount/reason/actor. | Two-event ledger assertion. |
| 14 | Usage summary and remaining quota | `GET /api/admin/users/<id>/usage` returns used/limit/remaining/percent and recent events. | Summary assertions. |
| 15 | Subscription access event log | View/JSON/download/QR/WireGuard events are recorded and readable at `/api/admin/users/<id>/subscription-events`. | Event-set assertion. |
| 16 | HTML subscription landing | `GET /s/<token>/view` provides a responsive black/white page without changing raw `/s/<token>`. | Landing smoke test in English and existing raw endpoint tests. |
| 17 | Copyable client links and instructions | Landing page includes copy buttons, client guidance, support link and private-link warning. | Rendered-page assertion; browser clipboard behavior needs a browser check. |
| 18 | Enhanced JSON subscription | `/api/subscription/<token>` includes links, groups, usage, WireGuard configs and view/QR URLs. | JSON assertions. |
| 19 | Base64 attachment download | `GET /s/<token>/download` returns a named text attachment; original raw endpoint remains compatible. | Base64 decode and Content-Disposition assertions. |
| 20 | Local SVG QR code | `GET /s/<token>/qr.svg` generates a QR for the private subscription URL with `qrcode`, without a third-party renderer. | SVG response assertion; client scanning requires a real client. |
| 21 | WireGuard peer selector/downloads | Landing JSON/HTML lists only the user’s enabled peers and links to the existing protected `.conf` download. | Real key/config generation in temporary DB; kernel handshake not tested. |
| 22 | Private order tracking | `/track/<token>` and `/api/track/<token>` use a high-entropy per-order token. | Public HTML/JSON smoke and token lookup test. |
| 23 | Order status history | SQLite triggers record create/status/payment transitions; public history omits admin notes and bank references. | History count/redaction test. |
| 24 | Filtered, formula-safe CSV export | `GET /api/admin/users/export?status=&group_id=` exports bounded rows without subscription tokens and escapes spreadsheet formulas. | Export assertions. |
| 25 | CSV dry-run and committed import | `POST /api/admin/users/import` validates up to 500 rows; `commit:false` changes nothing, `commit:true` creates/updates after validation. | Dry-run, commit and invalid-row tests. |
| 26 | Write-only webhook settings | `/api/admin/settings` and `/capabilities` configure URL/events/TTL/retention; API returns `secret_configured`, never the secret. | Settings redaction test; HTTPS URL query/fragment secrets are rejected. |
| 27 | Signed outbound order webhooks | Order create/approve/reject/payment events use HMAC-SHA256, timestamp, event ID and delivery audit. | Mock `urlopen` verifies signature/body/status; real receiver delivery requires target testing. |
| 28 | Signed inbound receiver with replay protection | `POST /api/webhooks/<provider>` verifies HMAC, timestamp TTL, event ID, rate limit and a separate replay table. | Valid/401/408/409 tests, including replay after audit pruning. |
| 29 | Webhook audit and retention | `/api/admin/webhooks/events` exposes metadata only; `/api/admin/webhooks/prune` applies count/day retention without deleting active replay guards. | Delivery audit and prune/replay tests. |
| 30 | Quota enforcement | Usage recording can expire an active user when a positive `data_limit_gb` is reached; zero means unlimited. Editing, bulk enable/renew and CSV import cannot bypass an already-used quota. | Quota transition, edit/bulk-enable and CSV assertions. |

## Data and security boundaries

- New tables: `user_groups`, `user_group_members`, `usage_events`,
  `subscription_events`, `order_tracking`, `order_tracking_events`,
  `webhook_events`, and `webhook_replays`.
- Schema `PRAGMA user_version` is **4**. Initialization remains idempotent and
  backfills tracking rows with set-based SQL.
- Subscription tokens and tracking tokens are secrets. Public tracking responses
  contain status/history only, not payment references or administrator notes.
- Webhook secrets are write-only in settings responses. The database remains a
  root-only file; use HTTPS and rotate the secret if it is exposed.
- Outbound webhook payloads contain order metadata only. The inbound receiver
  records an authenticated event but does not execute arbitrary commands.

## Validation boundary

The automated suite proves local generation and HTTP behavior. Before calling a
server “working”, an operator must additionally verify the target’s Xray process
and a real client connection, WireGuard interface/handshake, firewall/UDP path,
and (when enabled) certificate issuance/renewal. See [OPERATIONS.md](OPERATIONS.md).
