from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

_IMPORT_TMP = tempfile.mkdtemp(prefix="v2portal-capabilities-import-")
os.environ["V2PORTAL_DATA_DIR"] = _IMPORT_TMP
os.environ["V2PORTAL_ADMIN_PASSWORD"] = "test-password"
os.environ["V2PORTAL_RELOAD_XRAY"] = "0"
os.environ["V2PORTAL_XRAY_BINARY"] = "/nonexistent"

from v2portal import db  # noqa: E402
from v2portal.services import (  # noqa: E402
    create_inbound,
    create_order,
    create_user,
    set_order_payment,
)
from v2portal.web import create_app  # noqa: E402


class CapabilitiesTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2portal-capabilities-"))
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-secret-key-test-secret-key-test-secret-key",
            "DATA_DIR": str(self.tmp),
            "DATABASE": str(self.tmp / "test.sqlite3"),
            "XRAY_CONFIG": str(self.tmp / "xray" / "config.json"),
            "XRAY_BINARY": "/nonexistent",
            "RELOAD_XRAY": False,
            "WIREGUARD_VALIDATE": False,
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD": "test-password",
            "PUBLIC_HOST": "panel.test",
            "PANEL_PORT": 9091,
            "TELEGRAM_TOKEN": "",
            "TELEGRAM_ADMIN_IDS": set(),
        })
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _token(self, scope="read"):
        raw = "v2p_test_" + secrets.token_urlsafe(24)
        with self.app.app_context():
            db.get_db().execute(
                "INSERT INTO api_tokens(name, token_hash, scope, created_at) VALUES (?, ?, ?, ?)",
                (scope + secrets.token_hex(3), db.hash_api_token(raw), scope, "2026-01-01T00:00:00+00:00"),
            )
        return {"Authorization": "Bearer " + raw}

    def _english(self):
        with self.client.session_transaction() as session:
            session["lang"] = "en"

    def _login(self):
        response = self.client.get("/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()
        response = self.client.post("/login", data={"username": "admin", "password": "test-password", "csrf_token": token})
        self.assertEqual(response.status_code, 302)

    def _user(self, username="alice", **kwargs):
        with self.app.app_context():
            return create_user(username, status="active", **kwargs)

    def test_health_diagnostics_validation_and_inbound_redaction(self):
        with self.app.app_context():
            inbound_id = create_inbound(
                "private-inbound", "vless", network="tcp", inbound_uuid="secret-uuid",
                settings={"privateKey": "secret-private"},
            )
        read = self._token("read")
        admin = self._token("admin")
        response = self.client.get("/api/admin/inbounds", headers=read)
        self.assertEqual(response.status_code, 200)
        payload = response.get_data(as_text=True)
        self.assertNotIn("secret-uuid", payload)
        self.assertNotIn("secret-private", payload)
        self.assertNotIn("settings_json", response.json["inbounds"][0])
        self.assertTrue(response.json["inbounds"][0]["settings_configured"])
        self.assertEqual(self.client.get("/api/health", headers=read).status_code, 200)
        readiness = self.client.get("/api/health/readiness")
        self.assertIn(readiness.status_code, {200, 503})
        self.assertEqual(readiness.json["live_server_connectivity"], "not_tested")
        diagnostics = self.client.get("/api/admin/diagnostics", headers=read)
        self.assertEqual(diagnostics.status_code, 200)
        self.assertIn("xray", diagnostics.json["diagnostics"])
        validated = self.client.get("/api/admin/xray/validate", headers=read)
        self.assertEqual(validated.status_code, 200, validated.data)
        rebuilt = self.client.post("/api/admin/xray/rebuild", headers=admin)
        self.assertEqual(rebuilt.status_code, 201, rebuilt.data)
        self.assertEqual(rebuilt.json["xray"]["live_connectivity"], "not_tested")
        self.assertEqual(self.client.post("/api/admin/xray/rebuild", headers=read).status_code, 403)

    def test_group_crud_bulk_membership_and_paginated_filter(self):
        write = self._token("write")
        read = self._token("read")
        with self.app.app_context():
            ids = [self._user(f"user-{index}") for index in range(3)]
        created = self.client.post("/api/admin/groups", json={"name": "staff", "name_en": "Staff"}, headers=write)
        self.assertEqual(created.status_code, 201, created.data)
        group_id = created.json["group"]["id"]
        updated = self.client.patch(f"/api/admin/groups/{group_id}", json={"name": "staff-ops", "name_en": "Operations"}, headers=write)
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json["group"]["name"], "staff-ops")
        assigned = self.client.put(f"/api/admin/users/{ids[0]}/groups", json={"group_ids": [group_id]}, headers=write)
        self.assertEqual(assigned.status_code, 200, assigned.data)
        bulk = self.client.post("/api/admin/users/bulk/group", json={"group_id": group_id, "user_ids": ids[1:], "action": "add"}, headers=write)
        self.assertEqual(bulk.status_code, 200)
        filtered = self.client.get(f"/api/admin/users?group_id={group_id}&per_page=1&page=2", headers=read)
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.json["total"], 3)
        self.assertEqual(filtered.json["count"], 1)
        self.assertEqual(filtered.json["page"], 2)
        removed = self.client.post("/api/admin/users/bulk/group", json={"group_id": group_id, "user_ids": [ids[1]], "action": "remove"}, headers=write)
        self.assertEqual(removed.status_code, 200)
        self.assertEqual(self.client.delete(f"/api/admin/groups/{group_id}", headers=write).status_code, 200)
        self.assertEqual(self.client.get("/api/admin/orders?per_page=1", headers=read).json["per_page"], 1)

    def test_usage_ledger_quota_enforcement_and_subscription_event_log(self):
        write = self._token("write")
        read = self._token("read")
        user_id = self._user("quota-user", data_limit_gb=0.01)
        with self.app.app_context():
            from v2portal.wireguard import create_server

            create_server("wg-quota", address="10.66.1.1/24", endpoint="vpn.test")
            peer_id = db.get_db().execute("SELECT id FROM wireguard_peers WHERE user_id = ?", (user_id,)).fetchone()[0]
        first = self.client.post(f"/api/admin/users/{user_id}/usage", json={"amount_gb": 0.006, "reason": "first"}, headers=write)
        self.assertEqual(first.status_code, 201, first.data)
        second = self.client.post(f"/api/admin/users/{user_id}/usage", json={"amount_gb": 0.005}, headers=write)
        self.assertEqual(second.status_code, 201, second.data)
        self.assertFalse(second.json["usage"]["unlimited"])
        self.assertEqual(second.json["usage"]["remaining_gb"], 0)
        with self.app.app_context():
            user = db.get_db().execute("SELECT status FROM users WHERE id = ?", (user_id,)).fetchone()
            self.assertEqual(user["status"], "expired")
            self.assertEqual(db.get_db().execute("SELECT enabled FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()[0], 0)
            self.assertEqual(db.get_db().execute("SELECT COUNT(*) FROM usage_events WHERE user_id = ?", (user_id,)).fetchone()[0], 2)
            db.get_db().execute(
                "INSERT INTO subscription_events(user_id, event, created_at) VALUES (?, 'view', ?)",
                (user_id, "2026-01-01T00:00:00+00:00"),
            )
        # Lowering a quota cannot reactivate an account that has already used
        # it, and the bulk enable action cannot bypass that rule either.
        limited = self.client.patch(
            f"/api/admin/users/{user_id}",
            json={"status": "active", "data_limit_gb": 0.01},
            headers=write,
        )
        self.assertEqual(limited.status_code, 200, limited.data)
        self.assertEqual(limited.json["user"]["status"], "expired")
        enabled = self.client.post(
            "/api/admin/users/bulk", json={"action": "enable", "user_ids": [user_id]}, headers=write
        )
        self.assertEqual(enabled.status_code, 200, enabled.data)
        with self.app.app_context():
            self.assertEqual(db.get_db().execute(
                "SELECT status FROM users WHERE id = ?", (user_id,)
            ).fetchone()["status"], "expired")
        unlimited = self.client.patch(
            f"/api/admin/users/{user_id}",
            json={"status": "active", "data_limit_gb": 0},
            headers=write,
        )
        self.assertEqual(unlimited.status_code, 200, unlimited.data)
        self.assertEqual(unlimited.json["user"]["status"], "active")
        events = self.client.get(f"/api/admin/users/{user_id}/subscription-events", headers=read)
        self.assertEqual(events.status_code, 200)
        self.assertEqual(events.json["count"], 1)
        summary = self.client.get(f"/api/admin/users/{user_id}/usage", headers=read)
        self.assertEqual(len(summary.json["usage"]["events"]), 2)

    def test_status_updates_synchronize_wireguard_access(self):
        write = self._token("write")
        user_id = self._user("wg-status")
        with self.app.app_context():
            from v2portal.wireguard import create_server

            server_id = create_server("wg-status-server", address="10.66.2.1/24", endpoint="vpn.test")
            peer = db.get_db().execute("SELECT id, public_key FROM wireguard_peers WHERE user_id = ?", (user_id,)).fetchone()
            peer_id = peer["id"]
            peer_public_key = peer["public_key"]
        response = self.client.patch(f"/api/admin/users/{user_id}", json={"status": "disabled"}, headers=write)
        self.assertEqual(response.status_code, 200, response.data)
        with self.app.app_context():
            self.assertEqual(db.get_db().execute("SELECT enabled FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()[0], 0)
        response = self.client.post("/api/admin/users/bulk", json={"action": "enable", "user_ids": [user_id]}, headers=write)
        self.assertEqual(response.status_code, 200, response.data)
        with self.app.app_context():
            self.assertEqual(db.get_db().execute("SELECT enabled FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()[0], 1)
        deleted = self.client.delete(f"/api/admin/users/{user_id}", headers=write)
        self.assertEqual(deleted.status_code, 200, deleted.data)
        with self.app.app_context():
            from v2portal.wireguard import server_config

            self.assertIsNone(db.get_db().execute("SELECT 1 FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone())
            self.assertNotIn(peer_public_key, server_config(server_id))

    def test_bulk_delete_refreshes_wireguard_configs(self):
        write = self._token("write")
        first_id = self._user("wg-bulk-one")
        second_id = self._user("wg-bulk-two")
        with self.app.app_context():
            from v2portal.wireguard import create_server, server_config

            server_id = create_server("wg-bulk-server", address="10.66.3.1/24", endpoint="vpn.test")
            peers = db.get_db().execute(
                "SELECT public_key FROM wireguard_peers WHERE user_id IN (?, ?)", (first_id, second_id)
            ).fetchall()
            public_keys = [row["public_key"] for row in peers]
            self.assertEqual(len(public_keys), 2)
        deleted = self.client.post(
            "/api/admin/users/bulk",
            json={"action": "delete", "user_ids": [first_id, second_id]},
            headers=write,
        )
        self.assertEqual(deleted.status_code, 200, deleted.data)
        with self.app.app_context():
            config = server_config(server_id)
            for public_key in public_keys:
                self.assertNotIn(public_key, config)
            self.assertIsNone(db.get_db().execute(
                "SELECT 1 FROM wireguard_peers WHERE user_id IN (?, ?)", (first_id, second_id)
            ).fetchone())

    def test_subscription_landing_qr_download_json_and_wireguard_list(self):
        self._english()
        with self.app.app_context():
            create_inbound("VLESS", "vless", network="tcp")
            user_id = self._user("subscriber")
            from v2portal.wireguard import create_server

            create_server("wg-subscriber", address="10.66.0.1/24", endpoint="vpn.test")
            token = db.get_db().execute("SELECT subscription_token FROM users WHERE id = ?", (user_id,)).fetchone()[0]
            peer = db.get_db().execute("SELECT id FROM wireguard_peers WHERE user_id = ?", (user_id,)).fetchone()
        view = self.client.get(f"/s/{token}/view")
        self.assertEqual(view.status_code, 200, view.data)
        self.assertIn(b"Download Base64", view.data)
        self.assertIn(b"wg-subscriber", view.data)
        peer_config = self.client.get(f"/s/{token}/wireguard/{peer['id']}")
        self.assertEqual(peer_config.status_code, 200)
        self.assertIn(b"PrivateKey", peer_config.data)
        qr = self.client.get(f"/s/{token}/qr.svg")
        self.assertEqual(qr.status_code, 200)
        self.assertIn(b"<svg", qr.data)
        download = self.client.get(f"/s/{token}/download")
        self.assertEqual(download.status_code, 200)
        self.assertIn("attachment", download.headers["Content-Disposition"])
        self.assertIn(b"vless://", base64.b64decode(download.data))
        payload = self.client.get(f"/api/subscription/{token}").json
        self.assertIn("usage", payload)
        self.assertNotIn("events", payload["usage"])
        self.assertIn("groups", payload)
        self.assertIn("qr_url", payload)
        self.assertEqual(payload["wireguard"][0]["peer_id"], peer["id"])
        self.assertIn("PrivateKey", payload["wireguard"][0]["config"])
        with self.app.app_context():
            events = db.get_db().execute("SELECT event FROM subscription_events WHERE user_id = ?", (user_id,)).fetchall()
            self.assertTrue({"view", "qr", "download", "json"} <= {row[0] for row in events})

    def test_order_tracking_history_and_public_secret_redaction(self):
        with self.app.app_context():
            order_id = create_order(1, "tracked-user", "Tracked", payment_method="card_to_card")
            set_order_payment(order_id, "verify", "bank-secret-reference")
            tracking = db.get_db().execute("SELECT token FROM order_tracking WHERE order_id = ?", (order_id,)).fetchone()[0]
            db.get_db().execute("UPDATE orders SET admin_note = 'private-admin-note' WHERE id = ?", (order_id,))
        public = self.client.get(f"/api/track/{tracking}")
        self.assertEqual(public.status_code, 200)
        text = public.get_data(as_text=True)
        self.assertNotIn("bank-secret-reference", text)
        self.assertNotIn("private-admin-note", text)
        self.assertEqual(public.json["order"]["payment_status"], "verified")
        self.assertGreaterEqual(len(public.json["history"]), 2)
        html = self.client.get(f"/track/{tracking}")
        self.assertEqual(html.status_code, 200)
        self.assertNotIn(b"private-admin-note", html.data)
        read = self._token("read")
        listed = self.client.get("/api/admin/orders", headers=read)
        self.assertEqual(listed.status_code, 200)
        self.assertNotIn("bank-secret-reference", listed.get_data(as_text=True))
        self.assertNotIn("private-admin-note", listed.get_data(as_text=True))
        admin = self.client.get(f"/api/admin/orders/{order_id}/tracking", headers=read)
        self.assertEqual(admin.status_code, 200)
        self.assertIn("tracking_url", admin.json)
        self.assertNotIn("private-admin-note", admin.get_data(as_text=True))

    def test_filtered_csv_export_and_dry_run_then_commit_import(self):
        write = self._token("write")
        read = self._token("read")
        self._user("csv-existing")
        exported = self.client.get("/api/admin/users/export?status=active", headers=read)
        self.assertEqual(exported.status_code, 200)
        self.assertIn("text/csv", exported.content_type)
        self.assertNotIn("subscription_token", exported.get_data(as_text=True))
        from v2portal.capabilities import csv_cell

        self.assertEqual(csv_cell(" \t=1+1"), "' \t=1+1")
        content = "username,display_name,status,language\ncsv-new,New User,active,en\n"
        dry = self.client.post("/api/admin/users/import", json={"csv": content, "commit": False}, headers=write)
        self.assertEqual(dry.status_code, 200, dry.data)
        self.assertTrue(dry.json["result"]["dry_run"])
        with self.app.app_context():
            self.assertIsNone(db.get_db().execute("SELECT 1 FROM users WHERE username = 'csv-new'").fetchone())
        committed = self.client.post("/api/admin/users/import", json={"csv": content, "commit": True}, headers=write)
        self.assertEqual(committed.status_code, 200, committed.data)
        self.assertEqual(committed.json["result"]["created"], 1)
        with self.app.app_context():
            self.assertIsNotNone(db.get_db().execute("SELECT 1 FROM users WHERE username = 'csv-new'").fetchone())
        quota_import = self.client.post(
            "/api/admin/users/import",
            json={"csv": "username,status,data_limit_gb,data_used_gb\ncsv-quota,active,1,1\n", "commit": True},
            headers=write,
        )
        self.assertEqual(quota_import.status_code, 200, quota_import.data)
        with self.app.app_context():
            self.assertEqual(db.get_db().execute(
                "SELECT status FROM users WHERE username = 'csv-quota'"
            ).fetchone()["status"], "expired")
        invalid = self.client.post("/api/admin/users/import", json={"csv": "username,status\nbad name,active\n", "commit": True}, headers=write)
        self.assertEqual(invalid.status_code, 400)
        rollback = self.client.post(
            "/api/admin/users/import",
            json={"csv": "username,telegram_id\ncsv-good,555001\ncsv-bad,555001\n", "commit": True},
            headers=write,
        )
        self.assertEqual(rollback.status_code, 400)
        with self.app.app_context():
            self.assertIsNone(db.get_db().execute("SELECT 1 FROM users WHERE username IN ('csv-good', 'csv-bad')").fetchone())

    def test_webhook_settings_are_write_only_and_receiver_has_replay_protection(self):
        write = self._token("write")
        with self.app.app_context():
            db.set_setting("payment_instructions", "card-secret-not-for-api")
        secret = "webhook-test-secret-1234567890-1234567890"
        configured = self.client.post("/api/admin/settings", json={
            "webhook_enabled": True,
            "webhook_url": "https://receiver.example/hook",
            "webhook_events": ["order.created", "order.approved"],
            "webhook_secret": secret,
            "webhook_ttl_seconds": 300,
        }, headers=write)
        self.assertEqual(configured.status_code, 200, configured.data)
        self.assertNotIn(secret, configured.get_data(as_text=True))
        self.assertNotIn("card-secret-not-for-api", configured.get_data(as_text=True))
        self.assertTrue(configured.json["settings"]["webhooks"]["secret_configured"])
        self.assertNotIn("webhook_secret", configured.json["settings"]["webhooks"])
        fetched = self.client.get("/api/admin/settings", headers=write)
        self.assertEqual(fetched.status_code, 200)
        self.assertNotIn(secret, fetched.get_data(as_text=True))
        self.assertNotIn("webhook_secret", fetched.json["settings"]["webhooks"])
        body = b'{"event":"test"}'
        timestamp = datetime.now(timezone.utc).isoformat()
        signature = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-V2Portal-Event": "test.event",
            "X-V2Portal-Event-ID": "event-123456",
            "X-V2Portal-Timestamp": timestamp,
            "X-V2Portal-Signature": signature,
        }
        received = self.client.post("/api/webhooks/v2portal", data=body, headers=headers)
        self.assertEqual(received.status_code, 202, received.data)
        self.assertNotIn(body.decode(), received.get_data(as_text=True))
        replay = self.client.post("/api/webhooks/v2portal", data=body, headers=headers)
        self.assertEqual(replay.status_code, 409)
        bad = dict(headers, **{"X-V2Portal-Event-ID": "event-654321", "X-V2Portal-Signature": "0" * 64})
        self.assertEqual(self.client.post("/api/webhooks/v2portal", data=body, headers=bad).status_code, 401)
        stale = dict(headers, **{"X-V2Portal-Event-ID": "event-stale-1", "X-V2Portal-Timestamp": "2000-01-01T00:00:00+00:00"})
        stale["X-V2Portal-Signature"] = hmac.new(secret.encode(), stale["X-V2Portal-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertEqual(self.client.post("/api/webhooks/v2portal", data=body, headers=stale).status_code, 408)
        events = self.client.get("/api/admin/webhooks/events", headers=write)
        self.assertEqual(events.status_code, 200)
        self.assertNotIn(secret, events.get_data(as_text=True))
        self.assertEqual(self.client.post("/api/admin/webhooks/prune", headers=write).status_code, 200)
        # Pruning audit data must not erase the active replay guard.
        self.assertEqual(self.client.post("/api/webhooks/v2portal", data=body, headers=headers).status_code, 409)

    def test_outbound_webhook_signature_delivery_and_retention(self):
        write = self._token("write")
        secret = "outbound-test-secret-1234567890-1234567890"
        response = self.client.post("/api/admin/settings", json={
            "webhook_enabled": True,
            "webhook_url": "https://receiver.example/hook",
            "webhook_events": ["order.created"],
            "webhook_secret": secret,
        }, headers=write)
        self.assertEqual(response.status_code, 200, response.data)
        captured = {}

        class FakeResponse:
            status = 204
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False

        def fake_urlopen(req, timeout):
            captured["request"] = req
            captured["timeout"] = timeout
            return FakeResponse()

        with patch("v2portal.webhooks.urlopen", fake_urlopen):
            with self.app.app_context():
                order_id = create_order(1, "webhook-user")
        self.assertIsNotNone(order_id)
        req = captured["request"]
        headers = {key.lower(): value for key, value in req.header_items()}
        self.assertEqual(headers["x-v2portal-event"], "order.created")
        expected = hmac.new(secret.encode(), headers["x-v2portal-timestamp"].encode() + b"." + req.data, hashlib.sha256).hexdigest()
        self.assertEqual(headers["x-v2portal-signature"], expected)
        events = self.client.get("/api/admin/webhooks/events", headers=write).json["events"]
        self.assertEqual(events[0]["status"], "delivered")
        self.assertEqual(events[0]["response_status"], 204)
        self.assertNotIn(secret, str(events))
        pruned = self.client.post("/api/admin/webhooks/prune", headers=write)
        self.assertEqual(pruned.status_code, 200)

    def test_settings_api_validates_public_urls(self):
        write = self._token("write")
        with self.app.app_context():
            db.set_setting("company_name", "original")
        for payload in (
            {"company_name": "changed", "subscription_domain": "bad..example"},
            {"support_url": "javascript:alert(1)"},
        ):
            response = self.client.post("/api/admin/settings", json=payload, headers=write)
            self.assertEqual(response.status_code, 400, response.data)
            with self.app.app_context():
                self.assertEqual(db.setting("company_name"), "original")
        response = self.client.post(
            "/api/admin/settings",
            json={"subscription_domain": "subscriptions.test", "support_url": "https://support.test/help"},
            headers=write,
        )
        self.assertEqual(response.status_code, 200, response.data)
        with self.app.app_context():
            self.assertEqual(db.setting("subscription_domain"), "subscriptions.test")
            self.assertEqual(db.setting("support_url"), "https://support.test/help")

    def test_capabilities_page_and_public_purchase_tracking_link(self):
        self._login()
        self._english()
        page = self.client.get("/capabilities")
        self.assertEqual(page.status_code, 200, page.data)
        self.assertIn(b"Signed webhooks", page.data)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', self.client.get("/buy").data).group(1).decode()
        purchased = self.client.post("/buy", data={"csrf_token": token, "plan_id": "1", "username": "tracking-buyer"})
        self.assertEqual(purchased.status_code, 201, purchased.data)
        self.assertIn(b"Track this order", purchased.data)


def tearDownModule():
    shutil.rmtree(_IMPORT_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
