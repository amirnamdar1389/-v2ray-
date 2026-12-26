from __future__ import annotations

import re
import secrets
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

# Importing v2portal.web creates its module-level application.  Keep that
# side effect outside the repository and outside each test's database.
_IMPORT_TMP = tempfile.mkdtemp(prefix="v2portal-admin-import-")
import os

os.environ["V2PORTAL_DATA_DIR"] = _IMPORT_TMP
os.environ["V2PORTAL_ADMIN_PASSWORD"] = "test-password"
os.environ["V2PORTAL_RELOAD_XRAY"] = "0"
os.environ["V2PORTAL_XRAY_BINARY"] = "/nonexistent"

from werkzeug.exceptions import NotFound  # noqa: E402

from v2portal import auth, db  # noqa: E402
from v2portal.backups import backup_path, create_backup, list_backups  # noqa: E402
from v2portal.operations import bulk_user_action  # noqa: E402
from v2portal.services import (  # noqa: E402
    create_inbound,
    create_order,
    create_user,
    reject_order,
)
from v2portal.web import create_app  # noqa: E402


class AdminAPITestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2portal-admin-test-"))
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-test-secret-key-test-secret-key",
                "DATA_DIR": str(self.tmp),
                "DATABASE": str(self.tmp / "test.sqlite3"),
                "XRAY_CONFIG": str(self.tmp / "xray" / "config.json"),
                "XRAY_BINARY": "/nonexistent",
                "RELOAD_XRAY": False,
                "ADMIN_USERNAME": "admin",
                "ADMIN_PASSWORD": "test-password",
                "PUBLIC_HOST": "panel.test",
                "PANEL_PORT": 9091,
                "TELEGRAM_TOKEN": "",
                "TELEGRAM_ADMIN_IDS": set(),
            }
        )
        self.client = self.app.test_client()
        # The limiter is intentionally process-wide; each test gets a fresh
        # login budget rather than depending on discovery order.
        with auth._rate_lock:
            auth._rate_buckets.clear()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _csrf(response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF input not found")
        return match.group(1).decode()

    def _login(self):
        response = self.client.get("/login")
        token = self._csrf(response)
        response = self.client.post(
            "/login",
            data={"username": "admin", "password": "test-password", "csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)

    def _api_token(self, scope="read"):
        raw = "v2p_test_" + secrets.token_urlsafe(24)
        with self.app.app_context():
            db.get_db().execute(
                "INSERT INTO api_tokens(name, token_hash, scope, created_at) VALUES (?, ?, ?, ?)",
                (scope + "-" + secrets.token_hex(4), db.hash_api_token(raw), scope, "2026-01-01T00:00:00+00:00"),
            )
        return raw

    @staticmethod
    def _headers(token):
        return {"Authorization": "Bearer " + token}

    def test_bearer_auth_scopes_revocation_and_csrf_boundary(self):
        self._login()
        read_token = self._api_token("read")
        write_token = self._api_token("write")

        for headers in ({}, {"Authorization": "Bearer not-a-real-token"}):
            response = self.client.post(
                "/api/admin/users", json={"username": "nobody"}, headers=headers
            )
            self.assertEqual(response.status_code, 401)
            self.assertTrue(response.is_json)

        response = self.client.get("/api/admin/stats", headers=self._headers(read_token))
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/api/admin/users",
            json={"username": "read-denied"},
            headers=self._headers(read_token),
        )
        self.assertEqual(response.status_code, 403)

        # No CSRF token is needed for a Bearer-authenticated API write.  A
        # browser session alone is not a substitute for the API token.
        response = self.client.post(
            "/api/admin/users",
            json={"username": "api-created", "plan_id": 1, "language": "en"},
            headers=self._headers(write_token),
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(response.json["user"]["language"], "en")
        response = self.client.post("/api/admin/users", json={"username": "session-only"})
        self.assertEqual(response.status_code, 401)

        response = self.client.post("/users/bulk", data={"action": "disable"})
        self.assertEqual(response.status_code, 400)

        with self.app.app_context():
            db.get_db().execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE token_hash = ?",
                ("2026-01-02T00:00:00+00:00", db.hash_api_token(read_token)),
            )
        response = self.client.get("/api/admin/stats", headers=self._headers(read_token))
        self.assertEqual(response.status_code, 401)

    def test_api_user_payload_marks_expired_active_user(self):
        token = self._api_token("read")
        with self.app.app_context():
            user_id = create_user(
                "already-expired",
                status="active",
                expires_at="2000-01-01T00:00:00+00:00",
            )
        response = self.client.get(f"/api/admin/users/{user_id}", headers=self._headers(token))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["user"]["status"], "expired")

    def test_api_rejects_malformed_json_and_invalid_values(self):
        token = self._api_token("write")
        response = self.client.post(
            "/api/admin/users",
            data="{not-json",
            content_type="application/json",
            headers=self._headers(token),
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.post(
            "/api/admin/users",
            json={"username": "bad-language", "language": "de"},
            headers=self._headers(token),
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.post(
            "/api/admin/users/bulk",
            json={"action": "disable", "user_ids": "not-a-list"},
            headers=self._headers(token),
        )
        self.assertEqual(response.status_code, 400)

    def test_schema_migration_preserves_rows_and_adds_upgrade_columns(self):
        connection = sqlite3.connect(self.tmp / "old.sqlite3")
        connection.executescript(
            """
            CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, created_at TEXT);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, display_name TEXT, status TEXT, plan_id INTEGER, expires_at TEXT, data_limit_gb REAL, data_used_gb REAL, subscription_token TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, plan_id INTEGER, username TEXT, status TEXT, amount REAL, note TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE inbounds (id INTEGER PRIMARY KEY, name TEXT, protocol TEXT, port INTEGER, listen TEXT, network TEXT, security TEXT, tls_domain TEXT, uuid TEXT, password TEXT, cipher TEXT, enabled INTEGER, created_at TEXT);
            INSERT INTO admins VALUES (1, 'admin', 'hash', 'admin', 'then');
            INSERT INTO users VALUES (1, 'alice', 'Alice', 'active', NULL, NULL, 0, 0, 'token', 'then', 'then');
            INSERT INTO orders VALUES (1, 1, NULL, 'alice', 'pending', 0, 'customer note', 'then', 'then');
            INSERT INTO inbounds VALUES (1, 'in', 'vless', 20000, '0.0.0.0', 'tcp', 'none', '', 'uuid', '', 'aes-256-gcm', 1, 'then');
            """
        )
        connection.close()
        self.app.config["DATABASE"] = str(self.tmp / "old.sqlite3")
        with self.app.app_context():
            db.init_db()
        connection = sqlite3.connect(self.tmp / "old.sqlite3")
        columns = {
            table: {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
            for table in ("admins", "users", "orders", "inbounds")
        }
        self.assertIn("session_version", columns["admins"])
        self.assertIn("theme", columns["admins"])
        self.assertTrue({"notes", "tags", "telegram_id", "language"} <= columns["users"])
        self.assertIn("admin_note", columns["orders"])
        self.assertIn("settings_json", columns["inbounds"])
        self.assertEqual(connection.execute("SELECT username FROM users").fetchone()[0], "alice")
        self.assertEqual(connection.execute("SELECT note FROM orders").fetchone()[0], "customer note")
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
        connection.close()

    def test_interrupted_version_three_migration_is_repaired(self):
        connection = sqlite3.connect(self.tmp / "interrupted.sqlite3")
        connection.executescript(
            """
            CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, created_at TEXT);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, display_name TEXT, status TEXT, plan_id INTEGER, expires_at TEXT, data_limit_gb REAL, data_used_gb REAL, subscription_token TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, plan_id INTEGER, username TEXT, status TEXT, amount REAL, note TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE wireguard_servers (id INTEGER PRIMARY KEY, name TEXT, interface TEXT, listen_port INTEGER, address TEXT, private_key TEXT, public_key TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE wireguard_peers (id INTEGER PRIMARY KEY, server_id INTEGER, name TEXT, private_key TEXT, public_key TEXT, created_at TEXT, updated_at TEXT);
            INSERT INTO admins VALUES (1, 'admin', 'hash', 'admin', 'then');
            INSERT INTO users VALUES (1, 'alice', 'Alice', 'active', NULL, NULL, 0, 0, 'token', 'then', 'then');
            INSERT INTO wireguard_servers VALUES (1, 'wg', 'wg0', 32126, '10.66.0.1/24', 'private', 'public', 'then', 'then');
            INSERT INTO wireguard_peers VALUES (1, 1, 'peer', 'private-peer', 'public-peer', 'then', 'then');
            PRAGMA user_version = 3;
            """
        )
        connection.close()
        self.app.config["DATABASE"] = str(self.tmp / "interrupted.sqlite3")
        with self.app.app_context():
            db.init_db()
        connection = sqlite3.connect(self.tmp / "interrupted.sqlite3")
        self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
        peer_columns = {row[1] for row in connection.execute("PRAGMA table_info(wireguard_peers)")}
        self.assertTrue({"address", "user_id", "allowed_ips", "preshared_key"} <= peer_columns)
        self.assertEqual(connection.execute("SELECT name FROM wireguard_peers").fetchone()[0], "peer")
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM settings").fetchone()[0] >= 10, True)
        self.assertEqual(connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='api_tokens'").fetchone()[0], "api_tokens")
        for table in ("user_groups", "usage_events", "order_tracking", "order_tracking_events", "webhook_events", "webhook_replays"):
            self.assertIsNotNone(connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())
        connection.close()

    def test_backup_contains_database_and_rejects_unsafe_paths(self):
        with self.app.app_context():
            create_user("backup-user", status="active")
            first = create_backup()
            second = create_backup()
            self.assertNotEqual(first, second)
            self.assertEqual(len(list_backups()), 2)
            connection = sqlite3.connect(first)
            self.assertEqual(
                connection.execute("SELECT username FROM users WHERE username = 'backup-user'").fetchone()[0],
                "backup-user",
            )
            connection.close()
            self.assertEqual(backup_path(first.name), first)
            with self.assertRaises(NotFound):
                backup_path("../v2portal.sqlite3")
            (Path(self.app.config["DATA_DIR"]) / "backups" / "v2portal-not-a-backup.sqlite3").write_text("x")
            self.assertEqual(len(list_backups()), 2)

    def test_bulk_user_and_order_admin_note_operations(self):
        with self.app.app_context():
            first = create_user("bulk-one", status="active")
            second = create_user("bulk-two", status="active")
            self.assertEqual(bulk_user_action("disable", [first, second]), 2)
            rows = db.get_db().execute("SELECT status FROM users WHERE id IN (?, ?)", (first, second)).fetchall()
            self.assertEqual({row[0] for row in rows}, {"disabled"})
            self.assertEqual(bulk_user_action("renew", [first], days=10), 1)
            user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (first,)).fetchone()
            self.assertEqual(user["status"], "active")
            self.assertIsNotNone(user["expires_at"])
            order_id = create_order(1, "order-user", "Order User", note="customer note")
            reject_order(order_id, "admin rejection")
            order = db.get_db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            self.assertEqual(order["note"], "customer note")
            self.assertEqual(order["admin_note"], "admin rejection")

    def test_new_admin_pages_and_inbound_edit_values_render(self):
        self._login()
        self.client.get("/lang/en?next=/dashboard")
        with self.app.app_context():
            inbound_id = create_inbound("editable inbound", "vless", network="tcp")
            user_id = create_user("page-user", "Page User", plan_id=1, status="active")
            create_order(1, "page-order", "Page Order")
        for path in (
            "/security",
            "/login-logs",
            "/api-tokens",
            "/backups",
            "/users/export",
            "/orders/export",
            "/inbounds/export",
            "/audit/export",
            f"/users/{user_id}",
            f"/inbounds/{inbound_id}/edit",
            "/plans/1/edit",
            "/orders",
        ):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        response = self.client.get(f"/inbounds/{inbound_id}/edit")
        self.assertIn(b"editable inbound", response.data)
        self.assertIn(b"Edit inbound", response.data)


def tearDownModule():
    shutil.rmtree(_IMPORT_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
