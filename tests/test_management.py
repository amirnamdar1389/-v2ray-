from __future__ import annotations

import os
import re
import secrets
import shutil
import tempfile
import unittest
from pathlib import Path

_IMPORT_TMP = tempfile.mkdtemp(prefix="v2portal-management-import-")
os.environ["V2PORTAL_DATA_DIR"] = _IMPORT_TMP
os.environ["V2PORTAL_ADMIN_PASSWORD"] = "test-password"
os.environ["V2PORTAL_RELOAD_XRAY"] = "0"
os.environ["V2PORTAL_XRAY_BINARY"] = "/nonexistent"

from v2portal import db  # noqa: E402
from v2portal.services import (  # noqa: E402
    approve_order,
    create_order,
    create_user,
    set_order_payment,
    set_user_status,
)
from v2portal.wireguard import (  # noqa: E402
    generate_keypair,
    list_peers,
    list_servers,
    peer_config,
    public_from_private,
    server_config,
)
from v2portal.web import create_app  # noqa: E402


class ManagementTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2portal-management-test-"))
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
                "PUBLIC_HOST": "vpn.test",
                "PANEL_PORT": 9091,
                "WIREGUARD_APPLY": False,
                "WIREGUARD_VALIDATE": False,
                "UPDATE_CHECK_ENABLED": False,
                "REPOSITORY_URL": "https://github.com/amirnamdar1389/-v2ray-.git",
                "REPOSITORY_REF": "main",
                "INSTALLED_REVISION": "0" * 40,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _csrf(response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF input not found")
        return match.group(1).decode()

    def _login(self):
        token = self._csrf(self.client.get("/login"))
        response = self.client.post(
            "/login", data={"username": "admin", "password": "test-password", "csrf_token": token}
        )
        self.assertEqual(response.status_code, 302)

    def _token(self, scope="read"):
        raw = "v2p_test_" + secrets.token_urlsafe(24)
        with self.app.app_context():
            db.get_db().execute(
                "INSERT INTO api_tokens(name, token_hash, scope, created_at) VALUES (?, ?, ?, ?)",
                (scope, db.hash_api_token(raw), scope, "2026-01-01T00:00:00+00:00"),
            )
        return raw

    def test_wireguard_keys_server_peer_and_user_subscription(self):
        private, public = generate_keypair()
        self.assertEqual(public_from_private(private), public)
        from v2portal.wireguard import _x25519

        self.assertEqual(
            _x25519(
                bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            ).hex(),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        )
        with self.app.app_context():
            user_id = create_user("wg-user", status="active")
            server_id = 0
            from v2portal.wireguard import create_server

            server_id = create_server(
                "wg-one", listen_port=32123, address="10.66.0.1/24", endpoint="vpn.test"
            )
            peers = list_peers(server_id)
            self.assertEqual(len(peers), 1)
            self.assertEqual(peers[0]["address"], "10.66.0.2/24")
            self.assertIn("ListenPort = 32123", server_config(server_id))
            client = peer_config(server_id, peers[0]["id"])
            self.assertIn("Endpoint = vpn.test:32123", client)
            self.assertIn("PrivateKey = ", client)
            token = db.get_db().execute(
                "SELECT subscription_token FROM users WHERE id = ?", (user_id,)
            ).fetchone()[0]
        response = self.client.get(f"/api/subscription/{token}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json["wireguard"]), 1)
        response = self.client.get(f"/s/{token}/wireguard/{peers[0]['id']}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"[Interface]", response.data)

    def test_wireguard_disabled_user_is_removed_and_reactivated(self):
        with self.app.app_context():
            from v2portal.wireguard import create_server

            user_id = create_user("wg-status", status="active")
            server_id = create_server(
                "wg-status-server", listen_port=32128, address="10.66.5.1/24", endpoint="vpn.test"
            )
            peer = list_peers(server_id)[0]
            self.assertIn(peer["public_key"], server_config(server_id))
            set_user_status(user_id, "disabled")
            self.assertNotIn(peer["public_key"], server_config(server_id))
            peer = list_peers(server_id)[0]
            self.assertEqual(peer["enabled"], 0)
            set_user_status(user_id, "active")
            self.assertIn(peer["public_key"], server_config(server_id))
            self.assertEqual(list_peers(server_id)[0]["enabled"], 1)

    def test_existing_server_provisions_new_users_and_api_hides_private_keys(self):
        with self.app.app_context():
            from v2portal.wireguard import create_server

            server_id = create_server(
                "wg-two", listen_port=32124, address="10.66.1.1/24", endpoint="vpn.test"
            )
            create_user("wg-new", status="active")
            peers = list_peers(server_id)
            self.assertEqual(len(peers), 1)
            peer_id = peers[0]["id"]
        token = self._token("read")
        response = self.client.get(
            "/api/admin/wireguard/servers", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"private_key", response.data)
        response = self.client.get(
            "/api/admin/wireguard/peers", headers={"Authorization": "Bearer " + token}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"private_key", response.data)
        self.assertNotIn(b"preshared_key", response.data)
        response = self.client.get(
            f"/api/admin/wireguard/peers/{peer_id}/config",
            headers={"Authorization": "Bearer " + token},
        )
        self.assertEqual(response.status_code, 403)

    def test_wireguard_web_forms_and_client_download(self):
        self._login()
        response = self.client.get("/wireguard/servers/new")
        token = self._csrf(response)
        response = self.client.post(
            "/wireguard/servers/new",
            data={
                "csrf_token": token,
                "name": "form-wg",
                "listen_port": "32126",
                "address": "10.66.3.1/24",
                "endpoint": "vpn.test",
                "enabled": "1",
            },
        )
        self.assertEqual(response.status_code, 302, response.data)
        with self.app.app_context():
            server = db.get_db().execute("SELECT * FROM wireguard_servers WHERE name = 'form-wg'").fetchone()
            server_id = server["id"]
        response = self.client.get(f"/wireguard/servers/{server_id}/peers/new")
        token = self._csrf(response)
        response = self.client.post(
            f"/wireguard/servers/{server_id}/peers/new",
            data={"csrf_token": token, "name": "standalone", "enabled": "1"},
        )
        self.assertEqual(response.status_code, 302, response.data)
        with self.app.app_context():
            peer_id = db.get_db().execute("SELECT id FROM wireguard_peers WHERE name = 'standalone'").fetchone()[0]
        response = self.client.get(f"/wireguard/peers/{peer_id}/config")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Endpoint = vpn.test:32126", response.data)

    def test_wireguard_json_create_and_privileged_scopes(self):
        write_token = self._token("write")
        read_token = self._token("read")
        response = self.client.post(
            "/api/admin/wireguard/servers",
            json={"name": "api-wg", "listen_port": 32127, "address": "10.66.4.1/24", "endpoint": "vpn.test"},
            headers={"Authorization": "Bearer " + write_token},
        )
        self.assertEqual(response.status_code, 201, response.data)
        server_id = response.json["server"]["id"]
        self.assertNotIn("private_key", response.json["server"])
        response = self.client.post(
            "/api/admin/wireguard/peers",
            json={"server_id": server_id, "name": "api-peer"},
            headers={"Authorization": "Bearer " + write_token},
        )
        self.assertEqual(response.status_code, 201, response.data)
        peer_id = response.json["peer"]["id"]
        self.assertNotIn("private_key", response.json["peer"])
        response = self.client.get(
            f"/api/admin/wireguard/peers/{peer_id}/config",
            headers={"Authorization": "Bearer " + read_token},
        )
        self.assertEqual(response.status_code, 403)
        response = self.client.get(
            f"/api/admin/wireguard/peers/{peer_id}/config",
            headers={"Authorization": "Bearer " + write_token},
        )
        self.assertEqual(response.status_code, 403)
        admin_token = self._token("admin")
        response = self.client.get(
            f"/api/admin/wireguard/peers/{peer_id}/config",
            headers={"Authorization": "Bearer " + admin_token},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("[Interface]", response.json["config"])
        response = self.client.post(
            f"/api/admin/wireguard/servers/{server_id}/apply",
            headers={"Authorization": "Bearer " + write_token},
        )
        self.assertEqual(response.status_code, 403)
        response = self.client.post(
            f"/api/admin/wireguard/servers/{server_id}/apply",
            headers={"Authorization": "Bearer " + admin_token},
        )
        self.assertEqual(response.status_code, 200, response.data)
        response = self.client.post(
            "/api/admin/tls/configure",
            json={"domain": "panel.example.com"},
            headers={"Authorization": "Bearer " + write_token},
        )
        self.assertEqual(response.status_code, 403)

    def test_card_to_card_requires_admin_verification(self):
        with self.app.app_context():
            order_id = create_order(
                1,
                "card-user",
                payment_method="card_to_card",
                payment_reference="bank-123",
            )
            with self.assertRaises(ValueError):
                approve_order(order_id)
            set_order_payment(order_id, "verify", "bank-123")
            approve_order(order_id)
            order = db.get_db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            self.assertEqual(order["payment_status"], "verified")
            self.assertEqual(order["status"], "approved")

    def test_update_failure_preserves_known_notification(self):
        from v2portal import updates

        with self.app.app_context():
            db.set_setting("update_available", "1")
            db.set_setting("update_version", "known-update")
            original = updates._fetch_json
            updates._fetch_json = lambda _url: (_ for _ in ()).throw(OSError("offline"))
            try:
                result = updates.check_for_update()
            finally:
                updates._fetch_json = original
            self.assertTrue(result["available"])
            self.assertEqual(result["version"], "known-update")
            self.assertIn("offline", result["error"])

    def test_management_pages_and_cached_update_check(self):
        self._login()
        for path in ("/server", "/updates", "/tls", "/wireguard", "/wireguard/servers/new"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        from v2portal import updates

        original = updates._fetch_json
        updates._fetch_json = lambda _url: {"sha": "1" * 40, "html_url": "https://github.com/amirnamdar1389/-v2ray-/commits/" + "1" * 40}
        try:
            with self.app.app_context():
                result = updates.check_for_update()
            self.assertTrue(result["available"])
            self.assertEqual(result["version"], "1" * 12)
        finally:
            updates._fetch_json = original
        response = self.client.get("/updates")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"111111111111", response.data)


def tearDownModule():
    shutil.rmtree(_IMPORT_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
