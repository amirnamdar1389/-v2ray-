from __future__ import annotations

import base64
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

# The module-level Flask app is created on import; keep that side effect in /tmp.
_IMPORT_TMP = tempfile.mkdtemp(prefix="v2portal-import-")
os.environ["V2PORTAL_DATA_DIR"] = _IMPORT_TMP
os.environ["V2PORTAL_ADMIN_PASSWORD"] = "test-password"
os.environ["V2PORTAL_RELOAD_XRAY"] = "0"
os.environ["V2PORTAL_XRAY_BINARY"] = "/nonexistent"

from v2portal.web import create_app  # noqa: E402
from v2portal import db  # noqa: E402
from v2portal.services import (  # noqa: E402
    approve_order,
    create_inbound,
    create_user,
    upgrade_user,
)
from v2portal.xray import build_config  # noqa: E402


class V2PortalTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2portal-test-"))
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

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _csrf(response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF input not found")
        return match.group(1).decode()

    def _get_csrf(self, path="/login"):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return self._csrf(response)

    def _login(self):
        token = self._get_csrf()
        response = self.client.post(
            "/login",
            data={"username": "admin", "password": "test-password", "csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)

    def test_public_pages_health_and_language(self):
        for path in ("/login", "/buy", "/api/health"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        response = self.client.get("/lang/en?next=/login")
        self.assertEqual(response.status_code, 302)
        response = self.client.get("/login")
        self.assertIn(b"Sign in to the panel", response.data)

    def test_csrf_is_required(self):
        response = self.client.post("/login", data={"username": "admin", "password": "test-password"})
        self.assertEqual(response.status_code, 400)

    def test_admin_user_inbound_and_subscription_flow(self):
        self._login()
        with self.app.app_context():
            inbound_id = create_inbound("VLESS test", "vless", network="tcp")
            user_id = create_user("alice", "Alice", plan_id=1, status="active")
            user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            token = user["subscription_token"]
            config = build_config()
            self.assertEqual(config["inbounds"][0]["protocol"], "vless")
            self.assertEqual(inbound_id, int(config["inbounds"][0]["tag"].split("-")[1]))
        for path in ("/dashboard", "/users", "/inbounds", "/orders", "/plans", "/settings", "/audit", f"/users/{user_id}"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        response = self.client.get(f"/api/subscription/{token}")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json["links"][0].startswith("vless://"))
        response = self.client.get(f"/s/{token}")
        self.assertEqual(response.status_code, 200)
        decoded = base64.b64decode(response.data).decode()
        self.assertIn("vless://", decoded)

    def test_public_order_and_approval(self):
        token = self._get_csrf("/buy")
        response = self.client.post(
            "/buy",
            data={"csrf_token": token, "plan_id": "1", "username": "bob", "display_name": "Bob"},
        )
        self.assertEqual(response.status_code, 201)
        with self.app.app_context():
            order = db.get_db().execute("SELECT * FROM orders WHERE username = 'bob'").fetchone()
            self.assertEqual(order["status"], "pending")
            approve_order(order["id"])
            user = db.get_db().execute("SELECT * FROM users WHERE username = 'bob'").fetchone()
            self.assertEqual(user["status"], "active")
            self.assertIsNotNone(user["expires_at"])

    def test_all_supported_protocols_generate_config(self):
        with self.app.app_context():
            for protocol in ("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "mixed", "dokodemo-door"):
                create_inbound(protocol, protocol, network="tcp" if protocol in {"vless", "vmess", "trojan"} else "tcp,udp")
            create_user("multi", status="active")
            config = build_config()
            protocols = {item["protocol"] for item in config["inbounds"]}
            self.assertEqual(protocols, {"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "mixed", "dokodemo-door"})

    def test_group_transport_selection_is_preserved(self):
        with self.app.app_context():
            inbound_ids = []
            for network in ("ws", "grpc", "httpupgrade", "xhttp"):
                inbound_ids.append(
                    create_inbound(
                        f"transport-{network}",
                        "vless",
                        network=network,
                        settings={"path": f"/{network}", "host": "cdn.test"},
                    )
                )
            create_user("transport-user", status="active")
            rows = db.get_db().execute(
                "SELECT id, network, port FROM inbounds WHERE id IN (%s)"
                % ",".join("?" for _ in inbound_ids),
                inbound_ids,
            ).fetchall()
            self.assertEqual({row["id"]: row["network"] for row in rows}, {
                inbound_id: network
                for inbound_id, network in zip(inbound_ids, ("ws", "grpc", "httpupgrade", "xhttp"))
            })
            generated = {item["tag"]: item for item in build_config()["inbounds"]}
            for row in rows:
                inbound = generated[f"inbound-{row['id']}-{row['port']}"]
                self.assertEqual(inbound["streamSettings"]["network"], row["network"])

    def test_disabled_only_credential_does_not_restore_default(self):
        with self.app.app_context():
            create_inbound("disabled credential", "vless", network="tcp", inbound_uuid="default-uuid")
            user_id = create_user("credential-user", status="active")
            credential = db.get_db().execute(
                "SELECT id FROM user_credentials WHERE user_id = ?", (user_id,)
            ).fetchone()
            db.get_db().execute("UPDATE user_credentials SET enabled = 0 WHERE id = ?", (credential["id"],))
            self.assertEqual(build_config()["inbounds"], [])

    def test_telegram_subscription_url_uses_direct_panel_for_ip_only_hosts(self):
        with self.app.app_context():
            user_id = create_user("url-user", status="active")
            user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            from v2portal.telegram import subscription_url

            self.app.config.update({"PUBLIC_HOST": "192.0.2.10", "DOMAIN": "", "IP_ADDRESS": "", "TLS_ENABLED": False})
            self.assertEqual(
                subscription_url(user),
                f"http://192.0.2.10:9091/s/{user['subscription_token']}",
            )
            self.app.config["PUBLIC_HOST"] = "2001:db8::1"
            self.assertEqual(
                subscription_url(user),
                f"http://[2001:db8::1]:9091/s/{user['subscription_token']}",
            )
            self.app.config.update({"DOMAIN": "panel.test", "IP_ADDRESS": "", "TLS_ENABLED": True})
            self.assertEqual(
                subscription_url(user),
                f"https://panel.test/s/{user['subscription_token']}",
            )
            self.app.config["TLS_ENABLED"] = False
            self.assertEqual(
                subscription_url(user),
                f"http://panel.test/s/{user['subscription_token']}",
            )

    def test_xray_subscription_link_brackets_ipv6_authority(self):
        with self.app.app_context():
            user_id = create_user("ipv6-user", status="active")
            create_inbound("IPv6 VLESS", "vless", network="tcp")
            self.app.config["PUBLIC_HOST"] = "2001:db8::1"
            from v2portal.xray import subscription_links

            link = subscription_links(user_id)[0]
            self.assertIn("@[2001:db8::1]:", link)

    def test_subscription_domain_overrides_install_host(self):
        with self.app.app_context():
            db.set_setting("subscription_domain", "subscriptions.test")
            self.app.config["PUBLIC_HOST"] = "192.0.2.10"
            user_id = create_user("domain-user", status="active")
            create_inbound("domain VLESS", "vless", network="tcp")
            from v2portal.xray import subscription_links

            self.assertIn("@subscriptions.test:", subscription_links(user_id)[0])

    def test_reality_requires_key_material(self):
        with self.app.app_context():
            with self.assertRaises(ValueError):
                create_inbound("bad reality", "vless", security="reality", settings={})

    def test_plan_upgrade_extends_user(self):
        with self.app.app_context():
            user_id = create_user("upgrade-me", plan_id=1, status="active")
            upgrade_user(user_id, 2)
            user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            self.assertEqual(user["plan_id"], 2)
            self.assertEqual(user["status"], "active")
            self.assertIsNotNone(user["expires_at"])

    def test_reality_server_and_client_fields(self):
        with self.app.app_context():
            create_inbound(
                "reality",
                "vless",
                network="tcp",
                security="reality",
                tls_domain="example.com",
                settings={
                    "privateKey": "server-private",
                    "dest": "example.com:443",
                    "serverNames": ["example.com"],
                    "shortIds": ["0123456789abcdef"],
                    "publicKey": "client-public",
                    "shortId": "0123456789abcdef",
                    "spiderX": "/",
                },
            )
            user_id = create_user("reality-user", status="active")
            config = build_config()
            reality = config["inbounds"][0]["streamSettings"]["realitySettings"]
            self.assertEqual(reality["privateKey"], "server-private")
            self.assertEqual(reality["shortIds"], ["0123456789abcdef"])
            from v2portal.xray import subscription_links

            link = subscription_links(user_id)[0]
            self.assertIn("pbk=client-public", link)
            self.assertIn("sid=0123456789abcdef", link)

    def test_disabled_user_cannot_read_subscription(self):
        with self.app.app_context():
            user_id = create_user("inactive", status="disabled")
            token = db.get_db().execute("SELECT subscription_token FROM users WHERE id = ?", (user_id,)).fetchone()[0]
        self.assertEqual(self.client.get(f"/s/{token}").status_code, 404)


def tearDownModule():
    shutil.rmtree(_IMPORT_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
