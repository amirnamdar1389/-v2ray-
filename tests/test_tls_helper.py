from __future__ import annotations

import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
helper = SourceFileLoader("v2portal_tls_helper", str(ROOT / "scripts" / "v2portal-tls")).load_module()


class TLSHelperTests(unittest.TestCase):
    def test_ip_identifiers_and_certbot_webroot_command(self):
        self.assertEqual(helper.identifier("192.0.2.10"), "192.0.2.10")
        self.assertEqual(helper.identifier("2001:DB8::1"), "2001:db8::1")
        self.assertEqual(helper.identifier("Panel.Example.COM"), "panel.example.com")
        command = helper.ip_certbot_command("/usr/bin/certbot", "192.0.2.10", "admin@example.com")
        self.assertIn("--webroot", command)
        self.assertIn("--ip-address", command)
        self.assertEqual(command[command.index("--ip-address") + 1], "192.0.2.10")
        self.assertEqual(command[command.index("--preferred-profile") + 1], "shortlived")
        self.assertEqual(command[command.index("--cert-name") + 1], "192.0.2.10")
        with self.assertRaises(ValueError):
            helper.ip_certbot_command("/usr/bin/certbot", "panel.example.com")
        with self.assertRaises(ValueError):
            helper.identifier("192.0.2.10;id")

    def test_ipv6_nginx_redirect_brackets_and_listen_syntax(self):
        rendered = []
        with patch.object(helper, "_write_nginx_config", side_effect=rendered.append):
            helper.write_ip_nginx("2001:db8::1", tls=True)
        self.assertEqual(len(rendered), 1)
        config = rendered[0]
        self.assertIn("listen [::]:443 ssl;", config)
        self.assertIn("server_name 2001:db8::1;", config)
        self.assertIn("return 301 https://[2001:db8::1]$request_uri;", config)
        self.assertIn("/etc/letsencrypt/live/2001:db8::1/fullchain.pem", config)

    def test_certbot_version_gate(self):
        class Result:
            returncode = 0
            stdout = "certbot 5.4.0\n"
            stderr = ""

        with patch.object(helper.subprocess, "run", return_value=Result()):
            self.assertTrue(helper.certbot_supports_ip_webroot("/usr/bin/certbot"))
        Result.stdout = "certbot 3.0.0\n"
        with patch.object(helper.subprocess, "run", return_value=Result()):
            self.assertFalse(helper.certbot_supports_ip_webroot("/usr/bin/certbot"))


if __name__ == "__main__":
    unittest.main()
