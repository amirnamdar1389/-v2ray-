from __future__ import annotations

import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class InstallerTests(unittest.TestCase):
    def test_bash_syntax(self):
        result = subprocess.run(
            ["bash", "-n", str(ROOT / "install.sh")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_installer_is_v2portal_not_legacy_oneapp(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("V2PORTAL", script)
        self.assertIn("v2portal.service", script)
        self.assertNotIn("One App", script)
        self.assertNotIn("onewp.sbs", script)

    def test_default_panel_port_and_upgrade_preservation(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('V2PORTAL_PANEL_PORT:-9091', script)
        self.assertIn("--upgrade", script)
        self.assertIn("/var/lib/v2portal", script)

    def test_ip_tls_uses_shortlived_webroot_and_manual_nginx_install(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        function = script.split("issue_ip_certificate() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("--ip-address", function)
        self.assertIn("--webroot", function)
        self.assertIn("--preferred-profile shortlived", function)
        self.assertNotIn("--nginx", function)
        self.assertIn("ssl_certificate /etc/letsencrypt/live/$cert_name/fullchain.pem", script)
        self.assertIn("Certbot 5.4+", script)

    def test_privileged_helpers_and_update_timer_are_installed(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/v2portal-tls", script)
        self.assertIn("scripts/v2portal-wireguard", script)
        self.assertIn("scripts/v2portal-xray", script)
        self.assertIn("scripts/v2portal-sudoers", script)
        self.assertIn("systemd-update.timer", script)
        self.assertIn("V2PORTAL_INSTALLED_REVISION", script)
        self.assertIn("wireguard-tools", script)
        sudoers = (ROOT / "scripts" / "v2portal-sudoers").read_text(encoding="utf-8")
        self.assertIn("/usr/local/sbin/v2portal-tls", sudoers)
        self.assertIn("/usr/local/sbin/v2portal-wireguard", sudoers)
        self.assertIn("/usr/local/sbin/v2portal-xray", sudoers)
        self.assertNotIn("ALL=(ALL)", sudoers)

    def test_identifier_normalisation_matches_helper(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        start = script.index("canonical_ip() {")
        end = script.index("\n# A DNS name", start)
        functions = script[start:end]
        for value, expected in (
            ("Panel.Example.COM", "panel.example.com"),
            ("2001:DB8::1", "2001:db8::1"),
            ("192.0.2.10", "192.0.2.10"),
        ):
            result = subprocess.run(
                ["bash", "-c", functions + '\ncanonical_domain "$1" || canonical_ip "$1"', "bash", value],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), expected)
        result = subprocess.run(
            ["bash", "-c", functions + '\ncanonical_domain "$1"', "bash", "bad..example"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_sudo_helper_unit_is_relaxed_only_when_needed(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('V2PORTAL_XRAY_USE_SUDO:-1', script)
        self.assertIn('V2PORTAL_WIREGUARD_USE_SUDO:-1', script)
        self.assertIn('V2PORTAL_TLS_USE_SUDO:-1', script)
        self.assertIn("s/^NoNewPrivileges=true$/NoNewPrivileges=false/", script)
        self.assertIn("s/^RestrictSUIDSGID=true$/RestrictSUIDSGID=false/", script)
        unit = (ROOT / "systemd-v2portal.service").read_text(encoding="utf-8")
        self.assertIn("NoNewPrivileges=true", unit)
        self.assertIn("RestrictSUIDSGID=true", unit)

    def test_ip_tls_has_reload_hook_and_frequent_renewal_timer(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("renewal-hooks/deploy/v2portal-nginx", script)
        self.assertIn("nginx -t", script)
        self.assertIn("systemctl reload nginx", script)
        self.assertIn("v2portal-certbot-renewal.timer", script)
        self.assertIn("certbot_bin renew -q", script)
        self.assertIn("OnCalendar=*-*-* 00:00:00", script)
        self.assertIn("OnCalendar=*-*-* 12:00:00", script)


if __name__ == "__main__":
    unittest.main()
