from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_IMPORT_TMP = tempfile.mkdtemp(prefix="v2portal-privileged-import-")
os.environ["V2PORTAL_DATA_DIR"] = _IMPORT_TMP
os.environ["V2PORTAL_ADMIN_PASSWORD"] = "test-password"
os.environ["V2PORTAL_RELOAD_XRAY"] = "0"
os.environ["V2PORTAL_XRAY_BINARY"] = "/nonexistent"

from v2portal.panel_tls import PanelTLSError, configure, normalise_identifier  # noqa: E402
from v2portal.web import create_app  # noqa: E402
from v2portal.wireguard import create_server  # noqa: E402


class PrivilegedHelperTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="v2portal-helper-test-"))
        self.log = self.tmp / "helper-args.jsonl"
        self.helper = self.tmp / "fake-helper"
        self.helper.write_text(
            "#!/usr/bin/python3\n"
            "import json, sys\n"
            f"with open({str(self.log)!r}, 'a', encoding='utf-8') as handle:\n"
            "    handle.write(json.dumps(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        self.helper.chmod(0o755)
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key-test-secret-key-test-secret-key",
                "DATA_DIR": str(self.tmp / "data"),
                "DATABASE": str(self.tmp / "data" / "test.sqlite3"),
                "XRAY_CONFIG": str(self.tmp / "data" / "xray.json"),
                "XRAY_BINARY": "/nonexistent",
                "RELOAD_XRAY": False,
                "ADMIN_PASSWORD": "test-password",
                "PUBLIC_HOST": "vpn.test",
                "WIREGUARD_APPLY": True,
                "WIREGUARD_VALIDATE": False,
                "WIREGUARD_HELPER": str(self.helper),
                "WIREGUARD_USE_SUDO": False,
                "TLS_HELPER": str(self.helper),
                "TLS_USE_SUDO": False,
            }
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _arguments(self):
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_tls_helper_receives_validated_arguments_without_shell(self):
        with self.app.app_context():
            result = configure("Panel.Example.COM", "admin@example.com")
            self.assertEqual(result["domain"], "panel.example.com")
            with self.assertRaises(PanelTLSError):
                normalise_identifier("panel.example.com;id")
        self.assertEqual(
            self._arguments(),
            [["configure", "panel.example.com", "admin@example.com"]],
        )

    def test_tls_helper_accepts_ip_identifiers(self):
        with self.app.app_context():
            result = configure("2001:db8::1", "admin@example.com")
            self.assertEqual(result["domain"], "2001:db8::1")
        self.assertEqual(
            self._arguments(),
            [["configure", "2001:db8::1", "admin@example.com"]],
        )

    def test_xray_reload_uses_fixed_helper_instead_of_direct_systemctl(self):
        self.app.config.update({
            "RELOAD_XRAY": True,
            "XRAY_HELPER": str(self.helper),
            "XRAY_USE_SUDO": False,
        })
        with self.app.app_context():
            from v2portal.xray import regenerate_xray

            self.assertTrue(regenerate_xray())
        self.assertEqual(self._arguments(), [["restart"]])

    def test_xray_sudo_reload_is_non_interactive(self):
        self.app.config.update({
            "RELOAD_XRAY": True,
            "XRAY_HELPER": "/usr/local/sbin/v2portal-xray",
            "XRAY_USE_SUDO": True,
        })
        with self.app.app_context(), patch("v2portal.xray.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stderr = b""
            run.return_value.stdout = b""
            from v2portal.xray import regenerate_xray

            self.assertTrue(regenerate_xray())
        self.assertEqual(
            run.call_args.args[0],
            ["sudo", "-n", "/usr/local/sbin/v2portal-xray", "restart"],
        )

    def test_wireguard_apply_uses_fixed_helper_and_records_status(self):
        with self.app.app_context():
            server_id = create_server(
                "wg-helper",
                listen_port=32125,
                address="10.66.2.1/24",
                endpoint="vpn.test",
                apply=True,
            )
            from v2portal import db

            status = db.get_db().execute(
                "SELECT apply_status FROM wireguard_servers WHERE id = ?", (server_id,)
            ).fetchone()[0]
            self.assertEqual(status, "applied")
        arguments = self._arguments()
        self.assertEqual(arguments[0][0:2], ["apply", str(server_id)])
        self.assertTrue(arguments[0][2].endswith(f"server-{server_id}.conf"))


def tearDownModule():
    shutil.rmtree(_IMPORT_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
