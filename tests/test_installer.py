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


if __name__ == "__main__":
    unittest.main()
