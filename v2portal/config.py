"""Runtime configuration for V2PORTAL.

The installer writes these values to /etc/v2portal/config.env.  Keeping configuration
in the environment makes upgrades non-destructive and keeps secrets out of Git.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from . import __version__

ROOT_DIR = Path(__file__).resolve().parent.parent


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc


def _load_or_create_secret(data_dir: Path) -> str:
    configured = os.getenv("V2PORTAL_SECRET_KEY")
    if configured:
        return configured
    data_dir.mkdir(parents=True, exist_ok=True)
    secret_file = data_dir / ".secret_key"
    if secret_file.exists():
        value = secret_file.read_text(encoding="utf-8").strip()
        if len(value) >= 32:
            return value
    value = secrets.token_hex(32)
    secret_file.write_text(value, encoding="utf-8")
    try:
        secret_file.chmod(0o600)
    except OSError:
        pass
    return value


class Settings:
    """Load settings once per application/process."""

    def __init__(self) -> None:
        self.root_dir = ROOT_DIR
        self.data_dir = Path(os.getenv("V2PORTAL_DATA_DIR", str(ROOT_DIR / ".data"))).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.database_path = Path(os.getenv("V2PORTAL_DATABASE", str(self.data_dir / "v2portal.sqlite3")))
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.xray_config_path = Path(
            os.getenv("V2PORTAL_XRAY_CONFIG", str(self.data_dir / "xray" / "config.json"))
        )
        self.xray_binary = os.getenv("V2PORTAL_XRAY_BINARY", "/usr/local/bin/xray")
        self.secret_key = _load_or_create_secret(self.data_dir)
        self.panel_host = os.getenv("V2PORTAL_BIND", "0.0.0.0")
        self.panel_port = self._panel_port()
        self.admin_username = os.getenv("V2PORTAL_ADMIN_USER", "admin")
        self.admin_password = os.getenv("V2PORTAL_ADMIN_PASSWORD", "")
        self.public_host = os.getenv("V2PORTAL_PUBLIC_HOST", "")
        self.domain = os.getenv("V2PORTAL_DOMAIN", "")
        self.ip_address = os.getenv("V2PORTAL_IP_ADDRESS", "")
        self.acme_email = os.getenv("V2PORTAL_ACME_EMAIL", "")
        self.tls_enabled = env_bool("V2PORTAL_ENABLE_TLS", False)
        self.trust_proxy = env_bool("V2PORTAL_TRUST_PROXY", bool(self.domain or self.ip_address))
        self.telegram_token = os.getenv("V2PORTAL_TELEGRAM_TOKEN", "")
        self.telegram_admin_ids = {
            item.strip()
            for item in os.getenv("V2PORTAL_TELEGRAM_ADMIN_IDS", "").split(",")
            if item.strip()
        }
        self.reload_xray = env_bool("V2PORTAL_RELOAD_XRAY", False)
        self.xray_helper = os.getenv("V2PORTAL_XRAY_HELPER", "/usr/local/sbin/v2portal-xray")
        self.xray_use_sudo = env_bool("V2PORTAL_XRAY_USE_SUDO", True)
        self.secure_cookies = env_bool("V2PORTAL_SECURE_COOKIES", False)
        self.wireguard_apply = env_bool("V2PORTAL_WIREGUARD_APPLY", False)
        self.wireguard_validate = env_bool("V2PORTAL_WIREGUARD_VALIDATE", True)
        self.wireguard_helper = os.getenv("V2PORTAL_WIREGUARD_HELPER", "/usr/local/sbin/v2portal-wireguard")
        self.wireguard_use_sudo = env_bool("V2PORTAL_WIREGUARD_USE_SUDO", False)
        self.tls_helper = os.getenv("V2PORTAL_TLS_HELPER", "/usr/local/sbin/v2portal-tls")
        self.tls_use_sudo = env_bool("V2PORTAL_TLS_USE_SUDO", False)
        self.update_check_enabled = env_bool("V2PORTAL_UPDATE_CHECK", False)
        self.repository_url = os.getenv(
            "V2PORTAL_REPO_URL", "https://github.com/amirnamdar1389/-v2ray-.git"
        )
        self.repository_ref = os.getenv("V2PORTAL_REPO_REF", "main")
        self.installed_revision = os.getenv("V2PORTAL_INSTALLED_REVISION", "")
        self.version = __version__

    def _panel_port(self) -> int:
        configured = os.getenv("V2PORTAL_PANEL_PORT", "9091").strip().lower()
        if configured == "random":
            port_file = self.data_dir / ".panel_port"
            if port_file.exists():
                try:
                    return int(port_file.read_text(encoding="utf-8").strip())
                except ValueError:
                    pass
            # Avoid the well-known panel port and keep the range easy to firewall.
            import random

            port = random.SystemRandom().randint(10000, 20000)
            port_file.write_text(str(port), encoding="utf-8")
            try:
                port_file.chmod(0o600)
            except OSError:
                pass
            return port
        try:
            port = int(configured)
        except ValueError as exc:
            raise ValueError("V2PORTAL_PANEL_PORT must be 9091, random, or a valid port") from exc
        if not 1024 <= port <= 65535:
            raise ValueError("V2PORTAL_PANEL_PORT must be between 1024 and 65535")
        return port

    def as_flask_config(self) -> dict:
        return {
            "SECRET_KEY": self.secret_key,
            "DATABASE": str(self.database_path),
            "DATA_DIR": str(self.data_dir),
            "XRAY_CONFIG": str(self.xray_config_path),
            "XRAY_BINARY": self.xray_binary,
            "PANEL_HOST": self.panel_host,
            "PANEL_PORT": self.panel_port,
            "ADMIN_USERNAME": self.admin_username,
            "ADMIN_PASSWORD": self.admin_password,
            "PUBLIC_HOST": self.public_host,
            "DOMAIN": self.domain,
            "IP_ADDRESS": self.ip_address,
            "ACME_EMAIL": self.acme_email,
            "TLS_ENABLED": self.tls_enabled,
            "TRUST_PROXY": self.trust_proxy,
            "TELEGRAM_TOKEN": self.telegram_token,
            "TELEGRAM_ADMIN_IDS": self.telegram_admin_ids,
            "RELOAD_XRAY": self.reload_xray,
            "XRAY_HELPER": self.xray_helper,
            "XRAY_USE_SUDO": self.xray_use_sudo,
            "WIREGUARD_APPLY": self.wireguard_apply,
            "WIREGUARD_VALIDATE": self.wireguard_validate,
            "WIREGUARD_HELPER": self.wireguard_helper,
            "WIREGUARD_USE_SUDO": self.wireguard_use_sudo,
            "TLS_HELPER": self.tls_helper,
            "TLS_USE_SUDO": self.tls_use_sudo,
            "UPDATE_CHECK_ENABLED": self.update_check_enabled,
            "REPOSITORY_URL": self.repository_url,
            "REPOSITORY_REF": self.repository_ref,
            "INSTALLED_REVISION": self.installed_revision,
            "SESSION_COOKIE_SECURE": self.secure_cookies,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "MAX_CONTENT_LENGTH": 64 * 1024,
            "VERSION": self.version,
        }
