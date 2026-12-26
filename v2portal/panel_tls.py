"""Safe administrative domain/TLS operations through a root-owned helper."""
from __future__ import annotations

import ipaddress
import re
import subprocess
from datetime import datetime
from pathlib import Path

from flask import current_app

from .db import audit, get_db, setting, set_setting

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class PanelTLSError(ValueError):
    pass


def normalise_identifier(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        raise PanelTLSError("A domain or IP address is required")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not DOMAIN_RE.fullmatch(value):
        raise PanelTLSError("Enter a valid DNS name, for example panel.example.com")
    return value


def normalise_email(value: str) -> str:
    value = (value or "").strip()
    if value and (len(value) > 254 or not EMAIL_RE.fullmatch(value)):
        raise PanelTLSError("Enter a valid ACME email address")
    return value


def _certificate_expiry(fullchain: Path) -> str:
    if not fullchain.is_file():
        return ""
    openssl = "/usr/bin/openssl"
    if not Path(openssl).is_file():
        return ""
    try:
        result = subprocess.run(
            [openssl, "x509", "-in", str(fullchain), "-noout", "-enddate"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode != 0:
            return ""
        raw = result.stdout.strip().split("=", 1)[-1]
        parsed = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
        return parsed.isoformat() + "Z"
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return ""


def status(identifier: str = "") -> dict:
    identifier = identifier or setting("panel_domain", "") or current_app.config.get("DOMAIN", "") or current_app.config.get("IP_ADDRESS", "")
    if identifier:
        try:
            identifier = normalise_identifier(identifier)
        except PanelTLSError:
            identifier = ""
    fullchain = Path(f"/etc/letsencrypt/live/{identifier}/fullchain.pem") if identifier else None
    private_key = Path(f"/etc/letsencrypt/live/{identifier}/privkey.pem") if identifier else None
    renewal = Path(f"/etc/letsencrypt/renewal/{identifier}.conf") if identifier else None
    helper = current_app.config.get("TLS_HELPER", "/usr/local/sbin/v2portal-tls")
    helper_path = Path(helper)
    issued = bool(fullchain and fullchain.is_file() and private_key and private_key.is_file())
    email = setting("acme_email", "") or current_app.config.get("ACME_EMAIL", "")
    enabled = (
        setting("tls_enabled", "0") == "1"
        or bool(current_app.config.get("TLS_ENABLED", False))
        or issued
    )
    return {
        "domain": identifier or setting("panel_domain", "") or current_app.config.get("DOMAIN", "") or current_app.config.get("IP_ADDRESS", ""),
        "email": email,
        "enabled": enabled,
        "issued": issued,
        "renewal_config_exists": bool(renewal and renewal.is_file()),
        "certificate_path": str(fullchain) if fullchain else "",
        "not_after": _certificate_expiry(fullchain) if fullchain else "",
        "helper": helper,
        "helper_available": helper_path.is_file() and helper_path.stat().st_mode & 0o111 != 0,
        "use_sudo": bool(current_app.config.get("TLS_USE_SUDO", False)),
    }


def _run_helper(action: str, identifier: str, email: str = "") -> None:
    identifier = normalise_identifier(identifier)
    email = normalise_email(email)
    helper = current_app.config.get("TLS_HELPER", "/usr/local/sbin/v2portal-tls")
    helper_path = Path(helper)
    if not helper.startswith("/") or any(char.isspace() for char in helper) or not helper_path.is_file():
        raise PanelTLSError("The privileged TLS helper is not installed; run the installer first")
    command = [helper, action, identifier]
    if action == "configure":
        command.append(email)
    if current_app.config.get("TLS_USE_SUDO"):
        command = ["sudo", "-n", *command]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120 if action == "configure" else 60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PanelTLSError(f"TLS helper could not be executed: {exc}") from exc
    if result.returncode != 0:
        message = (result.stderr or result.stdout or "TLS operation failed").strip()
        raise PanelTLSError(message[-1800:])


def configure(identifier: str, email: str = "") -> dict:
    identifier = normalise_identifier(identifier)
    email = normalise_email(email or setting("acme_email", "") or current_app.config.get("ACME_EMAIL", ""))
    _run_helper("configure", identifier, email)
    set_setting("panel_domain", identifier)
    set_setting("acme_email", email)
    set_setting("tls_enabled", "1")
    audit("admin", "tls.configured", f"identifier={identifier}")
    return status(identifier)


def renew(identifier: str = "") -> dict:
    identifier = normalise_identifier(
        identifier
        or setting("panel_domain", "")
        or current_app.config.get("DOMAIN", "")
        or current_app.config.get("IP_ADDRESS", "")
    )
    _run_helper("renew", identifier)
    set_setting("panel_domain", identifier)
    set_setting("tls_enabled", "1")
    audit("admin", "tls.renewed", f"identifier={identifier}")
    return status(identifier)


def current_values() -> dict:
    domain = setting("panel_domain", "") or current_app.config.get("DOMAIN", "") or current_app.config.get("IP_ADDRESS", "")
    return {
        "panel_domain": domain,
        "acme_email": setting("acme_email", "") or current_app.config.get("ACME_EMAIL", ""),
        "tls_enabled": setting("tls_enabled", "0") == "1" or bool(current_app.config.get("TLS_ENABLED", False)),
    }
