"""Non-destructive health, readiness and Xray diagnostics.

A healthy HTTP process is not proof that a tunnel or certificate works.  Every
check in this module therefore reports what was actually inspected and leaves
network/kernel checks explicitly marked as not tested.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from flask import current_app

from . import db as database


def _check(name: str, ok: bool, detail: str, *, live: bool = False) -> dict:
    return {
        "name": name,
        "status": "ok" if ok else "warning",
        "detail": detail,
        "live_checked": live,
    }


def health_snapshot() -> dict:
    """Return local process/database/config state without opening tunnel sockets."""
    checks = []
    try:
        database.get_db().execute("SELECT 1").fetchone()
        checks.append(_check("database", True, "SQLite query succeeded"))
    except Exception as exc:  # pragma: no cover - exercised by deployment failures
        checks.append(_check("database", False, str(exc)[:300]))

    config_path = Path(current_app.config["XRAY_CONFIG"])
    config_error = ""
    if not config_path.is_file():
        config_error = "Generated Xray configuration does not exist yet"
    else:
        try:
            value = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(value, dict) or not isinstance(value.get("inbounds"), list):
                config_error = "Configuration must contain an inbounds array"
        except (OSError, ValueError, TypeError) as exc:
            config_error = str(exc)[:300]
    checks.append(
        _check(
            "xray_config",
            not config_error,
            config_error or "Generated JSON is readable and has an inbounds array",
        )
    )

    binary = Path(current_app.config.get("XRAY_BINARY", ""))
    binary_ok = binary.is_file() and os.access(binary, os.X_OK)
    checks.append(
        _check(
            "xray_binary",
            binary_ok,
            "Executable found" if binary_ok else "Xray binary is not installed or executable",
        )
    )

    try:
        from .wireguard import status as wireguard_status

        wg = wireguard_status()
        checks.append(
            _check(
                "wireguard_tools",
                bool(wg.get("available")),
                "wg-quick is available" if wg.get("available") else "wg-quick is not installed",
            )
        )
    except Exception as exc:  # optional component
        checks.append(_check("wireguard_tools", False, str(exc)[:300]))

    checks.append(
        _check(
            "live_tunnel_connectivity",
            False,
            "Not tested; no Xray connection, WireGuard handshake or ACME request was made",
            live=False,
        )
    )
    database_ok = any(item["name"] == "database" and item["status"] == "ok" for item in checks)
    config_ok = any(item["name"] == "xray_config" and item["status"] == "ok" for item in checks)
    return {
        "status": "ok" if database_ok else "error",
        "service": "V2PORTAL",
        "version": current_app.config.get("VERSION", ""),
        "ready": database_ok and config_ok,
        "checks": checks,
        "xray_config_exists": config_path.exists(),
        "live_server_connectivity": "not_tested",
    }


def validate_generated_config() -> dict:
    """Build and validate the current database configuration without replacing it."""
    from .xray import build_config

    try:
        config = build_config()
        if not isinstance(config.get("inbounds"), list):
            raise ValueError("Generated configuration has no inbounds array")
        binary = Path(current_app.config.get("XRAY_BINARY", ""))
        validation = "not_run_binary_unavailable"
        if binary.is_file() and os.access(binary, os.X_OK):
            # Reuse the production validator so this endpoint tests exactly the
            # same Xray invocation as an atomic config write.
            import tempfile

            with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as handle:
                json.dump(config, handle, ensure_ascii=False)
                temporary = Path(handle.name)
            try:
                from .xray import _validate_with_xray

                _validate_with_xray(temporary)
                validation = "passed"
            finally:
                temporary.unlink(missing_ok=True)
        return {"valid": True, "inbounds": len(config["inbounds"]), "validation": validation}
    except Exception as exc:
        return {"valid": False, "error": str(exc)[:1000], "validation": "failed"}


def rebuild_config() -> dict:
    """Atomically rebuild config; never report a live tunnel restart as connected."""
    from .xray import regenerate_xray, write_config

    write_config()
    binary = Path(current_app.config.get("XRAY_BINARY", ""))
    validation = "passed" if binary.is_file() and os.access(binary, os.X_OK) else "not_run_binary_unavailable"
    reload_requested = bool(current_app.config.get("RELOAD_XRAY"))
    reload_result = "not_requested"
    if reload_requested:
        reload_result = "requested" if regenerate_xray() else "failed"
    return {
        "written": True,
        "path": str(Path(current_app.config["XRAY_CONFIG"])),
        "validation": validation,
        "reload": reload_result,
        "live_connectivity": "not_tested",
    }


def diagnostics() -> dict:
    from .server_info import server_info

    return {
        "health": health_snapshot(),
        "xray": validate_generated_config(),
        "server": server_info(),
        "note": "Local configuration and readiness only; target-server connectivity requires an external test.",
    }
