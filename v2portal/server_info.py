"""Read-only, non-secret server telemetry for the administrative dashboard."""
from __future__ import annotations

import os
import platform
import shutil
import socket
import sys
from pathlib import Path

from flask import current_app


def _bytes(value: int) -> str:
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def _memory() -> dict:
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, raw = line.split(":", 1)
            values[key] = int(raw.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", values.get("MemFree", 0))
    return {
        "total": total,
        "available": available,
        "used": max(0, total - available),
        "total_human": _bytes(total) if total else "unavailable",
        "available_human": _bytes(available) if available else "unavailable",
        "used_human": _bytes(max(0, total - available)) if total else "unavailable",
    }


def _uptime() -> float | None:
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _network_addresses() -> list[str]:
    addresses: set[str] = set()
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None):
            addresses.add(item[4][0])
    except OSError:
        pass
    return sorted(addresses)


def server_info() -> dict:
    data_dir = Path(current_app.config["DATA_DIR"])
    try:
        disk = shutil.disk_usage(data_dir)
        disk_info = {
            "total": disk.total,
            "free": disk.free,
            "used": disk.used,
            "total_human": _bytes(disk.total),
            "free_human": _bytes(disk.free),
            "used_human": _bytes(disk.used),
        }
    except OSError:
        disk_info = {}
    load = None
    try:
        load = os.getloadavg()
    except (AttributeError, OSError):
        pass
    xray_config = Path(current_app.config["XRAY_CONFIG"])
    xray_binary = Path(current_app.config.get("XRAY_BINARY", ""))
    domain = current_app.config.get("DOMAIN", "") or ""
    certificate = Path(f"/etc/letsencrypt/live/{domain}/fullchain.pem") if domain else None
    try:
        from .wireguard import status as wireguard_status

        wg = wireguard_status()
    except Exception:
        wg = {"available": False, "servers": []}
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count() or 1,
        "load_average": load,
        "uptime_seconds": _uptime(),
        "memory": _memory(),
        "disk": disk_info,
        "network_addresses": _network_addresses(),
        "public_host": current_app.config.get("PUBLIC_HOST", ""),
        "panel_port": current_app.config.get("PANEL_PORT"),
        "xray_config_exists": xray_config.exists(),
        "xray_binary_exists": xray_binary.is_file() and os.access(xray_binary, os.X_OK),
        "tls_certificate_exists": bool(certificate and certificate.is_file()),
        "wireguard_available": wg.get("available", False),
        "wireguard_servers": len(wg.get("servers", [])),
        "version": current_app.config.get("VERSION", ""),
    }
