"""Xray configuration and subscription-link generation.

No shell commands are built from user input.  Configuration is written as JSON,
validated with `xray run -test` when the binary is available, and atomically
replaced so a failed update leaves the previous working configuration intact.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from flask import current_app

from .db import get_db, setting
from .services import GROUP_PROTOCOLS, SINGLE_PROTOCOLS, url_host, user_is_active

HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


class XrayConfigError(ValueError):
    pass


def _options(inbound: sqlite3.Row | dict) -> dict:
    try:
        value = json.loads(inbound["settings_json"] or "{}")
        return value if isinstance(value, dict) else {}
    except (TypeError, ValueError):
        return {}


def _public_host(inbound: sqlite3.Row | dict | None = None, explicit: str | None = None) -> str:
    host = (
        explicit
        or setting("subscription_domain")
        or current_app.config.get("PUBLIC_HOST")
        or setting("panel_domain")
        or current_app.config.get("DOMAIN")
        or current_app.config.get("IP_ADDRESS")
    )
    if not host and inbound is not None:
        host = inbound["tls_domain"]
    host = (host or "127.0.0.1").strip()
    if not HOST_RE.fullmatch(host):
        raise XrayConfigError("Public host contains invalid characters")
    return host


def _stream_settings(inbound: sqlite3.Row | dict, host: str) -> dict:
    options = _options(inbound)
    network = (inbound["network"] or "tcp").split(",")[0]
    security = inbound["security"] or "none"
    if network not in {"tcp", "ws", "grpc", "httpupgrade", "xhttp"}:
        raise XrayConfigError(f"Unsupported stream network: {network}")
    if security not in {"none", "tls", "reality"}:
        raise XrayConfigError("Unsupported stream security")
    if security == "reality" and network not in {"tcp", "grpc", "xhttp"}:
        raise XrayConfigError("REALITY supports tcp, gRPC and XHTTP transports")
    server_name = inbound["tls_domain"] or options.get("serverName") or host
    stream: dict[str, Any] = {"network": network, "security": security}
    if network == "ws":
        # `host` is used by current Xray; the Host header keeps older cores
        # compatible as well.
        stream["wsSettings"] = {
            "host": options.get("host", server_name),
            "path": options.get("path", "/"),
            "headers": {"Host": options.get("host", server_name)},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": options.get("serviceName", "v2portal"),
            "multiMode": False,
        }
    elif network in {"httpupgrade", "xhttp"}:
        settings = {
            "path": options.get("path", "/"),
            "host": options.get("host", server_name),
        }
        if network == "xhttp":
            settings["mode"] = options.get("mode", "auto")
        stream[f"{network}Settings"] = settings
    if security == "tls":
        stream["tlsSettings"] = {
            "serverName": server_name,
            "allowInsecure": False,
            "fingerprint": options.get("fingerprint", "chrome"),
        }
    elif security == "reality":
        private_key = options.get("privateKey", "")
        dest = options.get("dest") or options.get("target") or ""
        short_ids = options.get("shortIds") or (
            [options["shortId"]] if options.get("shortId") else []
        )
        if isinstance(short_ids, str):
            short_ids = [short_ids]
        server_names = options.get("serverNames") or [server_name]
        if isinstance(server_names, str):
            server_names = [server_names]
        if not private_key or not dest or not short_ids or not server_names:
            raise XrayConfigError(
                "REALITY server requires privateKey, dest, shortIds and serverNames"
            )
        stream["realitySettings"] = {
            "show": False,
            "dest": dest,
            "type": options.get("type", "tcp"),
            "serverNames": server_names,
            "privateKey": private_key,
            "shortIds": short_ids,
            "fingerprint": options.get("fingerprint", "chrome"),
        }
        # Some Xray versions read the fingerprint from tlsSettings; current
        # versions read it from realitySettings.  Keeping both is harmless.
        stream["tlsSettings"] = {
            "serverName": server_name,
            "allowInsecure": False,
            "fingerprint": options.get("fingerprint", "chrome"),
        }
    return stream


def _clients(protocol: str, credentials: list[sqlite3.Row | dict], options: dict) -> list[dict]:
    clients = []
    for credential in credentials:
        username = credential["username"]
        if protocol == "vless":
            if not credential["uuid"]:
                continue
            client = {"id": credential["uuid"], "email": username, "level": 0}
            if options.get("flow"):
                client["flow"] = options["flow"]
        elif protocol == "vmess":
            if not credential["uuid"]:
                continue
            client = {"id": credential["uuid"], "security": "auto", "email": username}
        elif protocol == "trojan":
            if not credential["password"]:
                continue
            client = {"password": credential["password"], "email": username}
        else:
            continue
        clients.append(client)
    return clients


def _account(credential: sqlite3.Row | dict) -> dict:
    return {"user": credential["username"], "pass": credential["password"]}


def _make_inbound(
    inbound: sqlite3.Row | dict,
    credential: sqlite3.Row | dict | None,
    credentials: list[sqlite3.Row | dict],
    port: int,
    host: str,
) -> dict:
    protocol = inbound["protocol"]
    options = _options(inbound)
    result: dict[str, Any] = {
        "tag": f"inbound-{inbound['id']}-{port}",
        "protocol": protocol,
        "listen": inbound["listen"] or "0.0.0.0",
        "port": int(port),
    }
    if protocol in GROUP_PROTOCOLS:
        clients = _clients(protocol, credentials, options)
        if not clients:
            raise XrayConfigError(f"No valid clients for {protocol} inbound {inbound['id']}")
        result["settings"] = {"clients": clients}
        if protocol == "vless":
            result["settings"]["decryption"] = "none"
        result["streamSettings"] = _stream_settings(inbound, host)
    elif protocol == "shadowsocks":
        if not credential or not credential["password"]:
            raise XrayConfigError("Shadowsocks credential is missing")
        result["settings"] = {
            "method": inbound["cipher"] or "aes-256-gcm",
            "password": credential["password"],
            "network": "tcp,udp",
        }
    elif protocol == "socks":
        if not credential:
            raise XrayConfigError("SOCKS credential is missing")
        result["settings"] = {
            "auth": "password",
            "udp": True,
            "accounts": [_account(credential)],
        }
    elif protocol == "http":
        if not credential:
            raise XrayConfigError("HTTP credential is missing")
        result["settings"] = {"accounts": [_account(credential)]}
    elif protocol == "mixed":
        if not credential:
            raise XrayConfigError("Mixed credential is missing")
        result["settings"] = {"users": [_account(credential)], "udp": True}
    elif protocol == "dokodemo-door":
        result["settings"] = {
            "address": options.get("address", "www.example.com"),
            "port": int(options.get("port", 443)),
            "network": options.get("network", "tcp,udp"),
            "followRedirect": True,
        }
    else:  # pragma: no cover - guarded by services.PROTOCOLS
        raise XrayConfigError(f"Unsupported protocol: {protocol}")
    result["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
    return result


def _default_credential(inbound: sqlite3.Row | dict) -> dict:
    return {
        "username": inbound["name"],
        "uuid": inbound["uuid"],
        "password": inbound["password"],
        "port": inbound["port"],
    }


def build_config() -> dict:
    """Build a complete Xray config from enabled database rows."""
    db = get_db()
    inbounds = db.execute("SELECT * FROM inbounds WHERE enabled = 1 ORDER BY id").fetchall()
    generated: list[dict] = []
    for inbound in inbounds:
        protocol = inbound["protocol"]
        host = _public_host(inbound)
        credentials = db.execute(
            "SELECT c.*, u.username, u.status, u.expires_at, u.data_limit_gb, u.data_used_gb "
            "FROM user_credentials c JOIN users u ON u.id = c.user_id "
            "WHERE c.inbound_id = ? ORDER BY c.id",
            (inbound["id"],),
        ).fetchall()
        active = [
            credential
            for credential in credentials
            if credential["enabled"] and user_is_active(credential)
        ]
        if credentials and not active:
            # Pending/disabled users must not leave a default credential exposed.
            continue
        if not credentials:
            credential = _default_credential(inbound)
            active = [credential]
        if protocol in GROUP_PROTOCOLS:
            generated.append(_make_inbound(inbound, active[0], active, inbound["port"], host))
        elif protocol == "dokodemo-door":
            generated.append(_make_inbound(inbound, active[0], active, inbound["port"], host))
        elif protocol in SINGLE_PROTOCOLS:
            for credential in active:
                generated.append(
                    _make_inbound(inbound, credential, [credential], int(credential["port"]), host)
                )
        else:
            raise XrayConfigError(f"Unsupported protocol: {protocol}")
    return {
        "log": {"loglevel": "warning"},
        "inbounds": generated,
        "outbounds": [
            {"protocol": "freedom", "tag": "direct", "settings": {"domainStrategy": "UseIP"}},
            {"protocol": "blackhole", "tag": "block"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
        "policy": {"system": {"statsInboundDownlink": True, "statsInboundUplink": True}},
    }


def _validate_with_xray(config_path: Path) -> None:
    binary = current_app.config.get("XRAY_BINARY")
    if not binary or not Path(binary).exists():
        return
    try:
        result = subprocess.run(
            [binary, "run", "-test", "-c", str(config_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise XrayConfigError(f"Could not run Xray validation: {exc}") from exc
    if result.returncode != 0:
        message = (result.stderr or result.stdout or "unknown Xray error").strip()
        raise XrayConfigError(message[-2000:])


def write_config(config: dict | None = None) -> Path:
    config = config or build_config()
    destination = Path(current_app.config["XRAY_CONFIG"])
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".config-", suffix=".json", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        temporary.chmod(0o600)
        _validate_with_xray(temporary)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination


def regenerate_xray() -> bool:
    """Write and optionally reload Xray; return False if validation failed."""
    try:
        write_config()
    except Exception as exc:
        current_app.logger.error("Refusing to install invalid Xray config: %s", exc)
        return False
    if current_app.config.get("RELOAD_XRAY"):
        # The panel runs as an unprivileged user.  Calling systemctl directly
        # here used to write a new config but silently fail to reload Xray.
        # Use the fixed root helper instead; never build a shell command from
        # database or request values.
        helper = current_app.config.get("XRAY_HELPER", "")
        if not helper:
            current_app.logger.error("Xray reload is enabled but XRAY_HELPER is not configured")
            return False
        command = [helper, "restart"]
        if current_app.config.get("XRAY_USE_SUDO", True):
            command = ["sudo", "-n", *command]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if result.returncode != 0:
                current_app.logger.error(
                    "Xray helper restart failed: %s",
                    (result.stderr or result.stdout or b"unknown error")[-1000:].decode(errors="replace"),
                )
                return False
        except (OSError, subprocess.TimeoutExpired) as exc:
            current_app.logger.error("Could not restart Xray through the fixed helper: %s", exc)
            return False
    return True


def _query_for_link(inbound: sqlite3.Row | dict, host: str) -> dict[str, str]:
    options = _options(inbound)
    network = (inbound["network"] or "tcp").split(",")[0]
    security = inbound["security"] or "none"
    query: dict[str, str] = {
        "type": network,
        "security": security,
        "host": options.get("host", inbound["tls_domain"] or host),
        "sni": inbound["tls_domain"] or options.get("serverName") or host,
    }
    if network in {"ws", "httpupgrade", "xhttp"}:
        query["path"] = options.get("path", "/")
    if network == "grpc":
        query["serviceName"] = options.get("serviceName", "v2portal")
    if security == "reality":
        query.update(
            {
                "pbk": options.get("publicKey", ""),
                "sid": options.get("shortId", ""),
                "spx": options.get("spiderX", "/"),
                "fp": options.get("fingerprint", "chrome"),
            }
        )
    return {key: str(value) for key, value in query.items() if value is not None and str(value) != ""}


def credential_link(inbound: sqlite3.Row | dict, credential: sqlite3.Row | dict, host: str) -> str | None:
    protocol = inbound["protocol"]
    try:
        inbound_port = inbound["inbound_port"]
    except (KeyError, IndexError):
        inbound_port = inbound["port"]
    port = int(inbound_port if protocol in GROUP_PROTOCOLS or protocol == "dokodemo-door" else credential["port"])
    name = f"V2PORTAL | {credential['username']} | {protocol}"
    fragment = quote(name, safe="")
    if protocol in {"vless", "vmess", "trojan"}:
        query = _query_for_link(inbound, host)
        if protocol == "vless":
            if not credential["uuid"]:
                return None
            query["encryption"] = "none"
            return f"vless://{quote(credential['uuid'], safe='')}@{url_host(host)}:{port}?{urlencode(query)}#{fragment}"
        if protocol == "trojan":
            if not credential["password"]:
                return None
            return f"trojan://{quote(credential['password'], safe='')}@{url_host(host)}:{port}?{urlencode(query)}#{fragment}"
        if not credential["uuid"]:
            return None
        options = _options(inbound)
        network = (inbound["network"] or "tcp").split(",")[0]
        vmess = {
            "v": "2",
            "ps": name,
            "add": host,
            "port": str(port),
            "id": credential["uuid"],
            "aid": "0",
            "scy": "auto",
            "net": network,
            "type": "none",
            "host": inbound["tls_domain"] or options.get("host", host),
            "path": options.get("path", "/") if network in {"ws", "httpupgrade", "xhttp"} else "",
            "tls": "tls" if inbound["security"] in {"tls", "reality"} else "",
            "sni": inbound["tls_domain"] or options.get("serverName") or host,
        }
        if inbound["security"] == "reality":
            vmess.update({"pbk": options.get("publicKey", ""), "sid": options.get("shortId", ""), "fp": options.get("fingerprint", "chrome")})
        return base64.b64encode(json.dumps(vmess, ensure_ascii=False, separators=(",", ":")).encode()).decode()
    if protocol == "shadowsocks":
        if not credential["password"]:
            return None
        raw = base64.urlsafe_b64encode(f"{inbound['cipher']}:{credential['password']}".encode()).decode().rstrip("=")
        return f"ss://{raw}@{url_host(host)}:{port}#{fragment}"
    if protocol in {"http", "socks", "mixed"}:
        if not credential["password"]:
            return None
        auth = f"{quote(credential['username'], safe='')}:{quote(credential['password'], safe='')}"
        scheme = "http" if protocol == "mixed" else protocol
        return f"{scheme}://{auth}@{url_host(host)}:{port}#{fragment}"
    return None


def subscription_links(user_id: int, host: str | None = None) -> list[str]:
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user or not user_is_active(user):
        return []
    rows = db.execute(
        "SELECT c.*, u.username, u.status, u.expires_at, i.id AS inbound_id, i.name AS inbound_name, "
        "i.protocol, i.port AS inbound_port, i.listen, i.network, i.security, i.tls_domain, i.cipher, i.settings_json "
        "FROM user_credentials c JOIN users u ON u.id = c.user_id "
        "JOIN inbounds i ON i.id = c.inbound_id "
        "WHERE c.user_id = ? AND c.enabled = 1 AND i.enabled = 1 ORDER BY i.id, c.id",
        (user_id,),
    ).fetchall()
    links = []
    for row in rows:
        # The joined row contains all inbound fields needed by the link builder.
        try:
            row_host = _public_host(row, explicit=host)
            link = credential_link(row, row, row_host)
        except (KeyError, IndexError, TypeError, ValueError, XrayConfigError):
            current_app.logger.warning("Skipping invalid subscription credential for user %s", user_id)
            continue
        if link:
            links.append(link)
    return links


def subscription_base64(user_id: int, host: str | None = None) -> str:
    links = subscription_links(user_id, host)
    return base64.b64encode("\n".join(links).encode("utf-8")).decode("ascii")
