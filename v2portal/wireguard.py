"""WireGuard server and peer management.

WireGuard is a separate kernel interface, not an Xray inbound.  This module
creates real WireGuard keys and wg-quick configuration, while keeping the
privileged operation in a small root-owned helper.  The web process never
builds a shell command from a peer name or key.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app

from .db import audit, get_db, setting

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
DNS_NAME_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class WireGuardError(ValueError):
    """A validation or privileged-operation error safe to show to an admin."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _decode_key(value: str, label: str) -> bytes:
    if not isinstance(value, str):
        raise WireGuardError(f"{label} must be a base64 WireGuard key")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise WireGuardError(f"{label} is not valid base64") from exc
    if len(raw) != 32 or not any(raw):
        raise WireGuardError(f"{label} must contain 32 non-zero bytes")
    return raw


def _clamp_private(raw: bytes) -> bytes:
    value = bytearray(raw)
    value[0] &= 248
    value[31] &= 127
    value[31] |= 64
    return bytes(value)


def _x25519(private: bytes, public_u: bytes) -> bytes:
    """RFC 7748 X25519, used only to derive WireGuard public keys."""
    scalar = int.from_bytes(_clamp_private(private), "little")
    x1 = int.from_bytes(public_u, "little") & ((1 << 255) - 1)
    p = 2**255 - 19
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for position in range(254, -1, -1):
        bit = (scalar >> position) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * (da - cb) ** 2 % p
        x2 = aa * bb % p
        z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, p - 2, p) % p
    return result.to_bytes(32, "little")


def generate_keypair() -> tuple[str, str]:
    private_raw = secrets.token_bytes(32)
    public_raw = _x25519(private_raw, (9).to_bytes(32, "little"))
    return _b64(private_raw), _b64(public_raw)


def public_from_private(private_key: str) -> str:
    _decode_key(private_key, "Private key")
    return _b64(_x25519(base64.b64decode(private_key), (9).to_bytes(32, "little")))


def validate_public_key(value: str, label: str = "Public key") -> str:
    _decode_key(value, label)
    return value


def _name(value: str) -> str:
    value = (value or "").strip()
    if not NAME_RE.fullmatch(value):
        raise WireGuardError("Name must be 2-64 letters, numbers, dots, dashes or underscores")
    return value


def _endpoint(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if not DNS_NAME_RE.fullmatch(value) or ".." in value:
        raise WireGuardError("Endpoint must be a DNS name or IP address without a port")
    return value


def _address(value: str) -> str:
    try:
        interface = ipaddress.ip_interface((value or "").strip())
    except ValueError as exc:
        raise WireGuardError("Address must be an IP interface such as 10.66.0.1/24") from exc
    if interface.network.num_addresses < 4:
        raise WireGuardError("WireGuard network needs at least four addresses")
    return str(interface)


def _allowed_ips(value: str | None, server: dict | object) -> str:
    if value is None or not str(value).strip():
        value = str(ipaddress.ip_interface(server["address"]).network)
    items = [item.strip() for item in str(value).split(",") if item.strip()]
    if not items or len(items) > 20:
        raise WireGuardError("AllowedIPs must contain 1-20 networks")
    networks = []
    for item in items:
        try:
            networks.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError as exc:
            raise WireGuardError("AllowedIPs contains an invalid network") from exc
    return ", ".join(networks)


def _dns(value: str) -> str:
    items = [item.strip() for item in (value or "").split(",") if item.strip()]
    if len(items) > 5:
        raise WireGuardError("A maximum of five DNS servers is allowed")
    for item in items:
        try:
            ipaddress.ip_address(item)
        except ValueError as exc:
            raise WireGuardError("DNS servers must be IP addresses") from exc
    return ", ".join(items)


def _server_or_404(server_id: int):
    row = get_db().execute("SELECT * FROM wireguard_servers WHERE id = ?", (server_id,)).fetchone()
    if row is None:
        raise WireGuardError("WireGuard server not found")
    return row


def _peer_or_404(peer_id: int):
    row = get_db().execute("SELECT * FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
    if row is None:
        raise WireGuardError("WireGuard peer not found")
    return row


def _port_in_use(port: int) -> bool:
    db = get_db()
    if db.execute("SELECT 1 FROM wireguard_servers WHERE listen_port = ?", (port,)).fetchone():
        return True
    from .services import _port_in_database

    return _port_in_database(port)


def allocate_wireguard_port(preferred: int | str | None = None) -> int:
    if preferred not in (None, ""):
        try:
            port = int(preferred)
        except (TypeError, ValueError) as exc:
            raise WireGuardError("WireGuard port must be a number") from exc
        if not 1024 <= port <= 65535:
            raise WireGuardError("WireGuard port must be between 1024 and 65535")
        if _port_in_use(port):
            raise WireGuardError(f"Port {port} is already in use")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise WireGuardError(f"UDP port {port} is already in use") from exc
        finally:
            sock.close()
        return port
    for _ in range(100):
        port = secrets.randbelow(15001) + 30000
        if _port_in_use(port):
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        finally:
            sock.close()
        return port
    raise WireGuardError("Could not allocate a free WireGuard UDP port")


def _new_network() -> str:
    db = get_db()
    existing = [
        ipaddress.ip_interface(row["address"]).network
        for row in db.execute("SELECT address FROM wireguard_servers").fetchall()
        if row["address"]
    ]
    for _ in range(100):
        network = ipaddress.ip_network(f"10.66.{secrets.randbelow(255)}.0/24")
        if not any(network.overlaps(other) for other in existing):
            return str(network)
    raise WireGuardError("Could not allocate a WireGuard network")


def _peer_address(server: dict | object) -> str:
    network = ipaddress.ip_interface(server["address"]).network
    server_ip = ipaddress.ip_interface(server["address"]).ip
    used = {
        ipaddress.ip_interface(row["address"]).ip
        for row in get_db().execute(
            "SELECT address FROM wireguard_peers WHERE server_id = ? AND address != ''", (server["id"],)
        ).fetchall()
        if row["address"]
    }
    # Sequential allocation is deterministic and avoids overlap.  For very
    # large IPv6 networks this remains bounded by the number of peers.
    for index, ip in enumerate(network.hosts()):
        if index > 100000:
            break
        if ip != server_ip and ip not in used:
            return f"{ip}/{network.prefixlen}"
    raise WireGuardError("No free address remains in the WireGuard network")


def _interface_name() -> str:
    return "wg" + secrets.token_hex(5)


def _staging_path(server_id: int) -> Path:
    return Path(current_app.config["DATA_DIR"]) / "wireguard" / f"server-{server_id}.conf"


def _validate_config_text(config: str) -> None:
    if "\x00" in config or "\r" in config:
        raise WireGuardError("Invalid character in WireGuard configuration")
    if "[Interface]" not in config or "PrivateKey = " not in config:
        raise WireGuardError("WireGuard interface configuration is incomplete")
    for line in config.splitlines():
        if line.startswith(("PostUp", "PostDown", "PreUp", "PreDown")):
            raise WireGuardError("Shell hooks are not accepted in generated configuration")


def server_config(server_id: int) -> str:
    server = _server_or_404(server_id)
    lines = [
        "[Interface]",
        f"Address = {server['address']}",
        f"ListenPort = {server['listen_port']}",
        f"PrivateKey = {server['private_key']}",
    ]
    if server["dns"]:
        lines.append(f"DNS = {server['dns']}")
    peers = get_db().execute(
        "SELECT p.*, u.status AS account_status, u.expires_at AS account_expires_at, "
        "u.data_limit_gb AS account_data_limit_gb, u.data_used_gb AS account_data_used_gb "
        "FROM wireguard_peers p LEFT JOIN users u ON u.id = p.user_id "
        "WHERE p.server_id = ? AND p.enabled = 1 ORDER BY p.id",
        (server_id,),
    ).fetchall()
    from .services import user_is_active

    for peer in peers:
        if peer["user_id"] is not None:
            account = {
                "status": peer["account_status"],
                "expires_at": peer["account_expires_at"],
                "data_limit_gb": peer["account_data_limit_gb"],
                "data_used_gb": peer["account_data_used_gb"],
            }
            # WireGuard has no panel-level expiry check.  Never put a disabled,
            # pending or expired account's peer into a newly applied config.
            if not user_is_active(account):
                continue
        lines.extend(["", "[Peer]", f"PublicKey = {peer['public_key']}"])
        if peer["preshared_key"]:
            lines.append(f"PresharedKey = {peer['preshared_key']}")
        lines.append(f"AllowedIPs = {peer['allowed_ips']}")
    config = "\n".join(lines) + "\n"
    _validate_config_text(config)
    return config


def write_server_config(server_id: int) -> Path:
    _server_or_404(server_id)
    destination = _staging_path(server_id)
    destination.parent.mkdir(parents=True, exist_ok=True)
    config = server_config(server_id)
    fd, temporary_name = tempfile.mkstemp(prefix=".wg-", suffix=".conf", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(config)
        temporary.chmod(0o600)
        # wg-quick strip parses the file without starting an interface.  It is
        # optional on development hosts, where the structural checks above
        # still run and the installer installs wireguard-tools.
        wg_quick = shutil.which("wg-quick")
        if wg_quick and current_app.config.get("WIREGUARD_VALIDATE", True):
            result = subprocess.run(
                [wg_quick, "strip", str(temporary)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if result.returncode != 0:
                raise WireGuardError((result.stderr or result.stdout or "wg-quick validation failed")[-1500:])
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination


def _privileged_command(helper: str, action: str, *args: str) -> list[str]:
    if not helper.startswith("/") or any(char.isspace() for char in helper):
        raise WireGuardError("Privileged helper path must be absolute and contain no whitespace")
    command = [helper, action, *args]
    if current_app.config.get("WIREGUARD_USE_SUDO"):
        command = ["sudo", "-n", *command]
    return command


def _run_helper(action: str, *args: str) -> None:
    helper = current_app.config.get("WIREGUARD_HELPER", "/usr/local/sbin/v2portal-wireguard")
    command = _privileged_command(helper, action, *args)
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WireGuardError(f"WireGuard helper could not be executed: {exc}") from exc
    if result.returncode != 0:
        message = (result.stderr or result.stdout or "helper failed").strip()
        raise WireGuardError(message[-1500:])


def apply_server(server_id: int) -> str:
    _server_or_404(server_id)
    staging = write_server_config(server_id)
    if not current_app.config.get("WIREGUARD_APPLY", False):
        get_db().execute(
            "UPDATE wireguard_servers SET apply_status = 'config_only', updated_at = ? WHERE id = ?",
            (_now(), server_id),
        )
        return "config_only"
    try:
        _run_helper("apply", str(server_id), str(staging))
    except WireGuardError:
        get_db().execute(
            "UPDATE wireguard_servers SET apply_status = 'error', updated_at = ? WHERE id = ?",
            (_now(), server_id),
        )
        raise
    get_db().execute(
        "UPDATE wireguard_servers SET apply_status = 'applied', updated_at = ? WHERE id = ?",
        (_now(), server_id),
    )
    audit("admin", "wireguard.applied", f"server_id={server_id}")
    return "applied"


def _apply_or_write(server_id: int, apply: bool) -> str:
    """Refresh a server without starting an interface that is disabled."""
    server = _server_or_404(server_id)
    if apply and server["enabled"]:
        return apply_server(server_id)
    write_server_config(server_id)
    if apply:
        get_db().execute(
            "UPDATE wireguard_servers SET apply_status = 'stopped', updated_at = ? WHERE id = ?",
            (_now(), server_id),
        )
        return "stopped"
    return "config_only"


def stop_server(server_id: int, remove: bool = False) -> None:
    _server_or_404(server_id)
    if current_app.config.get("WIREGUARD_APPLY", False):
        _run_helper("remove" if remove else "stop", str(server_id))
    if remove:
        get_db().execute(
            "UPDATE wireguard_servers SET apply_status = 'removed', enabled = 0, updated_at = ? WHERE id = ?",
            (_now(), server_id),
        )
    else:
        get_db().execute(
            "UPDATE wireguard_servers SET apply_status = 'stopped', updated_at = ? WHERE id = ?",
            (_now(), server_id),
        )


def create_server(
    name: str,
    *,
    listen_port: int | str | None = None,
    address: str | None = None,
    endpoint: str = "",
    dns: str = "",
    enabled: bool = True,
    apply: bool = False,
) -> int:
    name = _name(name)
    if address:
        address = _address(address)
    else:
        network = ipaddress.ip_network(_new_network())
        address = f"{network.network_address + 1}/{network.prefixlen}"
    endpoint = _endpoint(
        endpoint
        or current_app.config.get("PUBLIC_HOST", "")
        or setting("subscription_domain", "")
        or setting("panel_domain", "")
    )
    dns = _dns(dns)
    port = allocate_wireguard_port(listen_port)
    private_key, public_key = generate_keypair()
    now = _now()
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO wireguard_servers(name, interface, listen_port, address, private_key, public_key, "
            "endpoint, dns, enabled, apply_status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
            (name, _interface_name(), port, address, private_key, public_key, endpoint, dns, 1 if enabled else 0, now, now),
        )
    except Exception as exc:
        # Keep database integrity errors out of the HTML/API as raw SQL.
        if isinstance(exc, ValueError):
            raise
        raise WireGuardError("Could not create WireGuard server; name or port may already exist") from exc
    server_id = int(cursor.lastrowid)
    server = _server_or_404(server_id)
    from .services import user_is_active

    for user in db.execute("SELECT * FROM users ORDER BY id").fetchall():
        if user_is_active(user):
            _create_peer(server_id, user["id"], user["username"])
    _apply_or_write(server_id, apply)
    audit("admin", "wireguard.server_created", f"server_id={server_id} name={name}")
    return server_id


def _create_peer(
    server_id: int,
    user_id: int | None,
    name: str,
    *,
    private_key: str = "",
    public_key: str = "",
    preshared_key: str = "",
    allowed_ips: str | None = None,
    enabled: bool = True,
) -> int:
    server = _server_or_404(server_id)
    name = _name(name)
    if user_id is not None and not get_db().execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
        raise WireGuardError("User not found")
    if private_key:
        _decode_key(private_key, "Private key")
        derived_public = public_from_private(private_key)
        if public_key and public_key != derived_public:
            raise WireGuardError("Public key does not match the private key")
        public_key = derived_public
    elif public_key:
        validate_public_key(public_key)
    else:
        private_key, public_key = generate_keypair()
    if preshared_key:
        _decode_key(preshared_key, "Preshared key")
    peer_address = _peer_address(server)
    allowed = _allowed_ips(allowed_ips, server)
    now = _now()
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO wireguard_peers(server_id, user_id, name, address, private_key, public_key, "
            "preshared_key, allowed_ips, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (server_id, user_id, name, peer_address, private_key, public_key, preshared_key or _b64(secrets.token_bytes(32)), allowed, 1 if enabled else 0, now, now),
        )
    except Exception as exc:
        if isinstance(exc, ValueError):
            raise
        raise WireGuardError("Could not create peer; name or public key may already exist") from exc
    return int(cursor.lastrowid)


def create_peer(
    server_id: int,
    *,
    user_id: int | None = None,
    name: str = "",
    private_key: str = "",
    public_key: str = "",
    preshared_key: str = "",
    allowed_ips: str | None = None,
    enabled: bool = True,
    apply: bool = False,
) -> int:
    if user_id is not None:
        user = get_db().execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            raise WireGuardError("User not found")
        name = name or user["username"]
    peer_id = _create_peer(
        server_id,
        user_id,
        name,
        private_key=private_key,
        public_key=public_key,
        preshared_key=preshared_key,
        allowed_ips=allowed_ips,
        enabled=enabled,
    )
    _apply_or_write(server_id, apply)
    audit("admin", "wireguard.peer_created", f"peer_id={peer_id} server_id={server_id}")
    return peer_id


def provision_user_peers(user_id: int) -> None:
    """Synchronize one account's peers with its current access state.

    This is called after user creation and explicit status/plan changes.  A
    disabled account is not given new peers and an existing peer is disabled;
    reactivating the account recreates or re-enables it.  Standalone peers with
    no user are intentionally left untouched.
    """
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return
    from .services import user_is_active

    active = user_is_active(user)
    servers = get_db().execute("SELECT * FROM wireguard_servers ORDER BY id").fetchall()
    changed = False
    for server in servers:
        peer = get_db().execute(
            "SELECT * FROM wireguard_peers WHERE server_id = ? AND user_id = ?",
            (server["id"], user_id),
        ).fetchone()
        if active:
            if peer is None:
                _create_peer(server["id"], user_id, user["username"])
                changed = True
            elif not peer["enabled"]:
                get_db().execute(
                    "UPDATE wireguard_peers SET enabled = 1, updated_at = ? WHERE id = ?",
                    (_now(), peer["id"]),
                )
                changed = True
        elif peer is not None and peer["enabled"]:
            get_db().execute(
                "UPDATE wireguard_peers SET enabled = 0, updated_at = ? WHERE id = ?",
                (_now(), peer["id"]),
            )
            changed = True
    if changed:
        for server in servers:
            _apply_or_write(server["id"], True)
        audit("system", "wireguard.user_provisioned", f"user_id={user_id} active={1 if active else 0}")


def peer_config(server_id: int, peer_id: int) -> str:
    server = _server_or_404(server_id)
    peer = _peer_or_404(peer_id)
    if peer["server_id"] != server_id:
        raise WireGuardError("Peer does not belong to this server")
    if not peer["private_key"]:
        raise WireGuardError("The original peer private key is unavailable; rotate this peer")
    if not server["endpoint"]:
        raise WireGuardError("Set a public endpoint before downloading a client configuration")
    host = f"[{server['endpoint']}]" if ":" in server["endpoint"] else server["endpoint"]
    lines = [
        "[Interface]",
        f"PrivateKey = {peer['private_key']}",
        f"Address = {peer['address']}",
    ]
    if server["dns"]:
        lines.append(f"DNS = {server['dns']}")
    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {server['public_key']}",
        ]
    )
    if peer["preshared_key"]:
        lines.append(f"PresharedKey = {peer['preshared_key']}")
    lines.extend(
        [
            f"AllowedIPs = {peer['allowed_ips']}",
            f"Endpoint = {host}:{server['listen_port']}",
            "PersistentKeepalive = 25",
        ]
    )
    return "\n".join(lines) + "\n"


def list_servers() -> list:
    return get_db().execute(
        "SELECT s.*, COUNT(p.id) AS peer_count FROM wireguard_servers s "
        "LEFT JOIN wireguard_peers p ON p.server_id = s.id GROUP BY s.id ORDER BY s.id DESC"
    ).fetchall()


def list_peers(server_id: int | None = None) -> list:
    sql = "SELECT p.*, s.name AS server_name, u.username FROM wireguard_peers p JOIN wireguard_servers s ON s.id = p.server_id LEFT JOIN users u ON u.id = p.user_id"
    params: list = []
    if server_id is not None:
        sql += " WHERE p.server_id = ?"
        params.append(server_id)
    return get_db().execute(sql + " ORDER BY p.id DESC", params).fetchall()


def set_server_enabled(server_id: int, enabled: bool, apply: bool = False) -> None:
    _server_or_404(server_id)
    get_db().execute(
        "UPDATE wireguard_servers SET enabled = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, _now(), server_id),
    )
    if apply:
        if enabled:
            apply_server(server_id)
        else:
            stop_server(server_id)
    else:
        write_server_config(server_id)
    audit("admin", "wireguard.server_toggled", f"server_id={server_id} enabled={1 if enabled else 0}")


def set_peer_enabled(peer_id: int, enabled: bool, apply: bool = False) -> None:
    peer = _peer_or_404(peer_id)
    get_db().execute(
        "UPDATE wireguard_peers SET enabled = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, _now(), peer_id),
    )
    _apply_or_write(peer["server_id"], apply)
    audit("admin", "wireguard.peer_toggled", f"peer_id={peer_id} enabled={1 if enabled else 0}")


def delete_server(server_id: int, apply: bool = False) -> None:
    _server_or_404(server_id)
    if apply:
        stop_server(server_id, remove=True)
    get_db().execute("DELETE FROM wireguard_servers WHERE id = ?", (server_id,))
    try:
        _staging_path(server_id).unlink()
    except FileNotFoundError:
        pass
    audit("admin", "wireguard.server_deleted", f"server_id={server_id}")


def rotate_peer(peer_id: int, apply: bool = False) -> None:
    peer = _peer_or_404(peer_id)
    private_key, public_key = generate_keypair()
    preshared_key = _b64(secrets.token_bytes(32))
    get_db().execute(
        "UPDATE wireguard_peers SET private_key = ?, public_key = ?, preshared_key = ?, updated_at = ? WHERE id = ?",
        (private_key, public_key, preshared_key, _now(), peer_id),
    )
    _apply_or_write(peer["server_id"], apply)
    audit("admin", "wireguard.peer_rotated", f"peer_id={peer_id}")


def delete_peer(peer_id: int, apply: bool = False) -> None:
    peer = _peer_or_404(peer_id)
    get_db().execute("DELETE FROM wireguard_peers WHERE id = ?", (peer_id,))
    _apply_or_write(peer["server_id"], apply)
    audit("admin", "wireguard.peer_deleted", f"peer_id={peer_id}")


def public_server(row) -> dict:
    value = dict(row)
    value.pop("private_key", None)
    return value


def public_peer(row) -> dict:
    value = dict(row)
    value.pop("private_key", None)
    value.pop("preshared_key", None)
    return value


def status() -> dict:
    servers = list_servers()
    wg_quick = shutil.which("wg-quick")
    return {
        "available": bool(wg_quick),
        "helper": current_app.config.get("WIREGUARD_HELPER", "/usr/local/sbin/v2portal-wireguard"),
        "apply_enabled": bool(current_app.config.get("WIREGUARD_APPLY", False)),
        "servers": [public_server(row) for row in servers],
    }
