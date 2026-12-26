"""Application services: users, inbounds, orders and port allocation."""
from __future__ import annotations

import json
import re
import secrets
import socket
import sqlite3
import uuid as uuid_module
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from flask import current_app

from .db import audit, get_db, set_setting

PROTOCOLS = {
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "mixed",
    "dokodemo-door",
}
GROUP_PROTOCOLS = {"vless", "vmess", "trojan"}
SINGLE_PROTOCOLS = {"shadowsocks", "socks", "http", "mixed"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().isoformat()


def normalise_expiry(value: str | None) -> str | None:
    if not value or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid expiry date") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def url_host(value: str) -> str:
    """Format a host for a URL authority, including bracketed IPv6 hosts."""
    value = (value or "").strip()
    if value.startswith("[") and value.endswith("]"):
        return value
    return f"[{value}]" if ":" in value else value


def user_is_active(user: sqlite3.Row | dict) -> bool:
    if user["status"] != "active":
        return False
    # Some callers (notably Xray credential rows) deliberately expose only
    # account status/expiry.  When quota fields are present, enforce them here
    # as the final access boundary as well as during usage updates.
    try:
        limit = float(user["data_limit_gb"] or 0)
        used = float(user["data_used_gb"] or 0)
    except (KeyError, IndexError, TypeError, ValueError):
        limit = used = 0
    if limit > 0 and used >= limit:
        return False
    expires = user["expires_at"]
    if not expires:
        return True
    try:
        expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return expiry > utcnow()
    except ValueError:
        return False


def _changed() -> None:
    """Regenerate Xray after a mutation without making the web app depend on it."""
    try:
        from .xray import regenerate_xray

        if not regenerate_xray():
            current_app.logger.error("Xray config was written but validation/reload failed")
            audit("system", "xray.reload_failed", "config_written_reload_failed")
    except Exception as exc:  # pragma: no cover - operational failure is logged
        current_app.logger.error("Xray regeneration failed: %s", exc)


def _sync_wireguard_access(user_id: int) -> None:
    """Best-effort peer synchronization without making Xray/user workflows depend on WG."""
    try:
        from .wireguard import provision_user_peers

        provision_user_peers(user_id)
    except Exception as exc:  # WireGuard is optional; the config remains reviewable.
        current_app.logger.error("WireGuard access synchronization failed for user %s: %s", user_id, exc)


def _refresh_wireguard_servers(server_ids) -> None:
    """Refresh configs after peer rows have been removed from the database."""
    from .wireguard import _apply_or_write

    for server_id in sorted(set(server_ids)):
        try:
            _apply_or_write(server_id, bool(current_app.config.get("WIREGUARD_APPLY", False)))
        except Exception as exc:
            current_app.logger.error("WireGuard refresh failed for server %s: %s", server_id, exc)
            audit("system", "wireguard.refresh_failed", f"server_id={server_id}")


def _order_webhook(event: str, order_id: int) -> None:
    """Notification is best-effort and must never undo a committed order change."""
    try:
        from .webhooks import send_order_webhook

        send_order_webhook(event, order_id)
    except Exception as exc:
        current_app.logger.info("Order webhook skipped for %s: %s", order_id, str(exc)[:200])


def _validate_username(username: str) -> str:
    username = (username or "").strip()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must be 3-64 letters, numbers, dots, dashes or underscores")
    return username


def _validate_port(port: Any, *, allow_random: bool = True) -> int:
    if port is None or str(port).strip() == "":
        if allow_random:
            return allocate_port()
        raise ValueError("Port is required")
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("Port must be a number") from exc
    if not 1024 <= value <= 65535:
        raise ValueError("Port must be between 1024 and 65535")
    return value


def _port_in_database(port: int, exclude_inbound: int | None = None) -> bool:
    db = get_db()
    if db.execute("SELECT 1 FROM inbounds WHERE port = ? AND id != ?", (port, exclude_inbound or -1)).fetchone():
        return True
    if db.execute("SELECT 1 FROM user_credentials WHERE port = ?", (port,)).fetchone():
        return True
    return port == current_app.config.get("PANEL_PORT")


def _port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def allocate_port(preferred: int | None = None) -> int:
    """Allocate a free high port; never use the panel port or an existing one."""
    if preferred is not None:
        port = _validate_port(preferred, allow_random=False)
        if _port_in_database(port) or not _port_available(port):
            raise ValueError(f"Port {port} is already in use")
        return port
    # Random allocation is deliberate: it reduces accidental port collisions and
    # makes the generated configuration less predictable.
    for _ in range(100):
        port = secrets.randbelow(25001) + 20000
        if not _port_in_database(port) and _port_available(port):
            return port
    raise ValueError("Could not allocate a free port; please try again")


def create_user(
    username: str,
    display_name: str = "",
    *,
    plan_id: int | None = None,
    status: str = "active",
    expires_at: str | None = None,
    telegram_id: str | None = None,
    language: str = "fa",
    data_limit_gb: float = 0,
    notes: str = "",
    tags: str = "",
    _defer_effects: bool = False,
) -> int:
    username = _validate_username(username)
    if status not in {"pending", "active", "disabled", "expired"}:
        raise ValueError("Invalid user status")
    if language not in {"fa", "en"}:
        language = "fa"
    expires_at = normalise_expiry(expires_at)
    db = get_db()
    if plan_id is not None and not db.execute("SELECT 1 FROM plans WHERE id = ?", (plan_id,)).fetchone():
        raise ValueError("Invalid plan")
    try:
        cursor = db.execute(
            "INSERT INTO users(username, display_name, status, plan_id, expires_at, data_limit_gb, "
            "subscription_token, telegram_id, language, notes, tags, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                username,
                (display_name or "").strip()[:120],
                status,
                plan_id,
                expires_at,
                max(0, float(data_limit_gb or 0)),
                secrets.token_urlsafe(32),
                str(telegram_id) if telegram_id else None,
                language,
                (notes or "")[:2000],
                (tags or "")[:500],
                iso_now(),
                iso_now(),
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Username or Telegram ID already exists") from exc
    user_id = int(cursor.lastrowid)
    create_credentials_for_user(user_id)
    audit("system", "user.created", f"user_id={user_id} username={username}")
    if not _defer_effects:
        try:
            from .wireguard import provision_user_peers

            provision_user_peers(user_id)
        except Exception as exc:  # WireGuard is optional; keep the user workflow usable.
            current_app.logger.error("WireGuard peer provisioning failed for user %s: %s", user_id, exc)
        _changed()
    return user_id


def create_credentials_for_user(user_id: int) -> None:
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return
    inbounds = db.execute("SELECT * FROM inbounds WHERE enabled = 1 ORDER BY id").fetchall()
    now = iso_now()
    for inbound in inbounds:
        exists = db.execute(
            "SELECT 1 FROM user_credentials WHERE user_id = ? AND inbound_id = ?",
            (user_id, inbound["id"]),
        ).fetchone()
        if exists:
            continue
        protocol = inbound["protocol"]
        if protocol in {"vless", "vmess"}:
            credential_uuid = str(uuid_module.uuid4())
            password = ""
        else:
            credential_uuid = ""
            password = secrets.token_urlsafe(24)
        if protocol in GROUP_PROTOCOLS or protocol == "dokodemo-door":
            port = inbound["port"]
        else:
            port = allocate_port()
        db.execute(
            "INSERT INTO user_credentials(user_id, inbound_id, uuid, password, port, enabled, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?)",
            (user_id, inbound["id"], credential_uuid, password, port, now),
        )


def create_inbound(
    name: str,
    protocol: str,
    port: int | str | None = None,
    *,
    listen: str = "0.0.0.0",
    network: str = "tcp,udp",
    security: str = "none",
    tls_domain: str = "",
    inbound_uuid: str = "",
    password: str = "",
    cipher: str = "aes-256-gcm",
    settings: dict | None = None,
    enabled: bool = True,
) -> int:
    name = (name or "").strip()
    protocol = (protocol or "").strip().lower()
    if not name or len(name) > 80:
        raise ValueError("Inbound name is required and must be shorter than 80 characters")
    if protocol not in PROTOCOLS:
        raise ValueError(f"Unsupported protocol: {protocol}")
    if security not in {"none", "tls", "reality"}:
        raise ValueError("Security must be none, tls or reality")
    settings = settings or {}
    if not isinstance(settings, dict):
        raise ValueError("Inbound settings must be a JSON object")
    if protocol not in GROUP_PROTOCOLS and security != "none":
        raise ValueError("TLS/REALITY stream security is only available for VLESS, VMess and Trojan")
    if protocol in GROUP_PROTOCOLS:
        network = (network or "tcp").split(",")[0]
        if network not in {"tcp", "ws", "grpc", "httpupgrade", "xhttp"}:
            raise ValueError("Unsupported stream network")
        if security == "reality":
            if network not in {"tcp", "grpc", "xhttp"}:
                raise ValueError("REALITY supports tcp, gRPC and XHTTP transports")
            required = ("privateKey", "dest", "publicKey", "shortId")
            if any(not settings.get(key) for key in required):
                raise ValueError("REALITY requires privateKey, dest, publicKey and shortId in settings")
            if not settings.get("shortIds") and not settings.get("shortId"):
                raise ValueError("REALITY requires shortIds for the server")
            if not settings.get("serverNames") and not tls_domain:
                raise ValueError("REALITY requires serverNames or a TLS domain")
    else:
        network = "tcp,udp"
    port = allocate_port(_validate_port(port)) if port not in (None, "") else allocate_port()
    if protocol in {"vless", "vmess"} and not inbound_uuid:
        inbound_uuid = str(uuid_module.uuid4())
    if protocol in {"trojan", "shadowsocks", "socks", "http", "mixed"} and not password:
        password = secrets.token_urlsafe(24)
    if protocol == "dokodemo-door":
        settings.setdefault("address", "www.example.com")
        settings.setdefault("port", 443)
        try:
            settings["port"] = int(settings["port"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Dokodemo-door destination port must be a number") from exc
        if not 1 <= int(settings["port"]) <= 65535:
            raise ValueError("Dokodemo-door destination port is out of range")
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO inbounds(name, protocol, port, listen, network, security, tls_domain, uuid, "
            "password, cipher, settings_json, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                name,
                protocol,
                port,
                listen if re.fullmatch(r"[0-9a-fA-F:.]+", listen or "") else "0.0.0.0",
                network,
                security,
                (tls_domain or "").strip()[:255],
                inbound_uuid,
                password,
                cipher if re.fullmatch(r"[A-Za-z0-9_-]+", cipher or "") else "aes-256-gcm",
                json.dumps(settings, ensure_ascii=False),
                1 if enabled else 0,
                iso_now(),
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Could not create inbound") from exc
    inbound_id = int(cursor.lastrowid)
    users = db.execute("SELECT id FROM users ORDER BY id").fetchall()
    for user in users:
        create_credentials_for_user(user["id"])
    audit("admin", "inbound.created", f"inbound_id={inbound_id} protocol={protocol}")
    _changed()
    return inbound_id


def recreate_credentials_for_inbound(inbound_id: int) -> None:
    db = get_db()
    db.execute("DELETE FROM user_credentials WHERE inbound_id = ?", (inbound_id,))
    users = db.execute("SELECT id FROM users ORDER BY id").fetchall()
    for user in users:
        create_credentials_for_user(user["id"])


def set_user_status(user_id: int, status: str) -> None:
    if status not in {"pending", "active", "disabled", "expired"}:
        raise ValueError("Invalid user status")
    get_db().execute(
        "UPDATE users SET status = ?, updated_at = ? WHERE id = ?",
        (status, iso_now(), user_id),
    )
    audit("admin", "user.status", f"user_id={user_id} status={status}")
    _sync_wireguard_access(user_id)
    _changed()


def upgrade_user(user_id: int, plan_id: int) -> None:
    """Move a user to another plan and extend from the later of now/expiry."""
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    plan = db.execute("SELECT * FROM plans WHERE id = ? AND active = 1", (plan_id,)).fetchone()
    if not user or not plan:
        raise ValueError("User or plan not found")
    starts_at = utcnow()
    if user["expires_at"]:
        try:
            current_expiry = datetime.fromisoformat(user["expires_at"].replace("Z", "+00:00"))
            if current_expiry.tzinfo is None:
                current_expiry = current_expiry.replace(tzinfo=timezone.utc)
            starts_at = max(starts_at, current_expiry)
        except ValueError:
            pass
    expires_at = None
    if int(plan["duration_days"]) > 0:
        expires_at = (starts_at + timedelta(days=int(plan["duration_days"]))).isoformat()
    db.execute(
        "UPDATE users SET plan_id = ?, status = 'active', expires_at = ?, data_limit_gb = ?, updated_at = ? WHERE id = ?",
        (plan_id, expires_at, float(plan["data_limit_gb"]), iso_now(), user_id),
    )
    audit("admin", "user.upgraded", f"user_id={user_id} plan_id={plan_id}")
    _sync_wireguard_access(user_id)
    _changed()


def rotate_subscription(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    get_db().execute(
        "UPDATE users SET subscription_token = ?, updated_at = ? WHERE id = ?",
        (token, iso_now(), user_id),
    )
    audit("admin", "user.subscription_rotated", f"user_id={user_id}")
    return token


def delete_user(user_id: int) -> None:
    db = get_db()
    server_ids = [
        row["server_id"]
        for row in db.execute("SELECT DISTINCT server_id FROM wireguard_peers WHERE user_id = ?", (user_id,)).fetchall()
    ]
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    _refresh_wireguard_servers(server_ids)
    audit("admin", "user.deleted", f"user_id={user_id}")
    _changed()


def create_order(
    plan_id: int,
    username: str,
    display_name: str = "",
    telegram_id: str | None = None,
    note: str = "",
    payment_method: str = "manual",
    payment_reference: str = "",
) -> int:
    username = _validate_username(username)
    if payment_method not in {"manual", "card_to_card"}:
        raise ValueError("Invalid payment method")
    payment_reference = (payment_reference or "").strip()[:120]
    db = get_db()
    plan = db.execute("SELECT * FROM plans WHERE id = ? AND active = 1", (plan_id,)).fetchone()
    if not plan:
        raise ValueError("Selected plan is not available")
    user = None
    if telegram_id:
        user = db.execute("SELECT * FROM users WHERE telegram_id = ?", (str(telegram_id),)).fetchone()
    if user is None:
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    payment_status = "pending" if payment_method == "card_to_card" else "not_required"
    cursor = db.execute(
        "INSERT INTO orders(user_id, plan_id, username, display_name, telegram_id, status, amount, note, "
        "payment_method, payment_status, payment_reference, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)",
        (
            user["id"] if user else None,
            plan_id,
            username,
            (display_name or "").strip()[:120],
            str(telegram_id) if telegram_id else None,
            float(plan["price"]),
            (note or "")[:500],
            payment_method,
            payment_status,
            payment_reference,
            iso_now(),
            iso_now(),
        ),
    )
    order_id = int(cursor.lastrowid)
    audit("customer", "order.created", f"order_id={order_id} plan_id={plan_id}")
    _order_webhook("order.created", order_id)
    try:
        from .telegram import notify_new_order

        notify_new_order(order_id)
    except Exception as exc:  # Telegram is optional
        current_app.logger.info("Telegram order notification skipped: %s", exc)
    return order_id


def approve_order(order_id: int) -> None:
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        raise ValueError("Order not found")
    if order["status"] != "pending":
        raise ValueError("Only pending orders can be approved")
    if order["payment_method"] == "card_to_card" and order["payment_status"] != "verified":
        raise ValueError("Verify the card-to-card payment before approving this order")
    plan = db.execute("SELECT * FROM plans WHERE id = ?", (order["plan_id"],)).fetchone()
    if not plan:
        raise ValueError("Order plan no longer exists")
    user = None
    if order["user_id"]:
        user = db.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    if user is None and order["telegram_id"]:
        user = db.execute("SELECT * FROM users WHERE telegram_id = ?", (order["telegram_id"],)).fetchone()
    if user is None:
        user = db.execute("SELECT * FROM users WHERE username = ?", (order["username"],)).fetchone()
    if user is None:
        user_id = create_user(
            order["username"],
            order["display_name"],
            plan_id=plan["id"],
            status="pending",
            telegram_id=order["telegram_id"],
        )
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    expires_at = None
    if int(plan["duration_days"]) > 0:
        expires_at = (utcnow() + timedelta(days=int(plan["duration_days"]))).isoformat()
    db.execute(
        "UPDATE users SET status = 'active', plan_id = ?, expires_at = ?, data_limit_gb = ?, updated_at = ? WHERE id = ?",
        (plan["id"], expires_at, float(plan["data_limit_gb"]), iso_now(), user["id"]),
    )
    db.execute(
        "UPDATE orders SET status = 'approved', user_id = ?, updated_at = ? WHERE id = ?",
        (user["id"], iso_now(), order_id),
    )
    _sync_wireguard_access(user["id"])
    audit("admin", "order.approved", f"order_id={order_id} user_id={user['id']}")
    _order_webhook("order.approved", order_id)
    _changed()
    try:
        from .telegram import notify_order_approved

        notify_order_approved(order_id)
    except Exception as exc:
        current_app.logger.info("Telegram approval notification skipped: %s", exc)


def set_order_payment(order_id: int, action: str, reference: str = "") -> None:
    """Record an administrator's manual card-to-card verification decision."""
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None:
        raise ValueError("Order not found")
    if order["payment_method"] != "card_to_card":
        raise ValueError("This order does not use card-to-card payment")
    if order["status"] != "pending":
        raise ValueError("Only pending orders can have their payment reviewed")
    if action not in {"verify", "reject"}:
        raise ValueError("Payment action must be verify or reject")
    reference = (reference or "").strip()[:120]
    if action == "verify" and not reference and not order["payment_reference"]:
        raise ValueError("A bank reference or payment note is required for verification")
    status = "verified" if action == "verify" else "rejected"
    db.execute(
        "UPDATE orders SET payment_status = ?, payment_reference = ?, admin_note = ?, updated_at = ? WHERE id = ?",
        (status, reference or order["payment_reference"], (reference or order["admin_note"])[:500], iso_now(), order_id),
    )
    audit("admin", f"order.payment_{status}", f"order_id={order_id}")
    _order_webhook(f"order.payment_{status}", order_id)


def reject_order(order_id: int, note: str = "") -> None:
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if not order:
        raise ValueError("Order not found")
    if order["status"] != "pending":
        raise ValueError("Only pending orders can be rejected")
    db.execute(
        "UPDATE orders SET status = 'rejected', admin_note = ?, updated_at = ? WHERE id = ?",
        ((note or "")[:500], iso_now(), order_id),
    )
    audit("admin", "order.rejected", f"order_id={order_id}")
    _order_webhook("order.rejected", order_id)
    try:
        from .telegram import notify_order_rejected

        notify_order_rejected(order_id)
    except Exception as exc:
        current_app.logger.info("Telegram rejection notification skipped: %s", exc)


def dashboard_stats() -> dict:
    db = get_db()
    active_users = sum(1 for user in db.execute("SELECT * FROM users WHERE status = 'active'").fetchall() if user_is_active(user))
    return {
        "users": db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "active_users": active_users,
        "inbounds": db.execute("SELECT COUNT(*) FROM inbounds WHERE enabled = 1").fetchone()[0],
        "wireguard_servers": db.execute("SELECT COUNT(*) FROM wireguard_servers WHERE enabled = 1").fetchone()[0],
        "pending_orders": db.execute("SELECT COUNT(*) FROM orders WHERE status = 'pending'").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(amount), 0) FROM orders WHERE status = 'approved'").fetchone()[0],
    }


def update_panel_settings(values: dict) -> None:
    allowed = {
        "company_name",
        "subscription_domain",
        "support_url",
        "language",
        "telegram_bot_username",
        "payment_instructions",
    }
    normalized = []
    for key, value in values.items():
        if key not in allowed:
            continue
        value = str(value or "").strip()
        if key == "subscription_domain" and value and not DOMAIN_RE.fullmatch(value):
            raise ValueError("Invalid subscription domain")
        if key == "support_url" and value:
            parsed = urlparse(value)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("Support URL must use http or https")
        if key == "language" and value not in {"fa", "en"}:
            continue
        normalized.append((key, value))
    for key, value in normalized:
        set_setting(key, value)
    audit("admin", "settings.updated", ",".join(sorted(values)))
