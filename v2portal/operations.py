"""Higher-level operations used by the upgraded admin panel."""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import uuid as uuid_module
from datetime import datetime, timedelta

from .db import audit, get_db
from .services import (
    GROUP_PROTOCOLS,
    _changed,
    _refresh_wireguard_servers,
    _sync_wireguard_access,
    iso_now,
    normalise_expiry,
    user_is_active,
    utcnow,
)

USER_STATUSES = {"pending", "active", "disabled", "expired"}


def update_user_details(
    user_id: int,
    *,
    display_name: str = "",
    status: str = "active",
    plan_id: int | None = None,
    expires_at: str | None = None,
    data_limit_gb: float = 0,
    telegram_id: str | None = None,
    language: str = "fa",
    notes: str = "",
    tags: str = "",
) -> None:
    if status not in USER_STATUSES:
        raise ValueError("Invalid user status")
    if language not in {"fa", "en"}:
        raise ValueError("Invalid language")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise ValueError("User not found")
    if plan_id is not None and not db.execute("SELECT 1 FROM plans WHERE id = ?", (plan_id,)).fetchone():
        raise ValueError("Invalid plan")
    new_limit = max(0.0, float(data_limit_gb or 0))
    if status == "active" and new_limit > 0 and float(user["data_used_gb"] or 0) >= new_limit:
        status = "expired"
    db.execute(
        "UPDATE users SET display_name = ?, status = ?, plan_id = ?, expires_at = ?, "
        "data_limit_gb = ?, telegram_id = ?, language = ?, notes = ?, tags = ?, updated_at = ? "
        "WHERE id = ?",
        (
            (display_name or "").strip()[:120],
            status,
            plan_id,
            normalise_expiry(expires_at),
            new_limit,
            str(telegram_id).strip() if telegram_id else None,
            language,
            (notes or "")[:2000],
            (tags or "")[:500],
            iso_now(),
            user_id,
        ),
    )
    audit("admin", "user.updated", f"user_id={user_id}")
    _sync_wireguard_access(user_id)
    _changed()


def bulk_user_action(action: str, user_ids: list[int], *, days: int = 30) -> int:
    """Apply one validated operation to a bounded set of users."""
    if not isinstance(user_ids, list) or not user_ids or len(user_ids) > 200:
        raise ValueError("Select between 1 and 200 users")
    if action not in {"enable", "disable", "delete", "renew"}:
        raise ValueError("Invalid bulk action")
    if action == "renew" and not 1 <= days <= 3650:
        raise ValueError("Renewal must be between 1 and 3650 days")
    ids = sorted(set(int(value) for value in user_ids))
    db = get_db()
    placeholders = ",".join("?" for _ in ids)
    existing = db.execute(f"SELECT id FROM users WHERE id IN ({placeholders})", ids).fetchall()
    if not existing:
        raise ValueError("No matching users")
    now = iso_now()
    removed_server_ids = []
    if action == "delete":
        removed_server_ids = [
            row["server_id"]
            for row in db.execute(
                f"SELECT DISTINCT server_id FROM wireguard_peers WHERE user_id IN ({placeholders})", ids
            ).fetchall()
        ]
        db.execute(f"DELETE FROM users WHERE id IN ({placeholders})", ids)
    elif action == "enable":
        db.execute(
            f"UPDATE users SET status = CASE WHEN data_limit_gb > 0 AND data_used_gb >= data_limit_gb "
            f"THEN 'expired' ELSE 'active' END, updated_at = ? WHERE id IN ({placeholders})",
            [now, *ids],
        )
    elif action == "disable":
        db.execute(f"UPDATE users SET status = 'disabled', updated_at = ? WHERE id IN ({placeholders})", [now, *ids])
    else:
        rows = db.execute(f"SELECT * FROM users WHERE id IN ({placeholders})", ids).fetchall()
        for user in rows:
            start = utcnow()
            if user["expires_at"]:
                try:
                    expiry = normalise_expiry(user["expires_at"])
                    if expiry:
                        parsed = datetime.fromisoformat(expiry)
                        if parsed > start:
                            start = parsed
                except ValueError:
                    pass
            expiry = (start + timedelta(days=days)).isoformat() if days else None
            db.execute(
                "UPDATE users SET status = CASE WHEN data_limit_gb > 0 AND data_used_gb >= data_limit_gb "
                "THEN 'expired' ELSE 'active' END, expires_at = ?, updated_at = ? WHERE id = ?",
                (expiry, now, user["id"]),
            )
    audit("admin", f"user.bulk_{action}", f"count={len(existing)}")
    if action != "delete":
        for user in existing:
            _sync_wireguard_access(user["id"])
    if removed_server_ids:
        _refresh_wireguard_servers(removed_server_ids)
    _changed()
    return len(existing)


def rotate_credential(user_id: int, credential_id: int) -> None:
    db = get_db()
    row = db.execute(
        "SELECT c.*, i.protocol FROM user_credentials c JOIN inbounds i ON i.id = c.inbound_id "
        "WHERE c.id = ? AND c.user_id = ?",
        (credential_id, user_id),
    ).fetchone()
    if row is None:
        raise ValueError("Credential not found")
    if row["protocol"] in {"vless", "vmess"}:
        uuid_value = str(uuid_module.uuid4())
        password = ""
    else:
        uuid_value = ""
        password = secrets.token_urlsafe(24)
    db.execute(
        "UPDATE user_credentials SET uuid = ?, password = ? WHERE id = ? AND user_id = ?",
        (uuid_value, password, credential_id, user_id),
    )
    audit("admin", "credential.rotated", f"user_id={user_id} credential_id={credential_id}")
    _changed()


def toggle_credential(user_id: int, credential_id: int) -> None:
    db = get_db()
    row = db.execute(
        "SELECT enabled FROM user_credentials WHERE id = ? AND user_id = ?",
        (credential_id, user_id),
    ).fetchone()
    if row is None:
        raise ValueError("Credential not found")
    db.execute(
        "UPDATE user_credentials SET enabled = ? WHERE id = ? AND user_id = ?",
        (0 if row["enabled"] else 1, credential_id, user_id),
    )
    audit("admin", "credential.toggled", f"user_id={user_id} credential_id={credential_id}")
    _changed()


def reset_user_usage(user_id: int) -> None:
    db = get_db()
    if not db.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
        raise ValueError("User not found")
    db.execute("UPDATE users SET data_used_gb = 0, updated_at = ? WHERE id = ?", (iso_now(), user_id))
    audit("admin", "user.usage_reset", f"user_id={user_id}")


def update_inbound_details(inbound_id: int, values: dict) -> None:
    """Edit stream metadata without changing the inbound's port or protocol."""
    db = get_db()
    inbound = db.execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    if inbound is None:
        raise ValueError("Inbound not found")
    name = (values.get("name") or "").strip()
    if not name or len(name) > 80:
        raise ValueError("Inbound name is required")
    protocol = inbound["protocol"]
    security = values.get("security", inbound["security"])
    network = values.get("network", inbound["network"])
    if security not in {"none", "tls", "reality"}:
        raise ValueError("Invalid security")
    if protocol not in GROUP_PROTOCOLS and security != "none":
        raise ValueError("TLS/REALITY is only available for VLESS, VMess and Trojan")
    if protocol in GROUP_PROTOCOLS:
        network = (network or "tcp").split(",")[0]
        if network not in {"tcp", "ws", "grpc", "httpupgrade", "xhttp"}:
            raise ValueError("Unsupported stream network")
    else:
        network = "tcp,udp"
    settings_value = values.get("settings_json") or "{}"
    if isinstance(settings_value, dict):
        settings = settings_value
    else:
        try:
            settings = json.loads(settings_value)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ValueError("Settings must be valid JSON") from exc
    if not isinstance(settings, dict):
        raise ValueError("Settings must be a JSON object")
    if security == "reality":
        if network not in {"tcp", "grpc", "xhttp"}:
            raise ValueError("REALITY supports tcp, gRPC and XHTTP")
        required = ("privateKey", "dest", "publicKey", "shortId")
        if any(not settings.get(key) for key in required):
            raise ValueError("REALITY requires privateKey, dest, publicKey and shortId")
        if not settings.get("shortIds") and not settings.get("shortId"):
            raise ValueError("REALITY requires shortIds")
        if not settings.get("serverNames") and not values.get("tls_domain"):
            raise ValueError("REALITY requires serverNames or a TLS domain")
    enabled = values.get("enabled", inbound["enabled"])
    if isinstance(enabled, str):
        normalized = enabled.strip().lower()
        if normalized not in {"0", "1", "false", "true", "no", "yes", "off", "on"}:
            raise ValueError("enabled must be a boolean")
        enabled = normalized in {"1", "true", "yes", "on"}
    elif not isinstance(enabled, (bool, int)):
        raise ValueError("enabled must be a boolean")
    listen = values.get("listen", inbound["listen"])
    if not re.fullmatch(r"[0-9a-fA-F:.]+", listen or ""):
        listen = "0.0.0.0"
    db.execute(
        "UPDATE inbounds SET name = ?, listen = ?, network = ?, security = ?, tls_domain = ?, "
        "cipher = ?, settings_json = ?, enabled = ? WHERE id = ?",
        (
            name,
            listen,
            network,
            security,
            (values.get("tls_domain") or "").strip()[:255],
            values.get("cipher") or inbound["cipher"],
            json.dumps(settings, ensure_ascii=False),
            1 if enabled else 0,
            inbound_id,
        ),
    )
    audit("admin", "inbound.updated", f"inbound_id={inbound_id}")
    _changed()


def clone_inbound(inbound_id: int) -> int:
    from .services import create_inbound

    db = get_db()
    inbound = db.execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    if inbound is None:
        raise ValueError("Inbound not found")
    try:
        settings = json.loads(inbound["settings_json"] or "{}")
    except json.JSONDecodeError:
        settings = {}
    return create_inbound(
        f"{inbound['name']} copy"[:80],
        inbound["protocol"],
        None,
        listen=inbound["listen"],
        network=inbound["network"],
        security=inbound["security"],
        tls_domain=inbound["tls_domain"],
        settings=settings,
        enabled=False,
    )


def regenerate_inbound_credentials(inbound_id: int) -> int:
    db = get_db()
    if not db.execute("SELECT 1 FROM inbounds WHERE id = ?", (inbound_id,)).fetchone():
        raise ValueError("Inbound not found")
    db.execute("DELETE FROM user_credentials WHERE inbound_id = ?", (inbound_id,))
    from .services import create_credentials_for_user

    users = db.execute("SELECT id FROM users").fetchall()
    for user in users:
        create_credentials_for_user(user["id"])
    audit("admin", "inbound.credentials_regenerated", f"inbound_id={inbound_id} count={len(users)}")
    _changed()
    return len(users)


def update_plan(plan_id: int, values: dict) -> None:
    db = get_db()
    if not db.execute("SELECT 1 FROM plans WHERE id = ?", (plan_id,)).fetchone():
        raise ValueError("Plan not found")
    name = (values.get("name") or "").strip()
    if not name:
        raise ValueError("Plan name is required")
    price = max(0, float(values.get("price") or 0))
    duration = int(values.get("duration_days") or 0)
    data_limit = max(0, float(values.get("data_limit_gb") or 0))
    if duration < 0:
        raise ValueError("Duration cannot be negative")
    db.execute(
        "UPDATE plans SET name = ?, name_en = ?, price = ?, duration_days = ?, data_limit_gb = ? WHERE id = ?",
        (name[:80], (values.get("name_en") or "").strip()[:80], price, duration, data_limit, plan_id),
    )
    audit("admin", "plan.updated", f"plan_id={plan_id}")


def delete_plan(plan_id: int) -> None:
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE plan_id = ? LIMIT 1", (plan_id,)).fetchone() or db.execute(
        "SELECT 1 FROM orders WHERE plan_id = ? LIMIT 1", (plan_id,)
    ).fetchone():
        raise ValueError("Plan is still used by users or orders")
    db.execute("DELETE FROM plans WHERE id = ?", (plan_id,))
    audit("admin", "plan.deleted", f"plan_id={plan_id}")


def duplicate_plan(plan_id: int) -> int:
    db = get_db()
    plan = db.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if plan is None:
        raise ValueError("Plan not found")
    cursor = db.execute(
        "INSERT INTO plans(name, name_en, price, duration_days, data_limit_gb, active, created_at) "
        "VALUES (?, ?, ?, ?, ?, 0, ?)",
        (f"{plan['name']} copy"[:80], plan["name_en"], plan["price"], plan["duration_days"], plan["data_limit_gb"], iso_now()),
    )
    audit("admin", "plan.duplicated", f"plan_id={plan_id}")
    return int(cursor.lastrowid)


def set_order_admin_note(order_id: int, note: str) -> None:
    db = get_db()
    if not db.execute("SELECT 1 FROM orders WHERE id = ?", (order_id,)).fetchone():
        raise ValueError("Order not found")
    db.execute("UPDATE orders SET admin_note = ?, updated_at = ? WHERE id = ?", ((note or "")[:1000], iso_now(), order_id))
    audit("admin", "order.note", f"order_id={order_id}")


def bulk_order_action(action: str, order_ids: list[int], note: str = "") -> int:
    if action not in {"approve", "reject"}:
        raise ValueError("Invalid order action")
    if not isinstance(order_ids, list) or not order_ids or len(order_ids) > 100:
        raise ValueError("Select between 1 and 100 orders")
    from .services import approve_order, reject_order

    count = 0
    errors = []
    for order_id in sorted(set(int(value) for value in order_ids)):
        try:
            if action == "approve":
                approve_order(order_id)
            else:
                reject_order(order_id, note)
            count += 1
        except ValueError as exc:
            errors.append(str(exc))
    if errors and not count:
        raise ValueError("; ".join(errors[:3]))
    return count


def user_payload(user: sqlite3.Row) -> dict:
    status = user["status"]
    if status == "active" and not user_is_active(user):
        status = "expired"
    return {
        "id": user["id"],
        "username": user["username"],
        "display_name": user["display_name"],
        "status": status,
        "plan_id": user["plan_id"],
        "expires_at": user["expires_at"],
        "data_limit_gb": user["data_limit_gb"],
        "data_used_gb": user["data_used_gb"],
        "telegram_id": user["telegram_id"],
        "language": user["language"],
        "notes": user["notes"],
        "tags": user["tags"],
        "created_at": user["created_at"],
        "updated_at": user["updated_at"],
    }
