"""Specialized account, usage, tracking and import/export capabilities."""
from __future__ import annotations

import csv
import io
import math
import re
import sqlite3
from typing import Any

from flask import current_app

from .db import audit, get_db
from .services import USERNAME_RE, create_user, iso_now, normalise_expiry

GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
SUBSCRIPTION_EVENTS = {"view", "json", "download", "wireguard", "qr"}
EXPORT_FIELDS = [
    "id",
    "username",
    "display_name",
    "status",
    "plan_id",
    "expires_at",
    "data_limit_gb",
    "data_used_gb",
    "telegram_id",
    "language",
    "tags",
    "notes",
    "groups",
    "created_at",
]


def _changed() -> None:
    try:
        from .xray import regenerate_xray

        if not regenerate_xray():
            current_app.logger.error("Usage status changed but Xray reload failed")
            audit("system", "xray.reload_failed", "usage_status_reload_failed")
    except Exception as exc:
        # Usage accounting must not be rolled back because an optional Xray
        # process is unavailable; the failure remains visible in logs/audit.
        current_app.logger.error("Xray regeneration after usage failed: %s", exc)


def create_group(name: str, name_en: str = "") -> int:
    name = (name or "").strip()
    if not GROUP_NAME_RE.fullmatch(name):
        raise ValueError("Group name must be 2-64 letters, numbers, dots, dashes or underscores")
    try:
        cursor = get_db().execute(
            "INSERT INTO user_groups(name, name_en, created_at) VALUES (?, ?, ?)",
            (name, (name_en or "").strip()[:80], iso_now()),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Group name already exists") from exc
    audit("admin", "group.created", f"group_id={int(cursor.lastrowid)}")
    return int(cursor.lastrowid)


def list_groups() -> list[sqlite3.Row]:
    return get_db().execute(
        "SELECT g.*, COUNT(m.user_id) AS member_count FROM user_groups g "
        "LEFT JOIN user_group_members m ON m.group_id = g.id "
        "GROUP BY g.id ORDER BY g.name"
    ).fetchall()


def update_group(group_id: int, name: str, name_en: str = "") -> None:
    name = (name or "").strip()
    if not GROUP_NAME_RE.fullmatch(name):
        raise ValueError("Group name must be 2-64 letters, numbers, dots, dashes or underscores")
    db = get_db()
    if not db.execute("SELECT 1 FROM user_groups WHERE id = ?", (group_id,)).fetchone():
        raise ValueError("Group not found")
    try:
        db.execute(
            "UPDATE user_groups SET name = ?, name_en = ? WHERE id = ?",
            (name, (name_en or "").strip()[:80], group_id),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("Group name already exists") from exc
    audit("admin", "group.updated", f"group_id={group_id}")


def delete_group(group_id: int) -> None:
    db = get_db()
    if not db.execute("SELECT 1 FROM user_groups WHERE id = ?", (group_id,)).fetchone():
        raise ValueError("Group not found")
    db.execute("DELETE FROM user_groups WHERE id = ?", (group_id,))
    audit("admin", "group.deleted", f"group_id={group_id}")


def _group_ids(values: Any) -> list[int]:
    if not isinstance(values, list) or len(values) > 50:
        raise ValueError("group_ids must be a list of at most 50 groups")
    result = sorted({int(value) for value in values})
    if not result:
        return result
    placeholders = ",".join("?" for _ in result)
    found = get_db().execute(
        f"SELECT id FROM user_groups WHERE id IN ({placeholders})", result
    ).fetchall()
    if len(found) != len(result):
        raise ValueError("One or more groups do not exist")
    return result


def set_user_groups(user_id: int, group_ids: list[int]) -> None:
    db = get_db()
    if not db.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
        raise ValueError("User not found")
    ids = _group_ids(group_ids)
    db.execute("DELETE FROM user_group_members WHERE user_id = ?", (user_id,))
    now = iso_now()
    db.executemany(
        "INSERT INTO user_group_members(group_id, user_id, created_at) VALUES (?, ?, ?)",
        [(group_id, user_id, now) for group_id in ids],
    )
    audit("admin", "user.groups_updated", f"user_id={user_id} groups={','.join(map(str, ids))}")


def bulk_group_action(group_id: int, user_ids: list[int], action: str = "add") -> int:
    if action not in {"add", "remove"}:
        raise ValueError("Group action must be add or remove")
    if not isinstance(user_ids, list) or not user_ids or len(user_ids) > 200:
        raise ValueError("Select between 1 and 200 users")
    db = get_db()
    if not db.execute("SELECT 1 FROM user_groups WHERE id = ?", (group_id,)).fetchone():
        raise ValueError("Group not found")
    ids = sorted({int(value) for value in user_ids})
    placeholders = ",".join("?" for _ in ids)
    if not db.execute(f"SELECT id FROM users WHERE id IN ({placeholders})", ids).fetchall():
        raise ValueError("No matching users")
    now = iso_now()
    if action == "add":
        db.executemany(
            "INSERT OR IGNORE INTO user_group_members(group_id, user_id, created_at) VALUES (?, ?, ?)",
            [(group_id, user_id, now) for user_id in ids],
        )
    else:
        db.execute(
            f"DELETE FROM user_group_members WHERE group_id = ? AND user_id IN ({placeholders})",
            [group_id, *ids],
        )
    audit("admin", f"group.members_{action}", f"group_id={group_id} count={len(ids)}")
    return len(ids)


def record_usage(
    user_id: int,
    amount_gb: Any,
    reason: str = "",
    actor: str = "admin",
    enforce_limit: bool = True,
) -> dict:
    """Append usage and optionally expire a user when a positive quota is reached."""
    if isinstance(amount_gb, bool):
        raise ValueError("Usage must be a positive number")
    try:
        amount = float(amount_gb)
    except (TypeError, ValueError) as exc:
        raise ValueError("Usage must be a positive number") from exc
    if not math.isfinite(amount) or amount <= 0 or amount > 1000000:
        raise ValueError("Usage must be greater than zero and less than 1000000 GB")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise ValueError("User not found")
    used = max(0.0, float(user["data_used_gb"] or 0)) + amount
    limit = max(0.0, float(user["data_limit_gb"] or 0))
    now = iso_now()
    db.execute("INSERT INTO usage_events(user_id, amount_gb, reason, actor, created_at) VALUES (?, ?, ?, ?, ?)",
               (user_id, amount, (reason or "")[:200], (actor or "admin")[:80], now))
    status = user["status"]
    if enforce_limit and limit > 0 and used >= limit and status == "active":
        status = "expired"
    db.execute(
        "UPDATE users SET data_used_gb = ?, status = ?, updated_at = ? WHERE id = ?",
        (used, status, now, user_id),
    )
    audit("admin", "user.usage_recorded", f"user_id={user_id} amount_gb={amount} status={status}")
    if status != user["status"]:
        from .services import _sync_wireguard_access

        _sync_wireguard_access(user_id)
        _changed()
    return usage_summary(user_id)


def usage_summary(user_id: int) -> dict:
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise ValueError("User not found")
    used = max(0.0, float(user["data_used_gb"] or 0))
    limit = max(0.0, float(user["data_limit_gb"] or 0))
    remaining = max(0.0, limit - used) if limit else None
    events = db.execute(
        "SELECT id, amount_gb, reason, actor, created_at FROM usage_events "
        "WHERE user_id = ? ORDER BY id DESC LIMIT 20", (user_id,)
    ).fetchall()
    return {
        "user_id": user_id,
        "used_gb": used,
        "limit_gb": limit,
        "remaining_gb": remaining,
        "unlimited": limit == 0,
        "percent_used": round(min(100.0, used / limit * 100), 2) if limit else 0,
        "events": [dict(row) for row in events],
    }


def public_usage_summary(user_id: int) -> dict:
    summary = usage_summary(user_id)
    summary.pop("events", None)
    return summary


def record_subscription_event(user_id: int, event: str, *, ip_address: str = "", user_agent: str = "") -> None:
    if event not in SUBSCRIPTION_EVENTS:
        raise ValueError("Unsupported subscription event")
    db = get_db()
    if not db.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
        raise ValueError("User not found")
    db.execute(
        "INSERT INTO subscription_events(user_id, event, ip_address, user_agent, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, event, (ip_address or "")[:80], (user_agent or "")[:500], iso_now()),
    )


def subscription_events(user_id: int, limit: int = 50) -> list[sqlite3.Row]:
    limit = max(1, min(int(limit), 200))
    return get_db().execute(
        "SELECT id, event, ip_address, user_agent, created_at FROM subscription_events "
        "WHERE user_id = ? ORDER BY id DESC LIMIT ?", (user_id, limit)
    ).fetchall()


def tracking_for_order(order_id: int) -> sqlite3.Row | None:
    return get_db().execute("SELECT * FROM order_tracking WHERE order_id = ?", (order_id,)).fetchone()


def tracking_for_token(token: str) -> sqlite3.Row | None:
    if not token or len(token) > 200:
        return None
    return get_db().execute(
        "SELECT o.id AS order_id, o.status, o.payment_status, o.amount, o.created_at, "
        "o.updated_at, p.name AS plan_name, p.name_en AS plan_name_en, t.token "
        "FROM order_tracking t JOIN orders o ON o.id = t.order_id "
        "LEFT JOIN plans p ON p.id = o.plan_id WHERE t.token = ?",
        (token,),
    ).fetchone()


def tracking_history(order_id: int) -> list[sqlite3.Row]:
    return get_db().execute(
        "SELECT id, status, payment_status, note, created_at FROM order_tracking_events "
        "WHERE order_id = ? ORDER BY id", (order_id,)
    ).fetchall()


def user_export_rows(status: str = "", group_id: int | None = None) -> list[sqlite3.Row]:
    sql = (
        "SELECT u.*, COALESCE(GROUP_CONCAT(g.name, ', '), '') AS groups FROM users u "
        "LEFT JOIN user_group_members m ON m.user_id = u.id "
        "LEFT JOIN user_groups g ON g.id = m.group_id"
    )
    clauses = []
    params: list[Any] = []
    if status in {"pending", "active", "disabled", "expired"}:
        clauses.append("u.status = ?")
        params.append(status)
    if group_id is not None:
        clauses.append("u.id IN (SELECT user_id FROM user_group_members WHERE group_id = ?)")
        params.append(group_id)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " GROUP BY u.id ORDER BY u.id DESC LIMIT 5000"
    return get_db().execute(sql, params).fetchall()


def _csv_number(value: Any, label: str, default: float = 0) -> float:
    if value in (None, ""):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a number") from exc
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{label} must be a non-negative finite number")
    return number


def parse_users_csv(text: str) -> tuple[list[dict], list[dict]]:
    """Validate a bounded CSV without writing anything to the database."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("CSV content is required")
    try:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or "username" not in reader.fieldnames:
            raise ValueError("CSV must contain a username column")
        raw_rows = list(reader)
    except csv.Error as exc:
        raise ValueError("Invalid CSV") from exc
    if len(raw_rows) > 500:
        raise ValueError("Import is limited to 500 rows")
    db = get_db()
    prepared = []
    errors = []
    seen = set()
    for line, row in enumerate(raw_rows, start=2):
        try:
            username = (row.get("username") or "").strip()
            if not USERNAME_RE.fullmatch(username):
                raise ValueError("invalid username")
            if username.lower() in seen:
                raise ValueError("duplicate username in CSV")
            seen.add(username.lower())
            existing = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            status = (row.get("status") or "").strip() or (existing["status"] if existing else "active")
            if status not in {"pending", "active", "disabled", "expired"}:
                raise ValueError("invalid status")
            language = (row.get("language") or "").strip() or (existing["language"] if existing else "fa")
            if language not in {"fa", "en"}:
                raise ValueError("invalid language")
            plan_raw = (row.get("plan_id") or "").strip()
            plan_id = int(plan_raw) if plan_raw else (existing["plan_id"] if existing else None)
            if plan_id is not None and not db.execute("SELECT 1 FROM plans WHERE id = ?", (plan_id,)).fetchone():
                raise ValueError("invalid plan_id")
            expires_raw = (row.get("expires_at") or "").strip()
            expires_at = normalise_expiry(expires_raw) if expires_raw else (existing["expires_at"] if existing else None)
            prepared.append({
                "username": username,
                "display_name": (row.get("display_name") or "").strip()[:120] or (existing["display_name"] if existing else ""),
                "status": status,
                "plan_id": plan_id,
                "expires_at": expires_at,
                "data_limit_gb": _csv_number(row.get("data_limit_gb"), "data_limit_gb", float(existing["data_limit_gb"] if existing else 0)),
                "data_used_gb": _csv_number(row.get("data_used_gb"), "data_used_gb", float(existing["data_used_gb"] if existing else 0)),
                "telegram_id": (row.get("telegram_id") or "").strip() or (existing["telegram_id"] if existing else None),
                "language": language,
                "tags": (row.get("tags") or "").strip()[:500] or (existing["tags"] if existing else ""),
                "notes": (row.get("notes") or "").strip()[:2000] or (existing["notes"] if existing else ""),
                "existing_id": existing["id"] if existing else None,
                "line": line,
            })
        except (ValueError, TypeError, OverflowError) as exc:
            errors.append({"line": line, "error": str(exc)})
    return prepared, errors


def import_users_csv(text: str, commit: bool = False) -> dict:
    prepared, errors = parse_users_csv(text)
    result = {"valid": not errors, "rows": len(prepared), "errors": errors, "created": 0, "updated": 0, "dry_run": not commit}
    if errors or not commit:
        return result
    db = get_db()
    affected = []
    db.execute("BEGIN IMMEDIATE")
    try:
        for item in prepared:
            values = {key: value for key, value in item.items() if key not in {"existing_id", "line"}}
            if (
                values["status"] == "active"
                and values["data_limit_gb"] > 0
                and values["data_used_gb"] >= values["data_limit_gb"]
            ):
                values["status"] = "expired"
            if item["existing_id"] is None:
                user_id = create_user(
                    values["username"], values["display_name"], plan_id=values["plan_id"],
                    status=values["status"], expires_at=values["expires_at"],
                    telegram_id=values["telegram_id"], language=values["language"],
                    data_limit_gb=values["data_limit_gb"], notes=values["notes"], tags=values["tags"],
                    _defer_effects=True,
                )
                db.execute("UPDATE users SET data_used_gb = ? WHERE id = ?", (values["data_used_gb"], user_id))
                result["created"] += 1
            else:
                user_id = item["existing_id"]
                db.execute(
                    "UPDATE users SET display_name = ?, status = ?, plan_id = ?, expires_at = ?, "
                    "data_limit_gb = ?, data_used_gb = ?, telegram_id = ?, language = ?, tags = ?, notes = ?, updated_at = ? "
                    "WHERE id = ?",
                    (values["display_name"], values["status"], values["plan_id"], values["expires_at"],
                     values["data_limit_gb"], values["data_used_gb"], values["telegram_id"], values["language"],
                     values["tags"], values["notes"], iso_now(), user_id),
                )
                result["updated"] += 1
            affected.append(user_id)
            audit("admin", "user.csv_imported", f"user_id={user_id} line={item['line']}")
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    # External config/service effects happen only after the database commit.
    from .services import _sync_wireguard_access

    for user_id in affected:
        _sync_wireguard_access(user_id)
    _changed()
    result["dry_run"] = False
    return result


def csv_cell(value: Any) -> str:
    value = "" if value is None else str(value)
    normalized = value.lstrip(" \t\r\n")
    return "'" + value if normalized.startswith(("=", "+", "-", "@")) else value
