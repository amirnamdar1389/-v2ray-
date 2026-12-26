"""Signed outbound notifications and replay-protected inbound webhooks.

The receiver is an authentication boundary, not a command executor.  It records
an event and returns immediately; applications that need to act on a provider
must add an explicit, audited handler later.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from flask import current_app, jsonify, request

from .db import audit, get_db, set_setting, setting
from .services import iso_now

PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{8,200}$")
ORDER_EVENTS = {
    "order.created",
    "order.approved",
    "order.rejected",
    "order.payment_verified",
    "order.payment_rejected",
}
WEBHOOK_FIELDS = {
    "webhook_enabled",
    "webhook_url",
    "webhook_events",
    "webhook_ttl_seconds",
    "webhook_retention_events",
    "webhook_retention_days",
}


def _boolean(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, str)) and str(value).strip().lower() in {"1", "true", "yes", "on"}:
        return True
    if isinstance(value, (int, str)) and str(value).strip().lower() in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError("webhook_enabled must be a boolean")


def _integer(value, name: str, minimum: int, maximum: int) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= result <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return result


def _events(value) -> list[str]:
    if isinstance(value, str):
        value = [item.strip() for item in value.split(",") if item.strip()]
    if not isinstance(value, list) or not value or len(value) > len(ORDER_EVENTS):
        raise ValueError("webhook_events must be a non-empty list")
    result = sorted(set(value))
    if any(item not in ORDER_EVENTS for item in result):
        raise ValueError("Unsupported webhook event")
    return result


def _url(value: str) -> str:
    value = (value or "").strip()
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("webhook_url must be an HTTPS URL without credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("webhook_url must not contain query parameters or fragments")
    if len(value) > 2000:
        raise ValueError("webhook_url is too long")
    return value


def configure(values: dict) -> dict:
    """Validate the complete settings plan before writing any field."""
    if not isinstance(values, dict):
        raise ValueError("Webhook settings must be an object")
    current_secret = setting("webhook_secret", "")
    candidate_secret = str(values.get("webhook_secret") or "").strip() if "webhook_secret" in values else ""
    if candidate_secret and not 32 <= len(candidate_secret) <= 512:
        raise ValueError("webhook_secret must contain 32-512 characters")
    secret = candidate_secret or current_secret
    enabled = (
        _boolean(values["webhook_enabled"])
        if "webhook_enabled" in values
        else setting("webhook_enabled", "0") == "1"
    )
    if "webhook_url" in values:
        raw_url = values.get("webhook_url", "")
        url = _url(raw_url) if raw_url else ""
    else:
        raw_url = setting("webhook_url", "")
        url = _url(raw_url) if raw_url else ""
    if enabled and not secret:
        raise ValueError("A webhook_secret is required when enabling webhooks")
    if enabled and not url:
        raise ValueError("An HTTPS webhook_url is required when enabling webhooks")
    events = _events(
        values["webhook_events"] if "webhook_events" in values
        else (setting("webhook_events", "") or "order.created,order.approved")
    )
    numbers = {}
    for key, minimum, maximum, default in (
        ("webhook_ttl_seconds", 30, 3600, "300"),
        ("webhook_retention_events", 1, 10000, "1000"),
        ("webhook_retention_days", 1, 365, "30"),
    ):
        raw = values[key] if key in values else setting(key, default)
        numbers[key] = _integer(raw, key, minimum, maximum)
    # No database writes happen until every value has passed validation.
    if candidate_secret:
        set_setting("webhook_secret", candidate_secret)
    set_setting("webhook_enabled", "1" if enabled else "0")
    set_setting("webhook_url", url)
    set_setting("webhook_events", ",".join(events))
    for key, value in numbers.items():
        set_setting(key, str(value))
    audit("admin", "webhook.settings_updated", ",".join(sorted(values)))
    return public_settings()


def public_settings() -> dict:
    raw_url = setting("webhook_url", "")
    try:
        safe_url = _url(raw_url) if raw_url else ""
    except ValueError:
        safe_url = ""
    raw_events = setting("webhook_events", "order.created,order.approved")
    return {
        "enabled": setting("webhook_enabled", "0") == "1" and bool(safe_url) and bool(setting("webhook_secret", "")),
        "url": safe_url,
        "events": [item for item in raw_events.split(",") if item in ORDER_EVENTS],
        "ttl_seconds": int(setting("webhook_ttl_seconds", "300") or 300),
        "retention_events": int(setting("webhook_retention_events", "1000") or 1000),
        "retention_days": int(setting("webhook_retention_days", "30") or 30),
        "secret_configured": bool(setting("webhook_secret", "")),
        "receiver_path": "/api/webhooks/v2portal",
    }


def _signature(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), timestamp.encode("utf-8") + b"." + body, hashlib.sha256).hexdigest()


def _order_payload(order_id: int, event: str) -> dict:
    row = get_db().execute(
        "SELECT id, username, status, payment_status, amount, created_at, updated_at FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if row is None:
        raise ValueError("Order not found")
    return {
        "event": event,
        "order": {
            "id": row["id"],
            "username": row["username"],
            "status": row["status"],
            "payment_status": row["payment_status"],
            "amount": row["amount"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        },
    }


def send_order_webhook(event: str, order_id: int) -> dict | None:
    """Deliver one signed order event; delivery failures never break an order."""
    try:
        selected_events = _events(setting("webhook_events", "") or "order.created,order.approved")
    except (TypeError, ValueError):
        return {"status": "failed", "error": "Invalid webhook event configuration"}
    if setting("webhook_enabled", "0") != "1" or event not in selected_events:
        return None
    raw_url = setting("webhook_url", "")
    secret = setting("webhook_secret", "")
    if not raw_url or not secret:
        return None
    try:
        url = _url(raw_url)
        payload = _order_payload(order_id, event)
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = iso_now()
        event_id = secrets.token_urlsafe(18)
        signature = _signature(secret, timestamp, body)
        db = get_db()
        db.execute(
            "INSERT INTO webhook_events(provider, event_id, event, payload_hash, status, received_at, updated_at) "
            "VALUES ('outbound', ?, ?, ?, 'pending', ?, ?)",
            (event_id, event, hashlib.sha256(body).hexdigest(), timestamp, timestamp),
        )
        req = Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-V2Portal-Event": event,
                "X-V2Portal-Event-ID": event_id,
                "X-V2Portal-Timestamp": timestamp,
                "X-V2Portal-Signature": signature,
            },
        )
        try:
            with urlopen(req, timeout=5) as response:  # nosec B310 - URL is admin-configured HTTPS
                status_code = int(response.status)
            error = ""
            delivery_status = "delivered" if 200 <= status_code < 300 else "failed"
        except Exception as exc:
            status_code = None
            error = str(exc)[:300]
            delivery_status = "failed"
        db.execute(
            "UPDATE webhook_events SET status = ?, response_status = ?, error = ?, updated_at = ? WHERE provider = 'outbound' AND event_id = ?",
            (delivery_status, status_code, error, iso_now(), event_id),
        )
        return {"event_id": event_id, "status": delivery_status, "response_status": status_code}
    except Exception as exc:
        current_app.logger.info("Webhook delivery skipped: %s", str(exc)[:200])
        return {"status": "failed", "error": str(exc)[:200]}


def _timestamp(value: str) -> datetime:
    value = (value or "").strip()
    try:
        if value.isdigit():
            return datetime.fromtimestamp(int(value), tz=timezone.utc)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("Invalid webhook timestamp") from exc


def receive(provider: str):
    """Verify and record an inbound event with replay and freshness checks."""
    if not PROVIDER_RE.fullmatch(provider or ""):
        return jsonify(error="Invalid provider"), 400
    from .auth import rate_limit

    if not rate_limit(f"webhook:{provider}", limit=30, window=60):
        return jsonify(error="Webhook rate limit exceeded"), 429
    secret = setting("webhook_secret", "")
    if not secret:
        return jsonify(error="Webhook receiver is not configured"), 503
    body = request.get_data(cache=True)
    if not body or len(body) > 64 * 1024:
        return jsonify(error="Invalid webhook body"), 400
    event_id = request.headers.get("X-V2Portal-Event-ID", "").strip()
    event = request.headers.get("X-V2Portal-Event", "").strip()[:100]
    timestamp = request.headers.get("X-V2Portal-Timestamp", "").strip()
    supplied = request.headers.get("X-V2Portal-Signature", "").strip()
    if not EVENT_ID_RE.fullmatch(event_id) or not event or not timestamp or not supplied:
        return jsonify(error="Required signed webhook headers are missing"), 400
    try:
        parsed = _timestamp(timestamp)
        ttl = _integer(setting("webhook_ttl_seconds", "300"), "webhook_ttl_seconds", 30, 3600)
        age = abs((datetime.now(timezone.utc) - parsed).total_seconds())
        if age > ttl:
            return jsonify(error="Webhook timestamp is outside the allowed TTL"), 408
        expected = _signature(secret, timestamp, body)
        if not hmac.compare_digest(expected, supplied):
            return jsonify(error="Invalid webhook signature"), 401
        payload_hash = hashlib.sha256(body).hexdigest()
        now = datetime.now(timezone.utc)
        retention_days = _integer(
            setting("webhook_retention_days", "30"), "webhook_retention_days", 1, 365
        )
        replay_expiry = (now + timedelta(seconds=max(ttl, retention_days * 86400))).isoformat()
        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(
                "INSERT INTO webhook_replays(provider, event_id, expires_at) VALUES (?, ?, ?)",
                (provider, event_id, replay_expiry),
            )
            db.execute(
                "INSERT INTO webhook_events(provider, event_id, event, payload_hash, status, received_at, updated_at) "
                "VALUES (?, ?, ?, ?, 'received', ?, ?)",
                (provider, event_id, event, payload_hash, iso_now(), iso_now()),
            )
            db.execute("COMMIT")
        except sqlite3.IntegrityError:
            if db.in_transaction:
                db.execute("ROLLBACK")
            return jsonify(error="Webhook event ID has already been processed"), 409
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
    except sqlite3.IntegrityError:
        return jsonify(error="Webhook event ID has already been processed"), 409
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    audit("webhook", "webhook.received", f"provider={provider} event_id={event_id}")
    return jsonify(received=True, event_id=event_id), 202


def event_list(limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    rows = get_db().execute(
        "SELECT id, provider, event_id, event, status, response_status, error, received_at, updated_at "
        "FROM webhook_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(row) for row in rows]


def prune_events() -> dict:
    db = get_db()
    days = _integer(setting("webhook_retention_days", "30"), "webhook_retention_days", 1, 365)
    maximum = _integer(setting("webhook_retention_events", "1000"), "webhook_retention_events", 1, 10000)
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=days)).isoformat()
    # Keep replay IDs until their own expiry, even if the audit row was
    # removed by the event-count limit.
    db.execute("DELETE FROM webhook_replays WHERE expires_at < ?", (now.isoformat(),))
    db.execute("DELETE FROM webhook_events WHERE received_at < ?", (cutoff,))
    db.execute(
        "DELETE FROM webhook_events WHERE id NOT IN (SELECT id FROM webhook_events ORDER BY id DESC LIMIT ?)",
        (maximum,),
    )
    return {"removed_older_than_days": days, "maximum_events": maximum}
