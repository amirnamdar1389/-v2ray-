"""Authentication, CSRF and small in-memory rate limiter."""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from functools import wraps

from flask import g, jsonify, redirect, request, session, url_for


_rate_buckets: dict[str, tuple[float, int]] = {}
_rate_lock = threading.Lock()


def _is_admin_api_request() -> bool:
    """Limit Bearer/CSRF handling to routed administrative API views."""
    endpoint = request.endpoint or ""
    return request.path.startswith("/api/admin/") and endpoint.startswith("api.")


def load_admin() -> None:
    admin_id = session.get("admin_id")
    g.admin = None
    if admin_id is None:
        return
    from .db import get_db

    g.admin = get_db().execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if g.admin is None or g.admin["session_version"] != session.get("session_version"):
        session.clear()
        g.admin = None


def load_api_token() -> None:
    """Authenticate an optional Bearer token for the admin JSON API."""
    g.api_token = None
    if not _is_admin_api_request():
        return
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return
    token = authorization[7:].strip()
    if not token or len(token) > 200:
        return
    from .db import get_db, hash_api_token

    row = get_db().execute(
        "SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL",
        (hash_api_token(token),),
    ).fetchone()
    if row is not None:
        g.api_token = row
        from .services import iso_now

        get_db().execute(
            "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
            (iso_now(), row["id"]),
        )


_API_SCOPES = {"read": 0, "write": 1, "admin": 2}


def api_required(scope: str = "read"):
    if scope not in _API_SCOPES:
        raise ValueError(f"Unknown API scope: {scope}")

    def decorator(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            token = g.get("api_token")
            if token is None:
                return jsonify(error="A valid admin API token is required"), 401
            token_scope = token["scope"]
            if token_scope not in _API_SCOPES or _API_SCOPES[token_scope] < _API_SCOPES[scope]:
                return jsonify(error=f"{scope.capitalize()} scope required"), 403
            return view(*args, **kwargs)

        return wrapped_view

    return decorator


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.get("admin") is None:
            return redirect(url_for("web.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped_view


def csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def csrf_protect() -> None:
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    # Admin JSON endpoints authenticate with a bearer token and return JSON
    # errors themselves; browser form endpoints continue to require CSRF.
    if _is_admin_api_request():
        return
    # Signed webhooks use HMAC, timestamp and event-ID verification instead of
    # a browser session/CSRF token. No other public POST endpoint is exempt.
    if request.endpoint == "api.receive_webhook_api" and request.path.startswith("/api/webhooks/"):
        return
    # JSON subscription and health endpoints are GET; Telegram webhook is not
    # exposed by this application.  All browser POST forms carry this token.
    expected = session.get("csrf_token", "")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        from flask import abort

        abort(400, description="Invalid or missing CSRF token")


def rate_limit(key: str, limit: int = 10, window: int = 60) -> bool:
    """Return True when the request is allowed, False when limited."""
    now = time.monotonic()
    identity = f"{request.remote_addr or 'unknown'}:{key}"
    with _rate_lock:
        for bucket, (started, count) in list(_rate_buckets.items()):
            if now - started > window * 4:
                _rate_buckets.pop(bucket, None)
        started, count = _rate_buckets.get(identity, (now, 0))
        if now - started >= window:
            started, count = now, 0
        if count >= limit:
            _rate_buckets[identity] = (started, count)
            return False
        _rate_buckets[identity] = (started, count + 1)
        return True


def init_auth(app) -> None:
    app.before_request(load_admin)
    app.before_request(load_api_token)
    app.before_request(csrf_protect)
