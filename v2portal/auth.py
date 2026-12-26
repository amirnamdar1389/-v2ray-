"""Authentication, CSRF and small in-memory rate limiter."""
from __future__ import annotations

import hmac
import secrets
import threading
import time
from functools import wraps

from flask import g, redirect, request, session, url_for


_rate_buckets: dict[str, tuple[float, int]] = {}
_rate_lock = threading.Lock()


def load_admin() -> None:
    admin_id = session.get("admin_id")
    g.admin = None
    if admin_id is None:
        return
    from .db import get_db

    g.admin = get_db().execute("SELECT * FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if g.admin is None:
        session.clear()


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
    app.before_request(csrf_protect)
