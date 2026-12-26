"""Flask web application for the V2PORTAL admin panel."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlparse

from flask import (
    Blueprint,
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from . import __version__
from . import db as database
from .auth import csrf_token, init_auth, login_required, rate_limit
from .config import ROOT_DIR, Settings
from .i18n import t
from .services import (
    approve_order,
    create_inbound,
    create_order,
    create_user,
    dashboard_stats,
    delete_user,
    iso_now,
    normalise_expiry,
    reject_order,
    rotate_subscription,
    set_user_status,
    update_panel_settings,
    upgrade_user,
    user_is_active,
)
from .xray import regenerate_xray, subscription_base64, subscription_links

bp = Blueprint("web", __name__)
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def _safe_next(value: str | None) -> str | None:
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return None
    parsed = urlparse(value)
    if parsed.netloc or parsed.scheme:
        return None
    return value


def _plans() -> list[sqlite3.Row]:
    return database.get_db().execute("SELECT * FROM plans WHERE active = 1 ORDER BY id").fetchall()


def _user_or_404(user_id: int) -> sqlite3.Row:
    user = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


def _inbound_or_404(inbound_id: int) -> sqlite3.Row:
    inbound = database.get_db().execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    if inbound is None:
        abort(404)
    return inbound


def _parse_plan(value: str | None) -> int | None:
    if not value:
        return None
    try:
        plan_id = int(value)
    except ValueError as exc:
        raise ValueError("Invalid plan") from exc
    if not database.get_db().execute("SELECT 1 FROM plans WHERE id = ?", (plan_id,)).fetchone():
        raise ValueError("Invalid plan")
    return plan_id


def _parse_settings(value: str) -> dict:
    try:
        parsed = json.loads(value or "{}")
    except json.JSONDecodeError as exc:
        raise ValueError("Settings must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Settings must be a JSON object")
    return parsed


@bp.app_context_processor
def inject_globals():
    if "lang" not in session:
        session["lang"] = database.setting("language", "fa")
    language = session.get("lang", "fa")
    if language not in {"fa", "en"}:
        language = "fa"
        session["lang"] = language
    return {
        "t": t,
        "csrf_token": csrf_token,
        "current_admin": g.get("admin"),
        "current_language": language,
        "app_version": current_version(),
    }


def current_version() -> str:
    return __version__


@bp.after_request
def security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    if request.is_secure or current_secure_cookies():
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.endpoint and request.endpoint.startswith("web.") and request.endpoint not in {
        "web.subscription",
        "web.subscription_json",
        "web.health",
        "web.buy",
        "web.login",
        "web.language",
    }:
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def current_secure_cookies() -> bool:
    from flask import current_app

    return bool(current_app.config.get("SESSION_COOKIE_SECURE"))


@bp.route("/")
def index():
    if g.get("admin"):
        return redirect(url_for("web.dashboard"))
    return redirect(url_for("web.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("admin"):
        return redirect(url_for("web.dashboard"))
    next_url = _safe_next(request.values.get("next"))
    if request.method == "POST":
        if not rate_limit("login", limit=8, window=60):
            flash(t("invalid_login"), "error")
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            admin = database.get_db().execute(
                "SELECT * FROM admins WHERE username = ?", (username,)
            ).fetchone()
            if admin and check_password_hash(admin["password_hash"], password):
                session.clear()
                session["admin_id"] = admin["id"]
                session["lang"] = database.setting("language", "fa")
                session["csrf_token"] = csrf_token()
                return redirect(next_url or url_for("web.dashboard"))
            flash(t("invalid_login"), "error")
    return render_template("login.html", next_url=next_url)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("web.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    db = database.get_db()
    stats = dashboard_stats()
    recent_users = db.execute("SELECT * FROM users ORDER BY id DESC LIMIT 6").fetchall()
    recent_orders = db.execute(
        "SELECT o.*, p.name AS plan_name FROM orders o LEFT JOIN plans p ON p.id = o.plan_id "
        "ORDER BY o.id DESC LIMIT 6"
    ).fetchall()
    return render_template(
        "dashboard.html",
        stats=stats,
        recent_users=recent_users,
        recent_orders=recent_orders,
        xray_ready=Path(current_xray_config()).exists(),
    )


def current_xray_config() -> str:
    from flask import current_app

    return current_app.config["XRAY_CONFIG"]


@bp.route("/users")
@login_required
def users():
    db = database.get_db()
    query = request.args.get("q", "").strip()[:100]
    status = request.args.get("status", "").strip()
    sql = "SELECT u.*, p.name AS plan_name FROM users u LEFT JOIN plans p ON p.id = u.plan_id"
    clauses = []
    params: list = []
    if query:
        clauses.append("(u.username LIKE ? OR u.display_name LIKE ?)")
        params.extend([f"%{query}%", f"%{query}%"])
    if status in {"pending", "active", "disabled", "expired"}:
        clauses.append("u.status = ?")
        params.append(status)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY u.id DESC"
    rows = db.execute(sql, params).fetchall()
    return render_template("users.html", users=rows, query=query, status=status)


@bp.route("/users/new", methods=["GET", "POST"])
@login_required
def user_new():
    if request.method == "POST":
        try:
            user_id = create_user(
                request.form.get("username", ""),
                request.form.get("display_name", ""),
                plan_id=_parse_plan(request.form.get("plan_id")),
                status=request.form.get("status", "active"),
                expires_at=request.form.get("expires_at"),
                telegram_id=request.form.get("telegram_id", "").strip() or None,
                data_limit_gb=request.form.get("data_limit_gb", "0") or 0,
            )
            flash(t("user_created"), "success")
            return redirect(url_for("web.user_detail", user_id=user_id))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("user_form.html", plans=_plans(), form=request.form, user=None)


@bp.route("/users/<int:user_id>")
@login_required
def user_detail(user_id: int):
    user = _user_or_404(user_id)
    db = database.get_db()
    credentials = db.execute(
        "SELECT c.*, i.name AS inbound_name, i.protocol FROM user_credentials c "
        "JOIN inbounds i ON i.id = c.inbound_id WHERE c.user_id = ? ORDER BY i.id",
        (user_id,),
    ).fetchall()
    orders = db.execute("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user_id,)).fetchall()
    subscription_url = url_for("web.subscription", token=user["subscription_token"], _external=True)
    return render_template(
        "user_detail.html",
        user=user,
        credentials=credentials,
        orders=orders,
        subscription_url=subscription_url,
        active=user_is_active(user),
        plans=_plans(),
    )


@bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
def user_edit(user_id: int):
    user = _user_or_404(user_id)
    if request.method == "POST":
        try:
            new_status = request.form.get("status", user["status"])
            if new_status not in {"pending", "active", "disabled", "expired"}:
                raise ValueError("Invalid user status")
            expires_at = normalise_expiry(request.form.get("expires_at"))
            plan_id = _parse_plan(request.form.get("plan_id"))
            if plan_id is not None and not database.get_db().execute(
                "SELECT 1 FROM plans WHERE id = ?", (plan_id,)
            ).fetchone():
                raise ValueError("Invalid plan")
            data_limit = max(0, float(request.form.get("data_limit_gb", "0") or 0))
            db = database.get_db()
            db.execute(
                "UPDATE users SET display_name = ?, status = ?, plan_id = ?, expires_at = ?, "
                "data_limit_gb = ?, updated_at = ? WHERE id = ?",
                (
                    request.form.get("display_name", "").strip()[:120],
                    new_status,
                    plan_id,
                    expires_at,
                    data_limit,
                    iso_now(),
                    user_id,
                ),
            )
            database.audit("admin", "user.updated", f"user_id={user_id}")
            regenerate_xray()
            flash(t("settings_saved"), "success")
            return redirect(url_for("web.user_detail", user_id=user_id))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("user_form.html", plans=_plans(), form=request.form, user=user)


@bp.route("/users/<int:user_id>/upgrade", methods=["POST"])
@login_required
def user_upgrade(user_id: int):
    _user_or_404(user_id)
    try:
        upgrade_user(user_id, int(request.form.get("plan_id", "0")))
        flash(t("settings_saved"), "success")
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@login_required
def user_toggle(user_id: int):
    user = _user_or_404(user_id)
    new_status = "disabled" if user["status"] == "active" else "active"
    set_user_status(user_id, new_status)
    flash(t("settings_saved"), "success")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/rotate", methods=["POST"])
@login_required
def user_rotate(user_id: int):
    _user_or_404(user_id)
    rotate_subscription(user_id)
    flash(t("rotated"), "success")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
def user_delete(user_id: int):
    _user_or_404(user_id)
    delete_user(user_id)
    flash(t("settings_saved"), "success")
    return redirect(url_for("web.users"))


@bp.route("/inbounds")
@login_required
def inbounds():
    rows = database.get_db().execute(
        "SELECT i.*, COUNT(c.id) AS credential_count FROM inbounds i "
        "LEFT JOIN user_credentials c ON c.inbound_id = i.id GROUP BY i.id ORDER BY i.id DESC"
    ).fetchall()
    return render_template("inbounds.html", inbounds=rows)


@bp.route("/inbounds/new", methods=["GET", "POST"])
@login_required
def inbound_new():
    if request.method == "POST":
        try:
            create_inbound(
                request.form.get("name", ""),
                request.form.get("protocol", ""),
                request.form.get("port"),
                listen=request.form.get("listen", "0.0.0.0"),
                network=request.form.get("network", "tcp,udp"),
                security=request.form.get("security", "none"),
                tls_domain=request.form.get("tls_domain", ""),
                inbound_uuid=request.form.get("uuid", ""),
                password=request.form.get("password", ""),
                cipher=request.form.get("cipher", "aes-256-gcm"),
                settings=_parse_settings(request.form.get("settings_json", "{}")),
                enabled=bool(request.form.get("enabled")),
            )
            flash(t("inbound_created"), "success")
            return redirect(url_for("web.inbounds"))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("inbound_form.html", form=request.form)


@bp.route("/inbounds/<int:inbound_id>/toggle", methods=["POST"])
@login_required
def inbound_toggle(inbound_id: int):
    inbound = _inbound_or_404(inbound_id)
    db = database.get_db()
    enabled = 0 if inbound["enabled"] else 1
    db.execute("UPDATE inbounds SET enabled = ? WHERE id = ?", (enabled, inbound_id))
    if enabled:
        from .services import create_credentials_for_user

        for user in db.execute("SELECT id FROM users").fetchall():
            create_credentials_for_user(user["id"])
    database.audit("admin", "inbound.toggled", f"inbound_id={inbound_id} enabled={enabled}")
    regenerate_xray()
    flash(t("settings_saved"), "success")
    return redirect(url_for("web.inbounds"))


@bp.route("/inbounds/<int:inbound_id>/delete", methods=["POST"])
@login_required
def inbound_delete(inbound_id: int):
    _inbound_or_404(inbound_id)
    database.get_db().execute("DELETE FROM inbounds WHERE id = ?", (inbound_id,))
    database.audit("admin", "inbound.deleted", f"inbound_id={inbound_id}")
    regenerate_xray()
    flash(t("settings_saved"), "success")
    return redirect(url_for("web.inbounds"))


@bp.route("/orders")
@login_required
def orders():
    status = request.args.get("status", "").strip()
    sql = "SELECT o.*, p.name AS plan_name, u.username AS linked_username FROM orders o "
    sql += "LEFT JOIN plans p ON p.id = o.plan_id LEFT JOIN users u ON u.id = o.user_id"
    params = []
    if status in {"pending", "approved", "rejected"}:
        sql += " WHERE o.status = ?"
        params.append(status)
    sql += " ORDER BY o.id DESC"
    rows = database.get_db().execute(sql, params).fetchall()
    return render_template("orders.html", orders=rows, status=status)


@bp.route("/orders/<int:order_id>/approve", methods=["POST"])
@login_required
def order_approve(order_id: int):
    try:
        approve_order(order_id)
        flash(t("order_approved"), "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.orders"))


@bp.route("/orders/<int:order_id>/reject", methods=["POST"])
@login_required
def order_reject(order_id: int):
    try:
        reject_order(order_id, request.form.get("note", ""))
        flash(t("order_rejected"), "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.orders"))


@bp.route("/plans")
@login_required
def plans():
    rows = database.get_db().execute("SELECT * FROM plans ORDER BY id").fetchall()
    return render_template("plans.html", plans=rows)


@bp.route("/plans/new", methods=["POST"])
@login_required
def plan_new():
    try:
        name = request.form.get("name", "").strip()
        if not name:
            raise ValueError(t("required"))
        price = max(0, float(request.form.get("price", "0") or 0))
        duration = int(request.form.get("duration_days", "30") or 0)
        data_limit = max(0, float(request.form.get("data_limit_gb", "0") or 0))
        if duration < 0:
            raise ValueError("Duration cannot be negative")
        database.get_db().execute(
            "INSERT INTO plans(name, name_en, price, duration_days, data_limit_gb, active, created_at) "
            "VALUES (?, ?, ?, ?, ?, 1, ?)",
            (name[:80], request.form.get("name_en", "").strip()[:80], price, duration, data_limit, iso_now()),
        )
        flash(t("settings_saved"), "success")
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.plans"))


@bp.route("/plans/<int:plan_id>/toggle", methods=["POST"])
@login_required
def plan_toggle(plan_id: int):
    db = database.get_db()
    plan = db.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if plan is None:
        abort(404)
    db.execute("UPDATE plans SET active = ? WHERE id = ?", (0 if plan["active"] else 1, plan_id))
    flash(t("settings_saved"), "success")
    return redirect(url_for("web.plans"))


@bp.route("/audit")
@login_required
def audit_page():
    rows = database.get_db().execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT 200"
    ).fetchall()
    return render_template("audit.html", entries=rows)


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    if request.method == "POST":
        domain = request.form.get("subscription_domain", "").strip()
        if domain and not DOMAIN_RE.fullmatch(domain):
            flash("Invalid domain", "error")
            return redirect(url_for("web.settings_page"))
        support_url = request.form.get("support_url", "").strip()
        if support_url:
            parsed_support = urlparse(support_url)
            if parsed_support.scheme not in {"http", "https"} or not parsed_support.netloc:
                flash("Support URL must use http or https", "error")
                return redirect(url_for("web.settings_page"))
        values = {
            "company_name": request.form.get("company_name", ""),
            "subscription_domain": domain,
            "support_url": support_url,
            "language": request.form.get("language", "fa"),
            "telegram_bot_username": request.form.get("telegram_bot_username", ""),
            "payment_instructions": request.form.get("payment_instructions", ""),
        }
        update_panel_settings(values)
        session["lang"] = values["language"]
        flash(t("settings_saved"), "success")
        return redirect(url_for("web.settings_page"))
    keys = [
        "company_name",
        "subscription_domain",
        "support_url",
        "language",
        "telegram_bot_username",
        "payment_instructions",
    ]
    values = {key: database.setting(key, "") for key in keys}
    return render_template("settings.html", values=values)


@bp.route("/buy", methods=["GET", "POST"])
def buy():
    if request.method == "POST":
        if not rate_limit("buy", limit=5, window=300):
            flash(t("required"), "error")
            return render_template("buy.html", plans=_plans(), success=False), 429
        try:
            order_id = create_order(
                int(request.form.get("plan_id", "0")),
                request.form.get("username", ""),
                request.form.get("display_name", ""),
                request.form.get("telegram_id", "").strip() or None,
                request.form.get("note", ""),
            )
            return render_template("buy.html", plans=_plans(), success=True, order_id=order_id), 201
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    instructions = database.setting("payment_instructions", "")
    return render_template("buy.html", plans=_plans(), success=False, instructions=instructions)


@bp.route("/s/<token>")
def subscription(token: str):
    user = database.get_db().execute(
        "SELECT * FROM users WHERE subscription_token = ?", (token,)
    ).fetchone()
    if not user or not user_is_active(user):
        abort(404)
    if request.args.get("format") == "json":
        return subscription_json_for_user(user)
    payload = subscription_base64(user["id"])
    response = Response(payload, mimetype="text/plain")
    response.headers["Cache-Control"] = "no-store"
    return response


def subscription_json_for_user(user: sqlite3.Row) -> Response:
    links = subscription_links(user["id"])
    return jsonify(
        {
            "username": user["username"],
            "status": "active" if user_is_active(user) else user["status"],
            "expires_at": user["expires_at"],
            "links": links,
        }
    )


@bp.route("/api/subscription/<token>")
def subscription_json(token: str):
    user = database.get_db().execute(
        "SELECT * FROM users WHERE subscription_token = ?", (token,)
    ).fetchone()
    if not user or not user_is_active(user):
        abort(404)
    return subscription_json_for_user(user)


@bp.route("/api/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "V2PORTAL",
            "version": current_version(),
            "xray_config_exists": Path(current_xray_config()).exists(),
        }
    )


@bp.route("/lang/<language>")
def language(language: str):
    if language not in {"fa", "en"}:
        abort(404)
    session["lang"] = language
    destination = _safe_next(request.args.get("next")) or (
        url_for("web.dashboard") if g.get("admin") else url_for("web.buy")
    )
    return redirect(destination)


@bp.route("/favicon.svg")
def favicon():
    return redirect(url_for("static", filename="icons/favicon.svg"))


@bp.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", t("required"))), 400


@bp.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message=t("not_found")), 404


@bp.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message=t("access_denied")), 403


def create_app(test_config: dict | None = None) -> Flask:
    settings = Settings()
    app = Flask(
        __name__,
        template_folder=str(ROOT_DIR / "templates"),
        static_folder=str(ROOT_DIR / "static"),
    )
    app.config.update(settings.as_flask_config())
    if test_config:
        app.config.update(test_config)
    app.config["TESTING"] = bool(test_config and test_config.get("TESTING"))
    if app.config.get("TRUST_PROXY"):
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    database.init_app(app)
    init_auth(app)
    app.register_blueprint(bp)

    @app.errorhandler(500)
    def internal_error(_error):
        app.logger.exception("Unhandled application error")
        return render_template("error.html", code=500, message="Internal server error"), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host=app.config["PANEL_HOST"], port=app.config["PANEL_PORT"], debug=False)
