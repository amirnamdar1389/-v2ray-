"""Administrative UI actions added by the V2PORTAL upgrade."""
from __future__ import annotations

import csv
import io
import json
import secrets
import sqlite3

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import db as database
from .backups import backup_path, create_backup, list_backups
from .auth import login_required
from .i18n import t
from .operations import (
    bulk_order_action,
    bulk_user_action,
    clone_inbound,
    delete_plan,
    duplicate_plan,
    regenerate_inbound_credentials,
    reset_user_usage,
    rotate_credential,
    set_order_admin_note,
    toggle_credential,
    update_inbound_details,
    update_plan,
    update_user_details,
)
from .services import iso_now
from .xray import build_config, regenerate_xray

bp = Blueprint("admin", __name__)


def _user_or_404(user_id: int):
    row = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        abort(404)
    return row


def _inbound_or_404(inbound_id: int):
    row = database.get_db().execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    if row is None:
        abort(404)
    return row


def _csv_response(filename: str, header: list[str], rows: list[list]) -> Response:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(header)
    for row in rows:
        # Prevent spreadsheet formula execution when an administrator exports
        # values that were supplied by a customer.
        writer.writerow([
            "'" + str(value) if str(value).lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) else value
            for value in row
        ])
    response = Response(output.getvalue(), mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = f"attachment; filename={filename}"
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/security")
@login_required
def security_page():
    events = database.get_db().execute(
        "SELECT * FROM login_events ORDER BY id DESC LIMIT 8"
    ).fetchall()
    return render_template("security.html", events=events)


@bp.route("/security/password", methods=["POST"])
@login_required
def security_password():
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    admin = g.admin
    if not check_password_hash(admin["password_hash"], current):
        flash("Current password is incorrect", "error")
    elif len(new) < 12:
        flash("New password must contain at least 12 characters", "error")
    elif new != confirm:
        flash("Password confirmation does not match", "error")
    else:
        db = database.get_db()
        db.execute(
            "UPDATE admins SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
            (generate_password_hash(new), admin["id"]),
        )
        database.audit("admin", "admin.password_changed", f"admin_id={admin['id']}")
        session.clear()
        flash("Password changed. Sign in again with the new password.", "success")
        return redirect(url_for("web.login"))
    return redirect(url_for("admin.security_page"))


@bp.route("/security/revoke", methods=["POST"])
@login_required
def security_revoke():
    database.get_db().execute("UPDATE admins SET session_version = session_version + 1")
    database.audit("admin", "admin.sessions_revoked", f"admin_id={g.admin['id']}")
    session.clear()
    flash("All admin sessions were revoked. Sign in again.", "success")
    return redirect(url_for("web.login"))


@bp.route("/login-logs")
@login_required
def login_logs():
    query = request.args.get("q", "").strip()[:100]
    result = request.args.get("result", "").strip()
    sql = "SELECT * FROM login_events"
    clauses = []
    params = []
    if query:
        clauses.append("(username LIKE ? OR ip_address LIKE ? OR user_agent LIKE ?)")
        params.extend([f"%{query}%"] * 3)
    if result in {"success", "failed"}:
        clauses.append("success = ?")
        params.append(1 if result == "success" else 0)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC LIMIT 300"
    rows = database.get_db().execute(sql, params).fetchall()
    return render_template("login_logs.html", events=rows, query=query, result=result)


@bp.route("/login-logs/export")
@login_required
def login_logs_export():
    rows = database.get_db().execute("SELECT * FROM login_events ORDER BY id DESC LIMIT 5000").fetchall()
    return _csv_response(
        "v2portal-login-events.csv",
        ["id", "username", "ip_address", "user_agent", "success", "created_at"],
        [[row["id"], row["username"], row["ip_address"], row["user_agent"], row["success"], row["created_at"]] for row in rows],
    )


@bp.route("/api-tokens", methods=["GET", "POST"])
@login_required
def api_tokens():
    new_token = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        scope = request.form.get("scope", "read")
        if not name or len(name) > 80:
            flash("Token name is required and must be shorter than 80 characters", "error")
        elif scope not in {"read", "write", "admin"}:
            flash("Invalid token scope", "error")
        else:
            raw_token = "v2p_" + secrets.token_urlsafe(32)
            database.get_db().execute(
                "INSERT INTO api_tokens(name, token_hash, scope, created_at) VALUES (?, ?, ?, ?)",
                (name[:80], database.hash_api_token(raw_token), scope, iso_now()),
            )
            database.audit("admin", "api_token.created", f"name={name[:80]} scope={scope}")
            new_token = raw_token
    rows = database.get_db().execute(
        "SELECT id, name, scope, created_at, last_used_at, revoked_at FROM api_tokens ORDER BY id DESC"
    ).fetchall()
    return render_template("api_tokens.html", tokens=rows, new_token=new_token)


@bp.route("/api-tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
def api_token_revoke(token_id: int):
    database.get_db().execute(
        "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        (iso_now(), token_id),
    )
    database.audit("admin", "api_token.revoked", f"token_id={token_id}")
    flash(t("settings_saved"), "success")
    return redirect(url_for("admin.api_tokens"))


@bp.route("/backups", methods=["GET", "POST"])
@login_required
def backups_page():
    if request.method == "POST":
        try:
            path = create_backup()
            flash(f"Backup created: {path.name}", "success")
        except (OSError, sqlite3.Error) as exc:
            flash(f"Backup failed: {exc}", "error")
        return redirect(url_for("admin.backups_page"))
    return render_template("backups.html", backups=list_backups())


@bp.route("/backups/<filename>")
@login_required
def backup_download(filename: str):
    return send_file(backup_path(filename), as_attachment=True, download_name=filename)


@bp.route("/users/bulk", methods=["POST"])
@login_required
def users_bulk():
    try:
        count = bulk_user_action(
            request.form.get("action", ""),
            [int(value) for value in request.form.getlist("user_ids")],
            days=int(request.form.get("days", 30) or 30),
        )
        flash(f"{count} users updated", "success")
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.users"))


@bp.route("/users/export")
@login_required
def users_export():
    rows = database.get_db().execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    return _csv_response(
        "v2portal-users.csv",
        ["id", "username", "display_name", "status", "plan_id", "expires_at", "data_limit_gb", "data_used_gb", "telegram_id", "language", "tags", "notes", "created_at"],
        [[row[key] for key in ["id", "username", "display_name", "status", "plan_id", "expires_at", "data_limit_gb", "data_used_gb", "telegram_id", "language", "tags", "notes", "created_at"]] for row in rows],
    )


@bp.route("/users/<int:user_id>/credentials/<int:credential_id>/rotate", methods=["POST"])
@login_required
def credential_rotate(user_id: int, credential_id: int):
    _user_or_404(user_id)
    try:
        rotate_credential(user_id, credential_id)
        flash("Credential rotated", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/credentials/<int:credential_id>/toggle", methods=["POST"])
@login_required
def credential_toggle(user_id: int, credential_id: int):
    _user_or_404(user_id)
    try:
        toggle_credential(user_id, credential_id)
        flash(t("settings_saved"), "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/usage-reset", methods=["POST"])
@login_required
def user_usage_reset(user_id: int):
    _user_or_404(user_id)
    try:
        reset_user_usage(user_id)
        flash("Usage counter reset", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/edit-details", methods=["POST"])
@login_required
def user_edit_details(user_id: int):
    _user_or_404(user_id)
    try:
        update_user_details(
            user_id,
            display_name=request.form.get("display_name", ""),
            status=request.form.get("status", "active"),
            plan_id=int(request.form["plan_id"]) if request.form.get("plan_id") else None,
            expires_at=request.form.get("expires_at"),
            data_limit_gb=request.form.get("data_limit_gb", 0),
            telegram_id=request.form.get("telegram_id"),
            language=request.form.get("language", "fa"),
            notes=request.form.get("notes", ""),
            tags=request.form.get("tags", ""),
        )
        flash(t("settings_saved"), "success")
    except (ValueError, TypeError, KeyError, sqlite3.IntegrityError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.user_detail", user_id=user_id))


@bp.route("/inbounds/<int:inbound_id>/edit", methods=["GET", "POST"])
@login_required
def inbound_edit(inbound_id: int):
    inbound = _inbound_or_404(inbound_id)
    if request.method == "POST":
        try:
            values = dict(request.form)
            values["enabled"] = bool(request.form.get("enabled"))
            update_inbound_details(inbound_id, values)
            flash(t("settings_saved"), "success")
            return redirect(url_for("web.inbounds"))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("inbound_form.html", form=request.form, inbound=inbound, editing=True)


@bp.route("/inbounds/<int:inbound_id>/clone", methods=["POST"])
@login_required
def inbound_clone(inbound_id: int):
    _inbound_or_404(inbound_id)
    try:
        clone_inbound(inbound_id)
        flash("Inbound cloned as disabled", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.inbounds"))


@bp.route("/inbounds/export")
@login_required
def inbound_export():
    response = Response(json.dumps(build_config(), ensure_ascii=False, indent=2), mimetype="application/json")
    response.headers["Content-Disposition"] = "attachment; filename=v2portal-xray.json"
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/inbounds/reload", methods=["POST"])
@login_required
def inbound_reload():
    if regenerate_xray():
        if current_app.config.get("RELOAD_XRAY"):
            flash("Xray configuration regenerated and fixed-helper restart succeeded", "success")
        else:
            flash("Xray configuration regenerated; automatic reload is disabled", "success")
    else:
        flash("Xray configuration could not be validated or the fixed-helper reload failed", "error")
    return redirect(url_for("web.inbounds"))


@bp.route("/inbounds/<int:inbound_id>/regenerate-credentials", methods=["POST"])
@login_required
def inbound_regenerate_credentials(inbound_id: int):
    _inbound_or_404(inbound_id)
    try:
        count = regenerate_inbound_credentials(inbound_id)
        flash(f"Credentials regenerated for {count} users", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.inbounds"))


@bp.route("/plans/<int:plan_id>/edit", methods=["GET", "POST"])
@login_required
def plan_edit(plan_id: int):
    plan = database.get_db().execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if plan is None:
        abort(404)
    if request.method == "POST":
        try:
            update_plan(plan_id, request.form)
            flash(t("settings_saved"), "success")
            return redirect(url_for("web.plans"))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("plan_form.html", plan=plan, form=request.form)


@bp.route("/plans/<int:plan_id>/delete", methods=["POST"])
@login_required
def plan_delete(plan_id: int):
    try:
        delete_plan(plan_id)
        flash("Plan deleted", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.plans"))


@bp.route("/plans/<int:plan_id>/duplicate", methods=["POST"])
@login_required
def plan_duplicate(plan_id: int):
    try:
        duplicate_plan(plan_id)
        flash("Plan duplicated as disabled", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.plans"))


@bp.route("/orders/<int:order_id>/note", methods=["POST"])
@login_required
def order_note(order_id: int):
    try:
        set_order_admin_note(order_id, request.form.get("note", ""))
        flash(t("settings_saved"), "success")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.orders"))


@bp.route("/orders/bulk", methods=["POST"])
@login_required
def orders_bulk():
    try:
        count = bulk_order_action(
            request.form.get("action", ""),
            [int(value) for value in request.form.getlist("order_ids")],
            request.form.get("note", ""),
        )
        flash(f"{count} orders updated", "success")
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.orders"))


@bp.route("/orders/export")
@login_required
def orders_export():
    rows = database.get_db().execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
    keys = ["id", "username", "display_name", "telegram_id", "status", "amount", "note", "admin_note", "payment_method", "payment_status", "payment_reference", "created_at"]
    return _csv_response("v2portal-orders.csv", keys, [[row[key] for key in keys] for row in rows])


@bp.route("/audit/export")
@login_required
def audit_export():
    rows = database.get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 5000").fetchall()
    keys = ["id", "actor", "action", "detail", "created_at"]
    return _csv_response("v2portal-audit.csv", keys, [[row[key] for key in keys] for row in rows])
