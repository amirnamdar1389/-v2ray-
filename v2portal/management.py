"""Server, update, TLS, WireGuard and payment-management screens."""
from __future__ import annotations

from flask import Blueprint, Response, current_app, flash, redirect, render_template, request, url_for

from . import db as database
from .auth import login_required
from .panel_tls import configure as configure_tls
from .panel_tls import current_values as tls_values
from .panel_tls import renew as renew_tls
from .panel_tls import status as tls_status
from .server_info import server_info
from .services import set_order_payment
from .updates import check_for_update, status as update_status
from .wireguard import (
    WireGuardError,
    apply_server,
    create_peer,
    create_server,
    delete_peer,
    delete_server,
    list_peers,
    peer_config,
    public_peer,
    rotate_peer,
    set_peer_enabled,
    set_server_enabled,
    status as wireguard_status,
)

bp = Blueprint("management", __name__)


def _apply_enabled() -> bool:
    return bool(current_app.config.get("WIREGUARD_APPLY", False))


def _form_apply() -> bool:
    return _apply_enabled() and request.form.get("apply", "1") == "1"


def _optional_id(value: str) -> int | None:
    if not value:
        return None
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid user or server ID") from exc
    if result < 1:
        raise ValueError("Invalid user or server ID")
    return result


@bp.route("/server")
@login_required
def server_page():
    return render_template("server.html", info=server_info(), update=update_status())


@bp.route("/updates")
@login_required
def updates_page():
    return render_template("updates.html", update=update_status())


@bp.route("/updates/check", methods=["POST"])
@login_required
def updates_check():
    try:
        result = check_for_update()
        if result["available"]:
            flash(f"Update available: {result['version']}", "success")
        elif result["error"]:
            flash(f"Update check failed: {result['error']}", "error")
        else:
            flash("The panel is up to date.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.updates_page"))


@bp.route("/tls")
@login_required
def tls_page():
    return render_template("tls.html", values=tls_values(), tls=tls_status())


@bp.route("/tls/configure", methods=["POST"])
@login_required
def tls_configure():
    try:
        configure_tls(request.form.get("domain", ""), request.form.get("email", ""))
        flash("TLS configuration completed. Verify the certificate in the status card.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.tls_page"))


@bp.route("/tls/renew", methods=["POST"])
@login_required
def tls_renew():
    try:
        renew_tls(request.form.get("domain", ""))
        flash("Certificate renewal completed.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.tls_page"))


@bp.route("/wireguard")
@login_required
def wireguard_page():
    return render_template(
        "wireguard.html",
        wg=wireguard_status(),
        peers=[public_peer(row) for row in list_peers()],
        apply_enabled=_apply_enabled(),
    )


@bp.route("/wireguard/servers/new", methods=["GET", "POST"])
@login_required
def wireguard_server_new():
    if request.method == "POST":
        try:
            server_id = create_server(
                request.form.get("name", ""),
                listen_port=request.form.get("listen_port", ""),
                address=request.form.get("address", ""),
                endpoint=request.form.get("endpoint", ""),
                dns=request.form.get("dns", ""),
                enabled=request.form.get("enabled") == "1",
                apply=_form_apply(),
            )
            flash(f"WireGuard server {server_id} created; review its apply status.", "success")
            return redirect(url_for("management.wireguard_page"))
        except (ValueError, OSError) as exc:
            flash(str(exc), "error")
    return render_template("wireguard_server_form.html", form=request.form, apply_enabled=_apply_enabled())


@bp.route("/wireguard/servers/<int:server_id>/apply", methods=["POST"])
@login_required
def wireguard_server_apply(server_id: int):
    try:
        result = apply_server(server_id)
        flash(f"WireGuard server {server_id}: {result}", "success" if result == "applied" else "error")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/servers/<int:server_id>/toggle", methods=["POST"])
@login_required
def wireguard_server_toggle(server_id: int):
    try:
        row = database.get_db().execute("SELECT enabled FROM wireguard_servers WHERE id = ?", (server_id,)).fetchone()
        if row is None:
            raise WireGuardError("WireGuard server not found")
        set_server_enabled(server_id, not bool(row["enabled"]), apply=_apply_enabled())
        flash("WireGuard server updated.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/servers/<int:server_id>/delete", methods=["POST"])
@login_required
def wireguard_server_delete(server_id: int):
    try:
        delete_server(server_id, apply=_apply_enabled())
        flash("WireGuard server deleted.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/servers/<int:server_id>/peers/new", methods=["GET", "POST"])
@login_required
def wireguard_peer_new(server_id: int):
    if request.method == "POST":
        try:
            peer_id = create_peer(
                server_id,
                user_id=_optional_id(request.form.get("user_id", "")),
                name=request.form.get("name", ""),
                allowed_ips=request.form.get("allowed_ips", ""),
                enabled=request.form.get("enabled") == "1",
                apply=_form_apply(),
            )
            flash(f"WireGuard peer {peer_id} created.", "success")
            return redirect(url_for("management.wireguard_page"))
        except (ValueError, OSError) as exc:
            flash(str(exc), "error")
    users = database.get_db().execute("SELECT id, username FROM users ORDER BY username").fetchall()
    return render_template(
        "wireguard_peer_form.html",
        form=request.form,
        server_id=server_id,
        users=users,
        apply_enabled=_apply_enabled(),
    )


@bp.route("/wireguard/peers/<int:peer_id>/toggle", methods=["POST"])
@login_required
def wireguard_peer_toggle(peer_id: int):
    try:
        row = database.get_db().execute("SELECT enabled FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
        if row is None:
            raise WireGuardError("WireGuard peer not found")
        set_peer_enabled(peer_id, not bool(row["enabled"]), apply=_apply_enabled())
        flash("WireGuard peer updated.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/peers/<int:peer_id>/rotate", methods=["POST"])
@login_required
def wireguard_peer_rotate(peer_id: int):
    try:
        rotate_peer(peer_id, apply=_apply_enabled())
        flash("Peer keys rotated; download the new client configuration.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/peers/<int:peer_id>/delete", methods=["POST"])
@login_required
def wireguard_peer_delete(peer_id: int):
    try:
        delete_peer(peer_id, apply=_apply_enabled())
        flash("WireGuard peer deleted.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("management.wireguard_page"))


@bp.route("/wireguard/peers/<int:peer_id>/config")
@login_required
def wireguard_peer_config(peer_id: int):
    row = database.get_db().execute("SELECT server_id FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
    if row is None:
        return render_template("error.html", code=404, message="Peer not found"), 404
    try:
        config = peer_config(row["server_id"], peer_id)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("management.wireguard_page"))
    response = Response(config, mimetype="text/plain; charset=utf-8")
    response.headers["Content-Disposition"] = f"attachment; filename=wg-peer-{peer_id}.conf"
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/orders/<int:order_id>/payment", methods=["POST"])
@login_required
def order_payment(order_id: int):
    try:
        set_order_payment(
            order_id,
            request.form.get("action", ""),
            request.form.get("reference", ""),
        )
        flash("Payment review saved.", "success")
    except (ValueError, TypeError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.orders"))
