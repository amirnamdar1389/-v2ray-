"""Bearer-token protected JSON API for administrative integrations."""
from __future__ import annotations

import sqlite3
from functools import wraps

from flask import Blueprint, g, jsonify, request

from . import db as database
from .auth import api_required
from .operations import (
    bulk_order_action,
    bulk_user_action,
    update_inbound_details,
    update_plan,
    update_user_details,
    user_payload,
)
from .services import (
    approve_order,
    create_inbound,
    create_order,
    create_user,
    dashboard_stats,
    delete_user,
    reject_order,
)

bp = Blueprint("api", __name__)


def _body() -> dict:
    # Empty bodies are useful for actions such as order approval.  If a body is
    # supplied, however, silently turning malformed JSON into an empty object
    # would make updates appear to succeed without changing anything.
    if not request.data:
        return {}
    if not request.is_json:
        raise ValueError("Content-Type must be application/json")
    value = request.get_json(silent=True)
    if value is None:
        raise ValueError("Invalid JSON body")
    if not isinstance(value, dict):
        raise ValueError("JSON body must be an object")
    return value


def _optional_int(value, field: str) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc


def _language(value) -> str:
    if value not in {"fa", "en"}:
        raise ValueError("language must be fa or en")
    return value


def _boolean(value, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field} must be a boolean")
    return value


def _errors(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except PermissionError as exc:
            return jsonify(error=str(exc)), 403
        except (ValueError, TypeError, OverflowError, sqlite3.IntegrityError) as exc:
            return jsonify(error=str(exc)), 400

    return wrapped


def _apply_requested(value: dict) -> bool:
    requested = _boolean(value.get("apply", False), "apply")
    if requested and g.api_token["scope"] != "admin":
        raise PermissionError("Admin scope required to apply or remove services")
    return requested


@bp.route("/api/admin/stats")
@api_required()
@_errors
def stats():
    result = dashboard_stats()
    result["failed_logins"] = database.get_db().execute(
        "SELECT COUNT(*) FROM login_events WHERE success = 0"
    ).fetchone()[0]
    return jsonify(result)


@bp.route("/api/admin/users", methods=["GET"])
@api_required()
@_errors
def users_list():
    query = request.args.get("q", "").strip()[:100]
    status = request.args.get("status", "").strip()
    sql = "SELECT * FROM users"
    clauses = []
    params = []
    if query:
        clauses.append("(username LIKE ? OR display_name LIKE ? OR tags LIKE ? OR notes LIKE ?)")
        params.extend([f"%{query}%"] * 4)
    if status in {"pending", "active", "disabled", "expired"}:
        clauses.append("status = ?")
        params.append(status)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC LIMIT 500"
    rows = database.get_db().execute(sql, params).fetchall()
    return jsonify(users=[user_payload(row) for row in rows], count=len(rows))


@bp.route("/api/admin/users", methods=["POST"])
@api_required("write")
@_errors
def users_create():
    value = _body()
    user_id = create_user(
        value.get("username", ""),
        value.get("display_name", ""),
        plan_id=_optional_int(value.get("plan_id"), "plan_id"),
        status=value.get("status", "active"),
        expires_at=value.get("expires_at"),
        telegram_id=value.get("telegram_id") or None,
        language=_language(value.get("language", "fa")),
        data_limit_gb=value.get("data_limit_gb", 0),
        notes=value.get("notes", ""),
        tags=value.get("tags", ""),
    )
    row = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return jsonify(user=user_payload(row)), 201


@bp.route("/api/admin/users/<int:user_id>", methods=["GET"])
@api_required()
@_errors
def users_get(user_id: int):
    row = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        return jsonify(error="User not found"), 404
    credentials = database.get_db().execute(
        "SELECT id, inbound_id, port, enabled, created_at FROM user_credentials WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    return jsonify(user=user_payload(row), credentials=[dict(item) for item in credentials])


@bp.route("/api/admin/users/<int:user_id>", methods=["PATCH", "PUT"])
@api_required("write")
@_errors
def users_update(user_id: int):
    row = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        return jsonify(error="User not found"), 404
    value = _body()
    update_user_details(
        user_id,
        display_name=value.get("display_name", row["display_name"]),
        status=value.get("status", row["status"]),
        plan_id=_optional_int(value.get("plan_id", row["plan_id"]), "plan_id"),
        expires_at=value.get("expires_at", row["expires_at"]),
        data_limit_gb=value.get("data_limit_gb", row["data_limit_gb"]),
        telegram_id=value.get("telegram_id", row["telegram_id"]),
        language=_language(value.get("language", row["language"])),
        notes=value.get("notes", row["notes"]),
        tags=value.get("tags", row["tags"]),
    )
    row = database.get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return jsonify(user=user_payload(row))


@bp.route("/api/admin/users/<int:user_id>", methods=["DELETE"])
@api_required("write")
@_errors
def users_delete(user_id: int):
    if not database.get_db().execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone():
        return jsonify(error="User not found"), 404
    delete_user(user_id)
    return jsonify(ok=True)


@bp.route("/api/admin/users/bulk", methods=["POST"])
@api_required("write")
@_errors
def users_bulk():
    value = _body()
    count = bulk_user_action(
        value.get("action", ""),
        value.get("user_ids", []),
        days=int(value.get("days", 30)),
    )
    return jsonify(ok=True, count=count)


@bp.route("/api/admin/inbounds", methods=["GET"])
@api_required()
@_errors
def inbounds_list():
    rows = database.get_db().execute("SELECT * FROM inbounds ORDER BY id DESC").fetchall()
    return jsonify(inbounds=[dict(row) for row in rows], count=len(rows))


@bp.route("/api/admin/inbounds", methods=["POST"])
@api_required("write")
@_errors
def inbounds_create():
    value = _body()
    inbound_id = create_inbound(
        value.get("name", ""),
        value.get("protocol", ""),
        value.get("port"),
        listen=value.get("listen", "0.0.0.0"),
        network=value.get("network", "tcp,udp"),
        security=value.get("security", "none"),
        tls_domain=value.get("tls_domain", ""),
        inbound_uuid=value.get("uuid", ""),
        password=value.get("password", ""),
        cipher=value.get("cipher", "aes-256-gcm"),
        settings=value.get("settings", {}),
        enabled=_boolean(value.get("enabled", True), "enabled"),
    )
    row = database.get_db().execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    return jsonify(inbound=dict(row)), 201


@bp.route("/api/admin/inbounds/<int:inbound_id>", methods=["PATCH", "PUT"])
@api_required("write")
@_errors
def inbounds_update(inbound_id: int):
    row = database.get_db().execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    if row is None:
        return jsonify(error="Inbound not found"), 404
    value = _body()
    if "enabled" in value:
        _boolean(value["enabled"], "enabled")
    merged = dict(row)
    merged.update(value)
    if "settings" in value and "settings_json" not in value:
        import json

        merged["settings_json"] = json.dumps(value["settings"], ensure_ascii=False)
    update_inbound_details(inbound_id, merged)
    row = database.get_db().execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
    return jsonify(inbound=dict(row))


@bp.route("/api/admin/orders", methods=["POST"])
@api_required("write")
@_errors
def orders_create():
    value = _body()
    order_id = create_order(
        _optional_int(value.get("plan_id"), "plan_id"),
        value.get("username", ""),
        value.get("display_name", ""),
        value.get("telegram_id") or None,
        value.get("note", ""),
        payment_method=value.get("payment_method", "manual"),
        payment_reference=value.get("payment_reference", ""),
    )
    row = database.get_db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return jsonify(order=dict(row)), 201


@bp.route("/api/admin/orders", methods=["GET"])
@api_required()
@_errors
def orders_list():
    status = request.args.get("status", "").strip()
    sql = "SELECT o.*, p.name AS plan_name FROM orders o LEFT JOIN plans p ON p.id = o.plan_id"
    params = []
    if status in {"pending", "approved", "rejected"}:
        sql += " WHERE o.status = ?"
        params.append(status)
    sql += " ORDER BY o.id DESC LIMIT 500"
    rows = database.get_db().execute(sql, params).fetchall()
    return jsonify(orders=[dict(row) for row in rows], count=len(rows))


@bp.route("/api/admin/orders/<int:order_id>/approve", methods=["POST"])
@api_required("write")
@_errors
def order_approve(order_id: int):
    approve_order(order_id)
    return jsonify(ok=True)


@bp.route("/api/admin/orders/<int:order_id>/reject", methods=["POST"])
@api_required("write")
@_errors
def order_reject(order_id: int):
    reject_order(order_id, _body().get("note", ""))
    return jsonify(ok=True)


@bp.route("/api/admin/orders/bulk", methods=["POST"])
@api_required("write")
@_errors
def orders_bulk():
    value = _body()
    count = bulk_order_action(value.get("action", ""), value.get("order_ids", []), value.get("note", ""))
    return jsonify(ok=True, count=count)


@bp.route("/api/admin/orders/<int:order_id>/payment", methods=["POST"])
@api_required("write")
@_errors
def order_payment_review(order_id: int):
    from .services import set_order_payment

    value = _body()
    set_order_payment(order_id, value.get("action", ""), value.get("reference", ""))
    return jsonify(ok=True)


@bp.route("/api/admin/server")
@api_required()
@_errors
def server_overview():
    from .server_info import server_info
    from .updates import status as update_status

    return jsonify(server=server_info(), update=update_status())


@bp.route("/api/admin/updates")
@api_required()
@_errors
def updates_status():
    from .updates import status

    return jsonify(update=status())


@bp.route("/api/admin/updates/check", methods=["POST"])
@api_required("write")
@_errors
def updates_check():
    from .updates import check_for_update

    return jsonify(update=check_for_update())


@bp.route("/api/admin/tls")
@api_required()
@_errors
def tls_status_api():
    from .panel_tls import status

    return jsonify(tls=status())


@bp.route("/api/admin/tls/configure", methods=["POST"])
@api_required("admin")
@_errors
def tls_configure_api():
    from .panel_tls import configure

    value = _body()
    return jsonify(tls=configure(value.get("domain", ""), value.get("email", "")))


@bp.route("/api/admin/tls/renew", methods=["POST"])
@api_required("admin")
@_errors
def tls_renew_api():
    from .panel_tls import renew

    value = _body()
    return jsonify(tls=renew(value.get("domain", "")))


def _wg_server(row) -> dict:
    value = dict(row)
    value.pop("private_key", None)
    return value


def _wg_peer(row) -> dict:
    value = dict(row)
    value.pop("private_key", None)
    value.pop("preshared_key", None)
    return value


@bp.route("/api/admin/wireguard/servers", methods=["GET"])
@api_required()
@_errors
def wireguard_servers_list():
    from .wireguard import list_servers

    return jsonify(servers=[_wg_server(row) for row in list_servers()])


@bp.route("/api/admin/wireguard/servers", methods=["POST"])
@api_required("write")
@_errors
def wireguard_server_create():
    from .wireguard import create_server

    value = _body()
    server_id = create_server(
        value.get("name", ""),
        listen_port=_optional_int(value.get("listen_port"), "listen_port"),
        address=value.get("address", ""),
        endpoint=value.get("endpoint", ""),
        dns=value.get("dns", ""),
        enabled=_boolean(value.get("enabled", True), "enabled"),
        apply=_apply_requested(value),
    )
    row = database.get_db().execute("SELECT * FROM wireguard_servers WHERE id = ?", (server_id,)).fetchone()
    return jsonify(server=_wg_server(row)), 201


@bp.route("/api/admin/wireguard/servers/<int:server_id>", methods=["GET"])
@api_required()
@_errors
def wireguard_server_get(server_id: int):
    from .wireguard import list_servers

    row = next((item for item in list_servers() if item["id"] == server_id), None)
    if row is None:
        return jsonify(error="WireGuard server not found"), 404
    return jsonify(server=_wg_server(row))


@bp.route("/api/admin/wireguard/servers/<int:server_id>", methods=["PATCH", "PUT"])
@api_required("write")
@_errors
def wireguard_server_update(server_id: int):
    from .wireguard import set_server_enabled

    value = _body()
    if "enabled" not in value:
        raise ValueError("enabled is required")
    set_server_enabled(server_id, _boolean(value["enabled"], "enabled"), apply=_apply_requested(value))
    row = database.get_db().execute("SELECT * FROM wireguard_servers WHERE id = ?", (server_id,)).fetchone()
    return jsonify(server=_wg_server(row))


@bp.route("/api/admin/wireguard/servers/<int:server_id>", methods=["DELETE"])
@api_required("write")
@_errors
def wireguard_server_delete(server_id: int):
    from .wireguard import delete_server

    value = _body()
    delete_server(server_id, apply=_apply_requested(value))
    return jsonify(ok=True)


@bp.route("/api/admin/wireguard/servers/<int:server_id>/apply", methods=["POST"])
@api_required("admin")
@_errors
def wireguard_server_apply(server_id: int):
    from .wireguard import apply_server

    return jsonify(status=apply_server(server_id))


@bp.route("/api/admin/wireguard/peers", methods=["GET"])
@api_required()
@_errors
def wireguard_peers_list():
    from .wireguard import list_peers

    server_id = _optional_int(request.args.get("server_id"), "server_id")
    return jsonify(peers=[_wg_peer(row) for row in list_peers(server_id)])


@bp.route("/api/admin/wireguard/peers", methods=["POST"])
@api_required("write")
@_errors
def wireguard_peer_create():
    from .wireguard import create_peer

    value = _body()
    peer_id = create_peer(
        _optional_int(value.get("server_id"), "server_id"),
        user_id=_optional_int(value.get("user_id"), "user_id"),
        name=value.get("name", ""),
        private_key=value.get("private_key", ""),
        public_key=value.get("public_key", ""),
        preshared_key=value.get("preshared_key", ""),
        allowed_ips=value.get("allowed_ips", ""),
        enabled=_boolean(value.get("enabled", True), "enabled"),
        apply=_apply_requested(value),
    )
    row = database.get_db().execute("SELECT * FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
    return jsonify(peer=_wg_peer(row)), 201


@bp.route("/api/admin/wireguard/peers/<int:peer_id>/toggle", methods=["POST"])
@api_required("write")
@_errors
def wireguard_peer_toggle_api(peer_id: int):
    from .wireguard import set_peer_enabled

    value = _body()
    set_peer_enabled(peer_id, _boolean(value.get("enabled"), "enabled"), apply=_apply_requested(value))
    row = database.get_db().execute("SELECT * FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
    return jsonify(peer=_wg_peer(row))


@bp.route("/api/admin/wireguard/peers/<int:peer_id>/rotate", methods=["POST"])
@api_required("write")
@_errors
def wireguard_peer_rotate_api(peer_id: int):
    from .wireguard import rotate_peer

    value = _body()
    rotate_peer(peer_id, apply=_apply_requested(value))
    return jsonify(ok=True)


@bp.route("/api/admin/wireguard/peers/<int:peer_id>", methods=["DELETE"])
@api_required("write")
@_errors
def wireguard_peer_delete_api(peer_id: int):
    from .wireguard import delete_peer

    value = _body()
    delete_peer(peer_id, apply=_apply_requested(value))
    return jsonify(ok=True)


@bp.route("/api/admin/wireguard/peers/<int:peer_id>/config", methods=["GET"])
@api_required("admin")
@_errors
def wireguard_peer_config_api(peer_id: int):
    from .wireguard import peer_config

    row = database.get_db().execute("SELECT server_id FROM wireguard_peers WHERE id = ?", (peer_id,)).fetchone()
    if row is None:
        return jsonify(error="WireGuard peer not found"), 404
    return jsonify(config=peer_config(row["server_id"], peer_id))
