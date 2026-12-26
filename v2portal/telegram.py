"""Telegram Bot API client and order notifications (standard library only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from flask import current_app

from .db import get_db, setting
from .i18n import translate
from .services import url_host


class TelegramAPI:
    def __init__(self, token: str) -> None:
        self.token = token

    def call(self, method: str, payload: dict | None = None) -> dict:
        if not self.token:
            raise RuntimeError("Telegram token is not configured")
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/{method}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"Telegram API request failed: {method}") from exc
        if not result.get("ok"):
            raise RuntimeError(f"Telegram API rejected {method}: {result.get('description', 'unknown error')}")
        return result.get("result", {})

    def send_message(self, chat_id: str | int, text: str, reply_markup: dict | None = None) -> None:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text}
        if reply_markup:
            payload["reply_markup"] = reply_markup
        self.call("sendMessage", payload)


def api_from_config() -> TelegramAPI:
    return TelegramAPI(current_app.config.get("TELEGRAM_TOKEN", ""))


def _order(order_id: int):
    return get_db().execute(
        "SELECT o.*, p.name AS plan_name, p.duration_days, u.telegram_id AS linked_telegram_id "
        "FROM orders o LEFT JOIN plans p ON p.id = o.plan_id LEFT JOIN users u ON u.id = o.user_id WHERE o.id = ?",
        (order_id,),
    ).fetchone()


def _admin_ids() -> set[str]:
    return set(current_app.config.get("TELEGRAM_ADMIN_IDS", set()))


def notify_new_order(order_id: int) -> None:
    order = _order(order_id)
    if not order:
        return
    api = api_from_config()
    if not api.token:
        return
    language = setting("language", "fa")
    text = (
        f"V2PORTAL · {translate(language, 'new_order')} #{order_id}\n"
        f"{translate(language, 'customer')}: {order['username']}\n"
        f"{translate(language, 'plan')}: {order['plan_name'] or order['plan_id']}\n"
        f"{translate(language, 'price')}: {order['amount']}\n"
        f"{translate(language, 'order_pending')} /orders"
    )
    for admin_id in _admin_ids():
        api.send_message(admin_id, text)


def subscription_url(user) -> str:
    token = user["subscription_token"]
    subscription_domain = setting("subscription_domain", "").strip()
    if subscription_domain:
        # An explicitly configured subscription domain is the public HTTPS
        # endpoint; it is independent of the panel's direct listener.
        return f"https://{url_host(subscription_domain)}/s/{token}"

    # The installer puts DOMAIN/IP_ADDRESS behind Nginx.  Without either, the
    # panel is reached directly on PUBLIC_HOST:PANEL_PORT.  Do not mistake an
    # IP-only PUBLIC_HOST for an HTTPS virtual host or drop the direct port.
    domain = current_app.config.get("DOMAIN", "") or current_app.config.get("IP_ADDRESS", "")
    if domain:
        tls_enabled = setting("tls_enabled", "0") == "1" or bool(current_app.config.get("TLS_ENABLED", False))
        scheme = "https" if tls_enabled else "http"
        return f"{scheme}://{url_host(domain)}/s/{token}"

    host = current_app.config.get("PUBLIC_HOST") or "127.0.0.1"
    port = current_app.config.get("PANEL_PORT", 9091)
    return f"http://{url_host(host)}:{port}/s/{token}"


def notify_order_approved(order_id: int) -> None:
    order = _order(order_id)
    if not order or not order["user_id"]:
        return
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    if not user or not user["telegram_id"]:
        return
    api = api_from_config()
    if not api.token:
        return
    language = user["language"] if user["language"] in {"fa", "en"} else "fa"
    api.send_message(
        user["telegram_id"],
        f"V2PORTAL · {translate(language, 'order_approved')} #{order_id}\n"
        f"{translate(language, 'username')}: {user['username']}\n"
        f"{translate(language, 'expires')}: {user['expires_at'] or translate(language, 'never')}\n"
        f"{translate(language, 'subscription_url')}: {subscription_url(user)}",
    )


def notify_order_rejected(order_id: int) -> None:
    order = _order(order_id)
    if not order or not order["telegram_id"]:
        return
    api = api_from_config()
    if not api.token:
        return
    language = setting("language", "fa")
    if order["linked_telegram_id"]:
        linked_user = get_db().execute(
            "SELECT language FROM users WHERE telegram_id = ?", (order["linked_telegram_id"],)
        ).fetchone()
        if linked_user and linked_user["language"] in {"fa", "en"}:
            language = linked_user["language"]
    chat_id = order["telegram_id"] or order["linked_telegram_id"]
    if not chat_id:
        return
    api.send_message(
        chat_id,
        f"V2PORTAL · {translate(language, 'order_rejected')} #{order_id}\n"
        f"{translate(language, 'contact_support')}",
    )
