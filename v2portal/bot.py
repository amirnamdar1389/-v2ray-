"""Long-polling Telegram sales bot.

Run with: python -m v2portal.bot
The installer creates a systemd unit when a bot token is supplied.
"""
from __future__ import annotations

import logging
import time

from .db import get_db, setting
from .i18n import translate
from .services import approve_order, create_order, reject_order, set_order_payment
from .telegram import TelegramAPI, subscription_url

log = logging.getLogger("v2portal.telegram")


def _text(language: str, key: str, **values) -> str:
    return translate(language, key, **values)


def _language_for_user(user_id: int) -> str:
    user = get_db().execute("SELECT language FROM users WHERE telegram_id = ?", (str(user_id),)).fetchone()
    return user["language"] if user and user["language"] in {"fa", "en"} else "fa"


def _keyboard(rows: list[list[dict]]) -> dict:
    return {"inline_keyboard": rows}


def _button(text: str, callback_data: str) -> dict:
    return {"text": text, "callback_data": callback_data}


def _plans_message(language: str) -> tuple[str, dict]:
    plans = get_db().execute("SELECT * FROM plans WHERE active = 1 ORDER BY id").fetchall()
    if not plans:
        return _text(language, "no_data"), _keyboard([])
    lines = [_text(language, "select_plan")]
    buttons = []
    for plan in plans:
        lines.append(f"{plan.name} · {plan.price} · {plan.duration_days} {_text(language, 'days')}")
        buttons.append([_button(f"{plan.name} · {plan.price}", f"plan:{plan.id}")])
    buttons.append([_button(_text(language, "back"), "start")])
    return "\n".join(lines), _keyboard(buttons)


def _find_user(telegram_id: int):
    return get_db().execute("SELECT * FROM users WHERE telegram_id = ?", (str(telegram_id),)).fetchone()


def _my_message(telegram_id: int, language: str) -> str:
    user = _find_user(telegram_id)
    if not user:
        return _text(language, "no_data") + "\n" + _text(language, "order_pending")
    if user["status"] == "active":
        return (
            f"V2PORTAL · {user['username']}\n"
            f"{_text(language, 'status')}: {_text(language, 'active')}\n"
            f"{_text(language, 'expires')}: {user['expires_at'] or _text(language, 'never')}\n"
            f"{_text(language, 'subscription_url')}: {subscription_url(user)}"
        )
    order = get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? OR telegram_id = ? ORDER BY id DESC LIMIT 1",
        (user["id"], str(telegram_id)),
    ).fetchone()
    if order:
        return f"Order #{order['id']}: {_text(language, order['status'])}"
    return f"{_text(language, 'status')}: {_text(language, user['status'])}"


def _purchase(
    api: TelegramAPI,
    chat_id: int,
    telegram_id: int,
    plan_id: int,
    language: str,
    payment_method: str = "manual",
) -> None:
    try:
        order_id = create_order(
            plan_id,
            f"tg_{telegram_id}",
            str(telegram_id),
            str(telegram_id),
            payment_method=payment_method,
        )
        api.send_message(chat_id, f"Order #{order_id} · {_text(language, 'order_pending')}")
    except (ValueError, TypeError) as exc:
        api.send_message(chat_id, str(exc))


def _is_admin(telegram_id: int) -> bool:
    from flask import current_app

    return str(telegram_id) in set(current_app.config.get("TELEGRAM_ADMIN_IDS", set()))


def _handle_message(api: TelegramAPI, message: dict) -> None:
    chat = message.get("chat", {})
    sender = message.get("from", {})
    chat_id = chat.get("id")
    telegram_id = sender.get("id")
    if chat_id is None or telegram_id is None:
        return
    text = (message.get("text") or "").strip()
    language = _language_for_user(telegram_id)
    command = text.split(" ", 1)[0].split("@", 1)[0].lower() if text.startswith("/") else ""
    argument = text.split(" ", 1)[1].strip() if " " in text else ""
    if command in {"/start", "/help"}:
        api.send_message(
            chat_id,
            f"V2PORTAL\n{_text(language, 'welcome')}",
            _keyboard([
                [_button(_text(language, "plans"), "plans"), _button(_text(language, "my"), "my")],
                [_button(_text(language, "support"), "support")],
                [_button("English", "lang:en"), _button("فارسی", "lang:fa")],
            ]),
        )
    elif command == "/plans":
        message_text, keyboard = _plans_message(language)
        api.send_message(chat_id, message_text, keyboard)
    elif command == "/buy":
        parts = argument.split()
        if not parts or not parts[0].isdigit() or len(parts) > 2 or (len(parts) > 1 and parts[1] not in {"card", "card_to_card"}):
            message_text, keyboard = _plans_message(language)
            api.send_message(chat_id, message_text + "\nUsage: /buy <plan_id> [card]", keyboard)
            return
        payment_method = "card_to_card" if len(parts) > 1 else "manual"
        _purchase(api, chat_id, telegram_id, int(parts[0]), language, payment_method)
    elif command in {"/my", "/status"}:
        api.send_message(chat_id, _my_message(telegram_id, language))
    elif command == "/support":
        api.send_message(chat_id, setting("support_url", "") or _text(language, "not_set"))
    elif command == "/lang":
        if argument not in {"fa", "en"}:
            api.send_message(chat_id, _text(language, "usage_language"))
            return
        get_db().execute("UPDATE users SET language = ? WHERE telegram_id = ?", (argument, str(telegram_id)))
        api.send_message(chat_id, _text(argument, "language_saved"))
    elif _is_admin(telegram_id) and command == "/orders":
        orders = get_db().execute("SELECT * FROM orders WHERE status = 'pending' ORDER BY id DESC LIMIT 10").fetchall()
        api.send_message(chat_id, "\n".join(f"#{row['id']} · {row['username']} · {row['plan_id']}" for row in orders) or _text(language, "no_data"))
    elif _is_admin(telegram_id) and command == "/pay":
        payment_parts = argument.split(" ", 1)
        if not payment_parts[0].isdigit() or len(payment_parts) != 2:
            api.send_message(chat_id, "Usage: /pay <order_id> <bank_reference>")
            return
        try:
            set_order_payment(int(payment_parts[0]), "verify", payment_parts[1])
            api.send_message(chat_id, "Payment verified; approve the order when ready.")
        except ValueError as exc:
            api.send_message(chat_id, str(exc))
    elif _is_admin(telegram_id) and command in {"/approve", "/reject"} and argument.isdigit():
        try:
            if command == "/approve":
                approve_order(int(argument))
                api.send_message(chat_id, _text(language, "order_approved"))
            else:
                reject_order(int(argument))
                api.send_message(chat_id, _text(language, "order_rejected"))
        except ValueError as exc:
            api.send_message(chat_id, str(exc))
    elif _is_admin(telegram_id) and command == "/users":
        users = get_db().execute("SELECT username, status FROM users ORDER BY id DESC LIMIT 20").fetchall()
        api.send_message(chat_id, "\n".join(f"{row['username']} · {row['status']}" for row in users) or _text(language, "no_data"))
    else:
        api.send_message(chat_id, _text(language, "welcome") + "\n/start")


def _handle_callback(api: TelegramAPI, callback: dict) -> None:
    chat = callback.get("message", {}).get("chat", {})
    sender = callback.get("from", {})
    chat_id = chat.get("id")
    telegram_id = sender.get("id")
    data = callback.get("data", "")
    if chat_id is None or telegram_id is None:
        return
    language = _language_for_user(telegram_id)
    api.call("answerCallbackQuery", {"callback_query_id": callback["id"]})
    if data == "start":
        _handle_message(api, {"chat": {"id": chat_id}, "from": sender, "text": "/start"})
    elif data == "plans":
        message_text, keyboard = _plans_message(language)
        api.send_message(chat_id, message_text, keyboard)
    elif data == "my":
        api.send_message(chat_id, _my_message(telegram_id, language))
    elif data == "support":
        api.send_message(chat_id, setting("support_url", "") or _text(language, "not_set"))
    elif data in {"lang:fa", "lang:en"}:
        language = data.split(":", 1)[1]
        get_db().execute("UPDATE users SET language = ? WHERE telegram_id = ?", (language, str(telegram_id)))
        api.send_message(chat_id, _text(language, "language_saved"))
    elif data.startswith("plan:") and data.split(":", 1)[1].isdigit():
        plan_id = int(data.split(":", 1)[1])
        plan = get_db().execute("SELECT * FROM plans WHERE id = ? AND active = 1", (plan_id,)).fetchone()
        if not plan:
            api.send_message(chat_id, _text(language, "no_data"))
            return
        api.send_message(
            chat_id,
            f"{plan.name}\n{_text(language, 'price')}: {plan.price}\n{_text(language, 'duration')}: {plan.duration_days} {_text(language, 'days')}",
            _keyboard([[_button(_text(language, "purchase"), f"buy:{plan_id}")]]),
        )
    elif data.startswith("buy:") and data.split(":", 1)[1].isdigit():
        _purchase(api, chat_id, telegram_id, int(data.split(":", 1)[1]), language)


def run() -> None:
    from .web import app

    with app.app_context():
        token = app.config.get("TELEGRAM_TOKEN", "")
        if not token:
            log.warning("Telegram bot is disabled: V2PORTAL_TELEGRAM_TOKEN is empty")
            return
        api = TelegramAPI(token)
        offset = 0
        log.info("V2PORTAL Telegram bot started")
        while True:
            try:
                with app.app_context():
                    updates = api.call(
                        "getUpdates",
                        {"offset": offset, "timeout": 30, "allowed_updates": ["message", "callback_query"]},
                    )
                    for update in updates:
                        offset = update["update_id"] + 1
                        with app.app_context():
                            if "message" in update:
                                _handle_message(api, update["message"])
                            elif "callback_query" in update:
                                _handle_callback(api, update["callback_query"])
            except Exception as exc:  # keep the long-poller alive through network errors
                log.error("Telegram polling error: %s", exc)
                time.sleep(5)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run()
