"""SQLite persistence and idempotent schema migrations."""
from __future__ import annotations

import fcntl
import json
import os
import secrets
import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = r"""
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    name_en TEXT NOT NULL DEFAULT '',
    price REAL NOT NULL DEFAULT 0,
    duration_days INTEGER NOT NULL DEFAULT 30,
    data_limit_gb REAL NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    plan_id INTEGER REFERENCES plans(id) ON DELETE SET NULL,
    expires_at TEXT,
    data_limit_gb REAL NOT NULL DEFAULT 0,
    data_used_gb REAL NOT NULL DEFAULT 0,
    subscription_token TEXT NOT NULL UNIQUE,
    telegram_id TEXT UNIQUE,
    language TEXT NOT NULL DEFAULT 'fa',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    listen TEXT NOT NULL DEFAULT '0.0.0.0',
    network TEXT NOT NULL DEFAULT 'tcp,udp',
    security TEXT NOT NULL DEFAULT 'none',
    tls_domain TEXT NOT NULL DEFAULT '',
    uuid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    cipher TEXT NOT NULL DEFAULT 'aes-256-gcm',
    settings_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    uuid TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(user_id, inbound_id)
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    plan_id INTEGER REFERENCES plans(id) ON DELETE SET NULL,
    username TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    telegram_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    amount REAL NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE INDEX IF NOT EXISTS idx_credentials_user ON user_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_inbound ON user_credentials(inbound_id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_telegram ON orders(telegram_id);
"""

DEFAULT_SETTINGS = {
    "company_name": "V2PORTAL",
    "subscription_domain": "",
    "support_url": "",
    "language": "fa",
    "telegram_bot_username": "",
    "payment_instructions": "",
}


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"],
            timeout=10,
            isolation_level=None,
        )
        g.db.row_factory = sqlite3.Row
        try:
            os.chmod(current_app.config["DATABASE"], 0o600)
        except OSError:
            pass
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 5000")
        g.db.execute("PRAGMA journal_mode = WAL")
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    with app.app_context():
        # Gunicorn workers and the Telegram process can start together.  A
        # cross-process lock makes schema/seed/bootstrap initialization
        # idempotent instead of racing on the admin's UNIQUE username.
        lock_path = Path(current_app.config["DATA_DIR"]) / ".init.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                init_db()
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _ensure_column(db: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def migrate(db: sqlite3.Connection) -> None:
    """Add new columns without dropping data during an upgrade."""
    _ensure_column(db, "users", "language", "TEXT NOT NULL DEFAULT 'fa'")
    _ensure_column(db, "users", "telegram_id", "TEXT")
    _ensure_column(db, "orders", "display_name", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "orders", "telegram_id", "TEXT")
    _ensure_column(db, "inbounds", "settings_json", "TEXT NOT NULL DEFAULT '{}'")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_telegram_unique ON users(telegram_id) WHERE telegram_id IS NOT NULL")
    db.execute("PRAGMA user_version = 1")


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    db = get_db()
    db.executescript(SCHEMA)
    migrate(db)
    now = _now()
    for key, value in DEFAULT_SETTINGS.items():
        db.execute(
            "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?, ?, ?)",
            (key, value, now),
        )
    if db.execute("SELECT COUNT(*) FROM plans").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO plans(name, name_en, price, duration_days, data_limit_gb, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            [
                ("شروع", "Starter", 0, 30, 0, now),
                ("حرفه‌ای", "Pro", 0, 90, 0, now),
                ("ویژه", "Premium", 0, 365, 0, now),
            ],
        )
    admin = db.execute("SELECT id FROM admins LIMIT 1").fetchone()
    if admin is None:
        username = current_app.config.get("ADMIN_USERNAME") or "admin"
        password = current_app.config.get("ADMIN_PASSWORD") or ""
        if not password:
            password = secrets.token_urlsafe(18)
            credential_file = Path(current_app.config["DATA_DIR"]) / "initial-credentials.txt"
            credential_file.write_text(
                f"V2PORTAL initial login\nusername: {username}\npassword: {password}\n",
                encoding="utf-8",
            )
            try:
                credential_file.chmod(0o600)
            except OSError:
                pass
            current_app.logger.warning("A random initial admin password was written to %s", credential_file)
        db.execute(
            "INSERT INTO admins(username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)",
            (username, generate_password_hash(password), now),
        )
    db.execute("PRAGMA user_version = 1")


def audit(actor: str, action: str, detail: str = "") -> None:
    db = get_db()
    db.execute(
        "INSERT INTO audit_log(actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
        (actor, action, detail, _now()),
    )


def setting(key: str, default: str = "") -> str:
    row = get_db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    get_db().execute(
        "INSERT INTO settings(key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, str(value), _now()),
    )


def json_setting(key: str, default: dict | None = None) -> dict:
    try:
        value = json.loads(setting(key, "{}"))
        return value if isinstance(value, dict) else (default or {})
    except (TypeError, ValueError):
        return default or {}
