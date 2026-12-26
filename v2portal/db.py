"""SQLite persistence and idempotent schema migrations."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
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
    theme TEXT NOT NULL DEFAULT 'dark',
    session_version INTEGER NOT NULL DEFAULT 0,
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
    notes TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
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
    admin_note TEXT NOT NULL DEFAULT '',
    payment_method TEXT NOT NULL DEFAULT 'manual',
    payment_status TEXT NOT NULL DEFAULT 'not_required',
    payment_reference TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scope TEXT NOT NULL DEFAULT 'read',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS login_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    success INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wireguard_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    interface TEXT NOT NULL UNIQUE,
    listen_port INTEGER NOT NULL UNIQUE,
    address TEXT NOT NULL,
    private_key TEXT NOT NULL,
    public_key TEXT NOT NULL,
    endpoint TEXT NOT NULL DEFAULT '',
    dns TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    apply_status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wireguard_peers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL REFERENCES wireguard_servers(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    private_key TEXT NOT NULL,
    public_key TEXT NOT NULL,
    preshared_key TEXT NOT NULL DEFAULT '',
    allowed_ips TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(server_id, name),
    UNIQUE(server_id, public_key)
);

CREATE TABLE IF NOT EXISTS user_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    name_en TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_group_members (
    group_id INTEGER NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY(group_id, user_id)
);

CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amount_gb REAL NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    event TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_tracking (
    order_id INTEGER PRIMARY KEY REFERENCES orders(id) ON DELETE CASCADE,
    token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_tracking_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    payment_status TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event TEXT NOT NULL DEFAULT '',
    payload_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    response_status INTEGER,
    error TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT '',
    UNIQUE(provider, event_id)
);

CREATE TABLE IF NOT EXISTS webhook_replays (
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY(provider, event_id)
);

CREATE TRIGGER IF NOT EXISTS trg_orders_tracking_insert
AFTER INSERT ON orders
BEGIN
    INSERT OR IGNORE INTO order_tracking(order_id, token, created_at)
    VALUES (NEW.id, lower(hex(randomblob(24))), NEW.created_at);
    INSERT INTO order_tracking_events(order_id, status, payment_status, note, created_at)
    VALUES (NEW.id, NEW.status, NEW.payment_status, '', NEW.created_at);
END;

CREATE TRIGGER IF NOT EXISTS trg_orders_tracking_update
AFTER UPDATE OF status, payment_status ON orders
BEGIN
    INSERT INTO order_tracking_events(order_id, status, payment_status, note, created_at)
    VALUES (NEW.id, NEW.status, NEW.payment_status, NEW.admin_note, NEW.updated_at);
END;

"""

# Indexes are deliberately separate from table creation.  SQLite's
# CREATE TABLE IF NOT EXISTS does not add columns to an existing table, so an
# old database must be migrated before any index referencing a new column is
# attempted.  This also repairs databases whose user_version was already set
# by an interrupted or older migration.
INDEXES = r"""
CREATE UNIQUE INDEX IF NOT EXISTS idx_wireguard_peer_user ON wireguard_peers(server_id, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_wireguard_peers_server ON wireguard_peers(server_id);
CREATE INDEX IF NOT EXISTS idx_wireguard_servers_enabled ON wireguard_servers(enabled);
CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE INDEX IF NOT EXISTS idx_credentials_user ON user_credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_inbound ON user_credentials(inbound_id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_telegram ON orders(telegram_id);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_login_events_created ON login_events(created_at);
CREATE INDEX IF NOT EXISTS idx_usage_events_user_created ON usage_events(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_subscription_events_user_created ON subscription_events(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_order_tracking_events_order ON order_tracking_events(order_id, id);
CREATE INDEX IF NOT EXISTS idx_user_group_members_user ON user_group_members(user_id, group_id);
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at, id);
CREATE INDEX IF NOT EXISTS idx_webhook_events_received ON webhook_events(provider, received_at);
CREATE INDEX IF NOT EXISTS idx_webhook_replays_expiry ON webhook_replays(expires_at);
"""

DEFAULT_SETTINGS = {
    "company_name": "V2PORTAL",
    "subscription_domain": "",
    "support_url": "",
    "language": "fa",
    "telegram_bot_username": "",
    "payment_instructions": "",
    "webhook_secret": "",
    "webhook_url": "",
    "webhook_events": "order.created,order.approved",
    "webhook_enabled": "0",
    "webhook_ttl_seconds": "300",
    "webhook_retention_events": "1000",
    "webhook_retention_days": "30",
    "panel_domain": "",
    "acme_email": "",
    "tls_enabled": "0",
    "update_available": "0",
    "update_version": "",
    "update_url": "",
    "update_checked_at": "",
    "update_error": "",
    "installed_revision": "",
    "repository_ref": "main",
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
    # A fresh database has not created this table yet; SCHEMA will create it
    # with the complete definition.  Do not attempt ALTER TABLE on a missing
    # table when migrate() is called independently.
    exists = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    if not exists:
        return
    columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def migrate(db: sqlite3.Connection) -> None:
    """Add upgrade columns without dropping data or trusting user_version."""
    _ensure_column(db, "users", "language", "TEXT NOT NULL DEFAULT 'fa'")
    _ensure_column(db, "users", "telegram_id", "TEXT")
    _ensure_column(db, "users", "notes", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "users", "tags", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "orders", "display_name", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "orders", "telegram_id", "TEXT")
    _ensure_column(db, "inbounds", "settings_json", "TEXT NOT NULL DEFAULT '{}'")
    _ensure_column(db, "admins", "theme", "TEXT NOT NULL DEFAULT 'dark'")
    _ensure_column(db, "admins", "session_version", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(db, "orders", "admin_note", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(db, "orders", "payment_method", "TEXT NOT NULL DEFAULT 'manual'")
    _ensure_column(db, "orders", "payment_status", "TEXT NOT NULL DEFAULT 'not_required'")
    _ensure_column(db, "orders", "payment_reference", "TEXT NOT NULL DEFAULT ''")
    # These tables are new in this version.  The extra definitions also make
    # recovery possible from an interrupted development migration that created
    # only part of a WireGuard table; normal upgrades simply no-op here.
    for column, definition in (
        ("name", "TEXT NOT NULL DEFAULT ''"),
        ("interface", "TEXT NOT NULL DEFAULT ''"),
        ("listen_port", "INTEGER NOT NULL DEFAULT 0"),
        ("address", "TEXT NOT NULL DEFAULT ''"),
        ("private_key", "TEXT NOT NULL DEFAULT ''"),
        ("public_key", "TEXT NOT NULL DEFAULT ''"),
        ("endpoint", "TEXT NOT NULL DEFAULT ''"),
        ("dns", "TEXT NOT NULL DEFAULT ''"),
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("apply_status", "TEXT NOT NULL DEFAULT 'pending'"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ):
        _ensure_column(db, "wireguard_servers", column, definition)
    for column, definition in (
        ("server_id", "INTEGER NOT NULL DEFAULT 0"),
        ("user_id", "INTEGER"),
        ("name", "TEXT NOT NULL DEFAULT ''"),
        ("address", "TEXT NOT NULL DEFAULT ''"),
        ("private_key", "TEXT NOT NULL DEFAULT ''"),
        ("public_key", "TEXT NOT NULL DEFAULT ''"),
        ("preshared_key", "TEXT NOT NULL DEFAULT ''"),
        ("allowed_ips", "TEXT NOT NULL DEFAULT ''"),
        ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ):
        _ensure_column(db, "wireguard_peers", column, definition)


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    db = get_db()
    # Do not leave a database marked as fully migrated if a later statement
    # fails.  The final statement below is the only place that sets version 4.
    db.execute("PRAGMA user_version = 2")
    db.executescript(SCHEMA)
    migrate(db)
    db.executescript(INDEXES)
    # Keep the legacy unique index for databases whose table predates the
    # column constraint.  If a partial legacy table already contains duplicate
    # values, preserve them and use a non-unique lookup index instead of making
    # the whole upgrade fail.
    duplicate_telegram = db.execute(
        "SELECT 1 FROM users WHERE telegram_id IS NOT NULL "
        "GROUP BY telegram_id HAVING COUNT(*) > 1 LIMIT 1"
    ).fetchone()
    if duplicate_telegram:
        db.execute("CREATE INDEX IF NOT EXISTS idx_users_telegram ON users(telegram_id)")
    else:
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_telegram_unique ON users(telegram_id) WHERE telegram_id IS NOT NULL")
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
    # Backfill tracking rows for databases created before the tracking tables
    # were introduced.  Set-based statements avoid an N+1 startup loop.
    db.execute(
        "INSERT INTO order_tracking(order_id, token, created_at) "
        "SELECT o.id, lower(hex(randomblob(24))), o.created_at FROM orders o "
        "LEFT JOIN order_tracking t ON t.order_id = o.id WHERE t.order_id IS NULL"
    )
    db.execute(
        "INSERT INTO order_tracking_events(order_id, status, payment_status, note, created_at) "
        "SELECT o.id, o.status, o.payment_status, '', o.created_at FROM orders o "
        "WHERE NOT EXISTS (SELECT 1 FROM order_tracking_events e WHERE e.order_id = o.id)"
    )
    db.execute("PRAGMA user_version = 4")


def hash_api_token(token: str) -> str:
    """Hash a bearer token with the installation secret before storing it."""
    secret = str(current_app.config["SECRET_KEY"]).encode("utf-8")
    return hmac.new(secret, token.encode("utf-8"), hashlib.sha256).hexdigest()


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
