"""Consistent SQLite backups stored outside the application source tree."""
from __future__ import annotations

import os
import re
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app

from .db import audit

BACKUP_NAME_RE = re.compile(r"^v2portal-\d{8}-\d{6}(?:-[A-Za-z0-9_-]+)?\.sqlite3$")


def backup_directory() -> Path:
    directory = Path(current_app.config["DATA_DIR"]) / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    try:
        directory.chmod(0o700)
    except OSError:
        pass
    return directory


def create_backup() -> Path:
    """Use SQLite's online backup API so WAL data is included consistently."""
    destination_dir = backup_directory()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    destination = destination_dir / f"v2portal-{stamp}.sqlite3"
    if destination.exists():
        destination = destination_dir / f"v2portal-{stamp}-1.sqlite3"
        counter = 2
        while destination.exists():
            destination = destination_dir / f"v2portal-{stamp}-{counter}.sqlite3"
            counter += 1
    fd, temporary_name = tempfile.mkstemp(prefix=".backup-", suffix=".sqlite3", dir=destination_dir)
    os.close(fd)
    temporary = Path(temporary_name)
    source = sqlite3.connect(current_app.config["DATABASE"])
    target = sqlite3.connect(temporary)
    try:
        source.backup(target)
        target.close()
        source.close()
        temporary.chmod(0o600)
        temporary.replace(destination)
    finally:
        target.close()
        source.close()
        if temporary.exists():
            temporary.unlink()
    audit("admin", "backup.created", f"file={destination.name}")
    return destination


def list_backups() -> list[Path]:
    return sorted(
        (path for path in backup_directory().glob("v2portal-*.sqlite3") if BACKUP_NAME_RE.fullmatch(path.name)),
        reverse=True,
    )


def backup_path(filename: str) -> Path:
    if not BACKUP_NAME_RE.fullmatch(filename):
        from flask import abort

        abort(404)
    path = (backup_directory() / filename).resolve()
    if path.parent != backup_directory().resolve() or not path.is_file():
        from flask import abort

        abort(404)
    return path

