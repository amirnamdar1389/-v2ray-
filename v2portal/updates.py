"""GitHub revision checks and cached update notifications.

The check is deliberately explicit (an admin action or a systemd timer).  Web
requests only render the last cached result, so a GitHub outage cannot make the
panel unavailable.  No credentials or customer data are sent to GitHub.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from flask import current_app

from .db import setting, set_setting

_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _repository_api() -> str:
    repository = current_app.config.get("REPOSITORY_URL", "")
    parsed = urlparse(repository)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError("Update checks require an https GitHub repository URL")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) != 2:
        raise ValueError("Repository URL must identify an owner and repository")
    owner, name = parts
    if name.endswith(".git"):
        name = name[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError("Invalid GitHub repository name")
    return f"https://api.github.com/repos/{quote(owner)}/{quote(name)}"


def _fetch_json(url: str) -> dict:
    request = Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "V2PORTAL-update-check",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urlopen(request, timeout=12) as response:
        value = json.loads(response.read(2 * 1024 * 1024).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("GitHub returned an unexpected response")
    return value


def _safe_release_url(value: str) -> str:
    parsed = urlparse(value or "")
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        return "https://github.com/amirnamdar1389/-v2ray-/commits"
    return value


def status() -> dict:
    return {
        "enabled": bool(current_app.config.get("UPDATE_CHECK_ENABLED", False)),
        "available": setting("update_available", "0") == "1",
        "version": setting("update_version", ""),
        "url": setting("update_url", ""),
        "checked_at": setting("update_checked_at", ""),
        "error": setting("update_error", ""),
        "current_version": current_app.config.get("VERSION", ""),
        "installed_revision": current_app.config.get("INSTALLED_REVISION", "") or setting("installed_revision", ""),
        "repository_ref": current_app.config.get("REPOSITORY_REF", "main"),
    }


def check_for_update() -> dict:
    """Fetch the configured branch tip and cache a comparable revision."""
    ref = current_app.config.get("REPOSITORY_REF", "main") or "main"
    if not re.fullmatch(r"[A-Za-z0-9_./-]{1,200}", ref):
        raise ValueError("Invalid repository ref")
    installed = current_app.config.get("INSTALLED_REVISION", "") or setting("installed_revision", "")
    try:
        payload = _fetch_json(_repository_api() + "/commits/" + quote(ref, safe=""))
        remote_sha = str(payload.get("sha", "")).lower()
        if not _SHA_RE.fullmatch(remote_sha):
            raise ValueError("GitHub did not return a commit SHA")
        remote_url = _safe_release_url(str(payload.get("html_url", "")))
        available = bool(installed and remote_sha != installed.lower())
        if not installed:
            # Establish a baseline on first check; the installer also records
            # the revision when it copies a source tree.
            set_setting("installed_revision", remote_sha)
            installed = remote_sha
        set_setting("update_available", "1" if available else "0")
        set_setting("update_version", remote_sha[:12] if available else "")
        set_setting("update_url", remote_url if available else "")
        set_setting("update_checked_at", _now())
        set_setting("update_error", "")
    except Exception as exc:
        # Keep a previously known update visible during a temporary GitHub
        # outage.  Do not store response bodies or headers; a short error is
        # enough for an administrator and avoids leaking request details.
        set_setting("update_checked_at", _now())
        set_setting("update_error", str(exc)[:300] or "Update check failed")
    return status()


def main() -> None:
    from .web import app

    with app.app_context():
        if not app.config.get("UPDATE_CHECK_ENABLED", False):
            print(json.dumps(status(), ensure_ascii=False))
            return
        result = check_for_update()
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
