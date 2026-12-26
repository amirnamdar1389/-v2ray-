"""Gunicorn settings; environment is supplied by systemd."""
import os

from v2portal.config import Settings

_settings = Settings()
bind = f"{_settings.panel_host}:{_settings.panel_port}"
workers = int(os.getenv("V2PORTAL_WORKERS", "2"))
threads = int(os.getenv("V2PORTAL_THREADS", "4"))
worker_class = "gthread"
# SQLite bootstrap is performed once in the master before workers fork.
preload_app = True
timeout = 60
keepalive = 5
accesslog = "-"
errorlog = "-"
capture_output = True
