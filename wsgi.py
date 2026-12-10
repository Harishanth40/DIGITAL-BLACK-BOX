"""
Production WSGI Entrypoint for Digital Black Box Public SaaS Deployment.

Usage (Linux / Render / Docker):
    gunicorn wsgi:application --workers 2 --threads 4 --timeout 60 --bind 0.0.0.0:$PORT

Usage (Windows local production WSGI test):
    waitress-serve --listen=127.0.0.1:8000 --call wsgi:create_production_app

Defaults strictly to APP_MODE=cloud_public so public deployments NEVER initialize
local SQLite storage or expose private workstation telemetry/simulation routes.
"""

import os
from typing import Any, Optional

from flask import Flask

from app import create_app


def create_production_app() -> Flask:
    """Factory that enforces cloud_public deployment mode by default."""
    mode = os.environ.get("APP_MODE", "cloud_public").strip() or "cloud_public"
    return create_app(app_mode=mode)


_APPLICATION: Optional[Flask] = None


def __getattr__(name: str) -> Any:
    """Lazy WSGI `application` / `app` resolution for Gunicorn and Waitress."""
    global _APPLICATION
    if name in ("application", "app"):
        if _APPLICATION is None:
            _APPLICATION = create_production_app()
        return _APPLICATION
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
