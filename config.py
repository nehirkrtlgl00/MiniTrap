"""Central configuration for MiniTrap.

All defaults bind strictly to 127.0.0.1 (localhost) so the application
stays isolated to the developer's machine during learning and testing.
"""

import os
import secrets
from pathlib import Path
from typing import Tuple

BASE_DIR = Path(__file__).resolve().parent


def _get_int(env_name: str, default: int) -> int:
    """Read an integer environment variable, falling back cleanly."""
    raw_value = os.getenv(env_name)
    if raw_value is None or raw_value.strip() == "":
        return default
    try:
        return int(raw_value.strip())
    except ValueError:
        return default


def _get_float(env_name: str, default: float) -> float:
    """Read a float environment variable, falling back cleanly."""
    raw_value = os.getenv(env_name)
    if raw_value is None or raw_value.strip() == "":
        return default
    try:
        return float(raw_value.strip())
    except ValueError:
        return default


def _get_ports(env_name: str, default_ports: Tuple[int, ...]) -> Tuple[int, ...]:
    """Parse a comma-separated list of valid TCP port numbers."""
    raw_value = os.getenv(env_name)
    if raw_value is None or raw_value.strip() == "":
        return default_ports
    ports = []
    for item in raw_value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return tuple(ports) if ports else default_ports


class Config:
    """Application settings shared across MiniTrap modules."""

    APP_NAME = "MiniTrap"
    APP_VERSION = "1.0.0"

    # Debug mode is intentionally disabled by default for security.
    DEBUG = False
    TESTING = False

    # Secret key for Flask session protection (used for CSRF in later phases).
    # Generates a fresh random key per run if none is provided via environment.
    SECRET_KEY = os.getenv("MINITRAP_SECRET_KEY") or secrets.token_hex(32)

    # Cookie hardening for the monitoring dashboard.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # Limit incoming HTTP request bodies (default: 16 KB).
    MAX_CONTENT_LENGTH = _get_int("MINITRAP_MAX_CONTENT_LENGTH", 16 * 1024)

    # Dashboard binding (5050 avoids macOS AirPlay Receiver on port 5000).
    DASHBOARD_HOST = os.getenv("MINITRAP_DASHBOARD_HOST", "127.0.0.1")
    DASHBOARD_PORT = _get_int("MINITRAP_DASHBOARD_PORT", 5050)

    # Fake HTTP honeypot binding (used starting in Phase 3).
    HTTP_HONEYPOT_HOST = os.getenv("MINITRAP_HTTP_HOST", "127.0.0.1")
    HTTP_HONEYPOT_PORT = _get_int("MINITRAP_HTTP_PORT", 8080)

    # Fake TCP honeypot binding (used starting in Phase 4).
    TCP_HONEYPOT_HOST = os.getenv("MINITRAP_TCP_HOST", "127.0.0.1")
    TCP_HONEYPOT_PORT = _get_int("MINITRAP_TCP_PORT", 2222)
    TCP_HONEYPOT_PORTS = _get_ports("MINITRAP_TCP_PORTS", (TCP_HONEYPOT_PORT,))

    # Socket safety limits (used starting in Phase 4).
    SOCKET_TIMEOUT_SECONDS = _get_float("MINITRAP_SOCKET_TIMEOUT", 5.0)
    TCP_MAX_BYTES_READ = _get_int("MINITRAP_TCP_MAX_BYTES", 1024)

    # SQLite database file path (used starting in Phase 2).
    DB_PATH = str(
        (BASE_DIR / os.getenv("MINITRAP_DB_PATH", "data/minitrap.db")).resolve()
        if not Path(os.getenv("MINITRAP_DB_PATH", "data/minitrap.db")).is_absolute()
        else Path(os.getenv("MINITRAP_DB_PATH", "data/minitrap.db"))
    )

    # Safe metadata truncation limits.
    MAX_USERNAME_LENGTH = 64
    MAX_USER_AGENT_LENGTH = 256
    MAX_PATH_LENGTH = 256
    MAX_DESCRIPTION_LENGTH = 512

    # Detection engine defaults (used starting in Phase 5).
    BRUTE_FORCE_THRESHOLD = 5
    BRUTE_FORCE_WINDOW_SECONDS = 60
    PORT_SCAN_THRESHOLD = 5
    PORT_SCAN_WINDOW_SECONDS = 60
    ALERT_COOLDOWN_SECONDS = 120
    SUSPICIOUS_PATHS = (
        "/.env",
        "/admin",
        "/phpmyadmin",
        "/wp-admin",
        "/config",
        "/backup",
    )
