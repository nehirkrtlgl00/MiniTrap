"""Centralized event logger (Module C).

Both honeypots send everything they observe here. The logger validates and
cleans the values, saves one row in SQLite, then hands the saved event to the
detection engine through the `on_event` callback.
"""

import ipaddress
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from database.db import Database

VALID_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
VALID_SERVICES = ("HTTP", "TCP")

log = logging.getLogger(__name__)


def validate_ip(value: str) -> str:
    """Return the normalized IPv4/IPv6 address, or raise ValueError."""
    return str(ipaddress.ip_address(str(value).strip()))


def validate_port(value: Optional[int]) -> Optional[int]:
    """Return the port as an int, or raise ValueError if it is out of range."""
    if value is None:
        return None
    port = int(value)
    if not 0 <= port <= 65535:
        raise ValueError(f"Port out of range: {port}")
    return port


def sanitize_text(value: Optional[str], max_length: int) -> Optional[str]:
    """Make untrusted text safe to store: no control characters, bounded length.

    Control characters could forge extra log lines or change terminal colors.
    HTML is deliberately NOT escaped here: that happens when it is displayed.
    """
    if value is None:
        return None
    shortened = str(value)[:max_length]
    return "".join(ch if ch.isprintable() else " " for ch in shortened).strip()


def _normalize_timestamp(value: Optional[str]) -> str:
    """Return an ISO-8601 UTC timestamp (defaults to the current time)."""
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


class EventLogger:
    """Validates, stores and forwards every observed interaction."""

    def __init__(
        self,
        db: Database,
        *,
        max_path_length: int = 256,
        max_user_agent_length: int = 256,
        max_description_length: int = 512,
        on_event: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> None:
        self._db = db
        self._max_path_length = max_path_length
        self._max_user_agent_length = max_user_agent_length
        self._max_description_length = max_description_length
        self._on_event = on_event

    def log_event(
        self,
        *,
        source_ip: str,
        service: str,
        event_type: str,
        severity: str = "INFO",
        source_port: Optional[int] = None,
        destination_port: Optional[int] = None,
        request_path: Optional[str] = None,
        http_method: Optional[str] = None,
        user_agent: Optional[str] = None,
        description: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Save one event and return it, including its database `id`."""
        if service not in VALID_SERVICES:
            raise ValueError(f"Unknown service: {service!r}")
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Unknown severity: {severity!r}")

        event: Dict[str, Any] = {
            "timestamp": _normalize_timestamp(timestamp),
            "source_ip": validate_ip(source_ip),
            "source_port": validate_port(source_port),
            "destination_port": validate_port(destination_port),
            "service": service,
            "event_type": sanitize_text(event_type, 64),
            "request_path": sanitize_text(request_path, self._max_path_length),
            "http_method": sanitize_text(http_method, 16),
            "user_agent": sanitize_text(user_agent, self._max_user_agent_length),
            "severity": severity,
            "description": sanitize_text(description, self._max_description_length),
        }
        event["id"] = self._db.insert_event(event)

        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:
                # The event is already saved. A broken rule must not stop the honeypot.
                log.exception("Detection failed for event %s", event["id"])
        return event
