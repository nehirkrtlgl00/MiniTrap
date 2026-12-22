"""Configurable rule-based detection engine (Module C).

Evaluates every logged event and generates suspected security alerts in
SQLite. Alerts describe *suspected* or *detected suspicious* behavior,
never confirmed attacks.

Rules implemented:
1. BRUTE_FORCE_SUSPECTED      — N+ login attempts from one IP in window.
2. PORT_SCAN_SUSPECTED        — N+ distinct monitored destination ports
                                from one IP in window.
3. SUSPICIOUS_PATH_ACCESS     — Requests targeting sensitive paths
                                (/.env, /admin, /phpmyadmin, /wp-admin,
                                /config, /backup, configurable).
4. SUSPICIOUS_REQUEST_PATTERN — Malformed/oversized HTTP requests, unusual
                                methods, or suspicious payload patterns.

Alert deduplication suppresses duplicate alerts of the same (source_ip,
alert_type) within `alert_cooldown_seconds`.
"""

import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote

from database.db import Database

UNUSUAL_HTTP_METHODS = frozenset({"TRACE", "CONNECT", "TRACK", "DEBUG"})

_SUSPICIOUS_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("path traversal sequence", re.compile(r"\.\./|\.\.\\", re.IGNORECASE)),
    ("null byte pattern", re.compile(r"%00|\\x00", re.IGNORECASE)),
    ("script injection pattern", re.compile(r"<\s*script|javascript:", re.IGNORECASE)),
    (
        "SQL-like probe pattern",
        re.compile(r"(?:union\s+select|or\s+1\s*=\s*1|drop\s+table)", re.IGNORECASE),
    ),
    ("command substitution probe", re.compile(r"\$\(|;\s*(?:cat|ls|id|whoami)\b", re.IGNORECASE)),
)


def _parse_iso_utc(timestamp_str: str) -> datetime:
    """Parse an ISO-8601 timestamp into a timezone-aware UTC datetime."""
    dt = datetime.fromisoformat(timestamp_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class DetectionEngine:
    """Evaluates logged events against configurable suspicious-activity rules."""

    def __init__(
        self,
        db: Database,
        *,
        monitored_ports: Iterable[int] = (8080, 2222),
        brute_force_threshold: int = 5,
        brute_force_window_seconds: int = 60,
        port_scan_threshold: int = 5,
        port_scan_window_seconds: int = 60,
        suspicious_paths: Iterable[str] = (
            "/.env",
            "/admin",
            "/phpmyadmin",
            "/wp-admin",
            "/config",
            "/backup",
        ),
        alert_cooldown_seconds: int = 120,
    ) -> None:
        self._db = db
        self._monitored_ports: Set[int] = {int(p) for p in monitored_ports}
        self.brute_force_threshold = max(1, int(brute_force_threshold))
        self.brute_force_window_seconds = max(1, int(brute_force_window_seconds))
        self.port_scan_threshold = max(1, int(port_scan_threshold))
        self.port_scan_window_seconds = max(1, int(port_scan_window_seconds))
        self.suspicious_paths: Tuple[str, ...] = tuple(
            p.strip().lower() for p in suspicious_paths if p and p.strip()
        )
        self.alert_cooldown_seconds = max(0, int(alert_cooldown_seconds))
        self._lock = threading.Lock()

    def evaluate(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze one persisted event and create any new suspected alerts."""
        created_alerts: List[Dict[str, Any]] = []
        event_time = _parse_iso_utc(event["timestamp"])

        with self._lock:
            candidates = [
                self._check_brute_force(event, event_time),
                self._check_port_scan(event, event_time),
                self._check_suspicious_path(event, event_time),
                self._check_suspicious_request_pattern(event, event_time),
            ]
            for alert in candidates:
                if alert is not None:
                    created_alerts.append(alert)

        return created_alerts

    def _emit_alert_if_not_duplicate(
        self,
        *,
        source_ip: str,
        alert_type: str,
        severity: str,
        description: str,
        related_event_id: Optional[int],
        event_time: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Persist alert unless the same (IP, alert_type) fired within cooldown."""
        if self.alert_cooldown_seconds > 0:
            cooldown_start = (
                event_time - timedelta(seconds=self.alert_cooldown_seconds)
            ).isoformat()
            recent = self._db.get_latest_alert(
                source_ip=source_ip,
                alert_type=alert_type,
                since_timestamp=cooldown_start,
            )
            if recent is not None:
                return None

        alert_record: Dict[str, Any] = {
            "timestamp": event_time.isoformat(),
            "source_ip": source_ip,
            "alert_type": alert_type,
            "severity": severity,
            "description": description,
            "related_event_id": related_event_id,
        }
        alert_id = self._db.insert_alert(alert_record)
        alert_record["id"] = alert_id
        return alert_record

    def _check_brute_force(
        self,
        event: Dict[str, Any],
        event_time: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Rule 1: N+ login attempts from same IP inside window."""
        if event.get("event_type") != "LOGIN_ATTEMPT":
            return None

        window_start = (
            event_time - timedelta(seconds=self.brute_force_window_seconds)
        ).isoformat()
        count = self._db.count_events_since(
            source_ip=event["source_ip"],
            since_timestamp=window_start,
            event_type="LOGIN_ATTEMPT",
        )
        if count < self.brute_force_threshold:
            return None

        return self._emit_alert_if_not_duplicate(
            source_ip=event["source_ip"],
            alert_type="BRUTE_FORCE_SUSPECTED",
            severity="HIGH",
            description=(
                f"Suspected brute-force activity: {count} login attempts within "
                f"{self.brute_force_window_seconds}s"
            ),
            related_event_id=event.get("id"),
            event_time=event_time,
        )

    def _check_port_scan(
        self,
        event: Dict[str, Any],
        event_time: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Rule 2: N+ distinct monitored destination ports in window."""
        dest_port = event.get("destination_port")
        if dest_port is None or int(dest_port) not in self._monitored_ports:
            return None

        window_start = (
            event_time - timedelta(seconds=self.port_scan_window_seconds)
        ).isoformat()
        distinct_ports = self._db.get_distinct_ports_since(
            source_ip=event["source_ip"],
            since_timestamp=window_start,
            monitored_ports=self._monitored_ports,
        )
        if len(distinct_ports) < self.port_scan_threshold:
            return None

        ports_label = ", ".join(str(p) for p in sorted(distinct_ports))
        return self._emit_alert_if_not_duplicate(
            source_ip=event["source_ip"],
            alert_type="PORT_SCAN_SUSPECTED",
            severity="HIGH",
            description=(
                f"Suspected port scan: {len(distinct_ports)} distinct monitored ports "
                f"({ports_label}) within {self.port_scan_window_seconds}s"
            ),
            related_event_id=event.get("id"),
            event_time=event_time,
        )

    def _check_suspicious_path(
        self,
        event: Dict[str, Any],
        event_time: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Rule 3: Requests targeting sensitive paths such as /.env or /admin."""
        if event.get("service") != "HTTP":
            return None

        raw_path = event.get("request_path")
        if not raw_path:
            return None

        normalized_path = unquote(raw_path).lower()
        matched_target = None
        for target in self.suspicious_paths:
            if (
                normalized_path == target
                or normalized_path.startswith(target + "/")
                or normalized_path.startswith(target + ".")
                or normalized_path.startswith(target + "?")
            ):
                matched_target = target
                break

        if matched_target is None:
            return None

        return self._emit_alert_if_not_duplicate(
            source_ip=event["source_ip"],
            alert_type="SUSPICIOUS_PATH_ACCESS",
            severity="MEDIUM",
            description=(
                f"Suspicious HTTP path requested: '{raw_path}' "
                f"(matched rule '{matched_target}')"
            ),
            related_event_id=event.get("id"),
            event_time=event_time,
        )

    def _check_suspicious_request_pattern(
        self,
        event: Dict[str, Any],
        event_time: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Rule 4: Unusual/malformed HTTP events or suspicious probe patterns."""
        if event.get("service") != "HTTP":
            return None

        event_type = event.get("event_type", "")
        reason: Optional[str] = None
        severity = "MEDIUM"

        if event_type == "MALFORMED_REQUEST":
            reason = "malformed HTTP request rejected"
        elif event_type == "OVERSIZED_REQUEST":
            reason = "oversized HTTP request body exceeding configured limit"
        else:
            method = (event.get("http_method") or "").upper()
            if method in UNUSUAL_HTTP_METHODS:
                reason = f"unusual HTTP method ({method})"
                severity = "LOW"
            else:
                decoded_path = unquote(event.get("request_path") or "")
                user_agent = event.get("user_agent") or ""
                inspect_targets = (decoded_path, user_agent)
                for label, pattern in _SUSPICIOUS_PATTERNS:
                    if any(pattern.search(text) for text in inspect_targets):
                        reason = f"detected {label}"
                        break

        if reason is None:
            return None

        return self._emit_alert_if_not_duplicate(
            source_ip=event["source_ip"],
            alert_type="SUSPICIOUS_REQUEST_PATTERN",
            severity=severity,
            description=f"Suspicious HTTP request pattern: {reason}",
            related_event_id=event.get("id"),
            event_time=event_time,
        )
