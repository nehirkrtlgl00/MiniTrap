"""Centralized SQLite database access layer for MiniTrap.

All SQL queries use parameter binding (?) to prevent SQL injection.
Short-lived connections with WAL mode and a write lock allow safe
concurrent access from the dashboard and honeypot listener threads.
"""

import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
VALID_SERVICE_STATUSES = ("RUNNING", "STOPPED")


class Database:
    """Thread-safe wrapper around MiniTrap's SQLite database."""

    def __init__(self, db_path: str) -> None:
        self.db_path = Path(db_path)
        self._write_lock = threading.Lock()

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection configured with row dicts and foreign keys."""
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def initialize(self) -> None:
        """Create the database file, tables, and indexes if they do not exist."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.executescript(schema_sql)
                conn.commit()
            finally:
                conn.close()

    def insert_event(self, event: Dict[str, Any]) -> int:
        """Insert a single normalized event and return its generated ID."""
        sql = """
            INSERT INTO events (
                timestamp, source_ip, source_port, destination_port,
                service, event_type, request_path, http_method,
                user_agent, severity, description
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            event["timestamp"],
            event["source_ip"],
            event.get("source_port"),
            event.get("destination_port"),
            event["service"],
            event["event_type"],
            event.get("request_path"),
            event.get("http_method"),
            event.get("user_agent"),
            event["severity"],
            event.get("description"),
        )

        with self._write_lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, params)
                conn.commit()
                return int(cursor.lastrowid)
            finally:
                conn.close()

    def get_event_by_id(self, event_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a single event by its primary key."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    @staticmethod
    def _build_event_filters(
        service: Optional[str] = None,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> Tuple[str, List[Any]]:
        """Build a parameterized WHERE clause for event queries."""
        clauses: List[str] = []
        params: List[Any] = []

        if service:
            clauses.append("service = ?")
            params.append(service)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if source_ip:
            # instr() is a plain substring search; LIKE would treat % and _ as wildcards.
            clauses.append("instr(source_ip, ?) > 0")
            params.append(source_ip.strip().lower())

        if not clauses:
            return "", params
        return " WHERE " + " AND ".join(clauses), params

    def get_events(
        self,
        limit: int = 50,
        offset: int = 0,
        service: Optional[str] = None,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve events ordered newest-first with optional filters."""
        safe_limit = max(1, min(int(limit), 500))
        safe_offset = max(0, int(offset))

        where_sql, params = self._build_event_filters(
            service=service,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
        )
        sql = (
            "SELECT * FROM events"
            f"{where_sql} "
            "ORDER BY timestamp DESC, id DESC "
            "LIMIT ? OFFSET ?"
        )
        params.extend([safe_limit, safe_offset])

        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def count_events(
        self,
        service: Optional[str] = None,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> int:
        """Return total number of events matching the optional filters."""
        where_sql, params = self._build_event_filters(
            service=service,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
        )
        sql = f"SELECT COUNT(*) AS total FROM events{where_sql}"

        conn = self._connect()
        try:
            row = conn.execute(sql, params).fetchone()
            return int(row["total"]) if row is not None else 0
        finally:
            conn.close()

    def insert_alert(self, alert: Dict[str, Any]) -> int:
        """Insert a suspected security alert and return its generated ID."""
        sql = """
            INSERT INTO alerts (
                timestamp, source_ip, alert_type, severity,
                description, related_event_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """
        params = (
            alert["timestamp"],
            alert["source_ip"],
            alert["alert_type"],
            alert["severity"],
            alert["description"],
            alert.get("related_event_id"),
        )

        with self._write_lock:
            conn = self._connect()
            try:
                cursor = conn.execute(sql, params)
                conn.commit()
                return int(cursor.lastrowid)
            finally:
                conn.close()

    def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        source_ip: Optional[str] = None,
        alert_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve alerts ordered newest-first with optional filters."""
        safe_limit = max(1, min(int(limit), 500))
        safe_offset = max(0, int(offset))

        clauses: List[str] = []
        params: List[Any] = []
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip)
        if alert_type:
            clauses.append("alert_type = ?")
            params.append(alert_type)

        where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = (
            "SELECT * FROM alerts"
            f"{where_sql} "
            "ORDER BY timestamp DESC, id DESC "
            "LIMIT ? OFFSET ?"
        )
        params.extend([safe_limit, safe_offset])

        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_latest_alert(
        self,
        source_ip: str,
        alert_type: str,
        since_timestamp: str,
    ) -> Optional[Dict[str, Any]]:
        """Find the most recent alert matching IP and type since a timestamp."""
        sql = """
            SELECT * FROM alerts
            WHERE source_ip = ? AND alert_type = ? AND timestamp >= ?
            ORDER BY timestamp DESC, id DESC
            LIMIT 1
        """
        conn = self._connect()
        try:
            row = conn.execute(
                sql,
                (source_ip, alert_type, since_timestamp),
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def count_alerts(
        self,
        source_ip: Optional[str] = None,
        alert_type: Optional[str] = None,
    ) -> int:
        """Return total number of alerts matching optional filters."""
        clauses: List[str] = []
        params: List[Any] = []
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip)
        if alert_type:
            clauses.append("alert_type = ?")
            params.append(alert_type)

        where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = f"SELECT COUNT(*) AS total FROM alerts{where_sql}"

        conn = self._connect()
        try:
            row = conn.execute(sql, params).fetchone()
            return int(row["total"]) if row is not None else 0
        finally:
            conn.close()

    def count_events_since(
        self,
        source_ip: str,
        since_timestamp: str,
        event_type: Optional[str] = None,
    ) -> int:
        """Count recent events from an exact IP (used by detection rules)."""
        clauses = ["source_ip = ?", "timestamp >= ?"]
        params: List[Any] = [source_ip, since_timestamp]
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)

        sql = "SELECT COUNT(*) AS total FROM events WHERE " + " AND ".join(clauses)
        conn = self._connect()
        try:
            row = conn.execute(sql, params).fetchone()
            return int(row["total"]) if row is not None else 0
        finally:
            conn.close()

    def get_distinct_ports_since(
        self,
        source_ip: str,
        since_timestamp: str,
        monitored_ports: Iterable[int],
    ) -> List[int]:
        """Return distinct monitored destination ports hit by an IP recently."""
        port_list = [int(p) for p in monitored_ports]
        if not port_list:
            return []

        placeholders = ", ".join("?" for _ in port_list)
        sql = (
            "SELECT DISTINCT destination_port FROM events "
            f"WHERE source_ip = ? AND timestamp >= ? "
            f"AND destination_port IN ({placeholders}) "
            "ORDER BY destination_port ASC"
        )
        params: List[Any] = [source_ip, since_timestamp, *port_list]

        conn = self._connect()
        try:
            rows = conn.execute(sql, params).fetchall()
            return [int(row["destination_port"]) for row in rows if row["destination_port"] is not None]
        finally:
            conn.close()

    def get_overview_stats(self) -> Dict[str, int]:
        """Compute live dashboard KPI metrics directly from SQLite."""
        conn = self._connect()
        try:
            total_events = int(
                conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
            )
            unique_ips = int(
                conn.execute("SELECT COUNT(DISTINCT source_ip) AS c FROM events").fetchone()["c"]
            )
            login_attempts = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM events WHERE event_type = 'LOGIN_ATTEMPT'"
                ).fetchone()["c"]
            )
            suspicious_alerts = int(
                conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
            )
            http_connections = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM events WHERE service = 'HTTP'"
                ).fetchone()["c"]
            )
            tcp_connections = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM events WHERE service = 'TCP'"
                ).fetchone()["c"]
            )
            return {
                "total_connections": total_events,
                "unique_source_ips": unique_ips,
                "total_login_attempts": login_attempts,
                "suspicious_events": suspicious_alerts,
                "http_connections": http_connections,
                "tcp_connections": tcp_connections,
            }
        finally:
            conn.close()

    def get_connections_over_time(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Group event counts into hourly UTC buckets for the last N hours."""
        safe_hours = max(1, min(int(hours), 168))
        now_utc = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        start_utc = now_utc - timedelta(hours=safe_hours - 1)
        since_iso = start_utc.isoformat()

        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT substr(timestamp, 1, 13) AS hour_bucket, COUNT(*) AS count "
                "FROM events WHERE timestamp >= ? "
                "GROUP BY hour_bucket ORDER BY hour_bucket ASC",
                (since_iso,),
            ).fetchall()
        finally:
            conn.close()

        bucket_counts = {str(row["hour_bucket"]): int(row["count"]) for row in rows}
        series: List[Dict[str, Any]] = []
        for offset in range(safe_hours):
            bucket_dt = start_utc + timedelta(hours=offset)
            bucket_key = bucket_dt.strftime("%Y-%m-%dT%H")
            series.append(
                {
                    "label": bucket_dt.strftime("%H:%M"),
                    "count": bucket_counts.get(bucket_key, 0),
                }
            )
        return series

    def get_traffic_by_service(self) -> List[Dict[str, Any]]:
        """Return real event counts grouped by service name."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT service, COUNT(*) AS count FROM events "
                "GROUP BY service ORDER BY service ASC"
            ).fetchall()
            return [{"label": str(r["service"]), "count": int(r["count"])} for r in rows]
        finally:
            conn.close()

    def get_top_source_ips(self, limit: int = 8) -> List[Dict[str, Any]]:
        """Return most active source IPs ordered by event count."""
        safe_limit = max(1, min(int(limit), 25))
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT source_ip, COUNT(*) AS count FROM events "
                "GROUP BY source_ip ORDER BY count DESC, source_ip ASC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [{"label": str(r["source_ip"]), "count": int(r["count"])} for r in rows]
        finally:
            conn.close()

    def get_event_type_counts(self, limit: int = 8) -> List[Dict[str, Any]]:
        """Return most common event types ordered by frequency."""
        safe_limit = max(1, min(int(limit), 25))
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT event_type, COUNT(*) AS count FROM events "
                "GROUP BY event_type ORDER BY count DESC, event_type ASC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [{"label": str(r["event_type"]), "count": int(r["count"])} for r in rows]
        finally:
            conn.close()

    def get_severity_distribution(self) -> List[Dict[str, Any]]:
        """Return event counts grouped by severity level."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT severity, COUNT(*) AS count FROM events "
                "GROUP BY severity ORDER BY count DESC"
            ).fetchall()
            return [{"label": str(r["severity"]), "count": int(r["count"])} for r in rows]
        finally:
            conn.close()

    def get_distinct_event_types(self) -> List[str]:
        """Return distinct recorded event types for filter dropdowns."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT DISTINCT event_type FROM events ORDER BY event_type ASC"
            ).fetchall()
            return [str(r["event_type"]) for r in rows]
        finally:
            conn.close()

    def get_ip_details(self, source_ip: str, history_limit: int = 100) -> Dict[str, Any]:
        """Aggregate full observed activity for one exact source IP."""
        safe_limit = max(1, min(int(history_limit), 500))
        conn = self._connect()
        try:
            summary = conn.execute(
                "SELECT COUNT(*) AS total, MIN(timestamp) AS first_seen, "
                "MAX(timestamp) AS last_seen "
                "FROM events WHERE source_ip = ?",
                (source_ip,),
            ).fetchone()
            services_rows = conn.execute(
                "SELECT DISTINCT service FROM events WHERE source_ip = ? ORDER BY service ASC",
                (source_ip,),
            ).fetchall()
            login_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM events "
                    "WHERE source_ip = ? AND event_type = 'LOGIN_ATTEMPT'",
                    (source_ip,),
                ).fetchone()["c"]
            )
            alert_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE source_ip = ?",
                    (source_ip,),
                ).fetchone()["c"]
            )
            alerts_rows = conn.execute(
                "SELECT * FROM alerts WHERE source_ip = ? ORDER BY timestamp DESC, id DESC LIMIT ?",
                (source_ip, safe_limit),
            ).fetchall()
            events_rows = conn.execute(
                "SELECT * FROM events WHERE source_ip = ? ORDER BY timestamp DESC, id DESC LIMIT ?",
                (source_ip, safe_limit),
            ).fetchall()

            return {
                "source_ip": source_ip,
                "total_connections": int(summary["total"]) if summary else 0,
                "first_observed": summary["first_seen"] if summary else None,
                "last_observed": summary["last_seen"] if summary else None,
                "services_accessed": [str(r["service"]) for r in services_rows],
                "login_attempts": login_count,
                "suspicious_events": alert_count,
                "alerts": [dict(r) for r in alerts_rows],
                "events": [dict(r) for r in events_rows],
            }
        finally:
            conn.close()

    def upsert_service_status(
        self,
        service_name: str,
        configured_port: int,
        status: str,
        timestamp: Optional[str] = None,
    ) -> None:
        """Record the real operational state of a honeypot service."""
        normalized_status = status.strip().upper()
        if normalized_status not in VALID_SERVICE_STATUSES:
            raise ValueError(f"Invalid service status: {status!r}")

        event_time = timestamp or datetime.now(timezone.utc).isoformat()
        last_started = event_time if normalized_status == "RUNNING" else None
        last_stopped = event_time if normalized_status == "STOPPED" else None

        sql = """
            INSERT INTO services (
                service_name, configured_port, status, last_started, last_stopped
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(service_name) DO UPDATE SET
                configured_port = excluded.configured_port,
                status = excluded.status,
                last_started = COALESCE(excluded.last_started, services.last_started),
                last_stopped = COALESCE(excluded.last_stopped, services.last_stopped)
        """

        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute(
                    sql,
                    (
                        service_name,
                        int(configured_port),
                        normalized_status,
                        last_started,
                        last_stopped,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def get_services(self) -> List[Dict[str, Any]]:
        """Return all tracked services ordered alphabetically by name."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM services ORDER BY service_name ASC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_schema_info(self) -> Dict[str, List[str]]:
        """Return lists of user-created tables and indexes for diagnostics."""
        conn = self._connect()
        try:
            tables = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                    "ORDER BY name"
                ).fetchall()
            ]
            indexes = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='index' AND name NOT LIKE 'sqlite_%' "
                    "ORDER BY name"
                ).fetchall()
            ]
            return {"tables": tables, "indexes": indexes}
        finally:
            conn.close()

    def close(self) -> None:
        """No-op hook for explicit shutdown symmetry.

        Connections are opened and closed per operation so no long-lived
        SQLite handle remains open across threads.
        """
        return None
