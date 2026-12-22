"""Starts and stops the honeypots and reports their real state.

A status is never just remembered: `is_running` checks the listener thread
each time, so a crashed service shows up as STOPPED on the dashboard.
"""

import logging
from typing import Any, Dict, List

from database.db import Database

log = logging.getLogger(__name__)


class ServiceManager:
    """Keeps the registered honeypot services and controls their lifecycle.

    A service needs: `start()`, `stop()`, `port` and `is_running`.
    """

    def __init__(self, db: Database) -> None:
        self._db = db
        self._services: Dict[str, Any] = {}

    def register(self, name: str, service: Any) -> None:
        """Add a service. It is not started until start_all()."""
        if name in self._services:
            raise ValueError(f"Service already registered: {name}")
        self._services[name] = service

    def start_all(self) -> None:
        """Start every service. One failure does not prevent the others."""
        for name, service in self._services.items():
            try:
                service.start()
            except OSError as exc:
                log.error("%s could not start on port %s: %s", name, service.port, exc)
            self._save_status(name, service)

    def stop_all(self) -> None:
        """Stop every service and record the final state."""
        for name, service in self._services.items():
            was_running = service.is_running
            service.stop()
            if was_running:
                self._save_status(name, service)

    def get_service_status(self, name: str) -> str:
        """Return RUNNING or STOPPED from the live service object."""
        service = self._services.get(name)
        return "RUNNING" if service is not None and service.is_running else "STOPPED"

    def get_statuses(self) -> List[Dict[str, Any]]:
        """Return live states plus the start/stop times stored in SQLite."""
        rows = {row["service_name"]: row for row in self._db.get_services()}
        return [
            {
                "service_name": name,
                "configured_port": service.port,
                "status": self.get_service_status(name),
                "last_started": rows.get(name, {}).get("last_started"),
                "last_stopped": rows.get(name, {}).get("last_stopped"),
            }
            for name, service in self._services.items()
        ]

    def _save_status(self, name: str, service: Any) -> None:
        self._db.upsert_service_status(
            name, service.port, self.get_service_status(name)
        )
