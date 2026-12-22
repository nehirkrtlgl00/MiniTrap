"""Fake TCP service (Module B).

This is NOT an SSH server. It sends a fictional banner, reads a small bounded
amount of data, records one event and closes the connection. Received bytes
are only counted, never executed or stored (they could contain credentials).
"""

import logging
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Optional, Set, Tuple, Type

from config import Config
from core.event_logger import EventLogger

BANNER = b"220 CorpGate Maintenance Gateway ready\r\n"
MAX_CONCURRENT_CLIENTS = 50

log = logging.getLogger(__name__)


class TcpHoneypotService:
    """Listens on one TCP port and handles each client in its own thread."""

    def __init__(
        self,
        event_logger: EventLogger,
        host: str = "127.0.0.1",
        port: int = 2222,
        config: Type[Config] = Config,
        max_clients: int = MAX_CONCURRENT_CLIENTS,
    ) -> None:
        self._event_logger = event_logger
        self.host = host
        self.port = port
        self._timeout = config.SOCKET_TIMEOUT_SECONDS
        self._max_bytes = config.TCP_MAX_BYTES_READ
        self._max_clients = max_clients
        self._listener: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stopping = threading.Event()
        self._clients: Set[socket.socket] = set()
        self._clients_lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        """True only while the listener thread is really alive."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Open the port and accept clients in the background."""
        if self.is_running:
            return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen(64)
        except OSError:
            listener.close()
            raise
        listener.settimeout(0.5)  # wake up regularly to notice stop()
        self._listener = listener
        self._stopping.clear()
        self._thread = threading.Thread(
            target=self._accept_loop, name=f"tcp-honeypot-{self.port}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop accepting, disconnect current clients and release the port."""
        self._stopping.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._listener is not None:
            self._listener.close()
        with self._clients_lock:
            for client in self._clients:
                try:
                    client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # the client already left
        self._listener = None
        self._thread = None

    def _accept_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                client, address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                log.warning("TCP accept failed: %s", exc)
                time.sleep(0.1)
                continue

            with self._clients_lock:
                has_room = len(self._clients) < self._max_clients
                if has_room:
                    self._clients.add(client)
            if not has_room:
                client.close()
                self._record(address, _utc_now(), "Connection refused: client limit reached")
                continue
            threading.Thread(
                target=self._handle_client, args=(client, address), daemon=True
            ).start()

    def _handle_client(self, client: socket.socket, address: Tuple[str, int]) -> None:
        """Send the banner, read a little, log one event, close."""
        connected_at = _utc_now()
        received = 0
        outcome = "client closed the connection"
        try:
            client.settimeout(self._timeout)
            client.sendall(BANNER)
            received, outcome = self._read_bounded(client)
        except OSError:
            outcome = "connection lost"
        finally:
            with self._clients_lock:
                self._clients.discard(client)
            client.close()
        self._record(
            address, connected_at, f"TCP connection: {received} bytes received, {outcome}"
        )

    def _read_bounded(self, client: socket.socket) -> Tuple[int, str]:
        """Read until newline, size limit, disconnect or deadline.

        The deadline covers the whole read. A per-read timeout alone would let
        a client stay connected forever by sending one byte at a time.
        """
        deadline = time.monotonic() + self._timeout
        received = 0
        while received < self._max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return received, "timed out"
            client.settimeout(remaining)
            try:
                chunk = client.recv(min(256, self._max_bytes - received))
            except socket.timeout:
                return received, "timed out"
            if not chunk:
                return received, "client closed the connection"
            received += len(chunk)
            if b"\n" in chunk:
                return received, "message complete"
        return received, "read limit reached"

    def _record(self, address: Tuple[str, int], timestamp: str, description: str) -> None:
        try:
            self._event_logger.log_event(
                source_ip=address[0],
                source_port=address[1],
                destination_port=self.port,
                service="TCP",
                event_type="TCP_CONNECTION",
                severity="LOW",
                description=description,
                timestamp=timestamp,
            )
        except Exception:
            # A database problem must not kill the listener thread.
            log.exception("Could not record TCP event")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
