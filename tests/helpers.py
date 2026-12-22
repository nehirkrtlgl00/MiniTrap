"""Small helpers shared by the tests. Everything stays on 127.0.0.1."""

import socket
import time

from config import Config


def free_ports(count):
    """Ask the OS for unused ports, so tests never clash with a running app."""
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def wait_until(condition, timeout=5.0):
    """Poll until condition() is true. Returns its last value."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return bool(condition())


def make_config(db_path, **overrides):
    """Build an isolated Config with short timeouts for fast tests."""
    values = {"TESTING": True, "DB_PATH": str(db_path), "SOCKET_TIMEOUT_SECONDS": 0.5}
    values.update(overrides)
    return type("TestConfig", (Config,), values)


def send_raw(port, data, finish=True):
    """Send raw bytes and return everything the server answers."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(data)
        if finish:
            sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                chunk = sock.recv(4096)
            except ConnectionResetError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
