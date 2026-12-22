"""Safe localhost-only sample traffic generator for MiniTrap testing.

Run this in a second terminal while `python3 app.py` is running to populate
the dashboard with realistic simulated HTTP, login, suspicious-path, and
TCP events strictly against 127.0.0.1.
"""

import socket
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

HTTP_BASE = "http://127.0.0.1:8080"
TCP_HOST = "127.0.0.1"
TCP_PORT = 2222


def _http_get(path: str) -> None:
    try:
        with urlopen(f"{HTTP_BASE}{path}", timeout=3) as resp:
            print(f"[HTTP GET]  {path:18s} -> {resp.status}")
    except HTTPError as err:
        print(f"[HTTP GET]  {path:18s} -> {err.code}")


def _http_login(username: str) -> None:
    payload = urlencode(
        {"username": username, "password": "sample-not-stored-password"}
    ).encode("utf-8")
    req = Request(
        f"{HTTP_BASE}/login",
        data=payload,
        method="POST",
        headers={"User-Agent": "MiniTrap-SampleClient/1.0"},
    )
    try:
        with urlopen(req, timeout=3) as resp:
            print(f"[HTTP POST] /login ({username}) -> {resp.status}")
    except HTTPError as err:
        print(f"[HTTP POST] /login ({username}) -> {err.code}")


def _tcp_probe(message: bytes) -> None:
    with socket.create_connection((TCP_HOST, TCP_PORT), timeout=3) as sock:
        banner = sock.recv(256).decode("utf-8", errors="replace").strip()
        sock.sendall(message)
        print(f"[TCP]       {TCP_HOST}:{TCP_PORT} -> banner='{banner}'")


def main() -> int:
    print("Sending safe sample events to MiniTrap on 127.0.0.1...")
    try:
        _http_get("/")
        for user in ("admin", "root", "operator", "guest", "service"):
            _http_login(user)

        for path in ("/.env", "/admin", "/wp-admin", "/phpmyadmin", "/config", "/backup"):
            _http_get(path)

        _http_get("/../../etc/passwd")
        _tcp_probe(b"HELLO-MINITRAP-TEST\n")
        _tcp_probe(b"SSH-2.0-SampleScanner\r\n")
    except (URLError, OSError) as exc:
        print(f"\nError: could not reach MiniTrap locally ({exc}).")
        print("Make sure `python3 app.py` is running first.")
        return 1

    print("\nDone! Open http://127.0.0.1:5050 to inspect updated charts and alerts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
