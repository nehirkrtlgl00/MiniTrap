"""Phase 7: the whole system together, from a network client to the dashboard."""

import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import pytest

from app import create_app
from tests.helpers import free_ports, make_config, send_raw, wait_until

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def running_app(tmp_path):
    """Start the real `python app.py` process on free local ports."""
    dash, http, *tcp = free_ports(6)
    env = dict(
        os.environ,
        MINITRAP_DASHBOARD_PORT=str(dash),
        MINITRAP_HTTP_PORT=str(http),
        MINITRAP_TCP_PORTS=",".join(map(str, tcp)),
        MINITRAP_DB_PATH=str(tmp_path / "live.db"),
        PYTHONUNBUFFERED="1",
    )
    process = subprocess.Popen(
        [sys.executable, "app.py"], cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )

    def get(path):
        with urlopen(f"http://127.0.0.1:{dash}{path}", timeout=5) as response:
            return json.load(response)

    def is_up():
        try:
            return get("/health")["status"] == "ok"
        except (URLError, OSError):
            return False

    try:
        assert wait_until(is_up, timeout=15), "app.py did not start"
        yield process, get, http, tcp
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate()


def test_attack_simulation_reaches_dashboard_then_clean_shutdown(running_app):
    process, get, http, tcp = running_app
    assert get("/health")["services"] == {"http_honeypot": "RUNNING", "tcp_honeypot": "RUNNING"}

    for _ in range(6):  # rule 1
        body = b"username=admin&password=x"
        send_raw(http, b"POST /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                 b"Content-Type: application/x-www-form-urlencoded\r\n"
                 b"Content-Length: %d\r\n\r\n" % len(body) + body)
    send_raw(http, b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")  # rule 3
    send_raw(http, b"\x16\x03\x01\r\n\r\n")  # rule 4
    for port in tcp:  # rule 2: four TCP ports + the HTTP port
        send_raw(port, b"probe\n")

    assert wait_until(lambda: get("/api/overview")["overview"]["total_connections"] == 12)
    overview = get("/api/overview")["overview"]
    assert overview["total_login_attempts"] == 6
    assert overview["http_connections"] == 8
    assert overview["tcp_connections"] == 4

    assert wait_until(lambda: get("/api/alerts")["total"] == 4)
    # Exactly one alert per rule: the 6th login did not create a duplicate.
    assert sorted(a["alert_type"] for a in get("/api/alerts")["alerts"]) == [
        "BRUTE_FORCE_SUSPECTED", "PORT_SCAN_SUSPECTED",
        "SUSPICIOUS_PATH_ACCESS", "SUSPICIOUS_REQUEST_PATTERN",
    ]

    process.send_signal(signal.SIGINT)  # same as Ctrl+C
    output, _ = process.communicate(timeout=15)
    assert process.returncode == 0
    assert "MiniTrap stopped cleanly." in output
    assert "Traceback" not in output


def test_events_page_beyond_the_last_page_shows_the_last_page(tmp_path):
    app = create_app(make_config(tmp_path / "t.db"))
    app.extensions["event_logger"].log_event(
        source_ip="192.0.2.77", service="HTTP", event_type="HTTP_REQUEST")
    page = app.test_client().get("/events?page=99").data
    assert b"Page 1 of 1" in page
    assert b"192.0.2.77" in page


def test_csrf_check_handles_non_ascii_token(tmp_path):
    client = create_app(make_config(tmp_path / "t.db")).test_client()
    client.get("/")  # creates the session token
    response = client.post("/", data={"csrf_token": "ş"})
    assert response.status_code == 403
