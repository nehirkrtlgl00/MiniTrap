"""Tests for Phases 3 and 4: real honeypot listeners on 127.0.0.1."""

import socket
import time

import pytest

from core.event_logger import EventLogger
from core.service_manager import ServiceManager
from database.db import Database
from honeypot.http_service import HttpHoneypotService
from honeypot.tcp_service import BANNER, TcpHoneypotService
from tests.helpers import free_ports, make_config, send_raw, wait_until


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "services.db"))
    database.initialize()
    return database


@pytest.fixture
def config(tmp_path):
    return make_config(tmp_path / "services.db")


@pytest.fixture
def http(db, config):
    service = HttpHoneypotService(EventLogger(db), port=free_ports(1)[0], config=config)
    service.start()
    yield service
    service.stop()


@pytest.fixture
def tcp(db, config):
    service = TcpHoneypotService(
        EventLogger(db), port=free_ports(1)[0], config=config, max_clients=3
    )
    service.start()
    yield service
    service.stop()


def _request(method, path, body=b"", headers=""):
    return (
        f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n{headers}"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode() + body


# --- HTTP honeypot ---------------------------------------------------------

def test_http_login_page_is_served_and_logged(http, db):
    answer = send_raw(http.port, _request("GET", "/login", headers="User-Agent: probe\r\n"))
    assert b"200 OK" in answer and b"CorpGate Console" in answer
    assert b"Werkzeug" not in answer and b"Python" not in answer
    (event,) = db.get_events()
    assert (event["event_type"], event["http_method"], event["request_path"]) == (
        "HTTP_REQUEST", "GET", "/login")
    assert event["source_ip"] == "127.0.0.1"
    assert event["source_port"] > 0
    assert event["destination_port"] == http.port
    assert event["user_agent"] == "probe"


def test_login_is_logged_but_password_never_reaches_disk(http, db):
    secret = b"S3cret-Marker-9271"
    answer = send_raw(http.port, _request("POST", "/login", b"username=admin&password=" + secret))
    send_raw(http.port, _request("GET", "/login?password=" + secret.decode()))

    assert b" 401 " in answer and b"Invalid username or password" in answer
    assert secret not in answer
    (login,) = db.get_events(event_type="LOGIN_ATTEMPT")
    assert "admin" in login["description"]
    # Look at the raw bytes of the database and its WAL files, not only the columns.
    files = list(db.db_path.parent.glob("services.db*"))
    assert files
    for file in files:
        assert secret not in file.read_bytes()


def test_username_is_cleaned_and_shortened(http, db, config):
    send_raw(http.port, _request("POST", "/login", b"username=%0Aroot" + b"A" * 500))
    (event,) = db.get_events(event_type="LOGIN_ATTEMPT")
    assert "\n" not in event["description"]
    assert event["description"].count("A") < config.MAX_USERNAME_LENGTH


@pytest.mark.parametrize("method, path", [
    ("GET", "/.env"), ("GET", "//admin"), ("TRACE", "/"), ("FOO", "/x"), ("PUT", "/upload"),
])
def test_every_path_and_method_creates_exactly_one_event(http, db, method, path):
    send_raw(http.port, _request(method, path))
    (event,) = db.get_events()
    assert event["http_method"] == method


def test_oversized_body_is_refused_without_reading_it(http, db):
    headers = b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 999999\r\n\r\n"
    assert b" 413 " in send_raw(http.port, headers)
    assert [e["event_type"] for e in db.get_events()] == ["OVERSIZED_REQUEST"]


@pytest.mark.parametrize("garbage", [b"\x16\x03\x01\x00\xff\xfe\r\n\r\n", b"GET / HTTP/9.x\r\n\r\n"])
def test_malformed_http_is_logged_and_service_survives(http, db, garbage):
    send_raw(http.port, garbage)
    assert wait_until(lambda: db.count_events(event_type="MALFORMED_REQUEST") == 1)
    assert b"200 OK" in send_raw(http.port, _request("GET", "/"))


def test_http_disconnects_a_silent_client(http):
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", http.port), timeout=5) as sock:
        assert sock.recv(10) == b""
    assert time.monotonic() - started < 3


# --- TCP honeypot ----------------------------------------------------------

def test_tcp_sends_banner_and_logs_connection(tcp, db):
    with socket.create_connection(("127.0.0.1", tcp.port), timeout=5) as sock:
        assert sock.recv(256) == BANNER
        client_port = sock.getsockname()[1]
        sock.sendall(b"hello\n")
        assert sock.recv(10) == b""  # the server closes, there is no session
    assert wait_until(lambda: db.count_events() == 1)
    (event,) = db.get_events()
    assert event["event_type"] == "TCP_CONNECTION"
    assert event["source_port"] == client_port
    assert event["destination_port"] == tcp.port
    assert "6 bytes" in event["description"]


def test_tcp_never_stores_or_answers_received_content(tcp, db):
    answer = send_raw(tcp.port, b"\x00\xff; id; whoami\n")
    assert answer == BANNER
    assert wait_until(lambda: db.count_events() == 1)
    assert "whoami" not in str(db.get_events())


def test_tcp_read_limit(db, tmp_path):
    config = make_config(tmp_path / "x.db", TCP_MAX_BYTES_READ=100)
    service = TcpHoneypotService(EventLogger(db), port=free_ports(1)[0], config=config)
    service.start()
    try:
        send_raw(service.port, b"A" * 5000)
        assert wait_until(lambda: db.count_events() == 1)
        assert "100 bytes received, read limit" in db.get_events()[0]["description"]
    finally:
        service.stop()


def test_tcp_deadline_stops_a_slow_drip_client(tcp, db):
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", tcp.port), timeout=5) as sock:
        try:
            while time.monotonic() - started < 4:
                sock.sendall(b"x")
                time.sleep(0.1)
        except OSError:
            pass  # expected: the server hung up
    assert time.monotonic() - started < 3
    assert wait_until(lambda: "timed out" in str(db.get_events()))


def test_tcp_client_limit_and_non_blocking(tcp, db):
    held = [socket.create_connection(("127.0.0.1", tcp.port), timeout=5) for _ in range(3)]
    try:
        # All three are served at the same time, none waits for another.
        assert all(sock.recv(256) == BANNER for sock in held)
        assert BANNER not in send_raw(tcp.port, b"")
        assert wait_until(lambda: "client limit" in str(db.get_events()))
    finally:
        for sock in held:
            sock.close()
    assert wait_until(lambda: db.count_events() == 4)


# --- Service manager -------------------------------------------------------

def test_service_manager_reports_real_state(db, config):
    port = free_ports(1)[0]
    manager = ServiceManager(db)
    manager.register("tcp_honeypot", TcpHoneypotService(EventLogger(db), port=port, config=config))
    assert manager.get_service_status("tcp_honeypot") == "STOPPED"
    manager.start_all()
    assert manager.get_service_status("tcp_honeypot") == "RUNNING"
    manager.stop_all()
    assert manager.get_service_status("tcp_honeypot") == "STOPPED"
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1)


def test_busy_port_is_reported_as_stopped_and_others_still_start(db, config):
    busy, free = free_ports(2)
    logger = EventLogger(db)
    manager = ServiceManager(db)
    manager.register("http_honeypot", HttpHoneypotService(logger, port=busy, config=config))
    manager.register("tcp_honeypot", TcpHoneypotService(logger, port=free, config=config))
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", busy))
        blocker.listen()
        manager.start_all()
        try:
            states = {s["service_name"]: s["status"] for s in manager.get_statuses()}
            assert states == {"http_honeypot": "STOPPED", "tcp_honeypot": "RUNNING"}
        finally:
            manager.stop_all()
