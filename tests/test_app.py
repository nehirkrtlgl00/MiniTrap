"""Automated tests for config, dashboard pages, JSON APIs, XSS, and CSRF."""

from app import create_app
from config import Config


def _make_test_config(db_path):
    """Build an isolated test config pointing to a temporary SQLite file."""

    class TestConfig(Config):
        TESTING = True
        DB_PATH = str(db_path)

    return TestConfig


def test_default_config_is_safe_and_local():
    assert Config.DEBUG is False
    assert Config.DASHBOARD_HOST == "127.0.0.1"
    assert Config.HTTP_HONEYPOT_HOST == "127.0.0.1"
    assert Config.TCP_HONEYPOT_HOST == "127.0.0.1"
    assert Config.MAX_CONTENT_LENGTH > 0
    assert Config.SESSION_COOKIE_HTTPONLY is True
    assert Config.SESSION_COOKIE_SAMESITE == "Lax"


def test_dashboard_pages_render_real_data_and_escape_xss(tmp_path):
    app = create_app(_make_test_config(tmp_path / "test.db"))
    logger = app.extensions["event_logger"]
    logger.log_event(
        source_ip="192.0.2.44",
        service="HTTP",
        event_type="LOGIN_ATTEMPT",
        severity="MEDIUM",
        destination_port=8080,
        request_path="/login",
        http_method="POST",
        description="<script>alert('xss')</script>",
    )
    client = app.test_client()

    overview_resp = client.get("/")
    assert overview_resp.status_code == 200
    assert b"Security Overview" in overview_resp.data
    assert b"chart.umd.min.js" in overview_resp.data

    events_resp = client.get("/events")
    assert events_resp.status_code == 200
    assert b"Live Events" in events_resp.data
    # Raw <script> tag must be HTML-escaped by Jinja2.
    assert b"<script>alert('xss')</script>" not in events_resp.data
    assert b"&lt;script&gt;" in events_resp.data

    ip_resp = client.get("/ip/192.0.2.44")
    assert ip_resp.status_code == 200
    assert b"192.0.2.44" in ip_resp.data
    assert b"LOGIN_ATTEMPT" in ip_resp.data

    bad_ip_resp = client.get("/ip/not-an-ip")
    assert bad_ip_resp.status_code == 400


def test_dashboard_json_apis_return_real_stats_and_filters(tmp_path):
    app = create_app(_make_test_config(tmp_path / "test.db"))
    logger = app.extensions["event_logger"]
    logger.log_event(
        source_ip="192.0.2.10",
        service="HTTP",
        event_type="HTTP_REQUEST",
        severity="INFO",
        destination_port=8080,
        request_path="/.env",
        http_method="GET",
    )
    logger.log_event(
        source_ip="198.51.100.20",
        service="TCP",
        event_type="TCP_CONNECTION",
        severity="LOW",
        destination_port=2222,
    )
    client = app.test_client()

    ov = client.get("/api/overview").get_json()
    assert ov["overview"]["total_connections"] == 2
    assert ov["overview"]["unique_source_ips"] == 2
    assert ov["overview"]["http_connections"] == 1
    assert ov["overview"]["tcp_connections"] == 1
    assert ov["overview"]["suspicious_events"] == 1  # /.env alert

    ev = client.get("/api/events?ip=192.0.2&service=HTTP").get_json()
    assert ev["total"] == 1
    assert ev["events"][0]["source_ip"] == "192.0.2.10"

    alerts = client.get("/api/alerts").get_json()
    assert alerts["total"] == 1
    assert alerts["alerts"][0]["alert_type"] == "SUSPICIOUS_PATH_ACCESS"

    stats = client.get("/api/stats?hours=24").get_json()
    assert len(stats["connections_over_time"]) == 24
    assert sum(p["count"] for p in stats["connections_over_time"]) == 2
    assert len(stats["traffic_by_service"]) == 2
    assert len(stats["top_source_ips"]) == 2
    assert len(stats["event_type_counts"]) == 2
    assert len(stats["severity_distribution"]) == 2

    svcs = client.get("/api/services").get_json()
    assert {s["service_name"] for s in svcs["services"]} == {"http_honeypot", "tcp_honeypot"}
    assert all(s["status"] == "STOPPED" for s in svcs["services"])

    ip_json = client.get("/api/ip/192.0.2.10").get_json()
    assert ip_json["total_connections"] == 1
    assert ip_json["suspicious_events"] == 1
    assert client.get("/api/ip/invalid-ip").status_code == 400


def test_health_endpoint_returns_expected_json(tmp_path):
    app = create_app(_make_test_config(tmp_path / "test.db"))
    client = app.test_client()

    response = client.get("/health")
    payload = response.get_json()

    assert response.status_code == 200
    assert payload is not None
    assert payload["status"] == "ok"
    assert payload["service"] == "MiniTrap"
    assert payload["database"] == "initialized"
    assert payload["event_count"] == 0
    assert payload["alert_count"] == 0
    assert "timestamp" in payload


def test_security_headers_and_csrf_protection(tmp_path):
    app = create_app(_make_test_config(tmp_path / "test.db"))
    client = app.test_client()

    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]

    # State-changing request without CSRF token must be rejected.
    csrf_resp = client.post("/api/events")
    assert csrf_resp.status_code == 403
