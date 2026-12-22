"""Automated tests for Phase 5: DetectionEngine rules and deduplication."""

from datetime import datetime, timedelta, timezone

from core.detection_engine import DetectionEngine
from core.event_logger import EventLogger
from database.db import Database


def _setup(tmp_path, **engine_kwargs):
    db = Database(str(tmp_path / "detection_test.db"))
    db.initialize()
    engine = DetectionEngine(db, **engine_kwargs)
    logger = EventLogger(db, on_event=engine.evaluate)
    return db, engine, logger


def test_brute_force_rule_triggers_at_threshold_and_deduplicates(tmp_path):
    db, _engine, logger = _setup(
        tmp_path,
        brute_force_threshold=5,
        brute_force_window_seconds=60,
        alert_cooldown_seconds=120,
    )
    base = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    for i in range(4):
        logger.log_event(
            source_ip="192.0.2.50",
            service="HTTP",
            event_type="LOGIN_ATTEMPT",
            severity="MEDIUM",
            destination_port=8080,
            timestamp=(base + timedelta(seconds=i * 5)).isoformat(),
        )
    assert db.count_alerts(alert_type="BRUTE_FORCE_SUSPECTED") == 0

    # 5th attempt triggers alert; 6th & 7th inside cooldown must be deduplicated.
    for i in range(4, 7):
        logger.log_event(
            source_ip="192.0.2.50",
            service="HTTP",
            event_type="LOGIN_ATTEMPT",
            severity="MEDIUM",
            destination_port=8080,
            timestamp=(base + timedelta(seconds=i * 5)).isoformat(),
        )

    alerts = db.get_alerts(alert_type="BRUTE_FORCE_SUSPECTED")
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert "suspected" in alerts[0]["description"].lower()

    # After cooldown expires, new attempts can emit a fresh alert.
    logger.log_event(
        source_ip="192.0.2.50",
        service="HTTP",
        event_type="LOGIN_ATTEMPT",
        severity="MEDIUM",
        destination_port=8080,
        timestamp=(base + timedelta(seconds=200)).isoformat(),
    )
    # Only 1 attempt in the new 60s window -> still no new alert yet.
    assert db.count_alerts(alert_type="BRUTE_FORCE_SUSPECTED") == 1

    for i in range(4):
        logger.log_event(
            source_ip="192.0.2.50",
            service="HTTP",
            event_type="LOGIN_ATTEMPT",
            severity="MEDIUM",
            destination_port=8080,
            timestamp=(base + timedelta(seconds=205 + i)).isoformat(),
        )
    assert db.count_alerts(alert_type="BRUTE_FORCE_SUSPECTED") == 2


def test_port_scan_rule_counts_only_distinct_monitored_ports(tmp_path):
    monitored = (2222, 2223, 2224, 2225, 8080)
    db, _engine, logger = _setup(
        tmp_path,
        monitored_ports=monitored,
        port_scan_threshold=5,
        port_scan_window_seconds=60,
        alert_cooldown_seconds=120,
    )
    base = datetime(2026, 12, 22, 13, 0, 0, tzinfo=timezone.utc)

    # Unmonitored port hits must never count toward port scan suspicion.
    for unmonitored in (9000, 9001, 9002, 9003, 9004):
        logger.log_event(
            source_ip="198.51.100.7",
            service="TCP",
            event_type="TCP_CONNECTION",
            destination_port=unmonitored,
            timestamp=base.isoformat(),
        )
    assert db.count_alerts(alert_type="PORT_SCAN_SUSPECTED") == 0

    # Hitting 4 monitored ports repeatedly stays below threshold.
    for port in (2222, 2222, 2223, 2224, 2225):
        logger.log_event(
            source_ip="198.51.100.7",
            service="TCP",
            event_type="TCP_CONNECTION",
            destination_port=port,
            timestamp=(base + timedelta(seconds=5)).isoformat(),
        )
    assert db.count_alerts(alert_type="PORT_SCAN_SUSPECTED") == 0

    # 5th distinct monitored port triggers PORT_SCAN_SUSPECTED.
    logger.log_event(
        source_ip="198.51.100.7",
        service="HTTP",
        event_type="HTTP_REQUEST",
        destination_port=8080,
        request_path="/",
        timestamp=(base + timedelta(seconds=10)).isoformat(),
    )
    alerts = db.get_alerts(alert_type="PORT_SCAN_SUSPECTED")
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert "suspected port scan" in alerts[0]["description"].lower()


def test_suspicious_http_path_detection(tmp_path):
    db, _engine, logger = _setup(tmp_path, alert_cooldown_seconds=120)

    for idx, path in enumerate(("/.env", "/admin/login", "/PHPMYADMIN", "/wp-admin", "/config", "/backup.zip")):
        logger.log_event(
            source_ip=f"203.0.113.{idx + 1}",
            service="HTTP",
            event_type="HTTP_REQUEST",
            request_path=path,
            http_method="GET",
            destination_port=8080,
        )

    assert db.count_alerts(alert_type="SUSPICIOUS_PATH_ACCESS") == 6

    # Normal path should not trigger an alert.
    logger.log_event(
        source_ip="203.0.113.99",
        service="HTTP",
        event_type="HTTP_REQUEST",
        request_path="/login",
        http_method="GET",
        destination_port=8080,
    )
    assert db.count_alerts(source_ip="203.0.113.99") == 0


def test_suspicious_request_pattern_detection(tmp_path):
    db, _engine, logger = _setup(tmp_path, alert_cooldown_seconds=0)

    logger.log_event(
        source_ip="192.0.2.1",
        service="HTTP",
        event_type="MALFORMED_REQUEST",
        http_method="GET",
        destination_port=8080,
    )
    logger.log_event(
        source_ip="192.0.2.2",
        service="HTTP",
        event_type="OVERSIZED_REQUEST",
        http_method="POST",
        destination_port=8080,
    )
    logger.log_event(
        source_ip="192.0.2.3",
        service="HTTP",
        event_type="HTTP_REQUEST",
        http_method="TRACE",
        request_path="/",
        destination_port=8080,
    )
    logger.log_event(
        source_ip="192.0.2.4",
        service="HTTP",
        event_type="HTTP_REQUEST",
        http_method="GET",
        request_path="/../../etc/passwd",
        destination_port=8080,
    )
    logger.log_event(
        source_ip="192.0.2.5",
        service="HTTP",
        event_type="HTTP_REQUEST",
        http_method="GET",
        request_path="/",
        user_agent="<script>alert(1)</script>",
        destination_port=8080,
    )

    alerts = db.get_alerts(alert_type="SUSPICIOUS_REQUEST_PATTERN")
    assert len(alerts) == 5
