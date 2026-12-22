"""Tests for Phase 2: schema, event storage, validation and queries."""

import sqlite3

import pytest

from core.event_logger import EventLogger, sanitize_text, validate_ip
from database.db import Database


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "nested" / "test.db"))
    database.initialize()
    return database


@pytest.fixture
def logger(db):
    return EventLogger(db)


def _log(logger, ip="192.0.2.1", **kwargs):
    values = {"source_ip": ip, "service": "HTTP", "event_type": "HTTP_REQUEST"}
    values.update(kwargs)
    return logger.log_event(**values)


def test_initialize_creates_schema_and_can_run_twice(db, logger):
    _log(logger)
    db.initialize()  # a second startup must keep existing data
    info = db.get_schema_info()
    assert info["tables"] == ["alerts", "events", "services"]
    assert "idx_events_ip_time" in info["indexes"]
    assert db.count_events() == 1


def test_event_round_trip_keeps_fields_and_allows_null(db, logger):
    saved = _log(
        logger, service="TCP", event_type="TCP_CONNECTION", severity="LOW",
        source_port=50000, destination_port=2222,
    )
    row = db.get_event_by_id(saved["id"])
    assert row == saved
    assert row["request_path"] is None
    assert row["user_agent"] is None


def test_events_are_newest_first_with_pagination_and_filters(db, logger):
    for minute in range(5):
        _log(logger, timestamp=f"2026-12-22T10:0{minute}:00+00:00")
    _log(logger, ip="198.51.100.9", service="TCP", severity="LOW",
         timestamp="2026-12-22T09:00:00+00:00")

    first_page = db.get_events(limit=2)
    assert [e["timestamp"][14:16] for e in first_page] == ["04", "03"]
    assert [e["timestamp"][14:16] for e in db.get_events(limit=2, offset=2)] == ["02", "01"]
    assert db.count_events(service="TCP") == 1
    assert db.count_events(severity="LOW", source_ip="198.51") == 1


def test_sql_injection_text_is_treated_as_plain_data(db, logger):
    _log(logger, user_agent="'); DROP TABLE events; --")
    assert db.count_events(source_ip="' OR 1=1 --") == 0
    assert db.count_events() == 1


@pytest.mark.parametrize("wildcard", ["%", "_", "\\"])
def test_ip_search_does_not_treat_input_as_wildcard(db, logger, wildcard):
    _log(logger)
    assert db.count_events(source_ip=wildcard) == 0


def test_ip_details_counts_all_alerts_not_only_the_listed_ones(db, logger):
    for _ in range(7):
        db.insert_alert({
            "timestamp": "2026-12-22T10:00:00+00:00", "source_ip": "192.0.2.1",
            "alert_type": "TEST", "severity": "LOW", "description": "x",
        })
    details = db.get_ip_details("192.0.2.1", history_limit=5)
    assert len(details["alerts"]) == 5
    assert details["suspicious_events"] == 7


@pytest.mark.parametrize("good, expected", [(" 127.0.0.1 ", "127.0.0.1"), ("::1", "::1")])
def test_valid_ip_addresses(good, expected):
    assert validate_ip(good) == expected


@pytest.mark.parametrize("bad", ["", "999.1.1.1", "localhost", "1.2.3", "<script>"])
def test_invalid_ip_addresses_are_rejected(logger, db, bad):
    with pytest.raises(ValueError):
        _log(logger, ip=bad)
    assert db.count_events() == 0


def test_invalid_port_service_and_severity_are_rejected(logger):
    for bad in ({"source_port": 70000}, {"service": "FTP"}, {"severity": "BAD"}):
        with pytest.raises(ValueError):
            _log(logger, **bad)


def test_sanitize_removes_control_characters_and_truncates():
    assert sanitize_text("a\r\nb\x1b[31mc\x00", 50) == "a  b [31mc"
    assert sanitize_text("x" * 100, 10) == "x" * 10
    assert sanitize_text("\ud800", 10) == ""  # would crash SQLite otherwise
    assert sanitize_text(None, 10) is None


def test_event_is_kept_when_detection_crashes(db):
    def broken_rule(_event):
        raise RuntimeError("bug in a rule")

    _log(EventLogger(db, on_event=broken_rule))
    assert db.count_events() == 1


def test_service_status_is_updated_and_validated(db):
    db.upsert_service_status("tcp_honeypot", 2222, "RUNNING", "2026-12-22T10:00:00+00:00")
    db.upsert_service_status("tcp_honeypot", 2222, "STOPPED", "2026-12-22T11:00:00+00:00")
    (row,) = db.get_services()
    assert row["status"] == "STOPPED"
    assert row["last_started"].startswith("2026-12-22T10")
    with pytest.raises(ValueError):
        db.upsert_service_status("tcp_honeypot", 2222, "MAYBE")


def test_alert_must_reference_a_real_event(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_alert({
            "timestamp": "2026-12-22T10:00:00+00:00", "source_ip": "192.0.2.1",
            "alert_type": "TEST", "severity": "LOW", "description": "x",
            "related_event_id": 999,
        })
