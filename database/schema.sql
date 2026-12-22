-- MiniTrap database schema. Safe to run on every startup (IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT    NOT NULL,          -- ISO-8601, always UTC
    source_ip        TEXT    NOT NULL,
    source_port      INTEGER,
    destination_port INTEGER,
    service          TEXT    NOT NULL,          -- HTTP or TCP
    event_type       TEXT    NOT NULL,
    request_path     TEXT,                      -- NULL for TCP events
    http_method      TEXT,
    user_agent       TEXT,
    severity         TEXT    NOT NULL,
    description      TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT    NOT NULL,
    source_ip        TEXT    NOT NULL,
    alert_type       TEXT    NOT NULL,
    severity         TEXT    NOT NULL,
    description      TEXT    NOT NULL,
    related_event_id INTEGER REFERENCES events (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS services (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    service_name    TEXT    NOT NULL UNIQUE,    -- UNIQUE is required by the upsert in db.py
    configured_port INTEGER NOT NULL,
    status          TEXT    NOT NULL CHECK (status IN ('RUNNING', 'STOPPED')),
    last_started    TEXT,
    last_stopped    TEXT
);

-- The detection engine asks "what did this IP do recently?" on every event.
CREATE INDEX IF NOT EXISTS idx_events_ip_time   ON events (source_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type      ON events (event_type);
CREATE INDEX IF NOT EXISTS idx_events_service   ON events (service);
CREATE INDEX IF NOT EXISTS idx_alerts_ip_type_time ON alerts (source_ip, alert_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp);
