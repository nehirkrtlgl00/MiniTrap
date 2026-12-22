# MiniTrap

**Python-Based Low-Interaction Network Honeypot & Security Monitoring System**

> **Disclaimer:** MiniTrap is an educational, low-interaction honeypot intended strictly for cybersecurity learning, portfolio demonstration, and authorized testing in controlled local environments (`127.0.0.1`). It must not be exposed to public networks without a dedicated security review.

## What Is a Honeypot?

A honeypot is a decoy service designed to look attractive to automated scanners or attackers so defenders can safely observe incoming connection attempts, probe paths, and behavioral patterns without exposing real systems or data.

## Project Objectives

- Simulate vulnerable-looking HTTP and TCP services safely with zero system access.
- Capture structured security metadata while **never** storing passwords or executing client input.
- Detect suspicious behavioral patterns with configurable rules and deduplication.
- Present real-time metrics, charts, live events, IP investigation views, and true service states in a dark SOC-style web dashboard.

## Architecture

```mermaid
flowchart LR
    HTTP["Fake HTTP Honeypot (127.0.0.1:8080)"] --> EL["core/event_logger.py"]
    TCP["Fake TCP Honeypot (127.0.0.1:2222)"] --> EL
    EL --> DB["database/db.py (SQLite + WAL)"]
    EL --> DE["core/detection_engine.py"]
    DE --> DB
    SM["core/service_manager.py"] --> HTTP
    SM --> TCP
    SM --> DB
    DASH["dashboard/routes.py (127.0.0.1:5050)"] --> DB
    DASH --> SM
    UI["HTML/CSS/JS + Chart.js (local)"] --> DASH
```

## Technologies Used

- **Python 3** (compatible with Python 3.9+ / Apple Silicon M1)
- **Flask** (separate apps for the SOC Dashboard and the Fake HTTP Honeypot)
- **SQLite** (WAL mode, parameterized queries, indexes)
- **Python `socket` & `threading`** (bounded multi-client TCP honeypot listener)
- **HTML5, CSS3, Vanilla JavaScript** (safe DOM rendering with `textContent`)
- **Chart.js 4.4.7** (bundled locally in `static/js/chart.umd.min.js` for offline use and strict CSP)
- **Pytest** (automated unit and localhost integration tests)

## Features

- **Fake HTTP Admin Honeypot (`127.0.0.1:8080`):** Isolated fictional login portal (`CorpGate Console`), logs GET/POST/unhandled paths, returns fake `401` login failures, enforces request size limit and socket timeouts, and **never** reads/stores/hashes password values.
- **Fake TCP Honeypot (`127.0.0.1:2222`):** Sends a harmless fictional banner, performs strictly bounded reads with timeouts, safely handles binary/malformed bytes, limits concurrent clients, and exposes zero SSH authentication or shell access.
- **Detection Engine:** Evaluates every event against configurable rules with alert deduplication cooldowns:
  1. `BRUTE_FORCE_SUSPECTED` — 5+ login attempts from the same IP in 60 seconds.
  2. `PORT_SCAN_SUSPECTED` — 5+ distinct monitored destination ports from the same IP in 60 seconds.
  3. `SUSPICIOUS_PATH_ACCESS` — requests matching `/.env`, `/admin`, `/phpmyadmin`, `/wp-admin`, `/config`, `/backup`.
  4. `SUSPICIOUS_REQUEST_PATTERN` — malformed/oversized HTTP requests, unusual HTTP methods (`TRACE`, `CONNECT`, etc.), traversal/null-byte/script/SQL-like probe patterns.
- **SOC Web Dashboard (`127.0.0.1:5050`):**
  - Overview KPIs from real SQLite data (Total Connections, Unique Source IPs, Total Login Attempts, Suspicious Alerts, HTTP Connections, TCP Connections).
  - Live Service Status cards showing genuine `RUNNING` / `STOPPED` states.
  - 5 Chart.js visualizations (Connections Over Time, HTTP vs TCP Traffic, Severity Distribution, Most Active Source IPs, Most Common Event Types).
  - Paginated & filterable Live Events explorer (service, severity, event type, IP search, auto-refresh without full reload).
  - Per-IP Investigation page (`/ip/<ip>`).

## Installation (macOS / Apple Silicon)

```bash
git clone https://github.com/nehirkrtlgl00/MiniTrap.git
cd MiniTrap
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Optional: copy `.env.example` to understand supported environment variables (never commit a real `.env`).

## How to Run

```bash
source .venv/bin/activate
python3 app.py
```

Default local addresses:
- **SOC Dashboard:** `http://127.0.0.1:5050` *(port `5050` avoids macOS AirPlay Receiver on port `5000`)*
- **Fake HTTP Honeypot:** `http://127.0.0.1:8080`
- **Fake TCP Honeypot:** `127.0.0.1:2222`
- **Health Check JSON:** `http://127.0.0.1:5050/health`

Press `Ctrl+C` to stop all services cleanly.

## How to Test

### Automated Test Suite (Pytest)

```bash
source .venv/bin/activate
python3 -m pytest -v
```

Tests cover database schema/queries, SQL injection literal handling, IP/port validation, sanitization/truncation, password non-storage (including raw SQLite file bytes), HTTP & TCP honeypots, detection rules 1–4, alert deduplication, dashboard APIs, XSS escaping, CSRF protection, security headers, and full localhost end-to-end integration.

### Safe Sample Event Generator

With `python3 app.py` running in one terminal, open a second terminal and run:

```bash
source .venv/bin/activate
python3 scripts/generate_sample_events.py
```

This sends harmless test probes strictly to `127.0.0.1` so you can immediately see real charts, alerts, and IP details populate in the dashboard.

### Port Scan Rule Testing (Optional)

By default, MiniTrap monitors ports `8080` (HTTP) and `2222` (TCP). To observe `PORT_SCAN_SUSPECTED` live against 5 monitored ports, launch with additional local TCP ports:

```bash
MINITRAP_TCP_PORTS=2222,2223,2224,2225 python3 app.py
```

## Detection Rules Summary

| Rule | Alert Type | Default Trigger | Severity |
|------|------------|-----------------|----------|
| 1 | `BRUTE_FORCE_SUSPECTED` | `>= 5` login attempts from one IP within `60s` | `HIGH` |
| 2 | `PORT_SCAN_SUSPECTED` | `>= 5` distinct monitored destination ports within `60s` | `HIGH` |
| 3 | `SUSPICIOUS_PATH_ACCESS` | Paths matching `/.env`, `/admin`, `/phpmyadmin`, `/wp-admin`, `/config`, `/backup` | `MEDIUM` |
| 4 | `SUSPICIOUS_REQUEST_PATTERN` | Malformed/oversized requests, unusual methods, traversal/script/SQL-like probes | `LOW` / `MEDIUM` |

All alerts represent **suspected or detected suspicious activity**, not confirmed attacks. Duplicate alerts for the same `(source_ip, alert_type)` are suppressed for `120` seconds by default.

## Screenshots

Captured from a local run with simulated events from `127.0.0.1`.

### Overview dashboard
![Overview dashboard with metrics, service status, charts and suspected alerts](docs/screenshots/overview.png)

### Live events
![Live events table with filters](docs/screenshots/live-events.png)

### IP details
![Activity summary for one source IP](docs/screenshots/ip-details.png)

### Fake login page (the decoy)
![Fictional CorpGate Console login page](docs/screenshots/fake-login.png)

## Security Considerations

- All services bind to `127.0.0.1` by default.
- Dashboard and HTTP honeypot run as **separate Flask applications** (`static_folder=None` on honeypot).
- Submitted passwords are **never** read, hashed, echoed, logged, or saved.
- No command execution, shell access, file uploads, or outbound scanning.
- Parameterized SQL queries throughout `database/db.py`.
- Jinja2 auto-escaping in HTML templates + `textContent`-only rendering in `static/js/dashboard.js`.
- Baseline security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- CSRF token enforcement on dashboard state-changing HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`).
- Flask debug mode is forced `OFF`.
- Request body size limits, socket timeouts, bounded TCP reads, and bounded concurrent client threads.

## Limitations

- Low-interaction simulation only (no real SSH protocol negotiation or multi-step attacker engagement).
- Designed for single-machine local learning (SQLite + Python threaded servers, not distributed high-volume production ingestion).
- Does not perform GeoIP enrichment, alerting via email/Slack, or automatic firewall blocking.
- Query strings are deliberately not stored (they may contain credentials), so rule 4 inspects only the path and User-Agent.
- Received TCP data is counted but its content is not stored.
- Duplicate alerts are suppressed per IP and alert type, so probing several suspicious paths within 120 seconds creates one alert (every request is still listed under Live Events).
- Rule-based detections can produce false positives and do not confirm malicious intent.

## Future Improvements

- Optional `.env` auto-loader and YAML/JSON rule configuration.
- CSV/JSON export of filtered events from the Live Events view.
- Optional SQLite retention/rotation policy for long-running local labs.
- Additional simulated TCP banners (e.g., FTP, Telnet, HTTP proxy) for richer port-scan labs.
- Alert acknowledgment workflow using the existing CSRF middleware.
