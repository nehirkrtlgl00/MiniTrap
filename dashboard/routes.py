"""HTTP routes and read-only JSON APIs for the MiniTrap monitoring dashboard.

All metrics, tables, charts, IP detail views, and service statuses are
served directly from SQLite and the live ServiceManager — never hardcoded.
"""

import hmac
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    render_template,
    request,
    session,
)

from core.event_logger import VALID_SEVERITIES, validate_ip

dashboard_bp = Blueprint("dashboard", __name__)


def _get_csrf_token() -> str:
    """Return or create a per-session CSRF token for dashboard forms."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


@dashboard_bp.app_context_processor
def inject_csrf_token() -> Dict[str, Any]:
    """Expose csrf_token() helper to dashboard templates."""
    return {"csrf_token": _get_csrf_token}


@dashboard_bp.before_app_request
def enforce_csrf_for_state_changes() -> None:
    """Require a valid CSRF token on any POST/PUT/PATCH/DELETE request."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        expected = session.get("_csrf_token")
        provided = (
            request.headers.get("X-CSRF-Token")
            or request.form.get("csrf_token")
            or ""
        )
        if not expected or not provided or not hmac.compare_digest(
            expected.encode("utf-8"), provided.encode("utf-8")
        ):
            abort(403, description="Invalid or missing CSRF token.")


def _get_service_statuses() -> List[Dict[str, Any]]:
    """Return live operational state for HTTP and TCP honeypots."""
    manager = current_app.extensions.get("service_manager")
    if manager is not None:
        return manager.get_statuses()

    # Fallback when the dashboard app is created without ServiceManager (e.g., unit tests).
    db = current_app.extensions["db"]
    db_rows = {row["service_name"]: row for row in db.get_services()}
    http_port = int(current_app.config["HTTP_HONEYPOT_PORT"])
    tcp_port = int(current_app.config["TCP_HONEYPOT_PORT"])

    statuses: List[Dict[str, Any]] = []
    for name, port in (("http_honeypot", http_port), ("tcp_honeypot", tcp_port)):
        row = db_rows.get(name, {})
        statuses.append(
            {
                "service_name": name,
                "configured_port": row.get("configured_port", port),
                "status": "STOPPED",
                "last_started": row.get("last_started"),
                "last_stopped": row.get("last_stopped"),
            }
        )
    return statuses


def _get_service_status(service_name: str) -> str:
    manager = current_app.extensions.get("service_manager")
    if manager is None:
        return "STOPPED"
    return manager.get_service_status(service_name)


def _parse_int_param(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(value, maximum))


@dashboard_bp.route("/")
def index():
    """Render the main SOC overview dashboard."""
    db = current_app.extensions["db"]
    overview = db.get_overview_stats()
    alerts = db.get_alerts(limit=8)
    services = _get_service_statuses()

    return render_template(
        "dashboard.html",
        app_name=current_app.config["APP_NAME"],
        app_version=current_app.config["APP_VERSION"],
        overview=overview,
        alerts=alerts,
        services=services,
        active_page="overview",
    )


@dashboard_bp.route("/events")
def events():
    """Render the paginated and filterable live events explorer."""
    db = current_app.extensions["db"]
    page = _parse_int_param("page", 1, 1, 10000)
    per_page = _parse_int_param("per_page", 20, 5, 100)

    service_filter = request.args.get("service", "").strip().upper() or None
    severity_filter = request.args.get("severity", "").strip().upper() or None
    event_type_filter = request.args.get("event_type", "").strip().upper() or None
    ip_search = request.args.get("ip", "").strip() or None

    total = db.count_events(
        service=service_filter,
        severity=severity_filter,
        event_type=event_type_filter,
        source_ip=ip_search,
    )
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)
    rows = db.get_events(
        limit=per_page,
        offset=(page - 1) * per_page,
        service=service_filter,
        severity=severity_filter,
        event_type=event_type_filter,
        source_ip=ip_search,
    )

    return render_template(
        "events.html",
        app_name=current_app.config["APP_NAME"],
        events=rows,
        total=total,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        severities=VALID_SEVERITIES,
        event_types=db.get_distinct_event_types(),
        filters={
            "service": service_filter or "",
            "severity": severity_filter or "",
            "event_type": event_type_filter or "",
            "ip": ip_search or "",
        },
        active_page="events",
    )


@dashboard_bp.route("/ip/<path:source_ip>")
def ip_details(source_ip: str):
    """Display observed history and suspected alerts for one source IP."""
    try:
        safe_ip = validate_ip(source_ip)
    except ValueError:
        abort(400, description="Invalid IP address.")

    db = current_app.extensions["db"]
    details = db.get_ip_details(safe_ip)
    return render_template(
        "ip_details.html",
        app_name=current_app.config["APP_NAME"],
        details=details,
        active_page="events",
    )


@dashboard_bp.route("/api/overview")
def api_overview():
    """Return live KPI counts, recent alerts, and real service statuses."""
    db = current_app.extensions["db"]
    return jsonify(
        {
            "overview": db.get_overview_stats(),
            "services": _get_service_statuses(),
            "recent_alerts": db.get_alerts(limit=8),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )


@dashboard_bp.route("/api/events")
def api_events():
    """Return filtered, paginated events as JSON for live dashboard updates."""
    db = current_app.extensions["db"]
    page = _parse_int_param("page", 1, 1, 10000)
    per_page = _parse_int_param("per_page", 20, 5, 100)
    offset = (page - 1) * per_page

    service_filter = request.args.get("service", "").strip().upper() or None
    severity_filter = request.args.get("severity", "").strip().upper() or None
    event_type_filter = request.args.get("event_type", "").strip().upper() or None
    ip_search = request.args.get("ip", "").strip() or None

    total = db.count_events(
        service=service_filter,
        severity=severity_filter,
        event_type=event_type_filter,
        source_ip=ip_search,
    )
    total_pages = max(1, (total + per_page - 1) // per_page)
    safe_page = min(page, total_pages)
    rows = db.get_events(
        limit=per_page,
        offset=(safe_page - 1) * per_page,
        service=service_filter,
        severity=severity_filter,
        event_type=event_type_filter,
        source_ip=ip_search,
    )

    return jsonify(
        {
            "events": rows,
            "total": total,
            "page": safe_page,
            "per_page": per_page,
            "total_pages": total_pages,
            "event_types": db.get_distinct_event_types(),
        }
    )


@dashboard_bp.route("/api/alerts")
def api_alerts():
    """Return newest suspected security alerts as JSON."""
    db = current_app.extensions["db"]
    limit = _parse_int_param("limit", 25, 1, 200)
    offset = _parse_int_param("offset", 0, 0, 100000)
    source_ip = request.args.get("source_ip", "").strip() or None
    alert_type = request.args.get("alert_type", "").strip().upper() or None

    return jsonify(
        {
            "alerts": db.get_alerts(
                limit=limit,
                offset=offset,
                source_ip=source_ip,
                alert_type=alert_type,
            ),
            "total": db.count_alerts(source_ip=source_ip, alert_type=alert_type),
        }
    )


@dashboard_bp.route("/api/stats")
def api_stats():
    """Return real aggregated datasets powering Chart.js visualizations."""
    db = current_app.extensions["db"]
    hours = _parse_int_param("hours", 24, 1, 168)
    return jsonify(
        {
            "connections_over_time": db.get_connections_over_time(hours=hours),
            "traffic_by_service": db.get_traffic_by_service(),
            "top_source_ips": db.get_top_source_ips(limit=8),
            "event_type_counts": db.get_event_type_counts(limit=8),
            "severity_distribution": db.get_severity_distribution(),
        }
    )


@dashboard_bp.route("/api/services")
def api_services():
    """Return real operational states of monitored honeypot services."""
    return jsonify({"services": _get_service_statuses()})


@dashboard_bp.route("/api/ip/<path:source_ip>")
def api_ip_details(source_ip: str):
    """Return aggregated activity JSON for a single validated IP address."""
    try:
        safe_ip = validate_ip(source_ip)
    except ValueError:
        return jsonify({"error": "Invalid IP address."}), 400

    db = current_app.extensions["db"]
    return jsonify(db.get_ip_details(safe_ip))


@dashboard_bp.route("/health")
def health():
    """Return basic application, database, and service status as JSON."""
    db = current_app.extensions["db"]
    return jsonify(
        {
            "status": "ok",
            "service": current_app.config["APP_NAME"],
            "version": current_app.config["APP_VERSION"],
            "database": "initialized",
            "event_count": db.count_events(),
            "alert_count": db.count_alerts(),
            "services": {
                "http_honeypot": _get_service_status("http_honeypot"),
                "tcp_honeypot": _get_service_status("tcp_honeypot"),
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
