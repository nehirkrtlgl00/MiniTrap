"""Entry point for MiniTrap — Network Honeypot & Security Monitoring System.

Run locally with:
    python3 app.py
"""

import signal
from typing import Optional, Type

from flask import Flask, Response
from werkzeug.serving import make_server

from config import Config
from core.detection_engine import DetectionEngine
from core.event_logger import EventLogger
from core.service_manager import ServiceManager
from dashboard.routes import dashboard_bp
from database.db import Database
from honeypot.http_service import HttpHoneypotService
from honeypot.tcp_service import TcpHoneypotService


def create_app(
    config_class: Optional[Type[Config]] = None,
    service_manager: Optional[ServiceManager] = None,
) -> Flask:
    """Create and configure the MiniTrap dashboard Flask application."""
    app = Flask(__name__)
    app.config.from_object(config_class or Config)

    # Initialize SQLite database, detection engine, and centralized event logger.
    db = Database(app.config["DB_PATH"])
    db.initialize()

    monitored_ports = (
        int(app.config["HTTP_HONEYPOT_PORT"]),
        *(int(p) for p in app.config["TCP_HONEYPOT_PORTS"]),
    )
    detection_engine = DetectionEngine(
        db=db,
        monitored_ports=monitored_ports,
        brute_force_threshold=app.config["BRUTE_FORCE_THRESHOLD"],
        brute_force_window_seconds=app.config["BRUTE_FORCE_WINDOW_SECONDS"],
        port_scan_threshold=app.config["PORT_SCAN_THRESHOLD"],
        port_scan_window_seconds=app.config["PORT_SCAN_WINDOW_SECONDS"],
        suspicious_paths=app.config["SUSPICIOUS_PATHS"],
        alert_cooldown_seconds=app.config["ALERT_COOLDOWN_SECONDS"],
    )
    event_logger = EventLogger(
        db=db,
        max_path_length=app.config["MAX_PATH_LENGTH"],
        max_user_agent_length=app.config["MAX_USER_AGENT_LENGTH"],
        max_description_length=app.config["MAX_DESCRIPTION_LENGTH"],
        on_event=detection_engine.evaluate,
    )

    app.extensions["db"] = db
    app.extensions["detection_engine"] = detection_engine
    app.extensions["event_logger"] = event_logger
    app.extensions["service_manager"] = service_manager

    # Register the dashboard routes blueprint.
    app.register_blueprint(dashboard_bp)

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        """Attach baseline HTTP security headers to dashboard responses."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'"
        )
        return response

    return app


def print_startup_banner(config: Type[Config], service_manager: ServiceManager) -> None:
    """Print clear startup details and real service states to the terminal."""
    http_status = service_manager.get_service_status("http_honeypot")
    tcp_status = service_manager.get_service_status("tcp_honeypot")
    tcp_ports = ", ".join(str(p) for p in config.TCP_HONEYPOT_PORTS)
    print("=" * 56)
    print(f"  {config.APP_NAME} {config.APP_VERSION}")
    print("  Educational low-interaction honeypot (localhost only)")
    print("-" * 56)
    print(f"  Dashboard URL : http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")
    print(f"  Health Check  : http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}/health")
    print(f"  Database      : {config.DB_PATH}")
    print(
        f"  HTTP Honeypot : http://{config.HTTP_HONEYPOT_HOST}:{config.HTTP_HONEYPOT_PORT} "
        f"[{http_status}]"
    )
    print(
        f"  TCP Honeypot  : {config.TCP_HONEYPOT_HOST}:{tcp_ports} "
        f"[{tcp_status}]"
    )
    print("  Press Ctrl+C to stop.")
    print("=" * 56)


def main() -> None:
    """Initialize DB, start HTTP & TCP honeypots, and serve the dashboard."""
    app = create_app()
    db: Database = app.extensions["db"]
    event_logger: EventLogger = app.extensions["event_logger"]

    service_manager = ServiceManager(db)
    http_honeypot = HttpHoneypotService(
        event_logger=event_logger,
        host=app.config["HTTP_HONEYPOT_HOST"],
        port=app.config["HTTP_HONEYPOT_PORT"],
        config=Config,
    )
    service_manager.register("http_honeypot", http_honeypot)

    for index, tcp_port in enumerate(app.config["TCP_HONEYPOT_PORTS"]):
        service_name = "tcp_honeypot" if index == 0 else f"tcp_honeypot_{tcp_port}"
        tcp_honeypot = TcpHoneypotService(
            event_logger=event_logger,
            host=app.config["TCP_HONEYPOT_HOST"],
            port=tcp_port,
            config=Config,
        )
        service_manager.register(service_name, tcp_honeypot)

    app.extensions["service_manager"] = service_manager

    dashboard_server = None

    def _handle_shutdown(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _handle_shutdown)

    try:
        service_manager.start_all()
        print_startup_banner(Config, service_manager)

        # make_server allows clean shutdown alongside the honeypot thread.
        dashboard_server = make_server(
            app.config["DASHBOARD_HOST"],
            app.config["DASHBOARD_PORT"],
            app,
            threaded=True,
        )
        dashboard_server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping MiniTrap services...")
    finally:
        if dashboard_server is not None:
            dashboard_server.server_close()
        service_manager.stop_all()
        db.close()
        print("MiniTrap stopped cleanly.")


if __name__ == "__main__":
    main()
