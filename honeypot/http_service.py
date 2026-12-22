"""Fake HTTP administration panel (Module A).

A small Flask app, separate from the dashboard, that shows a fictional login
page. Every login fails. Each request produces exactly one event.

Never stored: passwords, password hashes, request bodies, query strings
(a query string can contain a password too) and cookies.
"""

import threading
from typing import Any, Optional, Type

from flask import Flask, Response, request
from werkzeug.exceptions import HTTPException
from werkzeug.serving import BaseWSGIServer, WSGIRequestHandler, make_server

from config import Config
from core.event_logger import EventLogger, sanitize_text

LOGIN_PATHS = ("/", "/login")

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CorpGate Console</title>
<style>
body{font-family:Arial,sans-serif;background:#e9edf2;display:flex;min-height:100vh;
align-items:center;justify-content:center;margin:0;color:#1f2d3d}
form{background:#fff;padding:32px;border-radius:6px;width:300px;border:1px solid #cfd7e0}
h1{font-size:20px;margin:0 0 4px}p{font-size:13px;color:#5a6b7d;margin:0 0 20px}
label{display:block;font-size:13px;margin-bottom:14px}
input{width:100%;box-sizing:border-box;padding:9px;margin-top:4px;border:1px solid #b8c4d0;border-radius:4px}
button{width:100%;padding:10px;background:#24527a;color:#fff;border:0;border-radius:4px;font-size:14px}
.error{color:#a32020}
</style>
</head>
<body>
<form method="post" action="/login">
<h1>CorpGate Console</h1>
<p>Appliance administration</p>
<!--MESSAGE-->
<label>Username<input name="username" autocomplete="off"></label>
<label>Password<input name="password" type="password" autocomplete="off"></label>
<button type="submit">Sign in</button>
</form>
</body>
</html>"""

LOGIN_PAGE = _PAGE.replace("<!--MESSAGE-->", "")
LOGIN_FAILED_PAGE = _PAGE.replace(
    "<!--MESSAGE-->", '<p class="error">Invalid username or password.</p>'
)


def create_honeypot_app(
    event_logger: EventLogger,
    port: int,
    config: Type[Config] = Config,
) -> Flask:
    """Build the decoy Flask app. It has no templates, files or sessions."""
    app = Flask(__name__, static_folder=None, template_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH

    def record(event_type: str, severity: str, description: str) -> None:
        """Log the current request using safe metadata only."""
        event_logger.log_event(
            source_ip=request.remote_addr or "",
            source_port=request.environ.get("REMOTE_PORT"),
            destination_port=port,
            service="HTTP",
            event_type=event_type,
            severity=severity,
            request_path=request.path,  # path only, never the query string
            http_method=request.method,
            user_agent=request.headers.get("User-Agent"),
            description=description,
        )

    @app.before_request
    def handle_request() -> Response:
        """Answer every request here, so no path or method goes unlogged."""
        if (request.content_length or 0) > config.MAX_CONTENT_LENGTH:
            record("OVERSIZED_REQUEST", "MEDIUM", "Request body exceeds the size limit")
            return Response("Payload too large", status=413, mimetype="text/plain")

        if request.method == "POST" and request.path in LOGIN_PATHS:
            # Only the username is taken from the form. The password field is
            # never looked up, so it cannot reach a log or the database.
            username = sanitize_text(
                request.form.get("username", ""), config.MAX_USERNAME_LENGTH
            )
            record("LOGIN_ATTEMPT", "MEDIUM", f"Login attempt for username '{username}'")
            return Response(LOGIN_FAILED_PAGE, status=401, mimetype="text/html")

        record("HTTP_REQUEST", "INFO", f"{request.method} request")
        if request.path in LOGIN_PATHS:
            return Response(LOGIN_PAGE, mimetype="text/html")
        return Response("Not found", status=404, mimetype="text/plain")

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException) -> Response:
        """Log bodies that were too large or broken while being read."""
        if error.code == 413:
            record("OVERSIZED_REQUEST", "MEDIUM", "Request body exceeds the size limit")
        else:
            record("MALFORMED_REQUEST", "MEDIUM", "Request could not be processed")
        return Response("Bad request", status=error.code or 400, mimetype="text/plain")

    return app


def _make_request_handler(
    event_logger: EventLogger, port: int, timeout_seconds: float
) -> Type[WSGIRequestHandler]:
    """Create a request handler class with a timeout and malformed-input logging."""

    class HoneypotRequestHandler(WSGIRequestHandler):
        timeout = timeout_seconds  # applied to the client socket by the stdlib

        def version_string(self) -> str:
            """Do not reveal the real Python/Werkzeug versions."""
            return "CorpGate"

        def log(self, type: str, message: str, *args: Any) -> None:
            """Keep client-controlled text out of the terminal."""

        def send_error(
            self, code: int, message: Optional[str] = None, explain: Optional[str] = None
        ) -> None:
            """Called when the bytes are not valid HTTP, before Flask sees them."""
            event_logger.log_event(
                source_ip=self.client_address[0],
                source_port=self.client_address[1],
                destination_port=port,
                service="HTTP",
                event_type="MALFORMED_REQUEST",
                severity="MEDIUM",
                description=f"Invalid HTTP request rejected (status {int(code)})",
            )
            # Fixed texts: the default ones repeat the client's input.
            super().send_error(code, "Bad request", "Bad request")

    return HoneypotRequestHandler


class HttpHoneypotService:
    """Runs the decoy app in a background thread."""

    def __init__(
        self,
        event_logger: EventLogger,
        host: str = "127.0.0.1",
        port: int = 8080,
        config: Type[Config] = Config,
    ) -> None:
        self._event_logger = event_logger
        self.host = host
        self.port = port
        self._config = config
        self._server: Optional[BaseWSGIServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        """True only while the listener thread is really alive."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Open the port and serve in the background. Raises OSError if busy."""
        if self.is_running:
            return
        app = create_honeypot_app(self._event_logger, self.port, self._config)
        handler = _make_request_handler(
            self._event_logger, self.port, self._config.SOCKET_TIMEOUT_SECONDS
        )
        try:
            self._server = make_server(
                self.host, self.port, app, threaded=True, request_handler=handler
            )
        except SystemExit as exc:
            # Werkzeug exits the whole program when a port is busy; we do not want that.
            raise OSError(f"cannot listen on {self.host}:{self.port}") from exc
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="http-honeypot", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop serving and release the port."""
        if self._server is not None:
            if self.is_running:
                self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None
