# Vendored verbatim from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# tests/synthetic_login_server.py). Test helper for
# tests/test_sparkhat_browser_integration.py only.
"""Synthetic login server — stdlib only, 127.0.0.1 only.

This is a *fake* login page for tests and for the manual CLI demo.
Credentials are hard-coded and obviously fake:

    user: demo
    pass: demo123

Routes:
    GET  /login   — HTML form (no real account behind it)
    POST /login   — checks demo/demo123, sets the session cookie,
                    redirects to /app; wrong credentials -> 401 page
    GET  /app     — protected page; without the cookie redirects to
                    /login. Contains a button (#do-thing) that the
                    agent clicks after login, a local image
                    (/local.png) and a deliberately *external* image
                    (http://example.com/blocked.png) so the
                    allowlist sub-resource test has something to abort.
    GET  /local.png — a 1x1 transparent PNG, served locally
    GET  /logout  — clears the session cookie, redirects to /login
    GET  /health  — "ok", for readiness probes

The session cookie is named ``sparkhat_session`` and its value is
``synthetic-session-<random>`` — it proves a login happened, it is
not a real credential and must never be reused outside a test.
"""
from __future__ import annotations

import base64
import http.server
import secrets
import threading
import urllib.parse
from http import HTTPStatus

SESSION_COOKIE = "sparkhat_session"
DEMO_USER = "demo"
DEMO_PASS = "demo123"

_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)

LOGIN_HTML = """<!doctype html><html><head><title>Synthetic login — TEST ONLY</title></head>
<body><h1>Synthetic login (TEST ONLY — no real account)</h1>
<form method="post" action="/login">
<label>Username <input name="username" type="text"></label><br>
<label>Password <input name="password" type="password"></label><br>
<button type="submit" id="login-btn">Log in</button>
</form></body></html>"""

APP_HTML = """<!doctype html><html><head><title>Synthetic app</title></head>
<body><h1 id="welcome">Welcome to the synthetic app</h1>
<p id="result">not clicked yet</p>
<button id="do-thing" onclick="document.getElementById('result').textContent='clicked: ok'">Do the thing</button>
<img src="/local.png" id="local-img" alt="local">
<img src="http://example.com/blocked.png" id="external-img" alt="external (must be blocked)">
<p><a href="/logout" id="logout-link">Log out</a></p>
</body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def _has_session(self) -> bool:
        cookie = self.headers.get("Cookie", "")
        return f"{SESSION_COOKIE}=synthetic-session-" in cookie

    def _send(self, body: bytes, status: int = 200, ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            self._send(b"ok", ctype="text/plain")
        elif path == "/login":
            self._send(LOGIN_HTML.encode())
        elif path == "/app":
            if not self._has_session():
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self._send(APP_HTML.encode())
        elif path == "/local.png":
            self._send(_PNG_1X1, ctype="image/png")
        elif path == "/logout":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; Max-Age=0")
            self.end_headers()
        else:
            self._send(b"not found", status=404, ctype="text/plain")

    def do_POST(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path != "/login":
            self._send(b"not found", status=404, ctype="text/plain")
            return
        length = int(self.headers.get("Content-Length", 0))
        fields = urllib.parse.parse_qs(self.rfile.read(length).decode())
        user = fields.get("username", [""])[0]
        pw = fields.get("password", [""])[0]
        if user == DEMO_USER and pw == DEMO_PASS:
            token = f"synthetic-session-{secrets.token_hex(8)}"
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/app")
            self.send_header(
                "Set-Cookie", f"{SESSION_COOKIE}={token}; Path=/; HttpOnly"
            )
            self.end_headers()
        else:
            self._send(b"<h1>wrong credentials (synthetic)</h1>", status=401)


class SyntheticLoginServer:
    """Threaded HTTP server on 127.0.0.1, ephemeral port."""

    def __init__(self) -> None:
        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "SyntheticLoginServer":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
