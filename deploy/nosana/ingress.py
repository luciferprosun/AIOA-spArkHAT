"""Loopback-only status facade for the bounded offline Core."""
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import json


PUBLIC_HOSTS = frozenset({"try.sparkhat.eu", "127.0.0.1:4318"})
BLOCKED_HEADERS = frozenset({
    "authorization", "cookie", "expect", "proxy-authorization", "transfer-encoding",
    "upgrade", "x-aioa-intent", "x-http-method-override", "x-original-url", "x-rewrite-url",
})


def core_ready():
    connection = HTTPConnection("127.0.0.1", 4317, timeout=1)
    try:
        connection.request("GET", "/api/bounded/status")
        response = connection.getresponse()
        if response.status != 200:
            return False
        body = response.read(4097)
        if len(body) > 4096:
            return False
        return json.loads(body) == {
            "profile": "aioa-core-bounded-v1",
            "base_sha": "c43a269afcd5cd6e49b934a297d7ae7ccaf2d9e9",
            "base_tree": "fe27e1b8736c911337e7009cadf16861bdc7dde9",
            "provider": "MOCK", "core": "BOUND_OFFLINE_FIXTURE", "effect_authority": "NONE",
            "live_verified": False,
        }
    except (OSError, ValueError, HTTPException):
        return False
    finally:
        connection.close()


class StatusHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"status": "unavailable"})

    def reply(self, code, body):
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response_only(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)
        self.close_connection = True

    def do_GET(self):
        if self.requestline not in {"GET /healthz HTTP/1.1", "GET /healthz HTTP/1.0"}:
            self.send_error(404)
            return
        if (self.headers.defects or len(self.headers) > 24
                or sum(len(k) + len(v) for k, v in self.headers.items()) > 4096
                or self.headers.get_all("Host") not in [[host] for host in PUBLIC_HOSTS]
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                or any(name.lower() in BLOCKED_HEADERS for name in self.headers)):
            self.send_error(400)
            return
        if not core_ready():
            self.send_error(503)
            return
        self.reply(200, {"status": "ready", "mode": "bounded-offline", "live_inference": False})


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 4318), StatusHandler) as server:
        server.serve_forever()
