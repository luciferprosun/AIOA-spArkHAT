"""Public, read-only preview of the isolated AIOA Core."""
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
from socketserver import UnixStreamServer

ROOT = Path(__file__).parent
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8")}
ASSETS = {path: ((ROOT / name).read_bytes(), mime) for path, (name, mime) in FILES.items()}


def read_core(route):
    connection = HTTPConnection("127.0.0.1", 4317, timeout=1.5)
    try:
        connection.request("GET", route)
        response = connection.getresponse()
        data = response.read(8193)
        if response.status != 200 or len(data) > 8192:
            raise ValueError("Read unavailable")
        return json.loads(data)
    finally:
        connection.close()


def require_offline_core():
    status = read_core("/api/bounded/status")
    if (type(status) is not dict or status.get("core") != "BOUND_OFFLINE_FIXTURE"
            or status.get("effect_authority") != "NONE" or status.get("live_verified") is not False):
        raise ValueError("Unexpected Core profile")


def scenario():
    require_offline_core()
    worker = read_core("/api/bounded/worker")
    next_task = read_core("/api/bounded/continuation")
    license_view = read_core("/api/bounded/license")
    if worker["events"] != ["STARTED", "CANDIDATE", "COMPLETED"] or worker["authority"] != "NONE":
        raise ValueError("Unexpected worker evidence")
    return {"core": "ready", "mode": "bounded-offline",
            "worker": {"events": worker["events"], "authority": worker["authority"]},
            "continuation": next_task, "license": license_view["sha256"],
            "live_inference": False}


class Preview(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply_json(code, {"error": "unavailable" if code == 503 else "route denied"})

    def reply_json(self, code, result):
        self.reply(code, json.dumps(result, separators=(",", ":")).encode(), "application/json")

    def reply(self, code, data, mime):
        self.send_response_only(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    def allowed(self):
        target = self.requestline.split(" ")
        return (len(target) == 3 and target[1] == self.path
                and not self.headers.defects and len(self.headers) <= 35
                and self.headers.get_all("Content-Length", []) in ([], ["0"])
                and not any(k in self.headers for k in ("Transfer-Encoding", "Authorization", "Upgrade", "Expect")))

    def do_HEAD(self):
        if not self.allowed():
            return self.send_error(400)
        asset = ASSETS.get(self.path)
        if asset:
            return self.reply(200, *asset)
        self.send_error(404)

    def do_GET(self):
        if not self.allowed():
            return self.send_error(400)
        asset = ASSETS.get(self.path)
        if asset:
            return self.reply(200, *asset)
        if self.path == "/api/demo/run":
            if self.headers.get("Sec-Fetch-Site") == "cross-site":
                return self.send_error(400)
            try:
                self.reply_json(200, scenario())
            except (ValueError, KeyError, OSError, HTTPException):
                self.send_error(503)
            return
        if self.path != "/api/demo/status":
            return self.send_error(404)
        try:
            require_offline_core()
            self.reply_json(200, {"status": "ready", "mode": "bounded-offline", "live_inference": False})
        except (ValueError, KeyError, OSError, HTTPException):
            self.send_error(503)

    def do_POST(self):
        self.send_error(404)


if __name__ == "__main__":
    path = "/preview-socket/http.sock"
    with UnixStreamServer(path, Preview) as server:
        os.chmod(path, 0o666)
        server.serve_forever()
