"""Render entrypoint: anonymous, bounded OFFLINE fixture; never the owner UI."""
from http.client import HTTPException
from http.server import ThreadingHTTPServer
import os
import signal
import subprocess
import threading
import time

# This is the existing, exact-pinned repository's shareable-preview/server.py.
import server as preview

SOURCE_SHA = "cfb52a91530f3c0c84f0404031121c887f207f11"
SOURCE_TREE = "edfd4fdccb71f08d2fa473a1c7e3dd32b26d674a"
FIXTURE_STATUS = {
    "profile": "aioa-core-bounded-v1",
    "base_sha": "c43a269afcd5cd6e49b934a297d7ae7ccaf2d9e9",
    "base_tree": "fe27e1b8736c911337e7009cadf16861bdc7dde9",
    "provider": "MOCK",
    "core": "BOUND_OFFLINE_FIXTURE",
    "effect_authority": "NONE",
    "live_verified": False,
}
VERSION = {
    "source_sha": SOURCE_SHA,
    "source_tree": SOURCE_TREE,
    "fixture_base_sha": FIXTURE_STATUS["base_sha"],
    "fixture_base_tree": FIXTURE_STATUS["base_tree"],
    "mode": "bounded-offline-render-preview",
    "agentic_web_conformance": "NOT_VERIFIED",
    "live_inference": False,
    "effect_authority": "NONE",
}
CORE_COMMAND = [
    "aioa-sparkhat-web", "--bounded-core-offline",
    "/opt/aioa/qualification-profile.json", "--state-dir", "/opt/aioa/state",
    "--host", "127.0.0.1", "--port", "4317",
]
BLOCKED_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "expect",
    "transfer-encoding", "upgrade", "x-http-method-override",
    "x-original-url", "x-rewrite-url", "x-aioa-intent",
})
PUBLIC_GET = frozenset({
    "/", "/app.js", "/style.css", "/healthz", "/version",
    "/api/demo/status", "/api/demo/run",
})


def core_ready():
    try:
        value = preview.read_core("/api/bounded/status")
        return (type(value) is dict and value == FIXTURE_STATUS
                and value.get("live_verified") is False)
    except (OSError, ValueError, HTTPException, KeyError):
        return False


def public_port(value):
    port = int(value)
    if not 1024 <= port <= 65535 or port in (4317, 18012, 18013, 19099):
        raise ValueError("Invalid public port")
    return port


def child_environment():
    # Build runtime receives no user-provided provider credentials or auth state.
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/opt/aioa/state",
        "AOIA_HOME": "/opt/aioa/state",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUNBUFFERED": "1",
        "LANG": "C.UTF-8",
    }
    return env


class StrictPreview(preview.Preview):
    def allowed(self):
        return (super().allowed()
                and len(self.headers.get_all("Host", [])) == 1
                and len(self.headers) <= 35
                and sum(len(k) + len(v) for k, v in self.headers.items()) <= 8192
                and not any(k.lower() in BLOCKED_HEADERS for k in self.headers))

    def do_GET(self):
        if not self.allowed():
            return self.send_error(400)
        if self.path not in PUBLIC_GET:
            return self.send_error(404)
        if self.path == "/version":
            return self.reply_json(200, VERSION)
        if self.path in {"/healthz", "/api/demo/status", "/api/demo/run"}:
            if not core_ready():
                return self.send_error(503)
            if self.path == "/healthz":
                return self.reply_json(200, {
                    "status": "ready", "mode": "bounded-offline",
                    "live_inference": False, "effect_authority": "NONE",
                })
        return super().do_GET()

    def do_HEAD(self):
        # Only the existing immutable static assets support HEAD.
        return super().do_HEAD()

    def reject_method(self):
        return self.send_error(405)

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_CONNECT = do_TRACE = reject_method


class LimitedServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    request_queue_size = 12

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(6)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    port = public_port(os.environ.get("PORT", "10000"))
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    child = subprocess.Popen(CORE_COMMAND, env=child_environment(), cwd="/opt/aioa",
                             stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while not stopping.is_set() and time.monotonic() < deadline:
            if child.poll() is not None:
                raise RuntimeError("Bounded Core exited before readiness")
            if core_ready():
                break
            stopping.wait(0.5)
        else:
            if stopping.is_set():
                return 0
            raise RuntimeError("Bounded Core readiness timeout; public listener not started")
        with LimitedServer(("0.0.0.0", port), StrictPreview) as httpd:
            httpd.timeout = 0.5
            print("RENDER_PREVIEW_READY; OFFLINE_FIXTURE; AUTHORITY_NONE", flush=True)
            while not stopping.is_set() and child.poll() is None:
                httpd.handle_request()
            if not stopping.is_set():
                raise RuntimeError("Bounded Core stopped; public listener closed")
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGINT)
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
