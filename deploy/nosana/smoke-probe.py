"""Probe readiness and closed routes inside the isolated runtime container."""
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from http.client import HTTPConnection


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(port, method, path, headers=None, raw=None):
    if raw is not None:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
            connection.sendall(raw)
            with connection.makefile("rb") as stream:
                return int(stream.readline(256).split()[1]), None
    connection = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        body = response.read(8193)
        check(len(body) <= 8192, "Probe response exceeds bound")
        return response.status, json.loads(body) if body else None
    finally:
        connection.close()


def core_probe():
    code, view = request(4317, "GET", "/api/bounded/status")
    check(code == 200 and view["core"] == "BOUND_OFFLINE_FIXTURE"
          and view["effect_authority"] == "NONE" and view["live_verified"] is False,
          "Bounded Core readiness mismatch")
    identities = {}
    for field in ("Uid", "Gid"):
        line, = [line for line in Path("/proc/1/status").read_text().splitlines()
                 if line.startswith(field + ":")]
        identities[field] = [int(value) for value in line.split()[1:]]
        check(identities[field] == [10001] * 4, "PID 1 has an unexpected identity")
    lock = Path("/opt/aioa/state/runtime.lock")
    with lock.open("rb") as state:
        try:
            fcntl.flock(state, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            inode = os.fstat(state.fileno()).st_ino
        else:
            raise RuntimeError("Core did not hold the state lease")
    routes = {
        "/api/chat": "POST", "/api/session": "GET", "/api/native-operator/readiness": "GET",
        "/api/memory-patch/apply": "POST", "/api/agent/mcp/submit": "POST",
        "/api/bounded/license?path=LICENSE": "GET", "/": "GET",
    }
    denials = {}
    for path, method in routes.items():
        code, result = request(4317, method, path)
        check(code == 403 and result["error"] == "BOUNDED_ROUTE_DENIED", path)
        denials[path] = code
    return {"pid1": identities, "lease_inode": inode, "core_readiness": view, "core_denials": denials}


def ingress_probe():
    process = subprocess.Popen([sys.executable, "/opt/aioa/ingress.py"])
    try:
        for attempt in range(20):
            try:
                code, payload = request(4318, "GET", "/healthz")
                break
            except ConnectionRefusedError:
                if attempt == 19:
                    raise
                time.sleep(.1)
        check(code == 200 and payload == {
            "status": "ready", "mode": "bounded-offline", "live_inference": False,
        }, "Ingress readiness projection mismatch")
        attempts = [
            ("GET", "/api/bounded/status", {}, 404),
            ("GET", "/healthz?x=1", {}, 404),
            ("GET", "//healthz", {}, 404),
            ("GET", "/%68ealthz", {}, 404),
            ("GET", "http://try.sparkhat.eu/healthz", {}, 404),
            ("HEAD", "/healthz", {}, 501),
            ("POST", "/healthz", {}, 501),
            ("OPTIONS", "/healthz", {}, 501),
            ("GET", "/healthz", {"Authorization": "fixture"}, 400),
            ("GET", "/healthz", {"Cookie": "fixture=1"}, 400),
            ("GET", "/healthz", {"Host": "invalid.example"}, 400),
            ("GET", "/healthz", {"Content-Length": "1"}, 400),
            ("GET", "/healthz", {"Transfer-Encoding": "chunked"}, 400),
        ]
        observed = []
        for method, path, headers, expected in attempts:
            code, _ = request(4318, method, path, headers=headers)
            check(code == expected, f"Ingress unexpected response {method} {path}: {code}")
            observed.append({"method": method, "path": path, "headers": sorted(headers), "code": code})
        code, _ = request(4318, "GET", "/healthz", raw=(
            b"GET /healthz HTTP/1.1\r\nHost: try.sparkhat.eu\r\nHost: try.sparkhat.eu\r\n\r\n"
        ))
        check(code == 400, "Ingress admitted duplicate Host")
        observed.append({"case": "duplicate_host", "code": code})
        return {"ready_code": 200, "projection": payload, "denials": observed}
    finally:
        process.terminate()
        process.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:] == ["unavailable"]:
        process = subprocess.Popen([sys.executable, "/opt/aioa/ingress.py"])
        try:
            for attempt in range(20):
                try:
                    observed, _ = request(4318, "GET", "/healthz")
                    break
                except ConnectionRefusedError:
                    if attempt == 19:
                        raise
                    time.sleep(.1)
            check(observed == 503, "Ingress exposed readiness without Core")
            print(json.dumps({"unavailable_code": observed}))
        finally:
            process.terminate()
            process.wait(timeout=5)
    else:
        print(json.dumps({"core": core_probe(), "ingress": ingress_probe()}))
