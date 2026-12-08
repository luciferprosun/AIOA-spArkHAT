"""Exercise the existing closed Alpha TEST HTTP fixtures inside the local image."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import unittest


_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_SENSITIVE_ENV = re.compile(r"TOKEN|PASSWORD|SECRET|API_KEY|PRIVATE_KEY|CREDENTIAL", re.IGNORECASE)


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _source_proof():
    raw = (_SOURCE_ROOT / "alpha-source-files.json").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    _require(digest == os.environ.get("AIOA_ALPHA_SOURCE_MANIFEST_SHA256"), "SOURCE_MANIFEST_MISMATCH")
    manifest = json.loads(raw)
    for name, expected in manifest["file_sha256"].items():
        path = _SOURCE_ROOT / name
        _require(path.resolve() == path and path.is_relative_to(_SOURCE_ROOT)
                 and hashlib.sha256(path.read_bytes()).hexdigest() == expected, "SOURCE_FILE_MISMATCH")
    return {
        "commit": manifest["commit"], "tree": manifest["tree"],
        "source_archive_sha256": manifest["source_archive_sha256"],
        "source_manifest_sha256": digest, "source_files_checked": len(manifest["file_sha256"]),
    }


def main():
    try:
        _require(os.getuid() == os.getgid() == 10001, "USER_MISMATCH")
        _require(socket.if_nameindex() == [(1, "lo")], "LOOPBACK_ONLY_REQUIRED")
        _require(os.statvfs("/").f_flag & os.ST_RDONLY, "READ_ONLY_ROOTFS_REQUIRED")
        _require(not any(_SENSITIVE_ENV.search(name) for name in os.environ), "CREDENTIAL_ENV_DENIED")
        status = dict(
            row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines() if ":" in row
        )
        _require(status["NoNewPrivs"].strip() == "1" and int(status["CapEff"].strip(), 16) == 0,
                 "RESTRICTED_PROCESS_REQUIRED")
        proof = _source_proof()
        os.umask(0o077)
        # The HTTP regression creates fresh synthetic tenant claims solely in
        # tmpfs. It verifies isolation, STOP, readiness and fetched artifact
        # bytes using the same loopback routes as the existing app.
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            from test_rapid_alpha_web import AlphaWebTests

            suite = unittest.defaultTestLoader.loadTestsFromTestCase(AlphaWebTests)
            expected = suite.countTestCases()
            result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        if not result.wasSuccessful():
            missing = sorted({
                match.group(1) for _, trace in result.errors
                for match in re.finditer(r"(?m)^ModuleNotFoundError: No module named ['\"]([a-zA-Z0-9_.]{1,80})['\"]$", trace)
            })
            if missing:
                print(json.dumps({"smoke": "BLOCKED", "code": "CACHED_DEPENDENCY_REQUIRED", "modules": missing}))
                return 2
        _require(result.wasSuccessful() and 0 < expected == result.testsRun and not result.skipped,
                 "ALPHA_HTTP_SMOKE_FAILED")
    except ModuleNotFoundError as error:
        missing = error.name if type(error.name) is str and re.fullmatch(r"[a-zA-Z0-9_.]{1,80}", error.name) else None
        print(json.dumps({"smoke": "BLOCKED", "code": "CACHED_DEPENDENCY_REQUIRED", "module": missing}))
        return 2
    except (OSError, ValueError, KeyError) as error:
        code = str(error) if re.fullmatch(r"[A-Z_]{1,80}", str(error)) else "SMOKE_CONTRACT_FAILED"
        print(json.dumps({"smoke": "BLOCKED", "code": code}))
        return 2
    print(json.dumps({
        "smoke": "PASS", "mode": "TEST", "http_tests": result.testsRun, "live_calls": 0,
        "uid": 10001, "gid": 10001, "network": "LOOPBACK_ONLY", "rootfs": "READ_ONLY",
        "no_new_privileges": True, **proof,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
