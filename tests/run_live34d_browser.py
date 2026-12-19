"""Own one disposable LIVE-34D fixture and browser qualification end to end."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


ROOT = Path(__file__).resolve().parents[1]


def stop(child, requested_signal):
    if child.poll() is None:
        child.send_signal(requested_signal)
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)


def fixture_origin(server):
    startup = bytearray()
    deadline = time.monotonic() + 15
    with server.stdout:
        while len(startup) <= 256:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([server.stdout], [], [], remaining)[0]:
                raise RuntimeError('Fixture startup timed out')
            part = os.read(server.stdout.fileno(), 257 - len(startup))
            if not part:
                raise RuntimeError('Fixture exited before startup')
            startup.extend(part)
            if startup.endswith(b'\n'):
                break
    data = json.loads(startup)
    if (type(data) is not dict or set(data) != {'origin', 'transport'} or data['transport'] != 'FIXTURE'
            or not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', data['origin'])):
        raise RuntimeError('Invalid fixture startup')
    return data['origin']


def chrome_port(chrome, profile):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and chrome.poll() is None:
        try:
            lines = (profile / 'DevToolsActivePort').read_text(encoding='ascii').splitlines()
        except FileNotFoundError:
            lines = []
        if lines and re.fullmatch(r'[1-9][0-9]{0,4}', lines[0]):
            return lines[0]
        time.sleep(0.1)
    raise RuntimeError('Disposable Chrome did not open its loopback DevTools port')


def run(node, chrome, evidence):
    env = {**os.environ, 'PYTHONPATH': os.pathsep.join(str(path) for path in (ROOT, ROOT / 'runtime', ROOT / 'tests'))}
    with TemporaryDirectory(prefix='aioa-live34d-browser-') as name, ExitStack() as stack:
        root = Path(name)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(reader, 'rb', buffering=0) as read_end:
            try:
                server = subprocess.Popen(
                    [sys.executable, '-B', ROOT / 'tests/rapid_alpha_browser_fixture.py', root, 'live34d', str(writer)],
                    cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, pass_fds=(writer,))
            finally:
                os.close(writer)
            stack.callback(stop, server, signal.SIGINT)
            origin = fixture_origin(server)
            profile = root / 'chrome'
            browser = subprocess.Popen(
                [chrome, '--headless=new', '--disable-dev-shm-usage', '--disable-background-networking',
                 '--disable-extensions', '--no-first-run', '--disable-quic',
                 '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
                 '--proxy-server=http://127.0.0.1:1', '--proxy-bypass-list=127.0.0.1',
                 '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
                 '--disable-component-update', f'--user-data-dir={profile}',
                 '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', 'about:blank'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(stop, browser, signal.SIGTERM)
            port = chrome_port(browser, profile)
            harness = subprocess.Popen(
                [node, ROOT / 'tests/unified_frontend_browser.mjs', origin, str(reader), evidence, port, 'live34d-zenodo'],
                cwd=ROOT, stdin=subprocess.DEVNULL, pass_fds=(reader,))
            stack.callback(stop, harness, signal.SIGTERM)
        if harness.wait(timeout=45):
            raise RuntimeError('The browser harness did not qualify the fixture')


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node', default='node')
    parser.add_argument('--chrome', default='/usr/bin/google-chrome')
    parser.add_argument('--evidence', required=True, type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, terminate)
    options.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
    run(options.node, options.chrome, options.evidence.resolve())
