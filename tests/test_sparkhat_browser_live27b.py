"""LIVE-27B sink and owner scope tests. All browser events are doubles."""
import hashlib
import importlib.util
import io
import json
import os
import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

from runtime.browser_agent.sparkhat_browser import (
    Allowlist, BlockedUrl, DownloadRejected, DownloadSink, load_session_urls,
)
from runtime.browser_agent.sparkhat_browser import core, download_sink, session_urls
from runtime.browser_agent.sparkhat_browser.egress import EgressConfig


URL = "https://example.test/a?format=pdf"
SCENARIO = Allowlist.from_strings(["example.test:443", "127.0.0.1:8080"])


@pytest.fixture
def destination(tmp_path):
    path = tmp_path / "retained"
    path.mkdir(mode=0o700)
    return path


def owner_file(tmp_path, value):
    path = tmp_path / "urls.json"
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    path.chmod(0o600)
    return path


def grant(tmp_path, *urls):
    return owner_file(tmp_path, {"version": 1, "urls": list(urls)})


@pytest.mark.parametrize(("name", "body", "mime"), [
    ("report.pdf", b"%PDF-1.7\nfixture\n%%EOF\n", "application/pdf"),
    ("notes.txt", "UTF-8 ź".encode(), "text/plain"),
    ("rows.csv", b"a,b\n1,2\n", "text/csv"),
    ("items.JSON", b'{"a": 1}', "application/json"),
    ("page.html", b"<!doctype html><html><script>fixture</script></html>", "text/html"),
    ("pixel.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDRfixture\x00\x00\x00\x00IEND\xaeB\x60\x82", "image/png"),
    ("photo.jpeg", b"\xff\xd8\xfffixture\xff\xd9", "image/jpeg"),
])
def test_content_and_private_receipt(destination, name, body, mime):
    receipt = DownloadSink(destination).capture(name, io.BytesIO(body))
    expected = dict(name=name, size=len(body), sha256=hashlib.sha256(body).hexdigest(), mime=mime)
    record = destination / f".{name}.receipt.json"
    artifact = destination / name
    assert receipt.mime == mime and json.loads(record.read_text()) == expected
    assert artifact.read_bytes() == body
    assert record.stat().st_mode & 0o777 == artifact.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(("name", "data", "reason"), [
    ("../escape.txt", b"data", "NAME"), ("/tmp/a.txt", b"data", "NAME"),
    ("a\\b.txt", b"data", "NAME"), (".secret.txt", b"data", "NAME"),
    ("a\n.txt", b"data", "NAME"), ("x" * 121 + ".txt", b"data", "NAME"),
    ("CON.txt", b"data", "NAME"), ("unsafe.exe", b"plain", "TYPE"),
    ("archive.zip", b"plain", "TYPE"), ("archive.txt", b"PK\x03\x04\x00", "TYPE"),
    ("binary.pdf", b"MZtest", "TYPE"), ("gzip.txt", b"\x1f\x8b\x08", "TYPE"),
    ("elf.txt", b"\x7fELF", "TYPE"), ("script.txt", b"#!/bin/sh\n", "TYPE"),
    ("bad.json", b"NaN", "TYPE"), ("bad.csv", b"a,b\n1\n", "TYPE"),
    ("bad.pdf", b"plain text", "TYPE"), ("utf8.txt", b"\xff", "TYPE"),
    ("svg.txt", b"<svg></svg>", "TYPE"), ("polyglot.pdf", b"%PDF-1.7\nPK\x05\x06\n%%EOF", "TYPE"),
])
def test_rejections_leave_no_staging(destination, name, data, reason):
    with pytest.raises(DownloadRejected, match=f"^DOWNLOAD_{reason}$"):
        DownloadSink(destination).capture(name, io.BytesIO(data))
    assert not list(destination.iterdir())


def test_stream_reads_only_cap_plus_probe(destination):
    sink = DownloadSink(destination, max_bytes=8)
    source = io.BytesIO(b"x" * 1000)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_SIZE"):
        sink.capture("limit.txt", source)
    assert source.tell() == 9 and not list(destination.iterdir())
    assert sink.capture("at-limit.txt", io.BytesIO(b"x" * 8)).size == 8
    with pytest.raises(DownloadRejected, match="DOWNLOAD_SOURCE"):
        sink.capture("incomplete.txt", Mock(read=Mock(side_effect=[b"partial", None])))
    assert not (destination / "incomplete.txt").exists()


def test_private_destination_and_path_replacement(tmp_path, destination):
    destination.chmod(0o750)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_DESTINATION"):
        DownloadSink(destination)
    destination.chmod(0o700)
    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_DESTINATION"):
        DownloadSink(link / destination.name)
    sink = DownloadSink(destination)
    original = destination.rename(tmp_path / "original")
    destination.mkdir(mode=0o700)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_DESTINATION"):
        sink.capture("data.txt", io.BytesIO(b"data"))
    assert not list(destination.iterdir()) and not list(original.iterdir())


@pytest.mark.parametrize("existing", ["data.txt", ".data.txt.receipt.json"])
@pytest.mark.parametrize("link", [False, True])
def test_no_overwrite_duplicate_or_symlink(destination, tmp_path, existing, link):
    placed = destination / existing
    original = tmp_path / "original" if link else placed
    original.write_bytes(b"untouched")
    if link:
        placed.symlink_to(original)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_EXISTS"):
        DownloadSink(destination).capture("data.txt", io.BytesIO(b"new"))
    assert list(destination.iterdir()) == [placed]
    assert placed.is_symlink() == link and original.read_bytes() == b"untouched"


def test_concurrent_enrollments_cannot_clobber_a_pair(destination, monkeypatch):
    stage = threading.Barrier(2, timeout=5)
    publish = download_sink._publish

    def race(source, directory, name):
        if name.startswith("."):
            stage.wait()
        publish(source, directory, name)

    monkeypatch.setattr(download_sink, "_publish", race)
    results = []

    def store(body):
        try:
            results.append(DownloadSink(destination).capture("same.txt", io.BytesIO(body)))
        except DownloadRejected as exc:
            results.append(str(exc))

    worker = threading.Thread(target=store, args=(b"first",))
    worker.start()
    try:
        store(b"second")
    finally:
        worker.join(timeout=5)
    assert not worker.is_alive() and results.count("DOWNLOAD_EXISTS") == 1
    assert len(list(destination.iterdir())) == 2
    body = (destination / "same.txt").read_bytes()
    receipt = json.loads((destination / ".same.txt.receipt.json").read_text())
    assert receipt["sha256"] == hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize("failure", [
    "receipt_link", "receipt_sync", "artifact_link", "interrupted_link", "after_publish", "receipt_tamper",
])
def test_failed_receipt_or_publish_never_leaves_a_file(destination, monkeypatch, failure):
    publish, sync = download_sink._publish, os.fsync

    def publish_fault(source, directory, name):
        is_receipt = name.startswith(".")
        if (failure, is_receipt) in {("receipt_link", True), ("artifact_link", False)}:
            raise OSError("fixture failure")
        publish(source, directory, name)
        if failure == "interrupted_link" and not is_receipt:
            raise OSError("fixture interrupted after linking")
        if failure == "receipt_tamper" and is_receipt:
            (destination / name).write_bytes(b"wrong receipt")

    def sync_fault(fd):
        if failure == "receipt_sync" and (destination / ".data.txt.receipt.json").exists():
            raise OSError("fixture receipt durability failure")
        if failure == "after_publish" and (destination / "data.txt").exists():
            raise OSError("fixture commit durability failure")
        sync(fd)

    monkeypatch.setattr(download_sink, "_publish", publish_fault)
    monkeypatch.setattr(os, "fsync", sync_fault)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_(IO|RECEIPT_CHANGED)"):
        DownloadSink(destination).capture("data.txt", io.BytesIO(b"data"))
    assert not list(destination.iterdir())


def mock_download(path, name="data.txt"):
    return SimpleNamespace(path=Mock(return_value=path), suggested_filename=name,
                           cancel=Mock(), delete=Mock(), url=URL)


def test_download_callback_rejects_before_staging_and_bounds_diagnostics(destination):
    sink = DownloadSink(destination)
    download = mock_download(None)
    download.cancel.side_effect = RuntimeError("sensitive exception")
    download.delete.side_effect = RuntimeError("sensitive exception")
    for _ in range(40):
        sink.handle(download, allowed=lambda: False)
    download.path.assert_not_called()
    assert len(sink.diagnostics) == 32
    assert set(sink.diagnostics) == {"DOWNLOAD_SCOPE", "DOWNLOAD_CANCEL_FAILED", "DOWNLOAD_DELETE_FAILED"}


@pytest.mark.parametrize("fault", ["replace", "modify", "symlink", "oversize", "revoke", "late_revoke", None])
def test_download_staging_tampering_and_cleanup(tmp_path, destination, monkeypatch, fault):
    sink = DownloadSink(destination, max_bytes=8)
    path = tmp_path / "staging"
    path.write_bytes(b"overflow!" if fault == "oversize" else b"data")
    if fault == "symlink":
        path = tmp_path / "symlink"
        path.symlink_to(tmp_path / "staging")
    elif fault in ("replace", "modify"):
        original_stamp = download_sink.stamp

        def stamp_after_read(info):
            monkeypatch.setattr(download_sink, "stamp", original_stamp)
            if fault == "replace":
                path.unlink()
            path.write_bytes(b"new!")
            return original_stamp(info)

        # The named stat used by the verifier precedes its fstat comparison.
        monkeypatch.setattr(download_sink, "stamp", stamp_after_read)
    download = mock_download(path)
    download.delete.side_effect = path.unlink
    checks = iter((True, fault != "revoke", fault != "late_revoke"))
    sink.handle(download, allowed=lambda: next(checks))
    download.delete.assert_called_once()
    assert not path.exists()
    if fault is None:
        download.cancel.assert_not_called()
        assert (destination / "data.txt").read_bytes() == b"data"
    else:
        download.cancel.assert_called_once()
        assert sink.diagnostics and not list(destination.iterdir())


def test_url_grants_are_exact_canonical_and_snapshotted(tmp_path):
    path = grant(tmp_path, "HTTPS://EXAMPLE.TEST:443/a?format=pdf", "http://127.0.0.1:8080")
    scope = load_session_urls(path, SCENARIO)
    path.write_text('{"version":1,"urls":["https://example.test/unapproved"]}')
    assert scope.urls == {URL, "http://127.0.0.1:8080/"}
    assert scope.is_allowed(URL) and scope.is_allowed("http://127.0.0.1:8080/")
    for url in (URL + "&extra=1", URL + "#fragment", "https://example.test/other",
                "http://example.test:443/a?format=pdf", "https://example.test:8443/a?format=pdf",
                "https://127.0.0.1:8080/", "http://127.0.0.1:8000/"):
        assert not scope.is_allowed(url)


@pytest.mark.parametrize("url", [
    "https://user@example.test/a", "https://@example.test/a", "https://example.test:0/a",
    "https://example.test:65536/a", "https://example.test:/a", "https://example.test:00443/a",
    "https://example.test./a", "https://example.test:8443/a", "https://example.test/%2e%2e/a",
    "https://example.test/a\\b", "https://example.test/%0d", "https://example.test/%2f",
    "https://example.test/a\n", "https://example.test/%z0", "http://example.test:443/a",
    "https://other.test/a", "https://example.test/#x", "https://example.test/" + "x" * 2048,
    "file:///tmp/x", "http://127.1:8080/a", "http://0x7f000001:8080/a",
])
def test_unapproved_or_ambiguous_urls_fail_closed(tmp_path, url):
    with pytest.raises(ValueError, match="OWNER_SESSION_URLS_REQUIRED"):
        load_session_urls(grant(tmp_path, url), SCENARIO)


@pytest.mark.parametrize("value", [
    {}, {"version": True, "urls": [URL]}, {"version": 1, "urls": URL},
    {"version": 1, "urls": []}, {"version": 1, "urls": [URL] * 65},
    {"version": 1, "urls": [URL, URL]}, {"version": 1, "urls": [None]},
    {"version": 1, "urls": [URL], "hosts": ["example.test"]},
    '{"version": 1, "version": 1, "urls": []}', " " * (64 * 1024 + 1),
])
def test_strict_bounded_schema(tmp_path, value):
    with pytest.raises(ValueError, match="OWNER_SESSION_URLS_REQUIRED"):
        load_session_urls(owner_file(tmp_path, value), SCENARIO)


@pytest.mark.parametrize("fault", ["mode", "uid", "symlink", "parent_symlink", "fifo", "hardlink"])
def test_owner_file_metadata_and_links(tmp_path, monkeypatch, fault):
    path = grant(tmp_path, URL)
    if fault == "mode":
        path.chmod(0o640)
    elif fault == "uid":
        monkeypatch.setattr(session_urls.os, "getuid", lambda: path.stat().st_uid + 1)
    elif fault == "symlink":
        target = tmp_path / "link"
        target.symlink_to(path)
        path = target
    elif fault == "parent_symlink":
        target = tmp_path / "link"
        target.symlink_to(tmp_path, target_is_directory=True)
        path = target / path.name
    elif fault == "fifo":
        path.unlink()
        os.mkfifo(path, 0o600)
    else:
        os.link(path, tmp_path / "alias")
    with pytest.raises(ValueError, match="OWNER_SESSION_URLS_REQUIRED"):
        load_session_urls(path, SCENARIO)


@pytest.fixture
def browser_module(monkeypatch):
    api = ModuleType("playwright.sync_api")
    api.BrowserContext = api.Page = api.Playwright = object
    api.sync_playwright = Mock()
    monkeypatch.setitem(sys.modules, "playwright.sync_api", api)
    name = "runtime.browser_agent.sparkhat_browser.browser"
    spec = importlib.util.find_spec(name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def request(url, previous=None):
    return SimpleNamespace(url=url, redirected_from=previous)


def test_persistent_session_cookie_and_endpoint_evidence(tmp_path, browser_module):
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", SCENARIO)
    browser._page = Mock(url=URL)
    browser._context = Mock()
    now = browser_module.time.time()
    browser.context.cookies.return_value = [
        {"name": "session_only", "expires": -1},
        {"name": "expired", "expires": now - 1},
        {"name": "persistent", "expires": now + 60},
    ]
    assert browser.persistent_session_cookie(URL, ("session_only", "expired")) is None
    assert browser.persistent_session_cookie(URL, ("persistent",)) == "persistent"
    browser.context.cookies.assert_called_with([URL])
    assert browser.authenticated_navigation(URL, SimpleNamespace(url=URL, status=200, request=request(URL)))
    for rejected in (
        None, SimpleNamespace(url=URL, status=401, request=request(URL)),
        SimpleNamespace(url=URL, status=200, request=request(URL, request(URL))),
        SimpleNamespace(url="https://example.test/login", status=200, request=request(URL)),
    ):
        assert not browser.authenticated_navigation(URL, rejected)
    browser.profile.request_stop()
    assert not browser.authenticated_navigation(URL, SimpleNamespace(url=URL, status=200, request=request(URL)))


def test_navigation_subresources_redirect_chain_and_stop(tmp_path, browser_module):
    scope = load_session_urls(grant(tmp_path, URL, "https://example.test/image.png"), SCENARIO)
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", scope)
    browser._page = Mock(url=URL)
    with pytest.raises(BlockedUrl, match="SESSION_URL_BLOCKED"):
        browser.goto("https://example.test/unapproved")
    browser._page.goto.assert_not_called()
    browser.goto(URL)
    for req, accepted in (
        (request(URL), True),
        (request("https://example.test/image.png", request(URL)), True),
        (request("https://example.test/unapproved", request(URL)), False),
        (request(URL, request("https://example.test/unapproved")), False),
        (request(URL, request("http://example.test:443/a?format=pdf")), False),
    ):
        route = Mock()
        browser._route_handler(route, req)
        assert route.continue_.called == accepted and route.abort.called != accepted
    assert set(browser.blocked_requests) == {"SESSION_URL_BLOCKED"}
    browser.profile.request_stop()
    route = Mock()
    browser._route_handler(route, request(URL))
    route.abort.assert_called_once()
    with pytest.raises(BlockedUrl, match="OWNER_BROWSER_STOPPED"):
        browser.goto(URL)


@pytest.mark.parametrize("enroll", [False, True])
def test_download_event_only_when_enrolled_and_workers_blocked(
    tmp_path, destination, monkeypatch, browser_module, enroll,
):
    # Exercise event setup behind the launch gate with a fake Playwright object.
    monkeypatch.setattr(browser_module, "require_qualified_launch", Mock())
    context, page, future_page = Mock(), Mock(), Mock()
    context.pages = [page]
    launch = browser_module.sync_playwright.return_value.start.return_value.chromium.launch_persistent_context
    launch.return_value = context
    sink = DownloadSink(destination) if enroll else None
    scope = load_session_urls(grant(tmp_path, URL), SCENARIO)
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", scope, download_sink=sink,
                                             download_ready=lambda: True)
    monkeypatch.setattr(browser.profile, "kill_chromium", Mock())
    try:
        browser.launch()
        assert launch.call_args.kwargs["service_workers"] == "block"
        assert launch.call_args.kwargs["accept_downloads"] is enroll
        context.route.assert_called_once_with("**/*", browser._route_handler)
        websocket = Mock()
        context.route_web_socket.call_args.args[1](websocket)
        websocket.close.assert_called_once_with(code=1008)
        if enroll:
            context.on.assert_called_once_with("page", browser._watch_downloads)
            context.on.call_args.args[1](future_page)
            page.on.assert_called_once_with("download", browser._handle_download)
            future_page.on.assert_called_once_with("download", browser._handle_download)
            download = mock_download(None)
            download.url = "https://example.test/unapproved"
            page.on.call_args.args[1](download)
            download.path.assert_not_called()
            download.cancel.assert_called_once()
            assert sink.diagnostics == ("DOWNLOAD_SCOPE",)
        else:
            context.on.assert_not_called()
            page.on.assert_not_called()
    finally:
        browser.stop()
    assert not browser.profile.lock_path.exists()


def test_exact_scope_and_public_egress_cannot_launch(tmp_path, monkeypatch, browser_module):
    monkeypatch.setattr(core, "require_non_root", Mock())
    local_scope = grant(tmp_path, "http://127.0.0.1:8080/")
    scoped = core.OwnerBrowserSession(profile_dir=tmp_path / "new", allowlist=SCENARIO,
                                      session_urls_path=local_scope)
    with pytest.raises(ValueError, match="SYSTEM_EGRESS_UNVERIFIED"):
        scoped.resume("http://127.0.0.1:8080/")
    assert not scoped.profile_dir.exists()
    for egress in (EgressConfig(proxy_url="http://127.0.0.1:8081"), EgressConfig(require_system_egress=False)):
        session = core.OwnerBrowserSession(profile_dir=tmp_path / "new", allowlist=SCENARIO, egress=egress)
        with pytest.raises(ValueError, match="SYSTEM_EGRESS_UNVERIFIED"):
            session.resume(URL)
    direct = browser_module.SparkhatBrowser(tmp_path / "direct", SCENARIO)
    with pytest.raises(ValueError, match="SYSTEM_EGRESS_UNVERIFIED"):
        direct.launch()
    browser_module.sync_playwright.assert_not_called()


def test_loopback_download_capture_gate(tmp_path, destination, browser_module):
    local = Allowlist.from_strings(["127.0.0.1:8080"])
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", local, download_sink=DownloadSink(destination))
    with pytest.raises(ValueError, match="DOWNLOAD_STAGING_UNVERIFIED"):
        browser.launch()
    browser_module.sync_playwright.assert_not_called()
    assert not browser.profile.lock_path.exists()


def test_proxy_flags_do_not_admit_even_a_loopback_browser(tmp_path, browser_module):
    allowlist = Allowlist.from_strings(["127.0.0.1:8080"])
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", allowlist,
                                              extra_chromium_args=["--proxy-server=http://127.0.0.1:8888"])
    with pytest.raises(ValueError, match="SYSTEM_EGRESS_UNVERIFIED"):
        browser.launch()
    browser_module.sync_playwright.assert_not_called()
    for arg in ("--remote-debugging-port=9222", "--no-sandbox=true", "--proxy-pac-url=http://127.0.0.1/example"):
        with pytest.raises(ValueError):
            browser_module.SparkhatBrowser(tmp_path / "profile", allowlist, extra_chromium_args=[arg])


def test_stopped_launch_and_stop_during_start_keep_persistent_fence(tmp_path, browser_module):
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", Allowlist.from_strings(["127.0.0.1:8080"]))
    browser.profile.request_stop()
    with pytest.raises(RuntimeError, match="OWNER_BROWSER_STOPPED"):
        browser.launch()
    browser_module.sync_playwright.assert_not_called()
    browser.profile.authorize_resume()

    def start():
        browser.profile.request_stop()
        return Mock()

    browser_module.sync_playwright.return_value.start.side_effect = start
    with pytest.raises(RuntimeError, match="OWNER_BROWSER_STOPPED"):
        browser.launch()
    assert browser.profile.stop_requested()
    assert not browser.profile.lock_path.exists()
    assert not browser.is_running


def test_browser_inspection_handover_and_control_preflight(tmp_path, browser_module):
    browser = browser_module.SparkhatBrowser(tmp_path / "profile", Allowlist.from_strings(["127.0.0.1:8080"]))
    browser._page = Mock(url="http://127.0.0.1:8080/app?session=synthetic-secret#fragment")
    browser.page.title.return_value = "Account"
    browser.page.evaluate.return_value = "Visible content\npassword=synthetic-secret"
    snapshot = browser.inspect()
    assert snapshot["url"] == "http://127.0.0.1:8080/app"
    assert "[REDACTED]" in snapshot["body_text"]
    assert "synthetic-secret" not in repr(snapshot)
    assert "form" in browser.page.evaluate.call_args.args[1]

    element = browser.page.locator.return_value.element_handle.return_value
    element.evaluate.return_value = False
    with pytest.raises(BlockedUrl, match="OWNER_BROWSER_CONTROL_HELD"):
        browser.click("#login")
    with pytest.raises(BlockedUrl, match="OWNER_BROWSER_CONTROL_HELD"):
        browser.type_text("#password", "synthetic public text")
    element.click.assert_not_called()
    element.fill.assert_not_called()
    browser.profile.write_status("owner_login")
    with pytest.raises(BlockedUrl, match="OWNER_BROWSER_HANDOVER_ACTIVE"):
        browser.inspect()
    with pytest.raises(BlockedUrl, match="OWNER_BROWSER_HANDOVER_ACTIVE"):
        browser.screenshot()
    browser.page.screenshot.assert_not_called()


def test_owner_browser_readiness_exposes_no_operations():
    from runtime.mission.modular_connect import ConnectRegistry

    chat = SimpleNamespace(web_agent=None, live=None)
    status = ConnectRegistry(chat, None).view("fixture-session")
    browser = next(row for row in status["services"] if row["id"] == "browser_login")
    assert browser["state"] == "HELD" and browser["operations"] == [] and not browser["authorized"]
    assert browser["readiness"] == {
        "system_egress": "SYSTEM_EGRESS_UNVERIFIED",
        "download_capture": "DOWNLOAD_STAGING_UNVERIFIED",
        "agent_actions": "OWNER_TOOL_BINDING_UNVERIFIED",
    }
