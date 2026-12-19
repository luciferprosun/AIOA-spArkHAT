"""Offline qualification of owner browser controls. No sockets or real accounts."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import time
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from providers.exact import ExactCallError as PublicWebError
from runtime.browser_agent.sparkhat_browser.allowlist import Allowlist, BlockedUrl
from runtime.browser_agent.sparkhat_browser.core import OwnerBrowserSession, read_owner_consent
from runtime.browser_agent.sparkhat_browser.download_sink import DownloadRejected, DownloadSink
from runtime.browser_agent.sparkhat_browser.download_stream import DownloadWireBudget
from runtime.browser_agent.sparkhat_browser.egress import LoopbackRequestPolicy, validate_proxy_url
from runtime.browser_agent.sparkhat_browser.owner_tools import FixtureBrowserTools, TOOL_FIELDS
from runtime.browser_agent.sparkhat_browser.profile import ProfileManager
from runtime.browser_agent.sparkhat_browser.session_urls import SessionURLs
from runtime.core_admission import AdmissionError, Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mobile_gateway.owner_delegation import ApprovalBinding
from runtime.mobile_gateway.wire import Identity, MobileError
from runtime.providers.exact import CancellationToken, ExactCallError
from runtime.tools import public_web

ORIGIN = "http://127.0.0.1:18080"
APP = ORIGIN + "/app"
DETAILS = ORIGIN + "/details"
FILE = ORIGIN + "/sample.txt"
GOTO, INSPECT, CLICK, DOWNLOAD = ("owner_browser_" + name for name in ("goto", "inspect", "click", "download"))
HOST = (("Host", "127.0.0.1:18080"),)


@pytest.mark.parametrize("cookie,response,expected", [
    ("demo", True, "demo"), ("demo", False, None), (None, True, None),
])
def test_core_resume_requires_prior_cookie_and_site_admission(tmp_path, monkeypatch, cookie, response, expected):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    session = OwnerBrowserSession(profile_dir=tmp_path / "profile",
                                  allowlist=Allowlist.from_strings(["127.0.0.1:18080"]))
    browser = Mock(is_running=True, profile=ProfileManager(session.profile_dir))
    browser.goto.side_effect = lambda *a, **k: browser.profile.write_status("agent_active")
    browser.persistent_session_cookie.return_value = cookie
    browser.authenticated_navigation.return_value = response
    monkeypatch.setattr(session, "_new_browser", lambda: browser)
    try:
        assert not session.agent_ready()
        assert session.resume(APP, session_cookie_names=["demo"]) == expected
        assert session.agent_ready() is bool(expected)
        assert browser.goto.called is bool(cookie)
        if expected:
            browser.persistent_session_cookie.return_value = None
            assert not session.agent_ready()
            browser.stop.assert_called_once()
        assert read_owner_consent(session.profile_dir) is None
    finally:
        session.stop()


def test_core_resume_drops_late_authenticated_readback_after_stop(tmp_path, monkeypatch):
    profile = ProfileManager(tmp_path / "profile")
    session = OwnerBrowserSession(profile_dir=profile.profile_dir,
                                  allowlist=Allowlist.from_strings(["127.0.0.1:18080"]))
    browser = Mock(is_running=True, profile=profile)
    browser.authenticated_navigation.return_value = True
    reads = []

    def cookie(*_):
        if reads:
            profile.request_stop()
        reads.append("OFFLINE_FIXTURE")
        return "demo"

    browser.persistent_session_cookie.side_effect = cookie
    monkeypatch.setattr(session, "_new_browser", lambda: browser)
    assert session.resume(APP, session_cookie_names=["demo"]) is None
    assert len(reads) == 2 and profile.stop_requested()
    assert read_owner_consent(profile.profile_dir) is None and not session.agent_ready()
    browser.stop.assert_called_once()


def test_loopback_policy_checks_each_absolute_target_and_redirect():
    granted = APP + "?format=text"
    scope = SessionURLs(frozenset({granted, FILE}), tuple(Allowlist.from_strings(["127.0.0.1:18080"]).entries))
    policy = LoopbackRequestPolicy(18080, scope)
    assert policy.admit("GET", granted, HOST + (("Connection", "keep-alive"),)) == granted
    assert policy.admit_redirect("/sample.txt") == FILE
    for target in (
        APP, APP + "?format=html", APP + "?format=text&extra=1",
        ORIGIN + "/x/../app?format=text", ORIGIN + "/%2e/app?format=text",
        granted.replace("127.0.0.1", "localhost"), granted.replace("127.0.0.1", "[::1]"),
        granted.replace("127.0.0.1", "127.0.0.2"), granted.replace("18080", "18081"),
        granted.replace("http:", "https:"), "//127.0.0.1:18080/sample.txt", "/private", "sample.txt",
    ):
        with pytest.raises(BlockedUrl):
            policy.admit("GET", target, HOST)
        with pytest.raises(BlockedUrl):
            policy.admit_redirect(target)
    for method in ("CONNECT", "POST", "HEAD"):
        with pytest.raises(BlockedUrl):
            policy.admit(method, granted, HOST)
    for headers in (
        (), HOST * 2, (("Host", "127.0.0.1:18081"),), HOST + (("Upgrade", "websocket"),),
        HOST + (("Connection", "Upgrade"),), HOST + (("Transfer-Encoding", "chunked"),),
        HOST + (("Content-Length", "0"),), HOST + (("Cookie", "synthetic"),),
        HOST + (("Authorization", "synthetic"),), HOST + (("Sec-WebSocket-Key", "fixture"),),
    ):
        with pytest.raises(BlockedUrl):
            policy.admit("GET", granted, headers)


@pytest.mark.parametrize("url", [
    "http://@127.0.0.1:8000", "http://127.0.0.1:8000?",
    "http://127.0.0.1:8000#", "http://127.0.0.1:99999", "http://bad;http:8000",
])
def test_proxy_authority_is_unambiguous(url):
    with pytest.raises(ValueError, match="EGRESS_PROXY_INVALID"):
        validate_proxy_url(url)


@pytest.fixture
def sink(tmp_path):
    tmp_path.chmod(0o700)
    return DownloadSink(tmp_path, max_bytes=32)


def budget(*, attempts=2, wire_bytes=64):
    return DownloadWireBudget(attempts=attempts, wire_bytes=wire_bytes, seconds=4)


def capture(budget, sink, wire, headers, *, name="sample.txt", status=200, allowed=lambda: True, read=None):
    return budget.capture_response(sink, name, status=status, headers=headers,
                                   read=read or (lambda count, timeout: wire.read(count)), allowed=allowed)


def test_length_chunked_and_atomic_readback(sink, tmp_path):
    wire_budget = budget()
    payload = b"synthetic text\n"
    r1 = capture(wire_budget, sink, io.BytesIO(payload), (("Content-Length", str(len(payload))),))
    wire = f"{len(payload):X}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
    r2 = capture(wire_budget, sink, io.BytesIO(wire), (("Transfer-Encoding", "chunked"),), name="other.txt")
    for receipt in (r1, r2):
        assert receipt.sha256 == hashlib.sha256(payload).hexdigest()
        assert (tmp_path / receipt.name).read_bytes() == payload
        assert (tmp_path / f".{receipt.name}.receipt.json").stat().st_mode & 0o777 == 0o600
    with pytest.raises(DownloadRejected, match="DOWNLOAD_QUOTA"):
        capture(wire_budget, sink, None, ())


@pytest.mark.parametrize("status,headers,data,reason,consumed", [
    (302, (("Location", "/sample.txt"),), b"payload", "RESPONSE", 0),
    (200, (("Content-Length", "33"),), b"payload", "SIZE", 0),
    (200, (("Content-Length", "7"), ("Transfer-Encoding", "chunked")), b"payload", "FRAMING", 0),
    (200, (("Content-Length", "10"),), b"short", "TRUNCATED", 5),
    (200, (("Transfer-Encoding", "chunked"),), b"100\r\nno", "SIZE", 5),
    (200, (("Transfer-Encoding", "chunked"),), b"0\r\nX: a\r\n", "FRAMING", 9),
    (200, (("Content-Length", "7"),), b"#!/bin\n", "TYPE", 7),
])
def test_wire_rejection_spends_bounded_bytes_and_never_publishes(sink, tmp_path, status, headers, data, reason, consumed):
    wire = io.BytesIO(data)
    with pytest.raises(DownloadRejected, match=f"DOWNLOAD_{reason}"):
        capture(budget(), sink, wire, headers, status=status)
    assert wire.tell() == consumed
    assert list(tmp_path.iterdir()) == []


def test_failed_wire_reads_spend_aggregate_budget(sink, tmp_path):
    wire_budget = budget(wire_bytes=12)
    wire = io.BytesIO(b"0\r\nX: a\r\n")
    with pytest.raises(DownloadRejected, match="DOWNLOAD_FRAMING"):
        capture(wire_budget, sink, wire, (("Transfer-Encoding", "chunked"),))
    wire = io.BytesIO(b"five!")
    with pytest.raises(DownloadRejected, match="DOWNLOAD_SIZE"):
        capture(wire_budget, sink, wire, (("Content-Length", "5"),))
    assert wire.tell() == 0 and not list(tmp_path.iterdir())


def test_uncertain_transport_timeout_does_not_restore_spent_budget(sink, tmp_path):
    wire_budget = budget(wire_bytes=8)

    def timeout(count, remaining):
        assert count == 5 and 0 < remaining <= 4
        raise TimeoutError

    with pytest.raises(DownloadRejected, match="DOWNLOAD_TIMEOUT"):
        capture(wire_budget, sink, None, (("Content-Length", "5"),), read=timeout)
    wire = io.BytesIO(b"five!")
    with pytest.raises(DownloadRejected, match="DOWNLOAD_SIZE"):
        capture(wire_budget, sink, wire, (("Content-Length", "5"),))
    assert wire.tell() == 0 and not list(tmp_path.iterdir())


def test_wire_stop_timeout_and_single_active_transfer(sink, tmp_path, monkeypatch):
    wire_budget, ready = budget(), True

    def read(count, timeout):
        nonlocal ready
        assert count == 5 and 0 < timeout <= 4
        with pytest.raises(DownloadRejected, match="DOWNLOAD_BUSY"):
            capture(wire_budget, sink, None, ())
        ready = False
        return b"five!"

    with pytest.raises(DownloadRejected, match="DOWNLOAD_SCOPE"):
        capture(wire_budget, sink, None, (("Content-Length", "5"),), read=read, allowed=lambda: ready)
    tick = time.monotonic() + 5
    monkeypatch.setattr("time.monotonic", lambda: tick)
    with pytest.raises(DownloadRejected, match="DOWNLOAD_TIMEOUT"):
        capture(wire_budget, sink, None, ())
    assert not list(tmp_path.iterdir())


@pytest.fixture
def owner():
    scope = OwnerScope("test", "synthetic", "spark-browser", "test")
    clock = [datetime(2026, 12, 10, tzinfo=timezone.utc)]
    core = CoreAdmission(LocalOwnerAssignment(
        scope, frozenset({Capability.OWNER_APPROVAL, Capability.READ}), frozenset({"test"}),
        frozenset({"fixture/synthetic"}), operator_approved=True), clock=lambda: clock[0])
    principal = core.local_operator(Capability.OWNER_APPROVAL)
    approval, transport = [Identity(ec.generate_private_key(ec.SECP256R1())) for _ in range(2)]
    binding = ApprovalBinding(canonical_sha256(scope), "a" * 64, transport.audience, approval.spki,
                              transport.spki, "b" * 40, "c" * 64, principal.actor_session_id, 1, 1)
    try:
        yield core, principal, binding, approval, transport, clock
    finally:
        core.close()


def execute(fixture, name, fields, signature, *, cancel=None):
    return fixture.dispatch(name, fields, signature, cancel=cancel or CancellationToken(),
                            deadline=time.monotonic() + 5)


def test_exact_owner_review_coverage_and_no_replay(owner):
    core, principal, binding, approval, transport, _ = owner
    fixture = FixtureBrowserTools(core, principal, binding, enrollment_generation=1)
    with pytest.raises(ValueError, match="REVIEW_UNAVAILABLE"):
        fixture.prepare(principal, INSPECT, {"url": APP})
    with pytest.raises(MobileError):
        fixture.enroll(transport.sign(fixture.challenge.payload()))
    fixture.enroll(approval.sign(fixture.challenge.payload()))
    with pytest.raises(ValueError, match="REPLAY"):
        fixture.enroll(approval.sign(fixture.challenge.payload()))
    with pytest.raises(AdmissionError):
        fixture.prepare(core.local_operator(Capability.READ), INSPECT, {"url": APP})
    for name, fields, expected in (
        (INSPECT, {"url": APP}, {"url": APP, "preview_clicked": False}),
        (CLICK, {"url": APP, "selector": "#preview"}, {"url": APP, "preview_clicked": True}),
        (GOTO, {"url": DETAILS}, {"url": DETAILS}),
        (INSPECT, {"url": DETAILS}, {"url": DETAILS, "preview_clicked": False}),
        (DOWNLOAD, {"url": FILE, "destination": "sample.txt"}, {
            "name": "sample.txt", "size": 32, "mime": "text/plain",
            "sha256": hashlib.sha256(b"Synthetic Spark Browser sample.\n").hexdigest(),
        }),
    ):
        review = fixture.prepare(principal, name, fields)
        with pytest.raises(MobileError):
            execute(fixture, name, fields, transport.sign(review.payload()))
        signature = approval.sign(review.payload())
        receipt = execute(fixture, name, fields, signature)
        assert receipt["session"] == fixture.challenge.session_id
        assert receipt["observation"] == expected
        assert receipt["observation_sha256"] == canonical_sha256(expected)
        assert receipt["review_sha256"] == canonical_sha256(review.payload())
        assert not receipt["automatic_retry"]
        with pytest.raises(ValueError, match="REPLAY"):
            execute(fixture, name, fields, signature)


def test_typed_browser_fixture_denies_effects_out_of_scope_and_stops(owner):
    core, principal, binding, approval, _, _ = owner
    fixture = FixtureBrowserTools(core, principal, binding, enrollment_generation=1)
    fixture.enroll(approval.sign(fixture.challenge.payload()))
    cancel = CancellationToken()
    deadline = time.monotonic() + 5
    assert [row["function"]["name"] for row in fixture.model_definitions()] == [
        INSPECT, GOTO, "owner_browser_stop"]
    fields = {"url": DETAILS}
    review = fixture.prepare(principal, GOTO, fields)
    signature = approval.sign(review.payload())
    with pytest.raises(ValueError, match="MODEL_ACTION_HELD"):
        fixture.dispatch_model_read("owner_browser_type", {"selector": "#password", "text": "synthetic"},
                                    cancel=cancel, deadline=deadline, owner_signature=signature)
    with pytest.raises(ValueError, match="ARGUMENTS"):
        fixture.dispatch_model_read(GOTO, {**fields, "script": "synthetic"},
                                    cancel=cancel, deadline=deadline, owner_signature=signature)
    with pytest.raises(ValueError):
        fixture.dispatch_model_read(GOTO, {"url": "https://example.org"},
                                    cancel=cancel, deadline=deadline, owner_signature=signature)
    result = fixture.dispatch_model_read(GOTO, fields, cancel=cancel, deadline=deadline,
                                         owner_signature=signature)
    assert result["observation"] == fields and result["state"] == "OFFLINE_FIXTURE_OBSERVED"
    review = fixture.prepare(principal, INSPECT, fields)
    assert fixture.dispatch_model_read(INSPECT, fields, cancel=cancel, deadline=deadline,
                                       owner_signature=approval.sign(review.payload()))["observation"] == {
                                           **fields, "preview_clicked": False}
    assert fixture.dispatch_model_read("owner_browser_stop", {}, cancel=cancel, deadline=deadline)["state"] == (
        "OFFLINE_FIXTURE_STOPPED")
    assert cancel.cancelled
    with pytest.raises(ValueError, match="SESSION_ENDED"):
        fixture.prepare(principal, INSPECT, fields)


def test_review_changes_stop_expiry_and_cancel(owner):
    core, principal, binding, approval, _, clock = owner
    with pytest.raises(ValueError, match="AUTHORITY"):
        FixtureBrowserTools(core, principal, replace(binding, core_instance="f" * 64), enrollment_generation=1)
    fixture = FixtureBrowserTools(core, principal, binding, enrollment_generation=1)
    fixture.enroll(approval.sign(fixture.challenge.payload()))
    fields = {"url": APP}
    for action, args in (
        (GOTO, {"url": ORIGIN + "/app?redirect=1"}), (CLICK, {**fields, "selector": "input[type=password]"}),
        (DOWNLOAD, {"url": FILE, "destination": "../sample.txt"}), (INSPECT, {**fields, "script": "anything"}),
    ):
        with pytest.raises(ValueError):
            fixture.prepare(principal, action, args)
    review = fixture.prepare(principal, GOTO, fields)
    signature = approval.sign(review.payload())
    with pytest.raises(ValueError, match="REVIEW_MISMATCH"):
        execute(fixture, GOTO, {"url": DETAILS}, signature)
    with pytest.raises(ValueError, match="REVIEW_MISMATCH"):
        execute(fixture, INSPECT, fields, signature)
    cancel = CancellationToken()
    cancel.cancel()
    with pytest.raises(ExactCallError, match="CANCELLED"):
        execute(fixture, GOTO, fields, signature, cancel=cancel)
    with pytest.raises(ValueError, match="REPLAY"):
        execute(fixture, GOTO, fields, signature)
    stopped_review = fixture.prepare(principal, GOTO, fields)
    fixture.stop()
    with pytest.raises(ValueError, match="SESSION_ENDED"):
        execute(fixture, GOTO, fields, approval.sign(stopped_review.payload()))
    later = FixtureBrowserTools(core, principal, binding, enrollment_generation=2)
    later.enroll(approval.sign(later.challenge.payload()))
    new_review = later.prepare(principal, GOTO, fields)
    with pytest.raises(MobileError):
        execute(later, GOTO, fields, signature)
    clock[0] += timedelta(seconds=60)
    with pytest.raises(ValueError, match="SESSION_ENDED"):
        execute(later, GOTO, fields, approval.sign(new_review.payload()))


def test_owner_effect_with_lost_observation_cannot_replay_its_review(owner, monkeypatch):
    core, principal, binding, approval, _, _ = owner
    fixture = FixtureBrowserTools(core, principal, binding, enrollment_generation=1)
    fixture.enroll(approval.sign(fixture.challenge.payload()))
    fields = {"url": APP, "selector": "#preview"}
    review = fixture.prepare(principal, CLICK, fields)
    signature = approval.sign(review.payload())
    cancel = CancellationToken()
    apply = fixture._apply
    effects = []

    def lose_observation(operation):
        effects.append(apply(operation))
        cancel.cancel()
        return effects[-1]

    with monkeypatch.context() as fault:
        fault.setattr(fixture, "_apply", lose_observation)
        with pytest.raises(ExactCallError, match="^CANCELLED$"):
            execute(fixture, CLICK, fields, signature, cancel=cancel)
        with pytest.raises(ValueError, match="OWNER_BROWSER_REPLAY_OR_NO_REVIEW"):
            execute(fixture, CLICK, fields, signature)
    observed, = effects
    assert observed == {"url": APP, "preview_clicked": True}

    read = fixture.prepare(principal, INSPECT, {"url": APP})
    receipt = execute(fixture, INSPECT, {"url": APP}, approval.sign(read.payload()))
    assert receipt["observation"] == observed and receipt["automatic_retry"] is False
    assert receipt["review_sha256"] == canonical_sha256(read.payload())


def test_google_manual_only_has_no_search_transport(monkeypatch):
    monkeypatch.setenv("AIOA_SEARCH_PROVIDER", "google")
    transfer = Mock(side_effect=AssertionError("Manual-only Google reached automated search transport"))
    monkeypatch.setattr(public_web, "_get", transfer)
    backends = public_web.search_backends()
    assert backends["Google"] == "MANUAL_ONLY"
    assert backends["WWW"] == "SEARCH_PROVIDER_UNAVAILABLE"
    with pytest.raises(PublicWebError, match="^SEARCH_PROVIDER_UNAVAILABLE$"):
        public_web.search_pages("offline fixture", CancellationToken(), time.monotonic() + 5,
                                protected=lambda *_: False)
    transfer.assert_not_called()


def test_commander_projects_hold_without_model_registration():
    from providers.exact import ExactCallError as CommanderError
    from runtime.mission.modular_commander import CommanderTurn, inventory

    entry = inventory()["owner_browser_session"]
    assert entry["status"] == "HELD" and entry["selectable"] is False
    assert set(entry["operations"]) == TOOL_FIELDS.keys()
    for item in (*TOOL_FIELDS, "owner_browser_session"):
        with pytest.raises(CommanderError, match="MOD_COMMANDER_SCOPE_DENIED"):
            CommanderTurn([item], "", "fixture")


def test_manual_handover_releases_browser_without_agent_consent(tmp_path, monkeypatch):
    from runtime.browser_agent.sparkhat_browser import handover
    from runtime.browser_agent.sparkhat_browser.core import read_owner_consent

    profile = tmp_path / "profile"
    session = OwnerBrowserSession(profile_dir=profile, allowlist=Allowlist.from_strings(["127.0.0.1:18080"]))
    browser = Mock()
    browser.profile = ProfileManager(profile)
    browser.current_url.return_value = APP
    browser.has_session_cookie.return_value = "demo"
    monkeypatch.setattr(session, "_new_browser", lambda **kwargs: browser)
    monkeypatch.setattr(handover, "start_owner_login", lambda *_: browser.profile.write_status("owner_login"))
    result = session.begin_owner_login(APP, session_cookie_names=["demo"], timeout_s=1)
    assert result.ok and browser.profile.read_status()["state"] == "resume_required"
    assert read_owner_consent(profile) is None and not session.agent_ready()
    browser.stop.assert_called_once()


def test_handover_done_signal_never_authorizes_agent_control(tmp_path, monkeypatch):
    profile = ProfileManager(tmp_path / "profile")
    session = OwnerBrowserSession(profile_dir=profile.profile_dir,
                                  allowlist=Allowlist.from_strings(["127.0.0.1:18080"]))
    browser = Mock(is_running=True, profile=profile, allowlist=session.allowlist)
    browser.current_url.return_value = APP
    new_browser = Mock(return_value=browser)
    monkeypatch.setattr(session, "_new_browser", new_browser)

    def handover(url):
        assert url == APP
        assert not session.agent_ready()
        profile.signal_done()

    browser.goto.side_effect = handover
    result = session.begin_owner_login(APP, timeout_s=1)
    assert result.ok and result.method == "done_file"
    new_browser.assert_called_once_with(owner_handover=True)
    browser.goto.assert_called_once_with(APP)
    browser.stop.assert_called_once()
    assert profile.read_status()["state"] == "resume_required"
    assert read_owner_consent(profile.profile_dir) is None
    for action, args in (
        (session.inspect, ()), (session.click, ("#preview",)), (session.type_text, ("#preview", "fixture")),
    ):
        with pytest.raises(RuntimeError, match="OWNER_CONSENT_REQUIRED"):
            action(*args)
    browser.inspect.assert_not_called()
    browser.click.assert_not_called()
    browser.type_text.assert_not_called()
