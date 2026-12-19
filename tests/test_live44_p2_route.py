"""Offline D3 component tests only. No platform decisions, launch, live status or network."""
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock, patch

import test_live44_h2_native_evidence as fixtures
from providers.exact import ExactCallError
from runtime.browser_agent import public_navigation as nav
from runtime.browser_agent.sparkhat_browser import document, p2_route
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope
from runtime.browser_agent.sparkhat_browser.p1_bridge import EgressBinding
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import spark_tool_contract as spark
from runtime.tools.public_web import DocumentLinkStep

OWNER = digest("offline session")
ORIGIN = "https://www.iana.org"
SOURCE = ("a" * 40, digest("capsule"))
BINDING = EgressBinding(os.getpid(), OWNER, SOURCE, digest("site"), digest("plan"),
                        digest("composition"), digest("scope"), digest("measurement"))


def request(path, number=1):
    return nav.NavigationRequest.from_owner(OWNER, "%032x" % number, dict(origin=ORIGIN, url=ORIGIN + path),
                                            lambda _: False)


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.NativeEvidenceTests.setUpClass()
        cls.addClassCleanup(fixtures.NativeEvidenceTests.doClassCleanups)

    def test_exact_detached_chain_cannot_migrate_to_another_effect(self):
        # Ephemeral test keys never installed. Only test the pure signature checker on offline data.
        f = fixtures.NativeEvidenceTests(methodName="runTest")
        keys = f.keys
        enrollment = dict(assessor_public_key=keys.kernel_witness)
        packet = {}
        expected = {"fixture_only": True, "request_sha256": request("/").digest}
        previous = None
        for role, name in zip(p2_route._ROLES, ("kernel", "platform", "guardian"), strict=True):
            body = dict(schema=p2_route._DOMAIN+role+".v1", subject=expected,
                        decision="EXACT_GET_ONCE", prior_sha256=previous)
            raw, previous = f._sign(name, body)
            packet[role] = json.loads(raw)
        p2_route._verify(f.verifier, keys, enrollment, packet, expected)
        with self.assertRaises(PlatformHeld):
            p2_route._verify(f.verifier, keys, enrollment, packet,
                             dict(expected, request_sha256=request("/details").digest))
        for role in p2_route._ROLES:
            swapped = dict(packet)
            swapped[role] = packet["guardian_issuer" if role != "guardian_issuer" else "owner_platform"]
            with self.assertRaises(PlatformHeld):
                p2_route._verify(f.verifier, keys, enrollment, swapped, expected)

    def test_missing_protected_record_never_selects_another_lane(self):
        broker = Mock()
        broker.qualified_egress.return_value = BINDING
        req = request("/")
        with patch.object(p2_route, "_current", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(ExactCallError, "SPARK_P2_AUTHORIZATION_REQUIRED"):
                p2_route.NativeRoute(broker, req, spark.READ, None, req.digest)
        broker.render.assert_not_called()
        broker.read.assert_not_called()

    def test_request_pins_process_owner_and_link_parent(self):
        req = request("/")
        args = dict(enrollment=dict(owner_sha256=digest("o"), policy_sha256=digest("p"),
                                    host_sha256=digest("h")), record=dict(issued_ns=1, expires_ns=2))
        value = p2_route.subject(req, BINDING, spark.READ, None, req.digest, **args)
        self.assertEqual(value["pid"], os.getpid())
        self.assertEqual((value["uses"], value["redirects"], value["subresources"], value["retries"]), (1, 0, 0, 0))
        for identity, op, parent, effect in (
                (replace(BINDING, process_id=os.getpid()+1), spark.READ, None, req.digest),
                (replace(BINDING, owner_session=digest("other")), spark.READ, None, req.digest),
                (BINDING, spark.CLICK, None, digest("effect")), (BINDING, spark.READ, digest("stale"), req.digest),
                (BINDING, spark.READ, None, digest("wrong")), (BINDING, spark.TYPE, None, req.digest)):
            with self.assertRaises(PlatformHeld):
                p2_route.subject(req, identity, op, parent, effect, **args)


class RevocationTests(unittest.TestCase):
    def test_removed_record_closes_check_even_if_path_returns(self):
        # A partial object can exercise refusal only. No signing or admission.
        route = object.__new__(p2_route.NativeRoute)
        route.closed, route.binding = False, BINDING
        route.broker = SimpleNamespace(spark_enabled=True, _egress=BINDING)
        with patch.object(p2_route, "_current", side_effect=FileNotFoundError) as read:
            with self.assertRaisesRegex(ExactCallError, "SPARK_P2_REVOKED"):
                route.check()
            self.assertTrue(route.closed)
            read.assert_called_once()
        with patch.object(p2_route, "_current", side_effect=AssertionError) as read:
            with self.assertRaisesRegex(ExactCallError, "SPARK_P2_REVOKED"):
                route.check()
            read.assert_not_called()

    def test_unknown_attempt_cannot_be_reclaimed_after_restart(self):
        from runtime.mission.modular_connect import ConnectRegistry

        with TemporaryDirectory() as work:
            state = Path(work)
            registry = ConnectRegistry(SimpleNamespace(state=state),
                                       lambda path, data: path.write_text(json.dumps(data)))
            req = request("/")
            attempt = dict(id=req.request_id, request_sha256=req.digest, state="CLAIMED", automatic_retry=False)
            path = registry._claim(req.request_id, attempt)
            registry._settle_lab_claim(path, {**attempt, "state": "UNKNOWN"})
            reopened = ConnectRegistry(SimpleNamespace(state=state), None)
            with self.assertRaisesRegex(ExactCallError, "CONNECT_NO_REPLAY"):
                reopened._claim(req.request_id, attempt)
            self.assertEqual(json.loads(path.read_text())["receipt"], {**attempt, "state": "UNKNOWN"})

    def test_core_refuses_unqualified_p2_before_claim_or_network(self):
        from runtime.mission.modular_connect import ConnectRegistry

        with TemporaryDirectory() as work, patch.object(nav, "_source", return_value=SOURCE):
            state = Path(work)
            chat = SimpleNamespace(state=state, lock=RLock(), closed=False, pending={})
            broker = nav.PublicNavigationBroker(chromium=True)
            registry = ConnectRegistry(chat, None, browser_broker=broker)
            req = request("/")
            body = dict(service="browser_document", id=req.request_id, action="read", navigation="spark_p2",
                        operation=nav.CHROMIUM_OPERATION, arguments=dict(url=req.url, origin=req.origin))
            with patch.object(broker, "render", side_effect=AssertionError) as run:
                with self.assertRaisesRegex(ExactCallError, nav.LINK_QUALIFICATION_REQUIRED):
                    registry.request(OWNER, body, time.monotonic() + 10, lambda _: False, lambda: None)
                run.assert_not_called()
            self.assertEqual(list(state.iterdir()), [])
            self.assertFalse(chat.pending)


class DocumentTests(unittest.TestCase):
    def example_read(self, path, number, step=None):
        req = request(path, number)
        if step is None:
            step = DocumentLinkStep(req.url, ORIGIN, semantic=True)
        step.used = True
        step.pins.add("offline-pin")
        raw = b'<a href="/details">Visible</a><a href="/hidden">Hidden by CSS</a>'
        step.observe(req.url, "text/html", raw, lambda _: False)
        doc = nav.DocumentObservation(req.url, "Fixture", "Offline", False, sha256(raw).hexdigest())
        scope = PublicHttpsScope(OWNER, req.request_id, time.monotonic()+10, (req.url,))
        targets = tuple(sorted(sha256((ORIGIN+s).encode()).hexdigest() for s in ("/details", "/script-injected")))
        dom = nav.RenderedDOM(digest(["tab", number]), digest(["process", number]), targets,
                               canonical_sha256(BINDING), scope.digest, doc.document_sha256)
        receipt = nav._chromium_receipt(req, doc, "text/html", SOURCE, "SPARK_BROKERED_DOM",
                                        transport_scope=scope, dom=dom)
        readback = nav.ChromiumReadback(doc, "text/html", receipt, scope, dom)
        return req, step, readback

    def projection(self, path, number, prior=None, alter=None):
        req, step, readback = self.example_read(path, number)
        if alter:
            readback = alter(readback)
        return spark.document_snapshot(req, readback.document, step, mission="unit", protected=lambda _: False,
                                       previous=prior, rendered=readback)

    def test_agent_snapshot_projects_measured_visible_links_only(self):
        from providers.exact import CancellationToken
        from runtime.mission.modular_hsce import TaskFrame
        from runtime.mission.modular_web_agent import WebAgentTurn
        from runtime.tools.public_web import _DOCUMENT_STEP

        # Exercise only projection of offline data inside the real read tool and task.
        req = request("/")
        turn = WebAgentTurn()
        turn.task = TaskFrame.start(OWNER, req.request_id, req.url, frozenset())
        turn.read_turn, turn.execution = Mock(), dict(attempts=[])
        def source(cancel, deadline, protected):
            step = _DOCUMENT_STEP.get()
            self.assertIsNotNone(step)
            return self.example_read("/", 1, step)[2]
        turn.native = SimpleNamespace(spark_document=lambda *args: (req, source),
                                      allows_url=lambda url: url == req.url)
        result = turn._native_spark_read(req.url, CancellationToken(), time.monotonic()+10, lambda _: False)
        self.assertEqual([e["label"] for e in result["elements"]], ["Visible"])
        refs = turn._spark_references
        self.assertEqual(refs.mission, turn.task.task_id)
        self.assertEqual(refs.egress_sha256, canonical_sha256(BINDING))
        proof = turn.page_reads[-1]
        self.assertEqual(refs.dom_sha256, proof["receipt"]["dom_sha256"])
        self.assertEqual(refs.snapshot_sha256, proof["spark_snapshot_sha256"])
        turn.read_turn.observe.assert_called_once_with(result, proof)
        def missing(*args):
            return replace(source(*args), dom=None)
        turn.native.spark_document = lambda *args: (req, missing)
        with self.assertRaises(ExactCallError):
            turn._native_spark_read(req.url, CancellationToken(), time.monotonic()+10, lambda _: False)
        self.assertIsNone(turn._spark_references)
        self.assertEqual(len(turn.page_reads), 1)

    def test_two_snapshots_intersect_visible_dom_and_wire_links(self):
        data, first = self.projection("/", 1)
        self.assertEqual(len(first.links), 1)
        self.assertEqual([e["label"] for e in data["elements"]], ["Visible"])
        call = spark.SparkToolCall(spark.CLICK, (("reference", first.links[0][0]),
                                                ("observation_sha256", first.snapshot_sha256)))
        context = dict(session=OWNER, origin=ORIGIN, dom_sha256=first.dom_sha256, egress_sha256=first.egress_sha256)
        self.assertEqual(first.resolve_link(call, **context), ORIGIN+"/details")
        self.assertIsNone(first.resolve_link(call, session=OWNER, origin=ORIGIN))
        for key in context:
            self.assertIsNone(first.resolve_link(call, **{**context, key: digest("foreign")}))
        _, second = self.projection("/details", 2, prior=first)
        self.assertEqual((second.generation, second.tab), (2, first.tab))
        self.assertNotEqual(second.dom_sha256, first.dom_sha256)
        self.assertIsNone(second.resolve_link(call, **{**context, "dom_sha256": second.dom_sha256}))

    def test_changed_process_loader_scope_or_digest_rejected(self):
        for alter in (lambda r: replace(r, dom=replace(r.dom, target_sha256=digest("other"))),
                      lambda r: replace(r, dom=replace(r.dom, process_sha256=digest("other"))),
                      lambda r: replace(r, receipt={**r.receipt, "request_sha256": digest("other")}),
                      lambda r: replace(r, receipt={**r.receipt, "profile_cleanup": "UNKNOWN"}),
                      lambda r: replace(r, receipt={**r.receipt, "worker_closed": False}),
                      lambda r: replace(r, receipt={**r.receipt, "worker_closed": 1}),
                      lambda r: replace(r, receipt={**r.receipt, "automatic_retry": 0}),
                      lambda r: replace(r, receipt={**r.receipt, "receipt_sha256": digest("foreign")}),
                      lambda r: replace(r, transport_scope=None),
                      lambda r: replace(r, receipt={**r.receipt, "render_mode": "OFFLINE_FIXTURE"})):
            with self.assertRaisesRegex(ExactCallError, "SPARK_SNAPSHOT_SOURCE_UNVERIFIED"):
                self.projection("/", 1, alter=alter)

    def test_process_cleanup_and_frame_checks(self):
        proof = dict(launcher_pid=21, init_pid=22, net_namespace=23, pid_namespace=24, command_released=True)
        value = dict(target_sha256=digest("test"), visible_sha256=[digest("link")])
        observed = document._checked_dom(value, SimpleNamespace(proof=proof, cleanup="VERIFIED"))
        self.assertIn("process_sha256", observed)
        for cleanup, update in (("UNKNOWN", {}), ("VERIFIED", {"command_released": False}),
                                ("VERIFIED", {"net_namespace": True}), ("VERIFIED", {"init_pid": 21})):
            with self.assertRaises(ValueError):
                document._checked_dom(value, SimpleNamespace(proof={**proof, **update}, cleanup=cleanup))
        session = Mock()
        session.send.side_effect = [{"targetInfo": dict(type="page", url=ORIGIN, browserContextId="c", targetId="t")},
                                    {"frameTree": dict(frame=dict(id="f", loaderId="l", url=ORIGIN), childFrames=[{}])}]
        with self.assertRaises(BlockedUrl):
            document._dom_pin(session, ORIGIN)
