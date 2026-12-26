"""NOT_LIVE. The authority fixture only exercises readback and temporary-file validation."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from runtime.browser_agent.sparkhat_browser import _h2_host as host, _h2_launch as launch
from runtime.browser_agent.sparkhat_browser._h2_broker import (
    ACTIVE_NS, CLEANUP_NS, _AcceptedH1, _AuthorizedStart, _Grant,
)
from runtime.browser_agent.sparkhat_browser._h2_http import CASES_SHA256, FIXTURE_SHA256, _Held
from runtime.memory_patch.contracts.serialization import canonical_sha256


def _digest(text):
    return sha256(text.encode()).hexdigest()


def _write(path, value):
    raw = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


class _FixtureAuthority:
    def __init__(self, value):
        self.value = value

    def read(self):
        return self.value


class HostBindingTests(unittest.TestCase):
    def setUp(self):
        self.center = Path(self.enterContext(TemporaryDirectory(prefix="h2-not-live-"))).resolve()
        self.directory = (self.center / host._H2_MARKER).parent
        self.directory.mkdir(mode=0o700, parents=True)
        self.marker = self.directory / host._H2_MARKER.name
        info = self.directory.stat()
        self.root = self.center / "source"
        h1_control = self.center / "rebound-h1.run/control"
        for path in (h1_control, *(self.center / name for name in host._H1_HISTORY)):
            path.mkdir(mode=0o700, parents=True)
        self.layout = host._Layout(
            self.center, self.center / "ipc", _digest("private site"), (info.st_dev, info.st_ino),
            self.center / "publication.json", self.center / "ci.json", self.center / "manifest.sha256",
            h1_control, h1_control / "probe.py", h1_control / "card.md", h1_control / "cleanup.json",
            _digest("SOL identity"), _digest("MUSE identity"),
        )
        self.now = 200
        self.receiver = ("/usr/bin/bwrap", "--", "/usr/bin/python3.12", "receiver")
        self.browser = ("/usr/bin/bwrap", "--", "/usr/bin/python3.12", "browser")
        self.readback = self._fixture()

    def _fixture(self):
        layout = self.layout
        parent = "0" * 40
        self.ci = {
            "repository": host._REPOSITORY, "pr": 95, "result": "SUCCESS", "parent": parent,
            "head": "1" * 40, "tree": "2" * 40, "draft": True,
            "required_passed": 11, "required_total": 11,
            "required": [{"workflowName": workflow, "name": name, "status": "COMPLETED", "conclusion": "SUCCESS"}
                         for workflow, name in sorted(host._REQUIRED_CI)],
        }
        release = host._Release(
            self.ci["head"], self.ci["tree"], _write(layout.publication, {
                "match": True, "pr": {"state": "open", "draft": True, "head": host._PR_BRANCH,
                                      "base": "main", "head_sha": self.ci["head"]},
                "commit": {"sha": self.ci["head"], "tree": self.ci["tree"], "parents": [parent]},
            }), _write(layout.ci, self.ci), _write(layout.manifest, "NOT_LIVE manifest"),
        )
        host_context = host._HostContext(_digest("host"), "abcdef00-abcd-0123-fedc-765432100000",
                                         1000, 1000, _digest("reviewed host policy"))
        writer = host._Writer(100, 19, 123, 456, 7, 7, _digest("writer lifetime"))
        stdio = tuple((number, role, _digest(role)) for number, role in enumerate(("stdin", "stdout", "stderr")))

        def command(argv, *extra):
            return host._Command(argv, _digest(argv[0]), (*stdio, *extra))

        invocation = host._Invocation(
            str(self.root), command(("/usr/bin/python3.12", "-I", "-S", "-B", "-c", "NOT_LIVE"),
                                    (7, "writer", _digest("inherited writer fd"))),
            command((self.receiver[0], "--info-fd", "11", "--block-fd", "13", *self.receiver[1:]),
                    (11, "bwrap-info", _digest("receiver pipe")), (13, "bwrap-block", _digest("receiver gate"))),
            command((self.browser[0], "--info-fd", "12", "--block-fd", "14", *self.browser[1:]),
                    (12, "bwrap-info", _digest("browser pipe")), (14, "bwrap-block", _digest("browser gate"))),
            command(("/fixture/driver", "run-driver")),
            command(("/fixture/chromium", "--remote-debugging-pipe"), (3, "debugging-pipe", _digest("pipe"))),
        )
        execution = host._Execution(release, host_context, _digest("Owner identity"), _digest("session"),
                                    _digest("execution context"), 101, 20, writer, invocation,
                                    _digest("components"), CASES_SHA256, FIXTURE_SHA256)
        card = _write(layout.h1_card, "NOT_LIVE card")
        probe = _write(layout.h1_probe, "NOT_LIVE probe")
        self.h1_marker = {
            "head": release.head, "tree": release.tree, "publication_readback_sha256": release.publication_sha256,
            "ci_readback_sha256": release.ci_sha256, "mission_sha256": card, "probe_sha256": probe,
            "approval_id": "12345678-0213-4567-4567-123456789abc", "approval_text_sha256": _digest("recorded H1 text"),
            "context": {"boot_id": host_context.boot_id, "uid": host_context.uid, "gid": host_context.gid,
                        "pid": 90, "start_ticks": 13},
        }
        protected = {"40917": 1, "40920": 0, "40921": 0}
        self.result = {
            **self.h1_marker, "status": "H1_HOST_PASS", "first_failure": None, "finished_utc": "fixture time",
            "ephemeral_port": 32100, "ephemeral_listeners_after": 0, "received_bytes": len(b"AIOA-H1-LOOPBACK-V1"),
            "phases": [{"phase": phase, "errno": None} for phase in host._H1_PHASES],
            "protected_listeners_before": protected, "protected_listeners_after": protected,
        }
        attempt = _write(layout.h1_control / host._H1_MARKER, self.h1_marker)
        result = _write(layout.h1_control / host._H1_RESULT, self.result)
        port = _write(layout.h1_control / host._H1_PORT, {
            "approval_id": self.h1_marker["approval_id"], "pid": 90, "address": "127.0.0.1", "ephemeral_port": 32100,
        })
        observer = _digest("independent H1 cleanup observer identity")
        self.cleanup = {
            "attempt_sha256": attempt, "result_sha256": result, "observer_sha256": observer,
            "boot_id": host_context.boot_id, "pid": 90, "start_ticks": 13,
            "process_gone": True, "loopback_closed": True, "protected_ports_match": True, "writer_released": True,
        }
        cleanup = _write(layout.h1_cleanup, self.cleanup)
        evidence = host._H1Evidence(release, host_context, self.h1_marker["approval_id"], probe, card,
                                    self.h1_marker["approval_text_sha256"], _digest("separate H1 native approval"),
                                    attempt, result, port, cleanup, observer)
        evidence_hash = host._binding_hash(evidence)
        adoption = host._AdoptedH1(
            evidence, host._Review(layout.sol_sha256, evidence_hash, _digest("SOL exact decision"), "EXACT_PASS", 700),
            host._Review(layout.muse_sha256, evidence_hash, _digest("MUSE exact decision"), "EXACT_PASS", 800),
            execution.owner_sha256, _digest("Owner adoption"), "ADOPTED_H1_HOST_PASS", 100, 900,
        )
        approval = host._NativeApproval(
            execution, host._binding_hash(layout), host._binding_hash(adoption), _digest("H2 approval"), "3" * 32,
            "AUTHORIZE_ONCE", host._SCOPE, 1, 1, 1, 3, ACTIVE_NS, CLEANUP_NS, 0, 0, 0, 150, 1000,
        )
        return host._Readback(layout, execution, adoption, approval)

    def _validate(self, value=None, *, component=None, receiver=None):
        readback = host._read(_FixtureAuthority(self.readback if value is None else value))
        return host._validate(readback, self.root, component or self.readback.execution.component_sha256,
                              receiver or self.receiver, self.browser, self.now)

    def _with_evidence(self, **changes):
        h1 = self.readback.h1
        evidence = replace(h1.evidence, **changes)
        evidence_sha256 = host._binding_hash(evidence)
        adoption = replace(h1, evidence=evidence, sol=replace(h1.sol, evidence_sha256=evidence_sha256),
                           muse=replace(h1.muse, evidence_sha256=evidence_sha256))
        return replace(self.readback, h1=adoption, approval=replace(self.readback.approval,
                                                                   h1_adoption_sha256=host._binding_hash(adoption)))

    def _slot(self, stack):
        return host._AttemptSlot(self.center, self.layout.h2_directory_identity, stack)

    def _entry(self):
        execution, h1, approval = self.readback.execution, self.readback.h1, self.readback.approval
        evidence, release = h1.evidence, execution.release
        return _AuthorizedStart(
            release.head, release.tree, execution.component_sha256, execution.session_sha256, approval.attempt_id,
            approval.receipt_sha256, host._binding_hash(execution.invocation), release.manifest_sha256,
            host._binding_hash(execution), _AcceptedH1(release.head, release.tree, evidence.attempt_sha256,
                                                      evidence.result_sha256, evidence.cleanup_sha256,
                                                      h1.sol.decision_sha256, h1.muse.decision_sha256,
                                                      host._binding_hash(h1)), approval.expires_ns,
        )

    def test_exact_fixture_validation_is_read_only_and_production_held(self):
        self.assertIsNone(self._validate())
        with ExitStack() as stack:
            self._slot(stack).check()
        self.assertFalse(self.marker.exists())
        self.assertEqual(launch._run_h2(), {"state": "HELD", "reason": "H2_REVIEWED_OWNER_HOST_ENTRY_UNAVAILABLE"})

    def test_receipt_config_and_broker_shape_are_not_authority(self):
        for value in (self._entry(), self.readback.approval, {"approved": True},
                      {"owner": "native", "decision": "AUTHORIZE_ONCE", "expires_ns": 1000}):
            with self.subTest(value=type(value)), self.assertRaisesRegex(_Held, "NATIVE_AUTHORITY_READBACK_REQUIRED"):
                self._validate(value)
        with ExitStack() as stack, self.assertRaisesRegex(_Held, "OWNER_HOST_ENTRY_UNAVAILABLE"):
            host._HostBinding(self.root, launch._component_seal, stack)

    def test_wrong_owner_session_argv_fd_or_release_in_native_decision(self):
        execution = self.readback.execution
        invocation = execution.invocation
        operator = replace(invocation.operator, argv=(*invocation.operator.argv, "wrong"))
        chromium = replace(invocation.chromium, fds=(*invocation.chromium.fds, (7, "extra", _digest("fd"))))
        for changed in (replace(execution, owner_sha256=_digest("other Owner")),
                        replace(execution, session_sha256=_digest("other session")),
                        replace(execution, context_sha256=_digest("other context")),
                        replace(execution, invocation=replace(invocation, operator=operator)),
                        replace(execution, invocation=replace(invocation, chromium=chromium)),
                        replace(execution, release=replace(execution.release, manifest_sha256=_digest("other manifest"))),
                        replace(execution, release=replace(execution.release, ci_sha256=_digest("another CI")))):
            with self.subTest(changed=changed), self.assertRaisesRegex(_Held, "EXACT_NATIVE_APPROVAL_REQUIRED"):
                self._validate(replace(self.readback, approval=replace(self.readback.approval, execution=changed)))

    def test_component_case_fixture_argv_and_bwrap_info_fd_are_checked(self):
        with self.assertRaisesRegex(_Held, "SOURCE_BINDING_CHANGED"):
            self._validate(component=_digest("other components"))
        with self.assertRaisesRegex(_Held, "INVOCATION_BINDING_CHANGED"):
            self._validate(receiver=(*self.receiver, "--other"))
        execution = self.readback.execution
        for key in ("cases_sha256", "fixture_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(_Held, "SOURCE_BINDING_CHANGED"):
                self._validate(replace(self.readback, execution=replace(execution, **{key: _digest("changed")})))
        invocation = execution.invocation
        bad_plan = replace(invocation.browser, fds=(*invocation.browser.fds[:-1], (13, "bwrap-info", _digest("pipe"))))
        with self.assertRaisesRegex(_Held, "INVOCATION_BINDING_CHANGED"):
            self._validate(replace(self.readback, execution=replace(execution, invocation=replace(invocation, browser=bad_plan))))

    def test_realized_bwrap_argv_inheritance_and_binary_must_match(self):
        executable = self.center / "offline-bwrap"
        executable.write_bytes(b"offline executable bytes")
        execution = self.readback.execution
        with ExitStack() as stack:
            read_fd, write_fd = os.pipe()
            hold, hold_write = os.pipe()
            stdin, stdin_write = os.pipe()
            for fd in (read_fd, write_fd, hold, hold_write, stdin, stdin_write):
                stack.callback(os.close, fd)

            def command(fd):
                return replace(execution.invocation.receiver,
                               argv=(str(executable), "--info-fd", str(fd), "--block-fd", str(hold), "--"),
                               executable_sha256=_digest("offline executable bytes"),
                               fds=(*execution.invocation.receiver.fds[:3], (fd, "bwrap-info", _digest("pipe")),
                                    (hold, "bwrap-block", _digest("hold"))))

            entry = object.__new__(host._HostBinding)

            def bind(receiver):
                entry._initial = replace(self.readback, execution=replace(
                    execution, invocation=replace(execution.invocation, receiver=receiver)))

            approved = command(write_fd)
            bind(approved)
            entry.verify_namespace_launch("receiver", approved.argv, (write_fd, hold), stdin)
            for argv, inherited in ((command(read_fd).argv, (read_fd, hold)), (approved.argv, (write_fd, read_fd)),
                                    (approved.argv, (write_fd,)), (approved.argv, (hold, write_fd))):
                with self.subTest(argv=argv, inherited=inherited), self.assertRaisesRegex(_Held, "PLAN_MISMATCH"):
                    entry.verify_namespace_launch("receiver", argv, inherited, stdin)
            for substitute in (hold, read_fd, hold_write, stdin_write):
                with self.assertRaisesRegex(_Held, "PIPE_INVALID"):
                    entry.verify_namespace_launch("receiver", approved.argv, (write_fd, hold), substitute)

            read_only = command(read_fd)
            bind(read_only)
            with self.assertRaisesRegex(_Held, "PIPE_INVALID"):
                entry.verify_namespace_launch("receiver", read_only.argv, (read_fd, hold), stdin)

            bind(approved)
            executable.write_bytes(b"changed")
            with self.assertRaisesRegex(_Held, "EVIDENCE_FILE_CHANGED"):
                entry.verify_namespace_launch("receiver", approved.argv, (write_fd, hold), stdin)

    def test_published_release_needs_open_draft_and_every_distinct_required_check(self):
        release = self.readback.execution.release
        publication = json.loads(self.layout.publication.read_bytes())
        publication["pr"]["draft"] = False
        digest = _write(self.layout.publication, publication)
        with self.assertRaisesRegex(_Held, "PUBLICATION_RECORD_MISMATCH"):
            host._check_release_files(self.layout, replace(release, publication_sha256=digest))

        publication["pr"]["draft"] = True
        digest = _write(self.layout.publication, publication)
        release = replace(release, publication_sha256=digest)
        required = self.ci["required"]
        for checks in ([required[0]], [required[0], *required[:-1]]):
            ci = {**self.ci, "required": checks, "required_passed": len(checks), "required_total": len(checks)}
            digest = _write(self.layout.ci, ci)
            with self.subTest(checks=len(checks)), self.assertRaisesRegex(_Held, "REQUIRED_CI_MISMATCH"):
                host._check_release_files(self.layout, replace(release, ci_sha256=digest))

    def test_h1_binding_requires_same_release_and_boot(self):
        execution = self.readback.execution
        for changed in (replace(execution, release=replace(execution.release, head="a" * 40)),
                        replace(execution, release=replace(execution.release, tree="b" * 40)),
                        replace(execution, host=replace(execution.host, boot_id="01234567-abcd-0123-fedc-765432100000"))):
            with self.subTest(changed=changed), self.assertRaisesRegex(_Held, "H1_EXACT_RELEASE_REQUIRED"):
                self._validate(replace(self.readback, execution=changed))

    def test_historical_readback_requires_new_target_bound_decisions_without_replay(self):
        layout, prior = self.layout, self.readback.h1
        control = layout.h1_control
        for path, name in ((layout.publication, "github-readback.json"), (layout.ci, "ci-final.json"),
                           (layout.manifest, "MANIFEST.sha256")):
            (control / name).write_bytes(path.read_bytes())
        old = prior.evidence
        original = old.release
        head, tree = "a" * 40, "b" * 40
        publication = json.loads(layout.publication.read_bytes())
        publication["pr"]["head_sha"] = head
        publication["commit"].update(sha=head, tree=tree, parents=[original.head])
        target = replace(original, head=head, tree=tree,
                         publication_sha256=_write(layout.publication, publication),
                         ci_sha256=_write(layout.ci, dict(self.ci, head=head, tree=tree, parent=original.head)))
        reviews = {"SOL": {"url": "offline-only", "body_sha256": _digest("old SOL")},
                   "MUSE": {"body_sha256": _digest("old MUSE")}}
        hashes = {k: getattr(old, k + "_sha256") for k in ("result", "port", "attempt")}
        report = {"release": {"head": original.head, "tree": original.tree},
                  "h1": {"status": "H1_HOST_PASS", "route": "XFCE_OPERATOR", "slot_consumed": True,
                         "approval_id": old.attempt_id, "approval_text_sha256": old.approval_text_sha256,
                         "probe_sha256": old.probe_sha256, "card_sha256": old.card_sha256,
                         **{k + "_sha256": v for k, v in hashes.items()}},
                  "independent_host_cleanup_source": {
                      "role": "SOL", "review": reviews["SOL"]["url"], "body_sha256": reviews["SOL"]["body_sha256"],
                      "observations_reported": ["probe process exited", "no probe listener",
                                                "protected ports preserved", "writer free"]}}
        evidence = replace(old, cleanup_observer_sha256=layout.sol_sha256,
                           cleanup_sha256=_write(layout.h1_cleanup, report))
        adoption = self.center / "LIVE44-H2-NATIVE-EXECUTION-FINAL.run/control/H1-OWNER-ADOPTION.json"
        adoption.parent.mkdir(parents=True)
        accepted = _write(adoption, {"schema": "live44.h1-owner-adoption.report.v1",
                                     "adoption": "OWNER_ACCEPTED_H1_HOST_PASS", "h1_replayed": False,
                                     "head": original.head, "tree": original.tree, "reviews": reviews,
                                     "evidence_sha256": dict(hashes, readback=evidence.cleanup_sha256)})
        transfer = host._H1Transfer(target, accepted, "H1_QUALIFICATION_ONLY_NO_REPLAY")
        subject = host._h1_review_subject(evidence, transfer)
        def review(role, name):
            return replace(role, evidence_sha256=subject, decision_sha256=_digest(name),
                           decision="EXACT_TRANSFER_PASS")
        h1 = replace(prior, evidence=evidence, transfer=transfer, sol=review(prior.sol, "new SOL"),
                     muse=review(prior.muse, "new MUSE"), decision_sha256=_digest("new Owner"),
                     decision="ADOPTED_H1_FOR_EXACT_TARGET_ONLY")
        execution = replace(self.readback.execution, release=target)
        def validate(candidate):
            approval = replace(self.readback.approval, h1_adoption_sha256=host._binding_hash(candidate),
                               execution=execution)
            self._validate(replace(self.readback, execution=execution, h1=candidate, approval=approval))
        validate(h1)
        for bad in (replace(h1, transfer=None), replace(h1, transfer=replace(transfer, target=original)),
                    replace(h1, sol=prior.sol), replace(h1, muse=prior.muse),
                    replace(h1, decision=prior.decision), replace(h1, decision_sha256=accepted),
                    replace(h1, transfer=replace(transfer, scope="REPLAY"))):
            with self.assertRaises(_Held):
                validate(bad)
        adoption.write_bytes(b"{}")
        with self.assertRaisesRegex(_Held, "EVIDENCE_FILE_CHANGED"):
            validate(h1)
        self.assertFalse(self.marker.exists())

    def test_saved_ci_for_another_head_is_rejected_even_with_matching_hash(self):
        digest = _write(self.layout.ci, {**self.ci, "head": "a" * 40})
        release = replace(self.readback.execution.release, ci_sha256=digest)
        binding = self._with_evidence(release=release)
        execution = replace(binding.execution, release=release)
        with self.assertRaisesRegex(_Held, "REQUIRED_CI_MISMATCH"):
            self._validate(replace(binding, execution=execution, approval=replace(binding.approval, execution=execution)))

    def test_requires_exact_independent_reviews_and_owner_adoption(self):
        h1 = self.readback.h1
        for change in (replace(h1.sol, reviewer_sha256=self.layout.muse_sha256),
                       replace(h1.sol, evidence_sha256=_digest("other evidence")),
                       replace(h1.sol, decision="HOLD"), replace(h1.sol, expires_ns=self.now)):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "H1_EXACT_REVIEW_REQUIRED"):
                self._validate(replace(self.readback, h1=replace(h1, sol=change)))
        for change in (dict(owner_sha256=_digest("other Owner")), dict(expires_ns=self.now), dict(decision="PROPOSED")):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "H1_OWNER_ADOPTION_REQUIRED"):
                self._validate(replace(self.readback, h1=replace(h1, **change)))

    def test_requires_distinct_unexpired_one_use_h2_decision(self):
        h1 = self.readback.h1
        for change in (dict(receipt_sha256=h1.decision_sha256), dict(receipt_sha256=h1.evidence.native_approval_sha256),
                       dict(attempt_id=h1.evidence.attempt_id.replace("-", "")), dict(expires_ns=self.now),
                       dict(h1_adoption_sha256=_digest("other adoption")), dict(decision="REVOKED")):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "EXACT_NATIVE_APPROVAL_REQUIRED"):
                self._validate(replace(self.readback, approval=replace(self.readback.approval, **change)))
        for change in (dict(writers=2), dict(gets=4), dict(retries=1), dict(fallbacks=1), dict(usd=1), dict(uses=True)):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "APPROVED_SCOPE_CHANGED"):
                self._validate(replace(self.readback, approval=replace(self.readback.approval, **change)))

    def test_partial_failed_unknown_or_inconsistent_h1_results_are_held(self):
        result_path = self.layout.h1_control / host._H1_RESULT
        for change, reason in (({"status": "H1_HOST_FAIL"}, "HOST_PASS_REQUIRED"),
                               ({"status": "H1_HOST_UNKNOWN"}, "HOST_PASS_REQUIRED"),
                               ({"phases": []}, "RESULT_INCOMPLETE"), ({"probe_sha256": _digest("other probe")}, "EVIDENCE_BINDING")):
            result = _write(result_path, {**self.result, **change})
            cleanup = _write(self.layout.h1_cleanup, {**self.cleanup, "result_sha256": result})
            with self.subTest(change=change), self.assertRaisesRegex(_Held, reason):
                self._validate(self._with_evidence(result_sha256=result, cleanup_sha256=cleanup))
        result_path.unlink()
        with self.assertRaisesRegex(_Held, "EXACT_EVIDENCE_FILE_UNAVAILABLE"):
            self._validate()

    def test_requires_untampered_h1_files_and_independent_cleanup(self):
        cleanup = _write(self.layout.h1_cleanup, {**self.cleanup, "writer_released": False})
        with self.assertRaisesRegex(_Held, "H1_INDEPENDENT_CLEANUP_REQUIRED"):
            self._validate(self._with_evidence(cleanup_sha256=cleanup))
        _write(self.layout.h1_cleanup, self.cleanup)
        self.layout.h1_card.write_text("altered", encoding="ascii")
        with self.assertRaisesRegex(_Held, "EVIDENCE_FILE_CHANGED"):
            self._validate()

    def test_missing_and_conflicting_h1_markers_are_held(self):
        conflict = self.center / host._H1_HISTORY[0] / host._H1_MARKER
        conflict.symlink_to("missing")
        with self.assertRaisesRegex(_Held, "CONFLICTING_ATTEMPT_EVIDENCE"):
            self._validate()
        conflict.unlink()
        (self.layout.h1_control / host._H1_MARKER).unlink()
        with self.assertRaisesRegex(_Held, "EXACT_EVIDENCE_FILE_UNAVAILABLE"):
            self._validate()

    def test_kernel_writer_identity_requires_an_exclusive_owned_lock(self):
        writer = self.readback.execution.writer
        key = f"{os.major(writer.device):02x}:{os.minor(writer.device):02x}:{writer.inode}"
        held = f"1: FLOCK ADVISORY WRITE {writer.pid} {key} 0 EOF"
        host._check_flock([held], writer.device, writer.inode, writer.pid)
        for rows in ([], [held.replace("WRITE", "READ")], [held.replace(f" {writer.pid} ", " 123 ")], [held, held],
                     [held.replace("FLOCK", "POSIX")], [held.replace(": FLOCK", ": -> FLOCK")]):
            with self.subTest(rows=rows), self.assertRaisesRegex(_Held, "EXCLUSIVE_WRITER_LEASE_LOST"):
                host._check_flock(rows, writer.device, writer.inode, writer.pid)

    def test_live_proc_refuses_stale_pid_reuse_wrong_boot_and_unlocked_file(self):
        execution = self.readback.execution
        identity = host._identity(os.getpid())
        if identity.uid == 0:
            self.skipTest("Requires unprivileged process for the kernel readback checks")
        actual_host = replace(execution.host, uid=identity.uid, gid=identity.gid,
                              boot_id=host._BOOT_ID.read_text().strip())
        path = self.center / "writer.lock"
        with path.open("xb") as unlocked, ExitStack() as stack:
            fd = unlocked.fileno()
            info = os.fstat(fd)
            writer = replace(execution.writer, pid=identity.pid, start_ticks=identity.start_ticks,
                             device=info.st_dev, inode=info.st_ino, owner_fd=fd, inherited_fd=fd)
            operator = replace(execution.invocation.operator, argv=tuple(os.fsdecode(arg) for arg in
                               Path("/proc/self/cmdline").read_bytes()[:-1].split(b"\0")))
            invocation = replace(execution.invocation, cwd=str(Path.cwd()), operator=operator)
            local = replace(execution, host=actual_host, writer=writer, invocation=invocation,
                            pid=identity.pid, start_ticks=identity.start_ticks)
            if not hasattr(os, "pidfd_open"):
                with self.assertRaisesRegex(_Held, "WRITER_PIDFD_UNAVAILABLE"):
                    host._WriterLease(self.center, local, stack)
                return
            for label, changed in (
                ("writer start", replace(local, writer=replace(writer, start_ticks=writer.start_ticks + 1))),
                ("invocation start", replace(local, start_ticks=local.start_ticks + 1)),
                ("boot", replace(local, host=replace(actual_host, boot_id="00000000-0000-0000-0000-000000000000"))),
            ):
                with self.subTest(label=label), self.assertRaisesRegex(_Held, "WRITER_OR_INVOCATION_IDENTITY_CHANGED"):
                    host._WriterLease(self.center, changed, stack).check()
            lease = host._WriterLease(self.center, local, stack)
            with self.assertRaisesRegex(_Held, "EXCLUSIVE_WRITER_LEASE_LOST"):
                lease.check()
        with self.assertRaisesRegex(_Held, "PROCESS_IDENTITY_LOST"):
            lease.check()

    def test_same_consumer_rechecks_own_marker_and_replacement_fails(self):
        entry = self._entry()
        digest = canonical_sha256(entry)
        with ExitStack() as stack:
            first = self._slot(stack)
            first.check()
            first.claim(entry, digest, self.now, self.readback.execution)
            first.check()
            payload = self.marker.read_bytes()
            self.assertEqual(json.loads(payload)["grant_sha256"], digest)
            with self.assertRaisesRegex(_Held, "ATTEMPT_CONSUMED"):
                first.claim(entry, digest, self.now, self.readback.execution)
            replacement = self.directory / "replacement"
            replacement.write_bytes(payload)
            replacement.replace(self.marker)
            with self.assertRaisesRegex(_Held, "OWN_CONSUMED_MARKER_CHANGED"):
                first.check()

    def test_competing_preflight_replay_and_unknown_marker_fail_closed(self):
        entry = self._entry()
        with ExitStack() as stack:
            first, competitor = self._slot(stack), self._slot(stack)
            first.check()
            competitor.check()
            first.claim(entry, canonical_sha256(entry), self.now, self.readback.execution)
            with self.assertRaisesRegex(_Held, "CONFLICTING_ATTEMPT_EVIDENCE"):
                competitor.claim(entry, canonical_sha256(entry), self.now, self.readback.execution)
            with self.assertRaisesRegex(_Held, "CONFLICTING_ATTEMPT_EVIDENCE"):
                self._slot(stack).check()
            self.marker.write_bytes(b"{")
            with self.assertRaisesRegex(_Held, "CONFLICTING_ATTEMPT_EVIDENCE"):
                self._slot(stack).check()
            self.assertEqual(self.marker.read_bytes(), b"{")

    def test_historical_marker_or_replaced_marker_directory_blocks_claim(self):
        alias = self.directory / host._H2_HISTORY[0]
        alias.symlink_to("missing")
        with ExitStack() as stack:
            slot = self._slot(stack)
            with self.assertRaisesRegex(_Held, "CONFLICTING_ATTEMPT_EVIDENCE"):
                slot.check()
            alias.unlink()
            self.directory.rename(self.directory.with_name("moved-control"))
            self.directory.mkdir(mode=0o700)
            with self.assertRaisesRegex(_Held, "MARKER_DIRECTORY_CHANGED"):
                slot.check()

    def test_cancel_or_expiry_before_claim_and_expiry_after_durable_claim(self):
        entry = self._entry()
        with ExitStack() as stack:
            slot = self._slot(stack)

            def claim(authorization, digest, start):
                slot.claim(authorization, digest, start, self.readback.execution)
                self.now = entry.expires_ns

            cancelled = _Grant(entry, lambda: entry, now=lambda: self.now)
            cancelled.cancel()
            with self.assertRaisesRegex(_Held, "CANCELLED_OR_EXPIRED"):
                cancelled.claim(claim)
            self.now = entry.expires_ns
            with self.assertRaisesRegex(_Held, "CANCELLED_OR_EXPIRED"):
                _Grant(entry, lambda: entry, now=lambda: self.now).claim(claim)
            self.assertFalse(self.marker.exists())
            self.now = 200
            expired = _Grant(entry, lambda: entry, now=lambda: self.now)
            with self.assertRaisesRegex(_Held, "CANCELLED_OR_EXPIRED"):
                expired.claim(claim)
            self.assertTrue(self.marker.is_file())
            with self.assertRaisesRegex(_Held, "ATTEMPT_NOT_CLAIMED"):
                expired.check()

    def test_no_independent_observer_or_departure_or_effect_release(self):
        for read in (host._require_effect_boundary, lambda: host._HostBinding.arm_bootstrap(None, None),
                     lambda: host._HostBinding.arm_observation(None, None, None),
                     lambda: host._HostBinding.before_chromium(None, None, None, None, None, None),
                     lambda: host._HostBinding.observe(None, None, None, None, None, None, None, None),
                     lambda: host._HostBinding.departure(None, None, None, None)):
            with self.assertRaisesRegex(_Held, "EXECUTION_AND_OBSERVATION_UNAVAILABLE"):
                read()
        self.assertFalse(self.marker.exists())
