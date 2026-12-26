"""Owner controls for the isolated, one-shot Spark Browser qualification."""

import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.browser_agent.sparkhat_browser.p1_bridge import EgressBinding, PLAN_CONSENT_SECONDS, P1QualificationBridge
from runtime.core_admission import AdmissionError
from runtime.memory_patch.contracts.serialization import canonical_sha256

PATH = '/api/mod/spark-p1'
SHA256 = re.compile(r'[a-f0-9]{64}\Z')
CLAIM = 'spark-p1-qualification'


@dataclass
class Review:
    owner: str
    bridge: P1QualificationBridge
    directory: tempfile.TemporaryDirectory
    plan: dict
    timer: threading.Timer | None = None
    composition: dict | None = None
    running: bool = False
    cancelled: bool = False
    finished: threading.Event = field(default_factory=threading.Event)

    def cancel(self):
        self.cancelled = True
        return self.bridge.stop()


class SparkP1Qualification:
    def __init__(self, chat, private_site_sha256):
        self.chat = chat
        self.browser_broker = chat.connect.browser_broker
        self.process_id = os.getpid()
        self.private_site_sha256 = private_site_sha256
        self.active = None
        self.receipt = None
        self.verified_source = None
        self.egress_binding = None
        self._settled_bridge = None

    def has_current_binding(self):
        trial = self._settled_bridge
        return (type(trial) is P1QualificationBridge and type(self.egress_binding) is EgressBinding
                and trial.owns_binding(self.egress_binding) and self.process_id == os.getpid()
                and self.egress_binding.matches(self.egress_binding.owner_session, self.verified_source,
                                                self.private_site_sha256))

    def _expire_at(self, review, expires):
        if review.timer:
            review.timer.cancel()
        review.timer = threading.Timer(max(0, expires - time.monotonic()), self._expire, (review,))
        review.timer.daemon = True
        review.timer.start()

    def _expire(self, review):
        with self.chat.lock:
            if self.active is review and threading.current_thread() is review.timer and not review.running:
                self._dispose(review)
                self.receipt = {'state': 'HELD', 'reason': 'P1_REVIEW_EXPIRED', 'cleanup': 'NOT_LAUNCHED'}

    def _dispose(self, review):
        try:
            if review.timer:
                review.timer.cancel()
            review.cancel()
        finally:
            try:
                review.directory.cleanup()
            finally:
                self.active = None

    def stop(self, owner=None):
        program = getattr(self.chat.connect, 'program', None)
        if program is not None and owner in (None, program.session) and not program.stop.is_set():
            self.chat.connect.stop(program.session)
        if self.egress_binding is not None and owner in (None, self.egress_binding.owner_session):
            self.egress_binding = None
            self._settled_bridge = None
            self.verified_source = None
        review = self.active
        if review is None or owner is not None and review.owner != owner:
            return
        if review.running:
            return review.cancel()
        self._dispose(review)
        self.receipt = {'state': 'STOPPED', 'cleanup': 'NOT_LAUNCHED'}
        return self.receipt

    def close(self):
        review = self.active
        self.stop()
        return review.finished if review and review.running else None

    def prune(self, sessions):
        if self.egress_binding is not None and self.egress_binding.owner_session not in sessions:
            self.stop(self.egress_binding.owner_session)
        if self.active and self.active.owner not in sessions:
            self.stop(self.active.owner)

    def _status(self, owner):
        review = self.active
        if review is not None:
            if review.owner != owner:
                return {'state': 'HELD', 'reason': 'P1_BUSY'}
            if review.running:
                return {'state': 'RUNNING', 'composition_sha256': review.composition['composition_sha256']}
            if review.composition:
                return review.composition
            return {'state': 'PLANNED', 'plan': review.plan}
        claim = self.chat.connect._claim_path(CLAIM)
        if claim.exists() or claim.is_symlink():
            try:
                if claim.is_symlink() or claim.stat().st_size > 32768:
                    raise ValueError('Invalid receipt')
                receipt = json.loads(claim.read_text())
                if type(receipt) is dict and type(receipt.get('receipt')) is dict:
                    return {**receipt['receipt'], 'trial_consumed': True}
            except (OSError, ValueError):
                pass
            return {'state': 'HELD', 'reason': 'P1_PRIOR_DISPATCH_UNSETTLED', 'trial_consumed': True}
        return self.receipt or {'state': 'READY'}

    def _ensure_idle(self):
        if self.chat.pending or self.chat.coding_thread is not None or self.chat.swarm and self.chat.swarm.busy:
            raise ExactCallError('MOD_BUSY')

    def request(self, owner, body, session_expires, guard):
        from runtime.mission.modular_commander import _browser_slot

        with self.chat.lock:
            if self.process_id != os.getpid():
                raise ExactCallError('P1_QUALIFICATION_UNAVAILABLE')
            if body != {'action': 'stop'}:
                guard()
            if self.chat.closed:
                raise ExactCallError('QUESTION_SESSION_REQUIRED')
            status = self._status(owner)
            if body is None:
                return status
            action = body.get('action') if type(body) is dict else None
            field = 'plan_sha256' if action == 'approve_plan' else 'composition_sha256' if action == 'dispatch' else None
            if (type(action) is not str or action not in ('plan', 'approve_plan', 'dispatch', 'stop')
                    or set(body) != ({'action', field} if field else {'action'})
                    or field and (type(body[field]) is not str or not SHA256.fullmatch(body[field]))):
                raise ExactCallError('P1_REQUEST_DENIED')
            if action == 'stop':
                bound = self.egress_binding is not None and self.egress_binding.owner_session == owner
                stopped = self.stop(owner)
                if bound:
                    return {'state': 'STOP_REQUESTED', 'trial_consumed': True}
                return stopped or status
            if action == 'plan':
                if self.active or status.get('trial_consumed'):
                    raise ExactCallError('P1_PLAN_UNAVAILABLE')
                return self._plan(owner, session_expires, guard)
            review = self.active
            if review is None or review.owner != owner or review.running:
                raise ExactCallError('P1_REVIEW_REQUIRED')
            if action == 'approve_plan':
                if review.composition:
                    raise ExactCallError('P1_PLAN_ALREADY_APPROVED')
                return self._compose(review, body[field])
            if not review.composition:
                raise ExactCallError('P1_COMPOSITION_REQUIRED')
            digest = body[field]
            if digest != review.composition['composition_sha256']:
                self._dispose(review)
                self.receipt = {'state': 'HELD', 'reason': 'P1_BRIDGE_COMPOSITION_CONSENT_DENIED',
                                'plan_sha256': review.plan['plan_sha256'], 'cleanup': 'NOT_LAUNCHED'}
                raise ExactCallError(self.receipt['reason'])
            self._ensure_idle()
            if not _browser_slot.acquire(blocking=False):
                raise ExactCallError('MOD_BROWSER_BUSY')
            approved = {'plan': review.plan, 'composition': review.composition['readback']['composition'],
                        'plan_sha256': review.plan['plan_sha256'], 'composition_sha256': digest,
                        'automatic_retry': False}
            try:
                path = self.chat.connect._claim(CLAIM, {**approved, 'state': 'CLAIMED'})
            except BaseException:
                _browser_slot.release()
                self._dispose(review)
                raise
            review.running = True
            review.timer.cancel()
            self.chat.pending[owner] = review

        receipt = {'state': 'HELD', 'reason': 'P1_PRIOR_DISPATCH_UNSETTLED', 'cleanup': 'UNKNOWN'}
        binding = None
        try:
            receipt = review.bridge.confirm_and_dispatch(digest)
        except (ValueError, ExactCallError, OSError):
            bridge_receipt = review.bridge.receipt()
            if bridge_receipt.get('state') == 'HELD':
                receipt = bridge_receipt
        finally:
            with self.chat.lock:
                try:
                    if receipt.get('state') == 'DISPATCHED':
                        try:
                            if review.cancelled:
                                raise ExactCallError('CANCELLED')
                            guard()
                            if type(review.bridge) is not P1QualificationBridge:
                                raise ExactCallError('P1_RECEIPT_UNVERIFIED')
                            binding = review.bridge.settled_binding(owner, approved, receipt)
                            if (type(binding) is not EgressBinding or not binding.matches(
                                    owner, tuple(review.plan['source']), self.private_site_sha256)):
                                raise ExactCallError('P1_RECEIPT_UNVERIFIED')
                            receipt.update(state='LIVE_PASS', egress_binding_sha256=canonical_sha256(binding))
                        except BlockedUrl:
                            receipt.update(state='HELD', reason='P1_RECEIPT_UNVERIFIED')
                        except (AdmissionError, ExactCallError) as error:
                            receipt.update(state='HELD', reason=getattr(error, 'code', 'CORE_ADMISSION_DENIED'))
                    elif receipt.get('state') != 'HELD':
                        receipt.update(state='HELD', reason='P1_RECEIPT_UNVERIFIED')
                    self._dispose(review)
                    receipt = {**approved, **receipt}
                    self.chat.connect._settle_lab_claim(path, receipt)
                    # A stored JSON claim alone never enables a new process or a different release.
                    if (receipt.get('state') == 'LIVE_PASS' and binding is not None and self.private_site_sha256
                            and type(review.bridge) is P1QualificationBridge
                            and review.plan.get('private_site_sha256') == self.private_site_sha256
                            and self.browser_broker is not None and not self.chat.closed):
                        self.verified_source = tuple(review.plan['source'])
                        self.egress_binding = binding
                        self._settled_bridge = review.bridge
                        try:
                            self.browser_broker.activate_spark(self)
                        except ExactCallError:
                            self.verified_source = None
                            self.egress_binding = None
                            self._settled_bridge = None
                finally:
                    self.chat.pending.pop(owner)
                    _browser_slot.release()
                    try:
                        self.chat._release_writer()
                    finally:
                        review.finished.set()
        return {**receipt, 'trial_consumed': True}

    def _plan(self, owner, session_expires, guard):
        from runtime.meta_hackathon.runtime_adapter import ROOT, current_source

        directory = tempfile.TemporaryDirectory(prefix='aioa-p1-')
        try:
            bridge = P1QualificationBridge(root=ROOT, owner_root=Path(directory.name), source=current_source(),
                                            private_site_sha256=self.private_site_sha256, owner_guard=guard,
                                            fence=self.chat.lock, session_expires=session_expires)
            plan = bridge.prepare_plan()
            review = self.active = Review(owner, bridge, directory, plan)
            self._expire_at(review, min(session_expires, time.monotonic() + PLAN_CONSENT_SECONDS))
            return self._status(owner)
        except BaseException:
            self.active = None
            directory.cleanup()
            raise

    def _compose(self, review, plan_sha256):
        self._ensure_idle()
        try:
            review.bridge.authorize_plan(plan_sha256, review.owner)
            review.composition = review.bridge.compose()
            self._expire_at(review, time.monotonic() + review.composition['grant_seconds'])
            return review.composition
        except BaseException as error:
            self._dispose(review)
            if isinstance(error, BlockedUrl):
                self.receipt = {'state': 'HELD', 'reason': str(error), 'cleanup': 'NOT_LAUNCHED'}
                return self.receipt
            raise
