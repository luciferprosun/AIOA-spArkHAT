"""Opt-in S1 START/STOP join between Core and the Native host launcher.

This module is the one composition point the integration checkpoint says is
missing: normal application startup does not register a Native S1/S2 host
launcher, and the role deployment must produce and revalidate the role-bound
START from the same authoritative transaction. ``NativeHostJoin`` owns exactly
that composition — nothing more:

* one ``NativeStopCasGate`` in a private, owner-controlled directory;
* installation of that same gate on the Core transaction runner, so Core STOP
  writers and the Native publisher serialize on one gate (a gate used by only
  one side provides no ordering guarantee);
* capture and revalidation of the role-bound Core START through the existing
  ``CoreIntentAdapter`` — read-only binding, never an execution permit;
* the offline S2 cold-successor check (``require_successor``);
* one shutdown path that closes the runtime while holding the gate.

Deliberate limits (do not work around them here):

* This join grants no broker dispatch. ``CoreIntentAdapter`` deliberately
  cannot authorize a dispatch, and its ``require_production_release``
  refuses with ``BLOCKED_SECURITY_REVIEW``. Production release needs a
  separate security review.
* The S2 guest/controller *launch* composition (systemd roles, cgroup
  activation, broker mutation path, cold task bootstrap) still needs a
  qualified host composition. This module verifies cold succession from
  already-captured storage; it does not launch a guest or a controller.
* ``HOST_QUALIFIED`` and ``LIVE_VERIFIED`` remain open. Nothing here
  qualifies a host or performs a LIVE write.
"""

from __future__ import annotations

import os
import stat
from contextlib import contextmanager

from runtime.red_hat.native_stop_gate import (
    NativeStopCasGate,
    StopGateUnavailable,
    bind_transaction_runner,
)
from runtime.red_hat.s2_continuity import require_successor


def _require(condition, reason):
    if not condition:
        raise StopGateUnavailable(reason)


class NativeHostJoin:
    """Own the S1 join: one gate, one START binding, one shutdown path."""

    def __init__(self, directory, *, journal=None, timeout=2.0):
        from runtime.mission.intent import CoreIntentJournal

        _require(type(directory) is str and os.path.isabs(directory),
                 "NATIVE_HOST_JOIN_DIRECTORY")
        _require(journal is None or type(journal) is CoreIntentJournal,
                 "NATIVE_HOST_JOIN_JOURNAL")
        _require(type(timeout) in (int, float) and 0 < timeout <= 30,
                 "NATIVE_HOST_JOIN_TIMEOUT")
        if not os.path.isdir(directory):
            parent = os.path.dirname(directory)
            _require(os.path.isdir(parent), "NATIVE_HOST_JOIN_PARENT")
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
            except OSError as error:
                raise StopGateUnavailable("NATIVE_HOST_JOIN_DIRECTORY") from error
        info = os.stat(directory, follow_symlinks=False)
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700,
                 "NATIVE_HOST_JOIN_DIRECTORY")
        self.directory = os.path.realpath(directory)
        self.journal = journal
        self.gate = NativeStopCasGate(self.directory, timeout=timeout)
        self._runner_installed = False
        self._closed = False

    @property
    def timeout(self):
        return self.gate.timeout

    def install_on_runner(self, runner=None):
        """Install this join's gate on one Core transaction runner.

        With no explicit runner, the journal's runner is used
        (``journal.ledger.runner``). Refuses a second install.
        """
        from runtime.memory_patch.persistence.ports import TransactionRunner

        if self._closed:
            raise StopGateUnavailable("NATIVE_HOST_JOIN_CLOSED")
        if runner is None:
            _require(self.journal is not None, "NATIVE_HOST_JOIN_RUNNER")
            runner = self.journal.ledger.runner
        _require(type(runner) is TransactionRunner, "NATIVE_HOST_JOIN_RUNNER")
        _require(not self._runner_installed, "NATIVE_HOST_JOIN_ALREADY_INSTALLED")
        bind_transaction_runner(runner, self.gate)
        self._runner_installed = True
        return self.gate

    def capture_role_start(self, principal, warrant):
        """Read the role-bound Core START from the authoritative journal.

        Returns a ``CoreStartBinding``. Read-only: this grants no release
        and authorizes no dispatch.
        """
        from runtime.red_hat.core_adapter import CoreIntentAdapter

        _require(self.journal is not None and not self._closed,
                 "NATIVE_HOST_JOIN_JOURNAL")
        return CoreIntentAdapter(self.journal).capture_start(principal, warrant)

    def revalidate_role_start(self, principal, warrant):
        """Capture the START twice and require one identical binding.

        Both captures read the same authoritative journal transaction
        source; any change between them (or any mismatch with the warrant)
        fails closed. Returns the validated ``CoreStartBinding``.
        """
        first = self.capture_role_start(principal, warrant)
        second = self.capture_role_start(principal, warrant)
        _require(first == second, "NATIVE_HOST_JOIN_START_CHANGED")
        _require(first.warrant_digest == warrant.digest().removeprefix("sha256:")
                 and first.operation_digest == warrant.operation_hash,
                 "NATIVE_HOST_JOIN_START_WARRANT")
        return first

    def check_role_request(self, binding, request, enrollment, *,
                           trusted_device_id, core_epoch, broker_epoch,
                           now, historical=False):
        """Validate one broker request against a captured START binding.

        Returns True only; raises on any mismatch. Grants no authority.
        """
        from runtime.red_hat.core_adapter import CoreIntentAdapter

        return CoreIntentAdapter.check_request(
            binding, request, enrollment, trusted_device_id=trusted_device_id,
            core_epoch=core_epoch, broker_epoch=broker_epoch, now=now,
            historical=historical)

    def verify_cold_successor(self, original, current):
        """Offline S2 check: ``current`` must succeed ``original``.

        Same volume/identity/policy, strictly newer generation, same roles
        and durable directories. This verifies already-captured storage;
        it does not launch a guest or prove a cold boot.
        """
        require_successor(original, current)
        return True

    @contextmanager
    def hold_stop(self):
        """Hold the STOP gate: Core STOP and the Native publisher share it."""
        if self._closed:
            raise StopGateUnavailable("NATIVE_HOST_JOIN_CLOSED")
        with self.gate.hold():
            yield

    def shutdown(self, runtime=None):
        """Close the runtime while holding the STOP gate, then close the gate.

        Holding the gate through the close means no Native publisher can
        interleave a ref link while Core is stopping. Fails closed: if the
        gate cannot be held, the runtime is left running and the error
        propagates — never close underneath a concurrent writer.
        """
        if self._closed:
            return
        with self.gate.hold():
            if runtime is not None:
                runtime.close()
        self.close()

    def close(self):
        if self._closed:
            return
        self.gate.close()
        self._closed = True


__all__ = ["NativeHostJoin"]
