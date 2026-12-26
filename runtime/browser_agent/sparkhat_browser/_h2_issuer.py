"""Protected one-use H2 issuer. The host supervisor supplies the enrolled keys and Core."""
import ctypes
import fcntl
import os
import stat
import time

from runtime.core_admission import Capability
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.authentication import LIBCRYPTO, SignatureVerifier
from runtime.host_authority_platform.linux import boot_id
from runtime.host_authority_platform.wire import canonical_bytes, digest
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence._guardian_store import GuardianSQLite
from runtime.memory_patch.persistence._guardian_writes import GuardianBinding
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionContext, TransactionRunner
from runtime.mission.governor import CoreDualGovernor
from runtime.mission.warrant import CoreWarrantLedger
from runtime.red_hat.native_stop_gate import NativeStopCasGate

from ._h2_host import _require
from ._h2_http import _Held
from ._h2_native_evidence import _EnrolledKeys, _ISSUER, _KERNEL, _check_offer, _verify_claim, _verify_owner


# Linux UAPI values also support Python builds that omit the symbolic constants.
_GET_SEALS = 1034
_IMMUTABLE = 0x000F


class _SealedKey:
    """Sealed credential primitive shared by mutually isolated, single-purpose roles."""

    def __init__(self, verifier, public, enrollment_sha256, domain, credential_fd):
        _require(type(verifier) is SignatureVerifier and type(credential_fd) is int and credential_fd > 2,
                 "H2_SIGNING_ROLE_DENIED")
        try:
            info = os.fstat(credential_fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_size == 32
                     and not os.get_inheritable(credential_fd)
                     and fcntl.fcntl(credential_fd, _GET_SEALS) & _IMMUTABLE == _IMMUTABLE,
                     "H2_SIGNING_CREDENTIAL_UNPROTECTED")
            seed = os.pread(credential_fd, 33, 0)
        except (OSError, TypeError):
            raise _Held("H2_SIGNING_CREDENTIAL_UNAVAILABLE") from None
        _require(len(seed) == 32, "H2_SIGNING_CREDENTIAL_UNAVAILABLE")
        self._lib = ctypes.CDLL(str(LIBCRYPTO))
        symbol = SignatureVerifier._symbol
        ptr, blob, length = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
        make_key = symbol(self._lib.EVP_PKEY_new_raw_private_key_ex, ptr, ptr, blob, blob, blob, length)
        self._free_key = symbol(self._lib.EVP_PKEY_free, None, ptr)
        self._make_context = symbol(self._lib.EVP_MD_CTX_new, ptr)
        self._free_context = symbol(self._lib.EVP_MD_CTX_free, None, ptr)
        self._init = symbol(self._lib.EVP_DigestSignInit, ctypes.c_int, ptr, ptr, ptr, ptr, ptr)
        self._sign = symbol(self._lib.EVP_DigestSign, ctypes.c_int, ptr, ptr, ctypes.POINTER(length), blob, length)
        self.verifier, self.domain, self._public = verifier, domain, public
        self._key = make_key(None, b"ED25519", None, seed, len(seed))
        try:
            _require(bool(self._key), "H2_SIGNING_CREDENTIAL_DENIED")
            probe = domain + ".key-check"
            self._seal(probe, {"enrollment_sha256": enrollment_sha256})
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._key:
            self._free_key(self._key)
            self._key = None

    def _seal(self, domain, body):
        _require(bool(self._key), "H2_SIGNING_CREDENTIAL_CLOSED")
        context = self._make_context()
        try:
            _require(context and self._init(context, None, None, None, self._key) == 1, "H2_SIGNATURE_DENIED")
            raw = canonical_bytes([domain, body])
            signature, size = ctypes.create_string_buffer(64), ctypes.c_size_t(64)
            _require(self._sign(context, signature, ctypes.byref(size), raw, len(raw)) == 1 and size.value == 64,
                     "H2_SIGNATURE_DENIED")
            envelope = {"body": body, "signature": signature.raw.hex()}
            self.verifier.open(domain, envelope, self._public)
            return canonical_bytes(envelope)
        except PlatformHeld:
            raise _Held("H2_SIGNING_KEY_NOT_ENROLLED") from None
        finally:
            self._free_context(context)


class _RoleSigner(_SealedKey):
    """The Core and witness cannot select a third domain or a different public key."""

    def __init__(self, verifier, keys, domain, credential_fd):
        _require(type(keys) is _EnrolledKeys and domain in (_ISSUER, _KERNEL), "H2_SIGNING_ROLE_DENIED")
        self.keys = keys
        public = keys.guardian_issuer if domain == _ISSUER else keys.kernel_witness
        super().__init__(verifier, public, keys.enrollment_sha256, domain, credential_fd)

    def seal(self, body):
        _require(type(body) is dict and body.get("schema") == self.domain, "H2_SIGNING_ROLE_DENIED")
        return self._seal(self.domain, body)


class _GuardianH2Issuer:
    """Issue only against the existing protected Guardian store and STOP fence."""

    def __init__(self, governor, ledger, signer):
        _require(type(governor) is CoreDualGovernor and type(ledger) is CoreWarrantLedger
                 and type(signer) is _RoleSigner and signer.domain == _ISSUER,
                 "H2_PROTECTED_ISSUER_REQUIRED")
        self._governor, self._ledger, self._signer = governor, ledger, signer
        self._runner = governor.runner
        self._gate = getattr(self._runner, "execution_gate", None)
        self._factory = getattr(self._runner, "_factory", None)
        self._binding = getattr(self._factory, "_guardian_binding", None)
        self._check_store()

    def _check_store(self):
        core, runner, factory, binding = self._governor.core, self._runner, self._factory, self._binding
        gate = self._gate
        _require(type(runner) is TransactionRunner and runner.configured and runner._admission is core
                 and type(factory) is LocalCoreRecordFactory and factory is runner._factory
                 and runner._deployment_factory is factory and type(factory._guardian_store) is GuardianSQLite
                 and type(binding) is GuardianBinding and binding is factory._guardian_binding
                 and binding.store is factory._guardian_store and binding.ledger is self._ledger
                 and binding.governor is self._governor
                 and self._ledger.core is core and self._ledger.runner is runner
                 and self._ledger.scope == self._governor.policy.scope
                 and type(gate) is NativeStopCasGate and not gate._closed and runner.execution_gate is gate
                 and getattr(core, "execution_gate", None) is gate, "H2_PROTECTED_ISSUER_REQUIRED")
        with factory.lock:
            binding.check(runner)

    def _authority(self, offered, reader):
        self._check_store()
        _require(offered.boot == boot_id(), "H2_PEP_BOOT_CHANGED")
        history = self._governor.inspect(reader)
        _require(history["epoch"] == offered.policy_epoch and history["kill"] is False,
                 "H2_PEP_STOPPED_OR_EPOCH_CHANGED")
        return digest({"offer_sha256": offered.digest(), "policy": self._governor.policy.digest,
                       "epoch": history["epoch"], "version": history["version"],
                       "session": reader.actor_session_id, "assignment": reader.assignment_revision})

    def _check_witness(self, reader, warrant, *, consumed=False):
        self._runner.run(TransactionContext(reader, Capability.READ),
                         lambda tx: self._ledger.require_active_in_transaction(tx, warrant, consumed=consumed))

    def claim(self, offer, warrant, owner_packet, *, reader, approver, committer, recheck=None):
        """Return a signed claim after acknowledged durable consumption under STOP."""
        keys, verifier = self._signer.keys, self._signer.verifier
        with self._gate.hold():
            request_ns = time.monotonic_ns()
            offer_sha = _check_offer(keys, offer, warrant, request_ns)
            _, owner_sha = _verify_owner(verifier, keys, offer, offer_sha, owner_packet, request_ns)
            core, scope = self._ledger.core, self._ledger.scope
            for principal, capability in ((reader, Capability.READ), (approver, Capability.OWNER_APPROVAL),
                                          (committer, Capability.COMMIT)):
                core.require(principal, capability, scope=scope)
            pep_sha = self._authority(offer, reader)
            try:
                if recheck is not None:
                    recheck()
                self._ledger.approve(approver, warrant)
                self._check_witness(reader, warrant)
                _check_offer(keys, offer, warrant, time.monotonic_ns())
                if recheck is not None:
                    recheck()
                _require(self._authority(offer, reader) == pep_sha, "H2_PEP_CONTEXT_CHANGED")
                consumed = self._ledger.consume(committer, warrant)
                consumed_ns = time.monotonic_ns()
                self._check_witness(reader, warrant, consumed=True)
            except CommitOutcomeUnknown:
                raise _Held("H2_GUARDIAN_CLAIM_UNKNOWN") from None
            _require(self._authority(offer, reader) == pep_sha, "H2_PEP_CONTEXT_CHANGED")
            packet = self._signer.seal({
                "schema": _ISSUER, "offer_sha256": offer_sha, "owner_receipt_sha256": owner_sha,
                "pep_decision_sha256": pep_sha, "warrant_receipt": consumed,
                "requested_ns": request_ns, "consumed_ns": consumed_ns,
            })
            _verify_claim(verifier, keys, offer, warrant, owner_packet, packet, time.monotonic_ns(),
                          pep_sha256=pep_sha)
            return packet

    def check_active(self, offer, warrant, owner_packet, claim_packet, reader):
        """Read only, including the live PEP and original owner witness after claim."""
        with self._gate.hold():
            pep_sha = self._authority(offer, reader)
            self._check_witness(reader, warrant, consumed=True)
            return _verify_claim(self._signer.verifier, self._signer.keys, offer, warrant, owner_packet,
                                 claim_packet, time.monotonic_ns(), pep_sha256=pep_sha)
