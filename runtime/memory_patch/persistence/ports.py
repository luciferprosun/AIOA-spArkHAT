"""Driver-free scoped repositories and whole-transaction execution.

The callback is domain computation only: prepare timestamps, random identities,
provider output and storage input before entering it. Each retry creates a fresh
transaction and revalidates Core authority. No default repository is fabricated.
"""

from __future__ import annotations

import contextvars
import json
import sys
import time
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import InitVar, dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, TypeVar

from runtime.core_admission import Capability, CoreAdmission, CorePrincipal, OwnerScope
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
    freeze_json,
    require_non_empty,
    sha256_hex,
)
from runtime.memory_patch.errors import (
    CommitOutcomeUnknown,
    ErrorCode,
    MemoryPatchError,
)
from runtime.memory_patch.persistence.retry import RetryPolicy, extract_sqlstate


class RecordKind(str, Enum):
    SPACE = "space"
    PATCH = "patch"
    CHALLENGE = "challenge"
    APPROVAL = "approval"
    RECEIPT = "receipt"
    REVIEW = "review"
    SOURCE = "source"
    INGESTION = "ingestion"
    SHARING = "sharing"
    AUDIT = "audit"
    OUTBOX = "outbox"
    OPERATION = "operation"
    LEARNING = "learning"


@dataclass(frozen=True, slots=True, repr=False)
class StoredRecord:
    kind: RecordKind
    record_id: str
    scope: OwnerScope
    revision: int
    payload: Mapping[str, Any]
    payload_digest: str = field(init=False)
    expected_canonical: InitVar[str | None] = field(default=None, kw_only=True)

    def __post_init__(self, expected_canonical: str | None = None) -> None:
        if type(self.kind) is not RecordKind or type(self.scope) is not OwnerScope:
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        require_non_empty(self.record_id, "record identity")
        if (
            len(self.record_id) > 256
            or type(self.revision) is not int
            or self.revision < 1
        ):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        if not isinstance(self.payload, Mapping):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        object.__setattr__(self, "payload", freeze_json(self.payload))
        canonical = canonical_json_bytes(self, exclude_fields=("payload_digest",))
        if expected_canonical is not None and canonical.decode("utf-8") != expected_canonical:
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        object.__setattr__(self, "payload_digest", sha256_hex(canonical))

    def verify(self) -> None:
        if (
            canonical_sha256(self, exclude_fields=("payload_digest",))
            != self.payload_digest
        ):
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)


@dataclass(frozen=True, slots=True, repr=False)
class TransactionContext:
    principal: CorePrincipal
    purpose: Capability

    @property
    def scope(self) -> OwnerScope:
        return self.principal.scope


class RepositoryTransaction(Protocol):
    """Adapter contract: all SQL is scoped before filtering, counting or LIMIT.

    insert rejects conflicting immutable identity. replace uses revision CAS.
    Both include the supplied context; no method accepts a new tenant or owner.
    commit/rollback/close must reset context and release or discard the handle.
    Errors report SQLSTATE structurally. A missing commit acknowledgment raises
    CommitOutcomeUnknown (or structured 40003), never a success receipt.
    """

    def get(self, kind: RecordKind, record_id: str) -> StoredRecord | None: ...
    def scan(
        self, kind: RecordKind, *, limit: int, states: tuple[str, ...], operation_kind: str | None = None
    ) -> tuple[StoredRecord, ...]: ...
    def insert(self, record: StoredRecord) -> None: ...
    def replace(self, record: StoredRecord, *, expected_revision: int) -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def close(self) -> None: ...


class TransactionFactory(Protocol):
    def begin(
        self, context: TransactionContext, *, attempt: int
    ) -> RepositoryTransaction: ...
    def close(self) -> None: ...


_AUDITED = frozenset({RecordKind.AUDIT, RecordKind.OUTBOX, RecordKind.OPERATION})
_WRITE_KINDS = {
    Capability.CANDIDATE: frozenset({RecordKind.PATCH}) | _AUDITED,
    Capability.PROPOSE: frozenset({RecordKind.PATCH}) | _AUDITED,
    Capability.VALIDATE: frozenset({RecordKind.PATCH}) | _AUDITED,
    Capability.OWNER_APPROVAL: frozenset(
        {RecordKind.PATCH, RecordKind.CHALLENGE, RecordKind.APPROVAL}
    )
    | _AUDITED,
    Capability.COMMIT: frozenset({RecordKind.PATCH, RecordKind.RECEIPT}) | _AUDITED,
    Capability.ACTIVATE: frozenset({RecordKind.PATCH, RecordKind.RECEIPT}) | _AUDITED,
    Capability.MANAGE: frozenset(
        {RecordKind.SPACE, RecordKind.PATCH, RecordKind.SHARING, RecordKind.REVIEW,
         RecordKind.LEARNING}
    )
    | _AUDITED,
    Capability.REVIEW: frozenset({RecordKind.REVIEW}) | _AUDITED,
    Capability.EVIDENCE_CAPTURE: frozenset({RecordKind.SOURCE, RecordKind.INGESTION})
    | _AUDITED,
}


_HISTORY_SPECS = MappingProxyType({
    "AUDIT_CHAIN": ("runtime.memory_patch.audit", "_read_domain_chain"),
    "GOVERNOR_STATE": ("runtime.mission.governor", "CoreDualGovernor._load_history"),
    "JOB_ROWS": ("runtime.mission.jobs", "_validated_job_rows"),
})
_HISTORY_READERS = {}


def _register_history_reader(domain, reader):
    """Original modules register their three complete validators before SQL."""
    specification = _HISTORY_SPECS.get(domain)
    if specification is None or _IN_TRANSACTION.get() or domain in _HISTORY_READERS:
        raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
    module_name, qualname = specification
    module = sys.modules.get(module_name)
    if (module is None or reader.__module__ != module_name or reader.__qualname__ != qualname
            or reader.__globals__ is not module.__dict__):
        raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
    current = module
    for part in qualname.split('.'):
        current = getattr(current, part, None)
    if current is not reader:
        raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
    _HISTORY_READERS[domain] = (reader, reader.__code__)


def _original_history_reader(domain):
    specification = _HISTORY_SPECS.get(domain)
    registered = _HISTORY_READERS.get(domain)
    if specification is None or registered is None:
        raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
    reader, code = registered
    current = sys.modules.get(specification[0])
    for part in specification[1].split('.'):
        current = getattr(current, part, None)
    if current is not reader or reader.__code__ is not code:
        raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
    return reader


class TransactionView:
    """Invalidate escaped handles and enforce the Core purpose before adapter calls."""

    def __init__(
        self, adapter: RepositoryTransaction, context: TransactionContext
    ) -> None:
        self._adapter = adapter
        self.context = context
        self._active = True
        if type(adapter) is LocalCoreTransaction and adapter.factory._native_history_binding is not None:
            adapter._bind_history_view(self)

    def invalidate(self) -> None:
        self._active = False
        if type(self._adapter) is LocalCoreTransaction:
            self._adapter._clear_history(self)
            self._adapter._clear_guardian(self)

    def _guardian_expect_bundle(self, kind, key):
        if type(self._adapter) is LocalCoreTransaction and self._adapter.factory._guardian_store is not None:
            self._adapter._guardian.expect_bundle(self._adapter, kind, key)

    def _guardian_managed_attempt(self):
        origin = self._managed_origin()
        if origin is not None:
            origin.check(self._adapter)
            return origin.attempt
        return None

    def _managed_origin(self):
        adapter = self._adapter
        origin = adapter._guardian if type(adapter) is LocalCoreTransaction else None
        return origin if origin is not None and origin.binding.managed else None

    def _question_read_pin(self, governor, *, keys=None):
        """Re-read every actual scoped byte in the caller's current SQL snapshot.

        Only the local question governor can compare a closed prefix. No SQL
        handle, stored payload, configuration or approval leaves this port.
        The suffix includes all new operations, regardless of record schema.
        """
        import hashlib
        import sqlite3

        self._check(RecordKind.OPERATION)
        adapter = self._adapter
        allowed = {Capability.READ} if keys is None else {
            Capability.READ, Capability.PROPOSE, Capability.COMMIT, Capability.OWNER_APPROVAL}
        if (type(self) is not TransactionView or type(adapter) is not LocalCoreTransaction
                or self.context is not adapter.context or self.context.purpose not in allowed
                or not _IN_TRANSACTION.get() or governor.policy.deployment_id != 'question-read'
                or governor.policy.scope != self.context.scope or adapter._guardian is not None
                or keys is not None and type(keys) is not frozenset):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        factory = adapter.factory
        if (type(factory) is not LocalCoreRecordFactory or factory._guardian_store is not None
                or factory._native_history_binding is not None or governor.core is not factory.core
                or governor.runner._factory is not factory or governor.core.has_deployment_store
                or type(factory.db) is not sqlite3.Connection or not factory.db.in_transaction
                or adapter.scope_key != canonical_json_bytes(self.context.scope.binding()).decode()):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        adapter._check(RecordKind.OPERATION)
        db = factory.db
        prefix = hashlib.sha256(canonical_json_bytes([adapter.scope_key, factory._identity, governor.policy.digest]))
        suffix = hashlib.sha256()
        stamp = db.total_changes
        existing, added = set(), []
        rows = db.execute('SELECT kind, record_id, revision, record_json, record_digest '
                          'FROM core_records_v1 WHERE scope_key=? ORDER BY kind,record_id', (adapter.scope_key,))
        for row in rows:
            if type(row[2]) is not int or any(type(row[i]) is not str for i in (0, 1, 3, 4)):
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            key = row[0], row[1]
            if keys is None or key in keys:
                if key in existing:
                    raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
                existing.add(key)
                fingerprint = prefix
            else:
                fingerprint = suffix
                if row[0] == RecordKind.OPERATION.value:
                    added.append(row[1])
            for column in row:
                raw = str(column).encode('utf-8')
                fingerprint.update(len(raw).to_bytes(8, 'big'))
                fingerprint.update(raw)
        adapter._check(RecordKind.OPERATION)
        if (not db.in_transaction or db.total_changes != stamp or factory.db is not db
                or keys is not None and keys != existing or len(set(added)) != len(added)):
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        if keys is None:
            return prefix.digest(), frozenset(existing)
        return prefix.digest(), suffix.digest(), tuple(added)

    def _history_read(self, domain, *, governor=None):
        if type(domain) is not str or domain not in _HISTORY_SPECS:
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        if (domain == 'AUDIT_CHAIN') != (governor is None):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        reader = _original_history_reader(domain)
        adapter = self._adapter
        if (type(adapter) is LocalCoreTransaction and adapter._guardian is not None
                and adapter._guardian.binding.managed):
            return adapter._guardian.read_history(adapter, self, domain, governor, reader)
        if type(adapter) is LocalCoreTransaction and adapter.factory._native_history_binding is not None:
            return adapter._history_read(self, domain, governor, reader)
        # All other adapters, including legacy local Core, execute the same
        # complete validators on every call. No authority or reuse is enabled.
        return reader(self) if governor is None else reader(governor, self)

    def _check(self, kind: RecordKind, *, write: bool = False) -> None:
        if not self._active or type(kind) is not RecordKind:
            raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
        if write and kind not in _WRITE_KINDS.get(self.context.purpose, frozenset()):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)

    def _record(self, record: StoredRecord, kind: RecordKind) -> StoredRecord:
        if (
            type(record) is not StoredRecord
            or record.kind is not kind
            or record.scope != self.context.scope
        ):
            raise MemoryPatchError(ErrorCode.OWNER_DENIED)
        record.verify()
        return record

    def get(self, kind: RecordKind, record_id: str) -> StoredRecord | None:
        self._check(kind)
        require_non_empty(record_id, "record identity")
        if len(record_id) > 256:
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        def read():
            record = self._adapter.get(kind, record_id)
            if record is not None:
                self._record(record, kind)
                if record.record_id != record_id:
                    raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            return record
        origin = self._managed_origin()
        return read() if origin is None else origin.read_rows(self._adapter, kind, (kind, record_id), read)

    def scan(
        self,
        kind: RecordKind,
        *,
        limit: int = 128,
        states: tuple[str, ...] = (),
        operation_kind: str | None = None,
    ) -> tuple[StoredRecord, ...]:
        self._check(kind)
        if (
            type(limit) is not int
            or not 1 <= limit <= 1024
            or type(states) is not tuple
            or len(states) > 32
        ):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        if any(type(state) is not str or not 1 <= len(state) <= 64 for state in states):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        if operation_kind is not None and (kind is not RecordKind.OPERATION
                or type(operation_kind) is not str or not 1 <= len(operation_kind) <= 64):
            raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        filters = {} if operation_kind is None else {'operation_kind': operation_kind}
        def read():
            records = self._adapter.scan(kind, limit=limit, states=states, **filters)
            if type(records) is not tuple or len(records) > limit:
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            for record in records:
                self._record(record, kind)
                if states and record.payload.get("state") not in states:
                    raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
                if operation_kind is not None and record.payload.get('operation_kind') != operation_kind:
                    raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            if len({record.record_id for record in records}) != len(records):
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            return records
        origin = self._managed_origin()
        key = (kind, limit, states, operation_kind)
        return read() if origin is None else origin.read_rows(self._adapter, kind, key, read)

    def insert(self, record: StoredRecord) -> None:
        self._check(record.kind, write=True)
        self._adapter.insert(self._record(record, record.kind))

    def replace(self, record: StoredRecord, *, expected_revision: int) -> None:
        self._check(record.kind, write=True)
        if (
            type(expected_revision) is not int
            or record.revision != expected_revision + 1
        ):
            raise MemoryPatchError(ErrorCode.STATE_CONFLICT)
        self._adapter.replace(
            self._record(record, record.kind), expected_revision=expected_revision
        )


_IN_TRANSACTION = contextvars.ContextVar("memory_patch_in_transaction", default=False)
T = TypeVar("T")


def transaction_active() -> bool:
    """Whether the current context is inside a retryable Core transaction."""
    return _IN_TRANSACTION.get()


class TransactionRunner:
    def __init__(
        self,
        admission: CoreAdmission,
        factory: TransactionFactory | None = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
        owns_factory: bool = True,
    ) -> None:
        protected = type(admission) is CoreAdmission and admission.has_deployment_store
        if protected and (type(factory) is not LocalCoreRecordFactory or factory.core is not admission
                          or factory._guardian_store is None):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        self._admission = admission
        self._factory = factory
        self._deployment_factory = factory if protected else None
        self._sleep = sleep
        self._owns_factory = owns_factory
        self._closed = False

    @property
    def configured(self) -> bool:
        return self._factory is not None and not self._closed

    def run(
        self, context: TransactionContext, callback: Callable[[TransactionView], T]
    ) -> T:
        if self._closed:
            raise MemoryPatchError(ErrorCode.MODULE_CLOSED)
        if self._deployment_factory is not None and (
                self._factory is not self._deployment_factory
                or self._admission is not self._deployment_factory.core
                or self._deployment_factory._guardian_store is None):
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        if self._factory is None:
            raise MemoryPatchError(ErrorCode.BACKEND_UNCONFIGURED)
        if _IN_TRANSACTION.get():
            raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
        token = _IN_TRANSACTION.set(True)
        policy = RetryPolicy()
        try:
            for attempt in range(1, policy.max_attempts + 1):
                self._admission.require(
                    context.principal, context.purpose, scope=context.scope
                )
                adapter: RepositoryTransaction | None = None
                view: TransactionView | None = None
                retry = False
                committing = False
                try:
                    guardian = (type(self._factory) is LocalCoreRecordFactory
                                and self._factory._guardian_store is not None)
                    if guardian:
                        adapter = self._factory._begin_guardian(self, context, callback, attempt)
                    else:
                        adapter = self._factory.begin(context, attempt=attempt)
                    view = TransactionView(adapter, context)
                    if guardian:
                        adapter._guardian.attach(adapter, view)
                    result = callback(view)
                    if guardian:
                        adapter._guardian.prepare(adapter)
                    self._admission.require(
                        context.principal, context.purpose, scope=context.scope
                    )
                    committing = True
                    adapter.commit()
                except Exception as error:
                    sqlstate = extract_sqlstate(error)
                    if isinstance(error, CommitOutcomeUnknown) or sqlstate == "40003":
                        raise CommitOutcomeUnknown() from error
                    if sqlstate == "40001":
                        if attempt == policy.max_attempts:
                            raise MemoryPatchError(ErrorCode.RETRY_EXHAUSTED) from error
                        retry = True
                    elif committing:
                        # Unless the driver proves rollback, a lost acknowledgment
                        # is an unknown outcome even without a SQLSTATE.
                        raise CommitOutcomeUnknown() from error
                    elif isinstance(error, MemoryPatchError):
                        raise
                    else:
                        raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED) from error
                finally:
                    if view is not None:
                        view.invalidate()
                    if adapter is not None:
                        try:
                            try:
                                adapter.rollback()
                            finally:
                                adapter.close()
                        except Exception as cleanup_error:
                            if committing:
                                raise CommitOutcomeUnknown() from cleanup_error
                            raise MemoryPatchError(
                                ErrorCode.TRANSACTION_FAILED
                            ) from cleanup_error
                if not retry:
                    return result
                self._sleep(policy.backoff_seconds(attempt))
        finally:
            _IN_TRANSACTION.reset(token)
        raise MemoryPatchError(ErrorCode.RETRY_EXHAUSTED)

    def close(self) -> None:
        if self._closed:
            return
        gate = getattr(self, "execution_gate", None)
        with gate.hold() if gate is not None else nullcontext():
            if self._closed:
                return
            self._closed = True
            factory = self._deployment_factory if self._deployment_factory is not None else self._factory
            if factory is not None and self._owns_factory:
                factory.close()


class LocalCoreRecordFactory:
    """Local single-owner adapter of the native record/transaction protocol.

    One database carries OPERATION/AUDIT/OUTBOX, not a separate approval store.
    Reuses the canonical native serializer and Core purpose checks. No fixture,
    assignment, credentials, principal issuer or effect dispatcher lives here.
    """

    def __init__(self, path, core, *, expected_file=None):
        from pathlib import Path

        if type(core) is not CoreAdmission or core.has_deployment_store:
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        self._initialize(Path(path).absolute(), core)
        self._open_legacy(expected_file)

    @classmethod
    def for_deployment(cls, core, principal):
        """Only the admitted owner assignment can select a protected store."""
        from pathlib import Path

        from runtime.memory_patch.persistence._guardian_store import COLUMNS, GuardianSQLite

        if cls is not LocalCoreRecordFactory or type(core) is not CoreAdmission:
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        binding = core.require_deployment_store(principal)
        factory = cls.__new__(cls)
        factory._initialize(Path(binding.directory) / binding.filename, core)
        store = GuardianSQLite(core, principal)
        factory._guardian_store = store
        factory.db, factory._identity, factory._columns = store.db, store.file, COLUMNS
        return factory

    def _initialize(self, path, core):
        import threading

        self.path = path
        self._guardian_store = self._guardian_binding = self._guardian_attempt = None
        self._native_history_binding = self._native_history_transaction = None
        self.core, self.lock, self.closed = core, threading.RLock(), False
        self._columns = ('scope_key', 'kind', 'record_id', 'revision', 'record_json', 'record_digest')

    def _open_legacy(self, expected_file):
        import os
        import sqlite3
        import stat
        parent=self.path.parent
        if (parent.is_symlink() or parent.resolve()!=parent or parent.stat().st_uid!=os.getuid()
                or parent.stat().st_mode&0o077):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        fd=os.open(self.path,os.O_RDWR|os.O_NOFOLLOW|(0 if expected_file is not None else os.O_CREAT),0o600)
        try:
            info=os.fstat(fd)
            if expected_file is not None and (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)!=tuple(expected_file):
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                    or info.st_mode&0o077 or info.st_size>32*1024*1024):
                raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
            target=self.path.as_uri()+'?mode=rw' if expected_file is not None else self.path
            self.db=sqlite3.connect(target,uri=expected_file is not None,check_same_thread=False,isolation_level=None,timeout=5)
            after=self.path.lstat()
            if ((info.st_dev,info.st_ino)!=(after.st_dev,after.st_ino)
                    or expected_file is not None and (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)!=tuple(expected_file)):
                self.db.close();raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        finally:os.close(fd)
        self.db.row_factory=sqlite3.Row
        self._identity=(info.st_dev,info.st_ino)
        self.db.execute('PRAGMA trusted_schema=OFF')
        self.db.execute('PRAGMA synchronous=FULL')
        if expected_file is None:
            self.db.execute('CREATE TABLE IF NOT EXISTS core_records_v1 ('
                'scope_key TEXT NOT NULL,kind TEXT NOT NULL,record_id TEXT NOT NULL,revision INTEGER NOT NULL,'
                'record_json TEXT NOT NULL,record_digest TEXT NOT NULL,PRIMARY KEY(scope_key,kind,record_id))')

    def bind_guardian(self, runner, governor, ledger, *, route=None):
        """Enroll existing services in the explicitly selected local format."""
        from runtime.memory_patch.persistence._guardian_writes import GuardianBinding

        with self.lock:
            if (self._guardian_store is None or self._guardian_binding is not None or self.closed
                    or self.db.in_transaction or transaction_active()):
                raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
            self._guardian_binding = GuardianBinding(self, runner, governor, ledger, route=route)

    def _begin_guardian(self, runner, context, callback, attempt):
        self.lock.acquire()
        try:
            if self.closed or self._guardian_binding is None or self._guardian_attempt is not None:
                raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
            self.core.require(context.principal, context.purpose, scope=context.scope)
            self._guardian_store.check_files(allow_journal=False)
            origin = self._guardian_binding.begin(runner, context, callback, attempt)
            self._guardian_store.transaction('BEGIN')
            self._guardian_store.check_schema()
            adapter = LocalCoreTransaction(self, context)
            self._guardian_attempt = adapter._guardian = origin
            return adapter
        except BaseException:
            try:
                if not self.closed and self.db.in_transaction:
                    self._guardian_store.transaction('ROLLBACK')
            except BaseException:
                self._fence_failed_rollback()
                raise
            finally:
                self.lock.release()
            raise

    def _fence_failed_rollback(self):
        self.core.close()
        try:
            self.close()
        except Exception:
            pass

    def bind_native_history(self, access):
        """Bind once to this original Native graph, without issuing authority."""
        import sqlite3

        # Complete original readers must already exist before any SQL callback.
        from runtime.memory_patch import audit
        from runtime.meta_hackathon.native_authority import (
            NativeAuthorityFoundation,
            NativeCoreAccess,
        )
        from runtime.mission import governor, jobs
        with self.lock:
            if (type(self) is not LocalCoreRecordFactory or type(access) is not NativeCoreAccess
                    or self._guardian_store is not None or self._native_history_binding is not None
                    or self.closed or _IN_TRANSACTION.get()
                    or type(self.db) is not sqlite3.Connection or self.db.in_transaction):
                raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
            foundation = access.foundation
            if (type(foundation) is not NativeAuthorityFoundation or foundation.access is not access
                    or foundation.owner.foundation is not foundation or foundation.core is not self.core
                    or foundation.runner is not foundation.owner.runner or foundation.runner._factory is not self
                    or foundation.ledger.core is not self.core or foundation.governor.core is not self.core
                    or foundation.governor.runner is not foundation.runner):
                raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
            foundation.require_bindings()
            readers = tuple((domain, _original_history_reader(domain)) for domain in _HISTORY_SPECS)
            originals = (audit._read_domain_chain, governor.CoreDualGovernor._load_history, jobs._validated_job_rows)
            if any(reader is not original for (_, reader), original in zip(readers, originals, strict=True)):
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            self._native_history_binding = (self, access, foundation, foundation.core, foundation.runner,
                foundation.ledger, foundation.governor, foundation.governor.policy, foundation.ledger.scope,
                self.db, readers)

    def _require_native_history(self):
        binding = self._native_history_binding
        if type(binding) is not tuple or len(binding) != 11:
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        factory, access, foundation, core, runner, ledger, governor, policy, scope, connection, readers = binding
        if (factory is not self or self.core is not core or self.db is not connection
                or foundation.access is not access or access.foundation is not foundation
                or foundation.owner.foundation is not foundation or foundation.core is not core
                or foundation.runner is not runner or runner._factory is not self
                or foundation.ledger is not ledger or ledger.core is not core or ledger.scope is not scope
                or foundation.governor is not governor or governor.core is not core
                or governor.runner is not runner or governor.policy is not policy or policy.scope != scope
                or any(_original_history_reader(domain) is not reader for domain, reader in readers)):
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        foundation.require_bindings()
        return binding

    def _file_check(self):
        if self._guardian_store is not None:
            self._guardian_store.check_files()
            return
        import os
        import stat
        try:
            info=self.path.lstat();parent=self.path.parent.stat()
            if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=self._identity
                    or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077
                    or info.st_size>32*1024*1024 or self.path.resolve()!=self.path
                    or parent.st_uid!=os.getuid() or parent.st_mode&0o077):
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
        except OSError as error:raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED) from error

    def begin(self, context, *, attempt):
        if self._guardian_store is not None:
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        self.lock.acquire()
        try:
            self._file_check()
            if self.closed or self.path.stat().st_size>32*1024*1024:
                raise MemoryPatchError(ErrorCode.MODULE_CLOSED)
            self.core.require(context.principal,context.purpose,scope=context.scope)
            binding = None
            if self._native_history_binding is not None:
                binding = self._require_native_history()
                if self._native_history_transaction is not None or context.scope != binding[8]:
                    raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            self.db.execute('BEGIN IMMEDIATE')
            adapter = LocalCoreTransaction(self,context)
            if binding is not None:
                adapter._history_origin = (adapter, context, self.db, attempt, binding)
                self._native_history_transaction = adapter._history_origin
            return adapter
        except BaseException:self.lock.release();raise

    def close(self):
        with self.lock:
            if not self.closed:
                self._native_history_transaction = None
                if self._guardian_attempt is not None:
                    self._guardian_attempt.invalidate()
                    self._guardian_attempt = None
                self.closed = True
                if self._guardian_store is None:
                    self.db.close()
                else:
                    self._guardian_store.close()


class LocalCoreTransaction:
    def __init__(self,factory,context):
        from runtime.memory_patch.contracts.serialization import canonical_json_bytes
        self.factory,self.context,self.active=factory,context,True
        self.scope_key=canonical_json_bytes(context.scope.binding()).decode()
        self._history_view = None
        self._history_origin = None
        self._history_stamp = None
        self._history_products = {}
        self._guardian = None

    def _clear_guardian(self, view=None):
        origin = self._guardian
        if origin is not None and (view is None or origin.view is view):
            origin.invalidate()
            self._guardian = None
            if self.factory._guardian_attempt is origin:
                self.factory._guardian_attempt = None

    def _bind_history_view(self, view):
        registered = self.factory._native_history_transaction
        if (type(view) is not TransactionView or registered is None or registered is not self._history_origin
                or registered[0] is not self
                or registered[1] is not self.context or view.context is not self.context
                or self._history_view is not None):
            raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
        self._history_view = view

    def _clear_history(self, view=None):
        if view is not None and self._history_view is not view:
            return
        origin = self._history_origin
        self._history_products.clear()
        self._history_stamp = None
        self._history_view = None
        self._history_origin = None
        if origin is not None and self.factory._native_history_transaction is origin:
            self.factory._native_history_transaction = None

    def _history_read(self, view, domain, governor, reader):
        # The actual original view and actual BEGIN snapshot are indispensable.
        self._check(RecordKind.AUDIT if domain == 'AUDIT_CHAIN' else RecordKind.OPERATION)
        binding = self.factory._require_native_history()
        registered = self.factory._native_history_transaction
        if (type(view) is not TransactionView or self._history_view is not view or not view._active
                or view._adapter is not self or view.context is not self.context
                or registered is None or registered is not self._history_origin
                or registered[0] is not self or registered[1] is not self.context
                or registered[2] is not self.factory.db or registered[4] is not binding
                or type(registered[3]) is not int or registered[3] < 1
                or self.context.scope != binding[8] or not self.factory.db.in_transaction
                or governor is not None and governor is not binding[6]):
            raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
        stamp = self.factory.db.total_changes
        if self._history_stamp != stamp:
            self._history_products.clear()
            self._history_stamp = stamp
        if domain not in self._history_products:
            value = reader(view) if governor is None else reader(governor, view)
            if (self.factory.db.total_changes != stamp or not self.factory.db.in_transaction
                    or self.factory._native_history_transaction is not registered or self._history_view is not view):
                self._clear_history()
                raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED)
            self._history_products[domain] = value if domain == 'AUDIT_CHAIN' else canonical_json_bytes(value)
        value = self._history_products[domain]
        return value if domain == 'AUDIT_CHAIN' else json.loads(value)

    def _check(self,kind):
        if not self.active or self.factory.closed or type(kind) is not RecordKind:
            raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
        self.factory._file_check()
        self.factory.core.require(self.context.principal,self.context.purpose,scope=self.context.scope)
        if self.factory._guardian_store is not None:
            if self._guardian is None:
                raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
            self._guardian.check(self)

    def _read(self,row,kind):
        from runtime.memory_patch.adapters.cockroach.repositories import restore_record
        return None if row is None else restore_record(row['record_json'],row['record_digest'],kind=kind,scope=self.context.scope)

    def get(self,kind,record_id):
        self._check(kind)
        owner, family, key, _, content, digest = self.factory._columns
        row=self.factory.db.execute(f'SELECT {content} AS record_json,{digest} AS record_digest FROM core_records_v1 '
            f'WHERE {owner}=? AND {family}=? AND {key}=?',(self.scope_key,kind.value,record_id)).fetchone()
        return self._read(row,kind)

    def scan(self,kind,*,limit=128,states=(),operation_kind=None):
        self._check(kind)
        owner, family, key, _, content, digest = self.factory._columns
        where='' if not states else f" AND json_extract({content},'$.payload.state') IN ("+','.join('?' for _ in states)+')'
        args=(self.scope_key,kind.value,*states)
        if operation_kind is not None:
            where+=f" AND json_extract({content},'$.payload.operation_kind')=?"
            args+= (operation_kind,)
        rows=self.factory.db.execute(f'SELECT {content} AS record_json,{digest} AS record_digest FROM core_records_v1 '
            f'WHERE {owner}=? AND {family}=?'+where+f' ORDER BY {key} LIMIT ?',
            (*args,limit)).fetchall()
        return tuple(self._read(row,kind) for row in rows)

    def _write(self,record):
        from runtime.memory_patch.adapters.cockroach.repositories import (
            canonical_record,
        )
        self._check(record.kind)
        if record.scope!=self.context.scope or record.kind not in _WRITE_KINDS.get(self.context.purpose,()):
            raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
        raw=canonical_record(record)
        if len(raw.encode())>2*1024*1024:raise MemoryPatchError(ErrorCode.INVALID_REQUEST)
        return raw

    def insert(self,record):
        import sqlite3
        try:
            if self.factory._guardian_store is not None:
                self.factory._guardian_store.write(self, record)
                return
            raw = self._write(record)
            values = (self.scope_key,record.kind.value,record.record_id,record.revision,raw,record.payload_digest)
            self.factory.db.execute('INSERT INTO core_records_v1 VALUES(?,?,?,?,?,?)', values)
        except sqlite3.IntegrityError:raise MemoryPatchError(ErrorCode.STATE_CONFLICT) from None

    def replace(self,record,*,expected_revision):
        if self.factory._guardian_store is not None:
            if type(expected_revision) is not int:
                raise MemoryPatchError(ErrorCode.STATE_CONFLICT)
            cursor = self.factory._guardian_store.write(self, record, expected_revision=expected_revision)
        else:
            raw = self._write(record)
            if record.revision!=expected_revision+1:raise MemoryPatchError(ErrorCode.STATE_CONFLICT)
            values = (record.revision,raw,record.payload_digest,self.scope_key,record.kind.value,record.record_id,expected_revision)
            cursor = self.factory.db.execute('UPDATE core_records_v1 SET revision=?,record_json=?,record_digest=? '
                'WHERE scope_key=? AND kind=? AND record_id=? AND revision=?', values)
        if cursor.rowcount!=1:raise MemoryPatchError(ErrorCode.STATE_CONFLICT)

    def commit(self):
        try:
            store = self.factory._guardian_store
            if store is None:
                self.factory.db.commit()
            else:
                store.transaction('COMMIT', adapter=self)
        except Exception as error:raise CommitOutcomeUnknown() from error
        finally:
            self._clear_history()
            self._clear_guardian()

    def rollback(self):
        try:
            if not self.factory.closed and self.factory.db.in_transaction:
                if self.factory._guardian_store is None:
                    self.factory.db.rollback()
                else:
                    self.factory._guardian_store.transaction('ROLLBACK')
        except Exception as error:
            self.factory._fence_failed_rollback()
            raise CommitOutcomeUnknown() from error
        finally:
            self._clear_history()
            self._clear_guardian()

    def close(self):
        if self.active:
            try:self.rollback()
            finally:
                self.active=False;self.factory.lock.release()
