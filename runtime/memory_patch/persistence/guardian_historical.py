"""Exact protected transport receipt verification for sealed disposable fixtures."""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat

from runtime.core_admission import DeploymentStoreBinding, DeploymentStoreMode, OwnerScope
from runtime.memory_patch.adapters.cockroach.repositories import restore_record
from runtime.memory_patch.audit import decode_audit, domain_chain
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.errors import MemoryPatchError
from runtime.memory_patch.persistence._guardian_native import NativeProducers
from runtime.memory_patch.persistence._guardian_store import (
    MAX_STORE_BYTES, MODE, PAGE_BYTES, _PROVISIONED, _READ, _check_schema, _deny, _manifest,
    _no_acl, _require_no_sidecars, _require_supported_mount,
)
from runtime.memory_patch.persistence._guardian_writes import GuardianBinding
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind
from runtime.mission import governor
from runtime.mobile_gateway import protected_transport as transport
from runtime.mobile_gateway import wire


@dataclass(frozen=True, slots=True)
class FixtureHistoryPin:
    """Trusted offline harness input, obtained independently of the file being observed.

    The harness pins the final closed image and prior admission out of band.
    No path, identity, public key or digest is discovered from store contents.
    """

    store: DeploymentStoreBinding
    records_identity: tuple[int, int]
    marker_identity: tuple[int, int]
    image_sha256: str
    transport: transport.TransportHistoryBinding
    policy: governor.GovernorPolicy
    admission_digest: str
    assignment_revision: int
    admission_generation: int
    fence_sequence: int


_OPEN = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_TMP = Path('/tmp')
_LIMIT = 1024


def _require(condition):
    if not condition:
        _deny()


def _id(info):
    return info.st_dev, info.st_ino


def _stamp(info):
    return _id(info), info.st_ctime_ns, info.st_mtime_ns, info.st_size


def _open_directory(path):
    # Resolve each component from a descriptor so no ancestor can be a symlink.
    parts = path.relative_to(_TMP).parts
    _require(len(parts) >= 2 and parts[-1] == 'guardian')
    with ExitStack() as stack:
        fd = os.open(_TMP, _OPEN | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        for component in parts:
            fd = os.open(component, _OPEN | os.O_DIRECTORY, dir_fd=fd)
            stack.callback(os.close, fd)
        return os.dup(fd)


def _private(fd, identity, mode, check_type):
    info = os.fstat(fd)
    _require(_id(info) == identity and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode
             and check_type(info.st_mode) and (mode == 0o700 or info.st_nlink == 1))
    _no_acl(fd, 'system.posix_acl_access')
    if mode == 0o700:
        _no_acl(fd, 'system.posix_acl_default')
    return info


def _open_pinned_file(stack, directory, name, identity, mode):
    handle = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    stack.callback(os.close, handle)
    pinned = os.fstat(handle)
    _require(stat.S_ISREG(pinned.st_mode) and _id(pinned) == identity)
    fd = os.open(f'/proc/self/fd/{handle}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    stack.callback(os.close, fd)
    info = _private(fd, identity, mode, stat.S_ISREG)
    _require(_stamp(pinned) == _stamp(info))
    return fd, info


@contextmanager
def _pinned_image(pin):
    path = Path(pin.store.directory) / pin.store.filename
    with ExitStack() as stack:
        directory = _open_directory(path.parent)
        stack.callback(os.close, directory)
        _require_supported_mount(directory)
        fcntl.flock(directory, fcntl.LOCK_SH | fcntl.LOCK_NB)
        parent = _private(directory, pin.store.directory_identity, 0o700, stat.S_ISDIR)
        _require_no_sidecars(path, dir_fd=directory)
        _require(set(os.listdir(directory)) == {path.name, _PROVISIONED})

        marker, latch = _open_pinned_file(stack, directory, _PROVISIONED, pin.marker_identity, 0o600)
        _require(latch.st_size == 0 and latch.st_dev == parent.st_dev)
        fd, info = _open_pinned_file(stack, directory, path.name, pin.records_identity, MODE)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        _require(info.st_dev == parent.st_dev and 0 < info.st_size <= MAX_STORE_BYTES)

        # SQLite only sees bytes read through the pinned descriptor. Check the
        # original rollback-journal header before SQLite sees the image.
        image = os.pread(fd, info.st_size, 0)
        _require(len(image) == info.st_size and sha256(image).hexdigest() == pin.image_sha256
                 and image[:16] == b'SQLite format 3\x00' and image[18:20] == b'\x01\x01'
                 and len(image) % PAGE_BYTES == 0 and len(image) >= PAGE_BYTES
                 and image[24:28] == image[92:96]
                 and int.from_bytes(image[28:32], 'big') == len(image) // PAGE_BYTES)
        try:
            yield image, _manifest(pin.store, path, info, pin.marker_identity)
        finally:
            current = _open_directory(path.parent)
            stack.callback(os.close, current)
            _require(_stamp(os.fstat(current)) == _stamp(os.fstat(directory)) == _stamp(parent))
            _require_no_sidecars(path, dir_fd=directory)
            _require(set(os.listdir(directory)) == {path.name, _PROVISIONED})
            for name, handle, before in ((path.name, fd, info), (_PROVISIONED, marker, latch)):
                named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                _require(_stamp(named) == _stamp(os.fstat(handle)) == _stamp(before))


@dataclass(frozen=True, slots=True)
class _HistoryScope:
    scope: OwnerScope


class _HistoryRows:
    """The READ surface used by the shared Guardian validators."""

    def __init__(self, db, scope):
        self.context = _HistoryScope(scope)
        self._rows = {kind: {} for kind in (transport.OP, transport.RECEIPT, transport.AUDIT,
                                           transport.BOX, RecordKind.APPROVAL)}
        owner = canonical_json_bytes(scope.binding()).decode()
        for stored_owner, name, key, revision, raw, digest in db.execute(
                'SELECT owner_key,record_kind,record_key,sequence,canonical_record,canonical_digest '
                'FROM core_records_v1 ORDER BY owner_key,record_kind,record_key LIMIT ?', (5 * _LIMIT,)):
            kind = RecordKind(name)
            _require(stored_owner == owner and kind in self._rows)
            rows = self._rows[kind]
            row = restore_record(raw, digest, kind=kind, scope=scope)
            _require(row.record_id == key and row.revision == revision and key not in rows
                     and revision < _LIMIT and len(rows) < _LIMIT - 1)
            rows[key] = row

    def get(self, kind, key):
        return self._rows[kind].get(key)

    def scan(self, kind, *, limit):
        return tuple(self._rows[kind].values())[:limit]


def _verify_history(tx, pin):
    chain = domain_chain(tx)
    ops = tx.scan(transport.OP, limit=_LIMIT)
    receipts = tx.scan(transport.RECEIPT, limit=_LIMIT)
    key = 'mobile-operator-' + pin.transport.instance
    admission = tx.get(transport.OP, key)
    uid = os.getuid()
    _require(admission is not None and admission.revision == 1 and admission.payload_digest == pin.admission_digest
             and admission.payload == {'schema': transport.MOBILE_SCHEMA, 'state': 'MOBILE_OPERATOR_ADMISSION',
                                       'source_sha': pin.transport.source[0], 'capsule_digest': pin.transport.source[1],
                                       'core_instance_id': pin.transport.instance,
                                       'authentication': {'uid': uid, 'method': 'FIXTURE_OS_ADMISSION'}}
             and [row for row in ops if row.record_id.startswith('mobile-operator-')] == [admission])
    audits = set()
    identity = canonical_sha256([key, admission.revision])
    event_id = 'mobile-audit-' + identity
    binding = OperationBinding.bind('mobile-op-' + identity, 'MOBILE_TRANSPORT_RECORD',
        dict(record_digest=admission.payload_digest, source_sha=pin.transport.source[0],
             capsule_digest=pin.transport.source[1], owner_scope_digest=canonical_sha256(pin.store.scope),
             audience=pin.transport.audience))
    NativeProducers._audit(tx, audits, key, event_id, 'mobile-outbox-' + identity,
                           binding, admission.payload_digest, None, admission.payload['state'])
    _require(decode_audit(tx.get(transport.AUDIT, event_id)).actor_id == pin.transport.instance)

    # Bind the Governor snapshots used by transport to the original policy,
    # ordered state digests, and existing Guardian audit/outbox joins.
    states = sorted((row for row in ops if row.payload.get('operation_kind') == governor.KIND),
                    key=lambda row: row.payload['outcome']['state']['version'])
    prior = governor._initial_state(pin.policy)
    sequence = 0
    for version, row in enumerate(states, 1):
        outcome = row.payload['outcome']
        state = outcome['state']
        _require(row.record_id == governor._history_key(pin.policy, version)
                 and row.payload['payload_digest'] == canonical_sha256(outcome)
                 and outcome['prior_digest'] == canonical_sha256(prior)
                 and type(state['version']) is int and state['version'] == version
                 and type(state['kill']) is bool and type(state['epoch']) is int
                 and type(state['last_now']) is int and state['schema'] == governor.KIND
                 and state['policy_digest'] == pin.policy.digest)
        event_id = GuardianBinding._audit_pair(tx, row, governor.KIND)
        event = decode_audit(tx.get(transport.AUDIT, event_id))
        _require(event.sequence_number > sequence)
        sequence = event.sequence_number
        audits.add(event_id)
        prior = state

    for row in (*ops, *receipts):
        if row.payload.get('schema') == transport.SCHEMA:
            stamp = row.payload['lineage']
            _require(stamp['admission_revision'] == admission.revision
                     and stamp['admission_digest'] == pin.admission_digest
                     and (stamp['assignment_revision'], stamp['generation'], stamp['fence'])
                     == (pin.assignment_revision, pin.admission_generation, pin.fence_sequence))
    operations, observed = transport.history(pin.transport, pin.policy, tx, ops, receipts, audits)
    _require(all(event.audit_event_id in audits for event in chain
                 if event.event_type in ('NATIVE_READ_TRANSPORT', governor.KIND)
                 or event.event_type == 'MOBILE_TRANSPORT_RECORD' and event.state_after in
                 ('MOBILE_OPERATOR_ADMISSION', 'MOBILE_PAIRING_INVITE', 'MOBILE_PAIRING_REQUEST',
                  *(f'MOBILE_{name}' for name in transport.FIELDS))))
    return operations, observed


def read_transport_receipt(pin, scope, action, request_id, request_digest):
    """Read an inert historical observation. Any missing or uncertain evidence is HELD."""
    held = {'status': 'HELD', 'authority': 'NONE', 'automatic_retry': False}
    try:
        _require(type(pin) is FixtureHistoryPin and type(pin.store) is DeploymentStoreBinding
                 and pin.store.mode is DeploymentStoreMode.NEW_ONLY
                 and type(scope) is OwnerScope and scope == pin.store.scope
                 and scope.owner_id == f'uid-{os.getuid()}' and os.getuid() == os.geteuid() and os.getuid() != 0
                 and type(pin.transport) is transport.TransportHistoryBinding
                 and type(pin.policy) is governor.GovernorPolicy and pin.policy.scope == scope
                 and pin.policy.deployment_id == pin.store.deployment
                 and wire.SHA40.fullmatch(pin.transport.source[0]) and wire.HEX64.fullmatch(pin.transport.source[1])
                 and wire.HEX64.fullmatch(pin.transport.composition) and pin.store.generation == pin.transport.composition[:32]
                 and wire.digest(wire.unbase64(pin.transport.spki)) == pin.transport.audience
                 and wire.origin(pin.transport.origin) == pin.transport.origin
                 and all(type(value) is int and value >= 0 for value in
                         (pin.assignment_revision, pin.admission_generation, pin.fence_sequence))
                 and wire.HEX64.fullmatch(pin.image_sha256) and wire.HEX64.fullmatch(pin.admission_digest))
        kind, key = transport._lookup_key(action, request_id, request_digest)
        with _pinned_image(pin) as (image, manifest), closing(sqlite3.connect(':memory:')) as db:
            # Use SQLite's in-process view of the same image. Never give it
            # the evidence path or any means of opening a journal beside it.
            db.deserialize(image)
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA query_only=ON')
            _check_schema(db, manifest, journal_mode='memory')
            _require(db.execute('PRAGMA integrity_check(1)').fetchone() == ('ok',))
            db.set_authorizer(lambda code, *_: sqlite3.SQLITE_OK if code in _READ else sqlite3.SQLITE_DENY)
            tx = _HistoryRows(db, scope)
            operations, receipts = _verify_history(tx, pin)
            if key not in (operations if kind is transport.OP else receipts):
                return held
            exact = transport._read_receipt(tx.get(kind, key), action, request_id, request_digest)
            return dict(exact, status='HISTORICAL_OBSERVATION')
    except (MemoryPatchError, OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError,
            AttributeError, OverflowError, RecursionError):
        return held
