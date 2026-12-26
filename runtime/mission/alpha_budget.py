"""Durable preparation and zero-dollar compute limits for closed Alpha TEST."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import stat

from critical_loop.review import canonical_json
from providers.exact import ExactCallError

ALPHA_BUDGET_DIR = 'alpha-budget'
_JOURNAL = 'reservations.jsonl'
_ANCHOR = 'reservations.sha256'
_STAGE = '.reservations.sha256.pending'
_HEADER = b'aioa.alpha-test.compute-budget.v2\n'
_LIMITS = {'PREPARE': (8, 12, 32), 'START': (4, 8, 16)}
MAX_GENERATIONS_PER_START = 20
ALPHA_FIXTURE_REQUEST_LIMIT = _LIMITS['START'][2] * MAX_GENERATIONS_PER_START
_MAX_BYTES = 32 * 1024
_DIGEST = re.compile(r'[a-f0-9]{64}')
_RUN_ID = re.compile(r'cpl-[a-f0-9]{32}')
_DIGEST_FIELDS = ('tenant_sha256', 'session_sha256', 'scope_sha256', 'review_digest')
_BINDING_FIELDS = (*_DIGEST_FIELDS, 'run_id')
_PREPARE_FIELDS = frozenset((*_BINDING_FIELDS, 'kind'))
_START_FIELDS = _PREPARE_FIELDS | {'generation_requests', 'input_tokens', 'output_tokens',
                                   'execution_seconds', 'upper_bound_usd'}
_SAFE_OPEN = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class _StoreError(ValueError):
    pass


class _StoreBusy(OSError):
    pass


def _check(condition):
    if not condition:
        raise _StoreError


def _identity(info):
    return info.st_dev, info.st_ino


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _line(record):
    return (canonical_json(record) + '\n').encode('utf-8')


def _reservation_valid(record):
    if type(record) is not dict or type(record.get('kind')) is not str:
        return False
    kind = record['kind']
    expected = {'PREPARE': _PREPARE_FIELDS, 'START': _START_FIELDS}.get(kind)
    if (set(record) != expected
            or any(type(record[key]) is not str or _DIGEST.fullmatch(record[key]) is None
                   for key in _DIGEST_FIELDS)
            or type(record['run_id']) is not str or _RUN_ID.fullmatch(record['run_id']) is None):
        return False
    if kind == 'PREPARE':
        return True
    requests = record['generation_requests']
    return (type(record['upper_bound_usd']) is str and record['upper_bound_usd'] == '0'
            and type(requests) is int and 5 <= requests <= MAX_GENERATIONS_PER_START and requests % 5 == 0
            and all(type(record[key]) is int and 0 < record[key] <= bound for key, bound in (
                ('input_tokens', 16_384 * requests), ('output_tokens', 512 * requests),
                ('execution_seconds', 180),)))


def _prepared(reservations, record):
    preparation = reservations['PREPARE'].get(record['run_id'])
    return preparation is not None and all(preparation[key] == record[key] for key in _BINDING_FIELDS)


@contextmanager
def _directory(name, *, parent=None, expected=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _SAFE_OPEN, dir_fd=parent)
    try:
        info = os.fstat(fd)
        _check(info.st_uid == os.getuid() and not info.st_mode & 0o077
               and (expected is None or _identity(info) == expected))
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _file(directory, name, flags):
    fd = os.open(name, flags | _SAFE_OPEN, 0o600, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
               and not info.st_mode & 0o077 and info.st_nlink == 1)
        yield fd
        _check(_identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == _identity(info))
    finally:
        os.close(fd)


def _read(fd, maximum):
    info = os.fstat(fd)
    _check(info.st_size <= maximum)
    raw = os.pread(fd, maximum + 1, 0)
    _check(len(raw) == info.st_size and os.fstat(fd).st_ctime_ns == info.st_ctime_ns)
    return raw


def _write(fd, raw):
    _check(os.write(fd, raw) == len(raw))
    os.fsync(fd)


def _write_anchor(directory, raw):
    with _file(directory, _STAGE, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as stage:
        _write(stage, _digest(raw).encode('ascii') + b'\n')
    os.replace(_STAGE, _ANCHOR, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)


def _read_reservations(directory, journal):
    try:
        os.stat(_STAGE, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise _StoreError
    raw = _read(journal, _MAX_BYTES)
    with _file(directory, _ANCHOR, os.O_RDONLY) as anchor:
        _check(_read(anchor, 65) == _digest(raw).encode('ascii') + b'\n')
    _check(raw.startswith(_HEADER) and raw.endswith(b'\n'))
    lines = raw[len(_HEADER):].splitlines(keepends=True)
    _check(len(lines) <= sum(limits[2] for limits in _LIMITS.values()))
    reservations = {kind: {} for kind in _LIMITS}
    for line in lines:
        record = json.loads(line)
        _check(_reservation_valid(record) and line == _line(record))
        kind = record['kind']
        bucket = reservations[kind]
        _check(len(bucket) < _LIMITS[kind][2] and record['run_id'] not in bucket
               and (kind == 'PREPARE' or _prepared(reservations, record)))
        bucket[record['run_id']] = record
    return raw, reservations


class AlphaBudget:
    """One private Core state root owns the reservations for all its TEST tenants.

    The exclusive journal lock and separate durable digest catch partial writes
    and missing records. The host owns the state directory and its backups.
    """

    def __init__(self, state_root, state_identity, claim_fd):
        self._root = state_root
        self._state_identity = state_identity
        self._held = False
        try:
            with _directory(self._root, expected=self._state_identity) as parent:
                try:
                    os.stat(ALPHA_BUDGET_DIR, dir_fd=parent, follow_symlinks=False)
                    create = False
                except FileNotFoundError:
                    # A lost ledger must never mint budget again after a claim.
                    _check(not os.listdir(claim_fd))
                    os.mkdir(ALPHA_BUDGET_DIR, 0o700, dir_fd=parent)
                    create = True
                with _directory(ALPHA_BUDGET_DIR, parent=parent) as directory:
                    self._directory_identity = _identity(os.fstat(directory))
                    flags = os.O_CREAT | os.O_EXCL if create else 0
                    with _file(directory, _JOURNAL, os.O_RDWR | os.O_APPEND | flags) as journal:
                        self._journal_identity = _identity(os.fstat(journal))
                        fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        if create:
                            _write(journal, _HEADER)
                            _write_anchor(directory, _HEADER)
                        _read_reservations(directory, journal)
                        self._verify_paths(parent, directory)
                os.fsync(parent)
        except (OSError, ValueError, RecursionError):
            self._held = True

    def _verify_paths(self, parent, directory):
        _check(_identity(self._root.lstat()) == self._state_identity
               and _identity(os.stat(ALPHA_BUDGET_DIR, dir_fd=parent, follow_symlinks=False))
               == self._directory_identity
               and _identity(os.stat(_JOURNAL, dir_fd=directory, follow_symlinks=False))
               == self._journal_identity)

    @contextmanager
    def _locked_journal(self, *, exclusive):
        flags = os.O_RDWR | os.O_APPEND if exclusive else os.O_RDONLY
        lock = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        with _directory(self._root, expected=self._state_identity) as parent:
            with _directory(ALPHA_BUDGET_DIR, parent=parent, expected=self._directory_identity) as directory:
                with _file(directory, _JOURNAL, flags) as journal:
                    _check(_identity(os.fstat(journal)) == self._journal_identity)
                    try:
                        fcntl.flock(journal, lock | fcntl.LOCK_NB)
                    except BlockingIOError:
                        raise _StoreBusy from None
                    self._verify_paths(parent, directory)
                    yield directory, journal
                    self._verify_paths(parent, directory)

    def available(self):
        """Probe shared storage and capacity for a new mission."""
        if self._held:
            return False
        try:
            with self._locked_journal(exclusive=False) as (directory, journal):
                _, reservations = _read_reservations(directory, journal)
                return all(len(bucket) < _LIMITS[kind][2] for kind, bucket in reservations.items())
        except (OSError, ValueError, RecursionError):
            return False

    def reserve(self, record):
        if not _reservation_valid(record):
            raise ExactCallError('ALPHA_BUDGET_CONTRACT_INVALID')
        if self._held:
            raise ExactCallError('ALPHA_BUDGET_HELD')
        try:
            with self._locked_journal(exclusive=True) as (directory, journal):
                raw, reservations = _read_reservations(directory, journal)
                kind = record['kind']
                bucket = reservations[kind]
                if record['run_id'] in bucket:
                    raise ExactCallError('ALPHA_RESERVATION_DUPLICATE')
                if kind == 'START' and not _prepared(reservations, record):
                    raise ExactCallError('ALPHA_PREPARATION_REQUIRED')
                tenant = Counter(item['tenant_sha256'] for item in bucket.values())
                session = Counter(item['session_sha256'] for item in bucket.values())
                max_session, max_tenant, max_global = _LIMITS[kind]
                if (len(bucket) >= max_global or tenant[record['tenant_sha256']] >= max_tenant
                        or session[record['session_sha256']] >= max_session):
                    raise ExactCallError('ALPHA_BUDGET_EXHAUSTED')
                line = _line(record)
                _write(journal, line)
                _write_anchor(directory, raw + line)
                _read_reservations(directory, journal)
                return _digest(line)
        except _StoreBusy:
            raise ExactCallError('ALPHA_BUDGET_HELD') from None
        except ExactCallError:
            raise
        except (OSError, ValueError, RecursionError):
            # Keep partial writes and earlier receipts for offline reconciliation.
            self._held = True
            raise ExactCallError('ALPHA_BUDGET_HELD') from None
