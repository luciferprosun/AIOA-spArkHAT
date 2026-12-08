"""Deployment-bound protected SQLite for the existing local Core factory."""

import errno
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

from runtime.core_admission import DeploymentStoreMode
from runtime.memory_patch.contracts.serialization import canonical_json_bytes
from runtime.memory_patch.errors import ErrorCode, MemoryPatchError

MAX_STORE_BYTES = 32 * 1024 * 1024
PAGE_BYTES = 4096
MODE = 0o610
APPLICATION_ID = 0x414F5047
VERSION = 1
COLUMNS = ('owner_key', 'record_kind', 'record_key', 'sequence', 'canonical_record', 'canonical_digest')
_RECORDS = ('CREATE TABLE core_records_v1 (owner_key TEXT NOT NULL, record_kind TEXT NOT NULL, '
            'record_key TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence > 0), '
            'canonical_record TEXT NOT NULL, canonical_digest TEXT NOT NULL, '
            'format_version INTEGER NOT NULL DEFAULT 1 CHECK(format_version = 1), '
            'PRIMARY KEY(owner_key, record_kind, record_key)) STRICT, WITHOUT ROWID')
_IDENTITY = ('CREATE TABLE guardian_identity (slot INTEGER PRIMARY KEY CHECK(slot = 1), '
             'manifest TEXT NOT NULL) STRICT, WITHOUT ROWID')
_READ = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ})
_READ_FUNCTIONS = frozenset({'json_extract', 'count'})
_READ_PRAGMAS = frozenset({'application_id', 'user_version', 'page_size', 'page_count',
                           'journal_mode', 'synchronous', 'trusted_schema'})
_SIDECARS = ('-wal', '-shm', '-journal')
_PROVISIONED = '.guardian-provisioned'


def _deny(code=ErrorCode.INTEGRITY_FAILED):
    raise MemoryPatchError(code)


def _no_acl(path, *names):
    for name in names:
        try:
            if isinstance(path, int):
                os.getxattr(path, name)
            else:
                os.getxattr(path, name, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENODATA, errno.ENOTSUP):
                continue
            raise
        _deny()


def _directory(path):
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        _deny(ErrorCode.ADMISSION_DENIED)
    _no_acl(path, 'system.posix_acl_access', 'system.posix_acl_default')
    return info.st_dev, info.st_ino


def _private_file(path, *, mode):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in mode):
        _deny()
    _no_acl(path, 'system.posix_acl_access')
    return info


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _require_supported_mount(fd):
    """Only the reviewed single-host Linux/ext4 locking contract is admitted."""
    mount_id = next((line.split()[1] for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
                     if line.startswith('mnt_id:')), None)
    if mount_id is not None:
        with open('/proc/self/mountinfo', encoding='utf-8') as mounts:
            for mount in mounts:
                before, _, after = mount.partition(' - ')
                if before.split(maxsplit=1)[0] == mount_id and after.split(maxsplit=1)[0] == 'ext4':
                    return
    _deny(ErrorCode.ADMISSION_DENIED)


def _provision_marker(directory, fd, *, create):
    # A zero-byte fsynced latch consumes NEW_ONLY. It stores no deployment
    # identity and cannot redirect a restart. A crash here leaves recovery held.
    marker = directory / _PROVISIONED
    if create:
        handle = os.open(_PROVISIONED, os.O_CREAT | os.O_EXCL | os.O_RDONLY | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=fd)
        try:
            os.fchmod(handle, 0o600)
            os.fsync(handle)
            os.fsync(fd)
        finally:
            os.close(handle)
    info = _private_file(marker, mode=(0o600,))
    named = os.stat(_PROVISIONED, dir_fd=fd, follow_symlinks=False)
    if not os.path.samestat(info, named) or info.st_size != 0 or info.st_dev != os.fstat(fd).st_dev:
        _deny()
    return info.st_dev, info.st_ino


def _present_sidecars(path, *, dir_fd=None):
    for suffix in _SIDECARS:
        sidecar = path.with_name(path.name + suffix)
        name = sidecar if dir_fd is None else sidecar.name
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        yield suffix, sidecar


def _require_no_sidecars(path, *, dir_fd=None):
    try:
        sidecar = next(_present_sidecars(path, dir_fd=dir_fd), None)
    except OSError as error:
        raise MemoryPatchError(ErrorCode.RECOVERY_REQUIRED) from error
    if sidecar is not None:
        _deny(ErrorCode.RECOVERY_REQUIRED)


def _publish_fresh(temporary, path, parent_file, file_info):
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parent_info = os.fstat(parent_fd)
        if (parent_info.st_dev, parent_info.st_ino) != parent_file or _directory(path.parent) != parent_file:
            _deny()
        _require_no_sidecars(path, dir_fd=parent_fd)
        # Publish without replacing a legacy store or another writer's result.
        os.link(temporary, path.name, dst_dir_fd=parent_fd, follow_symlinks=False)
        try:
            _require_no_sidecars(path, dir_fd=parent_fd)
        except MemoryPatchError:
            # Only undo the unused link to the inode created by this attempt.
            published = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if (published.st_dev, published.st_ino) != (file_info.st_dev, file_info.st_ino):
                _deny(ErrorCode.RECOVERY_REQUIRED)
            os.unlink(path.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
            raise
        temporary.unlink()
        _sync_directory(temporary.parent)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _manifest(identity, pinned_path, info, marker):
    return canonical_json_bytes({'format': VERSION, 'scope': identity.scope.binding(),
                                 'deployment': identity.deployment, 'generation': identity.generation,
                                 'path_digest': sha256(os.fsencode(pinned_path)).hexdigest(),
                                 'directory': identity.directory_identity, 'provisioning_marker': marker,
                                 'device': info.st_dev, 'inode': info.st_ino}).decode()


def _connect(path):
    return sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, check_same_thread=False,
                           isolation_level=None, cached_statements=0, timeout=5)


def _check_schema(db, manifest, *, journal_mode='delete'):
    row = tuple(tuple(item) for item in db.execute(
        'SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name'))
    if row != (('table', 'core_records_v1', 'core_records_v1', _RECORDS),
               ('table', 'guardian_identity', 'guardian_identity', _IDENTITY)):
        _deny()
    for pragma, expected in (('application_id', APPLICATION_ID), ('user_version', VERSION),
                             ('page_size', PAGE_BYTES), ('journal_mode', journal_mode),
                             ('synchronous', 2), ('trusted_schema', 0)):
        if db.execute(f'PRAGMA {pragma}').fetchone()[0] != expected:
            _deny()
    if db.execute('PRAGMA page_count').fetchone()[0] > MAX_STORE_BYTES // PAGE_BYTES:
        _deny(ErrorCode.QUOTA_EXCEEDED)
    if [tuple(row) for row in db.execute('SELECT slot,manifest FROM guardian_identity LIMIT 2')] != [(1, manifest)]:
        _deny()


def _initialize(path, identity, marker, admit):
    # The initial mode is never legacy-compatible. A distinct private staging
    # directory and O_EXCL also prevent a retained old handle to this inode.
    if os.path.lexists(path):
        _deny(ErrorCode.STATE_CONFLICT)
    _require_no_sidecars(path)
    with tempfile.TemporaryDirectory(prefix='.guardian-', dir=path.parent) as stage:
        stage = Path(stage)
        _directory(stage)
        temporary = stage / 'store.sqlite3'
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0)
        try:
            os.fchmod(fd, MODE)
            info = _private_file(temporary, mode=(MODE,))
            db = _connect(temporary)
            try:
                db.execute(f'PRAGMA page_size={PAGE_BYTES}')
                db.execute('PRAGMA trusted_schema=OFF')
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                db.execute(_RECORDS)
                db.execute(_IDENTITY)
                db.execute('INSERT INTO guardian_identity VALUES(1,?)', (_manifest(identity, path, info, marker),))
                db.execute(f'PRAGMA application_id={APPLICATION_ID}')
                db.execute(f'PRAGMA user_version={VERSION}')
                db.commit()
            finally:
                db.close()
            if tuple(stage.iterdir()) != (temporary,) or _directory(path.parent) != identity.directory_identity:
                _deny()
            os.fsync(fd)
            admit()
            _publish_fresh(temporary, path, identity.directory_identity, info)
        finally:
            os.close(fd)


class GuardianSQLite:
    def __init__(self, core, principal):
        identity = core.require_deployment_store(principal)
        if identity.format_version != VERSION or not os.getuid() or os.getuid() != os.geteuid():
            _deny(ErrorCode.ADMISSION_DENIED)
        path = Path(identity.directory) / identity.filename
        self.path, self.identity, self.pid = path, identity, os.getpid()
        directory_fd = None
        fd = None
        db = None

        def admit():
            if core.require_deployment_store(principal) is not identity:
                _deny(ErrorCode.ADMISSION_DENIED)
            self._check_directory()

        try:
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            self.directory_fd = directory_fd
            _require_supported_mount(directory_fd)
            fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            admit()
            _require_no_sidecars(path, dir_fd=directory_fd)
            fresh = identity.mode is DeploymentStoreMode.NEW_ONLY
            if fresh and os.listdir(directory_fd):
                _deny(ErrorCode.RECOVERY_REQUIRED)
            self.marker = _provision_marker(path.parent, directory_fd, create=fresh)
            if fresh:
                _initialize(path, identity, self.marker, admit)
            info = _private_file(path, mode=(MODE,))
            self.file = info.st_dev, info.st_ino
            self.manifest = _manifest(identity, path, info, self.marker)
            fd = os.open(path.name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                         dir_fd=directory_fd)
            opened = os.fstat(fd)
            if self.file != (opened.st_dev, opened.st_ino):
                _deny()
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Unreviewed hot/cold journals are retained. Clean reopen never
            # lets SQLite silently recover or replace ambiguous evidence.
            self.check_files(allow_journal=False)
            db = _connect(path)
            db.row_factory = sqlite3.Row
            self.db, self.fd = db, fd
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            self.check_schema()
            if db.execute('PRAGMA integrity_check(1)').fetchone()[0] != 'ok':
                _deny()
            if db.execute(f'PRAGMA max_page_count={MAX_STORE_BYTES // PAGE_BYTES}').fetchone()[0] != MAX_STORE_BYTES // PAGE_BYTES:
                _deny(ErrorCode.QUOTA_EXCEEDED)
            db.rollback()
            self.check_files(allow_journal=False)
            admit()
            self._sql = None
            db.set_authorizer(self._authorize)
        except BaseException as error:
            try:
                if db is not None:
                    db.close()
            finally:
                try:
                    if fd is not None:
                        os.close(fd)
                finally:
                    if directory_fd is not None:
                        os.close(directory_fd)
            if isinstance(error, (OSError, sqlite3.Error)):
                raise MemoryPatchError(ErrorCode.RECOVERY_REQUIRED) from error
            raise

    def _check_directory(self):
        info = os.fstat(self.directory_fd)
        expected = self.identity.directory_identity
        if (os.getpid() != self.pid or (info.st_dev, info.st_ino) != expected
                or _directory(self.path.parent) != expected):
            _deny()

    def check_files(self, *, allow_journal=True):
        try:
            self._check_directory()
            if _provision_marker(self.path.parent, self.directory_fd, create=False) != self.marker:
                _deny()
            info = _private_file(self.path, mode=(MODE,))
            if self.file != (info.st_dev, info.st_ino) or info.st_size > MAX_STORE_BYTES:
                _deny()
            for suffix, sidecar in _present_sidecars(self.path, dir_fd=self.directory_fd):
                if suffix != '-journal' or not allow_journal:
                    _deny(ErrorCode.RECOVERY_REQUIRED)
                journal = _private_file(sidecar, mode=(0o600, MODE))
                if journal.st_dev != info.st_dev or journal.st_size + info.st_size > MAX_STORE_BYTES:
                    _deny(ErrorCode.QUOTA_EXCEEDED)
        except OSError as error:
            raise MemoryPatchError(ErrorCode.INTEGRITY_FAILED) from error

    def check_schema(self):
        _check_schema(self.db, self.manifest)

    def _authorize(self, action, first, second, database, trigger):
        if (action in _READ or action == sqlite3.SQLITE_FUNCTION and second in _READ_FUNCTIONS
                or action == sqlite3.SQLITE_PRAGMA and first in _READ_PRAGMAS and second is None):
            return sqlite3.SQLITE_OK
        if trigger is None and (action, first) == self._sql:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def _execute(self, sql, values, permitted):
        if self._sql is not None:
            _deny(ErrorCode.TRANSACTION_FAILED)
        self._sql = permitted
        try:
            return self.db.execute(sql, values)
        finally:
            self._sql = None

    def transaction(self, action, *, adapter=None):
        if action == 'COMMIT':
            if (adapter is None or adapter.factory._guardian_store is not self or adapter._guardian is None
                    or adapter._guardian.prepared != self.db.total_changes):
                _deny(ErrorCode.TRANSACTION_FAILED)
            adapter._guardian.check(adapter)
            self.check_files()
            self.check_schema()
        sql = {'BEGIN': 'BEGIN IMMEDIATE', 'COMMIT': 'COMMIT', 'ROLLBACK': 'ROLLBACK'}[action]
        self._execute(sql, (), (sqlite3.SQLITE_TRANSACTION, action))

    def write(self, adapter, record, *, expected_revision=None):
        if adapter.factory._guardian_store is not self or adapter._guardian is None:
            _deny(ErrorCode.TRANSACTION_FAILED)
        raw = adapter._write(record)
        replacing = expected_revision is not None
        if replacing and record.revision != expected_revision + 1:
            _deny(ErrorCode.STATE_CONFLICT)
        adapter._guardian.write(adapter, record, replacing=replacing)
        key = adapter.scope_key, record.kind.value, record.record_id
        body = record.revision, raw, record.payload_digest
        if replacing:
            return self._execute('UPDATE core_records_v1 SET sequence=?,canonical_record=?,canonical_digest=? '
                                 'WHERE owner_key=? AND record_kind=? AND record_key=? AND sequence=?',
                                 (*body, *key, expected_revision), (sqlite3.SQLITE_UPDATE, 'core_records_v1'))
        return self._execute('INSERT INTO core_records_v1 (' + ','.join(COLUMNS) + ') VALUES(?,?,?,?,?,?)',
                             (*key, *body), (sqlite3.SQLITE_INSERT, 'core_records_v1'))

    def close(self):
        self.db.close()
        try:
            os.close(self.fd)
        finally:
            os.close(self.directory_fd)
