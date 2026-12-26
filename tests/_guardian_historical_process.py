"""Fresh interpreter for the approved Guardian fixture handoff."""

from dataclasses import replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runtime.core_admission import CoreAdmission, DeploymentStoreBinding, DeploymentStoreMode, OwnerScope
from runtime.memory_patch.persistence import guardian_historical as historical
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionRunner
from runtime.mission.governor import GovernorPolicy, Limits
from runtime.mobile_gateway.protected_transport import TransportHistoryBinding


def main():
    data = json.load(sys.stdin)
    store = data['store']
    scope = OwnerScope(**store['scope'])
    store = DeploymentStoreBinding(**dict(store, scope=scope, directory_identity=tuple(store['directory_identity']),
                                          mode=DeploymentStoreMode(store['mode'])))
    raw_policy = data['policy']
    policy = GovernorPolicy(**dict(raw_policy, scope=scope, **{
        name: Limits(**raw_policy[name]) for name in ('task_limit', 'owner_provider_limit', 'global_limit')}))
    binding = TransportHistoryBinding(**dict(data['transport'], source=tuple(data['transport']['source'])))
    pin = historical.FixtureHistoryPin(store, tuple(data['records_identity']), tuple(data['marker_identity']),
                                      data['image_sha256'], binding, policy, data['admission_digest'],
                                      data['assignment_revision'], data['admission_generation'], data['fence_sequence'])
    path = Path(store.directory) / store.filename
    exact = data['exact']
    held = {'status': 'HELD', 'authority': 'NONE', 'automatic_retry': False}

    def deny_execution(*args, **kwargs):
        raise AssertionError('execution machinery called during historical read')

    CoreAdmission.__init__ = deny_execution
    LocalCoreRecordFactory.for_deployment = deny_execution
    TransactionRunner.run = deny_execution
    future = time.time() + 86400
    time.time = lambda: future

    def lookup(candidate=pin, owner=scope, **overrides):
        before = file_state()
        keys = dict(exact, **overrides)
        result = historical.read_transport_receipt(candidate, owner, keys['action'],
                                                   keys['request_id'], keys['request_digest'])
        assert before == file_state()
        return result

    def file_state():
        return {entry.name: (os.readlink(entry) if entry.is_symlink() else entry.read_bytes())
                for entry in path.parent.iterdir()}

    assert lookup() == dict(exact, status='HISTORICAL_OBSERVATION')
    assert lookup(request_id='0' * 32) == held
    assert lookup(request_digest='0' * 64) == held
    assert lookup(owner=replace(scope, slot_id='foreign')) == held
    assert lookup(action='dispatch') == held
    assert lookup(action='session_revoke') == held
    assert lookup(replace(pin, transport=replace(binding, instance='wrong-instance'))) == held
    assert lookup(replace(pin, admission_digest='0' * 64)) == held
    assert lookup(replace(pin, admission_generation=pin.admission_generation + 1)) == held
    assert lookup(replace(pin, records_identity=(1, 1))) == held
    assert lookup(replace(pin, marker_identity=(1, 1))) == held
    assert lookup(replace(pin, store=replace(store, directory_identity=(1, 1)))) == held
    assert lookup(replace(pin, store=replace(store, mode=DeploymentStoreMode.EXISTING_ONLY))) == held
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert lookup() == held
    finally:
        os.close(directory)

    # Inject a write inside the read connection. The authorizer must deny it
    # even against the in-process image. The original image also stays intact.
    original_rows = historical._HistoryRows

    def probe_write(db, owner):
        try:
            db.execute('DELETE FROM core_records_v1')
        except sqlite3.DatabaseError as error:
            assert 'not authorized' in str(error)
        else:
            raise AssertionError('write was authorized')
        return original_rows(db, owner)

    historical._HistoryRows = probe_write
    assert lookup() == dict(exact, status='HISTORICAL_OBSERVATION')
    historical._HistoryRows = original_rows

    for suffix in ('-wal', '-shm', '-journal'):
        sidecar = path.with_name(path.name + suffix)
        sidecar.write_bytes(b'fixture recovery evidence')
        assert lookup() == held
        sidecar.unlink()
    verify = historical._verify_history

    def transient_sidecar(tx, candidate):
        sidecar.write_bytes(b'transient')
        sidecar.unlink()
        return verify(tx, candidate)

    historical._verify_history = transient_sidecar
    assert lookup() == held
    historical._verify_history = verify
    alias = path.parent.parent / 'alias'
    alias.symlink_to(path.parent.parent, target_is_directory=True)
    assert lookup(replace(pin, store=replace(store, directory=str(alias / 'guardian')))) == held
    alias.unlink()
    moved = path.with_name('saved-records')
    path.rename(moved)
    path.symlink_to(moved.name)
    assert lookup() == held
    path.unlink()
    moved.rename(path)

    # A changed image can be structurally valid SQLite and retain the original
    # record digest fields. Test both the external digest fence and the joins.
    with sqlite3.connect(path) as db:
        db.execute('DELETE FROM core_records_v1 WHERE record_key = ?', (
            historical.transport._receipt_key(exact['action'], exact['request_id'], exact['request_digest']) + '-proof',
        ))
    db.close()
    assert lookup() == held
    modified = replace(pin, image_sha256=sha256(path.read_bytes()).hexdigest())
    assert lookup(modified) == held
    with path.open('r+b') as image:
        image.seek(18)
        image.write(b'\x02\x02')
    wal_header = replace(pin, image_sha256=sha256(path.read_bytes()).hexdigest())
    assert lookup(wal_header) == held
    print('fresh process: exact committed receipt, HELD paths, authorizer denial, and byte preservation verified')


if __name__ == '__main__':
    main()
