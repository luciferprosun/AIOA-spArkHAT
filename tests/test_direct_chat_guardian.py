"""Direct Chat producer selection on the original disposable Guardian store."""

import sqlite3

import pytest

from runtime.core_admission import Capability
from runtime.memory_patch.errors import MemoryPatchError
from runtime.memory_patch.persistence._guardian_store import GuardianSQLite
from runtime.memory_patch.persistence._guardian_writes import GuardianBinding
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory
from runtime.mobile_gateway.service import MobileGateway
from test_guardian_protected_store import local, new_core


def test_direct_producers_are_bound_on_the_real_factory(local):
    factory = local.factory
    assert type(factory) is LocalCoreRecordFactory
    assert type(factory._guardian_store) is GuardianSQLite
    guardian = factory._guardian_binding
    assert type(guardian) is GuardianBinding and guardian.route is None
    assert guardian.governor is local.gov and guardian.ledger is local.ledger
    assert local.epoch() == 1 and local.inspect()['epoch'] == 1
    for action in ('_consume_direct_chat', '_retain_direct_generation'):
        identity = ('runtime.mission.governor', f'CoreDualGovernor.{action}')
        assert identity in guardian.routes


def test_protected_schema_denies_legacy_factory_and_mobile_writer(local):
    local.epoch()
    path = local.factory.path
    original = path.read_bytes()
    before = local.inspect()
    legacy = new_core()
    try:
        for core in (local.core, legacy):
            with pytest.raises(MemoryPatchError):
                LocalCoreRecordFactory(path, core)
    finally:
        legacy.close()
    gateway = object.__new__(MobileGateway)
    gateway.scope = local.gov.policy.scope
    with pytest.raises(MemoryPatchError):
        local.runner.run(local.context(Capability.COMMIT),
                         lambda tx: gateway._record(tx, 'legacy-admission', {'state': 'ACTIVE'}, at=100))
    with pytest.raises(sqlite3.DatabaseError, match='not authorized'):
        local.factory.db.execute('UPDATE core_records_v1 SET sequence=sequence+1')
    assert path.read_bytes() == original
    assert local.inspect() == before
