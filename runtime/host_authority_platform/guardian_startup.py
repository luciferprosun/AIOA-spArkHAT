"""Use the existing Guardian factory for the fixed, one-time Core preparation."""

from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import os
import re
import stat
import struct

from .launch_contract import QUESTION, STORE, STORE_NAMES, store_bindings
from .linux import FileIdentity, _read_at, inherited_fd
from .wire import canonical_bytes, fields, require, uint


_METADATA = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW
_FS_IOC_MEASURE_VERITY = 0xc0046686


def _policy(enrollment):
    from runtime.core_admission import OwnerScope
    from runtime.mission.governor import GovernorPolicy, Limits

    scope = OwnerScope(*enrollment['scope'])
    limits = enrollment['limits']
    policy = GovernorPolicy(scope, enrollment['deployment'],
                            *(Limits(**limits[key]) for key in ('task', 'owner_provider', 'global')))
    require(policy.digest == enrollment['governor_policy_sha256'], 'HOST_GOVERNOR_POLICY_CHANGED')
    return policy


def check_initial_history(state, policy_sha, version):
    fields(state, ('schema', 'policy_digest', 'version', 'epoch', 'kill', 'last_now', 'reservations', 'circuits',
                   'authority', 'global_scope', 'exposure'))
    now = state['last_now']
    empty = {
        'schema': 'aioa-dual-governor-v1', 'policy_digest': policy_sha, 'version': version, 'epoch': version,
        'kill': False, 'last_now': now, 'reservations': {}, 'circuits': {}, 'authority': 'NONE',
        'global_scope': 'SINGLE_OWNER_CORE_NAMESPACE',
        'exposure': {'global': {'money_nano': 0, 'risk_units': 0}, 'tasks': {}, 'owner_providers': {}},
    }
    require((now is None if version == 0 else uint(now, 1)) and canonical_bytes(state) == canonical_bytes(empty),
            'HOST_GUARDIAN_STARTUP_STATE_CHANGED')


def open_guardian_directory(enrollment, *, fresh):
    from runtime.memory_patch.persistence._guardian_store import _require_supported_mount

    from .supervisor import _root_directory

    parent = _root_directory(STORE.parent)
    try:
        fd = os.open(STORE.name, _METADATA | os.O_DIRECTORY, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = inherited_fd(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == enrollment['roles']['core']['uid']
                and stat.S_IMODE(info.st_mode) == 0o700
                and asdict(FileIdentity.from_stat(info)) == enrollment['store']['directory_identity'],
                'HOST_STORE_IDENTITY_CHANGED')
        _require_supported_mount(fd)
        if fresh:
            listing = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
            try:
                require(not os.listdir(listing), 'HOST_NEW_ONLY_ALREADY_CONSUMED')
            finally:
                os.close(listing)
        return fd
    except BaseException:
        os.close(fd)
        raise


def describe_store_descriptor(fd, name, uid, directory_device):
    from runtime.memory_patch.persistence._guardian_store import MODE

    info = inherited_fd(fd)
    modes = {'directory': 0o700, 'records': MODE, 'provisioning': 0o600}
    require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH == os.O_PATH
            and info.st_dev == directory_device and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == modes[name]
            and (stat.S_ISDIR(info.st_mode) if name == 'directory' else
                 stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            and (name != 'provisioning' or info.st_size == 0)
            and (name != 'records' or info.st_size > 0), 'HOST_STORE_IDENTITY_CHANGED')
    return asdict(FileIdentity.from_stat(info))


def check_guardian_metadata(directory, descriptors, enrollment):
    from runtime.memory_patch.persistence._guardian_store import _require_supported_mount

    uid = enrollment['roles']['core']['uid']
    device = enrollment['store']['directory_identity']['device']
    _require_supported_mount(directory)
    mount_rows = [re.findall(rb'^mnt_id:[ \t]+([0-9]+)$',
                             _read_at(None, f'/proc/self/fdinfo/{fd}', 4096), re.MULTILINE)
                  for fd in descriptors.values()]
    require(mount_rows and len(mount_rows[0]) == 1 and all(row == mount_rows[0] for row in mount_rows),
            'HOST_STORE_MOUNT_CHANGED')
    identities = {name: describe_store_descriptor(descriptors[name], name, uid, device) for name in STORE_NAMES}
    require(identities['directory'] == enrollment['store']['directory_identity']
            and len({row['inode'] for row in identities.values()}) == 3, 'HOST_STORE_IDENTITY_CHANGED')
    named_directory = open_guardian_directory(enrollment, fresh=False)
    os.close(named_directory)
    for name in ('records', 'provisioning'):
        info = os.stat(STORE_NAMES[name], dir_fd=directory, follow_symlinks=False)
        require(asdict(FileIdentity.from_stat(info)) == identities[name], 'HOST_STORE_IDENTITY_CHANGED')
    return identities


def check_credential(fd, spec):
    info = inherited_fd(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o400
            and info.st_nlink == 1 and info.st_size == spec['size']
            and asdict(FileIdentity.from_stat(info)) == spec['identity']
            and flags & (os.O_ACCMODE | os.O_PATH) == os.O_RDONLY, 'HOST_CREDENTIAL_SEAL_REQUIRED')
    result = bytearray(struct.pack('=HH', 0, 32) + bytes(32))
    fcntl.ioctl(fd, _FS_IOC_MEASURE_VERITY, result, True)
    require(struct.unpack_from('=HH', result) == (1, 32)
            and result[4:].hex() == spec['verity_sha256'], 'HOST_CREDENTIAL_SEAL_REQUIRED')


@contextmanager
def prepare_guardian(enrollment):
    """Provision via the real Core. Only metadata and clean history leave this barrier."""
    from runtime.core_admission import (Capability, CoreAdmission, DeploymentStoreBinding, DeploymentStoreMode,
                                        LocalOwnerAssignment)
    from runtime.red_hat.native_stop_gate import NativeStopCasGate

    from .review import MODEL
    from .supervisor import _compose_direct_chat_guardian

    policy = _policy(enrollment)
    data = enrollment['store']
    require(data['mode'] == 'NEW_ONLY', 'HOST_NEW_ONLY_STARTUP_REQUIRED')
    directory = open_guardian_directory(enrollment, fresh=True)
    os.close(directory)
    identity = FileIdentity(**data['directory_identity'])
    deployment = DeploymentStoreBinding(policy.scope, policy.deployment_id, f'{data["generation"]:032x}',
                                        str(STORE), (identity.device, identity.inode), DeploymentStoreMode.NEW_ONLY,
                                        format_version=data['format'])
    permissions = frozenset({Capability.MANAGE, Capability.READ, Capability.PROPOSE,
                             Capability.OWNER_APPROVAL, Capability.COMMIT})
    assignment = LocalOwnerAssignment(policy.scope, permissions, frozenset({'research'}),
                                      frozenset({MODEL, 'openrouter/' + MODEL}),
                                      revision=enrollment['assignment_revision'], operator_approved=True,
                                      deployment_store=deployment)
    core = CoreAdmission(assignment)
    try:
        gate = NativeStopCasGate(str(QUESTION))
        try:
            with _compose_direct_chat_guardian(core, policy, gate) as governor:
                reader, manager = core.local_operator(Capability.READ), core.local_operator(Capability.MANAGE)
                check_initial_history(governor.inspect(reader), policy.digest, 0)
                require(governor.start_epoch(manager) == 1, 'HOST_GUARDIAN_STARTUP_STATE_CHANGED')
                history = governor.inspect(reader)
                check_initial_history(history, policy.digest, 1)
                store = governor.runner._factory._guardian_store
                identities = {'directory': deployment.directory_identity, 'records': store.file,
                              'provisioning': store.marker}
                yield governor, {'bindings': store_bindings(enrollment), 'core_session': reader.actor_session_id,
                                 'readback_history': history,
                                 'identities': {key: asdict(FileIdentity(*value)) for key, value in identities.items()},
                                 'effect_authority': False}
        finally:
            try:
                core.close()
            finally:
                gate.close()
    except BaseException:
        if core.configured:
            core.close()
        raise
