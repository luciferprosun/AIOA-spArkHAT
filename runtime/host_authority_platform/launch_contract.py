"""Strict, OS-independent contracts shared by the fixed Linux launch entries."""

from dataclasses import asdict
import json
import re
from pathlib import Path

from .wire import MAX_PACKET_BYTES, canonical_bytes, digest, fields, hex_id, reject_number, require, uint, unique_object


ETC = Path('/etc/aioa-direct-chat')
RUN = Path('/run/aioa-direct-chat')
HOST = Path('/run/aioa-direct-chat-host')
IMAGE = Path('/opt/aioa-direct-chat/image')
STATE = Path('/var/lib/aioa-direct-chat')
STORE = STATE / 'guardian'
QUESTION = STATE / 'question'
VIEW = {'state_root': str(QUESTION), 'port': 40918}
PYTHON = Path('/usr/bin/python3.12')
LIBCRYPTO = Path('/usr/lib/x86_64-linux-gnu/libcrypto.so.3')
UNIT_CGROUP = '/system.slice/aioa-direct-chat-supervisor.service'
ENV = {'LANG': 'C', 'LC_ALL': 'C'}
VT = 12
SEC = 1_000_000_000
ROLES = ('core', 'broker', 'console')
PEERS = {'core': ('broker',), 'broker': ('core', 'console'), 'console': ('broker',)}
CONTROL_FD, SUPERVISOR_PIDFD = 3, 4
ENTRY_FDS = frozenset(range(5))
STORE_NAMES = {'directory': '.', 'records': 'core-records.sqlite3', 'provisioning': '.guardian-provisioned'}
FD_LAYOUT = {
    'core': {'local_pidfd': 16, 'broker_pidfd': 17, 'broker_socket': 18, 'directory': 19,
             'records': 20, 'provisioning': 21, 'credential': 22},
    'broker': {'local_pidfd': 16, 'core_pidfd': 17, 'console_pidfd': 18, 'core_socket': 19,
               'console_socket': 20, 'directory': 21, 'records': 22, 'provisioning': 23},
    'console': {'local_pidfd': 16, 'broker_pidfd': 17, 'broker_socket': 18, 'vt': 19},
}
QUALIFICATION = ('exclusive_physical_vt_sha256', 'fresh_auth_self_sha256', 'supervisor_sha256',
                 'guardian_provisioning_sha256', 'loaded_dependency_sha256', 'snapshot_sha256',
                 'policy_sha256', 'account_sha256', 'console_session_sha256')
SOURCE_HASHES = ('source_sha256', 'full_patch_sha256', 'index_sha256', 'tls_ca_sha256',
                 'catalog_sha256', 'governor_policy_sha256', 'python_sha256', 'pkcheck_sha256',
                 'native_files_sha256', 'libcrypto_sha256')
POLICY_FILES = (
    '/etc/pam.d/polkit-1',
    '/etc/polkit-1/rules.d/00-aioa-direct-chat.rules',
    '/usr/share/polkit-1/actions/org.aioa.sparkhat.owner-mission-go.policy',
    '/usr/bin/pkcheck',
)
POLICY_RULE_DIRS = ('/etc/polkit-1/rules.d', '/usr/share/polkit-1/rules.d')


def nonzero_hash(value):
    return hex_id(value) and value != '0' * 64


def stage_layout(role):
    return {name: number for name, number in FD_LAYOUT[role].items() if name != 'credential'}


def check_fd_numbers(role, observed, retained=(), *, staged=False):
    fixed = ENTRY_FDS | set((stage_layout(role) if staged else FD_LAYOUT[role]).values())
    retained = set(retained)
    require(not (fixed & retained) and (role == 'core' or not retained)
            and observed == fixed | retained, 'HOST_DESCRIPTOR_ALLOWLIST_CHANGED')


def control_frame(kind, body):
    require(type(kind) is str and re.fullmatch('[a-z-]{1,24}', kind) and type(body) is dict,
            'HOST_CONTROL_FRAME_DENIED')
    raw = canonical_bytes({'schema': 'aioa.direct-chat.control.v1', 'kind': kind, 'body': body})
    require(len(raw) <= MAX_PACKET_BYTES, 'HOST_CONTROL_FRAME_DENIED')
    return raw


def decode_control(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PACKET_BYTES, 'HOST_CONTROL_FRAME_DENIED')
    value = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object, parse_constant=reject_number,
                       parse_float=reject_number)
    fields(value, ('schema', 'kind', 'body'))
    require(control_frame(value['kind'], value['body']) == raw, 'HOST_CONTROL_FRAME_DENIED')
    return value['kind'], value['body']


class Barrier:
    """Track exactly one launch. Publication and activation are separate boundaries."""

    def __init__(self):
        self.phase = 'FORKED'
        self._hello = set()
        self._ready = set()

    def hello(self, role):
        require(self.phase == 'FORKED' and role in ROLES and role not in self._hello, 'HOST_BOOTSTRAP_ORDER')
        self._hello.add(role)

    def prepared(self, role):
        require(self.phase == 'FORKED' and self._hello == set(ROLES) and role == 'core', 'HOST_BOOTSTRAP_ORDER')
        self.phase = 'PREPARED'

    def publish(self):
        require(self.phase == 'PREPARED', 'HOST_BOOTSTRAP_ORDER')
        self.phase = 'PUBLISHED'

    def ready(self, role):
        require(self.phase == 'PUBLISHED' and role in ROLES and role not in self._ready, 'HOST_BOOTSTRAP_ORDER')
        self._ready.add(role)

    def start(self):
        require(self.phase == 'PUBLISHED' and self._ready == set(ROLES), 'HOST_BOOTSTRAP_ORDER')
        self.phase = 'ACTIVE'

    def stop(self):
        self.phase = 'STOPPED'


def check_enrollment(value):
    from .console import SessionPin
    from .linux import FileIdentity

    fields(value, ('schema', 'scope', 'deployment', 'revision', 'assignment_revision', 'source_head',
                   'source_tree', 'roles', 'supervisor_label', 'session', 'human', 'terminal',
                   'store', 'limits', 'assessor_public_key', 'auth_public_key', *QUALIFICATION, *SOURCE_HASHES))
    require(value['schema'] == 'aioa.direct-chat.enrollment.v2'
            and all(nonzero_hash(value[key]) for key in (*QUALIFICATION, *SOURCE_HASHES,
                                                        'assessor_public_key', 'auth_public_key'))
            and value['assessor_public_key'] != value['auth_public_key']
            and all(hex_id(value[key], 40) for key in ('source_head', 'source_tree'))
            and uint(value['revision'], 1) and uint(value['assignment_revision'], 1)
            and type(value['scope']) is list and len(value['scope']) == 4
            and all(type(part) is str and re.fullmatch('[A-Za-z0-9._:-]{1,128}', part) for part in value['scope'])
            and type(value['deployment']) is str and re.fullmatch('[A-Za-z0-9._:-]{1,128}', value['deployment']),
            'HOST_PROTECTED_ENROLLMENT_REQUIRED')
    fields(value['roles'], ROLES)
    ids = list(value['roles'].values())
    human = value['human']
    fields(human, ('uid', 'gid', 'user', 'account_generation', 'process'))
    require(type(human['user']) is str and re.fullmatch('[a-z_][a-z0-9_-]{0,31}', human['user'])
            and nonzero_hash(human['account_generation']), 'HOST_HUMAN_ACCOUNT_CHANGED')
    for role in ids:
        fields(role, ('uid', 'gid', 'label'))
    for label in [role['label'] for role in ids] + [value['supervisor_label']]:
        require(type(label) is str and 0 < len(label) <= 512 and label.isprintable()
                and label != 'unconfined', 'HOST_SECURITY_LABEL_REQUIRED')
    for name in ('uid', 'gid'):
        selected = [role[name] for role in ids] + [human[name]]
        require(all(uint(number, 1, (1 << 32) - 2) for number in selected) and len(set(selected)) == len(selected),
                'HOST_ROLE_IDENTITIES_MUST_DIFFER')
    # The human's process and the role displaying the offer have distinct identities.
    from .supervisor import _process_pin

    pin = _process_pin(human['process'])
    require((pin.peer.uid, pin.peer.gid) == (human['uid'], human['gid'])
            and pin.security_label != 'unconfined'
            and digest([human['user'], human['uid'], human['gid'], human['account_generation']])
            == value['account_sha256'], 'HOST_HUMAN_ACCOUNT_CHANGED')
    session = value['session']
    fields(session, ('session_id', 'seat', 'vt', 'metadata_identity'))
    session_pin = SessionPin(**{**session, 'metadata_identity': FileIdentity(**session['metadata_identity'])})
    require(session_pin.seat == 'seat0' and session_pin.vt == VT
            and digest(session) == value['console_session_sha256'], 'HOST_CONSOLE_SESSION_CHANGED')
    FileIdentity(**value['terminal'])
    store = value['store']
    fields(store, ('directory_identity', 'generation', 'format', 'mode'))
    FileIdentity(**store['directory_identity'])
    require(uint(store['generation'], 1) and uint(store['format'], 1, 1) and store['mode'] == 'NEW_ONLY',
            'HOST_STORE_GENERATION_CHANGED')
    limits = value['limits']
    fields(limits, ('task', 'owner_provider', 'global'))
    for limit in limits.values():
        fields(limit, ('money_nano', 'risk_units'))
        require(all(uint(number, 1) for number in limit.values()), 'HOST_GOVERNOR_POLICY_CHANGED')


def check_activation(value, enrollment, boot, now):
    fields(value, ('schema', 'enrollment_sha256', 'boot', 'issued_ns', 'expires_ns',
                   'qualification_grant_sha256', 'credential', 'mode'))
    require(value['schema'] == 'aioa.direct-chat.activation.v1'
            and value['mode'] == 'OWNER_SCOPED_ONE_LAUNCH'
            and value['enrollment_sha256'] == digest(enrollment) and value['boot'] == boot
            and uint(value['issued_ns']) and uint(value['expires_ns'], 1)
            and value['issued_ns'] <= now < value['expires_ns'] <= value['issued_ns'] + 300 * SEC
            and nonzero_hash(value['qualification_grant_sha256']), 'HOST_ACTIVATION_HELD')
    from .linux import FileIdentity

    credential = value['credential']
    fields(credential, ('identity', 'size', 'verity_sha256'))
    FileIdentity(**credential['identity'])
    require(uint(credential['size'], 1, 4096) and nonzero_hash(credential['verity_sha256']),
            'HOST_CREDENTIAL_SEAL_REQUIRED')


def check_qualification(body, enrollment, activation):
    fields(body, ('schema', 'enrollment_sha256', 'activation_sha256', 'checks'))
    require(body['schema'] == 'aioa.direct-chat.host-qualification.v1'
            and body['enrollment_sha256'] == digest(enrollment)
            and body['activation_sha256'] == digest(activation), 'HOST_EXTERNAL_QUALIFICATION_REQUIRED')
    fields(body['checks'], QUALIFICATION)
    for name, result in body['checks'].items():
        fields(result, ('state', 'receipt_sha256'))
        require(result == {'state': 'OS_PATH_PASS', 'receipt_sha256': enrollment[name]},
                'HOST_EXTERNAL_QUALIFICATION_REQUIRED')


def store_bindings(enrollment):
    store = enrollment['store']
    return {'store_mode': store['mode'], 'generation': store['generation'], 'format': store['format'],
            'deployment': enrollment['deployment'], 'scope': enrollment['scope']}


def build_launch(enrollment, activation, generation, supervisor_pid, pins, socket_ids, controls, store_ids,
                 guardian_readiness_sha256):
    channels, stores = {}, {}
    owner = enrollment['roles']['core']['uid']
    for role, peers in PEERS.items():
        layout = FD_LAYOUT[role]
        channels[role] = [{
            'local_role': role, 'peer_role': peer, 'socket_fd': layout[peer + '_socket'],
            'socket_identity': socket_ids[role][peer], 'local_process': asdict(pins[role]),
            'local_pidfd': layout['local_pidfd'], 'peer_process': asdict(pins[peer]),
            'peer_pidfd': layout[peer + '_pidfd'], 'expires_ns': activation['expires_ns'],
        } for peer in peers]
        if role != 'console':
            stores[role] = {'bindings': store_bindings(enrollment), 'metadata': {
                name: {'fd': layout[name], 'identity': store_ids[name], 'owner_uid': owner} for name in STORE_NAMES}}
    return {
        'schema': 'aioa.direct-chat.launch.v2', 'enrollment_sha256': digest(enrollment),
        'activation_sha256': digest(activation), 'boot': activation['boot'], 'expires_ns': activation['expires_ns'],
        'guardian_readiness_sha256': guardian_readiness_sha256,
        'generation': generation, 'supervisor_pid': supervisor_pid, 'controls': controls, 'channels': channels,
        'processes': {role: asdict(pin) for role, pin in pins.items()},
        'instances': {role: pin.instance_sha256 for role, pin in pins.items()},
        'stores': stores, 'console': {'fd': FD_LAYOUT['console']['vt'], 'identity': enrollment['terminal']},
        'credential': {'fd': FD_LAYOUT['core']['credential'], **activation['credential']}, 'question': VIEW,
    }


def check_launch(launch, enrollment, activation, boot, now):
    from .linux import FileIdentity
    from .supervisor import _process_pin

    fields(launch, ('schema', 'enrollment_sha256', 'activation_sha256', 'boot', 'expires_ns',
                    'generation', 'supervisor_pid', 'controls', 'channels', 'processes', 'instances', 'stores',
                    'console', 'credential', 'question', 'guardian_readiness_sha256'))
    require(uint(launch['generation'], 1) and uint(launch['supervisor_pid'], 2, (1 << 31) - 1)
            and nonzero_hash(launch['guardian_readiness_sha256'])
            and boot == activation['boot'] and now < activation['expires_ns'], 'HOST_LAUNCH_REVOKED')
    for key in ('processes', 'channels', 'controls', 'instances'):
        fields(launch[key], ROLES)
    fields(launch['stores'], ('core', 'broker'))
    pins = {}
    for role, process in launch['processes'].items():
        pin = _process_pin(process)
        expected = enrollment['roles'][role]
        require((pin.peer.uid, pin.peer.gid, pin.security_label) == (expected['uid'], expected['gid'], expected['label'])
                and pin.boot == boot and pin.launch_generation == launch['generation']
                and pin.cgroup == UNIT_CGROUP and pin.executable_sha256 == enrollment['python_sha256'],
                'HOST_LAUNCH_PROCESS_CHANGED')
        pins[role] = pin
    require(len({launch['supervisor_pid'], *(pin.peer.pid for pin in pins.values())}) == 4
            and len({(pin.executable, pin.namespaces) for pin in pins.values()}) == 1,
            'HOST_LAUNCH_PROCESS_CHANGED')
    socket_ids = {}
    for role, peers in PEERS.items():
        rows = launch['channels'][role]
        require(type(rows) is list and len(rows) == len(peers), 'HOST_LAUNCH_CHANNEL_CHANGED')
        socket_ids[role] = {peer: row['socket_identity'] for peer, row in zip(peers, rows, strict=True)}
        FileIdentity(**launch['controls'][role])
    all_sockets = [FileIdentity(**row) for members in socket_ids.values() for row in members.values()]
    all_sockets.extend(FileIdentity(**row) for row in launch['controls'].values())
    require(len(set(all_sockets)) == len(all_sockets), 'HOST_LAUNCH_CHANNEL_CHANGED')
    metadata = launch['stores']['core']['metadata']
    fields(metadata, STORE_NAMES)
    store_ids = {name: item['identity'] for name, item in metadata.items()}
    require(store_ids['directory'] == enrollment['store']['directory_identity']
            and len({FileIdentity(**row) for row in store_ids.values()}) == 3, 'HOST_STORE_IDENTITY_CHANGED')
    expected = build_launch(enrollment, activation, launch['generation'], launch['supervisor_pid'], pins,
                            socket_ids, launch['controls'], store_ids, launch['guardian_readiness_sha256'])
    require(canonical_bytes(launch) == canonical_bytes(expected), 'HOST_LAUNCH_RECORD_CHANGED')
