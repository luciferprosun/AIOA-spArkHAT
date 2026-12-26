"""Linux selection of private endpoints and independently managed host material."""

from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import time

from . import PlatformHeld
from .launch_contract import ETC as _ETC, IMAGE as _IMAGE, QUALIFICATION as _QUALIFICATION, RUN as _RUN
from .linux import FileIdentity, PeerCredentials, ProcessPin, boot_id, boottime_ns, inherited_fd
from .transport import InheritedChannel, open_candidate_channel
from .wire import canonical_bytes, digest, fields, hex_id, reject_number, require, uint, unique_object


_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def _root_directory(path):
    fd = os.open('/', _FLAGS | os.O_DIRECTORY)
    try:
        for component in path.parts[1:]:
            info = os.fstat(fd)
            require(info.st_uid == 0 and not info.st_mode & 0o022, 'HOST_ROOT_DIRECTORY_CHANGED')
            child = os.open(component, _FLAGS | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(info.st_uid == 0 and not info.st_mode & 0o022, 'HOST_ROOT_DIRECTORY_CHANGED')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _root_bytes(path, limit, *, allow_empty=False):
    fd = _root_directory(path.parent)
    try:
        child = os.open(path.name, _FLAGS, dir_fd=fd)
        with os.fdopen(child, 'rb') as stream:
            info = os.fstat(child)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                    and not info.st_mode & 0o022 and int(not allow_empty) <= info.st_size <= limit,
                    'HOST_MATERIAL_UNPROTECTED')
            raw = stream.read(limit + 1)
            require(len(raw) == info.st_size and _stamp(os.fstat(child)) == _stamp(info)
                    and _stamp(os.stat(path.name, dir_fd=fd, follow_symlinks=False)) == _stamp(info),
                    'HOST_MATERIAL_CHANGED')
            return raw
    finally:
        os.close(fd)


def _root_json(path, limit=1_048_576):
    raw = _root_bytes(path, limit)
    result = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object, parse_constant=reject_number,
                        parse_float=reject_number)
    require(type(result) is dict and canonical_bytes(result) == raw, 'HOST_MATERIAL_ENCODING_CHANGED')
    return result


def _process_pin(data):
    return ProcessPin(**{**data, 'peer': PeerCredentials(**data['peer']),
                         'namespaces': tuple(FileIdentity(**item) for item in data['namespaces']),
                         'executable': FileIdentity(**data['executable'])})


def _inherited_channel(data):
    return InheritedChannel(**{**data, 'local_process': _process_pin(data['local_process']),
                               'peer_process': _process_pin(data['peer_process']),
                               'socket_identity': FileIdentity(**data['socket_identity'])})


def _check_source_image(enrollment):
    snapshot = _root_json(_ETC / 'source-snapshot.json')
    fields(snapshot, ('source_head', 'source_tree', 'source_sha256', 'full_patch_sha256', 'index_sha256'))
    require(digest(snapshot) == enrollment['snapshot_sha256']
            and all(snapshot[name] == enrollment[name] for name in (
                'source_head', 'source_tree', 'source_sha256', 'full_patch_sha256', 'index_sha256')),
            'HOST_SNAPSHOT_CHANGED')
    require(hex_id(snapshot['source_head'], 40) and hex_id(snapshot['source_tree'], 40)
            and os.statvfs(_IMAGE).f_flag & os.ST_RDONLY and not (_IMAGE / '.git').exists(),
            'HOST_IMMUTABLE_IMAGE_REQUIRED')
    for name, binding, limit in (('source.patch', 'full_patch_sha256', 16_777_216),
                                 ('source.index', 'index_sha256', 4_194_304),
                                 ('source-files.json', 'source_sha256', 1_048_576)):
        require(hashlib.sha256(_root_bytes(_ETC / name, limit)).hexdigest() == snapshot[binding],
                'HOST_SNAPSHOT_CHANGED')
    require(hashlib.sha256(_root_bytes(Path('/etc/ssl/certs/ca-certificates.crt'), 2_097_152)).hexdigest()
            == enrollment['tls_ca_sha256'], 'HOST_TLS_TRUST_CHANGED')


class _SupervisorEndpoint:
    """Root-provisioned identities. Open only by the fixed Linux bootstrap."""

    @classmethod
    def _open(cls, role):
        from .bootstrap import take_role_control
        from .image_manifest import python_inventory
        from .launch_contract import check_activation, check_enrollment, check_launch

        opened = []
        control = None
        try:
            enrollment = _root_json(_ETC / 'enrollment.json')
            activation = _root_json(_ETC / 'activation.json')
            launch = _root_json(_RUN / 'launch.json')
            boot, now = boot_id(), boottime_ns()
            check_enrollment(enrollment)
            check_activation(activation, enrollment, boot, now)
            check_launch(launch, enrollment, activation, boot, now)
            control = take_role_control(role)
            require(control.launch_sha256 == digest(launch), 'HOST_LAUNCH_REVOKED')
            # Disallow a subordinate user namespace manufacturing UID 0 file owners.
            require(Path('/proc/self/uid_map').read_text().split() == ['0', '0', '4294967295'],
                    'HOST_INITIAL_USER_NAMESPACE_REQUIRED')
            python_inventory(enrollment)
            channels = {}
            originals = set()
            for record in launch['channels'][role]:
                spec = _inherited_channel(record)
                require(spec.local_role == role and spec.peer_role not in channels
                        and spec.local_process.boot == launch['boot']
                        and spec.expires_ns == launch['expires_ns']
                        and launch['instances'][role] == spec.local_process.instance_sha256
                        and launch['instances'][spec.peer_role] == spec.peer_process.instance_sha256,
                        'HOST_SUPERVISOR_DESCRIPTOR_CHANGED')
                channel = open_candidate_channel(spec, observer=control)
                channels[spec.peer_role] = channel
                opened.append(channel)
                originals.update((spec.socket_fd, spec.local_pidfd, spec.peer_pidfd))
            for fd in originals:
                os.close(fd)
            require(set(channels) == {'core': {'broker'}, 'console': {'broker'}, 'broker': {'core', 'console'}}[role],
                    'HOST_SUPERVISOR_CHANNELS_REQUIRED')
            if role == 'broker':
                require(channels['core'].peer_pin.peer.uid != channels['console'].peer_pin.peer.uid,
                        'HOST_ROLE_IDENTITIES_MUST_DIFFER')
            endpoint = cls.__new__(cls)
            endpoint._role, endpoint._enrollment, endpoint._launch, endpoint._channels = role, enrollment, launch, channels
            endpoint._control = control
            endpoint._enrollment_digest, endpoint._launch_digest = digest(enrollment), digest(launch)
            for channel in opened:
                channel._supervisor = endpoint
            endpoint._require_current(launch['expires_ns'])
            return endpoint
        except (ValueError, KeyError, TypeError, OSError, RecursionError):
            for channel in opened:
                channel.stop()
            if control is not None:
                control.close()
            raise PlatformHeld('HOST_AUTHORITY_BLOCKED_AUTH') from None

    def _owns_channel(self, channel):
        return any(item is channel for item in self._channels.values())

    def _require_current(self, deadline_ns):
        require(self._enrollment_digest == digest(_root_json(_ETC / 'enrollment.json'))
                and self._launch_digest == digest(_root_json(_RUN / 'launch.json'))
                and _root_json(_RUN / 'active.json') == {'launch_sha256': self._launch_digest}
                and self._launch['boot'] == boot_id(), 'HOST_LAUNCH_REVOKED')
        for channel in self._channels.values():
            channel.assert_current(deadline_ns)
        require(boottime_ns() < deadline_ns, 'HOST_LAUNCH_REVOKED')

    def _catalog(self):
        value = _root_json(_ETC / 'catalog.json')
        from critical_loop.review import canonical_sha256

        require(canonical_sha256(value) == self._enrollment['catalog_sha256'], 'HOST_CATALOG_CHANGED')
        return value

    def _review(self):
        from .direct import DirectReviewMaterials

        record = _root_json(_RUN / 'review.json')
        fields(record, ('plan', 'materials', 'trace_sha256', 'core_session', 'expires_ns', 'readback_history'))
        require(hex_id(record['trace_sha256']) and hex_id(record['core_session'])
                and uint(record['expires_ns'], 1) and boottime_ns() < record['expires_ns']
                <= self._launch['expires_ns'], 'HOST_READINESS_EXPIRED')
        if self._launch.get('schema') == 'aioa.direct-chat.launch.v2':
            observed = {name: record[name] for name in ('core_session', 'readback_history')}
            require(digest(observed) == self._launch['guardian_readiness_sha256'], 'HOST_CORE_READINESS_CHANGED')
        material = DirectReviewMaterials.from_record(record['materials'])
        require(material.catalog_sha256 == self._enrollment['catalog_sha256'], 'HOST_CATALOG_CHANGED')
        evidence = {'effective-workspace.json': material.effective_workspace_sha256,
                    'token-meter.json': material.token_meter_sha256,
                    'settlement-contract.json': material.settlement_contract_sha256,
                    'billing-evidence.json': material.billing.budget_evidence_sha256,
                    'owner-readiness.json': material.billing.owner_evidence_sha256}
        for name, expected in _evidence_facts(material).items():
            proof = _root_json(_RUN / name, 65536)
            fields(proof, ('observed', 'independent_evidence_sha256'))
            require(digest(proof) == evidence[name] and canonical_bytes(proof['observed']) == canonical_bytes(expected)
                    and hex_id(proof['independent_evidence_sha256'])
                    and proof['independent_evidence_sha256'] != '0' * 64, 'HOST_READINESS_EVIDENCE_CHANGED')
        return record, material

    def _authentication(self, offer):
        from .direct import _check_authentication

        enrollment = {**self._enrollment, 'boot': self._launch['boot']}
        if self._launch.get('schema') == 'aioa.direct-chat.launch.v2':
            from .authentication import auth_binding

            reply = self._control.request('auth', {'offer_sha256': offer.sha256}, offer.expires_ns)
            fields(reply, ('result_sha256',))
            require(hex_id(reply['result_sha256']), 'HOST_AUTHENTICATION_NOT_PUBLISHED')
            result = _root_json(_RUN / 'auth-result.json', limit=8192)
            require(digest(result) == reply['result_sha256'], 'HOST_AUTHENTICATION_PUBLICATION_CHANGED')
            enrollment['host_binding'] = auth_binding(self._launch, self._enrollment)
        else:
            # Retained internal transaction fixtures exercise the predecessor
            # readback format. The fixed host entry admits only the v2 launch.
            result = _root_json(_RUN / 'auth-result.json', limit=4096)
        _check_authentication(result, offer, enrollment)
        return result

    def _wait_review(self):
        deadline = self._launch['expires_ns']
        while True:
            self._require_current(deadline)
            try:
                return self._review()
            except FileNotFoundError as error:
                if error.filename and Path(error.filename).name != 'review.json':
                    raise
                time.sleep(.05)

    def _wait_for_revoke(self):
        deadline = self._launch['expires_ns']
        while True:
            self._require_current(deadline)
            time.sleep(.05)

    def _serve_broker(self):
        from critical_loop.review import canonical_json, canonical_sha256

        from .core import request_readback
        from .review import ReviewPlan, ReviewWindow, decode_offer
        from .wire import decode_packet

        require(self._role == 'broker', 'HOST_BROKER_ROLE_REQUIRED')
        core, console = self._channels['core'], self._channels['console']
        try:
            record, material = self._wait_review()
            deadline = record['expires_ns']
            self._require_current(deadline)
            plan = record['plan']
            plan_sha = canonical_sha256(plan)
            readback = request_readback(core, run_id=plan['run_id'], plan_sha256=plan_sha,
                                        core_session=record['core_session'], deadline_ns=deadline)
            observation = readback['observation']
            history = record['readback_history']
            store = self._store_digest()
            enrollment = _decision_enrollment(self, record, material, observation, store)
            _, quote, _ = material.quote(plan, self._catalog(), history)
            require(observation['scope'] == 'LIVE' and not observation['held_history'] and not observation['kill']
                    and observation['trace_sha256'] == record['trace_sha256'] and not history['reservations']
                    and history.get('direct_chat_v1') is None and history['version'] == observation['state_version']
                    and quote.epoch == observation['epoch'] and observation['reservations_sha256'] == digest({}),
                    'DIRECT_CHAT_BROKER_READBACK_HELD')
            review = ReviewPlan(
                canonical_json(plan), plan_sha, enrollment['source_head'], enrollment['source_tree'],
                tuple(enrollment['scope']), enrollment['deployment'], enrollment['revision'], enrollment['source_sha256'],
                material.sha256, enrollment['policy_sha256'], material.catalog_sha256, quote.digest,
                digest(readback), quote.reserved_nano_usd,
                canonical_bytes(_display_details(enrollment, material, quote)).decode('ascii'),
            )
            window = ReviewWindow.for_channels(review, console, core, deadline)
            offer = decode_offer(window.packet)
            _, payload = decode_packet(window.packet, {'offer'})
            self._control.request('offer', payload, offer.expires_ns)
            console.send('offer', payload, offer.expires_ns)
            decision = window.read_decision(console)
            require(decision.choice == 'GO', 'DIRECT_CHAT_OWNER_CANCELLED')
            auth = self._authentication(offer)
            require(self._review() == (record, material) and self._store_digest() == store,
                    'DIRECT_CHAT_BROKER_READBACK_CHANGED')
            self._require_current(offer.expires_ns)
            core.send('handoff', {'offer': payload, 'authentication_sha256': digest(auth), 'store_sha256': store},
                      offer.expires_ns)
            kind, receipt = core.receive(offer.expires_ns)
            fields(receipt, ('id', 'state', 'effect_authority', 'authorization_sha256'))
            require(kind == 'handoff-receipt' and receipt['id'] == plan['run_id'] and receipt['state'] == 'CONSUMED'
                    and receipt['effect_authority'] is False and hex_id(receipt['authorization_sha256']),
                    'DIRECT_CHAT_HANDOFF_ACK_HELD')
            # Keep all peer lifetimes current until this one worker becomes terminal.
            poll = select.poll()
            poll.register(core._socket.fileno(), select.POLLIN | select.POLLRDHUP)
            while True:
                self._require_current(offer.expires_ns)
                if poll.poll(50):
                    kind, terminal = core.receive(offer.expires_ns)
                    require(kind == 'handoff-receipt' and terminal == {**receipt, 'state': 'TERMINAL'},
                            'DIRECT_CHAT_TERMINAL_ACK_HELD')
                    # Preserve the protected frontend's bounded readback window.
                    self._wait_for_revoke()
        finally:
            self.close()

    def _serve_console(self):
        from .authentication import display_hash
        from .console import SessionPin, open_candidate_console
        from .review import encode_decision
        from .wire import decode_packet

        require(self._role == 'console', 'HOST_CONSOLE_ROLE_REQUIRED')
        channel = self._channels['broker']
        terminal = self._launch['console']
        session = self._enrollment['session']
        require(channel.local_pin.peer.uid == self._enrollment['roles']['console']['uid']
                and digest(session) == self._enrollment['console_session_sha256'], 'HOST_CONSOLE_OWNER_CHANGED')
        pin = SessionPin(**{**session, 'metadata_identity': FileIdentity(**session['metadata_identity'])})
        console = open_candidate_console(channel, terminal['fd'], FileIdentity(**terminal['identity']), pin)
        try:
            console.present(self._launch['expires_ns'])
            intent = console.collect()
            offer = console._offer
            if intent.choice == 'GO':
                self._require_current(offer.expires_ns)
                self._control.request('go', {'offer_sha256': offer.sha256, 'display_sha256': display_hash(offer),
                                             'go_ns': intent.policykit.go_boottime_ns}, offer.expires_ns)
                while True:
                    self._require_current(offer.expires_ns)
                    reply = self._control.request('auth', {'offer_sha256': offer.sha256}, offer.expires_ns)
                    fields(reply, ('result_sha256',))
                    if reply['result_sha256'] is not None:
                        require(self._authentication(offer)['go_ns'] == intent.policykit.go_boottime_ns,
                                'DIRECT_CHAT_FRESH_AUTH_REQUIRED')
                        break
                    time.sleep(.05)
            _, body = decode_packet(encode_decision(offer, intent.choice), {'decision'})
            channel.send('decision', body, offer.expires_ns)
            if intent.choice == 'GO':
                channel.receive(self._launch['expires_ns'])
        finally:
            console.stop()

    def _store_digest(self):
        """The supervisor supplies metadata-only O_PATH fds for the original store."""
        store = self._launch['stores'][self._role]
        fields(store, ('bindings', 'metadata'))
        bindings = store['bindings']
        fields(bindings, ('store_mode', 'generation', 'deployment', 'scope', 'format'))
        require(bindings['store_mode'] == 'NEW_ONLY' and uint(bindings['generation'], 1)
                and bindings['deployment'] == self._enrollment['deployment']
                and bindings['scope'] == self._enrollment['scope'] and uint(bindings['format'], 1),
                'HOST_STORE_GENERATION_CHANGED')
        identities = {}
        import fcntl

        fields(store['metadata'], ('directory', 'records', 'provisioning'))
        for name, metadata in store['metadata'].items():
            fields(metadata, ('fd', 'identity', 'owner_uid'))
            info = inherited_fd(metadata['fd'])
            require(fcntl.fcntl(metadata['fd'], fcntl.F_GETFL) & os.O_PATH
                    and (stat.S_ISDIR(info.st_mode) if name == 'directory' else stat.S_ISREG(info.st_mode))
                    and info.st_uid == metadata['owner_uid'] and not info.st_mode & 0o022
                    and asdict(FileIdentity.from_stat(info)) == metadata['identity'], 'HOST_STORE_IDENTITY_CHANGED')
            identities[name] = metadata['identity']
        require(len({item['fd'] for item in store['metadata'].values()}) == 3, 'HOST_STORE_IDENTITY_CHANGED')
        return digest(['direct-chat-store-v1', bindings, identities])

    def close(self):
        for channel in self._channels.values():
            channel.stop()
        control = getattr(self, '_control', None)
        if control is not None:
            control.close()


@contextmanager
def _compose_direct_chat_guardian(core, policy, gate):
    """Select the Governor for _serve_protected_question from one admitted Core."""
    from runtime.core_admission import Capability, CoreAdmission
    from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionRunner
    from runtime.mission.governor import CoreDualGovernor, GovernorPolicy
    from runtime.mission.warrant import CoreWarrantLedger
    from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner

    from .review import MODEL

    require(type(core) is CoreAdmission and type(policy) is GovernorPolicy
            and type(gate) is NativeStopCasGate and not gate._closed
            and getattr(core, 'execution_gate', gate) is gate
            and (policy.failure_threshold, policy.cooldown_seconds,
                 policy.recovery_successes, policy.max_clock_step_seconds) == (3, 30, 2, 120),
            'DIRECT_CHAT_PROTECTED_COMPOSITION_REQUIRED')
    manager = core.local_operator(Capability.MANAGE)
    deployment = core.require_deployment_store(manager)
    require((deployment.scope, deployment.deployment) == (policy.scope, policy.deployment_id),
            'DIRECT_CHAT_GUARDIAN_STORE_CHANGED')
    for purpose in (Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL, Capability.COMMIT):
        principal = core.local_operator(purpose)
        core.require(principal, purpose, scope=policy.scope)
    require(MODEL in principal.model_binding_ids and 'research' in principal.hat_ids,
            'DIRECT_CHAT_PROTECTED_COMPOSITION_REQUIRED')
    with gate.hold():
        factory = LocalCoreRecordFactory.for_deployment(core, manager)
        runner = TransactionRunner(core, factory)
        try:
            bind_transaction_runner(runner, gate)
            governor = CoreDualGovernor(core, runner, policy)
            ledger = CoreWarrantLedger(core, runner, policy.scope)
            factory.bind_guardian(runner, governor, ledger, route=None)
        except BaseException:
            runner.close()
            raise
    try:
        yield governor
    finally:
        runner.close()


class _CoreHostBinding:
    """Attach to the selected Guardian runner and the existing owner Question Core."""

    def __init__(self, endpoint, governor):
        from runtime.mission.governor import CoreDualGovernor

        require(type(endpoint) is _SupervisorEndpoint and endpoint._role == 'core'
                and type(governor) is CoreDualGovernor, 'DIRECT_CHAT_PROTECTED_COMPOSITION_REQUIRED')
        self.endpoint, self.governor = endpoint, governor
        self.core, self.scope = governor.core, governor.policy.scope
        self._runner = governor.runner
        self._guardian_binding = self._ledger = self._gate = None
        self.question = None
        self._selected_adapter = None
        self._execution = None
        self._selected_review = None
        self._check_store()
        self.catalog = endpoint._catalog()

    def _check_store(self):
        from runtime.core_admission import Capability, DeploymentStoreMode
        from runtime.memory_patch.persistence._guardian_store import GuardianSQLite
        from runtime.memory_patch.persistence._guardian_writes import GuardianBinding
        from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionRunner
        from runtime.mission.warrant import CoreWarrantLedger
        from runtime.red_hat.native_stop_gate import NativeStopCasGate

        runner = self.governor.runner
        require(type(runner) is TransactionRunner and runner is self._runner and runner.configured
                and runner._admission is self.core and type(runner._factory) is LocalCoreRecordFactory
                and runner._deployment_factory is runner._factory,
                'DIRECT_CHAT_GUARDIAN_STARTUP_REQUIRED')
        factory = runner._factory
        store, binding = factory._guardian_store, factory._guardian_binding
        gate = getattr(runner, 'execution_gate', None)
        require(type(store) is GuardianSQLite and type(binding) is GuardianBinding and binding.route is None
                and binding.managed is False and binding.governor is self.governor
                and type(binding.ledger) is CoreWarrantLedger and binding.factory is factory and binding.store is store
                and type(gate) is NativeStopCasGate and not gate._closed and getattr(self.core, 'execution_gate', None) is gate
                and (self._guardian_binding is None or binding is self._guardian_binding
                     and binding.ledger is self._ledger and gate is self._gate),
                'DIRECT_CHAT_GUARDIAN_STARTUP_REQUIRED')
        with factory.lock:
            binding.check(runner)
            principal = self.core.local_operator(Capability.MANAGE)
            deployment = self.core.require_deployment_store(principal)
            require(not factory.closed and deployment is store.identity and deployment.mode is DeploymentStoreMode.NEW_ONLY
                    and factory.path == store.path == Path(deployment.directory) / deployment.filename
                    and factory._identity == store.file and deployment.scope == self.scope,
                    'DIRECT_CHAT_GUARDIAN_STORE_CHANGED')
            store.check_files(allow_journal=False)
            store.check_schema()
            store_sha256 = self.endpoint._store_digest()
            launch = self.endpoint._launch['stores']['core']
            bindings, metadata = launch['bindings'], launch['metadata']
            enrollment = self.endpoint._enrollment
            require(f'{bindings["generation"]:032x}' == deployment.generation
                    and bindings['format'] == deployment.format_version
                    and bindings['deployment'] == deployment.deployment
                    and tuple(bindings['scope']) == self.scope.binding()
                    and enrollment['governor_policy_sha256'] == self.governor.policy.digest
                    and uint(enrollment['assignment_revision'], 1) and enrollment['assignment_revision'] == principal.assignment_revision,
                    'DIRECT_CHAT_GUARDIAN_STORE_CHANGED')
            identities = {'directory': deployment.directory_identity, 'records': store.file, 'provisioning': store.marker}
            require(all(metadata[name]['identity'] == asdict(FileIdentity(*value))
                        and metadata[name]['owner_uid'] == os.getuid() for name, value in identities.items()),
                    'DIRECT_CHAT_GUARDIAN_STORE_CHANGED')
            self._guardian_binding, self._ledger, self._gate = binding, binding.ledger, gate
            return store_sha256

    def _attach(self, question):
        self.endpoint._require_current(self.endpoint._launch['expires_ns'])
        require(self.question is None and question.core is self.core and question.scope == self.scope
                and question.loop.manager._direct_proposals_only, 'DIRECT_CHAT_PROTECTED_COMPOSITION_REQUIRED')
        self._check_store()
        self.question = question

    def _require_current(self, adapter, deadline_ns):
        require(self._selected_adapter is adapter and self.question is adapter._question
                and self.governor is adapter._governor and self.question._direct_host is self,
                'DIRECT_CHAT_UNBOUND_PROTECTED_INGRESS')
        self.endpoint._require_current(deadline_ns)
        store_sha256 = self._check_store()
        if self._execution is not None:
            execution = self._execution
            record, material = self.endpoint._review()
            require((record, material) == self._selected_review and execution.material == material
                    and execution.admission.store_sha256 == store_sha256
                    and self.endpoint._catalog() == execution.manager.openrouter_catalog()
                    and digest(self.endpoint._authentication(execution.offer)) == execution.admission.decision_sha256,
                    'PROTECTED_CORE_EVIDENCE_CHANGED')

    def _serve_once(self):
        from critical_loop.review import canonical_sha256
        from runtime.core_admission import Capability

        from .core import CoreReadAdapter

        endpoint = self.endpoint
        channel = endpoint._channels['broker']
        try:
            require(self.question is not None and self._selected_adapter is None, 'DIRECT_CHAT_CORE_ALREADY_SELECTED')
            self._selected_review = endpoint._wait_review()
            record, _ = self._selected_review
            plan = record['plan']
            adapter = CoreReadAdapter(self.question, self.governor, self.core.local_operator(Capability.READ),
                                      plan['run_id'], canonical_sha256(plan))
            self._selected_adapter = adapter
            adapter._protected_host = self
            adapter._readback = adapter.serve_read(channel, record['expires_ns'])
            receipt = adapter.accept_handoff()
            execution = self._execution
            seconds = (execution.offer.expires_ns - boottime_ns()) / 1_000_000_000
            self.question.loop.wait(plan['run_id'], max(.001, seconds))
            channel.send('handoff-receipt', {**receipt, 'state': 'TERMINAL'}, execution.offer.expires_ns)
            endpoint._wait_for_revoke()
        finally:
            channel.stop()

    def _read_credential(self, execution):
        require(execution is self._execution and execution._credential_claimed, 'DIRECT_CHAT_CREDENTIAL_HELD')
        spec = self.endpoint._launch['credential']
        fd = spec['fd']
        if self.endpoint._launch.get('schema') == 'aioa.direct-chat.launch.v2':
            from .guardian_startup import check_credential

            check_credential(fd, spec)
        else:
            fields(spec, ('fd', 'identity'))
        info = inherited_fd(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o227
                and 0 < info.st_size <= 4096 and asdict(FileIdentity.from_stat(info)) == spec['identity'],
                'DIRECT_CHAT_CREDENTIAL_IDENTITY_CHANGED')
        raw = os.pread(fd, info.st_size + 1, 0)
        require(len(raw) == info.st_size and _stamp(inherited_fd(fd)) == _stamp(info),
                'DIRECT_CHAT_CREDENTIAL_IDENTITY_CHANGED')
        return raw.removesuffix(b'\n')


def _decision_enrollment(endpoint, record, material, observation, store_sha256):
    static, launch = endpoint._enrollment, endpoint._launch
    result = {key: static[key] for key in (*_QUALIFICATION, 'scope', 'revision', 'deployment',
                                          'source_head', 'source_tree', 'source_sha256', 'full_patch_sha256',
                                          'index_sha256')}
    require(all(hex_id(result[key]) and result[key] != '0' * 64 for key in (
        'source_sha256', 'full_patch_sha256', 'index_sha256'))
        and observation['governor_policy_sha256'] == static['governor_policy_sha256'], 'HOST_SOURCE_BINDING_CHANGED')
    if launch.get('schema') == 'aioa.direct-chat.launch.v2':
        from .authentication import auth_binding

        result['host_binding'] = auth_binding(launch, static)
    return {**result, 'boot': launch['boot'], 'core_instance': launch['instances']['core'],
            'broker_instance': launch['instances']['broker'], 'console_instance': launch['instances']['console'],
            'core_session': record['core_session'], 'trace_sha256': record['trace_sha256'],
            'readiness_sha256': material.sha256, 'store_sha256': store_sha256, 'store_mode': 'NEW_ONLY',
            'governor_policy_sha256': observation['governor_policy_sha256'],
            'assignment_revision': static['assignment_revision'],
            'core_launch_generation': observation['core_launch_generation']}


def _display_details(enrollment, material, quote):
    return {'profile': 'ADVISORY_ONLY', 'cost_currency': 'USD', 'store_sha256': enrollment['store_sha256'],
            'loaded_dependency_sha256': enrollment['loaded_dependency_sha256'], 'boot': enrollment['boot'],
            'full_patch_sha256': enrollment['full_patch_sha256'], 'index_sha256': enrollment['index_sha256'],
            'workspace_sha256': material.effective_workspace_sha256, 'data_region': material.data_region,
            'credential_sha256': material.billing.binding.credential_sha256, 'epoch': quote.epoch,
            'request_nano_usd': quote.reserved_nano_usd, 'budget_nano_usd': material.billing.available_nano_usd,
            'expires_utc': quote.expires_utc, 'budget_expires_utc': material.billing.budget_expires_utc,
            'max_unit_prices_nano': quote.max_price_nano, 'extra_nano_usd': material.billing.extra_nano_usd,
            'tax_bps': material.billing.tax_bps, 'rounding_nano_usd': material.billing.rounding_nano_usd,
            'token_meter_sha256': material.token_meter_sha256,
            'settlement_contract_sha256': material.settlement_contract_sha256}


def _evidence_facts(material):
    from providers.openrouter_catalog import PAID_QUESTION_MODEL, PAID_QUESTION_UPSTREAM
    from providers.paid_openrouter import COMPLETIONS_URL, GENERATION_URL

    billing = material.billing
    return {
        'effective-workspace.json': {
            'workspace_id': material.workspace_id, 'credential_sha256': billing.binding.credential_sha256,
            'model': PAID_QUESTION_MODEL, 'upstream': PAID_QUESTION_UPSTREAM, 'endpoint': COMPLETIONS_URL,
            'region': material.data_region, 'route_sha256': billing.route_sha256, 'byok': False,
            'presets': [], 'plugins': [], 'tools': [], 'fallback': False, 'price_caps_enforced': True,
        },
        'token-meter.json': {
            'model': PAID_QUESTION_MODEL, 'upstream': PAID_QUESTION_UPSTREAM, 'input_bound': 16384,
            'output_bound': 512, 'native_completion_excludes_reasoning': True,
            'completion_tokens_include_reasoning': True, 'max_tokens_caps_visible_plus_reasoning': True,
        },
        'settlement-contract.json': {
            'endpoint': GENERATION_URL, 'same_workspace': material.workspace_id, 'lookup': 'ORIGINAL_GENERATION_ID',
            'total_cost': 'COMPLETE_BILLED_USD', 'native_usage_and_reasoning_available': True,
        },
        'billing-evidence.json': {
            'workspace_id': material.workspace_id, 'currency': 'USD', 'hard_available_nano_usd': billing.available_nano_usd,
            'expires_utc': billing.budget_expires_utc, 'request_nano_usd': billing.request_nano_usd,
            'extra_nano_usd': billing.extra_nano_usd, 'tax_bps': billing.tax_bps, 'rounding_nano_usd': billing.rounding_nano_usd,
        },
        'owner-readiness.json': {
            'plan_sha256': billing.binding.plan_sha256, 'session_sha256': billing.binding.session_sha256,
            'source_sha256': billing.binding.source_sha256, 'proposed_limit_nano_usd': material.owner_limit_nano_usd,
        },
    }
