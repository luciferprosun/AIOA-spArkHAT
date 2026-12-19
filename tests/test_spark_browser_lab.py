"""Offline Browser 03 tests. Neither the process nor the CDP ports launch Chrome."""
from io import BytesIO
import json
import os
from types import SimpleNamespace
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent import agent_preview_worker as worker, chrome_process_read as chrome
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import modular_commander as commander
from runtime.mission.modular_connect import PATH
from runtime.mission.question import QuestionMission


REQUEST = '3' * 32
SAMPLE = 'Synthetic sample 27'
ARGS = {'origin': worker.LAB_ORIGIN, 'sample_text': SAMPLE}


class LabFixture:
    def __init__(self):
        self.commands = []
        self.edit_ack = lambda _, ack: ack
        self.after_command = lambda _: None
        self.closed = False
        self.cleaned = False

    def run(self, source, binding, converse, *, cancel, deadline, fence):
        url, sample, result = worker.START, '', ''

        def exchange(frame):
            nonlocal url, sample, result
            with fence:
                cancel.check(deadline)
                command = json.loads(frame)
                self.commands.append(command)
            operation = command['operation']
            target = command.get('target')
            if target in worker.LAB_DESTINATIONS:
                url, sample, result = worker.LAB_DESTINATIONS[target], '', ''
            elif operation == 'type':
                sample = command['text']
            elif target == 'review':
                result = 'Sample preview: ' + sample
            ack = {'binding': binding, 'command_sha256': canonical_sha256(command)}
            if operation == 'close':
                self.closed = True
                ack['closed'] = True
            else:
                ack.update(url=url, targets=list(worker.LAB_CONTROLS[url]), result=result)
            self.after_command(command)
            ack = self.edit_ack(command, ack)
            return json.dumps(ack).encode() if ack is not None else b''

        try:
            converse(exchange)
        finally:
            self.cleaned = True


@pytest.fixture
def hub(tmp_path, monkeypatch):
    def deny(*args, **kwargs):
        pytest.fail('Simulated test attempted to launch a process')

    monkeypatch.setattr(chrome, '_launch_process', deny)
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
    operator.chmod(0o600)
    question = QuestionMission(tmp_path, modular='LIVE', modular_web_agent=True)
    token = question.create_session()['token']
    registry = question.modular.connect

    def dispatch(choose, fixture, *, id_=REQUEST, args=ARGS, owner_token=token):
        runner = fixture.run if fixture is not None else None
        return question.run_offline_browser_lab(owner_token, id_, args, choose, fixture_runner=runner)

    def saved(id_=REQUEST):
        payload = json.loads(registry._claim_path(id_).read_text())
        return payload.get('receipt', payload)

    try:
        yield question, token, dispatch, saved
    finally:
        assert not question.modular.pending
        question.close()


def action(observation, label, operation='click', **extra):
    reference = next(item['reference'] for item in observation['elements'] if item['label'] == label)
    return {'operation': operation, 'reference': reference,
            'observation_sha256': observation['observation_sha256'], **extra}


def test_discovery_typing_click_and_local_navigation(hub):
    _, _, dispatch, saved = hub
    fixture = LabFixture()
    choices = iter([
        lambda o: action(o, 'Sample label', 'type', text=SAMPLE),
        lambda o: action(o, 'Preview sample'),
        lambda o: action(o, 'Sensor details'),
        lambda o: action(o, 'Browser Lab'),
        lambda o: None,
    ])
    record = dispatch(lambda o: next(choices)(o), fixture)
    receipt, observations = record['receipt'], record['observations']
    start, typed, clicked, details, returned = observations
    assert len({item['elements'][0]['reference'] for item in (start, typed, clicked)}) == 3
    assert len({item['tab'] for item in observations}) == 1
    assert all(item['origin'] == worker.LAB_ORIGIN for item in observations)
    assert [item['label'] for item in start['elements']] == ['Sample label', 'Preview sample', 'Sensor details']
    assert clicked['result'] == 'Sample preview: ' + SAMPLE
    assert details['url'] == worker.DETAILS and returned['url'] == worker.START
    assert start['elements'] != returned['elements']
    assert all(not item['can_authorize_effects'] for item in observations)
    assert 'target' not in start['elements'][0] and 'selector' not in start['elements'][0]
    assert [item['sequence'] for item in fixture.commands] == list(range(6))
    assert receipt['actions'] == 4 and receipt['mode'] == 'OFFLINE_FIXTURE'
    assert receipt['profile_cleanup'] == 'SIMULATED' and not receipt['chromium_launched']
    assert receipt['data_sha256'] == canonical_sha256(observations)
    assert receipt['receipt_sha256'] == canonical_sha256(receipt, exclude_fields=('receipt_sha256',))
    assert SAMPLE not in json.dumps(saved()) and saved() == receipt
    assert fixture.closed and fixture.cleaned


@pytest.mark.parametrize('bad_action,reason', [
    (lambda o: {'operation': 'evaluate', 'script': 'alert(1)'}, 'LAB_COMMAND_DENIED'),
    (lambda o: action(o, 'Sensor details', url='https://example.net'), 'LAB_COMMAND_DENIED'),
    (lambda o: {**action(o, 'Preview sample'), 'reference': '#review'}, 'LAB_STALE_REFERENCE'),
    (lambda o: {**action(o, 'Preview sample'), 'reference': 'f' * 32}, 'LAB_STALE_REFERENCE'),
    (lambda o: action(o, 'Sample label'), 'LAB_TARGET_DENIED'),
    (lambda o: action(o, 'Preview sample', 'type', text=SAMPLE), 'LAB_TARGET_DENIED'),
    (lambda o: action(o, 'Sample label', 'type', text='unapproved'), 'LAB_TEXT_DENIED'),
    (lambda o: action(o, 'Sample label', 'type', text='"><script>'), 'LAB_TEXT_DENIED'),
    (lambda o: action(o, 'Sample label', 'type', text='sk-abcdefghijkl'), 'LAB_TEXT_DENIED'),
    (lambda o: action(o, 'Sample label', 'type', text='x' * 65), 'LAB_TEXT_DENIED'),
])
def test_untrusted_or_out_of_scope_commands_do_not_dispatch(hub, bad_action, reason):
    _, _, dispatch, saved = hub
    fixture = LabFixture()
    with pytest.raises(ExactCallError, match=reason):
        dispatch(bad_action, fixture)
    assert [item['operation'] for item in fixture.commands] == ['inspect']
    assert fixture.cleaned and saved()['state'] == 'UNKNOWN' and not saved()['automatic_retry']


@pytest.mark.parametrize('args,reason', [
    ({**ARGS, 'origin': 'https://example.org'}, 'LAB_SCOPE_DENIED'),
    ({**ARGS, 'url': worker.START}, 'LAB_SCOPE_DENIED'),
    ({**ARGS, 'sample_text': 'sk-abcdefghijkl'}, 'LAB_TEXT_DENIED'),
])
def test_scope_and_text_are_validated_before_the_worker(hub, args, reason):
    _, _, dispatch, _ = hub
    with pytest.raises(ExactCallError, match=reason):
        dispatch(lambda _: None, LabFixture(), args=args)
    with pytest.raises(ExactCallError, match='QUESTION_SESSION_REQUIRED'):
        dispatch(lambda _: None, LabFixture(), owner_token='invalid-token')
    with pytest.raises(ExactCallError, match='LAB_TEXT_DENIED'):
        dispatch(lambda _: None, LabFixture(), args={**ARGS, 'sample_text': hub[1]})


def test_passive_document_route_cannot_select_interaction(hub):
    question, token, _, _ = hub
    body = {'service': 'browser_document', 'id': REQUEST, 'action': 'read',
            'operation': commander.LAB_INTERACTION, 'arguments': ARGS}
    with pytest.raises(ExactCallError, match='CONNECT_INVALID_REQUEST'):
        question.request(token, 'POST', PATH, body)


@pytest.mark.parametrize('fault', ['stale_observation', 'stale_reference', 'stale_after_mutation', 'foreign_reference', 'action_limit'])
def test_freshness_session_scope_and_action_count(hub, fault):
    question, _, dispatch, _ = hub
    fixture = LabFixture()
    first = []

    def choose(o):
        if not first:
            first.append(o)
            return action(o, 'Sensor details' if fault == 'stale_reference' else 'Preview sample')
        if fault == 'stale_observation':
            return action(first[0], 'Preview sample')
        if fault in ('stale_reference', 'stale_after_mutation'):
            return {**action(first[0], 'Preview sample'), 'observation_sha256': o['observation_sha256']}
        if fault == 'foreign_reference':
            return None
        return action(o, 'Preview sample')

    if fault == 'foreign_reference':
        dispatch(choose, fixture, id_='4' * 32, owner_token=question.create_session()['token'])

        def foreign(o):
            return {**action(first[0], 'Preview sample'), 'observation_sha256': o['observation_sha256']}

        choose = foreign
        fixture = LabFixture()

    with pytest.raises(ExactCallError, match='LAB_ACTION_LIMIT' if fault == 'action_limit' else 'LAB_STALE_REFERENCE'):
        dispatch(choose, fixture)
    assert fixture.cleaned
    assert len(fixture.commands) == {'foreign_reference': 1, 'action_limit': 5}.get(fault, 2)


@pytest.mark.parametrize('fault', ['missing_ack', 'foreign_binding', 'old_command', 'foreign_url',
                                   'unknown_target', 'missing_close', 'cleanup', 'stop', 'source', 'receipt'])
def test_failure_withholds_results_and_fences_same_request(hub, monkeypatch, fault):
    question, token, dispatch, saved = hub
    fixture = LabFixture()
    first_ack = []
    code = 'LAB_ACK_UNKNOWN'

    def corrupt(command, ack):
        if command['operation'] == 'inspect':
            first_ack.append(ack)
        if command['operation'] == 'close' and fault == 'missing_close':
            return None
        if command['operation'] != 'click':
            return ack
        if fault == 'missing_ack':
            return None
        if fault == 'foreign_binding':
            return {**ack, 'binding': '0' * 64}
        if fault == 'old_command':
            return first_ack[0]
        if fault == 'foreign_url':
            return {**ack, 'url': 'https://example.org'}
        if fault == 'unknown_target':
            return {**ack, 'targets': ['password']}
        return ack

    fixture.edit_ack = corrupt
    if fault == 'stop':
        def stop(command):
            if command['operation'] == 'click':
                assert question.request(token, 'POST', '/api/mod/stop', {})[1]['state'] == 'STOP_REQUESTED'
        fixture.after_command = stop
        code = 'CANCELLED'
    elif fault == 'source':
        fixture.after_command = lambda _: monkeypatch.setattr(
            commander.public_navigation, '_source', lambda: ('a' * 40, 'b' * 64))
        code = 'CHROME_SOURCE_SEAL_DENIED'
    elif fault == 'receipt':
        original = commander.run_lab_interaction

        def alter(*args, **kwargs):
            result = original(*args, **kwargs)
            result['receipt']['data_sha256'] = '0' * 64
            return result

        monkeypatch.setattr(commander, 'run_lab_interaction', alter)
        code = 'LAB_RECEIPT_DENIED'
    elif fault == 'cleanup':
        def fail_cleanup(*args, **kwargs):
            LabFixture.run(fixture, *args, **kwargs)
            raise chrome.BrowserReadError('LAB_CLEANUP_UNKNOWN')
        fixture.run = fail_cleanup
        code = 'LAB_CLEANUP_UNKNOWN'

    with pytest.raises(ExactCallError, match=code):
        dispatch(lambda o: None if o['sequence'] else action(o, 'Preview sample'), fixture)
    assert fixture.cleaned
    assert saved()['state'] == ('STOPPED' if fault == 'stop' else 'UNKNOWN')
    assert saved()['reason'] == code and not saved()['automatic_retry']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        dispatch(lambda _: None, fixture)
    assert sum(cmd['operation'] == 'click' for cmd in fixture.commands) == 1


def test_receipt_write_failure_keeps_durable_claim(hub, monkeypatch):
    question, _, dispatch, saved = hub
    fixture = LabFixture()

    def fail_write(*args):
        raise OSError('fixture write failure')

    monkeypatch.setattr(question.modular.connect, 'write_atomic', fail_write)
    with pytest.raises(ExactCallError, match='BROWSER_RECEIPT_WRITE_UNKNOWN'):
        dispatch(lambda _: None, fixture)
    assert saved()['state'] == 'CLAIMED' and fixture.closed
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        dispatch(lambda _: None, fixture)


def test_worker_uses_fixed_cdp_commands_and_verified_close(monkeypatch, capsys):
    commands = [
        {'operation': 'inspect'}, {'operation': 'type', 'target': 'sample', 'text': SAMPLE},
        {'operation': 'click', 'target': 'review'}, {'operation': 'click', 'target': 'details'},
        {'operation': 'close'},
    ]
    for sequence, command in enumerate(commands):
        command.update(sequence=sequence, challenge=f'{sequence:064x}')
    stream = BytesIO(b''.join(json.dumps(command).encode() + b'\n' for command in commands))
    monkeypatch.setattr(worker.sys, 'stdin', SimpleNamespace(buffer=stream))

    class CDP:
        def __init__(self):
            self.url = worker.START
            self.sample = self.result = ''
            self.count = 0
            self.calls = []

        def call(self, method, **params):
            self.calls.append((method, params))
            if method == 'Input.insertText':
                self.sample = params['text']
            return {}

        def read(self, expected):
            assert expected == self.url

        def click_at(self, x, y):
            self.calls.append(('click', (x, y)))
            if x == 1:
                self.count += 1
                self.result = 'Sample preview: ' + self.sample
            elif x == 2:
                self.url, self.sample, self.result, self.count = worker.DETAILS, '', '', 0

        def evaluate(self, expression):
            if expression == worker._LAB_DOM:
                return {'url': self.url, 'sample': self.sample, 'result': self.result, 'clicks': self.count,
                        'controls': [{'id': key, 'label': label, 'x': i, 'y': 2} for i, (key, (_, label))
                                     in enumerate(worker.LAB_CONTROLS[self.url].items())]}
            assert 'document.activeElement' in expression and SAMPLE not in expression
            return True

    cdp = CDP()
    worker._lab_actions(cdp, 'b' * 64, SimpleNamespace(wait=lambda timeout: 0))
    assert cdp.calls == [
        ('Page.navigate', {'url': worker.START}), ('click', (0, 2)),
        ('Input.insertText', {'text': SAMPLE}), ('click', (1, 2)),
        ('click', (2, 2)), ('Browser.close', {}),
    ]
    acks = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [ack['command_sha256'] for ack in acks] == [canonical_sha256(cmd) for cmd in commands]
    assert acks[-1]['closed'] and acks[-2]['url'] == worker.DETAILS


def test_worker_rechecks_discovered_target_before_action(monkeypatch, capsys):
    stream = BytesIO(b''.join(json.dumps(command).encode() + b'\n' for command in [
        {'operation': 'inspect', 'sequence': 0, 'challenge': 'a' * 64},
        {'operation': 'click', 'sequence': 1, 'challenge': 'b' * 64, 'target': 'review'},
    ]))
    monkeypatch.setattr(worker.sys, 'stdin', SimpleNamespace(buffer=stream))
    initial = {'url': worker.START, 'result': '', 'controls': [
        {'id': 'review', 'label': 'Preview sample', 'x': 1, 'y': 1},
    ]}
    snapshots = iter([initial, {**initial, 'controls': []}])
    pipe = SimpleNamespace(call=lambda *a, **k: {}, read=lambda _: None,
                           evaluate=lambda _: next(snapshots),
                           click_at=lambda *_: pytest.fail('A hidden target was clicked'))
    with pytest.raises(ValueError, match='LAB_TARGET_DENIED'):
        worker._lab_actions(pipe, 'c' * 64, None)
    assert json.loads(capsys.readouterr().out)['targets'] == ['review']


def test_real_frame_codec_uses_private_pipes_without_process():
    from contextlib import ExitStack, nullcontext

    with ExitStack() as stack:
        stdout, output = chrome._pipe(stack)
        stderr, _ = chrome._pipe(stack)
        command, gate = chrome._pipe(stack)
        output.write(b'{"ack":true}\n')
        cancel = CancellationToken()

        def converse(exchange):
            assert exchange(b'{"operation":"inspect"}\n') == b'{"ack":true}'
            assert os.read(command.fileno(), 1024) == b'{"operation":"inspect"}\n'

        chrome._lab_conversation(SimpleNamespace(stdout=stdout, stderr=stderr), gate,
                                 cancel, time.monotonic() + 1, converse, nullcontext())


def test_discovery_rules_in_fixed_expression_with_simulated_dom():
    import shutil
    import subprocess

    node = shutil.which('node')
    if not node:
        pytest.skip('Node is unavailable for evaluating the fixed discovery expression')
    script = """
    const get = require('node:fs').readFileSync(0, 'utf8');
    const vm = require('node:vm');
    class HTMLInputElement {}
    class HTMLButtonElement {}
    class HTMLAnchorElement {}
    function element(Type, attributes) {
      return Object.assign(new Type(), {
        getBoundingClientRect: () => ({x: 0, y: 0, width: 10, height: 10}),
        checkVisibility: () => true, contains: target => target === hit,
        closest: () => null, matches: () => false, getAttributeNames: () => [],
        hasAttribute: () => false,
      }, attributes);
    }
    const hit = {};
    const sample = element(HTMLInputElement, {
        type: 'text', maxLength: 64, autocomplete: 'off', value: '',
        labels: [{innerText: 'Sample label'}],
    });
    const button = element(HTMLButtonElement, {innerText: 'Preview sample', type: 'button'});
    const link = element(HTMLAnchorElement, {
      innerText: 'Sensor details', href: 'file:///tmp/preview/details.html',
    });
    const nodes = {sample, review: button, details: link};
    const context = {
      HTMLInputElement, HTMLButtonElement, HTMLAnchorElement,
      location: {href: 'file:///tmp/preview/start.html'},
      document: {
        querySelectorAll: selector => nodes[selector.slice(1)] ? [nodes[selector.slice(1)]] : [],
        elementFromPoint: () => hit, getElementById: name => nodes[name],
      },
    };
    const read = () => vm.runInNewContext(get, context).controls.map(item => item.id);
    const results = [read()];
    sample.type = 'password';
    button.type = 'submit';
    link.href = 'https://example.org/';
    results.push(read());
    sample.type = 'text';
    sample.checkVisibility = () => false;
    button.type = 'button';
    button.form = {};
    link.href = 'file:///tmp/preview/details.html';
    link.hasAttribute = name => name === 'download';
    results.push(read());
    console.log(JSON.stringify(results));
    """
    result = subprocess.run([node, '-e', script], input=worker._LAB_DOM, text=True,
                            capture_output=True, check=True, timeout=5)
    assert json.loads(result.stdout) == [['sample', 'review', 'details'], [], []]


def test_real_composition_stays_held_when_namespace_gate_denies(hub, monkeypatch):
    import fcntl

    _, _, dispatch, saved = hub
    calls = []

    def blocked(argv, lifecycle, deadline, max_bytes, pass_fds, *, converse, fence):
        calls.extend(pass_fds)
        assert argv[0] == '/usr/bin/bwrap'
        assert '--unshare-all' in argv and '--no-sandbox' not in argv and '--share-net' not in argv
        assert argv[-2] == '--interact-lab'
        assert '--ro-bind-data' in argv and argv[argv.index('--tmpfs') + 1] == '/tmp'
        assert fcntl.fcntl(pass_fds[0], fcntl.F_GET_SEALS) & fcntl.F_SEAL_WRITE
        assert not lifecycle.proof.get('command_released')
        return 1, b'', b'bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted'

    monkeypatch.setattr(chrome, 'agent_preview_blocker', lambda: None)
    monkeypatch.setattr(chrome, '_run_isolated_chromium', blocked)
    with pytest.raises(ExactCallError, match='CHROME_LOCAL_NET_NAMESPACE_DENIED'):
        dispatch(lambda _: pytest.fail('A held browser supplied an observation'), None)
    assert saved()['state'] == 'HELD' and not saved()['automatic_retry']
    assert len(calls) == 1
    with pytest.raises(OSError):
        os.fstat(calls[0])
