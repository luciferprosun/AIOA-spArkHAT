"""The supervisor contract is exercised without sockets, children or host paths."""

from types import SimpleNamespace
from unittest.mock import Mock
from pathlib import Path
import runpy

import pytest

from runtime.host_authority_platform import PlatformHeld


def test_bootstrap_publishes_only_after_one_preparation_and_starts_after_all_ready():
    from runtime.host_authority_platform.launch_contract import Barrier, ROLES

    barrier = Barrier()
    for role in ROLES:
        barrier.hello(role)
    with pytest.raises(PlatformHeld):
        barrier.publish()
    barrier.prepared('core')
    with pytest.raises(PlatformHeld):
        barrier.prepared('core')
    barrier.publish()
    for role in ('broker', 'console'):
        barrier.ready(role)
    with pytest.raises(PlatformHeld):
        barrier.start()
    barrier.ready('core')
    barrier.start()
    barrier.stop()
    with pytest.raises(PlatformHeld):
        barrier.start()


def test_role_descriptor_table_rejects_extras_and_cross_role_secrets():
    from runtime.host_authority_platform.launch_contract import FD_LAYOUT, check_fd_numbers

    for role, fds in FD_LAYOUT.items():
        check_fd_numbers(role, {0, 1, 2, 3, 4, *fds.values()})
        with pytest.raises(PlatformHeld):
            check_fd_numbers(role, {0, 1, 2, 3, 4, 99, *fds.values()})
    assert 'credential' in FD_LAYOUT['core']
    assert all('credential' not in FD_LAYOUT[role] for role in ('broker', 'console'))


def test_canonical_bootstrap_rejects_unknown_frame_fields_and_duplicates():
    from runtime.host_authority_platform.launch_contract import control_frame, decode_control

    raw = control_frame('hello', {'role': 'core'})
    assert decode_control(raw) == ('hello', {'role': 'core'})
    for invalid in (raw[:-1] + b',"unknown":true}', raw.replace(b'"role":', b'"role":"core","role":')):
        with pytest.raises(PlatformHeld):
            decode_control(invalid)


def test_root_owned_json_alone_cannot_publish_authentication(monkeypatch):
    from runtime.host_authority_platform import direct, supervisor

    endpoint = object.__new__(supervisor._SupervisorEndpoint)
    endpoint._launch = {'schema': 'aioa.direct-chat.launch.v2', 'boot': 'test'}
    endpoint._enrollment = {}
    endpoint._control = Mock()
    endpoint._control.request.return_value = {'result_sha256': None}
    monkeypatch.setattr(supervisor, '_root_json', lambda *_args, **_kwargs: {'claimed': 'fresh_auth_self'})
    verified = Mock()
    monkeypatch.setattr(direct, '_check_authentication', verified)
    with pytest.raises(PlatformHeld):
        endpoint._authentication(SimpleNamespace(sha256='1' * 64, expires_ns=100))
    verified.assert_not_called()


def test_offline_package_verifies_exact_entries_and_deterministic_archive(tmp_path):
    package = runpy.run_path('deploy/host_authority/package.py')
    source = tmp_path / 'fixture-source'
    source.mkdir()
    declared = ('runtime/example.py', 'web/index.html',
                'deploy/host_authority/direct-chat-supervisor.py.in',
                'deploy/host_authority/direct-chat-role.py.in',
                'deploy/host_authority/direct-chat-auth-verifier.py.in')
    sums = []
    for name in declared:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = ('fixture ' + name).encode()
        path.write_bytes(raw)
        sums.append(f'{package["sha"](raw)}  {name}\n')
    inventory, patch, index = (tmp_path / name for name in ('sums', 'patch', 'index'))
    inventory.write_text(''.join(sums))
    for item in (patch, index):
        item.write_bytes(b'fixture custody bytes')
    root = tmp_path / 'package'
    result = package['assemble'](source, inventory, patch, index, root, 'a' * 40, 'b' * 40)
    assert result['activation'] == 'HELD' and 'image/web/index.html' in result['entries']
    first, second = tmp_path / 'first.tar.gz', tmp_path / 'second.tar.gz'
    package['archive'](root, first)
    package['archive'](root, second)
    assert first.read_bytes() == second.read_bytes()
    package['verify_archive'](root, first)
    (root / 'image' / 'runtime' / 'example.py').write_bytes(b'tampered')
    with pytest.raises(ValueError, match='package inventory mismatch'):
        package['verify'](root)


def test_template_source_compiles_and_null_qualification_denies():
    import json

    from runtime.host_authority_platform.launch_contract import check_enrollment

    directory = Path('deploy/host_authority')
    for name in ('direct-chat-supervisor', 'direct-chat-role', 'direct-chat-auth-verifier'):
        path = directory / (name + '.py.in')
        compile(path.read_bytes(), str(path), 'exec')
    data = json.loads((directory / 'enrollment.json.in').read_bytes())
    with pytest.raises(PlatformHeld, match='HOST_PROTECTED_ENROLLMENT_REQUIRED'):
        check_enrollment(data)
