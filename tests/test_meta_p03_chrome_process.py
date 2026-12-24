"""Process/namespace constraints, no website or actual Chrome in unit tests."""
import importlib
import importlib.util
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from runtime.providers.exact import CancellationToken


# Exact bytes retained by the PH10 observer after Chrome exited successfully.
_PH10_INVOCATION = b'fde926873db70d88a4f2127d34a415a99cca2e859e62e5c4abfef048b010d547'
_PH10_DOM = (
    b'<!DOCTYPE html>\n<html><head><meta charset="utf-8">'
    b'<meta http-equiv="Content-Security-Policy" '
    b"content=\"default-src 'none'; form-action 'none'; base-uri 'none'\">"
    b'<title>PH-RAPID local synthetic page</title></head><body><main data-invocation="'
    + _PH10_INVOCATION
    + b'">The synthetic greenhouse sensor reads 27 degrees.</main>\n</body></html>\n'
)
_PH10_TRUSTED_INPUT = _PH10_DOM.replace(b'</main>\n</body>', b'</main></body>')


class ChromeProcessTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('runtime.browser_agent.chrome_process_read'),
                             'networkless Chrome process adapter missing')
        self.api=importlib.import_module('runtime.browser_agent.chrome_process_read')
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)

    def test_public_navigation_never_launches_without_egress_and_domain_authority(self):
        driver=self.api.NetworklessChromeReadDriver()
        with patch.object(self.api.subprocess,'Popen') as launch:
            for url in ['https://docs.example.org','http://127.0.0.1','file:///etc/passwd',
                        'https://169.254.169.254','https://xn--example.com']:
                with self.subTest(url=url),self.assertRaisesRegex(ValueError,'CHROME_LIVE_BLOCKED_CONTAINMENT'):
                    driver.navigate_read(url)
        self.assertEqual(0,launch.call_count)
        self.assertFalse(any(hasattr(driver,n) for n in ('click','type','execute','upload','attach')))

    def test_mission_expected_dom_matches_independent_chrome_serialization(self):
        invocation = _PH10_INVOCATION.decode('ascii')
        source = self.api._mission_document(
            self.api.MISSION_FIXTURE_TITLE, self.api.MISSION_FIXTURE_TEXT, invocation).encode()
        self.assertEqual(_PH10_TRUSTED_INPUT, source)
        self.assertEqual(_PH10_DOM, self.api._expected_mission_dom(invocation))
        self.assertEqual({
            'environment': 'LOCAL_CHROMIUM_TEST',
            'url': 'file:///fixture.html',
            'title': 'PH-RAPID local synthetic page',
            'text': 'The synthetic greenhouse sensor reads 27 degrees.',
            'fixture_sha256': '80b1050d2fc1af65da941b75a721ce644037f26a91da635ad0130f8b93d3b404',
            'dom_sha256': 'd6cb4f5c3b087d3293c1ccb11dc3c4e514cca59e038076b33eb502336f19c256',
            'raw_dom': _PH10_DOM.decode('ascii'),
            'invocation_sha256': invocation,
            'verification': 'EXACT_FIXED_DOM',
        }, self.api._verify_mission_dom(_PH10_DOM, invocation))

    def test_mission_readback_rejects_stale_invocation_and_ambiguous_dom(self):
        invocation = _PH10_INVOCATION.decode('ascii')
        mutations = {
            'old input shape': _PH10_TRUSTED_INPUT,
            'sensor substitution': _PH10_DOM.replace(b'27 degrees', b'28 degrees'),
            'foreign invocation': _PH10_DOM.replace(_PH10_INVOCATION, b'2' * 64),
            'extra content': _PH10_DOM.replace(b'</body>', b'<p>extra</p></body>'),
            'unauthorized attribute': _PH10_DOM.replace(b'<main ', b'<main class="extra" '),
            'changed policy': _PH10_DOM.replace(b"default-src 'none'", b"default-src 'self'"),
            'line ending drift': _PH10_DOM.replace(b'</main>\n</body>', b'</main>\r\n</body>'),
            'extra document': _PH10_DOM + _PH10_DOM,
            'browser error': b'<html><body>Browser error</body></html>',
            'oversize': _PH10_DOM + b' ' * 65536,
            'mutable bytes': bytearray(_PH10_DOM),
            'buffer view': memoryview(_PH10_DOM),
        }
        for label, raw in mutations.items():
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'CHROME_LOCAL_READBACK_UNKNOWN'):
                self.api._verify_mission_dom(raw, invocation)

    def test_mission_readback_denies_malformed_invocation_even_with_matching_dom(self):
        for invocation in ('1' * 63, '1' * 65, 'A' * 64, 'g' * 64):
            raw = _PH10_DOM.replace(_PH10_INVOCATION, invocation.encode('ascii'))
            with self.subTest(invocation=invocation), self.assertRaisesRegex(ValueError, 'CHROME_LOCAL_READBACK_UNKNOWN'):
                self.api._verify_mission_dom(raw, invocation)
        for invocation in (None, _PH10_INVOCATION):
            with (
                self.subTest(invocation_type=type(invocation).__name__),
                self.assertRaisesRegex(ValueError, 'CHROME_LOCAL_READBACK_UNKNOWN'),
            ):
                self.api._verify_mission_dom(_PH10_DOM, invocation)

    def test_mission_preflight_stop_and_expiry_cannot_launch(self):
        cancelled = self.api.ChromiumLifecycle()
        cancelled.cancel()
        cases = ((cancelled, time.monotonic() + 1, 'BROWSER_STOPPED'),
                 (self.api.ChromiumLifecycle(), time.monotonic(), 'BROWSER_TIMEOUT_UNKNOWN'))
        with patch.object(self.api.subprocess, 'Popen') as launch:
            for cancel, deadline, code in cases:
                with self.assertRaisesRegex(ValueError, code):
                    self.api.read_mission_fixture('1' * 64, cancel=cancel, deadline=deadline)
            launch.assert_not_called()

    def test_explicit_launch_gate_rejects_eof_and_non_release_byte(self):
        argv = ['/usr/bin/python3', '-I', '-S', '-B', '-c', self.api._CHROME_ENTRY, '/usr/bin/true']
        for data, expected in ((b'', 125), (b'X', 125), (b'\x01', 0)):
            with self.subTest(data=data):
                result = subprocess.run(argv, input=data, capture_output=True, timeout=3, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_stop_linearizes_before_launcher_authorization(self):
        cancel = self.api.ChromiumLifecycle()
        arrived, proceed = threading.Event(), threading.Event()
        authorize = cancel.authorize_launch
        outcome = []

        def fenced(deadline):
            arrived.set()
            self.assertTrue(proceed.wait(3))
            authorize(deadline)

        def run():
            try:
                self.api.read_mission_fixture('1' * 64, cancel=cancel, deadline=time.monotonic() + 4)
            except Exception as error:
                outcome.append(getattr(error, 'code', str(error)))

        with patch.object(cancel, 'authorize_launch', side_effect=fenced), patch.object(self.api.subprocess, 'Popen') as launch:
            worker = threading.Thread(target=run)
            worker.start()
            try:
                self.assertTrue(arrived.wait(3))
                cancel.cancel()
            finally:
                proceed.set()
                worker.join(4)
            self.assertFalse(worker.is_alive())
            launch.assert_not_called()
        self.assertEqual(outcome, ['BROWSER_STOPPED'])
        self.assertEqual(cancel.cleanup, 'NOT_LAUNCHED')

    def test_launcher_rejects_duplicate_fields_before_pidfd_open(self):
        for data in (b'{"child-pid": 7, "child-pid": 8}', b'{"net-namespace": 5, "net-namespace": 5}'):
            with self.subTest(data=data):
                fd, out = os.pipe()
                with os.fdopen(fd, 'rb') as stream, os.fdopen(out, 'wb') as writer:
                    writer.write(data)
                    writer.close()
                    with self.assertRaisesRegex(self.api.BrowserReadError, 'CHROME_NAMESPACE_IDENTITY_UNKNOWN'):
                        self.api._launcher_info(stream, time.monotonic() + 2, self.api.ChromiumLifecycle())

    def test_procfs_identity_rejects_missing_duplicate_or_malformed_rows(self):
        field = self.api._proc_ids
        self.assertEqual(field(b'Pid:\t89\nNSpid:\t89\t1\n', b'NSpid'), [b'89', b'1'])
        for raw in (b'PPid:\t2\n', b'Pid:\t89\nPid:\t89\n', b'Pid:\n', b'Pid:extra 89\n',
                    b'Pid: 89oops\n', b'Pid: -1\n'):
            with self.subTest(raw=raw), self.assertRaisesRegex(
                    self.api.BrowserReadError, 'CHROME_NAMESPACE_IDENTITY_UNKNOWN'):
                field(raw, b'Pid')

    def test_session_setup_refuses_stop_timeout_and_unrelated_sid(self):
        for reason in ('BROWSER_STOPPED', 'BROWSER_TIMEOUT_UNKNOWN', 'CHROME_NAMESPACE_IDENTITY_UNKNOWN'):
            hold = Mock()
            hold.write.return_value = 1
            lifecycle = self.api.ChromiumLifecycle()
            if reason == 'BROWSER_STOPPED':
                lifecycle.cancel()
            deadline = time.monotonic() + (-1 if reason == 'BROWSER_TIMEOUT_UNKNOWN' else 1)
            with self.subTest(reason=reason), patch.object(os, 'getsid', return_value=300), self.assertRaisesRegex(
                    self.api.BrowserReadError, reason):
                self.api._start_session(Mock(pid=200), {'child-pid': 201}, 71, hold, lifecycle, deadline)
            self.assertEqual(hold.write.call_count, int(reason == 'CHROME_NAMESPACE_IDENTITY_UNKNOWN'))
            self.assertNotIn('command_released', lifecycle.proof)

    def test_late_group_reaping_only_probes_and_checks_both_sessions(self):
        process = Mock(pid=200)
        process.wait.return_value = 0
        proof = {'init_pid': 201, 'output_complete': True}
        probes = []

        def observe(pid, sig):
            self.assertEqual(sig, 0)
            probes.append(pid)
            if pid == 200 or probes.count(201) == 2:
                raise ProcessLookupError

        with (patch.object(self.api.select, 'select', return_value=([71], [], [])),
              patch.object(self.api.signal, 'pidfd_send_signal') as terminate,
              patch.object(self.api.os, 'killpg', side_effect=observe)):
            self.assertTrue(self.api._cleanup_chromium(process, 71, proof))
        terminate.assert_not_called()
        self.assertEqual(probes, [200, 201, 201])
        self.assertTrue(proof['namespace_exited'] and proof['group_empty'] and proof['init_group_empty'])

    def test_stop_during_wrapper_launch_prevents_chromium_release(self):
        cancel = self.api.ChromiumLifecycle()
        spawning, proceed = threading.Event(), threading.Event()
        process = Mock(pid=201, returncode=137)
        outcome = []

        def launch(*args):
            spawning.set()
            self.assertTrue(proceed.wait(3))
            return process

        def run():
            try:
                self.api.read_mission_fixture('1' * 64, cancel=cancel, deadline=time.monotonic() + 4)
            except Exception as error:
                outcome.append(getattr(error, 'code', str(error)))

        fd = os.open('/dev/null', os.O_RDONLY)
        with (
            patch.object(self.api, '_launch_process', side_effect=launch),
            patch.object(self.api, '_launcher_info', return_value={
                'child-pid': 202, 'pid-namespace': 301, 'net-namespace': 302,
            }),
            patch.object(self.api.os, 'pidfd_open', return_value=fd),
            patch.object(self.api, '_namespace_identity'),
            patch.object(self.api, '_collect_output') as collect,
            patch.object(self.api, '_cleanup_chromium', return_value=True) as cleanup,
        ):
            worker = threading.Thread(target=run)
            worker.start()
            try:
                self.assertTrue(spawning.wait(3))
                cancel.cancel()
            finally:
                proceed.set()
                worker.join(4)
            self.assertFalse(worker.is_alive())
            collect.assert_not_called()
            cleanup.assert_called_once_with(process, fd, cancel.proof)
        self.assertEqual(outcome, ['BROWSER_STOPPED'])
        self.assertFalse(cancel.proof['command_released'])
        self.assertEqual(cancel.cleanup, 'VERIFIED')

    def test_cleanup_rejects_failed_signal_wait_timeout_and_surviving_group(self):
        scenarios = (
            ('signal denied', [[]], PermissionError(), None, ProcessLookupError()),
            ('namespace timeout', [[], []], None, None, ProcessLookupError()),
            ('wait failure', [[77], [77]], None, ChildProcessError(), None),
            ('wait timeout', [[77], [77]], None, subprocess.TimeoutExpired('bwrap', 1), None),
            ('remaining group', [[77], [77]], None, None, None),
            ('group check denied', [[77], [77]], None, None, PermissionError()),
        )
        for case, ready, signal_error, wait_error, group_error in scenarios:
            with self.subTest(case=case):
                process = Mock(pid=201)
                process.wait.return_value = 137
                process.wait.side_effect = wait_error
                proof = {}

                def group(pid, sig):
                    self.assertEqual(pid, process.pid)
                    if sig == 0 and group_error is not None:
                        raise group_error

                with (
                    patch.object(self.api.select, 'select', side_effect=[(fds, [], []) for fds in ready]),
                    patch.object(self.api.signal, 'pidfd_send_signal', side_effect=signal_error),
                    patch.object(self.api.os, 'killpg', side_effect=group),
                ):
                    self.assertFalse(self.api._cleanup_chromium(process, 77, proof))
                self.assertTrue(process.wait.called)
                if wait_error is not None:
                    self.assertNotIn('launcher_exit', proof)
                    self.assertNotIn('group_empty', proof)
                elif signal_error is not None:
                    self.assertEqual(proof['init_signal'], 'UNKNOWN')
                    self.assertNotIn('namespace_exited', proof)
                elif not ready[-1]:
                    self.assertIs(proof['namespace_exited'], False)
                else:
                    self.assertIs(proof['group_empty'], False)

    def test_missing_or_invalid_pidfd_never_proves_namespace_exit(self):
        for fd in (None, 77):
            process = Mock(pid=201)
            process.wait.return_value = 0
            proof = {}
            with (
                self.subTest(fd=fd),
                patch.object(self.api.select, 'select', side_effect=OSError('invalid fd')) as poll,
                patch.object(self.api.signal, 'pidfd_send_signal') as terminate,
                patch.object(self.api.os, 'killpg', side_effect=ProcessLookupError()),
            ):
                self.assertFalse(self.api._cleanup_chromium(process, fd, proof))
                terminate.assert_not_called()
                self.assertEqual(poll.call_count, int(fd is not None))
                self.assertNotIn('namespace_exited', proof)
                self.assertEqual(proof.get('init_signal'), None if fd is None else 'UNKNOWN')
                self.assertEqual(proof['launcher_exit'], 0)
                self.assertIs(proof['group_empty'], True)

    def test_exit_race_still_requires_observed_namespace_exit(self):
        for exited in (False, True):
            process = Mock(pid=201)
            process.wait.return_value = 0
            proof = {}
            with (
                self.subTest(exited=exited),
                patch.object(self.api.select, 'select', side_effect=[
                    ([], [], []), ([77] if exited else [], [], [])]),
                patch.object(self.api.signal, 'pidfd_send_signal', side_effect=ProcessLookupError()),
                patch.object(self.api.os, 'killpg', side_effect=ProcessLookupError()),
            ):
                self.assertIs(self.api._cleanup_chromium(process, 77, proof), exited)
                self.assertEqual(proof['init_signal'], 'EXIT_RACE')
                self.assertIs(proof['namespace_exited'], exited)

    def test_fixture_gate_requires_release_and_verified_cleanup(self):
        invocation = _PH10_INVOCATION.decode('ascii')
        for cleanup, released in (('VERIFIED', False), ('UNKNOWN', True), ('VERIFIED', True)):
            cancel = self.api.ChromiumLifecycle()
            cancel.cleanup = cleanup
            cancel.proof.update(command_released=released, init_signal='ALREADY_EXITED',
                                namespace_exited=True, launcher_exit=0, group_empty=True)
            with (
                self.subTest(cleanup=cleanup, released=released),
                patch.object(self.api, 'run_bounded', return_value=(0, _PH10_DOM, b'')),
            ):
                if released and cleanup == 'VERIFIED':
                    data = self.api.read_mission_fixture(invocation, cancel=cancel, deadline=time.monotonic() + 2)
                    self.assertEqual(data['invocation_sha256'], invocation)
                else:
                    with self.assertRaisesRegex(ValueError, 'CHROME_CLEANUP_UNKNOWN'):
                        self.api.read_mission_fixture(invocation, cancel=cancel, deadline=time.monotonic() + 2)

    def test_cleanup_requires_qualified_namespace_exit_and_launcher_absence(self):
        process = Mock(pid=201)
        process.wait.return_value = 137
        proof = {}
        with (
            patch.object(self.api.select, 'select', side_effect=[([], [], []), ([77], [], [])]),
            patch.object(self.api.signal, 'pidfd_send_signal') as terminate,
            patch.object(self.api.os, 'killpg', side_effect=ProcessLookupError()) as check_group,
        ):
            self.assertTrue(self.api._cleanup_chromium(process, 77, proof))
        terminate.assert_called_once_with(77, signal.SIGKILL)
        check_group.assert_called_once_with(201, 0)
        self.assertEqual(proof, {'init_signal': 'SIGKILL_DELIVERED', 'namespace_exited': True,
                                 'launcher_exit': 137, 'group_empty': True})

    def test_namespace_command_excludes_personal_home_credentials_and_network(self):
        command=self.api.sandbox_command(Path(self.tmp.name),390,844,'1'*40)
        self.assertIn('--unshare-all',command)
        self.assertIn('--clearenv',command)
        self.assertIn('--cap-drop',command)
        self.assertNotIn('--no-sandbox',command)
        self.assertNotIn('--share-net',command)
        self.assertNotIn('--ro-bind / /',' '.join(command))
        self.assertFalse(any('/.config/' in s or '/.codex' in s or 'DevToolsActivePort' in s for s in command))
        self.assertNotIn('/home/l',command)

    def test_cancelled_operation_has_zero_child_launches(self):
        cancel=CancellationToken();cancel.cancel()
        with (
            patch.object(self.api.subprocess,'Popen') as child,
            self.assertRaisesRegex(ValueError,'STOPPED'),
        ):
            self.api.run_bounded(['/usr/bin/python3','-c','print(1)'],cancel,1)
        self.assertEqual(0,child.call_count)

    def test_owned_child_stdout_limit_stops_child_and_returns_unknown(self):
        with self.assertRaisesRegex(ValueError,'OUTPUT_LIMIT_UNKNOWN'):
            self.api.run_bounded(['/usr/bin/python3','-c','print("x"*100000)'],CancellationToken(),1,max_bytes=1024)

    def test_owned_child_timeout_and_stop_are_bounded(self):
        with self.assertRaisesRegex(ValueError,'TIMEOUT_UNKNOWN'):
            self.api.run_bounded(['/usr/bin/python3','-c','import time;time.sleep(5)'],CancellationToken(),.05)
        cancel=CancellationToken();timer=threading.Timer(.03,cancel.cancel);timer.start()
        self.addCleanup(timer.cancel)
        with self.assertRaisesRegex(ValueError,'STOPPED'):
            self.api.run_bounded(['/usr/bin/python3','-c','import time;time.sleep(5)'],cancel,1)

    def test_successful_owned_child_is_reaped_and_only_bounded_bytes_return(self):
        status,out,err=self.api.run_bounded(['/usr/bin/python3','-c','print("fixture")'],CancellationToken(),1)
        self.assertEqual((0,b'fixture\n',b''),(status,out,err))

    def test_output_directory_symlink_is_denied_before_mount_or_browser(self):
        link=Path(self.tmp.name)/'link';link.symlink_to(Path(self.tmp.name),target_is_directory=True)
        with self.assertRaises(ValueError):self.api.sandbox_command(link,390,844,'1'*40)

    def test_new_receipt_code_is_bound_into_source_capsule(self):
        from runtime.meta_hackathon.runtime_adapter import current_source
        before=current_source()[1];original=Path.read_bytes
        def changed(p):
            value=original(p)
            return value+b'\n# simulated drift\n' if str(p).endswith('/providers/meta_receipts.py') else value
        with patch.object(Path,'read_bytes',changed):after=current_source()[1]
        self.assertNotEqual(before,after,'new receipt verifier is outside source capsule')

    def test_review_r5_spend_stop_and_warrant_dependencies_are_in_capsule(self):
        from runtime.meta_hackathon.runtime_adapter import current_source
        before=current_source()[1];original=Path.read_bytes
        for suffix in ('/mission/governor.py','/providers/exact.py','/archaioa/warrant.py',
                       '/memory_patch/persistence/ports.py'):
            def changed(p, suffix=suffix):
                value=original(p)
                return value+b'\n# simulated authority drift\n' if str(p).endswith(suffix) else value
            with self.subTest(suffix=suffix),patch.object(Path,'read_bytes',changed):
                self.assertNotEqual(before,current_source()[1])

    def test_review_r4_stop_after_pipe_eof_is_prompt(self):
        cancel=CancellationToken();timer=threading.Timer(.07,cancel.cancel);timer.start();self.addCleanup(timer.cancel)
        started=time.monotonic()
        with self.assertRaisesRegex(ValueError,'STOPPED'):
            self.api.run_bounded(['/usr/bin/python3','-c','import os,time;os.close(1);os.close(2);time.sleep(2)'],cancel,1)
        self.assertLess(time.monotonic()-started,.5)

    def test_review_r4_exited_leader_does_not_leave_pipe_holding_child(self):
        pid_file=Path(self.tmp.name)/'child.pid';owned=[];original=subprocess.Popen
        cancel=CancellationToken()
        def track(*args,**kwargs):
            child=original(*args,**kwargs);owned.append(child)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                # Observe without reaping: production cleanup must retain the
                # leader PID until it has signalled the owned process group.
                exited=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                try:descendant=int(pid_file.read_text())
                except (OSError,ValueError):descendant=None
                if exited is not None and descendant is not None:
                    self.assertEqual(os.getpgid(descendant),child.pid)
                    cancel.cancel()
                    return child
                time.sleep(.01)
            self.fail('owned fixture did not reach exited-leader/ready-descendant state')
        def cleanup():
            if owned and owned[0].returncode is None:
                # A readiness assertion can fail before run_bounded receives
                # the handle. The fixture still owns that unreaped leader.
                try:os.killpg(owned[0].pid,signal.SIGKILL)
                except ProcessLookupError:pass
                owned[0].wait(timeout=1)
            if not pid_file.exists():return
            pid=int(pid_file.read_text())
            try:
                descriptor=os.pidfd_open(pid)
                try:
                    if owned and os.getpgid(pid)==owned[0].pid:
                        signal.pidfd_send_signal(descriptor,signal.SIGKILL)
                finally:os.close(descriptor)
            except ProcessLookupError:pass
        self.addCleanup(cleanup)
        # Outlive the 5s readiness and 0.5s liveness bounds: natural exit must not
        # satisfy the post-STOP assertion. Fixture cleanup also owns a pidfd.
        script='import os,time,pathlib;pid=os.fork();\nif pid:os._exit(0)\npathlib.Path('+repr(str(pid_file))+').write_text(str(os.getpid()));time.sleep(30)'
        with (
            patch.object(self.api.subprocess,'Popen',side_effect=track),
            self.assertRaisesRegex(ValueError,'STOPPED'),
        ):
            self.api.run_bounded(['/usr/bin/python3','-c',script],cancel,1)
        self.assertTrue(pid_file.exists())
        pid=int(pid_file.read_text())
        for _ in range(50):
            p=Path('/proc')/str(pid)/'stat'
            try:state=p.read_text().split()[2]
            except FileNotFoundError:break  # Owned child exited between observations.
            if state=='Z':break
            time.sleep(.01)
        else:self.fail('owned descendant remains running after STOP')

    def test_exited_leader_cleanup_survives_slow_interpreter_startup(self):
        original = subprocess.Popen

        def delayed_start(argv, *args, **kwargs):
            argv = list(argv)
            if len(argv) == 3 and argv[1] == '-c' and 'pid=os.fork()' in argv[2]:
                argv[2] = 'import time;time.sleep(0.6)\n' + argv[2]
            return original(argv, *args, **kwargs)

        with patch.object(self.api.subprocess, 'Popen', side_effect=delayed_start):
            self.test_review_r4_exited_leader_does_not_leave_pipe_holding_child()


if __name__=='__main__':unittest.main()
