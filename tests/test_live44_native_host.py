"""Private file/dispatch invariants only. Never invoke a browser or an authority."""
from contextlib import ExitStack
from pathlib import Path
import os
from types import SimpleNamespace
import threading
import time
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "deploy/host_authority/live44"),
                                str(ROOT), str(ROOT / "runtime"), *sys.path]):
    import protected_supervisor as sup
    import native_flow as flow
    import native_dispatch as dispatch
    import native_receipts as receipts
    import native_gio as gio
    import native_collector as collector
    import native_roles as roles
    import release_target as target
    import protected_pair
    from runtime.browser_agent.sparkhat_browser._h2_http import _Held
    from runtime.host_authority_platform import PlatformHeld


@unittest.skipUnless(sys.platform == "linux", "OFD leases on Linux")
class PublicationTests(unittest.TestCase):
    name = "h2-launch.json"
    attempt = "1" * 32
    value = {"attempt": attempt, "test": True}

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fd = os.open(self.home, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.stage, self.pin, self.retired = sup._names(self.name, self.attempt)
        self.seal = sup.digest(self.value)

    def publish(self, stack):
        sup._publish(stack, self.fd, self.name, self.value, self.attempt)

    def spent(self):
        with ExitStack() as stack, self.assertRaises(FileExistsError):
            self.publish(stack)
        self.assertFalse((self.home / self.name).exists())
        self.assertFalse((self.home / self.stage).exists())

    def test_writer_blocks_retirement_then_withdraws(self):
        with ExitStack() as stack:
            self.publish(stack)
            with self.assertRaises(BlockingIOError):
                sup._reconcile(self.fd, self.name, self.attempt, self.seal)
        self.assertEqual((self.home / self.retired).stat().st_mode & 0o777, 0o400)
        self.spent()

    def test_no_named_stage_on_failed_lease(self):
        with patch.object(sup, "_lease", side_effect=OSError), self.assertRaises(OSError), ExitStack() as stack:
            self.publish(stack)
        self.spent()

    def test_fsync_failure_before_visibility(self):
        fsync = os.fsync
        def fail(fd):
            if os.fstat(fd).st_nlink == 0:
                raise OSError
            fsync(fd)
        with patch.object(os, "fsync", fail), self.assertRaises(OSError), ExitStack() as stack:
            self.publish(stack)
        self.spent()

    def test_no_named_stage_on_short_write(self):
        def partial(fd, *args):
            os.write(fd, b"{")
            raise OSError
        with patch.object(sup, "_write", partial), self.assertRaises(OSError), ExitStack() as stack:
            self.publish(stack)
        self.spent()

    def test_rename_error_withdraws_stage(self):
        rename = sup._noreplace
        def fail(fd, before, after):
            if after == self.name:
                raise OSError
            return rename(fd, before, after)
        with patch.object(sup, "_noreplace", fail), self.assertRaises(OSError), ExitStack() as stack:
            self.publish(stack)
        self.assertTrue((self.home / self.retired).exists())
        self.spent()

    def crash(self, published):
        pid = os.fork()
        if not pid:
            try:
                if not published:
                    sup._noreplace = lambda *args: os._exit(42)
                with ExitStack() as stack:
                    self.publish(stack)
                    os._exit(42)
            finally:
                os._exit(43)
        self.assertEqual(os.waitpid(pid, 0), (pid, 42 << 8))

    def test_crash_after_link_before_rename(self):
        self.crash(False)
        self.assertTrue((self.home / self.stage).exists())
        self.assertEqual(sup._reconcile(self.fd, self.name, self.attempt, self.seal),
                         dict(status="HELD", retired=True, ready=False, replay=False))
        self.spent()

    def test_crash_after_rename(self):
        self.crash(True)
        with self.assertRaisesRegex(_Held, "LEASE_LOST"):
            sup.a._live_publication(self.fd, self.name, self.value, os.geteuid())
        with self.assertRaises(PlatformHeld):
            sup._reconcile(self.fd, self.name, self.attempt, "a"*64)
        self.assertFalse(sup._reconcile(self.fd, self.name, self.attempt, self.seal)["ready"])
        self.spent()

    def test_substitute_even_same_bytes_is_preserved(self):
        self.crash(False)
        path = self.home / self.stage
        path.rename(self.home / "original")
        path.write_bytes((self.home / "original").read_bytes())
        path.chmod(0o444)
        with self.assertRaises(PlatformHeld):
            sup._reconcile(self.fd, self.name, self.attempt, self.seal)
        self.assertTrue(path.exists())
        self.assertFalse((self.home / self.retired).exists())


class OperatorOpeningTests(unittest.TestCase):
    def test_retirement_requires_exact_offer_and_bounded_deadline(self):
        now = time.monotonic_ns()
        start = now - 1_000_000_000
        deadline = start + dispatch.CLEANUP_NS
        offer = sup.a._Offer("12345678-2222-1111-2222-112233445566", "a"*32, "b"*64, "c"*64,
                             "d"*64, "1"*40, "2"*40, "3"*64, "4"*64, "5"*64, 1, start, deadline)
        seal = sup.digest("retirement")
        self.assertEqual(dispatch._cleanup_record(offer, seal, deadline),
                         dict(offer=offer.digest(), retirement=seal, cleanup_ns=deadline))
        for value, until in ((seal, deadline+1), (seal, deadline-1), (seal, now-1),
                             ("0"*64, deadline), (seal, True)):
            with self.subTest(until=until), self.assertRaisesRegex(PlatformHeld, "CLEANUP_DRIFT"):
                dispatch._cleanup_record(offer, value, until)

    def test_partial_operator_evidence_never_acknowledges(self):
        row = dict(state="EVIDENCE_PENDING_REVIEW", cleanup="VERIFIED", reason=None, first_unsettled_case=None,
                   browser_cleanup="VERIFIED", receiver_cleanup="VERIFIED", cases=tuple(range(17)),
                   kernel_records=({"retirement": {}},))
        for drift in (dict(state="HELD"), dict(cleanup="HELD"), dict(browser_cleanup="UNKNOWN"),
                      dict(receiver_cleanup="HELD"), dict(cases=tuple(range(16))), dict(kernel_records=()),
                      dict(reason="HELD"), dict(first_unsettled_case="unsettled")):
            with self.subTest(drift=drift), self.assertRaisesRegex(PlatformHeld, "CLEANUP_UNVERIFIED"):
                dispatch._operator_departure(None, None, dict(row, **drift), threading.Event())

    def test_no_caller_authority_or_dictionary_ready(self):
        for fake in (None, {}, {"offer": "offline"}, SimpleNamespace(take=lambda: True)):
            with self.subTest(fake=type(fake)), ExitStack() as stack, patch.object(
                    sup.a, "_root_json", side_effect=AssertionError("unexpected enrollment read")):
                with self.assertRaisesRegex(_Held, "OWNER_HOST_ENTRY_UNAVAILABLE"):
                    sup.a._installed(stack, fake)

    def test_failed_opening_cannot_replay_or_request(self):
        opening = object.__new__(sup.a._OperatorOpening)
        opening.channel = object()
        opening.used = False
        with self.assertRaisesRegex(_Held, "H2_OPEN_CHANNEL_CHANGED"):
            opening.take({}, 1000, None)
        self.assertTrue(opening.used)
        with self.assertRaisesRegex(_Held, "H2_OPEN_REPLAY"):
            opening.take({}, 1000, None)

    def test_never_take_stdio_or_alias_role(self):
        spec = dict(pid=7, uid=1000, gid=1000, pidfd=9, socket_fd=2, device=1, inode=2)
        with ExitStack() as stack, patch.object(sup.a, "inherited_fd", side_effect=AssertionError):
            for other in (spec, dict(spec, socket_fd=8, uid=1001)):
                with self.assertRaisesRegex(_Held, "H2_ROLE_CHANNEL_DENIED"):
                    sup.a._OperatorOpening(other, 1000, stack, threading.Event())


class NativeBoundaryTests(unittest.TestCase):
    def test_exact_pam_graph_with_vendor_default_and_local_override(self):
        home=Path(self.enterContext(tempfile.TemporaryDirectory()))
        local, vendor=home/"local", home/"vendor"
        local.mkdir()
        vendor.mkdir()
        self.enterContext(patch.object(flow,"PAM_ROOTS",(local,vendor)))
        self.enterContext(patch.object(flow,"_root_bytes",lambda p,limit:p.read_bytes()))
        (vendor/"polkit-1").write_text("@include common-auth\nsession substack common-session\n")
        (local/"common-auth").write_text("auth required pam_unix.so\n")
        (local/"common-session").write_text("session optional pam_env.so\n")
        self.assertEqual(set(flow.pam_graph()),{vendor/"polkit-1",local/"common-auth",local/"common-session"})
        (local/"polkit-1").write_text("auth include common-auth\n")
        self.assertEqual(set(flow.pam_graph()),{local/"polkit-1",local/"common-auth"})
        for value in ("@include polkit-1","auth include ../foreign","auth substack a b","@Include foo",
                      "auth requisite pam_deny.so\\"):
            (local/"common-auth").write_text(value)
            with self.subTest(value=value), self.assertRaises(PlatformHeld):
                flow.pam_graph()

    def test_policy_hash_and_order(self):
        from hashlib import sha256
        for ext,expected in (("rules",flow.RULE),("policy",flow.POLICY)):
            path=Path(flow.__file__).parent/(sup.a._ACTION+"."+ext+".in")
            self.assertEqual(sha256(path.read_bytes()).hexdigest(),expected)
        rule=(0,"01-h2.rules",flow.RULE)
        other=(1,"01-h2.rules",sup.digest("other"))
        pam={"polkit-1":sup.digest("pam")}
        self.assertEqual(flow.policy_order((rule,other),flow.POLICY,pam),
                         flow.policy_order((other,rule),flow.POLICY,pam))
        with self.assertRaises(PlatformHeld):
            flow.policy_order((rule,rule),flow.POLICY,pam)

    def test_host_target_requires_the_reviewed_direct_parent_and_green_ci(self):
        from dataclasses import replace
        import test_live44_h2_host as fixtures

        fixture = fixtures.HostBindingTests(methodName="runTest")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        layout = fixture.layout
        base = fixture.readback.execution.release
        publication = flow.h._json_row(layout.publication.read_bytes())

        def verify(parent, *, actual=None, result="SUCCESS"):
            publication["commit"]["parents"] = [actual or parent]
            release = replace(base, publication_sha256=fixtures._write(layout.publication, publication),
                              ci_sha256=fixtures._write(layout.ci, dict(fixture.ci, parent=parent, result=result)))
            target.check_ci(layout, release)

        reviewed = "cfa0f9025c0e703ef68e829ebbfa283f6f05a4cd"
        self.assertEqual(target.PARENT, reviewed)
        verify(reviewed)
        for stale in ("f5e1d4abb38fcfb53204d4e056b7363621ccc941",
                      "95c6c6e82677ba06b04b9578235a7aae831dec8b",
                      "753e07ec32738f8fa352f28a508a96006b1795fb",
                      "56f430e89c3dbb22ae8b5267eded28ea2797780b",
                      "6197b0a92b894b97f7b774944f960eddddeb9df3",
                      "07282443db15755e24b29d6b8cf59b0ed4dc82ee",
                      "d8ab829adfa610c5ca169182b132fd28851deaa6",
                      "aecb048403ae8156ad5d07b71f8d9e6bcaddc693",
                      "9fde1af799a08bfd305820676d49e247b66cc8ca",
                      "a6b179848ef1e2cf2504d6eddf7bded278e9008a",
                      "d7697424fd4548cff026c08039904dcc01c6d1f0", "ee44d93f603858fabdd343c22527801410e9ab73",
                      "ff6148df3a7ec42fe48460c1a94bdd85d2b1887c", "2665482e679624397e02f5ae6662cbef6299f568",
                      "ea86c892e61d81c20adeb38d2fa9d977fb8d461d", "a705628a9832978a95fddfe4090ab2b467cba4bb",
                      "f25e76f9a5bc933adbfd582a2e83a230fea4f4f3", "9c92f6e3d540da4929119860f27248e8f668f6eb",
                      "37930fc1377ddfec1b3144cbdcd9db0f042b9702", "a8ea57afbceaeb0fd9fddc67dddaf910c956faba"):
            self.assertIn(stale, target.SUPERSEDED)
            with self.assertRaisesRegex(PlatformHeld, "H2_PUBLICATION_PARENT_DRIFT"):
                verify(stale)
            with self.assertRaisesRegex(_Held, "H2_PUBLICATION_RECORD_MISMATCH"):
                verify(reviewed, actual=stale)
        with self.assertRaisesRegex(_Held, "H2_REQUIRED_CI_MISMATCH"):
            verify(reviewed, result="FAILURE")

    def test_old_release_and_unprotected_host_image_rejected(self):
        img,subject,comp=map(sup.digest,("image","enrollment","component"))
        release=flow.h._Release("1"*40,"2"*40,*map(sup.digest,("pub","ci","manifest")))
        self.assertEqual(target.subject(release,comp,img,subject)["scope"],"RELEASE_BINDING_ONLY")
        from dataclasses import replace
        self.assertEqual(target.OLD_TREE, "dea40c5788813d1261db4edaed22d1ff2ce2fde0")
        self.assertIn("a051bf2ea43713d232e99cb9917ee43216a95bff", target.STAGE_III_TREES)
        self.assertIn("4af1d5837c67d544f727478f3f7bf1b7a5fb7cb6", target.STAGE_III_TREES)
        self.assertIn("4e8bbfe893eb97bfc6fca17eda0faf276963f628", target.STAGE_III_TREES)
        self.assertIn("2e5533aeedbe753a43f8d437d7889ef4c3a7943f", target.STAGE_III_TREES)
        for rel,c in ((replace(release,head=target.PARENT),comp),(replace(release,tree=target.OLD_TREE),comp),
                      *((replace(release,head=head),comp) for head in target.SUPERSEDED),
                      *((replace(release,tree=tree),comp) for tree in target.STAGE_III_TREES),
                      (release,target.STAGE_III_RELEASE_COMPONENT),
                      (replace(release,tree=target.PREVIOUS_PARENT_TREE),comp),
                      (replace(release,tree=target.LAST_PUBLISHED_TREE),comp),
                      (replace(release,tree=target.PREVIOUS_CI_TREE),comp),
                      (replace(release,tree=target.FAILED_PARENT_TREE),comp),
                      (replace(release,tree=target.PREVIOUS_TREE),comp),
                      (replace(release,tree=target.PRIOR_TREE),comp), (release,target.OLD_COMPONENT),
                      (release,target.PREVIOUS_COMPONENT), (release,target.PRIOR_COMPONENT), (release,"0"*64)):
            with self.assertRaises(PlatformHeld):
                target.subject(rel,c,img,subject)
        with patch.object(flow.a,"_root_json",return_value={}), self.assertRaisesRegex(PlatformHeld,"PROTECTED_IMAGE"):
            target.require_target(None,{})
        self.assertEqual(set(target.FILES),{f.stem for f in Path(target.__file__).parent.glob("*.py")})

    def test_denies_forged_and_aliased_process_roles(self):
        for fn in (dispatch.core_once,dispatch.witness_once,collector.collect_once):
            with self.subTest(fn=fn), self.assertRaises(PlatformHeld):
                fn(*([None]*fn.__code__.co_argcount))
        self.assertNotEqual(sup.CAPTURE,dispatch.NET)
        with self.assertRaises(PlatformHeld):
            dispatch.readable({},time.monotonic_ns()+10**9,threading.Event())

    def test_private_net_receipt_binds_two_namespaces_and_pair(self):
        net=SimpleNamespace(leader=120,net=100)
        rc=dict(net_cookie="31")
        proof=dict(schema=dispatch.NET,grant="g",pair="p",browser=120,net=100,cookie="32",capture=sup.digest(rc))
        self.assertEqual(dispatch._net(proof,net,rc,"g","p"),"32")
        for change in (dict(cookie="31"),dict(cookie="032"),dict(cookie="0"),dict(cookie=str(2**64)),
                       dict(cookie=True),dict(browser=119),dict(net=99),dict(pair="q"),dict(capture="other")):
            with self.subTest(change=change), self.assertRaises(PlatformHeld):
                dispatch._net(dict(proof,**change),net,rc,"g","p")

    def test_mount_watcher_rejects_delete_rename_overflow_and_partial_event(self):
        def event(mask,wd=10):
            return collector._EVENT.pack(wd,mask,0,0)
        end=event(collector._IGNORED)
        data=event(collector._UNMOUNT)+end
        collector._unmounted(10,data)
        for raw in (b"",data[:-1],end,event(0x400)+end,event(0x800)+end,event(0x4000)+end,
                    event(collector._UNMOUNT,11)+end,data+end):
            with self.subTest(raw=raw), self.assertRaises(PlatformHeld):
                collector._unmounted(10,raw)

    def test_lost_process_never_counts_as_active_observation(self):
        with self.assertRaisesRegex(PlatformHeld,"DISPATCH_LINK_ALIAS"):
            dispatch.readable(dict(link=object()),time.monotonic_ns()+10**9,threading.Event())
        if os.getuid():
            with self.assertRaises(PlatformHeld):
                sup.reconcile_orphan("h2-launch.json","a"*32,sup.digest("example"))
        with self.assertRaises(PlatformHeld):
            sup._names("../h2-launch.json","a"*32)

    def test_agent_completion_requires_exact_cookie_gained_and_monotonic_order(self):
        seen={"begin":{"cookie":sup.digest("cookie")},"paint":{"shown":10}}
        good=dict(cookie=seen["begin"]["cookie"],gained=True,authenticated=11)
        receipts._events("completed",good,None,None,None,seen,12)
        for change in (dict(gained=1),dict(gained=False),dict(cookie=sup.digest("other")),
                       dict(authenticated=10),dict(authenticated=14),dict(password="forbidden")):
            with self.subTest(change=change), self.assertRaises(PlatformHeld):
                receipts._events("completed",dict(good,**change),None,None,None,seen,12)


    def test_channels_distinct_only_controlled_mode_has_transport(self):
        from runtime.browser_agent.sparkhat_browser._h2_broker import ENGINE,TRANSPORT
        self.assertEqual(len(set(roles.topology(ENGINE))),9)
        self.assertEqual(set(roles.topology(TRANSPORT))-set(roles.topology(ENGINE)),{("transport","core")})
        with self.assertRaises(PlatformHeld):
            roles.topology("AUTO")
        if os.getuid():
            with ExitStack() as stack,self.assertRaises(PlatformHeld):
                roles.channels(stack,TRANSPORT)

class HostIntrospection(unittest.TestCase):
    def test_introspection_requires_gi_and_checks_types_before_registration(self):
        # A dependency-free interpreter can only prove refusal. Host qualification
        # still needs the actual GLib / Gio / Polkit bindings in its own interpreter.
        import importlib.util
        process = SimpleNamespace(pid=73, host=SimpleNamespace(uid=42), start_ticks=1)
        if importlib.util.find_spec("gi") is None:
            for operation, args in ((gio.agent_interface, ()), (gio.process_subject, (process,))):
                with self.subTest(unavailable=operation.__name__):
                    with self.assertRaises(ModuleNotFoundError) as caught:
                        operation(*args)
                    self.assertEqual(caught.exception.name, "gi")
            return

        glib,_,_,_=gio._gi()
        subject=gio.process_subject(process)
        self.assertEqual(subject[0],"unix-process")
        interface, = gio.agent_interface().interfaces
        self.assertEqual(interface.name, flow.AGENT)
        self.assertEqual(
            [(method.name, tuple(arg.signature for arg in method.in_args), tuple(method.out_args))
             for method in interface.methods],
            [("BeginAuthentication", ("s", "s", "s", "a{ss}", "s", "a(sa{sv})"), ()),
             ("CancelAuthentication", ("s",), ())],
        )
        for sig,values in (("((sa{sv})ssa{sv})",(subject,"C",flow.AGENT_PATH,{})),
                           ("((sa{sv})s)",(subject,flow.AGENT_PATH))):
            self.assertEqual(glib.Variant(sig,values).get_type_string(),sig)
