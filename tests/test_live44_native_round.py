"""Offline integration of the private protocols using distinct, disposable Ed25519 keys."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

import test_live44_h2_native_evidence as signed
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import canonical_bytes, digest
from runtime.browser_agent.sparkhat_browser import _h2_native_evidence as native
from runtime.browser_agent.sparkhat_browser._h2_http import _Held
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _ISSUER
from runtime.core_admission import Capability
from runtime.memory_patch.persistence.ports import TransactionContext, RecordKind
from runtime.mission.warrant import approval_digest
from runtime.memory_patch.errors import CommitOutcomeUnknown

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]/"deploy/host_authority/live44"), *sys.path]):
    import live44_registry as registry
    import live44_decisions as decisions
    import live44_custody as custody
    import native_flow as n
    import h2_subject as p
    import h2_pending as m
    import protected_core as core
    import native_receipts as receipts
    import native_collector as collector
    import protected_supervisor as supervisor
    import native_dispatch as dispatch
    from h2_completion import _CompletionWindow

TEST_TREE="b"*40
TEST_COMPONENT=digest("isolated test component")


class CompletionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = signed.NativeEvidenceTests
        base.setUpClass()
        cls.addClassCleanup(base.doClassCleanups)
        cls.public = {}
        for role in ("assessor", "pam"):
            path = base.keys_directory / (role + ".pem")
            signed._openssl("genpkey", "-algorithm", "ED25519", "-out", path)
            cls.public[role] = signed._openssl("pkey", "-in", path, "-pubout", "-outform", "DER")[-32:].hex()
            base.private_keys[role] = path

    def setUp(self):
        f = self.fixture = signed.NativeEvidenceTests(methodName="runTest")
        self.addCleanup(f.doCleanups)
        f.setUp()
        now=time.monotonic_ns()
        prev=f.readback
        boot=p.linux.boot_id()
        ex=replace(prev.execution,release=replace(prev.execution.release,tree=TEST_TREE),
                   component_sha256=TEST_COMPONENT,host=replace(prev.execution.host,boot_id=boot))
        approval=replace(prev.approval,execution=ex,write_close_mode=p.TRANSPORT,
                         issued_ns=now,expires_ns=now+10*p.a.SECOND)
        self.value=replace(prev,execution=ex,approval=approval)
        self.e=dict(schema="aioa.live44.h2.enrollment.v1",
                    keys={k:v for k,v in asdict(f.keys).items() if k!="enrollment_sha256"},
                    assessor_public_key=self.public["assessor"],pam_public_key=self.public["pam"],
                    libcrypto_sha256=sha256(signed.LIBCRYPTO.read_bytes()).hexdigest(),
                    policy_sha256=ex.host.policy_sha256,host_sha256=ex.host.host_sha256,
                    owner_sha256=ex.owner_sha256,operator_uid=ex.host.uid,operator_gid=ex.host.gid,
                    core_uid=2001,observer_uid=2002,sol_sha256=prev.layout.sol_sha256,muse_sha256=prev.layout.muse_sha256)
        evidence={k:digest(k) for k in ("platform","core","stop","observer","egress","write_eof","cleanup")}
        evidence.update(command=p.h._binding_hash(ex.invocation),owner_h1=prev.h1.decision_sha256,
                        sol_h1=prev.h1.sol.decision_sha256,muse_h1=prev.h1.muse.decision_sha256)
        proof=dict(schema=p.a._QUALIFIED,scope=p.h._SCOPE,enrollment_sha256=digest(self.e),
                   head=ex.release.head,tree=ex.release.tree,component_sha256=TEST_COMPONENT,
                   layout_sha256=approval.layout_sha256,h1_adoption_sha256=approval.h1_adoption_sha256,
                   boot=boot,expires_ns=approval.expires_ns,write_close_mode=approval.write_close_mode,evidence=evidence)
        qualified,seal=f._sign("assessor",proof)
        self.q=json.loads(qualified)
        self.offer=offer=p._Offer.from_readback(self.value,p.a._check_enrollment(self.e),seal,digest("challenge"),1)
        self.r=dict(schema="aioa.live44.h2.pending.v1",action=p.a._ACTION,scope=p.h._SCOPE,offer=asdict(offer),
                    execution=json.loads(p.h._json_bytes(asdict(ex))),user="offline",seat="seat0",session_id="c3",
                    requested_ns=now,deadline_ns=approval.expires_ns)
        self.r["display_sha256"]=sha256(p.review_bytes(self.r)).hexdigest()
        self.args=(str(ex.pid),"offline","c3","seat0",offer.digest(),digest(self.r))
        self.cookie=digest("one offline backend check")
        self.window=self.open_window()

    def open_window(self):
        return _CompletionWindow(self.fixture.verifier,self.e,self.q,self.r,self.args,self.cookie)

    def inputs(self,**changes):
        ex=self.value.execution
        subject=dict(pid=ex.pid,uid=ex.host.uid,gid=ex.host.gid,start_ticks=ex.start_ticks,boot=ex.host.boot_id,
                     owner_sha256=ex.owner_sha256,session_sha256=ex.session_sha256)
        body=dict(schema=p.a._PAM,action=p.a._ACTION,subject=subject,offer_sha256=self.offer.digest(),
                  polkit_cookie_sha256=self.cookie,challenge_sha256=self.offer.challenge_sha256,
                  policy_sha256=ex.host.policy_sha256,pam_service="polkit-1",identity_uid=ex.host.uid,
                  authenticated_ns=time.monotonic_ns(),authentication="fresh_auth_self",
                  cached=False,fallback_admin=False,active=True,local=True)
        body.update(changes)
        pam,pam_digest=self.fixture._sign("pam",body)
        owner,seal=self.fixture._sign("platform",dict(schema=native._OWNER,offer_sha256=self.offer.digest(),
                            authentication="fresh_auth_self",platform_receipt_sha256=pam_digest,
                            authenticated_ns=body["authenticated_ns"],cached=False,fallback_admin=False))
        value=replace(self.value,approval=replace(self.value.approval,receipt_sha256=seal))
        return dict(enrollment=self.e,qualification=self.q,pending=self.r,value=value,pam=json.loads(pam),owner=owner)


class PendingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CompletionTests.setUpClass()
        cls.addClassCleanup(CompletionTests.doClassCleanups)

    def setUp(self):
        c = self.c = CompletionTests(methodName="runTest")
        self.addCleanup(c.doCleanups)
        c.setUp()
        c.window.stop()
        f = self.f = c.fixture
        ex = replace(c.value.execution, release=c.value.execution.release)
        props = self.props = dict(Id="c3", Seat=["seat0","/seat"], User=[ex.host.uid, "/user"],
                     Name="offline", Active=True, Remote=False, Type="x11", Class="user",
                     VTNr=7, TimestampMonotonic=104, LockedHint=False)
        self.ex = ex = replace(ex, session_sha256=digest([ex.host.boot_id,props]))
        approval = replace(c.value.approval, execution=ex)
        c.value = replace(c.value,execution=ex,approval=approval)
        packet, seal = f._sign("assessor",dict(c.q["body"],head=ex.release.head))
        c.q = json.loads(packet)
        f.keys = m.a._check_enrollment(c.e)
        c.offer = self.offer = m._Offer.from_readback(c.value,f.keys,seal,digest("not live"),1)
        target = "sha256:"+self.offer.execution_sha256
        scope = replace(f.warrant.authority_scope,target_scope=target)
        w = replace(f.warrant,operation_hash="sha256:"+self.offer.digest(),
                    expected_target_revision=self.offer.head,nonce=self.offer.attempt,
                    authority_scope=scope,target_fingerprint=target)
        f.warrant = self.w = replace(w,approval_digest=approval_digest(w))
        c.r,c.args = self.compose()
        self.pending = digest(c.r)

    def compose(self,**changes):
        args = dict(verifier=self.f.verifier,enrollment=self.c.e,qualification=self.c.q,
                    execution=self.ex,offer=self.offer,warrant=self.w,user="offline",session="c3")
        args.update(changes)
        return m._compose(**args)

    def service(self):
        f = self.f
        core, ledger, governor = f._protected_test_store()
        self.reader = core.local_operator(Capability.READ)
        self.core, self.ledger, self.governor = core, ledger, governor
        service = m._GuardianH2Issuer(governor, ledger, f._role_signer("guardian",_ISSUER))
        return m._PromptState(service,self.reader,self.offer,self.w)

    def req(self,stage):
        if sys.version_info[:2]==(3,11) and not hasattr(os,"getrandom"):
            # Only for the offline request generator on the minimal 3.11 build.
            import ctypes
            buf=ctypes.create_string_buffer(32)
            gr=ctypes.CDLL(None,use_errno=True).getrandom
            gr.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint)
            gr.restype=ctypes.c_ssize_t
            self.assertEqual(gr(buf,32,1),32)  # GRND_NONBLOCK
            nonce=buf.raw.hex()
        else:
            nonce=m.a.challenge()
        return dict(nonce=nonce,offer_sha256=self.offer.digest(),
                    payload=dict(stage=stage,pending_sha256=self.pending))

    def backend(self):
        s = self.service()
        def verify(stage):
            r = self.req(stage)
            received = s._reply(r)
            actual = m.a._verify_state(self.f.verifier,self.f.keys.guardian_issuer,m.a._CORE,
                    received,digest([m._OP,r]),self.offer,"PROMPT_ONLY",time.monotonic_ns())
            self.assertEqual(actual,m._binding_for(self.offer,self.w,self.pending))
        verify("reserve")
        verify("display")
        c = self.c
        self.s = s
        return m._BackendWindow(self.f.verifier,c.e,c.q,c.r,c.args,verify)

    def unused(self):
        def read(tx):
            return tuple(tx.get(kind,self.ledger._key(self.w)) for kind in (RecordKind.APPROVAL,RecordKind.OPERATION))
        self.assertEqual(self.ledger.runner.run(TransactionContext(self.reader, Capability.READ), read),(None,None))


class ReadbackDeadlineTests(unittest.TestCase):
    def test_supervisor_does_not_accept_late_fence_or_update_cookie(self):
        from unittest.mock import Mock
        start=10*core.ACTIVE_NS
        for outer in (start+core.ACTIVE_NS, start+123_000_000):
            now=outer-5_000_000
            reader=object.__new__(core.SupervisorReadback)
            reader.link,reader.binding,reader.net_cookie=Mock(),digest("ctx"),None
            reader.until=start+core.CLEANUP_NS+10**10
            def late(deadline,*,kind):
                nonlocal now
                self.assertEqual(deadline,outer+1000)
                now=outer
                frame=reader.link.send.call_args.args[1]
                self.assertEqual(frame["deadline_ns"],outer)
                return kind,dict(request=digest(frame),context=reader.binding,
                                 marker=digest("marker"),browser_net="42"),()
            reader.link.receive.side_effect=late
            with (patch.object(core,"_live_channel"),patch.object(n.a,"challenge",return_value=digest("nonce")),
                  patch.object(time,"monotonic_ns",side_effect=lambda:now),
                  patch.object(n.a,"boottime_ns",side_effect=lambda:now+1000),
                  n.a._rechecking(outer if outer<start+core.ACTIVE_NS else reader.until)):
                with self.assertRaisesRegex(PlatformHeld,"FENCE_EXPIRED"):
                    reader(start)
            reader.link.close.assert_called_once()
            reader.link.send.assert_called_once()
            reader.link.receive.assert_called_once()
            self.assertIsNone(reader.net_cookie)


class RoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PendingTests.setUpClass()
        cls.addClassCleanup(PendingTests.doClassCleanups)

    def setUp(self):
        # No installed image is used. Deployment binding is independently tested on disk.
        for module in (p,m):
            self.enterContext(patch.object(module,"require_target",return_value=digest("offline image")))
        t=self.t=PendingTests(methodName="runTest")
        self.addCleanup(t.doCleanups)
        t.setUp()
        c=self.c=t.c
        f=self.f=t.f
        limit=time.monotonic_ns()+180*n.a.SECOND
        h1=replace(c.value.h1,expires_ns=limit,sol=replace(c.value.h1.sol,expires_ns=limit),
                   muse=replace(c.value.h1.muse,expires_ns=limit))
        approval=replace(c.value.approval,expires_ns=limit,h1_adoption_sha256=n.h._binding_hash(h1))
        c.value=replace(c.value,h1=h1,approval=approval)
        packet,seal=f._sign("assessor",dict(c.q["body"],expires_ns=limit,
                                          h1_adoption_sha256=approval.h1_adoption_sha256))
        c.q=json.loads(packet)
        c.offer=t.offer=replace(t.offer,expires_ns=limit,qualification_sha256=seal,
                               h1_adoption_sha256=approval.h1_adoption_sha256)
        w=replace(t.w,operation_hash="sha256:"+t.offer.digest())
        t.w=f.warrant=replace(w,approval_digest=approval_digest(w))
        c.r,c.args=t.compose()
        t.pending=digest(c.r)
        self.pins=n.Pins(":1.57",31,82,32,33,2100,t.ex.session_sha256,
                         t.ex.host.policy_sha256,c.q["body"]["evidence"]["platform"],
                         34,digest("seat"),digest("platform"),digest("collector"))
        self.b=t.backend()
        self.flow=n.NativeRound(self.b,self.pins,lambda:self.pins)
        self.addCleanup(self.flow.cancel)
        self.calls=0
        self.agent=dict(sender=self.pins.daemon,cookie=n.cookie_hash("offline-only"),
                        pending=t.pending,uid=t.ex.host.uid,caller_pid=32,subject_pid=t.ex.pid)
        self.flow.event("check",t.pending)

    def begin(self):
        self.flow.event("begin",self.agent)

    def paint(self):
        self.begin()
        self.flow.event("paint",dict(cookie=self.agent["cookie"],displayed_sha256=self.c.r["display_sha256"],
                                    shown=time.monotonic_ns()))

    def complete(self):
        self.paint()
        self.response=self.c.inputs(polkit_cookie_sha256=self.agent["cookie"])
        at=self.response["pam"]["body"]["authenticated_ns"]
        self.flow.event("completed",dict(cookie=self.agent["cookie"],gained=True,authenticated=at))

    def envelopes(self):
        self.complete()
        self.flow.event("result",(True,False,n.check_details(self.c.r)))
        t=self.t
        proof=dict(schema=n._PRESENTED,action=n.a._ACTION,pending_sha256=t.pending,
                   displayed_sha256=t.c.r["display_sha256"],offer_sha256=t.offer.digest(),
                   challenge_sha256=t.offer.challenge_sha256,session_sha256=t.ex.session_sha256,
                   polkit_cookie_sha256=self.flow.cookie,pam_receipt_sha256=digest(self.response["pam"]),
                   identity_uid=t.ex.host.uid,displayed_ns=self.flow.shown,authenticated_ns=self.flow.authenticated)
        item=n.Finished(self.response["value"],canonical_bytes(self.response["pam"]),self.response["owner"],
                        self.f._sign("pam",proof)[0],b"",t.pending,self.flow.cookie,self.flow.shown,
                        self.flow.authenticated,self.flow.returned)
        return replace(item,result=self.f._sign("platform",n.transcript(self.c.r,self.pins,item))[0])

    def finish(self):
        self.ev=self.envelopes()
        self.assertIsNone(self.flow.finish(self.ev))
        self.assertEqual(self.t.s.index,5)
        self.t.unused()

    def platform_decision(self,item):
        t=self.t
        # Reuse the sandbox's signed fixtures, without an installed registry or a live authority.
        from test_live44_custody import example,temporary_key
        _,trust,control,accounts,_,files,_=example()
        ex=item.value.execution
        record=self.c.e
        binding=dict(head=ex.release.head,tree=ex.release.tree,component_sha256=ex.component_sha256,
                     host_image_sha256=digest("offline image"),h1_subject_sha256=digest("offline binding"))
        pubs,identity=registry.reg.unpack(record,trust,control["h1_roles"])
        control.update(release=binding,identity_sha256=digest(identity))
        for role,pub in pubs.items():
            control["roles"][role]["fingerprint"]=registry.reg.fingerprint(pub)["raw_sha256"]
        roster=custody.roster(record,trust,control,accounts,binding,files,
                              sha256(ex.host.boot_id.encode("ascii")).hexdigest())
        target=registry.binding(record,trust,roster,custody.image.PARENT)
        fd,pub=self.enterContext(temporary_key())
        fingerprint=registry.reg.fingerprint(pub)["raw_sha256"]
        now=int(time.time())
        body=dict(schema=registry.REGISTRY,issuer_role="OWNER",generation=1,previous_sha256=None,
                  owner_key_sha256=fingerprint,binding=target,issued_at=now,expires_at=now+180,
                  members=[],revoked=dict(keys=[],identities=[],decisions=[]))
        signer=signed.issuer._SealedKey(self.f.verifier,pub,digest(record),registry.REGISTRY,fd)
        try:
            packet=json.loads(signer._seal(registry.REGISTRY,body))
        finally:
            signer.close()
        pin=dict(public_key=pub,fingerprint=fingerprint,owner_sha256=record["owner_sha256"],
                 host_sha256=record["host_sha256"],generation=1,registry_sha256=digest(packet))
        snapshot=(pin,packet,record,trust,roster,{})
        self.enterContext(patch.object(registry,"_snapshot",return_value=snapshot))
        self.enterContext(patch.object(registry,"RUN",self.c.fixture.readback.layout.center))
        current=registry.current(record,trust,roster,custody.image.PARENT,self.f.verifier)
        self.enterContext(patch.object(registry,"installed_current",return_value=current))
        manifest=decisions.h2(current,record,t.offer,ex,sha256(item.owner).hexdigest(),
                              sha256(item.result).hexdigest())
        return json.loads(self.f._sign("platform",manifest)[0])

    def install(self):
        def readback(start):
            return self.binding,None if start is None else core.marker_digest(self.ev.value,n.h._authorization(self.ev.value),start)
        t=self.t
        self.binding=core.context_digest(self.pins,self.c.q,self.ev)
        signed_decision=self.platform_decision(self.ev)
        self.service=core.GuardedCore(t.s,self.c.e,self.c.q,self.c.r,self.pins,self.ev,
                t.core.local_operator(Capability.OWNER_APPROVAL),t.core.local_operator(Capability.COMMIT),readback,
                signed_decision)
        self.addCleanup(self.service.revoke)

    def command(self,payload=None):
        self.calls+=1
        op="h-two-state" if payload is None else "h-two-claim"
        req=dict(nonce=digest(["test",self.calls]),offer_sha256=self.t.offer.digest(),payload=payload or {},
                 deadline_ns=self.t.offer.expires_ns)
        return digest([op,req]),self.service.request(op,req)

    def ready(self):
        self.finish()
        self.install()
        request,reply=self.command()
        result=n.a._verify_state(self.f.verifier,self.f.keys.guardian_issuer,n.a._CORE,reply,request,
                self.t.offer,"READY",time.monotonic_ns())
        self.assertEqual(result,self.t.w.digest().removeprefix("sha256:"))
        self.t.unused()

    def claim(self):
        self.start=time.monotonic_ns()
        self.payload=dict(started_ns=self.start,grant_sha256=self.service.endpoint.grant_sha256)
        self.packet=canonical_bytes(self.command(self.payload)[1])
        self.assertEqual(json.loads(self.packet)["body"]["warrant_receipt"],
                         self.t.ledger.inspect(self.t.reader,self.t.w))

    def follow(self,record):
        return core._Grant._follow_consumed(self.f.verifier,self.f.keys,self.t.offer,self.t.w,self.ev.owner,
                       self.service.auth,record,self.binding,self.command)

    def kill(self):
        self.t.governor.set_kill(self.t.core.local_operator(Capability.MANAGE),True)

    def test_external_completion_is_exact_and_one_use(self):
        item=self.envelopes()
        packets={name:json.loads(getattr(item,name)) for name in ("pam","owner","presentation","result")}
        self.assertEqual(self.flow.accept_signed(item.value,packets),item)
        self.t.unused()
        with self.assertRaises(PlatformHeld):self.flow.accept_signed(item.value,packets)
        self.assertTrue(self.flow.stop.is_set())

    def test_mixed_external_roles_terminal(self):
        item=self.envelopes()
        data={name:json.loads(getattr(item,name)) for name in ("pam","owner","presentation","result")}
        with self.assertRaisesRegex(PlatformHeld,"TRANSCRIPT_CHANGED"):
            self.flow.accept_signed(item.value,dict(data,owner=data["pam"]))
        self.assertIsNone(self.flow.finished)
        self.assertTrue(self.flow.stop.is_set())
        self.t.unused()

    def test_finish_wire_requires_original_launch_and_verified_transcript(self):
        from runtime.host_authority_platform.launch_contract import control_frame,decode_control
        from dataclasses import asdict
        self.finish()
        launch=dict(readback=json.loads(n.h._json_bytes(asdict(self.ev.value))),
                   challenge_sha256=self.t.offer.challenge_sha256,policy_epoch=self.t.offer.policy_epoch,
                   warrant=self.t.w.to_dict(),owner=json.loads(self.ev.owner),pam=json.loads(self.ev.pam))
        frame=core.finish_frame(self.c.r,self.pins,self.ev)
        kind,data=decode_control(control_frame("h-two-finish",frame))
        self.assertEqual(kind,"h-two-finish")
        pending,pins,item=core.recover_finish(data,json.loads(canonical_bytes(launch)),self.t.s)
        self.assertEqual((digest(pending),pins,item),(digest(self.c.r),self.pins,self.ev))
        n.verify_result(self.f.verifier,self.c.e,self.c.q,pending,pins,item)
        with self.assertRaises(PlatformHeld):
            core.recover_finish(data,dict(launch,policy_epoch=101010),self.t.s)
        data["result"]["body"]["displayed_ns"]+=1
        _,_,item=core.recover_finish(data,launch,self.t.s)
        with self.assertRaises(_Held):
            n.verify_result(self.f.verifier,self.c.e,self.c.q,pending,pins,item)

    def test_start_consumed_before_operator_response(self):
        from runtime.host_authority_platform.launch_contract import control_frame,decode_control
        from unittest.mock import Mock
        self.ready()
        service=self.service
        # Simulated parent RPC only. Claim, ledger, signatures and STOP gate remain real.
        readback=service.readback
        channel=object.__new__(core.SupervisorReadback)
        channel.binding,channel.link=self.binding,Mock()
        service.readback=channel
        out=[]
        def record(kind,msg,deadline):
            out.append(decode_control(control_frame(kind,msg)))
        channel.link.send.side_effect=record
        op=object.__new__(core.ControlLink)
        op.close=Mock()
        op.send=record
        when=time.monotonic_ns()
        payload=dict(started_ns=when,grant_sha256=service.endpoint.grant_sha256)
        req=dict(nonce=digest("command"),offer_sha256=self.t.offer.digest(),payload=payload,
                 deadline_ns=when+core.ACTIVE_NS)
        op.receive=lambda *_:("h-two-claim",req,())
        with patch.object(core,"check_peer"),patch.object(core.SupervisorReadback,"__call__",side_effect=readback):
            service.serve_one(op)
        self.assertEqual([k for k,_ in out],["h-two-start","h-two-reply"])
        self.assertEqual(out[0][1]["claim"],out[1][1]["payload"])
        self.assertEqual(out[0][1]["start"]["body"]["started_ns"],when)
        with self.assertRaises(PlatformHeld):service.observation_record()

    def test_expired_operator_rpc_never_reaches_claim_or_supervisor(self):
        from unittest.mock import Mock
        self.ready()
        service=self.service
        channel=object.__new__(core.SupervisorReadback)
        channel.binding,channel.link=self.binding,Mock()
        service.readback=channel
        op=Mock()
        now=time.monotonic_ns()
        payload=dict(started_ns=now,grant_sha256=service.endpoint.grant_sha256)
        req=dict(nonce=digest("expired"),offer_sha256=self.t.offer.digest(),payload=payload,deadline_ns=now)
        op.receive.return_value=("h-two-claim",req,())
        with patch.object(core,"check_peer"), self.assertRaisesRegex(PlatformHeld,"CORE_REQUEST_EXPIRED"):
            service.serve_one(op)
        self.assertTrue(service.stop.is_set())
        channel.link.send.assert_not_called()
        op.send.assert_not_called()
        self.t.unused()

    def test_complete_real_ledger_once_observer_same_clock(self):
        self.ready()
        self.claim()
        observer,packet=self.follow(self.service.observation_record())
        self.assertEqual(packet,self.packet)
        self.assertEqual(observer.started_ns,self.start)
        self.assertEqual(observer.active_ns,self.start+80*n.a.SECOND)
        self.assertEqual(observer.cleanup_ns,self.start+90*n.a.SECOND)
        observer.check()
        with self.assertRaisesRegex(_Held,"ATTEMPT_CONSUMED"):
            observer.claim(lambda *_: self.fail("redispatch"))
        self.kill()
        with self.assertRaises((_Held,PlatformHeld)):observer.check()
        self.assertTrue(self.service.endpoint.terminal)

    def test_signed_registry_withdrawn_before_claim(self):
        self.ready()
        (registry.RUN/"STOP").touch()
        with self.assertRaises(_Held):
            self.claim()
        self.assertTrue(self.service.stop.is_set())
        self.t.unused()

    def test_replay_claim_held(self):
        self.ready()
        self.claim()
        with self.assertRaises(PlatformHeld):self.command(self.payload)
        self.assertTrue(self.service.uncertain)

    def test_revocation_between_approval_and_consumption(self):
        self.ready()
        old=self.t.ledger.approve
        def approve(*args):
            receipt=old(*args)
            self.service.revoke()
            return receipt
        with patch.object(self.t.ledger,"approve",side_effect=approve):
            with self.assertRaises(PlatformHeld):self.claim()
        self.assertTrue(self.service.uncertain)
        self.assertIsNone(self.t.ledger.inspect(self.t.reader,self.t.w))
        with self.assertRaises(PlatformHeld):self.command()

    def test_uncertain_commit_is_not_replayed(self):
        self.ready()
        with patch.object(self.t.ledger,"consume",side_effect=CommitOutcomeUnknown()) as call:
            with self.assertRaisesRegex(_Held,"UNKNOWN"):self.claim()
            with self.assertRaises(PlatformHeld):self.command(self.payload)
            self.assertEqual(call.call_count,1)
        self.assertTrue(self.service.uncertain)

    def test_dbus_sender_or_identity_mismatch(self):
        d={"polkit.caller-pid":"32","polkit.subject-pid":str(self.t.ex.pid)}
        args=(n.a._ACTION,n.check_details(self.c.r)["polkit.message"],"",d,"opaque",
              [("unix-user",{"uid":self.t.ex.host.uid})])
        with self.assertRaises(PlatformHeld):n.begin_fields(self.c.r,32,(args[0],"other",*args[2:]))
        with self.assertRaises(PlatformHeld):n.begin_fields(self.c.r,32,(*args[:3],{},*args[4:]))
        self.assertEqual(n.begin_fields(self.c.r,32,args),sha256(b"opaque").hexdigest())
        with self.assertRaises(PlatformHeld):n.begin_fields(self.c.r,31,args)
        with self.assertRaises(PlatformHeld):n.begin_fields(self.c.r,32,(*args[:-1],[("unix-user",{"uid":0})]))
        with self.assertRaises(PlatformHeld):self.flow.event("begin",dict(self.agent,sender=":1.999"))
        with self.assertRaises(PlatformHeld):self.begin()

    def test_cached_or_retained_not_fresh(self):
        self.complete()
        with self.assertRaises(PlatformHeld):
            self.flow.event("result",(True,False,{"polkit.temporary_authorization_id":"cache"}))
        self.t.unused()

    def test_pam_failure_terminates(self):
        self.paint()
        with self.assertRaises(PlatformHeld):
            self.flow.event("completed",dict(cookie=self.flow.cookie,gained=False,authenticated=time.monotonic_ns()))
        self.t.unused()

    def test_policy_or_daemon_drift(self):
        self.paint()
        self.pins=replace(self.pins,daemon=":1.58")
        with self.assertRaises(PlatformHeld):self.flow.live()


    def test_pam_attestor_and_independent_platform_envelopes(self):
        import ctypes
        import fcntl
        from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey
        from runtime.host_authority_platform.launch_contract import control_frame, decode_control
        from unittest.mock import Mock
        item=self.envelopes()
        der=signed._openssl("pkey","-in",self.f.private_keys["pam"],"-outform","DER")
        fd=ctypes.CDLL(None,use_errno=True).memfd_create(b"test-pam-not-host",3)
        self.assertGreater(fd,2)
        try:
            self.assertEqual(os.write(fd,der[-32:]),32)
            fcntl.fcntl(fd,1033,15)
            key=_SealedKey(self.f.verifier,self.c.e["pam_public_key"],digest(self.c.e),n.a._PAM,fd)
        finally:
            os.close(fd)
        self.addCleanup(key.close)
        events=dict(begin=self.agent,
                    paint=dict(cookie=item.cookie,shown=item.shown,displayed_sha256=self.c.r["display_sha256"]),
                    completed=dict(cookie=item.cookie,gained=True,authenticated=item.authenticated))
        seen={}
        for kind,data in events.items():
            receipts._events(kind,data,self.pins,self.t.ex,self.c.r,seen,time.monotonic_ns())
            seen[kind]=data
        proof=receipts._receipts(key,self.t.ex,self.c.r,events)
        self.assertEqual(proof,dict(pam=json.loads(item.pam),presentation=json.loads(item.presentation)))
        pam,platform=Mock(),Mock()
        authority=self.platform_decision(item)
        replies=[]
        def receive(link,kind,limit,guard):
            guard()
            if link is pam:
                self.assertEqual(kind,"native-proof")
                return proof
            self.assertIs(link,platform)
            replies.append(kind)
            if kind=="native-authority":
                self.assertEqual(decode_control(control_frame(kind,authority)),(kind,authority))
                return authority
            self.assertEqual(kind,"native-signed")
            label,row,_=platform.send.call_args.args
            self.assertEqual(label,"native-decision")
            self.assertEqual(decode_control(control_frame(label,row)),(label,row))
            self.assertEqual(row["pending"],digest(self.c.r))
            return dict(request=digest(row),owner=json.loads(item.owner),result=json.loads(item.result))
        with patch.object(receipts,"_receive",side_effect=receive):
            ev=receipts._finish(self.flow,pam,platform,item.value.layout,item.value.h1,events)
        self.assertEqual(ev,item)
        self.assertEqual(replies,["native-authority","native-signed"])
        self.assertEqual(self.flow.decision_id,authority["body"]["decision_id"])
        self.t.unused()

    def test_drain_proof_binds_fence_profile_and_mount(self):
        now=time.monotonic_ns()
        grant,group,ports=map(digest,("grant","groups","ports"))
        facts=dict(grant=grant,groups=group,ports=ports,profile=[9,12],mount=51)
        body=dict(schema=supervisor.DRAIN,read_ns=now,measurement=digest("measurement"),
                  fenced_ns=now-1,**facts)
        proof=json.loads(self.f._sign("kernel",body)[0])
        row=dict(facts,proof=proof,fenced=now-1)
        args=(self.f.keys.kernel_witness,self.f.verifier,grant,group,ports,[9,12],51)
        collector._verify_drain(row,*args)
        for changes in (dict(profile=[9,13]),dict(mount=3),dict(fenced=now),dict(grant=digest("other"))):
            with self.subTest(changes=changes), self.assertRaises(PlatformHeld):
                collector._verify_drain(dict(row,**changes),*args)
        with self.assertRaises(_Held):
            collector._verify_drain(dict(row,proof=json.loads(self.f._sign("assessor",body)[0])),*args)

    def test_wrong_role_and_credentialless_seat_cannot_alias_operator(self):
        self.pins.check(self.t.ex,self.c.e)
        for change in (dict(seat_pid=self.t.ex.pid),dict(seat_pid=self.pins.agent_pid),
                       dict(agent_uid=self.t.ex.host.uid),dict(platform_sha256=self.pins.collector_sha256)):
            with self.subTest(change=change), self.assertRaises(PlatformHeld):
                replace(self.pins,**change).check(self.t.ex,self.c.e)
