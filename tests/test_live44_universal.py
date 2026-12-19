"""Offline contract tests for the attached registry. No system enrollment, PAM, H1 probe or browser."""
from contextlib import ExitStack
from dataclasses import asdict, replace
from hashlib import sha256
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_live44_custody as fixture
import test_live44_h2_native_evidence as tests
from runtime.host_authority_platform.wire import digest, canonical_bytes
from runtime.host_authority_platform.launch_contract import control_frame, decode_control
from runtime.host_authority_platform.authentication import LIBCRYPTO
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_issuer as issuer
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _ISSUER
from runtime.mobile_gateway.owner_delegation import ApprovalBinding
from runtime.core_admission import Capability
from runtime.mission.warrant import WarrantError

with patch.object(sys,"path",[str(fixture.MODULES),str(fixture.MODULES.parent),*sys.path]):
    import live44_decisions as d
    import live44_registry as r
    import live44_review as review
    import live44_prompt as prompt
    import native_flow
    import live44_custody as roles
    import h1_reservation
    import native_dispatch
    import prepare_live44_registry as cli

DENIED = fixture.DENIED
BOOT = fixture.BOOT


def spki():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    public = ec.generate_private_key(ec.SECP256R1()).public_key()
    return public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)


class Authority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack=cls.enterClassContext(ExitStack())
        cls.keys={k:stack.enter_context(fixture.temporary_key()) for k in (*r.reg.ROLES,"root","member")}
        cls.images=LIBCRYPTO.read_bytes()

    def setUp(self):
        stack=self.enterContext(ExitStack())
        self.enterContext(patch("runtime.host_authority_platform.supervisor._root_bytes",return_value=self.images))
        rec,trust,control,accounts,bound,files,_=fixture.example()
        _,identity=r.reg.unpack(rec,trust,control["h1_roles"])
        self.pubs={k:self.keys[k][1] for k in r.reg.ROLES}
        for role,pub in self.pubs.items():
            control["roles"][role]["fingerprint"]=r.reg.fingerprint(pub)["openssh"]
        release=d.h._Release(bound["head"],bound["tree"],digest("ci-publication"),digest("ci"),digest("files"))
        self.wall=int(time.time())
        self.member=dict(identity_sha256=digest("fixture member"),role="REVIEW_HELPER",
                         fingerprint=r.reg.fingerprint(self.keys["member"][1])["raw_sha256"],
                         scopes=["EVIDENCE_READ","H1_PREPARE"])
        self.data=dict(schema=cli.FORMAT,release=asdict(release),identity=identity,provider=control["provider"],
                       h1_roles=control["h1_roles"],roles=control["roles"],accounts=accounts,
                       members=[self.member],generation=1,previous_sha256=None,issued_at=self.wall-1,
                       expires_at=self.wall+1000,revoked=dict(identities=[],keys=[],decisions=[]))
        self.op={k:rec[k] for k in ("operator_uid","operator_gid","libcrypto_sha256")}
        self.root=self.keys["root"][1]
        self.pin=r.reg.fingerprint(self.root)["raw_sha256"]
        self.measure=(bound["component_sha256"],bound["host_image_sha256"],files)
        self.docs=self.subjects()
        self.rec,self.trust,self.roster,self.body,self.release_body=self.docs
        self.verifier=d.a.SignatureVerifier(self.rec)
        self.owner=self.sign("root",self.body)
        self.assessor=self.sign("assessor",self.release_body)
        self.output=cli.verified(self.docs,self.owner,self.root,self.assessor,self.wall)
        self.anchor=self.output["live44-owner.json"]
        self.snapshot=(self.anchor,self.owner,self.rec,self.trust,self.roster,self.assessor)
        self.folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(r,"RUN",self.folder))
        stack.enter_context(patch.object(r.linux,"boot_id",return_value=BOOT))
        stack.enter_context(patch.object(r,"_snapshot",side_effect=lambda:self.snapshot))
        self.current=self.readback()

    def readback(self):
        return r.current(self.rec,self.trust,self.roster,roles.image.PARENT,self.verifier)

    def subjects(self):
        return cli.subjects(self.data,self.pubs,self.op,self.root,self.pin,[self.keys["member"][1]],
                            BOOT,self.measure,self.wall)

    def sign(self,role,body):
        fd,pub=self.keys[role]
        key=issuer._SealedKey(self.verifier,pub,digest(self.rec),body["schema"],fd)
        try:
            return json.loads(key._seal(body["schema"],body))
        finally:
            key.close()

    def test_public_projection_and_export_formats(self):
        self.assertEqual(len(self.output),6)
        self.assertEqual(len(self.body["binding"]["technical"]),7)
        self.assertEqual(self.rec["keys"]["owner_platform"],self.pubs["owner_platform"])
        self.assertEqual(self.trust["SOL"],self.pubs["reviewer_2"])
        self.assertEqual(self.trust["MUSE"],self.pubs["reviewer_1"])
        from cryptography.hazmat.primitives import serialization as codec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.root))
        for mode,fmt in ((codec.Encoding.PEM,codec.PublicFormat.SubjectPublicKeyInfo),
                         (codec.Encoding.OpenSSH,codec.PublicFormat.OpenSSH)):
            self.assertEqual(cli.decode_pub(key.public_bytes(mode,fmt)),self.root)
        for malformed in (b"PRIVATE KEY",bytes(32),b"ssh-rsa bogus"):
            with self.assertRaises(DENIED):
                cli.decode_pub(malformed)

    def test_seven_well_separated_holders(self):
        for role in r.reg.ROLES:
            with patch.dict(self.pubs,{role:self.root}):
                with self.assertRaises(DENIED):
                    self.subjects()
        self.data["roles"]["pam"]["custodian_sha256"]=self.data["roles"]["assessor"]["custodian_sha256"]
        with self.assertRaisesRegex(fixture.PlatformHeld,"CUSTODY"):
            self.subjects()

    def test_role_scope_revocation_and_identity(self):
        m=self.member
        args=(m["identity_sha256"],m["role"],"H1_PREPARE",self.wall)
        self.assertEqual(r.principal(self.body,*args),self.keys["member"][1])
        for pos,val in ((0,digest("other")),(1,"owner_platform"),(1,"MUSE"),(2,"H2_PREPARE"),
                        (3,self.body["expires_at"])):
            changed=list(args)
            changed[pos]=val
            with self.assertRaises(DENIED):
                r.principal(self.body,*changed)
        for category,value in (("identities",m["identity_sha256"]),("keys",m["fingerprint"])):
            with patch.dict(self.body["revoked"],{category:[value]}):
                with self.assertRaises(DENIED):
                    r.principal(self.body,*args)
        for role in ("GUARDIAN_ISSUER","REVIEWER_1","PAM","OWNER","CORE","KERNEL_WITNESS"):
            with patch.dict(m,role=role):
                with self.assertRaises(DENIED):
                    self.subjects()

    def test_root_cannot_replace_assessor_or_reviewers(self):
        for role in ("root","member","reviewer_1"):
            with self.assertRaises(DENIED):
                cli.verified(self.docs,self.owner,self.root,self.sign(role,self.release_body),self.wall)
        with self.assertRaises(DENIED):
            cli.verified(self.docs,self.sign("assessor",self.body),self.root,self.assessor,self.wall)
        with self.assertRaises(DENIED):
            self.pin=digest("not the fingerprint")
            self.subjects()
        for field in ("host_sha256","owner_sha256","registry_sha256"):
            with patch.dict(self.anchor,{field:digest("different")}):
                with self.assertRaises(DENIED):
                    self.readback()

    def test_protected_generation_stop_and_invalid_signature(self):
        self.current.check()
        with patch.dict(self.anchor,generation=2):
            with self.assertRaises(DENIED):
                self.readback()
            with self.assertRaises(DENIED):
                self.current.check()
        with patch.dict(self.owner,signature="0"*128):
            with self.assertRaises(DENIED):
                self.readback()
        (self.folder/"STOP").touch()
        with self.assertRaises(DENIED):
            self.current.check()

    def test_signed_revocation_and_rollback(self):
        current=(self.anchor,self.owner)
        self.data.update(generation=2,previous_sha256=digest(self.owner),
                         revoked=dict(keys=[],identities=[],decisions=[digest("withdrawn")]))
        docs=self.subjects()
        next_owner=self.sign("root",docs[3])
        accepted=cli.verified(docs,next_owner,self.root,self.assessor,self.wall,current)
        with self.assertRaises(DENIED):
            r.active(docs[3],self.wall,digest("withdrawn"))
        r.active(docs[3],self.wall,digest("not withdrawn"))
        with self.assertRaises(DENIED):
            cli.verified(docs,next_owner,self.root,self.assessor,self.wall)
        self.data.update(generation=3,previous_sha256=digest(next_owner),revoked=self.body["revoked"])
        old=(accepted["live44-owner.json"],next_owner)
        docs=self.subjects()
        with self.assertRaises(DENIED):
            cli.verified(docs,self.sign("root",docs[3]),self.root,self.assessor,self.wall,old)

    def test_no_privilege_from_approval_binding(self):
        transport=spki()
        approval=ApprovalBinding(digest("scope"),self.rec["host_sha256"],sha256(transport).hexdigest(),
                  base64.b64encode(spki()).decode(),base64.b64encode(transport).decode(),fixture.TEST_HEAD,
                  digest("capsule"),digest("instance"),1,1)
        m=self.member
        args=(m["role"],m["identity_sha256"],"H1_PREPARE",digest("request"),digest("challenge"))
        body=dict(schema=d.PROPOSAL,registry_sha256=self.current.seal,identity_sha256=args[1],role=args[0],
                  action=args[2],approval=approval.review_fields(),request_sha256=args[3],
                  challenge_sha256=args[4],authorizes=False)
        packet=canonical_bytes(self.sign("member",body))
        self.assertIs(d.preparation(self.verifier,self.current,packet,approval,*args)["authorizes"],False)
        for changed in (replace(approval,epoch=2),replace(approval,source_sha="f"*40)):
            with self.assertRaises(DENIED):
                d.preparation(self.verifier,self.current,packet,changed,*args)
        with self.assertRaises(DENIED):
            d.preparation(self.verifier,self.current,canonical_bytes(self.sign("root",body)),approval,*args)

    def test_exact_case_digest_only(self):
        from runtime.browser_agent.sparkhat_browser._h2_http import _load_cases
        from runtime.browser_agent.sparkhat_browser._h2_broker import _CaseReceipt, _BrowserWitness
        from runtime.memory_patch.contracts.serialization import canonical_sha256
        receipts=[]
        for step in _load_cases()["ordered_steps"]:
            row={"format_test_only":step["id"]}
            key=_BrowserWitness(step["id"],canonical_sha256(step["vector"]),canonical_sha256(row),row)
            receipts.append(_CaseReceipt(step["id"],None,None,key,None))
        self.assertEqual(len(native_dispatch._cases_sha256(receipts)),64)
        for changed in (receipts[:-1],receipts[::-1],receipts[:-1]+receipts[:1]):
            with self.assertRaises(DENIED):
                native_dispatch._cases_sha256(changed)
        receipts[0].browser.record["extra"]=True
        with self.assertRaises(DENIED):
            native_dispatch._cases_sha256(receipts)

    def test_public_input_folder_roundtrip(self):
        from cryptography.hazmat.primitives import serialization as codec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for role,public in {**self.pubs,"owner":self.root,"member-0":self.keys["member"][1]}.items():
            key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
            (self.folder/(role+".pub")).write_bytes(key.public_bytes(codec.Encoding.PEM,codec.PublicFormat.SubjectPublicKeyInfo))
        (self.folder/"registration.json").write_bytes(canonical_bytes(self.data))
        for filename,value in (("owner",self.owner),("assessor",self.assessor)):
            (self.folder/(filename+".signed.json")).write_bytes(canonical_bytes(value))
        for f in self.folder.iterdir():
            f.chmod(0o600)
        operator=dict(self.op,operator_uid=os.getuid(),operator_gid=os.getgid())
        docs=cli.subjects(self.data,self.pubs,operator,self.root,self.pin,[self.keys["member"][1]],
                          BOOT,self.measure,self.wall)
        owner=self.sign("root",docs[3])
        assessor=self.sign("assessor",docs[4])
        (self.folder/"owner.signed.json").write_bytes(canonical_bytes(owner))
        (self.folder/"assessor.signed.json").write_bytes(canonical_bytes(assessor))
        with (patch.object(cli,"_root_bytes",return_value=self.images),
              patch.object(cli,"measured",return_value=self.measure),
              patch.object(r,"ANCHOR",self.folder/"none1"), patch.object(r,"PUBLIC",self.folder/"none2")):
            pins=cli.capture(self.folder,self.pin,"prepare")
            self.assertEqual(pins["owner.message"],[r.REGISTRY,docs[3]])
            self.assertEqual(pins["assessor.message"],[roles.image.DOMAIN,docs[4]])
            self.assertEqual(cli.capture(self.folder,self.pin,"verify"),
                             cli.verified(docs,owner,self.root,assessor,self.wall))
            (self.folder/"STOP").touch()
            with self.assertRaises(DENIED):
                cli.capture(self.folder,self.pin,"verify")

    def test_expiry_duplicate_fields_and_origin(self):
        for changes in (dict(expires_at=self.wall),dict(issued_at=self.wall+1),dict(generation=True),
                        dict(previous_sha256=digest("wrong"))):
            with patch.dict(self.data,changes):
                with self.assertRaises(DENIED):
                    self.subjects()
        with self.assertRaises(DENIED):
            cli.parse(b'{"token":1,"token":2}')
        with patch.dict(self.data["release"],head=roles.image.PARENT):
            with self.assertRaises(DENIED):
                self.subjects()
        with patch.dict(self.data["roles"]["reviewer_1"],fingerprint=self.pin):
            with self.assertRaises(DENIED):
                self.subjects()

    def context(self):
        session=tests.NativeEvidenceTests("runTest")
        self.addCleanup(session.doCleanups)
        session.keys=d.a._check_enrollment(self.rec)
        session.setUp()
        original=session.readback
        host=d.h._HostContext(self.rec["host_sha256"],BOOT,self.op["operator_uid"],self.op["operator_gid"],
                              self.rec["policy_sha256"])
        ex=replace(original.execution,release=d.h._Release(**self.data["release"]),host=host,
                   owner_sha256=self.rec["owner_sha256"],component_sha256=self.measure[0])
        now=time.monotonic_ns()
        approval=replace(original.approval,execution=ex,write_close_mode=d.TRANSPORT,
                         issued_ns=now-10**9,expires_ns=now+120*10**9)
        layout=replace(original.layout,sol_sha256=self.rec["sol_sha256"],muse_sha256=self.rec["muse_sha256"])
        session._bind_offer(replace(original,execution=ex,approval=approval,layout=layout))
        return session

    def window(self):
        ex=self.context().readback.execution
        subject=xf.subject(ex.release,ex.component_sha256)
        now=time.monotonic_ns()
        pair={"SOL":{},"MUSE":{}}
        expected=review._adoption_material(self.rec,subject,pair,ex.session_sha256,BOOT,now+90*10**9)
        req=dict(expected,opened_ns=now,opened_unix_ns=time.time_ns(),challenge_sha256=digest("pending"),
                 deadline_ns=now+50*10**9)
        row=prompt._row(req,subject,pair,{"test":True},ex.pid,ex.start_ticks,"offline","c9")
        pending=prompt._transport(ex,row,subject)
        pins=native_flow.Pins(":1.57",31,82,32,33,2100,ex.session_sha256,ex.host.policy_sha256,
                              digest("surface"),34,digest("seat"),digest("platform"),digest("collector"))
        pins.check(ex,self.rec)
        return prompt.H1Window(pins,ex,pending,self.current.check)

    def shown(self,flow):
        flow.event("check",flow.bound)
        cookie=digest("offline cookie")
        flow.event("begin",dict(sender=flow.pins.daemon,cookie=cookie,pending=flow.bound,
                    uid=flow.ex.host.uid,caller_pid=flow.pins.supervisor_pid,subject_pid=flow.ex.pid))
        flow.event("paint",dict(cookie=cookie,displayed_sha256=flow.pending["display_sha256"],
                               shown=time.monotonic_ns()))
        return cookie

    def test_h1_native_transcript_only_at_real_order_boundary(self):
        flow=self.window()
        row=flow.pending["adoption"]
        self.assertEqual(prompt.adoption_display(flow.pending),xf.display(row["request"],flow.pending["subject"]))
        cookie=self.shown(flow)
        flow.event("completed",dict(cookie=cookie,gained=True,authenticated=time.monotonic_ns()))
        flow.event("result",(True,False,prompt.details(row)))
        self.assertEqual(flow.step,"finish")
        pam=prompt.pam_body(flow.pending,flow.events)
        self.assertEqual(pam["schema"],xf.PAM)
        self.assertEqual(pam["request_sha256"],digest(row["request"]))
        self.assertNotEqual(pam["action"],d.a._ACTION)
        with self.assertRaises(DENIED):
            flow.event("result",(True,False,prompt.details(row)))
        self.assertTrue(flow.stop.is_set())

    def test_h1_no_interleaving_or_cached_return(self):
        for error in ("cached","rejected","wrong_role","early","loss","stop","session"):
            with self.subTest(error=error):
                flow=self.window()
                cookie=self.shown(flow)
                row=flow.pending["adoption"]
                with self.assertRaises(DENIED):
                    if error=="early":
                        flow.event("result",(True,False,prompt.details(row)))
                    if error=="loss":
                        flow.event("completed",dict(cookie=digest("another"),gained=True,authenticated=time.monotonic_ns()))
                    if error=="stop":
                        flow.cancel()
                    if error=="session":
                        row["session_id"]="different"
                    flow.event("completed",dict(cookie=cookie,gained=True,authenticated=time.monotonic_ns()))
                    flow.event("result",(error!="rejected",error=="cached",{} if error=="wrong_role" else prompt.details(row)))
                self.assertTrue(flow.stop.is_set())

    def test_h1_display_and_workspace_must_fail_closed(self):
        flow=self.window()
        altered=dict(flow.pending,display_sha256=digest("another"))
        with self.assertRaises(DENIED):
            prompt.adoption_display(altered)
        with self.assertRaises(DENIED):
            prompt.preflight_seat(None,flow.ex,None,self.rec)
        with self.assertRaises(DENIED):
            prompt.fresh_auth(None,flow.ex,{},None,None,threading.Event(),self.current.check)

    def test_h1_v2_detached_proof_one_reservation_and_no_h2(self):
        ex=self.context().readback
        subject=xf.subject(ex.execution.release,ex.execution.component_sha256)
        now=time.monotonic_ns()
        exp=now+150*10**9
        pair={code:self.sign(role,review._body(self.rec,code,digest(subject),BOOT,now-1,exp))
              for code,role in self.data["h1_roles"].items()}
        pair,rows=review._pair(canonical_bytes(pair),self.rec,self.trust,digest(subject),BOOT,now)
        expected=review._adoption_material(self.rec,subject,pair,ex.execution.session_sha256,BOOT,exp)
        start,wall=time.monotonic_ns(),time.time_ns()
        req=dict(expected,opened_ns=start,opened_unix_ns=wall,challenge_sha256=digest("test challenge"),
                 deadline_ns=start+30*10**9)
        fd=os.open(self.folder,os.O_DIRECTORY|os.O_RDONLY)
        self.addCleanup(os.close,fd)
        stamp=h1_reservation._reserve(fd,req)
        with self.assertRaises(FileExistsError):
            h1_reservation._reserve(fd,req)
        reservation=self.sign("assessor",stamp)
        auth=dict(schema=xf.PAM,action=xf.ACTION,request_sha256=digest(req),reservation_sha256=digest(reservation),
                  displayed_sha256=sha256(xf.display(req,subject)).hexdigest(),displayed_ns=stamp["reserved_ns"]+1,
                  authenticated_ns=stamp["reserved_ns"]+2,session_sha256=req["session_sha256"],
                  polkit_cookie_sha256=digest("test cookie"),identity_uid=req["uid"],active=True,local=True,
                  cached=False,fallback_admin=False,authentication="fresh_auth_self")
        pam=self.sign("pam",auth)
        review._check_attestations(req,subject,stamp,digest(reservation),auth,time.monotonic_ns())
        ns=time.monotonic_ns()
        owner=dict(schema=xf.OWNER,request_sha256=digest(req),new_xfce_auth_sha256=digest(pam),
                   decision="ADOPTED_H1_FOR_EXACT_TARGET_ONLY",decided_ns=ns,decided_unix_ns=wall+ns-start,
                   scope=xf.SCOPE,grants_h2=False,replay=False)
        acceptance=self.sign("owner_platform",owner)
        proof=dict(kind=xf.KIND,request=req,reviews=pair,reservation=reservation,
                   new_xfce_auth=pam,new_xfce_acceptance=acceptance)
        historical=replace(ex.execution.release,**xf.OBSERVED)
        prior=d.h._XfceHistory(historical,ex.execution.host,"OFFLINE",digest("probe"),digest("card"),
                  digest("text"),digest(proof),*list(xf.HISTORY.values())[:4],digest("observer"))
        transfer=d.h._H1Transfer(ex.execution.release,xf.HISTORY["prior_adoption"],xf.SCOPE)
        accepted=d.h._AdoptedH1(prior,rows["SOL"],rows["MUSE"],self.rec["owner_sha256"],digest(acceptance),
                                owner["decision"],ns,exp,transfer)
        value=replace(ex,h1=accepted)
        self.assertEqual(xf.verify(value,self.verifier,self.rec,self.trust,proof,time.monotonic_ns()),digest(subject))
        body=d.h1(self.current,self.rec,req,digest(pam),digest(acceptance))
        packet=self.sign("owner_platform",body)
        self.assertFalse(body["limits"]["grants_h2"])
        self.assertEqual(decode_control(control_frame("h-one-authority",packet))[1],packet)
        with patch.object(r,"installed_current",return_value=self.current), patch("h2_recovery._read",
                side_effect=self._offline_read()):
            self.assertEqual(d.archive_h1(fd,proof,self.verifier,self.rec,packet),digest(packet))
            self.assertEqual(d.archive_h1(fd,proof,self.verifier,self.rec),digest(packet))
            with self.assertRaises(FileExistsError):
                d.archive_h1(fd,proof,self.verifier,self.rec,packet)
        with patch.object(xf.time,"monotonic_ns",return_value=req["deadline_ns"]):
            with self.assertRaises(DENIED):
                d.verify(self.current,self.verifier,self.rec,packet,body)
        with self.assertRaises(DENIED):
            d.h1(self.current,self.rec,dict(req,action=d.a._ACTION),digest(pam),digest(acceptance))
        with self.assertRaises(DENIED):
            xf.verify(value,self.verifier,self.rec,self.trust,dict(proof,reviews={}),time.monotonic_ns())

    @staticmethod
    def _offline_read():
        from h2_recovery import _read
        def read(fd,name,mode,uid):
            if uid!=0:
                raise AssertionError("host history must require root")
            return _read(fd,name,mode,os.geteuid())
        return read

    def h2_material(self):
        session=self.context()
        owner=self.sign("owner_platform",session.owner_body)
        offer=session.offer
        body=d.h2(self.current,self.rec,offer,session.readback.execution,digest(owner),digest("test transcript"))
        manifest=self.sign("owner_platform",body)
        return session,owner,body,manifest

    def test_h2_refuses_wrong_scope_session_release_limits_key_and_nonce(self):
        session,_,body,packet=self.h2_material()
        for kind in ("native-authority","h-two-authority"):
            self.assertEqual(decode_control(control_frame(kind,packet)),(kind,packet))
        self.assertEqual(d.verify(self.current,self.verifier,self.rec,packet,body),digest(packet))
        for delta in (dict(action=xf.ACTION),dict(subject_role="CORE"),dict(issuer_role="guardian_issuer"),
                      dict(expires_ns=1),dict(session_id=digest("other")),dict(host_id=digest("other")),
                      dict(release=dict(body["release"],parent="0"*40)),dict(one_time=False),
                      dict(nonce="0"*32),dict(limits=dict(body["limits"],synthetic_gets=4))):
            with self.assertRaises(DENIED):
                d.verify(self.current,self.verifier,self.rec,self.sign("owner_platform",dict(body,**delta)),body)
        for role in ("root","member","reviewer_1","guardian_issuer"):
            with self.assertRaises(DENIED):
                d.verify(self.current,self.verifier,self.rec,self.sign(role,body),body)
        with self.assertRaises(DENIED):
            d.verify(self.current,self.verifier,self.rec,packet,body,archived=True)
        for changed in (replace(session.offer,head="e"*40),replace(session.offer,execution_sha256=digest("other"))):
            with self.assertRaises(DENIED):
                d.h2(self.current,self.rec,changed,session.readback.execution,digest("owner"),digest("result"))

    def guardian(self):
        session,owner,body,packet=self.h2_material()
        core,ledger,gov=session._protected_test_store()
        fd,_=self.keys["guardian_issuer"]
        signer=issuer._RoleSigner(self.verifier,session.keys,_ISSUER,fd)
        self.addCleanup(signer.close)
        service=issuer._GuardianH2Issuer(gov,ledger,signer)
        self.enterContext(patch.object(issuer,"boot_id",return_value=BOOT))
        reader,approver,committer=(core.local_operator(k) for k in (
            Capability.READ,Capability.OWNER_APPROVAL,Capability.COMMIT))
        args=dict(reader=reader,approver=approver,committer=committer)
        def recheck():
            d.verify(self.current,self.verifier,self.rec,packet,body)
        return session,canonical_bytes(owner),body,packet,service,args,recheck

    def test_bound_claim_atomic_replay_stop_and_signed_cleanup(self):
        session,owner,body,packet,service,args,recheck=self.guardian()
        offer,warrant=session.offer,session.warrant
        start=time.monotonic_ns()
        claim=service.claim(offer,warrant,owner,**args,recheck=recheck)
        seal=service.check_active(offer,warrant,owner,claim,args["reader"])
        with self.assertRaises(WarrantError):
            service.claim(offer,warrant,owner,**args,recheck=recheck)
        core=SimpleNamespace(prompt=SimpleNamespace(offer=offer,warrant=warrant,reader=args["reader"]),
            endpoint=SimpleNamespace(packet=claim,terminal=True),evidence=SimpleNamespace(owner=owner),
            service=service,authority=self.current,decision_id=body["decision_id"],authority_packet=packet,
            stop=threading.Event(),sent=True,uncertain=False,start=start,
            receipt_attempted=False,decision_sha=digest(packet))
        retirement=digest("offline cleanup")
        stop=threading.Event()
        with self.assertRaises(DENIED):
            d.complete(core,retirement,stop,digest("case set"))
        core=SimpleNamespace(**dict(vars(core),receipt_attempted=False))
        core.stop.set()
        receipt=d.complete(core,retirement,stop,digest("case set"))
        self.assertEqual(receipt["body"]["result"],"EVIDENCE_PENDING_REVIEW")
        self.assertFalse(receipt["body"]["authorizes"])
        self.assertEqual(decode_control(control_frame("h-two-receipt",receipt))[1],receipt)
        args=(self.verifier,session.keys,receipt,packet,offer,warrant,seal,retirement,start)
        self.assertEqual(d.check_receipt(*args),digest(receipt))
        for pos,wrong in ((2,self.sign("owner_platform",receipt["body"])),(6,digest("other claim")),
                          (7,digest("other cleanup")),(8,start+1)):
            altered=list(args)
            altered[pos]=wrong
            with self.assertRaises(DENIED):
                d.check_receipt(*altered)
        with self.assertRaisesRegex(fixture.PlatformHeld,"ALREADY_ATTEMPTED"):
            d.complete(core,retirement,stop,digest("case set"))
        core=SimpleNamespace(**dict(vars(core),uncertain=True,receipt_attempted=False))
        with self.assertRaises(DENIED):
            d.complete(core,retirement,stop,digest("case set"))
        core=SimpleNamespace(**dict(vars(core),uncertain=False,receipt_attempted=False))
        stop.set()
        with self.assertRaises(DENIED):
            d.complete(core,retirement,stop,digest("case set"))

    def test_revocation_at_second_guardian_fence_prevents_consume(self):
        session,owner,body,packet,service,args,recheck=self.guardian()
        calls=[]
        def changed():
            calls.append(True)
            if len(calls)==2:
                self.snapshot=(*self.snapshot[:-1],{})
            recheck()
        with patch.object(service._ledger,"consume",wraps=service._ledger.consume) as consume:
            with self.assertRaises(DENIED):
                service.claim(session.offer,session.warrant,owner,**args,recheck=changed)
            consume.assert_not_called()
        self.assertEqual(len(calls),2)


if __name__=="__main__":
    unittest.main()
