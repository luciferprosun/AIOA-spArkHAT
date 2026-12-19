"""Isolated format and refusal tests. Keys are temporary and belong to no host."""
from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MODULES = ROOT/"deploy/host_authority/live44"
from unittest.mock import patch
with patch.object(sys,"path",[str(MODULES), str(ROOT), str(ROOT/"runtime"), *sys.path]):
    import live44_custody as c
    import live44_review as rev
    import native_platform as native
    from runtime.host_authority_platform import PlatformHeld
    from runtime.host_authority_platform.authentication import LIBCRYPTO
    from runtime.host_authority_platform.launch_contract import control_frame, decode_control
    from runtime.host_authority_platform.wire import canonical_bytes, digest
    from runtime.browser_agent.sparkhat_browser._h2_http import _Held
    from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey
    from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed
    from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf

BOOT = '10000000-0000-0000-0000-000000000001'
TEST_HEAD = "a"*40
TARGET = digest(["TEST ONLY", TEST_HEAD])
DENIED = (PlatformHeld, _Held, ValueError)


def example():
    public = {k:digest(["test field", k]) for k in c.reg.ROLES}
    identity = {k:digest(["test id", k]) for k in c.reg.IDENTITY}
    identity.update(core_uid=21001,observer_uid=21002)
    op = dict(operator_uid=20001, operator_gid=20001, libcrypto_sha256=sha256(LIBCRYPTO.read_bytes()).hexdigest())
    binding = dict(head=TEST_HEAD, tree="b"*40, component_sha256=digest("component"),
                   host_image_sha256=digest("image"), h1_subject_sha256=TARGET)
    roles = {k:dict(fingerprint=c.reg.fingerprint(v)["openssh"],
                    custodian_sha256=digest(["test custody",k])) for k,v in public.items()}
    control = dict(provider="offline.invalid", roles=roles, h1_roles={"SOL":"reviewer_2","MUSE":"reviewer_1"},
                   release=binding, identity_sha256=digest(identity))
    record,trust = (json.loads(v) for v in c.reg.project(public,identity,op,control,binding).values())
    accounts = {k:dict(service_uid=24000+i,service_gid=24000+i,review_uid=25000+i)
                for i,k in enumerate(c.LOCAL)}
    files = {f:digest(["test file",f]) for f in c.MODULES}
    return record, trust, control, accounts, binding, files, digest("test boot")


def _test_memfd():
    # Same Linux UAPI as tests/test_live44_native_round.py on the minimal 3.11 build.
    fd = ctypes.CDLL(None,use_errno=True).memfd_create(b"aioa-offline-test",3)
    if fd < 0:
        raise OSError(ctypes.get_errno(),"test memfd creation failed")
    return fd


@contextmanager
def temporary_key():
    # OpenSSL fixture through private pipes. Only public checks and test outcomes leave the process.
    private = subprocess.check_output(['/usr/bin/openssl','genpkey','-algorithm','ED25519','-outform','DER'],
                                      stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    pub = subprocess.check_output(['/usr/bin/openssl','pkey','-inform','DER','-pubout','-outform','DER'],
                                  input=private,stderr=subprocess.DEVNULL)
    if len(private)!=48 or len(pub)!=44 or pub[:12].hex()!='302a300506032b6570032100':
        raise ValueError("unexpected offline fixture layout")
    fd = _test_memfd()
    try:
        if os.write(fd,private[-32:]) != 32:
            raise OSError("test descriptor short write")
        del private
        fcntl.fcntl(fd,1033,0xF)
        yield fd,pub[-32:].hex()
    finally:
        os.close(fd)


class Roles(unittest.TestCase):
    def test_explicit_custodian_not_argument(self):
        profile=c.roster(*example())
        role=c._identity(profile,24000,24000)
        self.assertEqual(role,"reviewer_1")
        self.assertEqual(rev._slot(profile,role),"MUSE")
        with self.assertRaises(PlatformHeld):
            rev._slot(profile,"owner_platform")
        for a,b in ((0,0),(24000,24001),(20001,20001),(25001,25001)):
            with self.assertRaises(PlatformHeld):
                c._identity(profile,a,b)

    def test_separate_verified_accounts(self):
        for uid in (0,True,None,24001,25002,20001,21001,21002,24000):
            args=example()
            args[3]["reviewer_1"]["review_uid"]=uid
            with self.subTest(uid=uid),self.assertRaises(PlatformHeld):
                c.roster(*args)

    def test_public_anchor_substitution(self):
        args=example()
        args[1]["SOL"]=digest("a changed role")
        with self.assertRaises(PlatformHeld):
            c.roster(*args)
        args=example()
        args[2]["roles"]["owner_platform"]["custodian_sha256"]=args[2]["roles"]["reviewer_2"]["custodian_sha256"]
        with self.assertRaises(PlatformHeld):
            c.roster(*args)
        args=example()
        args[5].pop("live44_review.py")
        with self.assertRaises(PlatformHeld):
            c.roster(*args)

    def test_workspace_cannot_load_protected_roles(self):
        with self.assertRaisesRegex(PlatformHeld,"ROLE_SERVICE_IMAGE"):
            c.installed()

    def test_role_rejects_non_inherited_key(self):
        with self.assertRaises(DENIED):
            c._credential_stamp(1)
        fd=_test_memfd()
        try:
            os.write(fd,b"X"*32)
            with self.assertRaisesRegex(PlatformHeld,"ROLE_CREDENTIAL_UNSEALED"):
                c._credential_stamp(fd)
        finally:
            os.close(fd)

    def test_confirm_exact_input_only(self):
        word=digest('synthetic console')
        expected=b"GO "+word.encode('ascii')+b"\n"
        c._confirm(expected,word)
        for data in (b"CANCEL\n",True,b"GO\n",b"OK\n",expected+expected,expected[:-1],b"GO "+b"0"*64+b"\n"):
            with self.assertRaises(PlatformHeld):
                c._confirm(data,word)

    def test_queued_input_is_not_consent(self):
        r,w=os.pipe2(os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            c._fresh_input(r)
            os.write(w,b'GO\n')
            with self.assertRaisesRegex(PlatformHeld, "UNSOLICITED"):
                c._fresh_input(r)
        finally:
            os.close(r)
            os.close(w)

    def test_preflight_control_wire(self):
        when=time.monotonic_ns()
        offer=c.a._Offer(BOOT,"1"*32,digest("challenge"),digest("record"),digest("qualification"),
                     TEST_HEAD,"b"*40,digest("execution"),digest("layout"),digest("history"),
                     7,when-1,when+10**9,native.TRANSPORT)
        pins=native.Pins(":1.9",11,12,13,14,15,digest("session"),digest("policy"),digest("surface"),
                         16,digest("seat"),digest("platform"),digest("collector"))
        row=native._review(offer,pins,5)
        name,decoded=decode_control(control_frame("platform-review",row))
        self.assertEqual(name,"platform-review")
        native._equal(decoded,row,"changed")
        self.assertNotEqual(offer.head,c.image.PARENT)
        self.assertEqual(decoded["limits"],[1,1,1,3,80*10**9,90*10**9,0,0,0])
        for change in (dict(generation=6),dict(synthetic_gets=4),dict(public_network=True),dict(cost_usd=False),
                       dict(offer_sha256=digest("different")),dict(grant=True)):
            with self.assertRaises(PlatformHeld):
                native._equal({**decoded,**change},row,"changed")

    def test_deny_unapproved_paths(self):
        with self.assertRaises(PlatformHeld):
            native.review_before_xfce(None,offer=None,warrant=None,history=None)
        with self.assertRaises(PlatformHeld):
            native.local_platform_once(startup=None,generation=1,stop=None,deadline=0,pins=None,pin=None,
                                       layout=None,history=None,seat=None,credential=None)
        with self.assertRaises(PlatformHeld):
            rev.adoption_request(b'{}',None,0,None)
        self.assertFalse(any(k in rev.review_once.__code__.co_varnames[:rev.review_once.__code__.co_kwonlyargcount]
                             for k in ("code","role","accept","approve")))

    def test_no_role_or_empty_window(self):
        record=example()[0]
        for role,issued,expires in (("INVALID",1,2),("SOL",2,2),("MUSE",0,2),("SOL",1,True)):
            with self.assertRaises(PlatformHeld):
                rev._body(record,role,TARGET,BOOT,issued,expires)


class SignedFormats(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        self.record,self.trust=example()[:2]
        self.fd={}
        for code in rev.CODES:
            self.fd[code],self.trust[code]=self.stack.enter_context(temporary_key())
        # The sandbox maps uid 0 to nobody. Use only the real library bytes in this format test.
        def image(path, limit):
            self.assertEqual(path,LIBCRYPTO)
            data = path.read_bytes()
            self.assertLessEqual(len(data),limit)
            return data
        self.stack.enter_context(patch("runtime.host_authority_platform.supervisor._root_bytes",image))
        self.verifier=c.a.SignatureVerifier(self.record)

    def pair(self):
        envelopes={}
        for code in rev.CODES:
            c._credential_stamp(self.fd[code])
            key=_SealedKey(self.verifier,self.trust[code],digest(self.record),xf.REVIEW,self.fd[code])
            try:
                envelopes[code]=json.loads(key._seal(xf.REVIEW,rev._body(self.record,code,TARGET,BOOT,1,31)))
            finally:
                key.close()
        return envelopes

    def test_opaque_pair_interoperable(self):
        original=self.pair()
        pair,rows=rev._pair(canonical_bytes(original),self.record,self.trust,TARGET,BOOT,10)
        self.assertEqual(pair,original)
        for role in rev.CODES:
            self.assertEqual(rows[role].decision_sha256,digest(pair[role]))
            self.assertEqual(rows[role].reviewer_sha256,self.record[role.lower()+"_sha256"])
            self.assertEqual(rows[role].decision,"EXACT_TRANSFER_PASS")
        self.assertNotEqual(rows["SOL"].decision_sha256,rows["MUSE"].decision_sha256)
        self.assertNotEqual(BOOT,c.linux.boot_id())

    def test_reject_signature_swaps_and_replay(self):
        pair=self.pair()
        raw=canonical_bytes(pair)
        for candidate,subject,boot,now in (
            (raw,TARGET,BOOT,31),(raw,TARGET,BOOT,0),(raw,TARGET,c.linux.boot_id(),10),
            (raw,digest("changed"),BOOT,10),(raw+b" ",TARGET,BOOT,10),
            (canonical_bytes({"SOL":pair["MUSE"],"MUSE":pair["SOL"]}),TARGET,BOOT,10)):
            with self.assertRaises(DENIED):
                rev._pair(candidate,self.record,self.trust,subject,boot,now)
        pair["SOL"]["body"]["expires_ns"]=129
        with self.assertRaises(DENIED):
            rev._pair(canonical_bytes(pair),self.record,self.trust,TARGET,BOOT,10)

    def test_unrelated_credential_rejected(self):
        with self.assertRaises(DENIED):
            _SealedKey(self.verifier,self.trust["SOL"],digest(self.record),xf.REVIEW,self.fd["MUSE"])

    def test_distinct_h1_and_h2_domains(self):
        pair=self.pair()
        with self.assertRaises(DENIED):
            _signed(self.verifier,self.trust["SOL"],native._OWNER,canonical_bytes(pair["SOL"]))


class AdoptionBindings(unittest.TestCase):
    """Pure field checks. No signatures, authority calls or protected state."""
    def setUp(self):
        record = example()[0]
        self.subject = dict(target=TEST_HEAD, replay=False, h2_authorized=False)
        self.expected = rev._adoption_material(record, self.subject, {"offline":True},
                                               digest("session"), BOOT, 100)
        self.req = dict(**self.expected, opened_ns=12, opened_unix_ns=1200,
                        challenge_sha256=digest("challenge"), deadline_ns=70)
        self.spent = digest("test marker")
        binding = dict(request_sha256=digest(self.req), challenge_sha256=self.req["challenge_sha256"],
                       reusable=False)
        marker = dict(**binding, schema=xf.PREFIX+"spent.v2", boot=BOOT)
        self.burn = dict(**binding, schema=xf.BURN, reserved_ns=13, history_sha256=digest(marker))
        self.auth = dict(schema=xf.PAM, action=xf.ACTION, request_sha256=digest(self.req),
                         reservation_sha256=self.spent, displayed_ns=14, authenticated_ns=15,
                         displayed_sha256=sha256(xf.display(self.req,self.subject)).hexdigest(),
                         session_sha256=self.req["session_sha256"], identity_uid=self.req["uid"],
                         polkit_cookie_sha256=digest("cookie"), authentication="fresh_auth_self",
                         active=True, local=True, cached=False, fallback_admin=False)

    def test_control_frames_and_exact_binding(self):
        for frame in ("h-one-reviewed","h-one-evidence","h-one-signed"):
            self.assertEqual(decode_control(control_frame(frame,self.req)),(frame,self.req))
        rev._check_request(self.expected,self.req,11,16)
        rev._check_attestations(self.req,self.subject,self.burn,self.spent,self.auth,16)
        self.assertNotEqual(self.req["action"],native.a._ACTION)

    def test_reject_stale_wider_and_substituted_request(self):
        for delta in (dict(opened_ns=10),dict(opened_ns=17),dict(deadline_ns=16),dict(deadline_ns=101),
                      dict(challenge_sha256=self.req["session_sha256"]),dict(boot="another"),
                      dict(grants_h2=True),dict(action=native.a._ACTION),dict(uid=True),
                      *({field:digest("different")} for field in self.expected if field.endswith("_sha256"))):
            with self.subTest(field=tuple(delta)),self.assertRaises(DENIED):
                rev._check_request(self.expected,{**self.req,**delta},11,16)

    def test_reject_changed_display_cached_pam_and_wrong_actor(self):
        for delta in (dict(displayed_ns=13),dict(authenticated_ns=14),dict(authenticated_ns=19),
                      dict(session_sha256=digest("other")),dict(identity_uid=self.req["uid"]+1),
                      dict(authentication="other"),dict(cached=True),dict(fallback_admin=True),
                      dict(active=False),dict(local=False),dict(polkit_cookie_sha256="0"*64),
                      dict(reservation_sha256=digest("wrong")),dict(action=native.a._ACTION)):
            with self.subTest(field=tuple(delta)),self.assertRaises(DENIED):
                rev._check_attestations(self.req,self.subject,self.burn,self.spent,{**self.auth,**delta},16)
        with self.assertRaises(DENIED):
            rev._check_attestations(self.req,{},self.burn,self.spent,self.auth,16)

    def test_reject_reusable_or_unrelated_reservation_and_expiry(self):
        for delta in (dict(reusable=True),dict(reserved_ns=11),dict(request_sha256=digest("other")),
                      dict(challenge_sha256=digest("wrong")),dict(history_sha256=digest("other"))):
            with self.subTest(field=tuple(delta)),self.assertRaises(DENIED):
                rev._check_attestations(self.req,self.subject,{**self.burn,**delta},self.spent,self.auth,16)
        with self.assertRaises(DENIED):
            rev._check_attestations(self.req,self.subject,self.burn,self.spent,self.auth,70)


class ManagerBoundary(unittest.TestCase):
    def test_workspace_cannot_reserve_or_sign(self):
        step=rev.manager_adoption(link=None,peer=None,operator_pidfd=-1,execution=None,raw=b'{}',
                                  adoption_expires_ns=100,stop=None,deadline=99)
        with self.assertRaisesRegex(PlatformHeld, "H2_MANAGER_IMAGE_REQUIRED"):
            next(step)

    def test_owner_receipt_bound_to_h1_fresh_auth_and_clock(self):
        req=dict(opened_ns=12,opened_unix_ns=1200,deadline_ns=70)
        evidence=dict(authenticated_ns=15)
        witness=digest("test auth")
        body=dict(schema=xf.OWNER,request_sha256=digest(req),new_xfce_auth_sha256=witness,
                  decision="ADOPTED_H1_FOR_EXACT_TARGET_ONLY",decided_ns=16,decided_unix_ns=1204,
                  scope=xf.SCOPE,grants_h2=False,replay=False)
        rev._check_owner(req,evidence,witness,body,17,1205)
        for delta in (dict(replay=True),dict(grants_h2=True),dict(schema=native._OWNER),
                      dict(request_sha256=digest("other")),dict(new_xfce_auth_sha256=digest("other")),
                      dict(decided_ns=14),dict(decided_ns=19),dict(decided_unix_ns=1206),
                      dict(decided_unix_ns=1200),dict(decision="AUTHORIZE_ONCE"),dict(scope="H2")):
            with self.subTest(field=tuple(delta)),self.assertRaises(DENIED):
                rev._check_owner(req,evidence,witness,{**body,**delta},17,1205)
        with self.assertRaises(DENIED):
            rev._check_owner(req,evidence,witness,body,70,1300)
        with self.assertRaises(DENIED):
            rev._check_owner(req,evidence,witness,{**body,"decided_unix_ns":10_001_204},17,10_001_205)

    def test_unsigned_transcript_cannot_be_a_native_result(self):
        offer=c.a._Offer(BOOT,"1"*32,digest("challenge"),digest("record"),digest("qualification"),
                     TEST_HEAD,"b"*40,digest("execution"),digest("layout"),digest("history"),
                     7,10,20,native.TRANSPORT)
        pins=native.Pins(":1.9",11,12,13,14,15,digest("session"),digest("policy"),digest("surface"),
                         16,digest("seat"),digest("platform"),digest("collector"))
        pending=dict(offer=native.asdict(offer),display_sha256=digest("test only"))
        data=native._TranscriptFields(b"pam",b"owner",b"presentation",digest("cookie"),11,12,13)
        view=native.flow.transcript(pending,pins,data)
        self.assertEqual(view["offer_sha256"],offer.digest())
        self.assertEqual(view["owner_sha256"],sha256(data.owner).hexdigest())
        self.assertEqual(view["pam_sha256"],sha256(data.pam).hexdigest())
        self.assertEqual(view["presentation_sha256"],sha256(data.presentation).hexdigest())
        with self.assertRaisesRegex(PlatformHeld,"NATIVE_FINISH_REQUIRED"):
            native.flow.verify_result(None,None,None,pending,pins,data)


if __name__=="__main__":
    unittest.main(verbosity=2)
