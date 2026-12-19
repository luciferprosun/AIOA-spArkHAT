"""Offline refusal cases. No Polkit daemon, browser, signing credential, or enrolled identity."""
from hashlib import sha256
from pathlib import Path
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MODULES = ROOT/"deploy/host_authority/live44"
from unittest.mock import patch
with patch.object(sys,"path",[str(MODULES), str(ROOT), str(ROOT/"runtime"), *sys.path]):
    import live44_prompt as prompt
    from runtime.host_authority_platform import PlatformHeld
    from runtime.host_authority_platform.wire import canonical_bytes, digest
    from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf

BOOT = "10000000-0000-0000-0000-000000000001"
DENIED = (PlatformHeld, ValueError, prompt.h._Held)


class Challenge(unittest.TestCase):
    def setUp(self):
        # Plain data for the checks AFTER signature verification. No test is an approval.
        self.record = dict(operator_uid=22001, operator_gid=22002, owner_sha256=digest("sample"))
        self.subject = dict(target="a"*40, test=True, replay=False, h2_authorized=False)
        self.pair = {key:dict(body=dict(issued_ns=4,expires_ns=100)) for key in prompt.review.CODES}
        exact = prompt.review._adoption_material(self.record,self.subject,self.pair,digest("session"),BOOT,80)
        self.req = dict(**exact, opened_ns=12,opened_unix_ns=1200,deadline_ns=60,
                        challenge_sha256=digest("sample token"))
        stamp = dict(schema=xf.PREFIX+"spent.v2", request_sha256=digest(self.req),
                     challenge_sha256=self.req["challenge_sha256"],boot=BOOT,reusable=False)
        self.burn = dict(schema=xf.BURN, request_sha256=digest(self.req),
                         challenge_sha256=self.req["challenge_sha256"], reserved_ns=13,
                         history_sha256=digest(stamp),reusable=False)
        self.row = prompt._row(self.req,self.subject,self.pair,{"test":True},6500,102,"test-user","c2")
        self.args = ("6500","test-user","c2","seat0",digest(self.req),digest(self.row))

    def match(self, row=None, args=None, now=14, burn=None, boot=BOOT):
        return prompt._match(self.row if row is None else row, self.subject, self.record, self.pair,
                             self.burn if burn is None else burn, boot, now, self.args if args is None else args)

    def test_exact_display_and_caller(self):
        peer = self.match()
        self.assertEqual((peer.pid,peer.uid,peer.gid),(6500,22001,22002))
        self.assertEqual(sha256(xf.display(self.req,self.subject)).hexdigest(),self.row["displayed_sha256"])
        data = prompt.details(self.row)
        self.assertEqual((data["aioa.request_sha256"],data["aioa.pending_sha256"]),self.args[4:])
        self.assertNotIn("cookie",json.dumps(data))

    def test_each_polkit_argument_is_bound(self):
        for i, replacement in enumerate(("6501","root","c3","seat1","0"*64,"a"*64)):
            with self.subTest(field=i), self.assertRaises(DENIED):
                self.match(args=self.args[:i]+(replacement,)+self.args[i+1:])

    def test_no_scope_increase_or_other_boot(self):
        for delta in (dict(action=prompt.a._ACTION), dict(grants_h2=True), dict(replay=True),
                      dict(owner_sha256=digest("other")), dict(scope="H2"),dict(uid=True)):
            with self.subTest(field=tuple(delta)), self.assertRaises(DENIED):
                self.match(row=dict(self.row,request=dict(self.req,**delta)))
        with self.assertRaises(DENIED):
            self.match(boot="20000000-0000-0000-0000-000000000002")

    def test_display_recomputed_even_with_new_digest(self):
        for delta in (dict(displayed_sha256=digest("modified")),dict(seat="seat1"),
                      dict(extra="unexpected"),dict(start_ticks=0),dict(pid=True),dict(user="root")):
            row = dict(self.row,**delta)
            with self.subTest(field=tuple(delta)), self.assertRaises(DENIED):
                self.match(row=row,args=self.args[:5]+(digest(row),))

    def test_reservation_and_expiry(self):
        for delta in (dict(reserved_ns=11),dict(reserved_ns=15),dict(reusable=True),
                      dict(request_sha256=digest("other")),dict(history_sha256=digest("other"))):
            with self.subTest(field=tuple(delta)), self.assertRaises(DENIED):
                self.match(burn=dict(self.burn,**delta))
        for now in (10,12,60,81,101):
            with self.assertRaises(DENIED):
                self.match(now=now)

    def test_immutable_callback_binding_and_only_digest_returns(self):
        values = {"polkit.caller-pid":"99","polkit.subject-pid":"6500"}
        identifiers = [("unix-user", {"uid":22001})]
        args = (xf.ACTION,prompt.details(self.row)["polkit.message"],"",values,"test_only",identifiers)
        self.assertEqual(prompt.begin_fields(self.row,99,args),sha256(b"test_only").hexdigest())
        for i, bad in ((0,prompt.a._ACTION),(1,"other"),(3,{}),(4,""),(4,"line"+chr(10)+"break"),
                       (5,identifiers*2),(5,[("unix-user",{"uid":0})])):
            with self.subTest(field=i), self.assertRaises(DENIED):
                prompt.begin_fields(self.row,99,args[:i]+(bad,)+args[i+1:])
        with self.assertRaises(DENIED):
            prompt.begin_fields(self.row,98,args)
        with self.assertRaises(DENIED):
            prompt.check_args(None,self.row,"test")

    def test_role_set_and_inactive_policy_sources(self):
        self.assertIn("live44_prompt.py",prompt.custody.MODULES)
        for suffix,expected in ((".policy.in",prompt.POLICY),(".rules.in",prompt.RULE)):
            raw=(MODULES/(xf.ACTION+suffix)).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(),expected)
            if suffix==".policy.in":
                root=ElementTree.fromstring(raw)
                self.assertEqual([action.get("id") for action in root.findall("action")],[xf.ACTION])
                self.assertEqual({e.tag:e.text for e in root.find("action/defaults")},
                                 {"allow_active":"no","allow_inactive":"no","allow_any":"no"})
            else:
                self.assertIn(xf.ACTION,raw.decode())
                self.assertNotIn(prompt.a._ACTION,raw.decode())
                self.assertIn(b"polkit.Result.AUTH_SELF;",raw)
                for term in (b"AUTH_ADMIN",b"AUTH_SELF_KEEP",b"Result.YES"):
                    self.assertNotIn(term,raw)

    def test_uninstalled_program_cannot_issue_challenge(self):
        call=subprocess.run([sys.executable,"-IBS",str(MODULES/"live44_prompt.py"),*self.args],
                            stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        self.assertEqual((call.returncode,call.stdout,call.stderr),(78,b"",b""))

    def test_no_workspace_publication(self):
        with self.assertRaisesRegex(PlatformHeld,"H2_MANAGER_IMAGE_REQUIRED"):
            with prompt.owner_window(None,None,None,None,None,None,None,None,None):
                self.fail("unexpected prompt")

    def test_readback_requires_live_descriptor(self):
        # Exercise only the existing low-level Linux lease primitive in a private temp directory.
        with tempfile.TemporaryDirectory() as td:
            fd=os.open(td,os.O_DIRECTORY|os.O_RDONLY)
            try:
                write=prompt.files._file(fd,"offline")
                try:
                    prompt.files._lease(write,fcntl.F_WRLCK)
                    prompt.files._write(write,self.row,0o444)
                    read=os.open("offline",os.O_RDONLY|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        prompt.files._lease(read,fcntl.F_RDLCK,query=True)
                        seen,_=prompt.files._snapshot(fd,"offline",read,0o444,os.geteuid())
                        self.assertEqual(canonical_bytes(seen),canonical_bytes(self.row))
                        os.close(write)
                        write=None
                        with self.assertRaisesRegex(PlatformHeld,"H2_PROMPT_NOT_LIVE"):
                            prompt.files._lease(read,fcntl.F_RDLCK,query=True)
                    finally:
                        os.close(read)
                finally:
                    if write is not None:
                        os.close(write)
            finally:
                os.close(fd)


if __name__=="__main__":
    unittest.main(verbosity=2)
