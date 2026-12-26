"""Pure projections and denial before acquiring protected resources. Never run a qualification."""
from dataclasses import replace
from pathlib import Path
import sys
import time
from threading import Event
import unittest
from unittest.mock import patch

from runtime.host_authority_platform import PlatformHeld, linux
from runtime.host_authority_platform.wire import canonical_bytes, digest
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf

with patch.object(sys,'path',[str(Path(__file__).resolve().parents[1]/'deploy/host_authority/live44'),*sys.path]):
    import live44_manager as manager

BOOT = 'a'*8 + '-0000-0000-0000-' + 'b'*12


def pin(i):
    return linux.ProcessPin(linux.PeerCredentials(100+i, 200+i, 300+i), BOOT, 2000+i, 1,
                            tuple(linux.FileIdentity(1,n+1) for n in range(3)),linux.FileIdentity(3,10+i),
                            digest('isolated'), 'example-%d (enforce)'%i, '/unit')


class SupervisorTests(unittest.TestCase):
    def test_two_different_but_bound_principals(self):
        record = dict(operator_uid=201,operator_gid=301,observer_uid=202)
        act,obs = pin(1),pin(2)
        binding=manager._target(record,act,obs,digest('fixture'),BOOT)
        self.assertNotEqual(binding,manager._target(record,act,obs,digest('other'),BOOT))
        for changed in [act,replace(obs,peer=replace(obs.peer,pid=101)),replace(obs,launch_generation=2),
                        replace(obs,security_label=act.security_label),replace(obs,security_label='unconfined'),
                        replace(obs,boot=BOOT.replace('a','c'))]:
            with self.subTest(change=changed.instance_sha256),self.assertRaises(PlatformHeld):
                manager._target(record,act,changed,digest('fixture'),BOOT)

    def test_reports_never_certify_themselves(self):
        binding=digest('scope')
        reports={k:dict(schema=manager.cross_uid.DOMAIN,role=k,binding=binding,
                        state='EVIDENCE_PENDING_REVIEW',authorized=False,
                        observation=digest('fixture')) for k in ('operator','observer')}
        view=manager.reconcile_cross(reports,binding)
        self.assertFalse(view['authorized'] or view['automatic_retry'])
        self.assertEqual(view['state'],'EVIDENCE_PENDING_REVIEW')
        for change in (dict(authorized=0),dict(authorized=True),dict(role='operator'),dict(binding=digest('new')),
                       dict(observation=digest('other')),dict(schema='other'),dict(state='OK'),dict(grant=True)):
            with self.subTest(change=change),self.assertRaises(PlatformHeld):
                manager.reconcile_cross(dict(reports,observer={**reports['observer'],**change}),binding)
        with self.assertRaises(PlatformHeld):
            manager.reconcile_cross({'operator':reports['operator']},binding)

    def test_approval_is_never_an_xfce_resume_token(self):
        for injected in (True,False,{},'approve',1,dict(signed=True)):
            with self.subTest(answer=type(injected)),self.assertRaises(PlatformHeld):
                manager._resume(('return-to-xfce',digest('example')),injected)
        for tag in ('fresh-xfce-pam','assessor-reservation',''):
            with self.subTest(tag=tag),self.assertRaises(PlatformHeld):
                manager._resume((tag,digest('wrong')),None)

    def test_reservation_preimage_not_reissued_or_repurposed(self):
        req=dict(action=xf.ACTION,scope=xf.SCOPE,subject_sha256=digest('fixture'),
                 challenge_sha256=digest('challenge'),boot=BOOT,opened_ns=10,deadline_ns=12)
        spent=dict(schema=xf.PREFIX+'spent.v2',request_sha256=digest(req),boot=BOOT,
                   challenge_sha256=req['challenge_sha256'],reusable=False)
        row=dict(schema=xf.BURN,request_sha256=digest(req),challenge_sha256=req['challenge_sha256'],
                 history_sha256=digest(spent),reusable=False,reserved_ns=11)
        def compare(record):
            packet=dict(request=req,reservation=record)
            return manager._burn_request(canonical_bytes(packet),req['subject_sha256'],BOOT)
        self.assertEqual(compare(row)['reservation'],row)
        for change in (dict(reusable=True),dict(reserved_ns=12),dict(schema='legacy'),dict(reserved_ns=True),
                       dict(history_sha256=digest('substitution')),dict(challenge_sha256='0'*64),dict(extra=1)):
            with self.subTest(change=change),self.assertRaises(PlatformHeld):
                compare({**row,**change})
        for raw in (b'{} ',b'{"k":1,"k":2}',b'null',b'{"amount":1.1}'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                manager._packet(raw)

    def test_wrong_host_does_not_perform_any_effect(self):
        with patch.object(manager.cross_uid,'measure',side_effect=AssertionError), \
                patch.object(manager,'_session',side_effect=AssertionError), \
                patch.object(manager.adoption,'manager_adoption',side_effect=AssertionError):
            now=time.monotonic_ns()+1000000000
            common=dict(execution=None,stop=Event())
            with self.assertRaises(PlatformHeld):
                manager.cross_once(controls={},actor=None,observer=None,layout=None,until=now,**common)
            with self.assertRaises(PlatformHeld):
                next(manager.adopt_local(link=None,peer=None,operator_pidfd=-1,raw=b'{}',deadline=now,
                     adoption_expires_ns=now,native_seat=None,assessor=None,assessor_pin=None,**common))
            with self.assertRaises(PlatformHeld):
                next(manager.h2_local(manager=None,offer=None,warrant=None,history=None))
            signal=Event()
            signal.set()
            with self.assertRaises(PlatformHeld):
                manager._bounded(signal,now)
