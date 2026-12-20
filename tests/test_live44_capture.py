"""E4 offline. Use the actual HTTP parser, budget, O_TMPFILE sink and independently controlled native stage."""
from contextlib import chdir
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Event, RLock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent.sparkhat_browser import e4_capture as e4
from runtime.browser_agent.sparkhat_browser.download_sink import DownloadSink, DownloadRejected
from runtime.browser_agent.sparkhat_browser.download_stream import DownloadWireBudget
from runtime.browser_agent.sparkhat_browser.native_quarantine import NativeQuarantine
from runtime.host_authority_platform.wire import digest
from runtime.mission.modular_connect import ConnectRegistry
from runtime.tools import public_web

SOURCE = 'https://example.org/e4.txt'
OWNER = '4'*64
OP = '2'*32
DATA = b'Offline sample for the approved E4 transfer.\n'
PLAN = e4.Plan('e4.txt','text/plain',len(DATA),sha256(DATA).hexdigest(),len(DATA),digest(OP))
HEADERS = (('Content-Type','text/plain'),('Content-Length',str(len(DATA))))


def message(data=DATA, headers=HEADERS, status='200 OK'):
    return ('HTTP/1.1 ' + status + '\r\n' + ''.join(k + ': ' + v + '\r\n' for k,v in headers)
            + '\r\n').encode('ascii') + data


class Wire:
    """No kernel network handles. The only response is supplied by the test case."""
    # HTTPSConnection in CPython 3.11 inspects the supplied test context.
    verify_mode = ssl.CERT_REQUIRED
    check_hostname = True

    def __init__(self,body):
        self.body,self.calls,self.closed = body,[],False
        self.resolved,self.reads = [],[]
        self.after = lambda:None

    def resolve(self,host,port,*,type):
        self.resolved.append((host,port))
        return [(socket.AF_INET,type,6,'',('93.184.216.34',443))]

    def socket(self,*address):
        return self

    def connect(self, address):
        self.endpoint = address

    def getpeername(self):
        return self.endpoint

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()

    def wrap_socket(self,peer,*,server_hostname,do_handshake_on_connect):
        if server_hostname != 'example.org' or do_handshake_on_connect or peer is not self:
            raise OSError()
        return self

    def do_handshake(self):
        pass

    def sendall(self,frame):
        self.calls.append(frame)

    def settimeout(self,seconds):
        if seconds <= 0:
            raise TimeoutError()

    def makefile(self,mode,buffering=None):
        if mode != 'rb':
            raise OSError()
        if buffering is None:
            return BytesIO()
        parent = self
        class Body(BytesIO):
            def read(self,limit):
                block = super().read(min(limit,7))
                parent.reads.append(len(block))
                parent.after()
                return block
        return Body(self.body)

    def close(self):
        self.closed = True

    def shutdown(self,*args):
        self.close()


class TransferTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(root))
        self.stage = root/'stage'
        self.destination = root/'private'
        self.stage.mkdir(mode=0o700)
        self.destination.mkdir(mode=0o700)
        self.scope = e4.PublicHttpsScope(OWNER,OP,time.monotonic()+15,(SOURCE,))
        self.stop = Event()
        self.active = True
        self.sink = DownloadSink(self.destination)
        self.budget = DownloadWireBudget(attempts=3,wire_bytes=1000,seconds=15)
        self.wire = Wire(message())

    def gate(self,lane='broker',**kw):
        args = dict(lane=lane,plan=PLAN,scope=self.scope,operation=OP,binding=digest('test binding'),
                    guard=lambda:self.active,stop=self.stop)
        return e4.Capture(**{**args,**kw})

    def ports(self, gate):
        return gate.ports(OWNER,OP,SOURCE,PLAN.name,lambda:(self.sink,self.budget))

    def download(self, ports, *, wire=None,protected=lambda text,**kw:False,**kw):
        return public_web.download_public(SOURCE,PLAN.name,OP,*ports,CancellationToken(),time.monotonic()+10,
                                          exact=True,allowed_urls={SOURCE},protected=protected,
                                          offline_wire=wire or self.wire,**kw)

    def native(self,gate,**kw):
        stage = self.stage/'once.blob'
        if not stage.exists():
            stage.write_bytes(DATA)
            stage.chmod(0o600)
        holder = NativeQuarantine(PLAN,self.scope,self.stage,self.destination,self.stop)
        args = dict(status=200,headers=HEADERS,method='GET',source=SOURCE,filename=PLAN.name,
                    redirects=(),body_wire_bytes=len(DATA),protected=lambda text,**kw:False)
        return gate.native(holder,stage.name,**{**args,**kw})

    def test_exact_broker_has_one_wire_and_no_replay(self):
        gate = self.gate()
        ports = self.ports(gate)
        receipt = self.download(ports)
        self.assertEqual(self.wire.resolved,[('example.org.',443)])
        self.assertEqual(len(self.wire.calls),1)
        self.assertTrue(self.wire.calls[0].startswith(b'GET /e4.txt HTTP/1.1\r\n'))
        self.assertTrue(self.wire.closed)
        self.assertEqual(sum(self.wire.reads),len(DATA))
        self.assertEqual(self.budget._wire_left,1000-len(DATA))
        self.assertEqual(self.budget._attempts_left,2)
        self.assertFalse(gate.held(receipt)['may_release'])
        self.assertEqual(self.sink.read_broker(receipt),DATA)
        frozen = gate.export()
        self.assertEqual(frozen.receipt,receipt)
        self.assertEqual(frozen.payload,DATA)
        self.assertEqual(frozen.headers,HEADERS)
        with self.assertRaises(DownloadRejected):
            gate.export()
        with self.assertRaises(DownloadRejected):
            self.ports(gate)
        with self.assertRaises(ExactCallError):
            self.download(ports)
        self.assertEqual(len(self.wire.calls),1)

    def test_header_body_and_egress_drift_fail_before_linking(self):
        frames = [
            message(DATA[:-1]),message(b'X'+DATA[1:]),message(headers=HEADERS[:1]),
            message(headers=HEADERS+(('Connection','close'),)),message(headers=HEADERS+(HEADERS[0],)),
            message(headers=(('Content-Length','1'),HEADERS[0])),message(headers=(('Content-Type','text/html'),HEADERS[1])),
            message(headers=(('Location','https://other.example/'),),status='302 Redirect'),
            message(status='206 Partial Content'),message(headers=(HEADERS[0],('Transfer-Encoding','chunked')))
        ]
        for frame in frames:
            gate = self.gate()
            self.budget = DownloadWireBudget(attempts=1,wire_bytes=len(DATA),seconds=10)
            wire = Wire(frame)
            with self.subTest(message=frame[:55]), self.assertRaises(ExactCallError):
                self.download(self.ports(gate),wire=wire)
            self.assertTrue(wire.closed)
            self.assertEqual(len(wire.calls),1)
            self.assertFalse(list(self.destination.iterdir()))
            with self.assertRaises(DownloadRejected):
                gate.export()

    def test_network_cancel_revoke_or_sensitive_value_never_publishes(self):
        for flag in ('stop','revoke','protected'):
            self.active = True
            self.stop = Event()
            gate = self.gate()
            wire = Wire(message())
            if flag == 'stop':
                wire.after = self.stop.set
            if flag == 'revoke':
                wire.after = lambda:setattr(self,'active',False)
            with self.subTest(flag=flag),self.assertRaises(ExactCallError):
                self.download(self.ports(gate),wire=wire,protected=lambda s,**kw: flag=='protected' and 'sample' in s)
            self.assertTrue(wire.closed and not list(self.destination.iterdir()))
            with self.assertRaises(DownloadRejected):
                gate.export()

    def test_failed_second_readback_cannot_export_or_become_current_again(self):
        gate = self.gate()
        original = DownloadSink.read_broker
        visited = []
        def check_again(sink,receipt):
            visited.append(receipt)
            with self.assertRaises(DownloadRejected):
                gate.export()
            if len(visited) == 2:
                raise DownloadRejected('test final readback loss')
            return original(sink,receipt)
        with patch.object(DownloadSink,'read_broker',check_again):
            with self.assertRaises(ExactCallError):
                self.download(self.ports(gate))
        self.assertEqual(len(visited),2)
        self.assertEqual(len(self.wire.calls),1)
        self.assertTrue(self.wire.closed)
        self.assertIsNone(gate._export)
        with self.assertRaises(DownloadRejected):
            gate.export()

    def test_custodian_waits_for_chat_result_and_fence_exit(self):
        chat = SimpleNamespace(lock=RLock(),closed=False,pending={},read_only=False)
        registry = ConnectRegistry(chat,lambda *a:None)
        gate = self.gate()
        with registry.capture_for_turn(OWNER,gate):
            result = self.download(self.ports(gate))
            with self.assertRaises(DownloadRejected):
                gate.export()
            self.assertFalse(gate.acknowledge(result)['may_release'])
            with self.assertRaises(DownloadRejected):
                gate.acknowledge(result)
            with self.assertRaises(DownloadRejected):
                gate.export()
        self.assertEqual(gate.export().receipt,result)

    def test_unknown_chat_outcome_never_exports(self):
        chat = SimpleNamespace(lock=RLock(),closed=False,pending={},read_only=False)
        registry = ConnectRegistry(chat,lambda *a:None)
        gate = self.gate()
        with self.assertRaisesRegex(RuntimeError,'lost response'):
            with registry.capture_for_turn(OWNER,gate):
                gate.acknowledge(self.download(self.ports(gate)))
                raise RuntimeError('lost response')
        self.assertIsNone(gate._export)
        with self.assertRaises(DownloadRejected):
            gate.export()

    def test_stop_or_guard_loss_is_latched(self):
        gate = self.gate()
        self.download(self.ports(gate))
        self.active = False
        with self.assertRaises(DownloadRejected):
            gate.current()
        self.active = True
        self.assertIsNone(gate._export)
        with self.assertRaises(DownloadRejected):
            gate.export()

    def test_native_quarantine_and_offline_stop(self):
        gate = self.gate('native-staging')
        first = self.native(gate)
        self.assertEqual('QUARANTINED',first['state'])
        frozen = gate.export()
        stamp = digest(frozen.verify())
        self.stop.set()
        original = self.destination
        # A detached evidence check must not consult even the old destination, much less restart a stage.
        original.rename(original.parent/'sealed')
        result = e4.after_stop(frozen,expected=stamp,stop_readback=digest('unit only'))
        self.assertFalse(result['may_release'] or result['live_verified'])
        self.assertEqual(result['lane'],'native-staging')
        self.assertEqual(result['state'],'INDEPENDENT_REVIEW_REQUIRED')
        for change in (dict(payload=b'Z'+DATA[1:]),dict(record=b'{}'),dict(wire_bytes=True),
                       dict(lane='broker'),dict(operation='6'*32),dict(status=206),dict(binding=digest('wrong'))):
            with self.subTest(field=next(iter(change))),self.assertRaises(DownloadRejected):
                e4.after_stop(replace(frozen,**change),expected=stamp,stop_readback=digest('unit only'))
        with self.assertRaises(DownloadRejected):
            gate.export()

    def test_native_denies_wrong_scope_or_metadata(self):
        for change in (dict(method='POST'),dict(source=SOURCE+'2'),dict(filename='other.txt'),
                       dict(redirects=(SOURCE,)),dict(body_wire_bytes=len(DATA)+1),dict(body_wire_bytes=True),
                       dict(protected=lambda text,**kw:True),dict(headers=HEADERS[:1])):
            gate = self.gate('native-staging')
            with self.subTest(field=next(iter(change))),self.assertRaises((ValueError,RuntimeError)):
                self.native(gate,**change)
            self.assertFalse(list(self.destination.iterdir()))
            with self.assertRaises(DownloadRejected):
                gate.export()

    def test_no_overwrite_on_either_lane(self):
        file = self.destination/PLAN.name
        file.write_bytes(b'owner data')
        file.chmod(0o600)
        with self.assertRaises(DownloadRejected):
            self.ports(self.gate())
        with self.assertRaises(DownloadRejected):
            self.native(self.gate('native-staging'))
        self.assertEqual(file.read_bytes(),b'owner data')
        self.assertFalse(self.wire.calls)

    def test_core_binding_and_polling_STOP(self):
        chat = SimpleNamespace(lock=RLock(),closed=False,pending={},read_only=False)
        registry = ConnectRegistry(chat,lambda *a:None)
        gate = self.gate()
        with registry.capture_for_turn(OWNER,gate):
            self.assertIs(registry.capture_target(OWNER,OP,(SOURCE,PLAN.name),None),gate)
            for args in (('8'*64,OP,(SOURCE,PLAN.name),None),(OWNER,OP,None,None),
                         (OWNER,OP,(SOURCE,PLAN.name),('record',)),(OWNER,'a'*32,(SOURCE,PLAN.name),None)):
                with self.assertRaises(ExactCallError):
                    registry.capture_target(*args)
            with self.assertRaises(ExactCallError):
                with registry.capture_for_turn(OWNER,gate):
                    self.fail()
            ports = self.ports(gate)
            registry.stop(OWNER)
            with self.assertRaises(ExactCallError):
                self.download(ports)
        self.assertIsNone(registry._capture)
        self.assertFalse(self.wire.calls)

    def test_no_google_enlargement_or_operation_alias(self):
        url = 'https://accounts.google.com/demo.txt'
        with self.assertRaises(ExactCallError):
            e4.PublicHttpsScope(OWNER,OP,time.monotonic()+15,(url,))
        with self.assertRaises(DownloadRejected):
            e4._target(PLAN,url,OP)
        for kw in (dict(operation='1'*32),dict(binding=self.scope.digest),
                   dict(lane='both'),dict(plan=replace(PLAN,wire_limit=PLAN.size+1))):
            with self.subTest(change=next(iter(kw))),self.assertRaises(DownloadRejected):
                self.gate(**kw)
