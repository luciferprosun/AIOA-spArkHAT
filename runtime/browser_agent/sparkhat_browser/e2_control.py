"""LIVE44-07 E2. A single native disclosure, on one exact inert response in a networkless renderer.

The controlled public origin supplies these exact UTF-8 bytes under a separate approved READ.
There is no arbitrary script, URL discovery, selector from the model, form or download operation here.
"""
from contextlib import ExitStack
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit

from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, hex_id, require, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256
from .c5_tabs import ZERO, _seal
from .document import BrokerDocument, PROFILE, _dom_evidence
from .egress import manual_only

SCOPE = 'SPARK_CONTROLLED_DISCLOSURE_V2'
LABEL = 'Pokaż szczegół'
RESULT = 'Szczegół jest widoczny.'
SELECTOR = 'main > details#proof > summary#show'
BODY = ("""<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><title>Spark | Próba E2</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#102338;color:#f5fbff;font:18px/1.5 system-ui}
main{width:min(80vw,32rem);padding:2rem}small{color:#8deabe;letter-spacing:.14em}
h1{font-size:clamp(2rem,6vw,3rem);line-height:1.08;letter-spacing:-.03em}
details{border:1px solid #49879d;border-radius:1rem;background:#19364c}
summary{padding:1.1rem;cursor:pointer;font-weight:650}summary:focus-visible{outline:3px solid #ffdc79}
p{margin:0;padding:0 1.1rem 1.1rem;color:#97f3c9}
</style></head>
<body><main><small>AIOA / SPARK / E2</small><h1>Próba interakcji</h1>
<details id="proof"><summary id="show">""" + LABEL + """</summary><p id="result">""" + RESULT + """</p></details>
</main></body></html>
""").encode()
CONTENT = sha256(BODY).hexdigest()


def _input(meta, raw):
    from runtime.tools.public_web import page_url
    fields(meta,('url','digest','mime','binding','expires_ns'))
    require(type(meta['url']) is str and not manual_only(meta['url']) and meta['mime'] == 'text/html'
            and type(raw) is bytes and raw == BODY and meta['digest'] == CONTENT and _seal(meta['binding'])
            and uint(meta['expires_ns'],time.monotonic_ns()+1),'E2_CONTROLLED_SOURCE')
    page_url(meta['url'])
    return BrokerDocument(meta['url'],meta['mime'],raw)


def _observe(browser, response, data, opened):
    """Fixed element and page identity checked through the same CDP/DOM pins as broker observation."""
    page = browser.page
    require(browser.context.pages == [page] and page.url == data['url'] and page.opener() is None
            and page.evaluate('document.visibilityState') == 'visible','E2_TARGET')
    (url, _, text),dom = _dom_evidence(browser,response,data)
    require(url == data['url'] and _seal(dom['target_sha256']) and not dom['visible_sha256']
            and LABEL in text and (RESULT in text) is opened,'E2_OBSERVATION')
    summary = page.locator(SELECTOR)
    panel = page.locator('main > details#proof')
    result = page.locator('main > details#proof > p#result')
    require(summary.count() == panel.count() == result.count() == 1 and summary.is_visible()
            and summary.inner_text(timeout=500) == LABEL and result.is_visible() is opened
            and (panel.get_attribute('open',timeout=500) is not None) is opened
            and (not opened or result.inner_text(timeout=500) == RESULT)
            and not page.locator('script,form,a,input,iframe,button,object,embed,[contenteditable]').count(),
            'E2_ELEMENT_CHANGED')
    return dict(target=dom['target_sha256'],element=digest([SELECTOR,LABEL]),document=CONTENT,
                active=True,opened=opened,visible=digest(RESULT) if opened else ZERO)


def _state(row, opened):
    fields(row,('target','element','document','active','opened','visible'))
    require(_seal(row['target']) and row['element'] == digest([SELECTOR,LABEL]) and row['document'] == CONTENT
            and row['active'] is True and row['opened'] is opened
            and row['visible'] == (digest(RESULT) if opened else ZERO),'E2_UNVERIFIED_STATE')


def transition(before, after):
    _state(before,False)
    _state(after,True)
    require(before['target'] == after['target'],'E2_TARGET_DRIFT')
    return digest([before,after])


def _decision(header, observation):
    from runtime.mission import spark_tool_contract as spark
    _state(observation,False)
    snapshot = digest([header,observation])
    ref = digest([snapshot,SELECTOR,LABEL])[:32]
    return spark.SparkToolCall(spark.CLICK,(('observation_sha256',snapshot),('reference',ref)))


def _step(browser, response, data, receive, send, current):
    current()
    before = _observe(browser,response,data,False)
    current()
    send(dict(binding=data['binding'],before=before))
    message = receive()
    fields(message,('binding','claim','state','action'))
    require(message['action'] == 'OPEN_DISCLOSURE_ONCE' and _seal(message['claim'])
            and message['binding'] == data['binding'] and message['state'] == digest(before),'E2_RELEASE_DRIFT')
    current()
    require(_observe(browser,response,data,False) == before,'E2_CHANGED')
    current()
    # SparkhatBrowser.click itself rejects non-ordinary controls and resolves exactly this fixed selector.
    browser.click(SELECTOR,timeout=500)
    current()
    after = _observe(browser,response,data,True)
    proof = transition(before,after)
    current()
    send(dict(claim=message['claim'],after=after,transition=proof))
    return dict(binding=data['binding'],transition=proof,claim=message['claim'],clicks=1)


def worker():
    from .allowlist import Allowlist
    from .browser import SparkhatBrowser
    from .c5_session import _parse, _receive, _respond, await_terminal

    os.umask(0o077)
    data = _parse(Path('/document.json').read_bytes(),4096)
    doc = _input(data,Path('/response.bin').read_bytes())
    allowed = Allowlist.from_strings([urlsplit(doc.url).hostname])
    with SparkhatBrowser(PROFILE,allowed,executable_path='/opt/google/chrome/chrome') as browser:
        browser.launch(qualification=doc)
        violations = []
        def block(*_):
            violations.append(True)
        browser.context.on('page',block)
        browser.context.on('serviceworker',block)
        browser.page.on('popup',block)
        browser.page.on('download',block)
        def current():
            browser.profile.require_running()
            require(not violations and time.monotonic_ns() < data['expires_ns']
                    and len(browser.context.pages) == 1,'E2_STOP')
        current()
        begin = _receive()
        require(begin == dict(binding=data['binding'],action='OBSERVE_ONCE'),'E2_NO_OBSERVATION')
        current()
        response = browser.goto(doc.url,timeout=8000,wait_until='domcontentloaded')
        require(response is not None and doc.served and response.status == 200 and browser.current_url() == doc.url,
                'E2_UNSERVED')
        summary = _step(browser,response,data,_receive,_respond,current)
        current()
    await_terminal()
    print(canonical_bytes(dict(summary,closed=True)).decode('ascii'),flush=True)


def _source(page, session, protected):
    from runtime.browser_agent import public_navigation as nav
    from runtime.mission.modular_connect import BrowserPage

    require(type(page) is BrowserPage and type(page.broker) is nav.PublicNavigationBroker
            and page.transport == nav.CHROMIUM_TRANSPORT and len(page.responses) == 1
            and page.expires > time.monotonic() and not page.broker.offline_chromium,'E2_SEALED_SOURCE')
    proof = page.broker.qualified_egress(session)
    request,rb,refs,body = page.responses[0]
    require(type(request) is nav.NavigationRequest and type(rb) is nav.ChromiumReadback
            and type(rb.dom) is nav.RenderedDOM and request.owner_session_sha256 == session
            and request.url == rb.document.final_url and request.origin == page.origin
            and nav.NavigationRequest.from_owner(session,request.request_id,
                dict(url=request.url,origin=page.origin),protected) == request and not manual_only(request.url)
            and rb.content_type == 'text/html' and type(body) is bytes and body == BODY
            and CONTENT == refs.document_sha256 == rb.dom.document_sha256 == rb.document.document_sha256
            and refs is page.spark_references and refs.session == session and refs.tab == request.request_id
            and refs.generation == 1 and not refs.links and not rb.dom.visible_sha256
            and page.dom_sha256 == refs.dom_sha256 == canonical_sha256(rb.dom)
            and page.egress_sha256 == refs.egress_sha256 == canonical_sha256(proof)
            and rb.receipt == nav._chromium_receipt(request,rb.document,'text/html',proof.source,
               'SPARK_BROKERED_DOM',transport_scope=rb.transport_scope,dom=rb.dom),'E2_DOCUMENT_CHANGED')
    return dict(url=request.url,origin=page.origin,request=request.digest,receipt=rb.receipt['receipt_sha256'],
                snapshot=refs.snapshot_sha256,tab=refs.tab,egress=refs.egress_sha256,
                release=list(proof.source),site=proof.private_site_sha256),body


def plan(page, session, operation, protected, *, epoch, issued_ns, expires_ns):
    """No effect. The issuer, presenter and reviewer must see this exact operation."""
    from runtime.host_authority_platform import linux
    from . import p2_route
    enrollment,_ = p2_route._enrolled()
    source,_ = _source(page,session,protected)
    now = time.monotonic_ns()
    require(hex_id(operation,32) and operation not in ('0'*32,source['tab']) and uint(epoch,1)
            and uint(issued_ns,1,now) and uint(expires_ns,now+1,min(int(page.expires*1e9),issued_ns+60*10**9)),
            'E2_SCOPE')
    pid = os.getpid()
    return dict(schema='aioa.live44.e2.control.v2',operation=SCOPE,id=operation,source=source,
                boot=linux.boot_id(),pid=pid,ticks=linux._start_ticks(Path('/proc/self/stat').read_bytes(),pid),
                owner=enrollment['owner_sha256'],epoch=epoch,authority=p2_route._authority_pin(),
                content=CONTENT,selector=SELECTOR,label=LABEL,outcome=RESULT,issued_ns=issued_ns,expires_ns=expires_ns,
                use=1,clicks=1,network=0,probes=0,logins=0,cost_usd=0,downloads=0,renders=1,
                rollback='DISCARD_PRIVATE_CONTEXT',automatic_retry=False)


def _warrant(warrant, approved):
    from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
    from runtime.mission.warrant import approval_digest
    require(type(warrant) is EffectWarrant and warrant.operation_class == SCOPE
            and warrant.authority_scope.operation_classes == (SCOPE,)
            and warrant.owner_scope == approved['owner'] and warrant.task_id == approved['source']['tab']
            and warrant.nonce == approved['id'] and warrant.lease_epoch == approved['epoch']
            and warrant.operation_hash == 'sha256:'+digest(approved)
            and warrant.target_fingerprint == 'sha256:'+digest(approved['source'])
            and warrant.expected_target_revision == CONTENT and warrant.revision_policy is RevisionPolicy.REQUIRE
            and warrant.money_reservation_id == 'NONE' and warrant.authority_scope.monetary_ceiling.currency == 'USD'
            and warrant.authority_scope.monetary_ceiling.amount == 0
            and warrant.approval_digest == approval_digest(warrant)
            and warrant.issued_at <= datetime.now(timezone.utc) < warrant.expires_at,'E2_WARRANT')
    return warrant.digest()


def _verify_claim(verifier, keys, enrolled, base, signatures):
    """Evidence of consumption, never an instruction to create a warrant or sign on behalf of a role."""
    from . import p2_route
    require(type(verifier) is p2_route.SignatureVerifier,'E2_VERIFIER')
    fields(signatures,('assessor','owner_platform','guardian_issuer'))
    previous = None
    ids = {'assessor':enrolled['assessor_public_key'],'owner_platform':keys.owner_platform,
           'guardian_issuer':keys.guardian_issuer}
    for role,key in ids.items():
        domain = 'aioa.live44.e2.'+role+'.v2'
        body = verifier.open(domain,signatures[role],key)
        fields(body,('schema','question','previous','evidence'))
        require(body['schema'] == domain and body['previous'] == previous
                and canonical_bytes(body['question']) == canonical_bytes(base),'E2_SIGNATURE')
        item = body['evidence']
        if role == 'assessor':
            fields(item,('origin_control_sha256','approved_response'))
            require(_seal(item['origin_control_sha256']) and item['approved_response'] == CONTENT,'E2_ORIGIN')
        elif role == 'owner_platform':
            fields(item,('authentication','receipt_sha256','authenticated_ns','cached','fallback_admin'))
            require(item['authentication'] == 'fresh_auth_self' and _seal(item['receipt_sha256'])
                    and item['cached'] is item['fallback_admin'] is False
                    and uint(item['authenticated_ns'],base['plan']['issued_ns']+1,time.monotonic_ns()),'E2_OWNER')
            owner_time = item['authenticated_ns']
        else:
            fields(item,('consumed_ns','pep_decision_sha256','warrant_receipt'))
            receipt = dict(kind='WARRANT_CONSUMPTION_ONLY',warrant_digest=base['warrant'],
                           grants_replay=False,effect_verified=False)
            require(uint(item['consumed_ns'],owner_time,time.monotonic_ns()) and _seal(item['pep_decision_sha256'])
                    and canonical_bytes(item['warrant_receipt']) == canonical_bytes(receipt),'E2_CONSUMPTION')
        previous = digest(signatures[role])
    return previous


def _frame(data):
    raw = canonical_bytes(data)+b'\n'
    require(len(raw) <= 1024,'E2_FRAME')
    return raw


class Interaction:
    """Host-provided, already consumed one-click warrant plus two distinct authenticated control peers."""
    def __init__(self, *, approved, warrant, signatures, supervisor, witness, observer_pin):
        from runtime.host_authority_platform import linux
        from runtime.host_authority_platform.launch_channel import ControlLink
        from . import p2_route
        from .c5_return import _peer

        record,keys = p2_route._enrolled()
        require(type(supervisor) is type(witness) is ControlLink and supervisor._stop is not None
                and supervisor.peer[1:] == (0,0) and supervisor.identity != witness.identity,'E2_PEERS')
        self.pin = _peer(witness,observer_pin,record['observer_uid'],linux.boot_id())
        self.supervisor,self.witness = supervisor,witness
        self.enrollment,self.keys = record,keys
        self.verifier = p2_route.SignatureVerifier(record)
        self.warrant,self.subject,self.signatures = warrant,canonical_bytes(approved),canonical_bytes(signatures)
        self.base = dict(plan=approved,warrant=_warrant(warrant,approved),observer=digest(asdict(observer_pin)))
        self.claim = _verify_claim(self.verifier,keys,record,self.base,signatures)
        self.limit = linux.boottime_ns()+approved['expires_ns']-time.monotonic_ns()
        self.spent,self.stop,self.events,self.previous = False,False,[],ZERO

    def current(self):
        from . import p2_route
        from ._h2_linux import _live_channel
        approved = self.base['plan']
        require(not self.stop and canonical_bytes(approved) == self.subject
                and time.monotonic_ns() < approved['expires_ns'] and approved['authority'] == p2_route._authority_pin()
                and p2_route._enrolled() == (self.enrollment,self.keys)
                and self.base['warrant'] == _warrant(self.warrant,approved),'E2_REVOKED')
        self.pin.check()
        for link in (self.supervisor,self.witness):
            link._check(self.limit)
            _live_channel(link.sock)

    def verify(self, page, session, protected):
        self.current()
        approved = self.base['plan']
        actual = plan(page,session,approved['id'],protected,epoch=approved['epoch'],
                      issued_ns=approved['issued_ns'],expires_ns=approved['expires_ns'])
        require(canonical_bytes(actual) == self.subject,'E2_RELEASE_DRIFT')
        return actual

    def record(self, phase, detail, current):
        from . import p2_route
        current()
        require(len(self.events) < 3 and phase == ('armed','before','closed')[len(self.events)],'E2_EVENT_ORDER')
        event = dict(schema='aioa.live44.e2.observer.v2',phase=phase,previous=self.previous,
                     grant=self.claim,subject=digest(self.base),detail=detail,sequence=len(self.events))
        self.witness.send('e-two-observe',event,self.limit)
        answer = p2_route.wait_private(self.witness,self.limit,'e-two-observed',current)
        report = self.verifier.open(event['schema'],answer,self.keys.kernel_witness)
        fields(report,('event','independent_trace','loss','extra_targets','network','clicks','workers_remaining'))
        require(canonical_bytes(event) == canonical_bytes(report['event'])
                and _seal(report['independent_trace']) and report['independent_trace'] != digest(event)
                and uint(report['loss'],0,0) and uint(report['extra_targets'],0,0)
                and uint(report['network'],0,0)
                and uint(report['clicks'],int(phase=='closed'),int(phase=='closed'))
                and (uint(report['workers_remaining'],0,0) if phase == 'closed'
                     else uint(report['workers_remaining'],1)), 'E2_INDEPENDENT_MEASUREMENT')
        self.events.append(answer)
        self.previous = digest(answer)
        current()

    def converse(self, exchange, launch, data, current):
        from . import p2_route
        from .c5_session import _parse
        from runtime.mission import spark_tool_contract as spark

        keys = ('launcher_pid','init_pid','net_namespace','pid_namespace')
        process = {k:launch.proof[k] for k in keys}
        require(launch.proof['command_released'] is True and all(uint(value,2) for value in process.values())
                and process['init_pid'] != process['launcher_pid'],'E2_PROCESS')
        self.record('armed',process,current)
        first = _parse(exchange(_frame(dict(action='OBSERVE_ONCE',binding=data['binding']))),4096)
        fields(first,('binding','before'))
        require(first['binding'] == data['binding'],'E2_OBSERVATION')
        before = first['before']
        call = _decision(data,before)
        self.record('before',dict(visible=before,tool=call.evidence()),current)
        # Exact native veto at the last boundary. An old document receipt is not a click grant.
        question = dict(schema='aioa.live44.e2.release.v2',attempt=self.claim,observation=digest(before),
                        control=call.evidence(),observer=self.previous,profile=digest(data),uses=1)
        self.supervisor.send('e-two-boundary',question,self.limit)
        decision = p2_route.wait_private(self.supervisor,self.limit,'e-two-release',current)
        body = self.verifier.open(question['schema'],decision,self.keys.guardian_issuer)
        require(canonical_bytes(body) == canonical_bytes(question),'E2_GATE')
        self.release = decision
        def veto(proposal):
            current()
            return proposal is call and len(self.events) == 2 and self.spent
        def effect(_):
            current()
            claim = digest(decision)
            packet = dict(binding=data['binding'],action='OPEN_DISCLOSURE_ONCE',claim=claim,state=digest(before))
            row = _parse(exchange(_frame(packet)),4096)
            fields(row,('claim','after','transition'))
            proof = transition(before,row['after'])
            require(row['claim'] == claim and row['transition'] == proof,'E2_EFFECT_UNKNOWN')
            current()
            self.summary = dict(binding=data['binding'],transition=proof,claim=claim,clicks=1,closed=True)
            return spark.SparkObservation(row,'CONTROLLED_DOCUMENT_ONLY',proof)
        result = spark.dispatch_spark_tool(call,pep=veto,executor=effect)
        require(result['state']=='OBSERVED','E2_EFFECT_UNKNOWN')
        self.receipt = result['receipt']

    def close(self):
        self.stop = True
        try:
            self.witness.close()
        finally:
            self.supervisor.close()


def _run(claim, approved, body, cancel, deadline, lock):
    """Call only after durable claim and Core admission. Separate from P2 GET and C5 render."""
    from runtime.browser_agent import chrome_process_read as chrome
    from runtime.meta_hackathon.runtime_adapter import current_source
    from runtime.mission.modular_commander import _browser_slot
    from .p1_launch import PRIVATE_SITE_MOUNT, reviewed_private_site
    from .c5_session import _parse

    require(type(claim) is Interaction and claim.spent and not claim.stop and claim.subject == canonical_bytes(approved)
            and not chrome.agent_preview_blocker() and list(current_source()) == approved['source']['release'],
            'E2_RELEASE_DRIFT')
    def current():
        cancel.check(deadline)
        claim.current()
    current()
    site = reviewed_private_site(approved['source']['site'])
    data = dict(mime='text/html',url=approved['source']['url'],digest=CONTENT,binding=claim.claim,
                expires_ns=min(approved['expires_ns'],int(deadline*10**9)))
    _input(data,body)
    launch = chrome.ChromiumLifecycle(cancel)
    interpreter = '/usr/bin/python3.12'
    with ExitStack() as stack:
        require(_browser_slot.acquire(blocking=False),'E2_BROWSER_BUSY')
        stack.callback(_browser_slot.release)
        meta = chrome._sealed_input(stack,'e-two-meta',canonical_bytes(data))
        source = chrome._sealed_input(stack,'e-two-body',body)
        argv = [*chrome._networkless_browser_argv(),
                '--setenv','AIOA_HOST_NETNS',os.readlink('/proc/self/ns/net'),
                '--setenv','PYTHONPATH','/app:/app/runtime:'+PRIVATE_SITE_MOUNT,
                '--setenv','PYTHONNOUSERSITE','1',
                '--ro-bind',str(chrome.ROOT/'runtime'),'/app/runtime',
                '--ro-bind',str(chrome.ROOT/'lab'),'/app/lab',
                '--ro-bind',str(site),PRIVATE_SITE_MOUNT,
                '--ro-bind-data',str(meta),'/document.json',
                '--ro-bind-data',str(source),'/response.bin',*chrome._PRIVATE_PROFILE,
                '--',interpreter,'-B','-c',chrome._LAB_ENTRY,interpreter,'-B','-c',
                'from runtime.browser_agent.sparkhat_browser.e2_control import worker; worker()']
        try:
            current()
            code,raw,_ = chrome._run_isolated_chromium(argv,launch,deadline,4096,(meta,source),fence=lock,
                terminal=True, converse=lambda exchange:claim.converse(exchange,launch,data,current))
        finally:
            if launch.proof.get('command_released') and launch.cleanup != 'VERIFIED':
                chrome._PREVIEW_CLEANUP_HELD.set()
        current()
        require(code == 0 and launch.cleanup == 'VERIFIED' and raw.endswith(b'\n')
                and canonical_bytes(_parse(raw[:-1],4096)) == canonical_bytes(claim.summary),'E2_CLEANUP_UNKNOWN')
        claim.record('closed',dict(summary=claim.summary,cleanup=launch.cleanup,receipt=digest(claim.receipt)),current)
        current()
        return dict(state='INDEPENDENT_REVIEW_REQUIRED',live_verified=False,automatic_retry=False,base=claim.base,
                    approvals=json.loads(claim.signatures),release=claim.release,summary=claim.summary,
                    recorded=claim.events,receipt=claim.receipt,cleanup=launch.cleanup)
