"""Exact Native owner binding for the existing Core GitHub remote route.

Muse text is proposal data. This module creates neither a Core nor a governor.
It reuses Native's admitted owner, SQLite, host signer, worker cancellation,
warrant ledger, policy epoch, intent/outbox and ServiceGuard. No ambient gh
credential is used. Every ambiguous mutation is readback-only afterwards.
"""
import json
import re
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from runtime.core_admission import Capability
from runtime.failure_boundary import RepairBoundaryError, failure_boundary
from runtime.mcp_bridge import github_remote
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.git_publish import (
    DEMO_REPOSITORY,
    CoreRemoteGitRoute,
    GitTreeSnapshot,
    RemoteGitPlan,
    verify_retained_github_result,
)
from runtime.mission.governor import ReservationRequest
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.warrant import approval_digest, require
from runtime.mobile_gateway import wire
from runtime.mobile_gateway.service import SCHEMA as MOBILE_SCHEMA
from runtime.mobile_gateway.service import plain
from runtime.providers.exact import CancellationToken

OPS=frozenset(('github_auth_status','github_write_list','github_write_status','github_write_approve',
               'github_write_reconcile','github_write_stop'))


def _source(host):
    return github_remote.GitHubAppCredentialSource(host.root/'github-app',mode='LIVE')


def authorization(host):
    host._require_qualified_operator()
    try:
        config,_=_source(host).configuration()
        return {'status':'APP_CONFIGURED_SCOPE_CHECK_AT_START','configured':True,
            'installation_id':config['installation_id'],'repository':DEMO_REPOSITORY,
            'permissions':dict(github_remote.PERMISSIONS),'scope_verified':False,
            'credential_disclosed':False,'ambient_cli_used':False}
    except ValueError:
        return {'status':'BLOCKED_EXTERNAL','configured':False,'reason':'GITHUB_APP_NOT_CONFIGURED',
            'repository':DEMO_REPOSITORY,'scope_verified':False,'credential_disclosed':False,'ambient_cli_used':False}


def blockers(host):
    host._require_qualified_operator()
    governor=getattr(host.missions,'_chat_governor',None)
    if governor is None:return ['NATIVE_CHAT_GOVERNOR_REQUIRED']
    state=(_run(host,Capability.READ,governor._load) if getattr(host,'foundation',None) is not None
           and getattr(host.foundation.lifecycle._boundary,'settlement_handle',None) is not None
           else governor.inspect(host.core.local_operator(Capability.READ)))
    reasons=[]
    if state['kill']:reasons.append('KILL_SWITCH')
    if any(r['state']=='UNKNOWN' for r in state['reservations'].values()):
        reasons.append('BLOCKED_OWNER_LIABILITY_UNKNOWN')
    if not authorization(host)['configured']:reasons.append('GITHUB_APP_NOT_CONFIGURED')
    return reasons


def _run(host,purpose,callback):
    foundation=getattr(host,'foundation',None)
    if foundation is not None and getattr(foundation.lifecycle._boundary,'settlement_handle',None) is not None:
        return host.missions._run(purpose,callback)
    return host.mobile._run(purpose,callback)


def _get(host,operation_id):
    return _run(host,Capability.READ,lambda tx:tx.get(RecordKind.OPERATION,'native-github-'+operation_id))


def _worker_active(host,operation_id):
    worker=host.missions._workers.get('github-'+operation_id)
    return worker is not None and worker.is_alive()


def _preflight_interrupted(host,data):
    return data['state']=='GITHUB_PROPOSAL_READING' and (
        time.time()>=data['expires_at'] or data.get('stop_requested') is True
        or host.instance_id!=data['core_instance_id']
        or host.source!=(data['source_sha'],data['capsule_digest']))


def retained_in_transaction(tx):
    """Validate every Native GitHub domain row before selecting live states."""
    states=('GITHUB_PROPOSAL_READING','GITHUB_PROPOSAL_FAILED','GITHUB_PROPOSED','GITHUB_APPROVAL_PENDING',
        'GITHUB_APPROVED','GITHUB_RUNNING','GITHUB_RECONCILING','GITHUB_UNKNOWN','GITHUB_VERIFIED')
    rows=tx.scan(RecordKind.OPERATION,limit=1024)
    require(len(rows)<1024,'GITHUB_HISTORY_LIMIT')
    by_id={row.record_id:row for row in rows};selected=[]
    for row in rows:
        row.verify()
        state=row.payload.get('state');schema=row.payload.get('schema')
        belongs=(row.record_id.startswith('native-github-')
                 or schema==MOBILE_SCHEMA and type(state) is str and state.startswith('GITHUB_'))
        if not belongs:continue
        operation_id=row.payload.get('operation_id')
        require(schema==MOBILE_SCHEMA and type(operation_id) is str and wire.HEX32.fullmatch(operation_id),
                'GITHUB_HISTORY_INTEGRITY')
        if row.record_id.startswith('native-github-source-'):
            request=row.payload.get('source_chat_request_id')
            require(state=='GITHUB_SOURCE_BINDING' and type(request) is str and wire.HEX32.fullmatch(request)
                    and row.record_id=='native-github-source-'+request,'GITHUB_HISTORY_INTEGRITY')
            operation=by_id.get('native-github-'+operation_id)
            require(operation is not None and operation.payload.get('schema')==MOBILE_SCHEMA
                    and operation.payload.get('operation_id')==operation_id,'GITHUB_HISTORY_INTEGRITY')
        else:
            require(row.record_id=='native-github-'+operation_id and state in states,'GITHUB_HISTORY_INTEGRITY')
            selected.append(row)
    return tuple(selected)


def history(host):
    host._require_qualified_operator()
    def read(tx):
        rows=[r.payload for r in retained_in_transaction(tx)
              if r.payload.get('core_instance_id') and r.payload.get('source_chat_request_id')]
        rows.sort(key=lambda p:p['created_at'],reverse=True)
        operations=[]
        for data in rows[:20]:
            status='GITHUB_PROPOSAL_FAILED' if _preflight_interrupted(host,data) else data['state']
            operation_id=data['operation_id']
            if status=='GITHUB_VERIFIED':
                status='GITHUB_UNKNOWN'
                saved=tx.get(RecordKind.OPERATION,'github-result-'+operation_id)
                if saved is not None:
                    try:
                        proposal=plain(data)
                        plan,_=_decode(proposal)
                        packet=_verify_native_result(host,proposal,plan,operation_id,saved)
                        if packet['receipt']['live_verified'] is True:status='GITHUB_VERIFIED'
                    except (AttributeError, KeyError, TypeError, ValueError):
                        pass  # An unauthenticated index entry remains uncertain.
            operations.append({'operation_id':operation_id,'status':status,'created_at':data['created_at'],
                               'mode':'APPROVED WRITE' if data.get('warrant') else 'PROPOSE'})
        return operations,len(rows)>20

    operations,truncated=_run(host,Capability.READ,read)
    return {'operations':operations,'history_truncated':truncated,'authorization':authorization(host),'blockers':blockers(host),
        'automatic_retry':False}


def _save(host,operation_id,data,*,expected=None):
    foundation=getattr(host,'foundation',None)
    settling=foundation is not None and getattr(foundation.lifecycle._boundary,'settlement_handle',None) is not None
    if settling:host._require_qualified_operator()
    def mutation(tx):
        if not settling:host._require_qualified_operator()
        key='native-github-'+operation_id;prior=tx.get(RecordKind.OPERATION,key)
        require(expected is None or prior is not None and prior.payload['state'] in expected,
                'GITHUB_OPERATION_STATE_CHANGED')
        saved=dict(data)
        if prior is not None and prior.payload.get('stop_requested') is True:saved['stop_requested']=True
        host.mobile._record(tx,key,saved,prior,at=int(time.time()))
    _run(host,Capability.COMMIT,mutation)


def _decode(data):
    p=data['plan']
    plan=RemoteGitPlan(files={k:v.encode() for k,v in p['files'].items()},title=p['pr_title'],body=p['pr_body'],
        **{k:p[k] for k in ('operation_id','issued_at','base_sha','base_tree_sha','source_sha','capsule_digest',
                           'source_reply_sha256','source_receipt_sha256')})
    base=GitTreeSnapshot(p['base_tree_sha'],{k:tuple(v) for k,v in data['base_entries'].items()})
    require(plan.payload()==p,'GITHUB_PLAN_INTEGRITY')
    return plan,base


def _verify_native_result(host,data,plan,operation_id,saved):
    # Reconstruct the original bindings without asking the current warrant ledger for execution authority.
    operation,raw_warrant=data.get('operation'),data.get('warrant')
    require(type(operation) is dict and type(raw_warrant) is dict,'GITHUB_RESULT_INTEGRITY')
    warrant=EffectWarrant.from_dict(raw_warrant)
    operation_hash='sha256:'+canonical_sha256(operation)
    result=verify_retained_github_result(saved.payload,operation_id=operation_id,plan_digest=plan.digest,
        mode='LIVE',signer_spki=host.identity.spki)
    receipt=result['receipt']
    require(receipt.get('operation_hash')==warrant.operation_hash==operation_hash
            and receipt.get('warrant_digest')==warrant.digest(),'GITHUB_RESULT_INTEGRITY')
    return result


def _check(host,data,*,write):
    host._require_qualified_operator()
    require(not host.missions._closed,'GITHUB_HOST_CLOSED')
    if 'request_window' in data:
        require(_remaining_request_seconds(data['request_window'])>0,'GITHUB_SESSION_DEADLINE')
    if write:
        require(host.source==(data['source_sha'],data['capsule_digest'])
            and host.instance_id==data['core_instance_id'],'GITHUB_OWNER_OR_SOURCE_CHANGED')
        require(time.time()<data['expires_at'],'GITHUB_REVIEW_EXPIRED')
        from .native_tools import chat_read_context
        context=data.get('source_read_context')
        require(type(context) is dict,'GITHUB_DEMO_READ_REQUIRED')
        require(chat_read_context(host,context['request_id'])==context,'GITHUB_SOURCE_READ_CHANGED')
        require(host._auth_deadline==data.get('owner_auth_deadline'),'GITHUB_OWNER_LEASE_CHANGED')
        if data.get('source_chat_authorization') is not None:
            from .chat_session import require_active
            require_active(host.missions,data['source_chat_authorization'])
        row=_get(host,data['operation_id'])
        require(row is not None and not row.payload.get('stop_requested',False),'GITHUB_STOPPED')
    require(canonical_sha256(data['operation'])==data['review_digest'],'GITHUB_REVIEW_CHANGED')


def _boot_digest(operation_id):
    # A boot-local monotonic window cannot gain time across a reboot.
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return canonical_sha256((operation_id,boot))


def _elapsed_clock_ms():
    # Linux boot time is monotonic and includes time spent suspended.
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000


def _budget_template(operation_id):
    return {'schema':'aioa.github-session-request-count.v1','operation_id':operation_id,
            'boot_digest':_boot_digest(operation_id),'start_ms':_elapsed_clock_ms(),
            'used':0,'repository_posts':0,'token_mints':0}


def _remaining_request_seconds(window):
    require(window['boot_digest']==_boot_digest(window['operation_id']),'GITHUB_SESSION_BOOT_CHANGED')
    elapsed=_elapsed_clock_ms()-window['start_ms']
    require(elapsed>=0,'GITHUB_SESSION_CLOCK_CHANGED')
    return (120000-elapsed)/1000


def _count_payload(row,window):
    require(row is not None, 'GITHUB_SESSION_WINDOW_MISSING')
    count=plain(row.payload)
    require(set(count)==set(window) and all(count[k]==window[k] for k in
            ('operation_id','schema','boot_digest','start_ms'))
            and all(type(count[k]) is int for k in ('used','repository_posts','token_mints'))
            and 0<=count['used']<=48 and 0<=count['repository_posts']<=4 and 0<=count['token_mints']<=1
            and count['repository_posts']+count['token_mints']<=count['used'], 'GITHUB_SESSION_WINDOW_CHANGED')
    return count


def _request_budget(host, data):
    key='github-request-count-'+data['operation_id']
    if 'request_window' not in data:
        # Earlier durable plans did not have a session quota record. Distinguish
        # those from a new retained proposal with a lost/malformed reference.
        require(_run(host,Capability.READ,lambda tx:tx.get(RecordKind.OPERATION,key)) is None,
                'GITHUB_SESSION_WINDOW_MISSING')
        return None
    window=data['request_window']
    require(window['schema']=='aioa.github-session-request-count.v1'
            and window['operation_id']==data['operation_id'],'GITHUB_SESSION_WINDOW_CHANGED')
    def remaining():
        return _remaining_request_seconds(window)
    def consume(method,path):
        def reserve(tx):
            row=tx.get(RecordKind.OPERATION,key)
            require(row is not None and remaining()>0,'GITHUB_SESSION_DEADLINE')
            count=_count_payload(row,window)
            require(count['used']<48,'GITHUB_SESSION_REQUEST_LIMIT')
            if method=='POST':
                kind='token_mints' if path.startswith('/app/installations/') else 'repository_posts'
                limit=1 if kind=='token_mints' else 4
                require(count[kind]<limit,'GITHUB_SESSION_REQUEST_LIMIT')
                count[kind]+=1
            count['used']+=1
            tx.replace(StoredRecord(RecordKind.OPERATION,key,host.missions.scope,row.revision+1,count),
                       expected_revision=row.revision)
        _run(host,Capability.COMMIT,reserve)
    return github_remote.GitHubRequestBudget(remaining=remaining,consume=consume)


def _route(host,data,*,write):
    plan,base=_decode(data)
    if getattr(host,'foundation',None) is not None:
        host.foundation.require_bindings()
        journal=host.intent_journal
        require(journal is host.foundation.intent_journal and journal.ledger is host.ledger
                and journal.governor is host.foundation.governor,'GITHUB_CANONICAL_JOURNAL_REQUIRED')
    else:journal=CoreIntentJournal(host.ledger,host.missions._chat_governor)
    budget=_request_budget(host,data)
    def factory(check,cancel):
        # Called only by ServiceGuard AFTER the exact first START ACK.
        credential=_source(host).mint(cancel=cancel,check=check,request_budget=budget)
        return github_remote.GitHubCreateOnly(plan,base,credential,mode='LIVE',request_budget=budget)
    return CoreRemoteGitRoute(journal,plan=plan,base=base,identity=host.identity,
        api_factory=factory,check=lambda:_check(host,data,write=write),
        target_guard=lambda:host.missions._lock,mode='LIVE',request_budget=budget)


def _proposal_read_context(host,message):
    """Bind the actual cached request to its canonical provider and READ receipts.

    The public chat projection alone is insufficient. A forged/edited reply or
    a manually assembled context cannot replace the admitted provider record.
    """
    from runtime.providers.meta_receipts import MetaReceiptView

    from .native_tools import chat_read_context
    cached=host.missions._chat_payloads.get(message['request_id'])
    require(cached is not None,'GITHUB_SOURCE_REQUEST_EXPIRED')
    request=cached[1]
    require(request.digest==message.get('request_digest') and request.task.actor=='LINUX_OWNER'
        and request.task.session_id==canonical_sha256(host.instance_id)[:32], 'GITHUB_SOURCE_REQUEST_CHANGED')
    receipt=MetaReceiptView(host.ledger,governor=host.missions._chat_governor,
        source_reader=host.missions.source_probe).readback(request.digest)
    require(receipt==message['receipt'] and receipt['binding']==request.public_binding(), 'GITHUB_SOURCE_RECEIPT_CHANGED')
    if message.get('authorization') is not None:
        from .chat_session import require_active
        require_active(host.missions,message['authorization'],request.task)
    context=json.loads(request.context_json).get('read_context')
    require(type(context) is dict and context.get('operation')=='github.demo_context','GITHUB_DEMO_READ_REQUIRED')
    require(chat_read_context(host,context['request_id'])==context,'GITHUB_SOURCE_READ_CHANGED')
    return context


def propose(host,value,message):
    """Owned synchronous preflight before any durable binding/network work."""
    host.missions._native_execution_gate()
    with host.missions._native_synchronous(value.get('request_id','invalid'),'GITHUB_PREFLIGHT') as owned:
        return _propose(host,value,message,cancel=owned.cancel if owned is not None else None)


def _propose(host,value,message,*,cancel=None):
    operation_id=value['request_id'];old=_get(host,operation_id)
    if old is not None:
        require(old.payload.get('source_chat_request_id')==value['chat_request_id'],'GITHUB_REQUEST_CONFLICT')
        return view(host,operation_id)
    now=int(time.time())
    window=_budget_template(operation_id)
    pending={'request_window':window,'state':'GITHUB_PROPOSAL_READING','operation_id':operation_id,
        'source_chat_request_id':value['chat_request_id'],'source_reply_sha256':message['receipt']['response_sha256'],
        'source_sha':host.source[0],'capsule_digest':host.source[1],'core_instance_id':host.instance_id,
        'created_at':now,'expires_at':now+300,'stop_requested':False,'warrant':None}
    def reserve(tx):
        host._require_qualified_operator()
        key='native-github-source-'+value['chat_request_id']
        prior=tx.get(RecordKind.OPERATION,key)
        if prior is not None:
            require(prior.payload['source_reply_sha256']==pending['source_reply_sha256'],
                    'GITHUB_MODEL_SOURCE_CONFLICT')
            return prior.payload['operation_id'],False
        host.mobile._record(tx,key,{'state':'GITHUB_SOURCE_BINDING','operation_id':operation_id,
            'source_reply_sha256':pending['source_reply_sha256'],'source_chat_request_id':value['chat_request_id']},at=now)
        host.mobile._record(tx,'native-github-'+operation_id,pending,at=now)
        tx.insert(StoredRecord(RecordKind.OPERATION,'github-request-count-'+operation_id,
                               host.missions.scope,1,window))
        return operation_id,True
    bound,first=_run(host,Capability.COMMIT,reserve)
    if not first:return view(host,bound)
    try:
        with failure_boundary('OWNED_WORK_CALLBACK_FAILED'):
            context=_proposal_read_context(host,message)
            base_sha,base=github_remote.read_demo_base(check=host._require_qualified_operator,cancel=cancel or CancellationToken(),
                                                      request_budget=_request_budget(host,pending))
            require(base_sha==context['data']['commit_sha'] and base.sha==context['data']['tree_sha'],
                    'GITHUB_MODEL_READ_BASE_CHANGED')
            plan=RemoteGitPlan.from_model(message['reply'].encode(),operation_id=operation_id,issued_at=now,
                base_sha=base_sha,base_tree_sha=base.sha,source_sha=host.source[0],capsule_digest=host.source[1],
                source_reply_sha256=message['receipt']['response_sha256'],source_receipt_sha256=canonical_sha256(message['receipt']))
            data={**pending,'plan':plan.payload(),'base_entries':{k:list(v) for k,v in base.entries.items()},
                'source_read_context':context,'source_chat_authorization':message.get('authorization'),
                'owner_auth_deadline':host._auth_deadline,'expires_at':min(pending['expires_at'],context['expires_at'])}
            state=host.missions._chat_governor.inspect(host.core.local_operator(Capability.READ))
            route=_route(host,data,write=True)
            operation=route.operation(host.instance_id,state['epoch'])
            data.update(state='GITHUB_PROPOSED',operation=operation,review_digest=canonical_sha256(operation),
                policy_decision={'decision':'PROPOSE_ONLY','reasons':blockers(host),'observed_at':int(time.time())})
    except (ValueError, RepairBoundaryError) as error:
        # Only GET/validation has happened. Preserve the Muse-turn binding and
        # record a terminal refusal; neither replay nor status may retry it.
        code=str(error)
        if not re.fullmatch('[A-Z][A-Z0-9_]{0,99}',code):code='GITHUB_PROPOSAL_READ_FAILED'
        _save(host,operation_id,{**pending,'state':'GITHUB_PROPOSAL_FAILED','error':code,
            'policy_decision':{'decision':'PROPOSE_DENIED','reasons':[code],'observed_at':int(time.time())}},
            expected={'GITHUB_PROPOSAL_READING'})
        return view(host,operation_id)
    host._require_qualified_operator()
    _save(host,operation_id,data,expected={'GITHUB_PROPOSAL_READING'})
    return view(host,operation_id)


def view(host,operation_id):
    host._require_qualified_operator();row=_get(host,operation_id)
    if row is None:return {'status':'NOT_FOUND','operation_id':operation_id,'execution_authorized':False,'automatic_retry':False}
    data=plain(row.payload);data.pop('schema',None)
    result={'status':data['state'],'operation_id':operation_id,'execution_authorized':False,
        'approval_available':False,'readback_available':False,
        'automatic_retry':False,'authorization':authorization(host),'blockers':blockers(host),
        'proposal':{'operation':'code.commit_draft_pr','target_repo':DEMO_REPOSITORY,
                    'source_chat_request_id':data['source_chat_request_id']}}
    if 'request_window' in data:
        count=_run(host,Capability.READ,lambda tx:_count_payload(tx.get(
            RecordKind.OPERATION,'github-request-count-'+operation_id),data['request_window']))
        result['session_requests']={'charged_requests':count['used'],'repository_post_attempts':count['repository_posts'],
                                    'token_mint_attempts':count['token_mints'],'max_requests':48,'max_seconds':120}
    if 'plan' in data:
        plan,_=_decode(data);result.update(review={**plan.preview(),
            'expected_commit_sha':data['operation']['payload']['commit_sha'],
            'expected_tree_sha':data['operation']['payload']['tree_sha'],
            'policy_epoch':data['operation']['payload']['policy_epoch']},review_digest=data['review_digest'],
            expires_at=data['expires_at'],owner_approval=data.get('warrant') is not None)
        context=data.get('source_read_context')
        if context is not None:
            result['review']['source_read']={'request_id':context['request_id'],
                'receipt_sha256':context['receipt_sha256'],'data_sha256':context['data_sha256'],
                'repository':context['data']['repository'],'repository_id':context['data']['repository_id'],
                'base_sha':context['data']['commit_sha'],'read_source':context['data']['read_source'],
                'observed_at':context['observed_at'],'expires_at':context['expires_at']}
        if data['state']=='GITHUB_PROPOSED':
            try:_check(host,data,write=True)
            except ValueError as error:
                code=str(error)
                result['blockers'].append(code if re.fullmatch('[A-Z][A-Z0-9_]{0,99}',code) else 'GITHUB_SOURCE_BINDING_UNVERIFIED')
        if host.instance_id!=data['core_instance_id'] or host.source!=(data['source_sha'],data['capsule_digest']):
            result['blockers'].append('GITHUB_OWNER_OR_SOURCE_CHANGED')
        if time.time()>=data['expires_at']:result['blockers'].append('GITHUB_REVIEW_EXPIRED')
        if data.get('stop_requested') is True:result['blockers'].append('GITHUB_STOPPED')
        saved=_run(host,Capability.READ,lambda tx:tx.get(RecordKind.OPERATION,'github-result-'+operation_id))
        if saved is not None:
            try:
                result['result']=_verify_native_result(host,data,plan,operation_id,saved)
            except (KeyError, TypeError, ValueError):
                raise wire.MobileError(409) from None
        result['approval_available']=data['state']=='GITHUB_PROPOSED' and not result['blockers']
        active=_worker_active(host,operation_id)
        result['readback_available']=data.get('warrant') is not None and not active
        # Expired owner admission may prevent the worker's final local save.
        # A dead worker is uncertain even if this same Native was renewed.
        if not active and data['state'] in ('GITHUB_APPROVED','GITHUB_RUNNING','GITHUB_RECONCILING'):
            result.update(status='GITHUB_UNKNOWN',readback_available=True)
    if 'error' in data:result['error']=data['error']
    if _preflight_interrupted(host,data):
        # Read projection only: a lost preflight ACK never grants execution.
        result.update(status='GITHUB_PROPOSAL_FAILED',error='GITHUB_PROPOSAL_INTERRUPTED')
    if 'policy_decision' in data:result['policy_decision']=data['policy_decision']
    if result['status']=='GITHUB_VERIFIED':
        receipt=result.get('result',{}).get('receipt',{})
        if receipt.get('live_verified') is not True:
            raise wire.MobileError(409)
    result['signature']=host.identity.sign(result)
    require(len(wire.canonical(result))<=wire.RESPONSE_LIMIT,'GITHUB_REVIEW_RESPONSE_LIMIT')
    return result


def _warrant(host,data,route):
    operation=data['operation'];now=host.ledger.clock()
    deadline=min(data['expires_at'],time.time()+min(240,host._auth_deadline-time.monotonic()))
    expiry=datetime.fromtimestamp(deadline,UTC)
    require((expiry-now).total_seconds()>=120,'GITHUB_OWNER_LEASE_TOO_SHORT')
    return reviewed_remote_warrant(host.ledger,route,operation,now=now,expiry=expiry)


def reviewed_remote_warrant(ledger,route,operation,*,now,expiry):
    """Build the exact, USD0 remote-effect warrant for an owner-reviewed plan."""
    require(route.journal.ledger is ledger and now<expiry<=now+timedelta(seconds=300),
            'GITHUB_WARRANT_WINDOW_DENIED')
    task='github-'+route.plan.operation_id
    scope=AuthorityScope(operation_classes=(operation['operation_class'],),target_scope=operation['target_fingerprint'],
        risk_ceiling=RiskLevel.MODERATE,monetary_ceiling=Money(Decimal(0),'USD'),not_before=now,expires_at=expiry,
        owner_scope=canonical_sha256(ledger.scope),task_scope=task)
    warrant=EffectWarrant(warrant_id='warrant-'+task,task_id=task,owner_scope=scope.owner_scope,
        operation_class=operation['operation_class'],operation_hash='sha256:'+canonical_sha256(operation),
        target_fingerprint=operation['target_fingerprint'],expected_target_revision=operation['expected_target_revision'],
        revision_policy=RevisionPolicy.REQUIRE,decision_dependency_root=route.dependency_root,
        lease_epoch=operation['payload']['policy_epoch'],authority_scope=scope,approval_digest='sha256:'+'0'*64,
        money_reservation_id='NONE',risk_reservation_id='risk-'+task,nonce='nonce-'+task,issued_at=now,expires_at=expiry)
    return replace(warrant,approval_digest=approval_digest(warrant))


def _worker(host,data,warrant,cancel,*,reconcile=False):
    operation_id=data['operation_id']
    try:
        with failure_boundary('OWNED_WORK_CALLBACK_FAILED'):
            route=_route(host,data,write=not reconcile)
            commit=host.core.local_operator(Capability.COMMIT)
            if reconcile:
                foundation=getattr(host,'foundation',None)
                settlement=(foundation is not None and getattr(foundation.lifecycle._boundary,'settlement_handle',None) is not None)
                if settlement:
                    from .native_authority import NativeAccessUse
                    capture=foundation.access.capture(Capability.COMMIT,use=NativeAccessUse.SETTLEMENT)
                    try:
                        foundation.access.require_capture(capture,Capability.COMMIT)
                        outcome=route.reconcile(capture.principal,warrant,cancel=cancel)
                        foundation.access.require_capture(capture,Capability.COMMIT)
                    finally:capture.close()
                else:outcome=route.reconcile(commit,warrant,cancel=cancel)

            else:
                data={**data,'state':'GITHUB_RUNNING'}
                _save(host,operation_id,data,expected={'GITHUB_APPROVED'})
                from runtime.providers.meta_model_api import MODEL
                reserve=ReservationRequest(warrant.risk_reservation_id,warrant.task_id,'github',MODEL,
                    canonical_sha256(data['operation']),0,1)
                outcome=route.dispatch(commit,warrant,data['operation'],reserve,cancel=cancel)
            state='GITHUB_VERIFIED' if outcome['outcome']['contract_type']=='Applied' else 'GITHUB_UNKNOWN'
            _save(host,operation_id,{**data,'state':state},expected={'GITHUB_RUNNING','GITHUB_RECONCILING'})
    except (ValueError, RepairBoundaryError) as error:
        code=str(error)
        if not re.fullmatch('[A-Z][A-Z0-9_]{0,99}',code):code='GITHUB_OUTCOME_UNKNOWN_READBACK_REQUIRED'
        try:
            with failure_boundary('OWNED_WORK_PERSISTENCE_FAILED'):
                _save(host,operation_id,{**data,'state':'GITHUB_UNKNOWN','error':code})
        except (ValueError, RepairBoundaryError):
            return  # Existing START/receipts stay durable and never grant retry.


def _owner_reconcile(host,owner,value):
    """Existing private Unix owner control; retained readback, never execution."""
    require(getattr(host,'foundation',None) is not None,'NATIVE_SETTLEMENT_PARENT_REQUIRED')
    if (set(value)!={'op','operation_id'} or value.get('op')!='github_write_reconcile'
            or type(value.get('operation_id')) is not str or not wire.HEX32.fullmatch(value['operation_id'])):
        raise wire.MobileError(400)
    identity=value['operation_id']
    with host.missions._native_synchronous('github-'+identity,'GITHUB_SETTLEMENT') as owned:
        host._require_qualified_operator()
        host.core.require(owner,Capability.OWNER_APPROVAL,scope=host.missions.scope)
        snapshot=host.missions._native_operation_snapshot(owned.parent)
        require(snapshot is not None,'NATIVE_SETTLEMENT_PARENT_REQUIRED')
        _,data,_,warrant=snapshot
        data=dict(data);data.pop('schema',None)
        require(data['state'] in ('GITHUB_APPROVED','GITHUB_RUNNING','GITHUB_RECONCILING','GITHUB_UNKNOWN','GITHUB_VERIFIED')
                and not owned.cancel.cancelled,'GITHUB_SETTLEMENT_UNAVAILABLE')
        _save(host,identity,{**data,'state':'GITHUB_RECONCILING'},expected={data['state']})
        _worker(host,data,warrant,owned.cancel,reconcile=True)
        return view(host,identity)


def dispatch(host,owner,value):
    require(getattr(host,'foundation',None) is None or value.get('op')!='github_write_reconcile',
            'PRIVATE_NATIVE_SETTLEMENT_REQUIRED')
    host.missions._native_execution_gate()
    with host.missions._native_synchronous(value.get('operation_id','control'),'GITHUB_CONTROL') as owned:
        return _dispatch(host,owner,value,owned=owned)


def _dispatch(host,owner,value,*,owned=None):
    host._require_qualified_operator();host.core.require(owner,Capability.OWNER_APPROVAL,scope=host.missions.scope)
    op=value['op']
    if op in ('github_auth_status','github_write_list'):
        if set(value)!={'op'}:raise wire.MobileError(400)
        return authorization(host) if op=='github_auth_status' else history(host)
    expected={'op','operation_id','review_digest'} if op=='github_write_approve' else {'op','operation_id'}
    if (op not in OPS or set(value)!=expected or type(value.get('operation_id')) is not str
            or not wire.HEX32.fullmatch(value['operation_id'])):raise wire.MobileError(400)
    identity=value['operation_id']
    if op=='github_write_status':return view(host,identity)
    row=_get(host,identity)
    if row is None:raise wire.MobileError(409)
    data=plain(row.payload);data.pop('schema',None)
    if op=='github_write_stop':
        token=host.missions._cancels.get('github-'+identity)
        if token:token.cancel()
        _save(host,identity,{**data,'stop_requested':True})
        raw=data.get('warrant') or data.get('candidate_warrant')
        if raw:
            warrant=EffectWarrant.from_dict(raw)
            if host.mobile._get(host.ledger._key(warrant)) is not None:host.ledger.revoke(owner,warrant)
        return view(host,identity)
    with host.missions._lock:
        native=None;worker_args={'host':host,'data':data}
        if host.missions._native_foundation is not None:
            # The closed worker slot is populated by this source path only.
            native=host.missions._prepare_native_worker('github-'+identity,'GITHUB_PENDING',(worker_args,),
                cancel=owned.cancel if owned is not None else None)
        if op=='github_write_approve':
            if data.get('state')!='GITHUB_PROPOSED' or value['review_digest']!=data.get('review_digest'):
                raise wire.MobileError(409)
            _check(host,data,write=True)
            reasons=blockers(host)
            if reasons:
                _save(host,identity,{**data,'policy_decision':{'decision':'DENY','reasons':reasons,
                    'review_digest':data['review_digest'],'observed_at':int(time.time())}},expected={'GITHUB_PROPOSED'})
                blocked=view(host,identity);blocked.pop('signature')
                blocked.update(status='BLOCKED_EXTERNAL',execution_authorized=False)
                blocked['signature']=host.identity.sign(blocked)
                return blocked
            route=_route(host,data,write=True);warrant=_warrant(host,data,route)
            # Durable pre-approval marker makes a lost approval ACK non-repeatable.
            data={**data,'state':'GITHUB_APPROVAL_PENDING','candidate_warrant':warrant.to_dict(),
                'policy_decision':{'decision':'EXACT_OWNER_APPROVAL','review_digest':data['review_digest'],
                    'observed_at':int(time.time()),'warrant_digest':warrant.digest()}}
            _save(host,identity,data,expected={'GITHUB_PROPOSED'})
            host.ledger.approve(owner,warrant)
            data={**data,'state':'GITHUB_APPROVED','warrant':warrant.to_dict()}
            _save(host,identity,data,expected={'GITHUB_APPROVAL_PENDING'})
        else:
            if not data.get('warrant') or _worker_active(host,identity):raise wire.MobileError(409)
            warrant=EffectWarrant.from_dict(data['warrant'])
            data={**data,'state':'GITHUB_RECONCILING'};_save(host,identity,data)
        if native is not None:
            worker_args.update(host=host,data=data,warrant=warrant,reconcile=op=='github_write_reconcile')
            cancel,worker,handle=native
            host.missions._start_native_worker(worker,handle)
        else:
            cancel=CancellationToken();key='github-'+identity
            worker=threading.Thread(target=_worker,args=(host,data,warrant,cancel),
                kwargs={'reconcile':op=='github_write_reconcile'},daemon=True)
            host.missions._cancels[key]=cancel;host.missions._workers[key]=worker;worker.start()
    return view(host,identity)
