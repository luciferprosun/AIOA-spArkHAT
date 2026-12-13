"""Native GitHub API transport with an explicit, repository-scoped credential.

No ambient gh/PAT credential, proxy, redirect, automatic retry or default LIVE
mode. This port grants no Core authority. Callers must bind an existing Core
warrant and acknowledged intent before admitting any mutating request.
"""
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
import http.client
import os
from pathlib import Path
import re
import ssl
import stat
import threading
import time
from urllib.parse import quote

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from runtime.mission.github_qualification import (
    require_qualified_pdf_plan,
    require_qualified_selected_plan,
)
from runtime.mission.git_publish import (
    AIOA_GITHUB_APP_ID, AIOA_GITHUB_INSTALLATION_ID, AIOA_REPOSITORY_ID, REPOSITORY,
    DEMO_REPOSITORY, DEMO_REPOSITORY_ID, ArtifactGitPlan, GitTreeSnapshot, PdfArtifactPlan, RemoteGitPlan, SelectedGitPlan, git_object,
)
from runtime.mission.git_recipe import canonical, require, sha256
from runtime.mobile_gateway.wire import _decode_json, strict_json, RESPONSE_LIMIT

API_VERSION='2026-03-10'
PERMISSIONS={'contents':'write','pull_requests':'write'}
PREFIX='/repos/'+DEMO_REPOSITORY
TREE_RESPONSE_LIMIT=2 * 1024 * 1024
_AIOA_TREE_RESPONSE=re.compile(re.escape('/repos/'+REPOSITORY)+r'/git/trees/[a-f0-9]{40}\?recursive=1')


def owner_github_app_root():
    return Path.home()/'.config/aioa-sparkhat/github'


def _decode_response(path, raw):
    if _AIOA_TREE_RESPONSE.fullmatch(path):
        require(len(raw)<=TREE_RESPONSE_LIMIT,'GITHUB_RESPONSE_LIMIT')
        return _decode_json(raw)
    return strict_json(raw,limit=RESPONSE_LIMIT)


class GitHubRequestBudget:
    """The Core consumes one ordinal before each wire attempt in one session."""
    def __init__(self, *, remaining, consume):
        require(callable(remaining) and callable(consume), 'GITHUB_SESSION_BUDGET_REQUIRED')
        self.remaining = remaining
        self.consume = consume

    def send(self, transport, method, path, payload, bearer, cancel, timeout):
        require(self.remaining() > 0 and timeout > 0, 'GITHUB_SESSION_DEADLINE')
        self.consume(method, path)
        available = min(timeout, self.remaining())
        require(available > 0, 'GITHUB_SESSION_DEADLINE')
        result = transport(method, path, payload, bearer, cancel, available)
        require(self.remaining() > 0, 'GITHUB_SESSION_DEADLINE')
        return result


def _bounded_send(budget, transport, method, path, payload, bearer, cancel, timeout):
    if budget is None:
        selected = _https_once if transport is None else transport
        return selected(method, path, payload, bearer, cancel, timeout)
    require(type(budget) is GitHubRequestBudget, 'GITHUB_SESSION_BUDGET_REQUIRED')
    if transport is None:
        transport = partial(_https_once, session_remaining=budget.remaining)
    return budget.send(transport, method, path, payload, bearer, cancel, timeout)


def _https_once(method,path,payload,bearer,cancel,timeout,*,session_remaining=None):
    """One bounded TLS request to the fixed host, using existing cancellation."""
    require(method in ('GET','POST') and type(path) is str and path.startswith('/')
        and not any(ord(c)<33 or ord(c)>126 for c in path),'GITHUB_TRANSPORT_DENIED')
    require(type(timeout) in (int,float) and 0<timeout<=20,'GITHUB_TIMEOUT_DENIED')
    deadline=time.monotonic()+timeout
    boot_clock=getattr(time,'CLOCK_BOOTTIME',None)
    require(boot_clock is not None or session_remaining is None,'GITHUB_SESSION_CLOCK_UNAVAILABLE')
    boot_deadline=None if boot_clock is None else time.clock_gettime_ns(boot_clock)+int(timeout*1_000_000_000)

    def time_left():
        cancel.check(deadline)
        if boot_deadline is None:
            left=deadline-time.monotonic()
        else:
            left=(boot_deadline-time.clock_gettime_ns(boot_clock))/1_000_000_000
        if session_remaining is not None:
            left=min(left,session_remaining())
        require(left>0,'GITHUB_SESSION_DEADLINE')
        return left

    body=None if payload is None else canonical(payload)
    require(body is None or len(body)<=RESPONSE_LIMIT,'GITHUB_REQUEST_LIMIT')
    context=ssl.create_default_context()
    connection=http.client.HTTPSConnection('api.github.com',timeout=time_left(),context=context)
    connection.auto_open=0
    cancel.attach(connection)
    timer=None
    try:
        timer=threading.Timer(time_left(),cancel.interrupt_transport)
        timer.daemon=True
        timer.start()
        connection.connect()
        cancel.track_socket(connection.sock)
        headers={'Accept':'application/vnd.github+json','X-GitHub-Api-Version':API_VERSION,
                 'User-Agent':'AIOA-Core-CreateOnly/1','Content-Type':'application/json'}
        if bearer is not None:
            require(type(bearer) is str and re.fullmatch(r'[A-Za-z0-9_.-]{16,8192}',bearer),
                    'GITHUB_CREDENTIAL_FORMAT_DENIED')
            headers['Authorization']='Bearer '+bearer
        # Reuse the charged session ordinal. Connect, DNS, TLS or suspend may
        # have exhausted either deadline before any HTTP bytes were emitted.
        connection.sock.settimeout(time_left())
        connection.request(method,path,body=body,headers=headers)
        response=connection.getresponse()
        time_left()
        # Never follow Location and never expose error bodies or request headers.
        if response.status not in (200,201):return response.status,b''
        limit=TREE_RESPONSE_LIMIT if method=='GET' and _AIOA_TREE_RESPONSE.fullmatch(path) else RESPONSE_LIMIT
        raw=response.read(limit+1)
        require(len(raw)<=limit,'GITHUB_RESPONSE_LIMIT')
        time_left()
        return response.status,raw
    finally:
        if timer is not None:timer.cancel()
        cancel.detach();connection.close()


def _private_file(root,name,limit):
    root=Path(root).absolute();info=root.lstat()
    require(root.resolve()==root and stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
        and not info.st_mode&0o077,'GITHUB_PRIVATE_CREDENTIAL_REQUIRED')
    fd=os.open(root/name,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
            and not info.st_mode&0o077 and 0<info.st_size<=limit,'GITHUB_PRIVATE_CREDENTIAL_REQUIRED')
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(limit+1)
        after=os.fstat(fd)
        require(len(raw)==info.st_size and (info.st_ino,info.st_size,info.st_mtime_ns)==
            (after.st_ino,after.st_size,after.st_mtime_ns),'GITHUB_PRIVATE_CREDENTIAL_REQUIRED')
        return raw
    finally:os.close(fd)


@dataclass(frozen=True,slots=True)
class InstallationCredential:
    bearer: str=field(repr=False)
    installation_id: int
    expires_at: int
    proof_digest: str
    mode: str
    repository_id: int = DEMO_REPOSITORY_ID
    repository: str = DEMO_REPOSITORY
    permission_scope: tuple[tuple[str, str], ...] = tuple(PERMISSIONS.items())
    plan_digest: str | None = None

    def evidence(self):
        return {'schema':'aioa.github-scoped-credential.v1','mode':self.mode,
            'installation_id':self.installation_id,'repository_id':self.repository_id,'repository':self.repository,
            'permissions':dict(self.permission_scope),'expires_at':self.expires_at,
            'scope_readback_sha256':self.proof_digest,'credential_disclosed':False}


class GitHubAppCredentialSource:
    """Narrow a private App installation to this demo and verify its scope."""
    def __init__(self,root,*,mode='DISABLED',transport=None,clock=time.time):
        require(mode in ('DISABLED','OFFLINE_FIXTURE','LIVE') and callable(clock)
            and (callable(transport) if mode=='OFFLINE_FIXTURE' else transport is None),
            'GITHUB_CREDENTIAL_CONFIGURATION_DENIED')
        self.root,self.mode,self._transport,self.clock=Path(root),mode,transport,clock

    def configuration(self):
        """Private validation only. No credential, signature or network output."""
        try:
            value=strict_json(_private_file(self.root,'app.json',4096))
            require(set(value)=={'schema','client_id','installation_id'} and value['schema']=='aioa.github-app.v1'
                and type(value['client_id']) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',value['client_id'])
                and type(value['installation_id']) is int and 1<=value['installation_id']<=2**53,
                'GITHUB_PRIVATE_CREDENTIAL_REQUIRED')
            key=serialization.load_pem_private_key(_private_file(self.root,'private-key.pem',16384),password=None)
            require(isinstance(key,rsa.RSAPrivateKey) and 2048<=key.key_size<=4096,
                    'GITHUB_PRIVATE_CREDENTIAL_REQUIRED')
            return value,key
        except (OSError,ValueError,TypeError,UnsupportedAlgorithm):
            raise ValueError('GITHUB_PRIVATE_CREDENTIAL_REQUIRED') from None

    def mint(self,*,cancel,check,request_budget=None,artifact_plan=None,fixture_transport=None,
             collaboration_plan=None,publication_plan=None,qualification=None):
        require(self.mode!='DISABLED' and callable(check),'GITHUB_CREDENTIAL_DISABLED')
        if type(publication_plan) is SelectedGitPlan:
            # V1 mint opens only with a valid owner-issued qualification
            # scoped to this exact plan; without one the refusal is the
            # historical QUALIFICATION_REQUIRED.
            require_qualified_selected_plan(qualification, publication_plan, now=int(self.clock()))
        if type(publication_plan) is PdfArtifactPlan:
            # PDF-artifact mint opens only with a valid owner-issued
            # qualification scoped to this exact plan (same code as V1).
            require_qualified_pdf_plan(qualification, publication_plan, now=int(self.clock()))
        require(publication_plan is None or (
            type(publication_plan) in (RemoteGitPlan, PdfArtifactPlan, SelectedGitPlan)
            and publication_plan.aioa_repository
            and self.mode=='LIVE' and artifact_plan is collaboration_plan is fixture_transport is None),
            'GITHUB_NATIVE_ROUTE_REQUIRED')
        if collaboration_plan is not None:
            from runtime.mcp_bridge.github_collaboration import CollaborationPlan

            require(type(collaboration_plan) is CollaborationPlan and artifact_plan is None
                    and self.mode=='OFFLINE_FIXTURE' and callable(fixture_transport),
                    'GITHUB_COLLABORATION_FIXTURE_REQUIRED')
        else:
            require(artifact_plan is None and fixture_transport is None or
                    type(artifact_plan) is ArtifactGitPlan and self.mode=='OFFLINE_FIXTURE' and callable(fixture_transport),
                    'GITHUB_ARTIFACT_FIXTURE_REQUIRED')
        config,key=self.configuration();now=int(self.clock());check()
        repository_id,repository=DEMO_REPOSITORY_ID,DEMO_REPOSITORY
        scoped_plan=publication_plan or artifact_plan or collaboration_plan
        if scoped_plan is not None:
            expected_installation=(AIOA_GITHUB_INSTALLATION_ID if publication_plan is not None
                                   else scoped_plan.installation_id)
            require(config['installation_id']==expected_installation,'GITHUB_INSTALLATION_BINDING')
            repository_id,repository=scoped_plan.repository_id,scoped_plan.repository
        requested_permissions=PERMISSIONS if collaboration_plan is None else collaboration_plan.permissions
        require(not cancel.cancelled,'GITHUB_STOPPED')
        encode=lambda b:base64.urlsafe_b64encode(b).rstrip(b'=')
        data=b'.'.join((encode(canonical({'alg':'RS256','typ':'JWT'})),
            encode(canonical({'iss':config['client_id'],'iat':now-60,'exp':now+120}))))
        jwt=(data+b'.'+encode(key.sign(data,padding.PKCS1v15(),hashes.SHA256()))).decode()
        transport=self._transport if self.mode=='OFFLINE_FIXTURE' else None
        if fixture_transport is not None:
            transport=fixture_transport
        if self.mode == 'LIVE':
            # Verify access on the exact repository for either write route.
            # An account-level installation can exclude the test repository.
            status,raw=_bounded_send(request_budget,transport,'GET','/repos/'+repository+'/installation',
                                     None,jwt,cancel,15)
            require(status != 404, 'GITHUB_APP_REPOSITORY_NOT_VISIBLE')
            require(status==200,'GITHUB_INSTALLATION_BINDING')
            installation=strict_json(raw,limit=RESPONSE_LIMIT)
            require(type(installation) is dict,'GITHUB_INSTALLATION_BINDING')
            account=installation.get('account')
            granted=installation.get('permissions')
            require(installation.get('id')==config['installation_id']
                    and installation.get('app_id')==AIOA_GITHUB_APP_ID
                    and type(account) is dict and account.get('login')==repository.split('/')[0]
                    and type(account.get('id')) is int and account['id']>0
                    and installation.get('target_id')==account['id']
                    and installation.get('target_type') in ('User','Organization')
                    and installation.get('repository_selection')=='selected'
                    and 'suspended_at' in installation and installation['suspended_at'] is None
                    and type(granted) is dict and granted.get('metadata')=='read'
                    and all(granted.get(k)==v for k,v in PERMISSIONS.items()),
                    'GITHUB_INSTALLATION_BINDING')
            check();require(not cancel.cancelled,'GITHUB_STOPPED')
        try:
            status,raw=_bounded_send(request_budget,transport,'POST','/app/installations/'+str(config['installation_id'])+'/access_tokens',
                {'repository_ids':[repository_id],'permissions':dict(requested_permissions)},jwt,cancel,15)
        except Exception:
            raise ValueError('GITHUB_CREDENTIAL_UNKNOWN_NO_RETRY') from None
        require(status != 422, 'GITHUB_APP_SCOPED_TOKEN_REJECTED')
        try:
            require(status==201,'GITHUB_CREDENTIAL_UNKNOWN_NO_RETRY')
            value=strict_json(raw,limit=RESPONSE_LIMIT)
        except Exception:
            raise ValueError('GITHUB_CREDENTIAL_UNKNOWN_NO_RETRY') from None
        permissions=value.get('permissions');repositories=value.get('repositories')
        require(type(permissions) is dict and set(permissions) in (set(requested_permissions),set(requested_permissions)|{'metadata'})
            and all(permissions.get(k)==v for k,v in requested_permissions.items())
            and permissions.get('metadata','read')=='read' and value.get('repository_selection')=='selected',
            'GITHUB_CREDENTIAL_SCOPE_DENIED')
        expected=[(repository_id,repository)]
        require(type(repositories) is list and all(type(r) is dict and type(r.get('id')) is int for r in repositories)
            and [(r.get('id'),r.get('full_name')) for r in repositories]==expected,'GITHUB_CREDENTIAL_SCOPE_DENIED')
        token=value.get('token')
        # Installation tokens are opaque, including GitHub's 2026 stateless
        # ghs_APPID_JWT format. Keep the transport bound and reject header bytes.
        require(type(token) is str and re.fullmatch(r'[A-Za-z0-9_.-]{16,8192}',token),'GITHUB_CREDENTIAL_SCOPE_DENIED')
        try:
            expiry=datetime.strptime(value['expires_at'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
            require(60<expiry-int(self.clock())<=3600,'GITHUB_CREDENTIAL_SCOPE_DENIED')
            expiry=min(expiry,now+3600)
        except (KeyError,TypeError,ValueError):raise ValueError('GITHUB_CREDENTIAL_SCOPE_DENIED') from None
        check();require(not cancel.cancelled,'GITHUB_STOPPED')
        try:
            status,raw=_bounded_send(request_budget,transport,'GET','/installation/repositories?per_page=100&page=1',None,token,cancel,15)
            require(status==200,'GITHUB_CREDENTIAL_UNKNOWN_NO_RETRY')
            result=strict_json(raw,limit=RESPONSE_LIMIT)
        except Exception:raise ValueError('GITHUB_CREDENTIAL_UNKNOWN_NO_RETRY') from None
        listed=result.get('repositories')
        require(type(result.get('total_count')) is int and result['total_count']==1 and type(listed) is list
            and all(type(r) is dict and type(r.get('id')) is int for r in listed)
            and [(r.get('id'),r.get('full_name')) for r in listed]==expected,'GITHUB_CREDENTIAL_SCOPE_DENIED')
        if self.mode == 'LIVE':
            owner=listed[0].get('owner')
            require(listed[0].get('private') is False and type(owner) is dict
                    and owner.get('id')==account['id'] and owner.get('login')==account['login'],
                    'GITHUB_CREDENTIAL_SCOPE_DENIED')
        require(int(self.clock())<expiry and not cancel.cancelled,'GITHUB_CREDENTIAL_EXPIRED')
        proof=sha256(canonical({'installation_id':config['installation_id'],'repository_ids':[repository_id],
            'repositories':expected,'permissions':permissions,'expires_at':int(expiry),
            **({'app_id':AIOA_GITHUB_APP_ID,'account_id':account['id'],
                'plan_digest':publication_plan.digest} if publication_plan is not None else {})}))
        return InstallationCredential(token,config['installation_id'],int(expiry),proof,self.mode,repository_id,repository,
                                      tuple(requested_permissions.items()),
                                      scoped_plan.digest if publication_plan or collaboration_plan else None)


def _require_workflow_free_base(snapshot):
    require(not any(path.startswith('.github/workflows/') for path in snapshot.entries),
            'GITHUB_EXISTING_WORKFLOWS_REVIEW_REQUIRED')


def require_workflow_policy(plan, base, candidate):
    if not plan.aioa_repository:
        _require_workflow_free_base(base)
        return
    def github_entries(snapshot):
        return {path: entry for path, entry in snapshot.entries.items()
                if path.split('/',1)[0].casefold()=='.github'}
    require(github_entries(base)==github_entries(candidate),'GITHUB_WORKFLOW_CHANGE_DENIED')


class GitHubCreateOnly:
    """One exact plan, four create-only steps, then independent GET evidence.

    No step can be resumed or retried here. The caller supplies Core's durable
    first-attempt marker; a new object cannot erase it. Readback never POSTs.
    A transport fixture is explicitly labeled and cannot be installed as LIVE.
    """
    def __init__(self,plan,base,credential,*,mode='DISABLED',transport=None,clock=time.time,request_budget=None,
                 qualification=None):
        artifact=type(plan) is ArtifactGitPlan
        selected=type(plan) is SelectedGitPlan
        pdf=type(plan) is PdfArtifactPlan
        if selected and mode!='OFFLINE_FIXTURE':
            # OFFLINE_FIXTURE keeps its historical allowance unchanged.
            # Any other mode (notably LIVE) opens for V1 only with a valid
            # owner-issued qualification scoped to this exact plan.
            require_qualified_selected_plan(qualification, plan,
                                            now=int(clock()) if callable(clock) else None)
        if pdf and mode!='OFFLINE_FIXTURE':
            # Same rule as V1, for the standalone PDF plan: OFFLINE_FIXTURE
            # keeps its historical allowance; LIVE (and the credential-less
            # PUBLIC_READ_ONLY readback) opens only with a valid
            # owner-issued qualification scoped to this exact plan.
            require_qualified_pdf_plan(qualification, plan,
                                       now=int(clock()) if callable(clock) else None)
        require(type(plan) in (RemoteGitPlan,ArtifactGitPlan,SelectedGitPlan,PdfArtifactPlan) and type(base) is GitTreeSnapshot
            and base.sha==plan.base_tree_sha and (type(credential) is InstallationCredential
                or credential is None and (mode=='PUBLIC_READ_ONLY' or (artifact or selected or pdf) and mode=='OFFLINE_FIXTURE')),
            'GITHUB_PLAN_BINDING_REQUIRED')
        require(not artifact or mode=='OFFLINE_FIXTURE','GITHUB_ARTIFACT_FIXTURE_REQUIRED')
        require(mode in ('DISABLED','OFFLINE_FIXTURE','LIVE','PUBLIC_READ_ONLY')
            and (credential is None or credential.mode==mode)
            and (callable(transport) if mode=='OFFLINE_FIXTURE' else transport is None)
            and callable(clock),'GITHUB_TRANSPORT_CONFIGURATION_DENIED')
        require(credential is None or type(credential.proof_digest) is str and re.fullmatch('[a-f0-9]{64}',credential.proof_digest)
            and type(credential.installation_id) is int and credential.installation_id>0
            and credential.repository_id==plan.repository_id and credential.repository==plan.repository
            and credential.plan_digest==(plan.digest if plan.aioa_repository else None)
            and dict(credential.permission_scope)==PERMISSIONS
            and (not plan.aioa_repository or credential.installation_id==AIOA_GITHUB_INSTALLATION_ID)
            and (not artifact or credential.installation_id==plan.installation_id),
            'GITHUB_CREDENTIAL_SCOPE_DENIED')
        self.plan,self.base,self.credential,self.mode=plan,base,credential,mode
        self.tree=plan.tree_for(base);self.commit_sha=plan.commit_sha_for_tree(self.tree.sha)
        self.prefix='/repos/'+plan.repository
        self._transport,self.clock=transport,clock
        self.request_budget=request_budget
        self._attempted=set();self.request_count=0
        self.pull_query=(self.prefix+'/pulls?head='+quote(plan.repository.split('/')[0]+':'+plan.branch,safe='')
                         +'&base=main&state=all&per_page=2')

    def _call(self,method,path,payload,*,check,cancel,deadline,absent=False):
        require(self.mode!='DISABLED','GITHUB_REMOTE_DISABLED')
        require(type(self.plan) not in (ArtifactGitPlan, SelectedGitPlan) or self.mode=='OFFLINE_FIXTURE' and callable(self._transport),
                'GITHUB_ARTIFACT_FIXTURE_REQUIRED')
        require(self.mode!='PUBLIC_READ_ONLY' and self.credential is not None or method=='GET','GITHUB_READBACK_ONLY')
        prefix=self.prefix
        allowed_get={prefix,prefix+'/git/ref/heads/main',prefix+'/git/ref/heads/'+self.plan.branch,
            prefix+'/git/commits/'+self.plan.base_sha,prefix+'/git/commits/'+self.commit_sha,
            prefix+'/git/trees/'+self.base.sha+'?recursive=1',prefix+'/git/trees/'+self.tree.sha+'?recursive=1',
            self.pull_query,*(prefix+'/git/blobs/'+m['git_blob_sha'] for m in self.plan.manifest().values())}
        if self.plan.aioa_repository:
            allowed_get.add(prefix+'/branches/main')
        require((method=='GET' and payload is None and (path in allowed_get or
            re.fullmatch(re.escape(prefix)+r'/pulls/[1-9][0-9]{0,8}',path))) or
            (method=='POST' and (path,payload) in self.plan.steps(self.base,self.tree).values()),
            'GITHUB_ENDPOINT_DENIED')
        check();cancel.check(deadline)
        require(self.credential is None or int(self.clock())<self.credential.expires_at,'GITHUB_CREDENTIAL_EXPIRED')
        require(self.request_count<self.plan.payload()['api_request_limit'],'GITHUB_API_BUDGET_EXHAUSTED')
        self.request_count+=1
        transport=self._transport if self.mode=='OFFLINE_FIXTURE' else None
        try:
            status,raw=_bounded_send(self.request_budget,transport,method,path,payload,self.credential.bearer if self.credential else None,
                cancel,min(15,deadline-time.monotonic()))
        except Exception:
            raise ValueError('GITHUB_WRITE_UNKNOWN_NO_RETRY' if method=='POST' else 'GITHUB_GET_UNVERIFIED') from None
        if status in (401,403,429):
            if method=='POST':raise ValueError('GITHUB_WRITE_UNKNOWN_HTTP_'+str(status)+'_NO_RETRY')
            raise ValueError({401:'GITHUB_AUTHENTICATION_401',403:'GITHUB_PERMISSION_403',429:'GITHUB_RATE_LIMIT_429'}[status])
        try:
            if absent and method=='GET' and status==404:return None
            require(status==(201 if method=='POST' else 200),'GITHUB_HTTP_STATUS_UNCONFIRMED')
            # Reuse the existing bounded duplicate-key/number/depth decoder.
            value=strict_json(b'{"items":'+raw+b'}',limit=RESPONSE_LIMIT)['items'] if path==self.pull_query else _decode_response(path,raw)
            cancel.check(deadline)
            return value
        except Exception:
            raise ValueError('GITHUB_WRITE_UNKNOWN_NO_RETRY' if method=='POST' else 'GITHUB_GET_UNVERIFIED') from None

    def _repo(self,**args):
        value=self._call('GET',self.prefix,None,**args)
        require(value.get('id')==self.plan.repository_id and value.get('full_name')==self.plan.repository
            and value.get('default_branch')=='main' and value.get('private') is False
            and value.get('archived') is False and value.get('disabled') is False,'GITHUB_REPOSITORY_READBACK_MISMATCH')

    def _main(self,**args):
        value=self._call('GET',self.prefix+'/git/ref/heads/main',None,**args)
        require(value.get('ref')=='refs/heads/main' and value.get('object',{}).get('type')=='commit'
            and value['object'].get('sha')==self.plan.base_sha,'GITHUB_BASE_CHANGED')
        if self.plan.aioa_repository:
            branch=self._call('GET',self.prefix+'/branches/main',None,**args)
            require(branch.get('name')=='main' and branch.get('protected') is True
                    and branch.get('commit',{}).get('sha')==self.plan.base_sha,'GITHUB_MAIN_PROTECTION_UNVERIFIED')

    def _head(self, **args):
        return self._call('GET', self.prefix + '/git/ref/heads/' + self.plan.branch, None, **args)

    def _require_head(self, ref):
        obj = ref.get('object') if type(ref) is dict else None
        require(type(obj) is dict and obj.get('type') == 'commit' and obj.get('sha') == self.commit_sha
                and ref.get('ref') == 'refs/heads/' + self.plan.branch, 'GITHUB_REF_READBACK_MISMATCH')

    def _read_base_tree(self, **args):
        value=self._call('GET',self.prefix+'/git/commits/'+self.plan.base_sha,None,**args)
        require(value.get('sha')==self.plan.base_sha and value.get('tree',{}).get('sha')==self.base.sha,
                'GITHUB_BASE_CHANGED')
        value=self._call('GET',self.prefix+'/git/trees/'+self.base.sha+'?recursive=1',None,**args)
        observed = GitTreeSnapshot.from_github(value, expected_sha=self.base.sha)
        require(observed == self.base, 'GITHUB_BASE_CHANGED')
        return observed

    def preflight(self,*,check,cancel,deadline=None):
        self.plan.require_public_content()
        args={'check':check,'cancel':cancel,'deadline':deadline or time.monotonic()+60}
        self._repo(**args)
        selected = type(self.plan) is SelectedGitPlan
        if not selected:
            self._main(**args)
        self._read_base_tree(**args)
        require_workflow_policy(self.plan,self.base,self.tree)
        value=self._head(absent=True,**args)
        require(value is None,'GITHUB_BRANCH_ALREADY_EXISTS')
        if selected:
            self._main(**args)

    def execute(self,*,check,cancel,begin_step,reader=None):
        require(self.mode in ('OFFLINE_FIXTURE','LIVE') and self.credential is not None,'GITHUB_READBACK_ONLY')
        require(callable(begin_step),'GITHUB_DURABLE_STEP_MARKER_REQUIRED')
        if type(self.plan) in (ArtifactGitPlan, SelectedGitPlan, PdfArtifactPlan):
            require(type(reader) is GitHubCreateOnly and reader.plan==self.plan and reader.base==self.base
                    and reader.mode=='OFFLINE_FIXTURE' and reader.credential is None and reader is not self,
                    'GITHUB_INDEPENDENT_READER_REQUIRED')
        else:
            require(reader is None,'GITHUB_READBACK_INJECTION_DENIED')
            reader=self
        deadline=time.monotonic()+120
        args={'check':check,'cancel':cancel,'deadline':deadline}
        self.preflight(**args)
        steps=self.plan.steps(self.base,self.tree)
        def post(step):
            path,payload=steps[step]
            check();cancel.check(deadline)
            require(step not in self._attempted,'GITHUB_STEP_ALREADY_ATTEMPTED')
            self._attempted.add(step)
            require(begin_step(step,sha256(canonical({'method':'POST','path':path,'payload':payload}))) is True,
                    'GITHUB_STEP_ALREADY_ATTEMPTED')
            return self._call('POST',path,payload,**args)
        if self.plan.report is not None:
            blob = post('report_blob')
            require(blob.get('sha') == git_object('blob', self.plan.report.raw), 'GITHUB_REPORT_BLOB_ACK_MISMATCH')
        tree=post('tree')
        require(tree.get('sha')==self.tree.sha,'GITHUB_TREE_ACK_MISMATCH')
        if type(self.plan) is SelectedGitPlan:
            self._main(**args)
        commit=post('commit')
        require(commit.get('sha')==self.commit_sha,'GITHUB_COMMIT_ACK_MISMATCH')
        self._main(**args)
        ref=post('branch')
        require(ref.get('ref')=='refs/heads/'+self.plan.branch and ref.get('object',{}).get('sha')==self.commit_sha
            and ref['object'].get('type')=='commit','GITHUB_REF_ACK_MISMATCH')
        # Creating a PR is a separately declared step, only after commit GETs.
        observed=reader.readback(**args)
        require(observed['state']=='COMMIT_VERIFIED_PR_MISSING','GITHUB_PR_PRECONDITION_DENIED')
        self._main(**args)
        self._require_head(self._head(**args))
        acknowledgement = post('draft_pr')
        observed = reader.readback(**args)
        if type(self.plan) is SelectedGitPlan:
            identity = self._draft_identity(acknowledgement)
            require(observed.get('draft_identity') == identity, 'GITHUB_DRAFT_EFFECT_UNATTRIBUTED')
            observed['publication_ack'] = {'plan_digest': self.plan.digest,
                'scope_readback_sha256': self.credential.proof_digest,
                'draft_response_sha256': sha256(canonical(acknowledgement)), 'draft_identity': identity}
        return observed

    @staticmethod
    def _draft_identity(value):
        require(type(value) is dict and type(value.get('user')) is dict
                and all(type(n) is int and n > 0 for n in (value.get('number'), value.get('id'),
                    value['user'].get('id'))), 'GITHUB_DRAFT_EFFECT_UNATTRIBUTED')
        return {'number': value['number'], 'id': value['id'], 'creator_id': value['user']['id']}

    def _commit(self,value):
        require(type(value) is dict and value.get('sha')==self.commit_sha
            and value.get('tree',{}).get('sha')==self.tree.sha and value.get('message')==self.plan.message
            and type(value.get('parents')) is list and [p.get('sha') for p in value['parents']]==[self.plan.base_sha],
            'GITHUB_COMMIT_READBACK_MISMATCH')
        expected=self.plan.commit_payload(self.tree.sha)
        for name in ('author','committer'):
            actual=value.get(name)
            require(type(actual) is dict and all(actual.get(k)==v for k,v in expected[name].items()),
                'GITHUB_COMMIT_READBACK_MISMATCH')

    def readback(self,*,check,cancel,deadline=None):
        args={'check':check,'cancel':cancel,'deadline':deadline or time.monotonic()+90}
        self._repo(**args)
        result={'schema':'aioa.github-write-readback.v1','mode':self.mode,'live_verified':False,
            'state':'UNRESOLVED','remote_effect_verified':False,'automatic_retry':False,
            'api_request_limit':self.plan.payload()['api_request_limit'],'write_retry_limit':0,
            'repository':self.plan.repository,'repository_id':self.plan.repository_id,'plan_digest':self.plan.digest,
            'branch':self.plan.branch,'expected_commit_sha':self.commit_sha,'commit_sha':None,'pr_url':None}
        ref=self._head(absent=True, **args)
        commit=self._call('GET',self.prefix+'/git/commits/'+self.commit_sha,None,absent=True,**args)
        if commit is not None:self._commit(commit)
        if ref is None:
            if commit is not None:result.update(state='COMMIT_OBJECT_ONLY',commit_sha=self.commit_sha)
            return result
        self._require_head(ref)
        self._commit(commit)
        tree=self._call('GET',self.prefix+'/git/trees/'+self.tree.sha+'?recursive=1',None,**args)
        observed_tree = GitTreeSnapshot.from_github(tree, expected_sha=self.tree.sha)
        require(observed_tree == self.tree, 'GITHUB_TREE_READBACK_MISMATCH')
        blobs={}
        for path,metadata in self.plan.manifest().items():
            blob=self._call('GET',self.prefix+'/git/blobs/'+metadata['git_blob_sha'],None,**args)
            try:
                require(blob.get('encoding')=='base64' and type(blob.get('content')) is str,'GITHUB_BLOB_READBACK_MISMATCH')
                raw=base64.b64decode(blob['content'].replace('\n',''),validate=True)
                require(blob.get('sha')==metadata['git_blob_sha'] and blob.get('size')==metadata['bytes']
                    and sha256(raw)==metadata['sha256'] and git_object('blob',raw)==metadata['git_blob_sha'],
                    'GITHUB_BLOB_READBACK_MISMATCH')
                if type(self.plan) is PdfArtifactPlan:
                    # The blob hash already proves these bytes are the
                    # validated PDF; the shape check makes the readback
                    # evidence explicit instead of hash-only.
                    require(raw.startswith(b'%PDF-') and raw.endswith(b'%%EOF\n'),
                            'GITHUB_BLOB_READBACK_MISMATCH')
                if type(self.plan) is SelectedGitPlan:
                    require(raw == self.plan.files[path], 'GITHUB_BLOB_READBACK_MISMATCH')
            except (ValueError,TypeError):raise ValueError('GITHUB_BLOB_READBACK_MISMATCH') from None
            blobs[path]=sha256(raw)
        result.update(state='COMMIT_VERIFIED_PR_MISSING',commit_sha=self.commit_sha,
            commit_url='https://github.com/'+self.plan.repository+'/commit/'+self.commit_sha,
            manifest_sha256=sha256(canonical(self.plan.manifest())),
            commit_get_sha256=sha256(canonical(commit)),tree_get_sha256=sha256(canonical(tree)),blobs=blobs)
        if self.plan.aioa_repository:
            result.update(tree_sha=self.tree.sha,base_sha=self.plan.base_sha,base_tree_sha=self.base.sha)
        if type(self.plan) is ArtifactGitPlan:
            result.update(scope='TEST',base_sha=self.plan.base_sha,base_tree_sha=self.base.sha,
                          ref='refs/heads/'+self.plan.branch,tree_sha=self.tree.sha,
                          artifact_digest=self.plan.source_reply_sha256)
        pulls=self._call('GET',self.pull_query,None,**args)
        require(type(pulls) is list and len(pulls)<=1,'GITHUB_PR_READBACK_AMBIGUOUS')
        if not pulls:
            require(self._head(absent=True, **args) == ref, 'GITHUB_REF_CHANGED_DURING_READBACK')
            return result
        require(type(pulls[0]) is dict and type(pulls[0].get('number')) is int and 0<pulls[0]['number']<10**9,
                'GITHUB_PR_READBACK_MISMATCH')
        number=pulls[0]['number'];pull=self._call('GET',self.prefix+'/pulls/'+str(number),None,**args)
        url='https://github.com/'+self.plan.repository+'/pull/'+str(number)
        require(pull.get('number')==number and pull.get('html_url')==url and pull.get('draft') is True
            and pull.get('state')=='open' and pull.get('merged') is False and pull.get('title')==self.plan.title
            and pull.get('body')==self.plan.body and pull.get('maintainer_can_modify') is False,
            'GITHUB_PR_READBACK_MISMATCH')
        for name,branch,sha in (('head',self.plan.branch,self.commit_sha),('base','main',self.plan.base_sha)):
            value=pull.get(name,{})
            require(value.get('ref')==branch and value.get('sha')==sha
                and value.get('repo',{}).get('id')==self.plan.repository_id
                and value['repo'].get('full_name')==self.plan.repository,'GITHUB_PR_READBACK_MISMATCH')
        if type(self.plan) in (ArtifactGitPlan, SelectedGitPlan):
            base = self._read_base_tree(**args)
            # Reapply the verified preimages and canonical patch to the independently read Git tree.
            require(self.plan.tree_for(base) == observed_tree, 'GITHUB_TREE_READBACK_MISMATCH')
            blobs = {}
            for change in self.plan.patch.patchset.files:
                before, after = base.entries.get(change.path), observed_tree.entries.get(change.path)
                blobs[change.path] = {'before': before[2] if before else None,
                                      'after': after[2] if after else None}
            result['reviewed_changes'] = {'diff_sha256': sha256(self.plan.diff_bytes()), 'git_blobs': blobs}
            if type(self.plan) is SelectedGitPlan:
                result['draft_identity'] = self._draft_identity(pull)
        if type(self.plan) is PdfArtifactPlan:
            # Reapply the single PDF to the independently read base tree and
            # attach explicit PDF readback evidence (blob SHA, size, SHA-256).
            base = self._read_base_tree(**args)
            require(self.plan.tree_for(base) == observed_tree, 'GITHUB_TREE_READBACK_MISMATCH')
            result['pdf_artifact'] = {
                'path': self.plan.pdf.path,
                'sha256': self.plan.pdf.metadata()['sha256'],
                'git_blob_sha': self.plan.pdf.metadata()['git_blob_sha'],
                'bytes': len(self.plan.pdf.raw),
                'receipt_sha256': self.plan.pdf.receipt_sha256,
            }
        # Both refs can move during the independent PR and tree reads.
        self._main(**args)
        final=self._head(**args)
        require(final==ref,'GITHUB_REF_CHANGED_DURING_READBACK')
        result.update(state='COMMIT_AND_DRAFT_PR_VERIFIED',remote_effect_verified=True,
            live_verified=self.mode in ('LIVE','PUBLIC_READ_ONLY'),pr_url=url,pr_number=number,
            pr_get_sha256=sha256(canonical(pull)))
        return result


def read_demo_base(*,check,cancel,mode='LIVE',transport=None,request_budget=None,aioa_repository=False):
    """Fixed public GETs for a proposal; no credential is minted or loaded."""
    require(mode in ('LIVE','OFFLINE_FIXTURE') and callable(check)
        and (transport is None if mode=='LIVE' else callable(transport)),'GITHUB_READ_CONFIGURATION_DENIED')
    deadline=time.monotonic()+40
    port=None if mode=='LIVE' else transport
    repository,repository_id=(REPOSITORY,AIOA_REPOSITORY_ID) if aioa_repository else (DEMO_REPOSITORY,DEMO_REPOSITORY_ID)
    prefix='/repos/'+repository
    def get(path):
        check();cancel.check(deadline)
        try:
            status,raw=_bounded_send(request_budget,port,'GET',path,None,None,cancel,min(10,deadline-time.monotonic()))
            require(status==200,'GITHUB_BASE_READ_UNVERIFIED')
            value=_decode_response(path,raw);cancel.check(deadline)
            return value
        except Exception:raise ValueError('GITHUB_BASE_READ_UNVERIFIED') from None
    repo=get(prefix)
    require(repo.get('id')==repository_id and repo.get('full_name')==repository
        and repo.get('default_branch')=='main' and repo.get('private') is False
        and repo.get('archived') is False and repo.get('disabled') is False,'GITHUB_REPOSITORY_READBACK_MISMATCH')
    ref=get(prefix+'/git/ref/heads/main');obj=ref.get('object')
    require(ref.get('ref')=='refs/heads/main' and type(obj) is dict and obj.get('type')=='commit'
        and type(obj.get('sha')) is str and re.fullmatch('[a-f0-9]{40}',obj['sha']),'GITHUB_BASE_READ_UNVERIFIED')
    if aioa_repository:
        branch=get(prefix+'/branches/main')
        require(branch.get('name')=='main' and branch.get('protected') is True
                and branch.get('commit',{}).get('sha')==obj['sha'],'GITHUB_MAIN_PROTECTION_UNVERIFIED')
    commit=get(prefix+'/git/commits/'+obj['sha']);tree=commit.get('tree')
    require(commit.get('sha')==obj['sha'] and type(tree) is dict and type(tree.get('sha')) is str
        and re.fullmatch('[a-f0-9]{40}',tree['sha']),'GITHUB_BASE_READ_UNVERIFIED')
    snapshot=GitTreeSnapshot.from_github(get(prefix+'/git/trees/'+tree['sha']+'?recursive=1'),expected_sha=tree['sha'])
    if not aioa_repository:
        _require_workflow_free_base(snapshot)
    check()
    return obj['sha'],snapshot
