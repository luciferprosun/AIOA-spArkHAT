"""Offline GitHub protocol faults. A fixture result is never LIVE evidence."""
import base64
import json
import os
from pathlib import Path
import subprocess
import time
import unittest
from dataclasses import replace
from textwrap import dedent
from unittest.mock import patch

from runtime.mission.git_publish import (
    AIOA_GITHUB_INSTALLATION_ID, REPOSITORY, RemoteGitPlan, GitTreeSnapshot, git_object, DEMO_REPOSITORY,
)
from runtime.mcp_bridge.github_remote import InstallationCredential, PREFIX
from runtime.providers.exact import CancellationToken


def base_with_workflow():
    blob = git_object('blob', b'name: Existing workflow\n')
    workflows = git_object('tree', b'100644 check.yml\0' + bytes.fromhex(blob))
    github = git_object('tree', b'40000 workflows\0' + bytes.fromhex(workflows))
    root = git_object('tree', b'40000 .github\0' + bytes.fromhex(github))
    return GitTreeSnapshot(root, {
        '.github': ('040000', 'tree', github),
        '.github/workflows': ('040000', 'tree', workflows),
        '.github/workflows/check.yml': ('100644', 'blob', blob),
    })


class RemoteExecutionTests(unittest.TestCase):
    def setUp(self):
        self.base=GitTreeSnapshot(git_object('tree',b''),{})
        self.plan=RemoteGitPlan(files={'agent-demo/proposal.py':b'VALUE = 1\n'},title='Add a proposal',
            body='Model proposal reviewed by owner.',operation_id='1'*32,issued_at=1793851200,
            base_sha='2'*40,base_tree_sha=self.base.sha,source_sha='3'*40,capsule_digest='4'*64,
            source_reply_sha256='5'*64,source_receipt_sha256='6'*64)
        self.tree=self.base.add_files(self.plan.files);self.commit=self.plan.commit_sha_for_tree(self.tree.sha)
        self.credential=InstallationCredential('ghs_OFFLINE_TEST_ONLY',73,int(time.time())+3600,'a'*64,'OFFLINE_FIXTURE')
        self.cancel=CancellationToken();self.calls=[];self.markers={};self.objects={};self.fail=None
        self.bad_blob=False;self.kill=False

    def check(self):
        if self.kill:raise ValueError('OWNER_STOPPED')

    def begin(self,step,digest):
        if step in self.markers:return False
        self.markers[step]=digest;return True

    def tree_value(self,tree):
        return {'sha':tree.sha,'truncated':False,'tree':[{'path':p,'mode':m,'type':t,'sha':s}
            for p,(m,t,s) in tree.entries.items()]}

    def pull(self):
        return {'number':1,'html_url':'https://github.com/'+self.plan.repository+'/pull/1','state':'open',
            'draft':True,'merged':False,'maintainer_can_modify':False,'title':self.plan.title,'body':self.plan.body,
            'head':{'ref':self.plan.branch,'sha':self.commit,'repo':{'id':self.plan.repository_id,'full_name':self.plan.repository}},
            'base':{'ref':'main','sha':self.plan.base_sha,'repo':{'id':self.plan.repository_id,'full_name':self.plan.repository}}}

    def transport(self,method,path,payload,bearer,cancel,timeout,*,session_remaining=None):
        if session_remaining is not None:self.assertGreater(session_remaining(),0)
        self.calls.append((method,path,payload))
        prefix = '/repos/' + self.plan.repository
        result={};status=200
        if method=='POST':
            allowed = [prefix+'/git/trees',prefix+'/git/commits',prefix+'/git/refs',prefix+'/pulls']
            if self.plan.report is not None:
                allowed.append(prefix+'/git/blobs')
            self.assertIn(path, allowed)
            marker_check=getattr(self,'marker_assertion',None)
            if marker_check is not None:marker_check()
            else:self.assertTrue(self.markers,'durable step must precede every POST')
            self.assertEqual(self.credential.bearer,bearer)
            self.objects[path]=payload;status=201
            if path.endswith('/blobs'):
                data = base64.b64decode(payload['content'], validate=True)
                self.assertEqual('base64', payload['encoding'])
                result = {'sha': git_object('blob', data)}
            elif path.endswith('/trees'):result={'sha':self.tree.sha}
            elif path.endswith('/commits'):result={'sha':self.commit}
            elif path.endswith('/refs'):result={'ref':'refs/heads/'+self.plan.branch,'object':{'type':'commit','sha':self.commit}}
            else:result=self.pull()
            if path==self.fail:raise TimeoutError('provider response lost AFTER remote application')
        else:
            self.assertEqual(self.credential.bearer,bearer,'independent GET uses only the same narrowed installation')
            if path==prefix:result={'id':self.plan.repository_id,'full_name':self.plan.repository,'default_branch':'main','private':False,'archived':False,'disabled':False}
            elif path==prefix+'/branches/main':result={'name':'main','protected':True,'commit':{'sha':self.plan.base_sha}}
            elif path==prefix+'/git/ref/heads/main':result={'ref':'refs/heads/main','object':{'type':'commit','sha':self.plan.base_sha}}
            elif path==prefix+'/git/commits/'+self.plan.base_sha:result={'sha':self.plan.base_sha,'tree':{'sha':self.base.sha}}
            elif path==prefix+'/git/trees/'+self.base.sha+'?recursive=1':result=self.tree_value(self.base)
            elif path==prefix+'/git/ref/heads/'+self.plan.branch:
                if prefix+'/git/refs' not in self.objects:return 404,b''
                result={'ref':'refs/heads/'+self.plan.branch,'object':{'type':'commit','sha':self.commit}}
            elif path==prefix+'/git/commits/'+self.commit:
                if prefix+'/git/commits' not in self.objects:return 404,b''
                p=self.plan.commit_payload(self.tree.sha)
                result={**p,'sha':self.commit,'tree':{'sha':self.tree.sha},'parents':[{'sha':self.plan.base_sha}]}
            elif path==prefix+'/git/trees/'+self.tree.sha+'?recursive=1':result=self.tree_value(self.tree)
            elif path.startswith(prefix+'/git/blobs/'):
                oid = path.rsplit('/', 1)[1]
                if self.plan.report is not None and oid == git_object('blob', self.plan.report.raw):
                    data = base64.b64decode(self.objects[prefix+'/git/blobs']['content'], validate=True)
                else:
                    data=b'CHANGED\n' if self.bad_blob else next(data for data in self.plan.files.values()
                        if git_object('blob',data)==oid)
                result={'sha':path.rsplit('/',1)[1],'size':len(data),'encoding':'base64','content':base64.b64encode(data).decode()}
            elif path.startswith(prefix+'/pulls?'):result=[self.pull()] if prefix+'/pulls' in self.objects else []
            elif path==prefix+'/pulls/1':result=self.pull()
            else:raise AssertionError((method,path))
        return status,json.dumps(result).encode()

    def api(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly
        return GitHubCreateOnly(self.plan,self.base,self.credential,mode='OFFLINE_FIXTURE',transport=self.transport)

    def execute(self,api):
        return api.execute(check=self.check,cancel=self.cancel,begin_step=self.begin)

    def test_exact_create_only_sequence_and_independent_full_readback(self):
        api=self.api();result=self.execute(api)
        self.assertEqual(['tree','commit','branch','draft_pr'],list(self.markers))
        self.assertEqual([PREFIX+s for s in ('/git/trees','/git/commits','/git/refs','/pulls')],
            [p for m,p,_ in self.calls if m=='POST'])
        self.assertEqual(self.commit,result['commit_sha']);self.assertTrue(result['remote_effect_verified'])
        self.assertEqual('OFFLINE_FIXTURE',result['mode']);self.assertFalse(result['live_verified'])
        self.assertFalse(self.objects[PREFIX+'/pulls']['maintainer_can_modify'])
        posts=sum(m=='POST' for m,_,_ in self.calls)
        with self.assertRaises(ValueError):self.execute(self.api())
        self.assertEqual(posts,sum(m=='POST' for m,_,_ in self.calls))

    def test_independent_pr_readback_requires_exact_maintainer_permission(self):
        self.execute(self.api())
        original_transport = self.transport

        for fields in ({}, {"maintainer_can_modify": True}, {"maintainer_can_modify": 0}):
            with self.subTest(fields=fields):
                def transport(method, path, payload, bearer, cancel, timeout):
                    status, raw = original_transport(method, path, payload, bearer, cancel, timeout)
                    if method == "GET" and path == PREFIX + "/pulls/1":
                        pull = json.loads(raw)
                        del pull["maintainer_can_modify"]
                        pull.update(fields)
                        raw = json.dumps(pull).encode()
                    return status, raw

                calls_before = len(self.calls)
                with patch.object(self, "transport", side_effect=transport):
                    with self.assertRaisesRegex(ValueError, "^GITHUB_PR_READBACK_MISMATCH$"):
                        self.api().readback(check=self.check, cancel=self.cancel)
                self.assertTrue(all(method == "GET" for method, _, _ in self.calls[calls_before:]))

    def test_workflow_in_pinned_base_blocks_execution_before_any_post(self):
        self.base = base_with_workflow()
        self.plan = replace(self.plan, files=dict(self.plan.files), base_tree_sha=self.base.sha)
        self.tree = self.base.add_files(self.plan.files)
        self.commit = self.plan.commit_sha_for_tree(self.tree.sha)

        with self.assertRaisesRegex(ValueError, '^GITHUB_EXISTING_WORKFLOWS_REVIEW_REQUIRED$'):
            self.execute(self.api())
        self.assertEqual({}, self.markers)
        self.assertEqual({}, self.objects)
        self.assertTrue(all(method == 'GET' for method, _, _ in self.calls))

    def test_aioa_plan_keeps_workflows_and_checks_main_protection(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly

        base = base_with_workflow()
        plan = replace(self.plan, files=dict(self.plan.files), base_tree_sha=base.sha, aioa_repository=True)
        api = GitHubCreateOnly(plan, base, None, mode='PUBLIC_READ_ONLY')
        self.assertEqual('aioa/demo-' + plan.operation_id, plan.branch)
        self.assertEqual(AIOA_GITHUB_INSTALLATION_ID, plan.payload()['installation_id'])
        self.assertEqual(base.entries['.github'], api.tree.entries['.github'])
        prefix = '/repos/' + REPOSITORY
        readback = {
            prefix: {'id': plan.repository_id, 'full_name': REPOSITORY, 'default_branch': 'main',
                     'private': False, 'archived': False, 'disabled': False},
            prefix + '/git/ref/heads/main': {'ref': 'refs/heads/main',
                                           'object': {'type': 'commit', 'sha': plan.base_sha}},
            prefix + '/branches/main': {'name': 'main', 'protected': True, 'commit': {'sha': plan.base_sha}},
            prefix + '/git/commits/' + plan.base_sha: {'sha': plan.base_sha, 'tree': {'sha': base.sha}},
            prefix + '/git/trees/' + base.sha + '?recursive=1': self.tree_value(base),
        }

        def transport(method, path, payload, bearer, cancel, timeout):
            self.assertEqual('GET', method)
            self.assertIsNone(bearer)
            if path == prefix + '/git/ref/heads/' + plan.branch:
                return 404, b''
            return 200, json.dumps(readback[path], indent=4).encode()

        with patch('runtime.mcp_bridge.github_remote._https_once', side_effect=transport):
            api.preflight(check=self.check, cancel=self.cancel)
            readback[prefix + '/branches/main']['protected'] = False
            with self.assertRaisesRegex(ValueError, 'GITHUB_MAIN_PROTECTION_UNVERIFIED'):
                api.preflight(check=self.check, cancel=self.cancel)

        for path in ('.github/workflows/check.yml', '.github/workflows/new.yml', '.GITHUB/Workflows/new.yml'):
            with self.assertRaisesRegex(ValueError, 'GITHUB_PATH_DENIED'):
                replace(plan, files={path: b'name: Denied\n'})

    def test_aioa_token_must_match_exact_plan_and_installation(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly

        plan = replace(self.plan, files=dict(self.plan.files), aioa_repository=True)
        credential = replace(self.credential, mode='LIVE', repository=plan.repository,
                             repository_id=plan.repository_id, installation_id=AIOA_GITHUB_INSTALLATION_ID,
                             plan_digest=plan.digest)
        GitHubCreateOnly(plan, self.base, credential, mode='LIVE')
        for invalid in (replace(credential, installation_id=73), replace(credential, plan_digest='f' * 64)):
            with self.assertRaisesRegex(ValueError, 'GITHUB_CREDENTIAL_SCOPE_DENIED'):
                GitHubCreateOnly(plan, self.base, invalid, mode='LIVE')

    def test_spark_pdf_is_one_reviewed_binary_blob_and_independently_read_back(self):
        from runtime.mission.git_publish import REPORT_PATH, SparkReportBlob, sha256
        document = 'Spark Browser contract fixture'
        if os.environ.get('AIOA_CI_EXPECTED_PROFILE'):
            # Noble's Cairo/GI extension modules belong to /usr/bin/python3.
            # Keep the publication and GET readback assertions in the matrix interpreter.
            render = dedent('''\
                import sys
                import cairo
                import gi

                gi.require_foreign('cairo')
                gi.require_version('Pango', '1.0')
                gi.require_version('PangoCairo', '1.0')
                from gi.repository import Pango, PangoCairo

                sys.path.insert(0, sys.argv[1])
                from runtime.mission.modular_pdf import render_pdf

                sys.stdout.buffer.write(render_pdf(sys.argv[2], lambda: None))
            ''')
            raw = subprocess.run(
                ['/usr/bin/python3', '-I', '-B', '-c', render,
                 str(Path(__file__).resolve().parents[1]), document],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True, timeout=10,
            ).stdout
        else:
            from runtime.mission.modular_pdf import render_pdf

            raw = render_pdf(document, lambda: None)
        report = SparkReportBlob(raw, '7' * 64)
        files = {'agent-demo/duration_ms.py': b'pass\n', 'agent-demo/duration_cases.py': b'# examples\n'}
        self.plan = replace(self.plan, files=files, report=report, aioa_repository=True,
                            openrouter_read_context_sha256='8' * 64)
        self.tree = self.plan.tree_for(self.base)
        self.commit = self.plan.commit_sha_for_tree(self.tree.sha)
        self.credential = replace(self.credential, repository=self.plan.repository,
                                  repository_id=self.plan.repository_id, installation_id=AIOA_GITHUB_INSTALLATION_ID,
                                  plan_digest=self.plan.digest)
        result = self.execute(self.api())
        self.assertEqual(['report_blob', 'tree', 'commit', 'branch', 'draft_pr'], list(self.markers))
        self.assertEqual(result['state'], 'COMMIT_AND_DRAFT_PR_VERIFIED')
        self.assertFalse(result['live_verified'])
        self.assertEqual(result['blobs'][REPORT_PATH], sha256(raw))
        self.assertEqual([update for update in self.plan.tree_updates() if update['path'] == REPORT_PATH],
                         [{'path': REPORT_PATH, 'type': 'blob', 'mode': '100644', 'sha': git_object('blob', raw)}])
        prefix = '/repos/' + self.plan.repository
        self.objects[prefix + '/git/blobs']['content'] = base64.b64encode(raw + b'x').decode()
        with self.assertRaisesRegex(ValueError, 'GITHUB_BLOB_READBACK_MISMATCH'):
            self.api().readback(check=self.check, cancel=self.cancel)
        self.assertEqual(5, sum(method == 'POST' for method, _, _ in self.calls))

    def test_model_proposal_rejects_credential_shaped_fields_without_echo(self):
        canary = 'ghp_' + 'A' * 36
        candidate = {'schema': 'aioa.muse.github-change.v1', 'operation': 'code.commit_draft_pr',
                     'target_repo': DEMO_REPOSITORY, 'files': {'agent-demo/proposal.py': 'VALUE = 1\n'},
                     'title': self.plan.title, 'body': self.plan.body}
        binding = {field: getattr(self.plan, field) for field in (
            'operation_id', 'issued_at', 'base_sha', 'base_tree_sha', 'source_sha', 'capsule_digest',
            'source_reply_sha256', 'source_receipt_sha256',
        )}
        for update in ({'title': canary}, {'body': canary},
                       {'files': {'agent-demo/proposal.py': canary + '\n'}},
                       {'files': {'agent-demo/' + canary + '.txt': 'fixture\n'}}):
            with self.assertRaisesRegex(ValueError, '^GITHUB_PROPOSAL_SENSITIVE_CONTENT$'):
                RemoteGitPlan.from_model(json.dumps({**candidate, **update}).encode(), **binding)

    def test_retained_plan_with_credential_shaped_content_cannot_dispatch(self):
        self.plan = replace(self.plan, files=dict(self.plan.files), body='ghp_' + 'A' * 36)
        with self.assertRaisesRegex(ValueError, '^GITHUB_PROPOSAL_SENSITIVE_CONTENT$'):
            self.execute(self.api())
        self.assertEqual([], self.calls)
        self.assertEqual({}, self.markers)

    def test_concurrent_ref_creation_stops_without_updating_ref_or_opening_pr(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly

        branch = PREFIX + '/git/ref/heads/' + self.plan.branch
        collided = False

        def transport(method, path, body, bearer, cancel, timeout):
            nonlocal collided
            if method == 'POST' and path == PREFIX + '/git/refs':
                self.calls.append((method, path, body))
                collided = True
                return 422, b'{}'
            if method == 'GET' and path == branch and collided:
                self.calls.append((method, path, body))
                return 200, json.dumps({'ref': 'refs/heads/' + self.plan.branch,
                                        'object': {'type': 'commit', 'sha': 'f' * 40}}).encode()
            return self.transport(method, path, body, bearer, cancel, timeout)

        def adapter():
            return GitHubCreateOnly(self.plan, self.base, self.credential, mode='OFFLINE_FIXTURE', transport=transport)

        with self.assertRaisesRegex(ValueError, '^GITHUB_WRITE_UNKNOWN_NO_RETRY$'):
            self.execute(adapter())
        self.assertEqual(['tree', 'commit', 'branch'], list(self.markers))
        self.assertEqual([PREFIX + path for path in ('/git/trees', '/git/commits', '/git/refs')],
                         [path for method, path, _ in self.calls if method != 'GET'])
        after_dispatch = len(self.calls)
        with self.assertRaisesRegex(ValueError, '^GITHUB_REF_READBACK_MISMATCH$'):
            adapter().readback(check=self.check, cancel=self.cancel)
        with self.assertRaisesRegex(ValueError, '^GITHUB_BRANCH_ALREADY_EXISTS$'):
            self.execute(adapter())
        self.assertTrue(all(method == 'GET' for method, _, _ in self.calls[after_dispatch:]))

    def test_ref_moved_during_pr_lookup_prevents_a_draft_post(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly

        original = self.transport
        moved = False

        def concurrent_writer(method, path, body, bearer, cancel, timeout):
            nonlocal moved
            response = original(method, path, body, bearer, cancel, timeout)
            if method == 'GET' and path == PREFIX + '/git/ref/heads/' + self.plan.branch and moved:
                ref = json.loads(response[1])
                ref['object']['sha'] = 'f' * 40
                return 200, json.dumps(ref).encode()
            if method == 'GET' and path.startswith(PREFIX + '/pulls?'):
                moved = True
            return response

        api = GitHubCreateOnly(self.plan, self.base, self.credential,
                               mode='OFFLINE_FIXTURE', transport=concurrent_writer)
        with self.assertRaisesRegex(ValueError, '^GITHUB_REF_CHANGED_DURING_READBACK$'):
            self.execute(api)
        self.assertEqual(['tree', 'commit', 'branch'], list(self.markers))
        self.assertNotIn(PREFIX + '/pulls', self.objects)

    def test_api_budget_and_expired_credentials_stop_before_network(self):
        api=self.api();api.request_count=48
        with self.assertRaisesRegex(ValueError,'GITHUB_API_BUDGET_EXHAUSTED'):
            api.readback(check=self.check,cancel=self.cancel)
        self.assertEqual([],self.calls)
        self.credential=replace(self.credential,expires_at=int(time.time())-1)
        with self.assertRaisesRegex(ValueError,'GITHUB_CREDENTIAL_EXPIRED'):
            self.execute(self.api())
        self.assertEqual([],self.calls)

    def test_authentication_and_permission_errors_never_retry_or_disclose_body(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly
        for status,code in ((401,'GITHUB_AUTHENTICATION_401'),(403,'GITHUB_PERMISSION_403'),(429,'GITHUB_RATE_LIMIT_429')):
            calls=[]
            def denied(*args):calls.append(args[0]);return status,b'SECRET_UNTRUSTED_BODY'
            api=GitHubCreateOnly(self.plan,self.base,self.credential,mode='OFFLINE_FIXTURE',transport=denied)
            with self.assertRaisesRegex(ValueError,code) as found:self.execute(api)
            self.assertEqual(['GET'],calls);self.assertNotIn('SECRET',str(found.exception))

    def test_public_base_read_uses_four_gets_and_rejects_scope_or_incomplete_tree(self):
        from runtime.mcp_bridge.github_remote import read_demo_base
        repo={'id':1445911975,'full_name':DEMO_REPOSITORY,'default_branch':'main','private':False,'archived':False,'disabled':False}
        replies={PREFIX:repo,PREFIX+'/git/ref/heads/main':{'ref':'refs/heads/main','object':{'type':'commit','sha':self.plan.base_sha}},
            PREFIX+'/git/commits/'+self.plan.base_sha:{'sha':self.plan.base_sha,'tree':{'sha':self.base.sha}},
            PREFIX+'/git/trees/'+self.base.sha+'?recursive=1':self.tree_value(self.base)}
        calls=[]
        def read(method,path,body,bearer,cancel,timeout):
            self.assertEqual('GET',method);self.assertIsNone(body);self.assertIsNone(bearer)
            calls.append(path);return 200,json.dumps(replies[path]).encode()
        def run():return read_demo_base(check=self.check,cancel=self.cancel,mode='OFFLINE_FIXTURE',transport=read)
        self.assertEqual((self.plan.base_sha,self.base),run());self.assertEqual(4,len(calls))
        repo['id']=1
        with self.assertRaisesRegex(ValueError,'GITHUB_REPOSITORY_READBACK_MISMATCH'):run()
        repo['id']=1445911975
        replies[PREFIX+'/git/trees/'+self.base.sha+'?recursive=1']['truncated']=True
        with self.assertRaises(ValueError):run()

    def test_lost_ack_stops_sequence_and_recovery_performs_only_get(self):
        for endpoint in ('/git/trees','/git/commits','/git/refs','/pulls'):
            with self.subTest(endpoint=endpoint):
                self.calls=[];self.markers={};self.objects={};self.fail=PREFIX+endpoint
                api=self.api()
                with self.assertRaisesRegex(ValueError,'GITHUB_WRITE_UNKNOWN_NO_RETRY'):self.execute(api)
                before=sum(m=='POST' for m,_,_ in self.calls)
                result=self.api().readback(check=self.check,cancel=self.cancel)
                self.assertEqual(before,sum(m=='POST' for m,_,_ in self.calls))
                self.assertEqual(endpoint=='/pulls',result['remote_effect_verified'])
                self.assertFalse(result['automatic_retry'])

    def test_altered_blob_cannot_verify_and_stop_prevents_all_io(self):
        api=self.api();self.execute(api);self.bad_blob=True
        with self.assertRaisesRegex(ValueError,'GITHUB_BLOB_READBACK_MISMATCH'):
            api.readback(check=self.check,cancel=self.cancel)
        self.kill=True;self.calls=[]
        with self.assertRaisesRegex(ValueError,'OWNER_STOPPED'):self.execute(self.api())
        self.assertEqual([],self.calls)

    def test_public_recovery_has_no_credential_and_can_never_enter_execute(self):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly
        api=GitHubCreateOnly(self.plan,self.base,None,mode='PUBLIC_READ_ONLY')
        with self.assertRaisesRegex(ValueError,'GITHUB_READBACK_ONLY'):self.execute(api)
        self.assertEqual([],self.calls)


if __name__=='__main__':unittest.main()
