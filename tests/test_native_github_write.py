"""Native binding tests with real temporary Core/SQLite and offline ports."""
import json
import os
import unittest
import time
from unittest.mock import patch

import test_mobile_pairing as pairing
import test_mobile_chat as chat_fixture
import test_github_remote_execution as protocol_fixture
from runtime.mcp_bridge.github_remote import InstallationCredential
from runtime.mobile_gateway import wire
from runtime.mission.git_publish import AIOA_GITHUB_INSTALLATION_ID, REPOSITORY, GitTreeSnapshot,git_object,DEMO_REPOSITORY


class NativeGitHubWriteTests(unittest.TestCase):
    setUp=pairing.PairingTests.setUp
    tearDown=pairing.PairingTests.tearDown
    start=chat_fixture.NativeChatTests.start

    def proposal(self,read_error=None,*,aioa_repository=False):
        from test_native_repository_context import PublicRepositoryFixture
        from runtime.meta_hackathon.native_tools import chat_read_context
        operation='github.code_context' if aioa_repository else 'github.demo_context'
        fixture=PublicRepositoryFixture(not aioa_repository)
        with patch('runtime.mcp_bridge.native_read._github_json',side_effect=fixture.get):
            self.app.operator_request(os.getuid(),{'op':'tool_read','operation':operation,'request_id':'9'*32})
        context=chat_read_context(self.app,'9'*32)
        raw=json.dumps({'schema':'aioa.muse.github-change.v1','operation':'code.commit_draft_pr',
            'target_repo':fixture.repo,'title':'Add reviewed contract','body':'Proposed code; tests not run.',
            'files':{'agent-demo/contracts.py':'VALUE = 1\n'}})
        message={'state':'SUCCEEDED','live_verified':True,'current_source':True,'reply':raw,
            'source_sha':self.source[0],'capsule_digest':self.source[1],'request_id':'a'*32,'thread_id':'b'*32,
            'receipt':{'response_sha256':wire.digest(raw.encode())}}
        self.message=message
        base=GitTreeSnapshot(fixture.tree,{'README.md':('100644','blob',fixture.blob)})
        # These are route unit tests with a synthetic source port. The separate
        # MuseRepositoryFlowTests exercise real request/receipt/context binding.
        with patch.object(self.app.missions,'chat_request',return_value=message),\
                patch('runtime.meta_hackathon.github_write._proposal_read_context',return_value=context),\
                patch('runtime.mcp_bridge.github_remote.read_demo_base',return_value=('c'*40,base),side_effect=read_error):
            return self.app.operator_request(os.getuid(),{'op':'tool_proposal','request_id':'d'*32,'chat_request_id':'a'*32})

    def test_failed_preflight_is_terminal_sanitized_and_cannot_retry_or_approve(self):
        result=self.proposal(ValueError('Authorization: '+'Bearer '+'SYNTHETIC_DO_NOT_ECHO'))
        self.assertEqual('GITHUB_PROPOSAL_FAILED',result['status'])
        self.assertEqual('GITHUB_PROPOSAL_READ_FAILED',result['error'])
        self.assertNotIn('SYNTHETIC_DO_NOT_ECHO',json.dumps(result))
        self.assertFalse(result['approval_available']);self.assertFalse(result['readback_available'])
        wire.verify(self.app.identity.spki,result['signature'],{k:v for k,v in result.items() if k!='signature'})
        with patch.object(self.app.missions,'chat_request',return_value=self.message),\
                patch('runtime.mcp_bridge.github_remote.read_demo_base') as read,\
                patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint:
            for identity in ('d'*32,'e'*32):
                repeated=self.app.operator_request(os.getuid(),{'op':'tool_proposal','request_id':identity,'chat_request_id':'a'*32})
                self.assertEqual(result['operation_id'],repeated['operation_id'])
                self.assertEqual('GITHUB_PROPOSAL_FAILED',repeated['status'])
            with self.assertRaises(wire.MobileError):self.app.operator_request(os.getuid(),{
                'op':'github_write_approve','operation_id':'d'*32,'review_digest':'0'*64})
            history=self.app.operator_request(os.getuid(),{'op':'github_write_list'})
            self.assertEqual('GITHUB_PROPOSAL_FAILED',history['operations'][0]['status'])
            read.assert_not_called();mint.assert_not_called()

    def test_model_plan_failure_cannot_leave_an_approvable_or_running_proposal(self):
        with patch('runtime.mission.git_publish.RemoteGitPlan.from_model',side_effect=ValueError('GIT_REMOTE_PLAN_INVALID')):
            result=self.proposal()
        self.assertEqual('GITHUB_PROPOSAL_FAILED',result['status'])
        self.assertEqual('GIT_REMOTE_PLAN_INVALID',result['error'])
        self.assertFalse(result['execution_authorized']);self.assertNotIn('review',result)

    def test_interrupted_preflight_read_is_projected_without_network_or_new_authority(self):
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain
        self.proposal();data=plain(self.app.mobile._get('native-github-'+'d'*32).payload)
        for key in ('schema','plan','base_entries','operation','review_digest','policy_decision'):data.pop(key,None)
        with patch('runtime.mcp_bridge.github_remote._https_once') as network:
            for changed in ({'expires_at':int(time.time())-1},{'core_instance_id':'0'*64},
                    {'source_sha':'0'*40},{'stop_requested':True}):
                github_write._save(self.app,'d'*32,{**data,'state':'GITHUB_PROPOSAL_READING',**changed})
                result=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'d'*32})
                self.assertEqual('GITHUB_PROPOSAL_FAILED',result['status'])
                self.assertEqual('GITHUB_PROPOSAL_INTERRUPTED',result['error'])
                self.assertFalse(result['approval_available']);self.assertFalse(result['readback_available'])
        network.assert_not_called()

    def test_lost_ack_after_preflight_refusal_keeps_binding_and_never_repeats_get(self):
        from runtime.meta_hackathon import github_write
        from runtime.memory_patch.errors import CommitOutcomeUnknown
        original=github_write._save
        def lost(*args,**kwargs):original(*args,**kwargs);raise CommitOutcomeUnknown()
        with patch.object(github_write,'_save',side_effect=lost),self.assertRaises(CommitOutcomeUnknown):
            self.proposal(ValueError('GITHUB_READ_FAILED'))
        with patch.object(self.app.missions,'chat_request',return_value=self.message),\
                patch('runtime.mcp_bridge.github_remote.read_demo_base') as read:
            result=self.app.operator_request(os.getuid(),{'op':'tool_proposal','request_id':'e'*32,'chat_request_id':'a'*32})
        self.assertEqual('d'*32,result['operation_id']);self.assertEqual('GITHUB_PROPOSAL_FAILED',result['status'])
        self.assertFalse(result['approval_available']);read.assert_not_called()

    def test_model_file_proposal_is_signed_exact_and_grants_no_authority(self):
        result=self.proposal()
        self.assertFalse(result['execution_authorized'])
        self.assertEqual('code.commit_draft_pr',result['proposal']['operation'])
        self.assertEqual('VALUE = 1\n',result['review']['files']['agent-demo/contracts.py'])
        self.assertEqual('aioa/muse-'+'d'*32,result['review']['branch'])
        wire.verify(self.app.identity.spki,result['signature'],{k:v for k,v in result.items() if k!='signature'})
        self.assertIn('GITHUB_APP_NOT_CONFIGURED',result['blockers'])

    def test_openrouter_proposal_rechecks_candidate_and_read_receipt_before_mint(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from runtime.core_admission import Capability
        from runtime.meta_hackathon import github_write
        from runtime.mission.intent import CoreIntentJournal
        from test_native_repository_context import PublicRepositoryFixture

        fixture = PublicRepositoryFixture(False)
        read_id = '9' * 32
        with patch('runtime.mcp_bridge.native_read._github_json', side_effect=fixture.get):
            self.app.operator_request(os.getuid(), {
                'op': 'tool_read', 'operation': 'github.code_context', 'request_id': read_id,
            })
        base = GitTreeSnapshot(fixture.tree, {'README.md': ('100644', 'blob', fixture.blob)})
        self.app.intent_journal = CoreIntentJournal(self.app.ledger, self.app.missions._chat_governor)
        request = {'op': 'tool_proposal', 'request_id': 'd' * 32, 'chat_request_id': 'a' * 32,
                   'read_request_id': read_id, 'title': 'Add duration utility', 'body': 'Owner review required.'}
        with patch('runtime.mcp_bridge.github_remote.read_demo_base', return_value=('c' * 40, base)) as read:
            with self.assertRaisesRegex(ValueError, 'GITHUB_CODING_ARTIFACT_REQUIRED'):
                self.app.operator_request(os.getuid(), request)
            read.assert_not_called()
        statement = {'reply_sha256': '1' * 64, 'evidence': {'signed_candidate': {
            'receipt': {'capsule': {'expires_at': int(time.time()) + 290}},
        }}}
        files = {'agent-demo/contracts.py': 'VALUE = 1\n'}
        handoff = SimpleNamespace(resolve=Mock(return_value=(statement, files)), verify_preimage=Mock())
        self.app.openrouter_handoff = handoff
        with patch('runtime.mcp_bridge.github_remote.read_demo_base', return_value=('c' * 40, base)), \
                patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.configuration',
                      return_value=({'installation_id': AIOA_GITHUB_INSTALLATION_ID}, None)), \
                patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint:
            result = self.app.operator_request(os.getuid(), request)
            self.assertEqual('GITHUB_PROPOSED', result['status'])
            self.assertTrue(result['approval_available'])
            self.assertEqual(REPOSITORY, result['review']['repository'])
            self.assertEqual(files, result['review']['files'])
            wire.verify(self.app.identity.spki, result['signature'],
                        {key: value for key, value in result.items() if key != 'signature'})
            operation = github_write._get(self.app, request['request_id']).payload['operation']
            self.assertEqual(result['review']['expected_commit_sha'], operation['payload']['commit_sha'])
            with self.assertRaisesRegex(ValueError, 'GITHUB_REQUEST_CONFLICT'):
                self.app.operator_request(os.getuid(), {**request, 'title': 'Different title'})
            handoff.resolve.return_value = (statement, {'agent-demo/contracts.py': 'VALUE = 2\n'})
            with self.assertRaisesRegex(ValueError, 'GITHUB_CODING_ARTIFACT_CHANGED'):
                github_write.dispatch(self.app, self.app.core.local_operator(Capability.OWNER_APPROVAL), {
                    'op': 'github_write_approve', 'operation_id': request['request_id'],
                    'review_digest': result['review_digest'],
                })
            mint.assert_not_called()

    def test_bad_review_and_missing_credentials_never_mint_or_dispatch(self):
        result=self.proposal()
        with patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint,\
                patch('runtime.mcp_bridge.github_remote.GitHubCreateOnly.execute') as execute:
            with self.assertRaises(wire.MobileError):
                self.app.operator_request(os.getuid(),{'op':'github_write_approve','operation_id':'d'*32,'review_digest':'0'*64})
            blocked=self.app.operator_request(os.getuid(),{'op':'github_write_approve','operation_id':'d'*32,
                'review_digest':result['review_digest']})
            self.assertEqual('BLOCKED_EXTERNAL',blocked['status'])
            self.assertFalse(blocked['execution_authorized'])
            mint.assert_not_called();execute.assert_not_called()

    def test_status_readback_is_local_only_and_unknown_id_does_not_grant_execution(self):
        with patch('runtime.mcp_bridge.github_remote._https_once') as network:
            value=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'e'*32})
            self.assertEqual('NOT_FOUND',value['status']);network.assert_not_called()

    def assert_readback_conflict_without_signature(self, request):
        with patch.object(type(self.app.identity), 'sign', side_effect=AssertionError('signed invalid view')) as sign:
            with self.assertRaises(wire.MobileError) as caught:
                self.app.operator_request(os.getuid(), request)
            self.assertEqual(409, caught.exception.status)
            self.assertEqual('REPLAY_OR_READBACK_REQUIRED', caught.exception.code)
            sign.assert_not_called()

    def test_verified_status_requires_an_authenticated_terminal_result(self):
        from runtime.core_admission import Capability
        from runtime.memory_patch.contracts.serialization import canonical_sha256
        from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain

        self.proposal()
        operation_id = 'd' * 32
        data = plain(self.app.mobile._get('native-github-' + operation_id).payload)
        data.pop('schema')
        request = {'op': 'github_write_status', 'operation_id': operation_id}
        plan, _ = github_write._decode(data)
        warrant = github_write._warrant(self.app, data, github_write._route(self.app, data, write=False))
        data['warrant'] = warrant.to_dict()
        observation = {
            'schema': 'aioa.github-write-readback.v1', 'plan_digest': plan.digest,
            'mode': 'PUBLIC_READ_ONLY', 'remote_effect_verified': False,
            'live_verified': False, 'state': 'UNRESOLVED',
        }
        receipt = {
            'schema': 'aioa.github-write-receipt.v1', 'operation_id': operation_id,
            'plan_digest': plan.digest, 'mode': 'LIVE', 'state': 'UNKNOWN',
            'live_verified': False, 'readback_sha256': canonical_sha256(observation),
            'operation_hash': warrant.operation_hash, 'warrant_digest': warrant.digest(),
        }
        payload = {'schema': 'aioa.github-result.v1', 'state': 'GITHUB_UNKNOWN', 'result': {
            'observation': observation, 'receipt': receipt, 'signature': self.app.identity.sign(receipt),
            'receipt_sha256': wire.digest(wire.canonical(receipt)),
        }}
        with patch('runtime.mcp_bridge.github_remote._https_once') as network:
            with self.subTest(saved_result='absent', plan='absent'):
                missing_plan = {**data, 'state': 'GITHUB_VERIFIED'}
                missing_plan.pop('plan')
                github_write._save(self.app, operation_id, missing_plan)
                self.assert_readback_conflict_without_signature(request)
            github_write._save(self.app, operation_id, {**data, 'state': 'GITHUB_VERIFIED'})
            with self.subTest(saved_result='absent'):
                self.assert_readback_conflict_without_signature(request)
                history = self.app.operator_request(os.getuid(), {'op': 'github_write_list'})
                self.assertEqual('GITHUB_UNKNOWN', history['operations'][0]['status'])
            self.app.mobile._run(Capability.COMMIT, lambda tx: tx.insert(StoredRecord(
                RecordKind.OPERATION, 'github-result-' + operation_id, self.app.mobile.scope, 1, payload,
            )))
            github_write._save(self.app, operation_id, {**data, 'state': 'GITHUB_UNKNOWN'})
            unknown = self.app.operator_request(os.getuid(), request)
            self.assertEqual('GITHUB_UNKNOWN', unknown['status'])
            self.assertEqual(payload['result'], unknown['result'])
            github_write._save(self.app, operation_id, {**data, 'state': 'GITHUB_VERIFIED'})
            with self.subTest(saved_result='authenticated unknown'):
                self.assert_readback_conflict_without_signature(request)
                history = self.app.operator_request(os.getuid(), {'op': 'github_write_list'})
                self.assertEqual('GITHUB_UNKNOWN', history['operations'][0]['status'])
            network.assert_not_called()

    def test_aioa_native_publication_reaches_only_exact_demo_ref_in_fixture(self):
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain

        self.app.operator_request(os.getuid(),{'op':'chat_session_start','request_id':'f'*32,'local_money_limit_usd':None})
        installation_id = AIOA_GITHUB_INSTALLATION_ID
        operation_id = 'd' * 32
        with patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.configuration',
                   return_value=({'installation_id':installation_id},None)):
            review = self.proposal(aioa_repository=True)
            data = plain(self.app.mobile._get('native-github-'+operation_id).payload)
        self.assertEqual(REPOSITORY, review['review']['repository'])
        self.assertEqual('aioa/demo-'+operation_id, review['review']['branch'])
        self.assertFalse(review['execution_authorized'])
        port = protocol_fixture.RemoteExecutionTests()
        port.setUp()
        port.plan,port.base = github_write._decode(data)
        port.tree = port.plan.tree_for(port.base)
        port.commit = port.plan.commit_sha_for_tree(port.tree.sha)
        port.credential = InstallationCredential(
            'ghs_NATIVE_TEST_FIXTURE_ONLY', installation_id, int(time.time())+3600, 'a'*64, 'LIVE',
            repository_id=port.plan.repository_id, repository=port.plan.repository, plan_digest=port.plan.digest,
        )
        port.marker_assertion = lambda: self.assertIsNotNone(self.app.mobile._get('github-step-'+operation_id+'-tree'))
        with (patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.configuration',
                    return_value=({'installation_id':installation_id},None)),
              patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint',return_value=port.credential) as mint,
              patch('runtime.mcp_bridge.github_remote._https_once',side_effect=port.transport)):
            for digest in ('0'*64, review['review_digest']):
                action = {'op':'github_write_approve','operation_id':operation_id,'review_digest':digest}
                if digest != review['review_digest']:
                    with self.assertRaises(wire.MobileError):
                        self.app.operator_request(os.getuid(), action)
                    mint.assert_not_called()
                    continue
                self.app.operator_request(os.getuid(), action)
            self.app.missions._workers['github-'+operation_id].join(timeout=20)
            state = self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':operation_id})
        self.assertEqual('GITHUB_VERIFIED', state['status'], state.get('error'))
        self.assertEqual(port.commit, state['result']['receipt']['commit_sha'])
        self.assertEqual(port.tree.sha, state['result']['observation']['tree_sha'])
        posts = [(path, payload) for method, path, payload in port.calls if method == 'POST']
        self.assertEqual(list(port.plan.steps(port.base, port.tree).values()), posts)

    def test_native_owner_to_core_to_git_protocol_receipt_is_offline_test_only(self):
        from dataclasses import replace

        from runtime.core_admission import Capability
        from runtime.memory_patch.persistence.ports import RecordKind
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain
        self.app.operator_request(os.getuid(),{'op':'chat_session_start','request_id':'f'*32,'local_money_limit_usd':None})
        review=self.proposal();data=plain(self.app.mobile._get('native-github-'+'d'*32).payload)
        port=protocol_fixture.RemoteExecutionTests();port.setUp()
        port.plan,port.base=github_write._decode(data)
        port.tree=port.base.add_files(port.plan.files);port.commit=port.plan.commit_sha_for_tree(port.tree.sha)
        port.credential=InstallationCredential('ghs_NATIVE_TEST_FIXTURE_ONLY',73,int(time.time())+3600,'a'*64,'LIVE')
        port.marker_assertion=lambda:self.assertIsNotNone(self.app.mobile._get('github-step-'+'d'*32+'-tree'))
        errors=[]
        def transport(*args,session_remaining=None):
            if session_remaining is not None:self.assertGreater(session_remaining(),0)
            try:return port.transport(*args)
            except Exception as error:
                errors.append(type(error).__name__+': '+str(error));raise
        with patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.configuration',return_value=({'installation_id':73},None)),\
                patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint',return_value=port.credential),\
                patch('runtime.mcp_bridge.github_remote._https_once',side_effect=transport):
            self.app.operator_request(os.getuid(),{'op':'github_write_approve','operation_id':'d'*32,
                'review_digest':review['review_digest']})
            self.app.missions._workers['github-'+'d'*32].join(timeout=20)
            state=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'d'*32})
        self.assertEqual('GITHUB_VERIFIED',state['status'],str((state.get('error'),errors)))
        self.assertEqual(port.commit,state['result']['receipt']['commit_sha'])
        wire.verify(self.app.identity.spki,state['result']['signature'],state['result']['receipt'])
        self.assertEqual(4,sum(m=='POST' for m,_,_ in port.calls))
        with self.assertRaises(wire.MobileError):self.app.operator_request(os.getuid(),{
            'op':'github_write_approve','operation_id':'d'*32,'review_digest':review['review_digest']})

        self.app.close()
        self.start()
        request = {'op': 'github_write_status', 'operation_id': 'd' * 32}
        with (patch('runtime.mcp_bridge.github_remote._https_once') as network,
              patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint):
            restored = self.app.operator_request(os.getuid(), request)
            self.assertEqual('GITHUB_VERIFIED', restored['status'])
            self.assertEqual(state['result'], restored['result'])

            proposal = plain(self.app.mobile._get('native-github-' + 'd' * 32).payload)
            proposal.pop('schema')
            history_request = {'op': 'github_write_list'}
            verified_item = {'operation_id': 'd' * 32, 'status': 'GITHUB_VERIFIED',
                             'created_at': proposal['created_at'], 'mode': 'APPROVED WRITE'}
            self.assertEqual([verified_item], self.app.operator_request(os.getuid(), history_request)['operations'])

            def replace_result(transform):
                def update(tx):
                    row = tx.get(RecordKind.OPERATION, 'github-result-' + 'd' * 32)
                    payload = plain(row.payload)
                    transform(payload['result'])
                    tx.replace(replace(row, revision=row.revision + 1, payload=payload),
                               expected_revision=row.revision)
                self.app.mobile._run(Capability.COMMIT, update)

            for field in ('operation_hash', 'warrant_digest'):
                with self.subTest(signed_binding=field):
                    def replace_signed_binding(packet):
                        receipt = {**state['result']['receipt'], field: 'sha256:' + 'f' * 64}
                        packet.update(receipt=receipt, signature=self.app.identity.sign(receipt),
                                      receipt_sha256=wire.digest(wire.canonical(receipt)))

                    replace_result(replace_signed_binding)
                    self.assert_readback_conflict_without_signature(request)
                    history = self.app.operator_request(os.getuid(), history_request)
                    self.assertEqual([{**verified_item, 'status': 'GITHUB_UNKNOWN'}], history['operations'])
            replace_result(lambda packet: packet.update(state['result']))

            for overrides in ({'warrant': None}, {'operation': {**proposal['operation'], 'kind': 'different'}}):
                with self.subTest(retained_proposal=tuple(overrides)):
                    github_write._save(self.app, 'd' * 32, {**proposal, **overrides})
                    self.assert_readback_conflict_without_signature(request)
                    history = self.app.operator_request(os.getuid(), history_request)
                    self.assertEqual([{**verified_item, 'status': 'GITHUB_UNKNOWN',
                                      'mode': 'APPROVED WRITE' if overrides.get('warrant', True) else 'PROPOSE'}],
                                     history['operations'])

            github_write._save(self.app, 'd' * 32, {**proposal, 'state': 'GITHUB_UNKNOWN'})
            stale = self.app.operator_request(os.getuid(), request)
            self.assertEqual('GITHUB_UNKNOWN', stale['status'])
            self.assertEqual(state['result'], stale['result'])
            wire.verify(self.app.identity.spki, stale['signature'], {k: v for k, v in stale.items() if k != 'signature'})
            self.assertEqual([{**verified_item, 'status': 'GITHUB_UNKNOWN'}],
                             self.app.operator_request(os.getuid(), history_request)['operations'])

            def alter_readback(packet):
                packet['observation']['pr_url'] = 'https://github.com/' + DEMO_REPOSITORY + '/pull/999'

            github_write._save(self.app, 'd' * 32, {**proposal, 'state': 'GITHUB_VERIFIED'})
            replace_result(alter_readback)
            self.assert_readback_conflict_without_signature(request)
            self.assertEqual([{**verified_item, 'status': 'GITHUB_UNKNOWN'}],
                             self.app.operator_request(os.getuid(), history_request)['operations'])
            network.assert_not_called()
            mint.assert_not_called()

    def test_approval_ack_loss_keeps_candidate_and_stop_revokes_without_dispatch(self):
        from runtime.memory_patch.errors import CommitOutcomeUnknown
        from lab.archaioa.warrant import EffectWarrant
        from runtime.core_admission import Capability
        self.app.operator_request(os.getuid(),{'op':'chat_session_start','request_id':'f'*32,'local_money_limit_usd':None})
        review=self.proposal();approve=self.app.ledger.approve
        def lost(*args):approve(*args);raise CommitOutcomeUnknown()
        with patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.configuration',return_value=({'installation_id':73},None)),\
                patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint,\
                patch.object(self.app.ledger,'approve',side_effect=lost):
            with self.assertRaises(CommitOutcomeUnknown):self.app.operator_request(os.getuid(),{
                'op':'github_write_approve','operation_id':'d'*32,'review_digest':review['review_digest']})
            mint.assert_not_called()
        row=self.app.mobile._get('native-github-'+'d'*32)
        self.assertEqual('GITHUB_APPROVAL_PENDING',row.payload['state'])
        self.app.operator_request(os.getuid(),{'op':'github_write_stop','operation_id':'d'*32})
        row=self.app.mobile._get('native-github-'+'d'*32);self.assertTrue(row.payload['stop_requested'])
        from runtime.mobile_gateway.service import plain
        warrant=EffectWarrant.from_dict(plain(row.payload['candidate_warrant']))
        with self.assertRaisesRegex(ValueError,'WARRANT_REVOKED'):
            self.app.ledger.consume(self.app.core.local_operator(Capability.COMMIT),warrant)

    def test_same_verified_muse_turn_cannot_create_a_second_operation(self):
        first=self.proposal()
        with patch.object(self.app.missions,'chat_request',return_value=self.message),\
                patch('runtime.mcp_bridge.github_remote.read_demo_base') as read:
            repeated=self.app.operator_request(os.getuid(),{'op':'tool_proposal','request_id':'e'*32,'chat_request_id':'a'*32})
        self.assertEqual(first['operation_id'],repeated['operation_id'])
        self.assertEqual(first['review_digest'],repeated['review_digest']);read.assert_not_called()

    def test_local_history_recovers_operation_ids_without_network_or_write(self):
        first=self.proposal()
        with patch('runtime.mcp_bridge.github_remote._https_once') as network:
            history=self.app.operator_request(os.getuid(),{'op':'github_write_list'})
        network.assert_not_called()
        self.assertEqual([first['operation_id']],[x['operation_id'] for x in history['operations']])
        self.assertEqual('PROPOSE',history['operations'][0]['mode'])
        self.assertFalse(history['authorization']['configured'])

    def test_incomplete_or_foreign_source_muse_reply_never_reaches_remote_port(self):
        self.proposal()
        for fields in ({'state':'CHAT_TRUNCATED'},{'current_source':False},{'live_verified':False},
                {'source_sha':'0'*40},{'capsule_digest':'0'*64},{'receipt':{'response_sha256':'0'*64}}):
            # A new source must pass LIVE checks. Replaying the already bound
            # source is a local readback, even after its text cache has expired.
            with self.subTest(fields=fields),patch.object(self.app.missions,'chat_request',return_value={**self.message,'request_id':'f'*32,**fields}),\
                    patch('runtime.mcp_bridge.github_remote.read_demo_base') as read,\
                    patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint:
                with self.assertRaises(wire.MobileError):self.app.operator_request(os.getuid(),{
                    'op':'tool_proposal','request_id':'e'*32,'chat_request_id':'f'*32})
                read.assert_not_called();mint.assert_not_called()

    def test_stop_is_durable_and_expired_review_cannot_authorize_write(self):
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain
        review=self.proposal();data=plain(self.app.mobile._get('native-github-'+'d'*32).payload)
        data.pop('schema',None)
        github_write._save(self.app,'d'*32,{**data,'expires_at':int(time.time())-1})
        with patch('runtime.mcp_bridge.github_remote.GitHubAppCredentialSource.mint') as mint:
            with self.assertRaisesRegex(ValueError,'GITHUB_REVIEW_EXPIRED'):
                self.app.operator_request(os.getuid(),{'op':'github_write_approve','operation_id':'d'*32,
                    'review_digest':review['review_digest']})
            self.app.operator_request(os.getuid(),{'op':'github_write_stop','operation_id':'d'*32})
            github_write._save(self.app,'d'*32,data)
            status=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'d'*32})
            self.assertIn('GITHUB_STOPPED',status['blockers']);self.assertFalse(status['approval_available'])
            mint.assert_not_called()

    def test_dead_worker_after_owner_expiry_is_readback_only_in_same_native_instance(self):
        from runtime.meta_hackathon import github_write
        from runtime.mobile_gateway.service import plain
        self.proposal();data=plain(self.app.mobile._get('native-github-'+'d'*32).payload);data.pop('schema')
        route=github_write._route(self.app,data,write=True)
        warrant=github_write._warrant(self.app,data,route)
        github_write._save(self.app,'d'*32,{**data,'state':'GITHUB_RUNNING','warrant':warrant.to_dict()})
        with patch('runtime.mcp_bridge.github_remote._https_once') as network:
            state=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'d'*32})
        self.assertEqual('GITHUB_UNKNOWN',state['status'])
        self.assertTrue(state['readback_available']);self.assertFalse(state['approval_available'])
        network.assert_not_called()
        # A currently running recovery must stay single even when the stored
        # proposal belongs to an earlier Native instance.
        import threading
        finished=threading.Event();worker=threading.Thread(target=finished.wait,daemon=True)
        self.app.missions._workers['github-'+'d'*32]=worker;worker.start()
        try:
            github_write._save(self.app,'d'*32,{**data,'state':'GITHUB_RECONCILING',
                'core_instance_id':'0'*64,'warrant':warrant.to_dict()})
            state=self.app.operator_request(os.getuid(),{'op':'github_write_status','operation_id':'d'*32})
            self.assertFalse(state['readback_available'])
            with self.assertRaises(wire.MobileError):self.app.operator_request(os.getuid(),{
                'op':'github_write_reconcile','operation_id':'d'*32})
        finally:finished.set();worker.join(timeout=2)


if __name__=='__main__':unittest.main()
