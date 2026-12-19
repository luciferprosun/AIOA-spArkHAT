"""Fixture coverage for the typed GitHub collaboration port."""

import time
import unittest
from datetime import UTC, datetime
from unittest.mock import Mock

from runtime.mcp_bridge import github_collaboration as port
from runtime.mcp_bridge.github_remote import GitHubAppCredentialSource
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
)
from runtime.mission.git_recipe import canonical, sha256
from runtime.providers.exact import CancellationToken, ExactCallError

REPOSITORY = ARTIFACT_FIXTURE_REPOSITORY
REPOSITORY_ID = ARTIFACT_FIXTURE_REPOSITORY_ID
PREFIX = '/repos/' + REPOSITORY
API = 'https://api.github.com' + PREFIX
NOW = 1793851200
BEARER = 'ghs_' + 'fixture' * 3


class CollaborationTests(unittest.TestCase):
    def setUp(self):
        self.args = {'check': lambda: None, 'cancel': CancellationToken(), 'deadline': time.monotonic() + 10}
        self.read_calls = []
        self.write_calls = []

    def plan(self, kind, body='Approved text', **fields):
        return port.CollaborationPlan(REPOSITORY_ID, REPOSITORY, 73, kind, body, **fields)

    def credential(self, plan, *, output_permissions=None):
        expected_permissions = plan.permissions
        repository = {'id': REPOSITORY_ID, 'full_name': REPOSITORY}
        calls = []

        def transport(method, path, payload, bearer, cancel, timeout):
            calls.append((method, path))
            if method == 'POST':
                self.assertEqual('/app/installations/73/access_tokens', path)
                self.assertEqual({'repository_ids': [REPOSITORY_ID], 'permissions': expected_permissions}, payload)
                expiry = datetime.fromtimestamp(NOW + 120, UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
                permissions = output_permissions if output_permissions is not None else expected_permissions
                return 201, canonical({'token': BEARER, 'expires_at': expiry, 'permissions': permissions,
                                       'repository_selection': 'selected', 'repositories': [repository]})
            self.assertEqual('/installation/repositories?per_page=100&page=1', path)
            self.assertEqual(BEARER, bearer)
            return 200, canonical({'total_count': 1, 'repositories': [repository]})

        source = GitHubAppCredentialSource('/unused', mode='OFFLINE_FIXTURE', transport=transport, clock=lambda: NOW)
        source.configuration = Mock(return_value=({'installation_id': 73, 'client_id': 'fixture'},
                                                  Mock(sign=Mock(return_value=b'fixture signature'))))
        credential = source.mint(cancel=self.args['cancel'], check=self.args['check'],
                                 collaboration_plan=plan, fixture_transport=transport)
        self.assertEqual(['POST', 'GET'], [method for method, _ in calls])
        self.assertEqual(expected_permissions, credential.evidence()['permissions'])
        self.assertNotIn(BEARER, repr(credential))
        return credential

    def read_transport(self, routes):
        def transport(method, path, payload, bearer, cancel, timeout):
            self.read_calls.append((method, path, payload, bearer))
            self.assertEqual(('GET', None, None), (method, payload, bearer))
            response = ({'id': REPOSITORY_ID, 'full_name': REPOSITORY} if path == PREFIX else routes[path])
            return 200, canonical(response)

        return transport

    def writer(self, plan, path, payload, response, *, mutation=None):
        def transport(method, actual_path, actual_payload, bearer, cancel, timeout):
            self.write_calls.append((method, actual_path, actual_payload, bearer))
            self.assertEqual(('POST', path, payload, BEARER), (method, actual_path, actual_payload, bearer))
            if mutation is not None:
                mutation()
            return 201, canonical(response)

        return port.GitHubCollaboration(plan, transport=transport, credential=self.credential(plan), clock=lambda: NOW)

    def test_plan_is_exact_normalized_preview_and_fixes_report_target(self):
        plan = self.plan('issue_comment', 'Cafe\u0301\r\nNext line', number=8, target_id=35,
                         report_kind='TASK_PROGRESS')
        self.assertEqual('Café\nNext line', plan.body)
        self.assertEqual(plan, port.CollaborationPlan.from_payload(plan.payload()))
        self.assertEqual(plan.digest[:32], plan.operation_id)
        self.assertEqual(sha256(canonical({'method': 'POST', 'path': PREFIX + '/issues/8/comments',
                                           'payload': {'body': plan.body}})), plan.request_digest)
        different = self.plan('issue_comment', plan.body, number=8, target_id=35, report_kind='CODING_COMPLETION')
        self.assertNotEqual(plan.digest, different.digest)
        self.assertEqual(plan.request_digest, different.request_digest)
        for kwargs in ({'number': True, 'target_id': 35}, {'number': 8}, {'number': 8, 'target_id': 35,
                                                                       'report_kind': 'FREEFORM'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.plan('issue_comment', **kwargs)
        with self.assertRaises(ValueError):
            self.plan('issue_comment', 'Credential: ' + BEARER, number=8, target_id=35)
        with self.assertRaises(ValueError):
            port.CollaborationPlan(12, 'foreign/repository', 73, 'create_issue', 'Test', title='Test')

    def test_report_posts_once_and_independent_get_proves_original_identity(self):
        plan = self.plan('pr_comment', number=8, target_id=35, report_kind='CI_FAILURE_SUMMARY')
        issue_url = API + '/issues/8'
        response = {'id': 55, 'url': API + '/issues/comments/55', 'issue_url': issue_url, 'body': plan.body}
        target = {'id': 35, 'number': 8, 'url': API + '/pulls/8',
                  'base': {'repo': {'id': REPOSITORY_ID, 'full_name': REPOSITORY}}}
        routes = {PREFIX + '/pulls/8': target, PREFIX + '/issues/comments/55': response}
        reader = port.GitHubCollaboration(plan, transport=self.read_transport(routes))
        writer = self.writer(plan, PREFIX + '/issues/8/comments', {'body': plan.body}, response)
        attempts = []

        def begin(digest):
            self.assertEqual([], self.write_calls)
            attempts.append(digest)
            return True

        ack = writer.dispatch(reader=reader, begin_attempt=begin, **self.args)
        self.assertEqual([plan.request_digest], attempts)
        self.assertEqual(ack, port.CollaborationAck.from_payload(ack.payload()))
        proof = reader.readback(ack, **self.args)
        self.assertEqual((55, 35, plan.body_sha256),
                         (proof['mutation_id'], proof['target_id'], proof['body_sha256']))
        self.assertTrue(proof['remote_effect_verified'])
        self.assertFalse(proof['live_verified'])
        with self.assertRaises(ValueError):
            writer.dispatch(reader=reader, begin_attempt=begin, **self.args)
        self.assertEqual(1, len(self.write_calls))
        with self.assertRaises(ValueError):
            reader.readback(None, **self.args)
        routes[PREFIX + '/issues/comments/55'] = dict(response, issue_url=API + '/issues/9')
        with self.assertRaises(ValueError):
            reader.readback(ack, **self.args)
        routes[PREFIX + '/issues/comments/55'] = dict(response, body='Edited body')
        with self.assertRaisesRegex(ValueError, 'GITHUB_COLLABORATION_CONTENT_MISMATCH'):
            reader.readback(ack, **self.args)

    def test_unknown_post_result_does_not_allow_another_attempt(self):
        plan = self.plan('create_issue', title='Reviewed issue')
        reader = port.GitHubCollaboration(plan, transport=self.read_transport({}))

        def drop_ack():
            raise TimeoutError('RAW_PROVIDER_ERROR')

        writer = self.writer(plan, PREFIX + '/issues', {'title': plan.title, 'body': plan.body}, {},
                             mutation=drop_ack)
        attempts = []

        def mark(digest):
            attempts.append(digest)
            return True

        with self.assertRaisesRegex(ValueError, '^GITHUB_COLLABORATION_WRITE_UNKNOWN_NO_RETRY$'):
            writer.dispatch(reader=reader, begin_attempt=mark, **self.args)
        with self.assertRaisesRegex(ValueError, 'GITHUB_COLLABORATION_ALREADY_ATTEMPTED'):
            writer.dispatch(reader=reader, begin_attempt=mark, **self.args)
        self.assertEqual([plan.request_digest], attempts)
        self.assertEqual(1, len(self.write_calls))
        self.assertEqual([PREFIX], [call[1] for call in self.read_calls])

    def test_ack_received_after_cancellation_retains_identity_for_fresh_get_only_recovery(self):
        plan = self.plan('create_issue', title='Reviewed issue')
        response = {'id': 55, 'number': 8, 'url': API + '/issues/8', 'repository_url': API,
                    'title': plan.title, 'body': plan.body}
        routes = {PREFIX + '/issues/8': response}
        reader = port.GitHubCollaboration(plan, transport=self.read_transport(routes))
        writer = self.writer(plan, PREFIX + '/issues', {'title': plan.title, 'body': plan.body}, response,
                             mutation=self.args['cancel'].cancel)
        ack = writer.dispatch(reader=reader, begin_attempt=lambda digest: True, **self.args)
        with self.assertRaisesRegex(ExactCallError, 'CANCELLED'):
            reader.readback(ack, **self.args)
        self.args['cancel'] = CancellationToken()
        self.assertEqual(55, reader.readback(ack, **self.args)['mutation_id'])
        self.assertEqual(1, len(self.write_calls))

    def test_review_reply_checks_top_level_comment_and_exact_returned_parent(self):
        plan = self.plan('review_reply', number=8, target_id=35, review_comment_id=71)
        pull_url = API + '/pulls/8'
        root = {'id': 71, 'url': API + '/pulls/comments/71', 'pull_request_url': pull_url, 'body': 'Review'}
        reply = {'id': 72, 'url': API + '/pulls/comments/72', 'pull_request_url': pull_url,
                 'in_reply_to_id': 71, 'body': plan.body}
        routes = {PREFIX + '/pulls/8': {'id': 35, 'number': 8, 'url': pull_url,
                                      'base': {'repo': {'id': REPOSITORY_ID, 'full_name': REPOSITORY}}},
                  PREFIX + '/pulls/comments/71': dict(root, in_reply_to_id=70), PREFIX + '/pulls/comments/72': reply}
        reader = port.GitHubCollaboration(plan, transport=self.read_transport(routes))
        writer = self.writer(plan, PREFIX + '/pulls/8/comments/71/replies', {'body': plan.body}, reply)
        with self.assertRaises(ValueError):
            writer.dispatch(reader=reader, begin_attempt=lambda _: self.fail('attempt marker written'), **self.args)
        self.assertEqual([], self.write_calls)
        routes[PREFIX + '/pulls/comments/71'] = root
        ack = writer.dispatch(reader=reader, begin_attempt=lambda _: True, **self.args)
        self.assertEqual(71, reader.readback(ack, **self.args)['review_comment_id'])

    def test_credential_scope_cannot_be_broadened_or_reused_for_changed_body(self):
        original = self.plan('create_issue', title='Reviewed issue')
        broadened = dict(original.permissions, contents='write')
        with self.assertRaisesRegex(ValueError, 'GITHUB_CREDENTIAL_SCOPE_DENIED'):
            self.credential(original, output_permissions=broadened)
        changed = self.plan('create_issue', 'Changed body', title='Reviewed issue')
        with self.assertRaises(ValueError):
            port.GitHubCollaboration(changed, transport=lambda *_: self.fail('unexpected write'),
                                     credential=self.credential(original), clock=lambda: NOW)

    def test_endpoint_guard_refuses_unregistered_paths_and_unreviewed_payloads(self):
        reader = port.GitHubCollaborationReader(REPOSITORY_ID, REPOSITORY, transport=self.read_transport({}))
        with self.assertRaisesRegex(ValueError, '^GITHUB_COLLABORATION_ENDPOINT_DENIED$'):
            reader._get(PREFIX + '/actions/runs', **self.args)
        self.assertEqual([], self.read_calls)
        plan = self.plan('create_issue', title='Reviewed issue')
        writer = self.writer(plan, PREFIX + '/issues', {'title': plan.title, 'body': plan.body}, {})
        with self.assertRaisesRegex(ValueError, '^GITHUB_COLLABORATION_ENDPOINT_DENIED$'):
            writer._call('POST', PREFIX + '/issues', {'title': plan.title, 'body': 'Unreviewed'},
                         bearer=BEARER, before_post=lambda: self.fail('unexpected attempt'), **self.args)
        self.assertEqual([], self.write_calls)

    def test_list_projects_only_safe_data_and_binds_exact_bounded_query(self):
        issue = {'id': 35, 'number': 8, 'url': API + '/issues/8', 'repository_url': API,
                 'title': 'Look here', 'body': 'Untrusted token ' + BEARER, 'state': 'open',
                 'other_url': 'https://untrusted.invalid', 'unknown_data': 'raw provider field'}
        pull_item = dict(issue, number=9, id=36, url=API + '/issues/9', pull_request={})
        path = PREFIX + '/issues?state=all&per_page=10&page=2'
        reader = port.GitHubCollaborationReader(REPOSITORY_ID, REPOSITORY,
                                               transport=self.read_transport({path: [issue, pull_item]}))
        result = reader.read(port.CollaborationRead('issues', page=2), **self.args)
        self.assertEqual([8], [item['number'] for item in result['items']])
        self.assertEqual('[REDACTED]', result['items'][0]['body'])
        self.assertEqual('NONE', result['authority'])
        self.assertNotIn('unknown_data', repr(result))
        self.assertNotIn(BEARER, repr(result))
        self.assertEqual([PREFIX, path], [call[1] for call in self.read_calls])
        with self.assertRaises(ValueError):
            port.CollaborationRead('issues', page=3)
        with self.assertRaises(ValueError):
            port.CollaborationRead('arbitrary/path')

    def test_single_commit_binds_immutable_sha_and_projects_metadata_only(self):
        sha = 'a' * 40
        tree_sha = 'b' * 40
        parent_sha = 'c' * 40
        path = PREFIX + '/git/commits/' + sha
        data = {'sha': sha, 'url': 'https://api.github.com' + path, 'message': 'Reviewed change',
                'tree': {'sha': tree_sha}, 'parents': [{'sha': parent_sha}], 'files': ['unrequested patch']}
        routes = {path: data}
        reader = port.GitHubCollaborationReader(REPOSITORY_ID, REPOSITORY, transport=self.read_transport(routes))
        result = reader.read(port.CollaborationRead('commit', sha=sha), **self.args)
        self.assertEqual([PREFIX, path], [call[1] for call in self.read_calls])
        self.assertEqual([{'sha': sha, 'message': 'Reviewed change', 'tree_sha': tree_sha,
                           'parent_shas': [parent_sha]}], result['items'])
        routes[path] = dict(data, sha='d' * 40)
        with self.assertRaisesRegex(ValueError, 'GITHUB_COLLABORATION_TARGET_MISMATCH'):
            reader.read(port.CollaborationRead('commit', sha=sha), **self.args)
        with self.assertRaises(ValueError):
            port.CollaborationRead('commit', sha='main')

    def test_comment_review_branch_and_commit_lists_use_fixed_gets(self):
        issue = {'id': 30, 'number': 8, 'url': API + '/issues/8', 'repository_url': API,
                 'state': 'open', 'title': 'Issue', 'body': 'Topic'}
        base = {'repo': {'id': REPOSITORY_ID, 'full_name': REPOSITORY}, 'ref': 'main', 'sha': 'a' * 40}
        pull = {'id': 31, 'number': 9, 'url': API + '/pulls/9', 'base': base, 'head': {'ref': 'next', 'sha': 'b' * 40},
                'state': 'open', 'title': 'Pull request', 'body': 'Review'}
        comment = {'id': 32, 'url': API + '/issues/comments/32', 'issue_url': API + '/issues/8', 'body': 'Reply'}
        pr_comment = dict(comment, id=35, url=API + '/issues/comments/35', issue_url=API + '/issues/9')
        review = {'id': 33, 'url': API + '/pulls/comments/33', 'pull_request_url': API + '/pulls/9',
                  'body': 'Thread reply', 'path': 'app.py', 'in_reply_to_id': 34}
        commit = {'sha': 'a' * 40, 'url': API + '/commits/' + 'a' * 40, 'commit': {'message': 'Change'}}
        branch = {'name': 'main', 'protected': True, 'commit': {'sha': commit['sha'], 'url': commit['url']}}
        page = '?per_page=10&page=1'
        fixtures = (
            (port.CollaborationRead('issue', 8, 30), '/issues/8', issue, 'id', 30),
            (port.CollaborationRead('issue_comments', 8, 30), '/issues/8/comments' + page, [comment], 'id', 32),
            (port.CollaborationRead('pull_request', 9, 31), '/pulls/9', pull, 'id', 31),
            (port.CollaborationRead('pull_requests'), '/pulls?state=all&' + page[1:], [pull], 'id', 31),
            (port.CollaborationRead('pull_request_comments', 9, 31), '/issues/9/comments' + page, [pr_comment],
             'id', 35),
            (port.CollaborationRead('review_threads', 9, 31), '/pulls/9/comments' + page, [review], 'thread_id', 34),
            (port.CollaborationRead('branches'), '/branches' + page, [branch], 'protected', True),
            (port.CollaborationRead('commits'), '/commits' + page, [commit], 'message', 'Change'),
        )
        routes = {PREFIX + path: value for _, path, value, _, _ in fixtures}
        reader = port.GitHubCollaborationReader(REPOSITORY_ID, REPOSITORY,
                                               transport=self.read_transport(routes))
        for query, path, _, field, expected in fixtures:
            with self.subTest(kind=query.kind):
                result = reader.read(query, **self.args)
                self.assertEqual(PREFIX + path, self.read_calls[-1][1])
                self.assertEqual(expected, result['items'][0][field])


if __name__ == '__main__':
    unittest.main()
