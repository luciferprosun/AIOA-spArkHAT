"""Typed GitHub collaboration plans and the offline fixture transport.

Core owns the warrant, the durable attempt and acknowledgement records, and
settlement. Issue and review text is remote data even after readback.
"""

import re
import time
import unicodedata
from dataclasses import dataclass
from math import isfinite
from threading import Lock

from runtime.mcp_bridge.github_remote import (
    GitHubRequestBudget,
    InstallationCredential,
    _bounded_send,
)
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
)
from runtime.mission.git_recipe import canonical, require, sha256
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, strict_json
from runtime.secret_redaction import REDACTION_MARKER, contains_sensitive_material

PLAN_SCHEMA = 'aioa.github-collaboration-plan.v1'
ACK_SCHEMA = 'aioa.github-collaboration-ack.v1'
READBACK_SCHEMA = 'aioa.github-collaboration-readback.v1'
READ_SCHEMA = 'aioa.github-collaboration-read.v1'
REPORT_KINDS = frozenset(('TASK_PROGRESS', 'CODING_COMPLETION', 'CI_FAILURE_SUMMARY'))
WRITE_KINDS = frozenset(('create_issue', 'issue_comment', 'pr_comment', 'review_reply'))
FIXTURE_MODE = 'OFFLINE_FIXTURE'

_API_HOST = 'https://api.github.com'
_MAX_ID = 2**53 - 1
_MAX_NUMBER = 2**31 - 1
_TITLE_BYTES = 160
_BODY_BYTES = 4000
_PER_PAGE = 10
_LAST_PAGE = 2
_PLAN_FIELDS = ('repository_id', 'repository', 'installation_id', 'kind', 'body', 'title',
                'number', 'target_id', 'review_comment_id', 'report_kind')
_NUMBER_SEGMENT = r'(?P<number>[1-9][0-9]{0,9})'
_ID_SEGMENT = r'(?P<identity>[1-9][0-9]{0,15})'
_PAGE_QUERY = rf'per_page={_PER_PAGE}&page=[1-{_LAST_PAGE}]'
_SHA_PATTERN = r'[a-f0-9]{40}'
_DETAIL_ENDPOINT = re.compile(
    rf'|/(?:issues|pulls)/(?:{_NUMBER_SEGMENT}|comments/{_ID_SEGMENT})|/git/commits/{_SHA_PATTERN}'
)
_LIST_ENDPOINT = re.compile(
    rf'/(?:issues|pulls)\?state=all&{_PAGE_QUERY}|/(?:commits|branches)\?{_PAGE_QUERY}'
    rf'|/(?:issues|pulls)/{_NUMBER_SEGMENT}/comments\?{_PAGE_QUERY}'
)


def _positive(value, maximum=_MAX_ID):
    return type(value) is int and 0 < value <= maximum


def _validate_repository(repository_id, repository):
    require(_positive(repository_id) and type(repository) is str
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}', repository)
            and repository.split('/')[1] not in ('.', '..')
            and not contains_sensitive_material(repository),
            'GITHUB_COLLABORATION_REPOSITORY_DENIED')


def _clean_character(char, *, multiline):
    return (multiline and char in '\n\t') or (
        unicodedata.category(char) not in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') or char in '\u200c\u200d'
    )


def _normalized_text(value):
    return unicodedata.normalize('NFC', value.replace('\r\n', '\n').replace('\r', '\n'))


def _reviewed_text(value, maximum, *, multiline):
    code = 'GITHUB_COLLABORATION_TEXT_DENIED'
    require(type(value) is str and 0 < len(value) <= maximum * 2, code)
    normalized = _normalized_text(value)
    require(normalized.strip() and all(_clean_character(char, multiline=multiline) for char in normalized)
            and len(normalized.encode()) <= maximum and not contains_sensitive_material(normalized), code)
    return normalized


@dataclass(frozen=True, slots=True)
class CollaborationPlan:
    repository_id: int
    repository: str
    installation_id: int
    kind: str
    body: str
    title: str | None = None
    number: int | None = None
    target_id: int | None = None
    review_comment_id: int | None = None
    report_kind: str | None = None

    def __post_init__(self):
        _validate_repository(self.repository_id, self.repository)
        require((self.repository_id, self.repository) == (
            ARTIFACT_FIXTURE_REPOSITORY_ID, ARTIFACT_FIXTURE_REPOSITORY,
        ), 'GITHUB_COLLABORATION_FIXTURE_REQUIRED')
        require(_positive(self.installation_id) and type(self.kind) is str and self.kind in WRITE_KINDS,
                'GITHUB_COLLABORATION_PLAN_DENIED')
        object.__setattr__(self, 'body', _reviewed_text(self.body, _BODY_BYTES, multiline=True))
        if self.kind == 'create_issue':
            require(self.number is self.target_id is self.review_comment_id is self.report_kind is None,
                    'GITHUB_COLLABORATION_TARGET_DENIED')
            object.__setattr__(self, 'title', _reviewed_text(self.title, _TITLE_BYTES, multiline=False))
            return
        require(self.title is None and _positive(self.number, _MAX_NUMBER) and _positive(self.target_id),
                'GITHUB_COLLABORATION_TARGET_DENIED')
        if self.kind == 'review_reply':
            require(_positive(self.review_comment_id) and self.report_kind is None,
                    'GITHUB_COLLABORATION_TARGET_DENIED')
        else:
            require(self.review_comment_id is None and (self.report_kind is None or (
                type(self.report_kind) is str and self.report_kind in REPORT_KINDS
            )), 'GITHUB_COLLABORATION_TARGET_DENIED')

    def payload(self):
        return {'schema': PLAN_SCHEMA, **{name: getattr(self, name) for name in _PLAN_FIELDS}}

    @classmethod
    def from_payload(cls, value):
        code = 'GITHUB_COLLABORATION_PLAN_DENIED'
        require(type(value) is dict and set(value) == {'schema', *_PLAN_FIELDS}
                and value['schema'] == PLAN_SCHEMA, code)
        plan = cls(**{name: value[name] for name in _PLAN_FIELDS})
        require(plan.payload() == value, code)
        return plan

    @property
    def digest(self):
        return sha256(canonical(self.payload()))

    @property
    def operation_id(self):
        return self.digest[:32]

    @property
    def permissions(self):
        name = 'issues' if self.kind in ('create_issue', 'issue_comment') else 'pull_requests'
        return {name: 'write'}

    @property
    def body_sha256(self):
        return sha256(self.body.encode())

    @property
    def target_kind(self):
        if self.kind == 'create_issue':
            return None
        return 'issue' if self.kind == 'issue_comment' else 'pull_request'

    def request(self):
        prefix = '/repos/' + self.repository
        payload = {'body': self.body}
        if self.kind == 'create_issue':
            path = prefix + '/issues'
            payload['title'] = self.title
        elif self.kind == 'review_reply':
            path = f'{prefix}/pulls/{self.number}/comments/{self.review_comment_id}/replies'
        else:
            path = f'{prefix}/issues/{self.number}/comments'
        return {'method': 'POST', 'path': path, 'payload': payload}

    @property
    def request_digest(self):
        return sha256(canonical(self.request()))


@dataclass(frozen=True, slots=True)
class CollaborationAck:
    """Minimal identity read from the original POST response."""

    mutation_id: int
    number: int
    plan_digest: str

    def __post_init__(self):
        require(_positive(self.mutation_id) and _positive(self.number, _MAX_NUMBER)
                and type(self.plan_digest) is str and re.fullmatch('[a-f0-9]{64}', self.plan_digest),
                'GITHUB_COLLABORATION_ACK_DENIED')

    def payload(self):
        return {'schema': ACK_SCHEMA, 'mutation_id': self.mutation_id,
                'number': self.number, 'plan_digest': self.plan_digest}

    @classmethod
    def from_payload(cls, value):
        require(type(value) is dict and set(value) == {'schema', 'mutation_id', 'number', 'plan_digest'}
                and value['schema'] == ACK_SCHEMA, 'GITHUB_COLLABORATION_ACK_DENIED')
        return cls(value['mutation_id'], value['number'], value['plan_digest'])


def _repository_matches(value, identity, repository):
    return (type(value) is dict and type(value.get('id')) is int
            and value['id'] == identity and value.get('full_name') == repository)


def _target_path(prefix, kind, number):
    return f'{prefix}/{"issues" if kind == "issue" else "pulls"}/{number}'


def _allowed_get(suffix, *, array):
    match = (_LIST_ENDPOINT if array else _DETAIL_ENDPOINT).fullmatch(suffix)
    if match is None:
        return False
    number = match.group('number')
    identity = match.groupdict().get('identity')
    return (number is None or _positive(int(number), _MAX_NUMBER)) and (
        identity is None or _positive(int(identity))
    )


class _FixturePort:
    def __init__(self, repository_id, repository, *, transport, request_budget, request_limit, post=None):
        _validate_repository(repository_id, repository)
        require(callable(transport) and (request_budget is None or type(request_budget) is GitHubRequestBudget),
                'GITHUB_COLLABORATION_FIXTURE_REQUIRED')
        self._repository_id = repository_id
        self._repository = repository
        self._prefix = '/repos/' + repository
        self._transport = transport
        self._request_budget = request_budget
        self._request_limit = request_limit
        self._request_count = 0
        self._lock = Lock()
        self._post = post

    def _call(self, method, path, payload, *, check, cancel, deadline, bearer=None,
              before_post=None, array=False):
        code = 'GITHUB_COLLABORATION_ENDPOINT_DENIED'
        require(type(path) is str and (path == self._prefix or path.startswith(self._prefix + '/')), code)
        posting = method == 'POST'
        if posting:
            require(self._post is not None and not array and callable(before_post)
                    and self._post[0] == {'method': method, 'path': path, 'payload': payload}
                    and bearer == self._post[1].bearer, code)
        else:
            require(method == 'GET' and payload is bearer is before_post is None
                    and _allowed_get(path[len(self._prefix):], array=array), code)
        require(callable(check) and type(deadline) in (float, int) and isfinite(deadline),
                'GITHUB_COLLABORATION_DEADLINE_REQUIRED')
        check()
        cancel.check(deadline)
        with self._lock:
            require(self._request_count < self._request_limit, 'GITHUB_COLLABORATION_REQUEST_LIMIT')
            self._request_count += 1

        transport = self._transport
        if posting:
            def send_post(method, path, payload, bearer, cancel, timeout):
                limit = min(deadline, time.monotonic() + timeout)
                check()
                cancel.check(limit)
                before_post()
                cancel.check(limit)
                return self._transport(method, path, payload, bearer, cancel, limit - time.monotonic())

            transport = send_post

        error = ('GITHUB_COLLABORATION_WRITE_UNKNOWN_NO_RETRY' if posting
                 else 'GITHUB_COLLABORATION_GET_UNVERIFIED')
        try:
            timeout = min(15, deadline - time.monotonic())
            require(timeout > 0, error)
            status, raw = _bounded_send(self._request_budget, transport, method, path, payload,
                                        bearer, cancel, timeout)
            require(type(status) is int and status == (201 if posting else 200)
                    and type(raw) is bytes and len(raw) <= RESPONSE_LIMIT, error)
            if array:
                # The shared decoder bounds nesting, numbers and duplicate keys.
                result = strict_json(b'{"items":' + raw + b'}', limit=RESPONSE_LIMIT)
                value = result['items']
                require(set(result) == {'items'} and type(value) is list and len(value) <= _PER_PAGE, error)
            else:
                value = strict_json(raw, limit=RESPONSE_LIMIT)
            if not posting:
                cancel.check(deadline)
            return value
        except Exception:  # noqa: BLE001 - Transport errors may contain private request data.
            raise ValueError(error) from None

    def _get(self, path, *, array=False, **args):
        return self._call('GET', path, None, array=array, **args)

    def _verify_repository(self, **args):
        value = self._get(self._prefix, **args)
        require(_repository_matches(value, self._repository_id, self._repository)
                and value.get('archived', False) is False and value.get('disabled', False) is False,
                'GITHUB_COLLABORATION_REPOSITORY_MISMATCH')

    def _target_identity(self, value, kind, number, target_id=None):
        code = 'GITHUB_COLLABORATION_TARGET_MISMATCH'
        path = _target_path(self._prefix, kind, number)
        require(type(value) is dict and _positive(number, _MAX_NUMBER)
                and _positive(value.get('number'), _MAX_NUMBER) and value['number'] == number
                and _positive(value.get('id')) and (target_id is None or value['id'] == target_id)
                and value.get('url') == _API_HOST + path, code)
        if kind == 'issue':
            require('pull_request' not in value and value.get('repository_url') == _API_HOST + self._prefix, code)
        else:
            base = value.get('base')
            require(type(base) is dict and _repository_matches(
                base.get('repo'), self._repository_id, self._repository,
            ), code)
        return value['id']

    def _get_target(self, kind, number, target_id, **args):
        value = self._get(_target_path(self._prefix, kind, number), **args)
        self._target_identity(value, kind, number, target_id)
        return value

    def _comment_identity(self, value, number, *, review, identity=None):
        code = 'GITHUB_COLLABORATION_TARGET_MISMATCH'
        require(type(value) is dict and _positive(value.get('id'))
                and (identity is None or value['id'] == identity), code)
        container = 'pulls' if review else 'issues'
        relation = 'pull_request_url' if review else 'issue_url'
        root = f'{_API_HOST}{self._prefix}/{container}'
        require(value.get('url') == f'{root}/comments/{value["id"]}'
                and value.get(relation) == f'{root}/{number}', code)
        return value['id']


class GitHubCollaboration(_FixturePort):
    """One create-only mutation with independently supplied fixture GETs."""

    mode = FIXTURE_MODE

    def __init__(self, plan, *, transport, credential=None, request_budget=None, clock=time.time):
        require(type(plan) is CollaborationPlan and callable(clock), 'GITHUB_COLLABORATION_PLAN_DENIED')
        require(credential is None or (
            type(credential) is InstallationCredential and credential.mode == FIXTURE_MODE
            and (credential.repository_id, credential.repository, credential.installation_id) ==
                (plan.repository_id, plan.repository, plan.installation_id)
            and type(credential.proof_digest) is str and re.fullmatch('[a-f0-9]{64}', credential.proof_digest)
            and type(credential.expires_at) is int and type(credential.bearer) is str
            and re.fullmatch(r'[A-Za-z0-9_.-]{16,8192}', credential.bearer)
            and credential.permission_scope == tuple(plan.permissions.items())
            and credential.plan_digest == plan.digest
        ), 'GITHUB_COLLABORATION_CREDENTIAL_DENIED')
        super().__init__(plan.repository_id, plan.repository, transport=transport,
                         request_budget=request_budget, request_limit=16,
                         post=None if credential is None else (plan.request(), credential))
        self.plan = plan
        self._credential = credential
        self._clock = clock
        self._attempted = False

    def preflight(self, *, check, cancel, deadline):
        require(self._credential is None, 'GITHUB_COLLABORATION_INDEPENDENT_READER_REQUIRED')
        args = {'check': check, 'cancel': cancel, 'deadline': deadline}
        plan = self.plan
        self._verify_repository(**args)
        if plan.target_kind is not None:
            self._get_target(plan.target_kind, plan.number, plan.target_id, **args)
        if plan.review_comment_id is not None:
            value = self._get(f'{self._prefix}/pulls/comments/{plan.review_comment_id}', **args)
            self._comment_identity(value, plan.number, review=True, identity=plan.review_comment_id)
            require(value.get('in_reply_to_id') is None, 'GITHUB_COLLABORATION_REVIEW_ROOT_REQUIRED')

    def _mutation_identity(self, value, number, identity=None):
        plan = self.plan
        require(value.get('body') == plan.body, 'GITHUB_COLLABORATION_CONTENT_MISMATCH')
        if plan.kind == 'create_issue':
            require(value.get('title') == plan.title, 'GITHUB_COLLABORATION_CONTENT_MISMATCH')
            return self._target_identity(value, 'issue', number, identity)
        review = plan.kind == 'review_reply'
        mutation_id = self._comment_identity(value, number, review=review, identity=identity)
        if review:
            parent = value.get('in_reply_to_id')
            require(_positive(parent) and parent == plan.review_comment_id and mutation_id != parent,
                    'GITHUB_COLLABORATION_TARGET_MISMATCH')
        return mutation_id

    def dispatch(self, *, check, cancel, deadline, begin_attempt, reader):
        require(self._credential is not None and callable(begin_attempt), 'GITHUB_COLLABORATION_WRITE_DENIED')
        require(type(reader) is GitHubCollaboration and reader.plan == self.plan
                and reader._credential is None and reader._transport is not self._transport,
                'GITHUB_COLLABORATION_INDEPENDENT_READER_REQUIRED')
        require(not self._attempted, 'GITHUB_COLLABORATION_ALREADY_ATTEMPTED')
        reader.preflight(check=check, cancel=cancel, deadline=deadline)
        plan = self.plan

        def begin():
            require(self._clock() < self._credential.expires_at, 'GITHUB_COLLABORATION_CREDENTIAL_EXPIRED')
            with self._lock:
                require(not self._attempted, 'GITHUB_COLLABORATION_ALREADY_ATTEMPTED')
                self._attempted = True
            require(begin_attempt(plan.request_digest) is True, 'GITHUB_COLLABORATION_ATTEMPT_REQUIRED')

        value = self._call(**plan.request(), check=check, cancel=cancel, deadline=deadline,
                           bearer=self._credential.bearer, before_post=begin)
        number = value.get('number') if plan.kind == 'create_issue' else plan.number
        try:
            return CollaborationAck(self._mutation_identity(value, number), number, plan.digest)
        except ValueError:
            raise ValueError('GITHUB_COLLABORATION_WRITE_UNKNOWN_NO_RETRY') from None

    def readback(self, ack, *, check, cancel, deadline):
        plan = self.plan
        require(type(ack) is CollaborationAck and ack.plan_digest == plan.digest
                and (plan.number is None or ack.number == plan.number),
                'GITHUB_COLLABORATION_ACK_DENIED')
        args = {'check': check, 'cancel': cancel, 'deadline': deadline}
        self.preflight(**args)
        if plan.kind == 'create_issue':
            path = f'{self._prefix}/issues/{ack.number}'
        else:
            container = 'pulls' if plan.kind == 'review_reply' else 'issues'
            path = f'{self._prefix}/{container}/comments/{ack.mutation_id}'
        value = self._get(path, **args)
        self._mutation_identity(value, ack.number, ack.mutation_id)
        observed = {'id': value['id'], 'url': value['url'], 'body_sha256': sha256(value['body'].encode())}
        if plan.kind == 'create_issue':
            observed.update(number=value['number'], repository_url=value['repository_url'],
                            title_sha256=sha256(value['title'].encode()))
        elif plan.kind == 'review_reply':
            observed.update(pull_request_url=value['pull_request_url'], in_reply_to_id=value['in_reply_to_id'])
        else:
            observed['issue_url'] = value['issue_url']
        evidence = {
            'plan_digest': plan.digest, 'request_digest': plan.request_digest, 'body_sha256': plan.body_sha256,
            'mutation_id': ack.mutation_id, 'number': ack.number, 'target_id': plan.target_id,
            'review_comment_id': plan.review_comment_id,
        }
        return {
            'schema': READBACK_SCHEMA, 'mode': FIXTURE_MODE, 'repository_id': plan.repository_id,
            'repository': plan.repository, 'kind': plan.kind, 'report_kind': plan.report_kind,
            **evidence, 'observation_sha256': sha256(canonical({'path': path, 'response': observed})),
            'remote_effect_verified': True, 'live_verified': False,
        }


_TARGETED_READS = {
    'issue': 'issue',
    'issue_comments': 'issue',
    'pull_request': 'pull_request',
    'pull_request_comments': 'pull_request',
    'review_threads': 'pull_request',
}
_DETAIL_READS = frozenset(('issue', 'pull_request'))
_LIST_PATHS = {
    'issues': '/issues?state=all&',
    'pull_requests': '/pulls?state=all&',
    'commits': '/commits?',
    'branches': '/branches?',
}


@dataclass(frozen=True, slots=True)
class CollaborationRead:
    kind: str
    number: int | None = None
    target_id: int | None = None
    page: int = 1
    sha: str | None = None

    def __post_init__(self):
        code = 'GITHUB_COLLABORATION_QUERY_DENIED'
        require(type(self.kind) is str
                and (self.kind in _TARGETED_READS or self.kind in _LIST_PATHS or self.kind == 'commit')
                and _positive(self.page, _LAST_PAGE), code)
        if self.kind == 'commit':
            require(type(self.sha) is str and re.fullmatch(_SHA_PATTERN, self.sha) and self.page == 1, code)
        else:
            require(self.sha is None, code)
        if self.kind in _TARGETED_READS:
            require(_positive(self.number, _MAX_NUMBER) and _positive(self.target_id), code)
        else:
            require(self.number is self.target_id is None, code)
        require(self.kind not in _DETAIL_READS or self.page == 1, code)


def _read_text(value, maximum, *, nullable=False, multiline=False):
    if nullable and value is None:
        return None
    require(type(value) is str, 'GITHUB_COLLABORATION_PROJECTION_DENIED')
    normalized = _normalized_text(value)
    clean = ''.join(char for char in normalized if _clean_character(char, multiline=multiline))
    if contains_sensitive_material(value) or contains_sensitive_material(clean):
        return REDACTION_MARKER
    return clean.encode()[:maximum].decode('utf-8', 'ignore')


def _git_sha(value):
    require(type(value) is str and re.fullmatch(_SHA_PATTERN, value), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
    return value


class GitHubCollaborationReader(_FixturePort):
    """Fixed, page-bounded repository observations with a data-only projection."""

    def __init__(self, repository_id, repository, *, transport, request_budget=None):
        super().__init__(repository_id, repository, transport=transport,
                         request_budget=request_budget, request_limit=24)

    def _project_target(self, row, kind):
        number = row.get('number')
        identity = self._target_identity(row, kind, number)
        require(row.get('state') in ('open', 'closed'), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
        web_kind = 'issues' if kind == 'issue' else 'pull'
        item = {
            'id': identity, 'number': number, 'state': row['state'],
            'title': _read_text(row.get('title'), _TITLE_BYTES),
            'body': _read_text(row.get('body'), _BODY_BYTES, nullable=True, multiline=True),
            'url': f'https://github.com/{self._repository}/{web_kind}/{number}',
        }
        if kind == 'pull_request':
            for side in ('base', 'head'):
                value = row.get(side)
                require(type(value) is dict, 'GITHUB_COLLABORATION_PROJECTION_DENIED')
                item[side] = {'sha': _git_sha(value.get('sha')), 'ref': _read_text(value.get('ref'), 255)}
        return item

    def _project_comment(self, row, number, *, review):
        identity = self._comment_identity(row, number, review=review)
        item = {'id': identity, 'body': _read_text(row.get('body'), _BODY_BYTES, multiline=True)}
        if review:
            parent = row.get('in_reply_to_id')
            require(parent is None or _positive(parent) and parent != identity,
                    'GITHUB_COLLABORATION_PROJECTION_DENIED')
            item.update(thread_id=identity if parent is None else parent, in_reply_to_id=parent,
                        path=_read_text(row.get('path'), 255, nullable=True))
        return item

    def _project_git(self, row, kind):
        commit = row.get('commit')
        code = 'GITHUB_COLLABORATION_PROJECTION_DENIED'
        require(type(commit) is dict, code)
        if kind == 'commits':
            sha = _git_sha(row.get('sha'))
            require(row.get('url') == f'{_API_HOST}{self._prefix}/commits/{sha}', code)
            return {'sha': sha, 'message': _read_text(commit.get('message'), _BODY_BYTES, multiline=True)}
        sha = _git_sha(commit.get('sha'))
        require(commit.get('url') == f'{_API_HOST}{self._prefix}/commits/{sha}'
                and type(row.get('protected')) is bool, code)
        return {'name': _read_text(row.get('name'), 255), 'sha': sha, 'protected': row['protected']}

    def _get_commit(self, sha, **args):
        path = f'{self._prefix}/git/commits/{sha}'
        row = self._get(path, **args)
        require(row.get('sha') == sha and row.get('url') == _API_HOST + path,
                'GITHUB_COLLABORATION_TARGET_MISMATCH')
        tree, parents = row.get('tree'), row.get('parents')
        require(type(tree) is dict and type(parents) is list and len(parents) <= 32
                and all(type(parent) is dict for parent in parents), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
        return {
            'sha': sha, 'message': _read_text(row.get('message'), _BODY_BYTES, multiline=True),
            'tree_sha': _git_sha(tree.get('sha')), 'parent_shas': [_git_sha(parent.get('sha')) for parent in parents],
        }

    def _list(self, query, **args):
        paths = {
            **_LIST_PATHS,
            'issue_comments': f'/issues/{query.number}/comments?',
            'pull_request_comments': f'/issues/{query.number}/comments?',
            'review_threads': f'/pulls/{query.number}/comments?',
        }
        path = paths[query.kind] + f'per_page={_PER_PAGE}&page={query.page}'
        rows = self._get(self._prefix + path, array=True, **args)
        require(all(type(row) is dict for row in rows), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
        if query.kind in ('issues', 'pull_requests'):
            if query.kind == 'issues':
                items = [self._project_target(row, 'issue') for row in rows if 'pull_request' not in row]
            else:
                items = [self._project_target(row, 'pull_request') for row in rows]
            identities = [item['number'] for item in items]
            require(len({item['id'] for item in items}) == len(items), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
        elif query.kind in _TARGETED_READS:
            items = [self._project_comment(row, query.number, review=query.kind == 'review_threads') for row in rows]
            identities = [item['id'] for item in items]
        else:
            items = [self._project_git(row, query.kind) for row in rows]
            identities = [item['sha'] for item in items] if query.kind == 'commits' else [row['name'] for row in rows]
        require(len(set(identities)) == len(items), 'GITHUB_COLLABORATION_PROJECTION_DENIED')
        return items, len(rows) == _PER_PAGE

    def read(self, query, *, check, cancel, deadline):
        require(type(query) is CollaborationRead, 'GITHUB_COLLABORATION_QUERY_DENIED')
        args = {'check': check, 'cancel': cancel, 'deadline': deadline}
        self._verify_repository(**args)
        target_kind = _TARGETED_READS.get(query.kind)
        target = None
        if target_kind is not None:
            target = self._get_target(target_kind, query.number, query.target_id, **args)
        if query.kind == 'commit':
            items = [self._get_commit(query.sha, **args)]
            full_page = False
        elif query.kind in _DETAIL_READS:
            items = [self._project_target(target, target_kind)]
            full_page = False
        else:
            items, full_page = self._list(query, **args)
        return {
            'schema': READ_SCHEMA, 'mode': FIXTURE_MODE, 'repository_id': self._repository_id,
            'repository': self._repository, 'kind': query.kind, 'number': query.number,
            'target_id': query.target_id, 'page': query.page, 'sha': query.sha, 'items': items,
            'next_page': query.page + 1 if full_page and query.page < _LAST_PAGE else None,
            'page_limit_reached': full_page and query.page == _LAST_PAGE,
            'taint': 'REMOTE_UNTRUSTED_DATA', 'authority': 'NONE', 'live_verified': False,
        }
