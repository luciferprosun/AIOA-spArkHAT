"""Public GitHub observations for a repository and branch selected by the operator."""
import base64
import difflib
import hashlib
import json
import re
import time
from urllib.parse import quote

from providers.exact import ExactCallError
from runtime.mcp_bridge import github_ci, github_remote, native_read
from runtime.mcp_bridge.github_collaboration import CollaborationRead, GitHubCollaborationReader
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.git_objects import git_object
from runtime.mission.git_publish import DEMO_REPOSITORY, DEMO_REPOSITORY_ID
from runtime.mission.modular_intent import INTEGRATION_BRANCH
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, strict_json
from runtime.secret_redaction import redact_sensitive_text

REPOSITORIES = dict(native_read.CONTEXT_REPOSITORIES.values())
BRANCH = 'main'
OPERATIONS = {
    'github_repository': 'Read repository metadata, selected branch head, and root file names.',
    'github_source': 'Read the exact source file selected by the owner at the selected branch head.',
    'github_diff': 'Compare the selected file at the selected branch head with its first parent.',
    'github_branches': 'List the first page of branches and their commit SHAs.',
    'github_commits': 'List recent commits on the selected branch.',
    'github_issues': 'Read the first page of repository issues.',
    'github_pull_requests': 'Read the latest repository pull request.',
    'github_directory': 'List a bounded directory at the selected branch head.',
    'github_codeql': 'Read the GitHub Advanced Security CodeQL check at the selected head.',
    'github_ci': 'Read up to six GitHub Actions runs at the selected branch head.',
}
FILE_OPERATIONS = frozenset({'github_source', 'github_diff'})
PATH = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*){0,3}')
SHA = re.compile(r'[a-f0-9]{40}')


def require(condition, code='MOD_GITHUB_READ_UNVERIFIED'):
    if not condition:
        raise ExactCallError(code)


def targets():
    return [{'repository': name, 'branches': [BRANCH, INTEGRATION_BRANCH]
             if name == native_read.REPOSITORY else [BRANCH]} for name in REPOSITORIES]


def allowed_branch(repository, branch):
    return repository in REPOSITORIES and (
        branch == BRANCH or repository == native_read.REPOSITORY and branch == INTEGRATION_BRANCH)


def selection(value, tool_names):
    require(type(value) is dict and set(value) == {'repository', 'branch', 'path'},
            'MOD_GITHUB_SCOPE_DENIED')
    repository, branch, path = (value[key] for key in ('repository', 'branch', 'path'))
    require(type(repository) is str and type(branch) is str and allowed_branch(repository, branch)
            and type(path) is str and (path == '' or len(path) <= 160 and PATH.fullmatch(path))
            and (not FILE_OPERATIONS.intersection(tool_names) or path),
            'MOD_GITHUB_SCOPE_DENIED')
    return repository, branch, path


def file_diff(path, before, after):
    """Preserve final-newline changes in the displayed unified diff."""
    def lines(text):
        if not text:
            return []
        body = text.split('\n')
        return [line + '\n' for line in body[:-1]] + ([body[-1]] if body[-1] else [])

    delta = difflib.unified_diff(
        lines(before), lines(after),
        fromfile='/dev/null' if before is None else 'a/' + path,
        tofile='/dev/null' if after is None else 'b/' + path,
    )
    return ''.join(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n'
                   for line in delta)


def replacement_preview(data, replacement, protected):
    """Project a verified complete blob into a review-only diff without I/O."""
    before, after = replacement
    source = data['text']
    if (data.get('truncated') or data.get('redacted') or source.count(before) != 1
            or before == after or not before.isprintable() or after and not after.isprintable()
            or data.get('blob_sha') != git_object('blob', source.encode())
            or data.get('sha256') != hashlib.sha256(source.encode()).hexdigest()):
        return ({'state': 'HELD', 'reason': 'MOD_PATCH_EXACT_PREIMAGE_REQUIRED'},
                'Patch preparation requires a complete source file and one exact match.')
    diff = file_diff(data['path'], source, source.replace(before, after, 1))
    require(len(diff.encode()) <= 8192 and not protected(diff), 'MOD_GITHUB_PR_FILES_DENIED')
    proposal = {
        'state': 'PROPOSED', 'authority': 'NONE', 'repository': data['repository'],
        'branch': data['branch'], 'path': data['path'], 'head_sha': data['head_sha'],
        'tree_sha': data['tree_sha'], 'blob_sha': data['blob_sha'],
        'diff_sha256': hashlib.sha256(diff.encode()).hexdigest(),
    }
    return proposal, 'Patch prepared for review.\n\n' + diff


def publication_preview(files, candidate, title, body, protected):
    """Prepare a synthetic add-file proposal for review without creating a Core warrant."""
    from runtime.mission.github_qualification import OWNER_AUTHORITY_MISSING

    require(type(title) is str and title.strip() and len(title.encode()) <= 160
            and all(char.isprintable() for char in title)
            and type(body) is str and body.strip() and len(body.encode()) <= 4000
            and all(char.isprintable() or char in '\n\t' for char in body)
            and not protected(title) and not protected(body), 'MOD_GITHUB_PR_TEXT_DENIED')
    require(files and len({path.casefold() for path in files}) == len(files)
            and sum(len(text.encode()) for text in files.values()) <= 16384
            and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}\.(?:md|py)', path)
                    and not re.fullmatch(r'(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])', path.split('.')[0])
                    and 0 < len(text.encode()) <= 8192 and text.endswith('\n')
                    and all(char.isprintable() or char in '\n\t' for char in text)
                    and not protected(path) and not protected(text) for path, text in files.items()),
            'MOD_GITHUB_PR_FILES_DENIED')
    proposed = {'schema': 'aioa.muse.github-change.v1', 'operation': 'code.commit_draft_pr',
                'target_repo': DEMO_REPOSITORY, 'title': title, 'body': body,
                'files': {'agent-demo/' + path: text for path, text in sorted(files.items())}}
    proposal_digest = canonical_sha256(proposed)
    operation_id = proposal_digest[:32]
    return {'state': 'HELD', 'candidate_sha256': candidate, 'proposal_sha256': proposal_digest,
            'repository': DEMO_REPOSITORY, 'repository_id': DEMO_REPOSITORY_ID,
            'base_ref': BRANCH, 'base_sha': None, 'base_tree_sha': None,
            'branch': 'aioa/muse-' + operation_id, 'ref': 'refs/heads/aioa/muse-' + operation_id, 'draft': True,
            'files': {path: hashlib.sha256(text.encode()).hexdigest() for path, text in proposed['files'].items()},
            'target_confirmed_disposable': False, 'mode': 'PROPOSAL_ONLY',
            'owner_authority_blocker': OWNER_AUTHORITY_MISSING,
            'commit_message': title + '\n\nAIOA operation: ' + operation_id + '\n',
            'title': title, 'body': body,
            'diff': ''.join(file_diff(path, None, text) for path, text in proposed['files'].items()),
            'required': 'Confirm the proposed repository is disposable. Bind the qualified Native GitHub Core '
                        'and scoped App installation to read the base SHA and tree. Then approve the exact '
                        'synthetic change, new ref, commit message and draft pull request through that Core.'}


def _sha(value):
    require(type(value) is str and SHA.fullmatch(value))
    return value


class PublicGitHubWorkspace:
    """Compose the existing fixed-host transport and typed read projections."""

    def __init__(self, scope, cancel, deadline, *, repository_id=None, scoped_transport=None,
                 scoped_visibility='private'):
        self.repository, self.branch, self.path = scope
        self.repository_id = REPOSITORIES[self.repository] if repository_id is None else repository_id
        require(scoped_transport is None or scoped_visibility in ('public', 'private'))
        self.visibility = 'public' if scoped_transport is None else scoped_visibility
        self.scoped_transport = scoped_transport
        self.prefix = '/repos/' + self.repository
        self.url = 'https://github.com/' + self.repository
        self.cancel = cancel
        self.deadline = min(deadline, time.monotonic() + 15)
        self.requests = 0
        self.response_statuses = []

    def check(self):
        self.cancel.check(self.deadline)

    def _transport(self, method, path, payload, bearer, cancel, timeout):
        self.check()
        require(method == 'GET' and payload is bearer is None and cancel is self.cancel
                and (path == self.prefix or path.startswith(self.prefix + '/'))
                and self.requests < 15)
        self.requests += 1
        send = self.scoped_transport or github_remote._https_once
        result = send(
            'GET', path, None, None, cancel, min(timeout, self.deadline - time.monotonic()))
        self.response_statuses.append(result[0])
        self.check()
        return result

    def _get(self, suffix=''):
        status, body = self._transport('GET', self.prefix + suffix, None, None, self.cancel, 8)
        require(status == 200, 'MOD_GITHUB_HTTP_' + str(status))
        return strict_json(body, limit=RESPONSE_LIMIT)

    def _head(self):
        head = self._get('/branches/' + quote(self.branch, safe=''))
        require(head.get('name') == self.branch and type(head.get('protected')) is bool)
        return _sha(head['commit']['sha']), head['protected']

    def _collaboration(self, kind, sha=None):
        reader = GitHubCollaborationReader(self.repository_id, self.repository, transport=self._transport)
        return reader.read(CollaborationRead(kind, sha=sha), check=self.check,
                           cancel=self.cancel, deadline=self.deadline)

    def _latest_pull(self):
        # A GitHub PR response contains both base and head repository metadata.
        # A one-row page stays within the fixed transport's response limit.
        status, raw = self._transport('GET', self.prefix + '/pulls?state=all&per_page=1',
                                      None, None, self.cancel, 8)
        require(status == 200, 'MOD_GITHUB_HTTP_' + str(status))
        rows = strict_json(b'{"items":' + raw + b'}', limit=RESPONSE_LIMIT)['items']
        require(type(rows) is list and len(rows) <= 1 and all(type(row) is dict for row in rows))
        reader = GitHubCollaborationReader(self.repository_id, self.repository, transport=self._transport)
        return [reader._project_target(row, 'pull_request') for row in rows]

    def _tree(self, sha):
        value = self._get('/git/trees/' + _sha(sha))
        require(value.get('sha') == sha and value.get('truncated') is False
                and type(value.get('tree')) is list and all(type(row) is dict for row in value['tree']))
        return value['tree']

    def _directory(self, tree, protected):
        for part in self.path.split('/') if self.path else ():
            matches = [row for row in self._tree(tree) if row.get('path') == part]
            require(len(matches) == 1 and matches[0].get('mode') == '040000'
                    and matches[0].get('type') == 'tree', 'MOD_GITHUB_DIRECTORY_REQUIRED')
            tree = _sha(matches[0].get('sha'))
        entries = self._tree(tree)
        safe = [{'name': row['path'], 'kind': row['type'], 'sha': _sha(row.get('sha'))}
                for row in entries if type(row.get('path')) is str and PATH.fullmatch(row['path'])
                and '/' not in row['path'] and len(row['path']) <= 160 and not protected(row['path'])
                and (row.get('mode'), row.get('type')) in
                (('040000', 'tree'), ('100644', 'blob'), ('100755', 'blob'))]
        return dict(path=self.path, directory_sha=tree, items=safe[:30], truncated=len(entries) > 30,
                    omitted=len(entries) - min(30, len(safe)))

    def _actions(self, head):
        """Project bounded run evidence independently of branch protection decisions."""
        items, seen = [], set()
        # A run includes two full repository objects. Keep each page under the
        # transport's existing size limit and reject inconsistent pagination.
        total = None
        for page in range(1, 4):
            runs = self._get(f'/actions/runs?head_sha={head}&per_page=2&page={page}')
            rows, count = runs.get('workflow_runs'), runs.get('total_count')
            require(type(count) is int and count >= 0 and type(rows) is list
                    and (total is None or total == count) and len(rows) == min(count - len(items), 2))
            total = count
            for row in rows:
                require(type(row) is dict and type(row.get('repository')) is dict)
                number, name = row.get('id'), row.get('name')
                require(type(number) is int and number > 0 and number not in seen
                        and row.get('head_sha') == head and row['repository'].get('id') == self.repository_id
                        and row.get('url') == f'https://api.github.com{self.prefix}/actions/runs/{number}')
                seen.add(number)
                if type(name) is not str or not re.fullmatch(r'[\w ._()#+-]{1,100}', name):
                    name = f'Actions run {number}'
                status, conclusion = row.get('status'), row.get('conclusion')
                state = github_ci._state(row)
                require(state != 'UNKNOWN')
                items.append({'run_id': number, 'name': name, 'state': state,
                              'status': status, 'conclusion': conclusion,
                              'url': self.url + '/actions/runs/' + str(number)})
            if len(items) == total:
                break
        return dict(items=items, total_count=total, truncated=len(items) < total, required_checks_verified=False)

    def _codeql(self, head):
        result = self._get(f'/commits/{head}/check-runs?check_name=CodeQL&filter=latest&per_page=5')
        rows, total = result.get('check_runs'), result.get('total_count')
        require(type(total) is int and type(rows) is list and 0 <= total == len(rows) <= 5)
        items = []
        for row in rows:
            number = row.get('id')
            require(row.get('head_sha') == head and row.get('name') == 'CodeQL'
                    and type(number) is int and number > 0
                    and row.get('app', {}).get('slug') == 'github-advanced-security'
                    and row.get('url') == f'https://api.github.com{self.prefix}/check-runs/{number}')
            items.append({'check_id': number, 'name': 'CodeQL', 'state': github_ci._state(row),
                          'url': self.url + '/runs/' + str(number)})
        return dict(items=items, total_count=total, required_checks_verified=False)

    def _file(self, tree):
        parts = self.path.split('/')
        for index, name in enumerate(parts):
            rows = [row for row in self._tree(tree) if row.get('path') == name]
            if not rows:
                return None
            require(len(rows) == 1)
            row = rows[0]
            tree = _sha(row.get('sha'))
            if index < len(parts) - 1:
                require(row.get('type') == 'tree' and row.get('mode') == '040000')
            else:
                require(row.get('type') == 'blob' and row.get('mode') in ('100644', '100755'),
                        'MOD_GITHUB_FILE_TYPE_DENIED')
        blob = self._get('/git/blobs/' + tree)
        # The integration README exceeds the ordinary source limit. Verify its
        # complete blob under the existing HTTP cap, then project a bounded excerpt.
        excerpt = (self.visibility == 'public' and self.repository == native_read.REPOSITORY
                   and self.branch == INTEGRATION_BRANCH and self.path == 'README.md')
        require(blob.get('sha') == tree and blob.get('encoding') == 'base64'
                and type(blob.get('size')) is int and 0 <= blob['size'] <= (16384 if excerpt else 4096),
                'MOD_GITHUB_FILE_LIMIT')
        raw = base64.b64decode(blob['content'].replace('\n', ''), validate=True)
        require(len(raw) == blob['size'] and git_object('blob', raw) == tree)
        text = raw.decode('utf-8')
        require('\0' not in text and '\r' not in text, 'MOD_GITHUB_FILE_TYPE_DENIED')
        result = {'path': self.path, 'blob_sha': tree, 'sha256': hashlib.sha256(raw).hexdigest(), 'text': text}
        if excerpt and len(raw) > 4096:
            chunk = raw[:4096].decode('utf-8', 'ignore')
            projected = redact_sensitive_text(chunk)
            result.update(text=projected, truncated=True, redacted=projected != chunk, total_bytes=len(raw))
        return result

    def read(self, tool, protected):
        require(tool in OPERATIONS, 'MOD_GITHUB_SCOPE_DENIED')
        repo = self._get()
        require(self.scoped_transport is None or tool in ('github_repository', 'github_source'),
                'MOD_GITHUB_SCOPE_DENIED')
        require(type(repo.get('id')) is int and repo['id'] == self.repository_id
                and repo.get('full_name') == self.repository and repo.get('visibility') == self.visibility
                and repo.get('private') is (self.visibility == 'private') and repo.get('html_url') == self.url,
                'MOD_GITHUB_PUBLIC_REPOSITORY_REQUIRED' if self.visibility == 'public'
                else 'MOD_GITHUB_PRIVATE_REPOSITORY_REQUIRED')
        data = {'repository': self.repository, 'repository_id': self.repository_id,
                'url': self.url, 'visibility': self.visibility, 'taint': 'REMOTE_UNTRUSTED_DATA'}
        if tool == 'github_pull_requests':
            data.update(items=[{key: value for key, value in row.items() if key != 'body'}
                               for row in self._latest_pull()], page_size=1)
        elif tool in ('github_branches', 'github_issues'):
            page = self._collaboration(tool.removeprefix('github_'))
            rows = page['items']
            # Keep list metadata in the model context. Issue and PR bodies are outside this view.
            data.update(items=[{key: value for key, value in row.items() if key != 'body'} for row in rows],
                        has_more=page['next_page'] is not None)
        else:
            head, branch_protected = self._head()
            data.update(branch=self.branch, head_sha=head, commit_url=self.url + '/commit/' + head)
            if tool == 'github_codeql':
                data.update(self._codeql(head))
            elif tool == 'github_ci':
                data.update(self._actions(head))
            elif tool == 'github_commits':
                # The collaboration reader's commit binding pins the head and first-parent chain.
                commits = []
                while head and len(commits) < 3:
                    commit, = self._collaboration('commit', sha=head)['items']
                    commits.append({**commit, 'url': self.url + '/commit/' + head})
                    head = next(iter(commit['parent_shas']), None)
                data['items'] = commits
            else:
                commit, = self._collaboration('commit', sha=head)['items']
                tree = commit['tree_sha']
                data['tree_sha'] = tree
                if tool == 'github_directory':
                    data.update(self._directory(tree, protected))
                elif tool == 'github_repository':
                    data.update(default_branch=repo['default_branch'], protected=branch_protected)
                    if self.visibility == 'public':
                        files = [row['path'] for row in self._tree(tree)
                                 if type(row.get('path')) is str and PATH.fullmatch(row['path'])
                                 and not protected(row['path'])]
                        data.update(root_entries=files[:30], truncated=len(files) > 30)
                else:
                    file = self._file(tree)
                    data.update(path=self.path, file_url=self.url + '/blob/' + head + '/' + quote(self.path))
                    if tool == 'github_source':
                        require(file is not None, 'MOD_GITHUB_FILE_NOT_FOUND')
                        data.update(file)
                    else:
                        parent = next(iter(commit['parent_shas']), None)
                        before = self._file(self._collaboration('commit', sha=parent)['items'][0]['tree_sha']) if parent else None
                        require(not any(row and row.get('truncated') for row in (before, file)),
                                'MOD_GITHUB_FILE_LIMIT')
                        require(before is not None or file is not None, 'MOD_GITHUB_FILE_NOT_FOUND')
                        data.update(parent_sha=parent, before_sha256=before and before['sha256'],
                                    after_sha256=file and file['sha256'],
                                    diff=file_diff(self.path, before and before['text'], file and file['text']))
        display = json.dumps(data, ensure_ascii=False)
        require(len(display.encode()) <= 16000 and not protected(display)
                and all(not protected(value) for value in (data.get('text', ''), data.get('diff', ''))),
                'MOD_GITHUB_PROTECTED_OR_OVERSIZED')
        self.check()
        return data
