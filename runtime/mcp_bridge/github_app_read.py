"""Read-only GitHub App provider on the existing protected credential boundary."""
import base64
from datetime import datetime, timezone
import re
import time
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from providers.exact import ExactCallError
from runtime.mcp_bridge.github_collaboration import _positive, _validate_repository
from runtime.mcp_bridge.github_remote import API_VERSION, GitHubAppCredentialSource, _bounded_send, _https_once
from runtime.mcp_bridge.native_read import _verified_text_blob
from runtime.mission.git_publish import REPOSITORY
from runtime.mission.git_recipe import canonical, require, sha256
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, strict_json


READ_PERMISSIONS = {'contents': 'read', 'metadata': 'read'}


def read_public_text_blob(blob_sha, *, check, cancel, deadline, request_budget=None, fixture_transport=None):
    """Verify one anonymous blob already selected by the host from its base tree."""
    require(type(blob_sha) is str and re.fullmatch('[a-f0-9]{40}', blob_sha), 'GITHUB_CONTEXT_BLOB_INVALID')

    def get(suffix):
        check()
        cancel.check(deadline)
        status, raw = _bounded_send(request_budget, fixture_transport, 'GET', '/repos/' + REPOSITORY + suffix,
                                    None, None, cancel, min(8, deadline - time.monotonic()))
        check()
        cancel.check(deadline)
        require(status == 200, 'GITHUB_CONTEXT_BLOB_INVALID')
        return strict_json(raw, limit=RESPONSE_LIMIT)

    return _verified_text_blob(get, blob_sha, minimum=0, maximum=8192)


class GitHubAppReadProvider:
    def __init__(self, root, *, mode, transport=None, clock=time.time):
        self._app = GitHubAppCredentialSource(root, mode=mode, transport=transport, clock=clock)
        self.mode = mode
        self.clock = clock
        self._fixture_transport = transport

    def configured(self):
        if self.mode == 'DISABLED':
            return False
        try:
            self._app.configuration()
        except ValueError:
            return False
        return True

    @staticmethod
    def _jwt(config, key, now):
        def encode(body):
            return base64.urlsafe_b64encode(body).rstrip(b'=')

        data = b'.'.join((encode(canonical({'alg': 'RS256', 'typ': 'JWT'})),
                         encode(canonical({'iss': config['client_id'], 'iat': now - 60, 'exp': now + 120}))))
        return (data + b'.' + encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256()))).decode()

    def read_repository(self, *, installation_id, repository_id, repository, branch, expected_identity,
                        cancel, deadline, evidence, project, expected_app_id=None, check=None):
        """Verify one installation and repository, then lend a bounded GET port to the reader."""
        require(self.mode != 'DISABLED', 'GITHUB_CREDENTIAL_DISABLED')
        _validate_repository(repository_id, repository)
        config, key = self._app.configuration()
        require(_positive(installation_id) and config['installation_id'] == installation_id,
                'GITHUB_INSTALLATION_BINDING')
        owner = repository.split('/')[0]
        installation_path = f'/app/installations/{installation_id}'
        send = self._fixture_transport if self.mode == 'OFFLINE_FIXTURE' else _https_once
        evidence.update(mode=self.mode, api_origin='https://api.github.com', api_version=API_VERSION,
                        http_statuses={})

        def call(stage, method, path, payload, bearer, status, timeout=8):
            cancel.check(deadline)
            if check is not None:
                check()
            code, raw = send(method, path, payload, bearer, cancel, min(8, timeout, deadline - time.monotonic()))
            if check is not None:
                check()
            evidence['http_statuses'].setdefault(stage, []).append(code)
            cancel.check(deadline)
            if code != status:
                if stage == 'repository_installation' and code == 404:
                    raise ExactCallError('GITHUB_APP_REPOSITORY_NOT_VISIBLE')
                if stage == 'token' and code == 422:
                    raise ExactCallError('GITHUB_APP_SCOPED_TOKEN_REJECTED')
                reason = 'GITHUB_APP_ACCESS_LOST' if code in (401, 403, 404, 422) else 'GITHUB_APP_UPSTREAM_UNAVAILABLE'
                raise ExactCallError(reason)
            return raw

        def get(stage, path, bearer):
            return strict_json(call(stage, 'GET', path, None, bearer, 200), limit=RESPONSE_LIMIT)

        now = int(self.clock())
        cancel.check(deadline)
        jwt = self._jwt(config, key, now)
        installation = get('installation', installation_path, jwt)
        account = installation.get('account')
        granted = installation.get('permissions')
        require(_positive(installation.get('id')) and installation['id'] == installation_id
                and _positive(installation.get('app_id'))
                and (expected_app_id is None or installation['app_id'] == expected_app_id) and type(account) is dict
                and _positive(account.get('id')) and account.get('login') == owner
                and _positive(installation.get('target_id')) and installation['target_id'] == account['id']
                and installation.get('target_type') in ('User', 'Organization')
                and 'suspended_at' in installation and installation['suspended_at'] is None
                and installation.get('repository_selection') == 'selected'
                and type(granted) is dict and granted.get('contents') in ('read', 'write')
                and granted.get('metadata') == 'read', 'GITHUB_INSTALLATION_BINDING')
        identity = {'installation_id': installation_id, 'app_id': installation['app_id'],
                    'account_id': account['id'], 'account': owner,
                    'repository_id': repository_id, 'repository': repository}
        require(expected_identity is None or all(expected_identity.get(key) == value
                                                 for key, value in identity.items()),
                'GITHUB_INSTALLATION_BINDING')
        # An installation on an account does not imply access to this repository.
        # Check membership before requesting a repository-scoped token.
        selected = get('repository_installation', f'/repos/{repository}/installation', jwt)
        require(type(selected) is dict and all(
                    selected.get(k) == installation[k]
                    for k in ('id', 'app_id', 'target_id', 'target_type', 'repository_selection'))
                and selected.get('suspended_at', True) is None
                and type(selected.get('account')) is dict
                and selected['account'].get('id') == identity['account_id']
                and selected['account'].get('login') == owner
                and selected.get('permissions') == granted, 'GITHUB_INSTALLATION_BINDING')
        evidence['repository_installation_verified'] = True
        value = strict_json(call('token', 'POST', installation_path + '/access_tokens',
                                 {'repository_ids': [repository_id], 'permissions': READ_PERMISSIONS}, jwt, 201),
                            limit=RESPONSE_LIMIT)
        token, expiry = self._credential_fields(value, repository_id, repository, now)
        require(self.clock() < expiry, 'GITHUB_CREDENTIAL_EXPIRED')
        result = get('token_scope', '/installation/repositories?per_page=100&page=1', token)
        require(type(result.get('total_count')) is int and result['total_count'] == 1,
                'GITHUB_CREDENTIAL_SCOPE_DENIED')
        listed = self._repository_row(result, repository_id, repository)
        listed_owner = listed.get('owner')
        require(type(listed.get('private')) is bool
                and type(listed_owner) is dict and _positive(listed_owner.get('id'))
                and listed_owner['id'] == account['id'] and listed_owner.get('login') == owner,
                'GITHUB_CREDENTIAL_SCOPE_DENIED')
        identity['visibility'] = 'private' if listed['private'] else 'public'
        require(expected_identity is None or identity == expected_identity, 'GITHUB_INSTALLATION_BINDING')
        allowed_branch = '/branches/' + quote(branch, safe='')
        prefix = '/repos/' + repository
        evidence.update(identity=identity, permissions=dict(READ_PERMISSIONS), token_expires_at=int(expiry),
                        credential_disclosed=False)
        evidence['scope_readback_sha256'] = sha256(canonical({
            'identity': identity, 'permissions': READ_PERMISSIONS, 'expires_at': int(expiry)}))
        requests = 0

        def live_token():
            cancel.check(deadline)
            require(self.clock() < expiry, 'GITHUB_CREDENTIAL_EXPIRED')

        def transport(method, path, payload, bearer, read_cancel, timeout):
            nonlocal requests
            suffix = path.removeprefix(prefix)
            require(method == 'GET' and path.startswith(prefix) and payload is bearer is None
                    and read_cancel is cancel and requests < 15
                    and (suffix in ('', allowed_branch)
                         or re.fullmatch(r'/git/(?:commits|trees|blobs)/[a-f0-9]{40}', suffix)),
                    'GITHUB_READ_TRANSPORT_DENIED')
            live_token()
            requests += 1
            raw = call('repository_read', 'GET', path, None, token, 200, timeout)
            live_token()
            return 200, raw

        live_token()
        result = project(transport, lambda text: any(secret in text for secret in (token, jwt, config['client_id'])))
        live_token()
        return result

    @staticmethod
    def _repository_row(value, repository_id, repository):
        rows = value.get('repositories')
        require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict
                and _positive(rows[0].get('id')) and rows[0]['id'] == repository_id
                and rows[0].get('full_name') == repository, 'GITHUB_CREDENTIAL_SCOPE_DENIED')
        return rows[0]

    def _credential_fields(self, value, repository_id, repository, now):
        self._repository_row(value, repository_id, repository)
        token = value.get('token')
        require(value.get('permissions') == READ_PERMISSIONS and value.get('repository_selection') == 'selected'
                and type(token) is str and re.fullmatch(r'[A-Za-z0-9_.-]{16,8192}', token),
                'GITHUB_CREDENTIAL_SCOPE_DENIED')
        try:
            expiry = datetime.strptime(value['expires_at'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            raise ValueError('GITHUB_CREDENTIAL_SCOPE_DENIED') from None
        # GitHub starts the token's lifetime when it handles the request.
        require(60 < expiry.timestamp() - int(self.clock()) <= 3600, 'GITHUB_CREDENTIAL_SCOPE_DENIED')
        return token, min(expiry.timestamp(), now + 3600)
