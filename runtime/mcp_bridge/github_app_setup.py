"""Discover and verify the owner installation before provisioning its PEM."""

import argparse
import os
from pathlib import Path
import re
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from runtime.mcp_bridge.github_app_read import GitHubAppReadProvider
from runtime.mcp_bridge.github_remote import PERMISSIONS, _https_once
from runtime.mcp_bridge.native_read import REPOSITORY, REPOSITORY_ID
from runtime.mission.git_recipe import canonical, require
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, strict_json
from runtime.providers.exact import CancellationToken

APP_ID = 6090013


def discover_installation(key, *, transport=_https_once):
    owner = REPOSITORY.split('/')[0]
    jwt = GitHubAppReadProvider._jwt({'client_id': str(APP_ID)}, key, int(time.time()))
    cancel = CancellationToken()
    status, raw = transport('GET', f'/repos/{REPOSITORY}/installation', None, jwt, cancel, 15)
    require(status == 200, f'GITHUB_INSTALLATION_LOOKUP_HTTP_{status}')
    installation = strict_json(raw, limit=RESPONSE_LIMIT)
    installation_id = installation.get('id')
    account = installation.get('account')
    permissions = installation.get('permissions')
    require(type(installation_id) is int and 0 < installation_id <= 2**53
            and installation.get('app_id') == APP_ID
            and isinstance(account, dict) and account.get('login') == owner
            and 'suspended_at' in installation and installation['suspended_at'] is None
            and installation.get('repository_selection') == 'selected'
            and isinstance(permissions, dict) and permissions.get('metadata') == 'read'
            and all(permissions.get(name) == level for name, level in PERMISSIONS.items()),
            'GITHUB_INSTALLATION_SCOPE_DENIED')
    status, raw = transport('POST', f'/app/installations/{installation_id}/access_tokens',
                            {'repository_ids': [REPOSITORY_ID], 'permissions': PERMISSIONS}, jwt, cancel, 15)
    require(status == 201, f'GITHUB_INSTALLATION_TOKEN_HTTP_{status}')
    credential = strict_json(raw, limit=RESPONSE_LIMIT)
    GitHubAppReadProvider._repository_row(credential, REPOSITORY_ID, REPOSITORY)
    bearer = credential.get('token')
    require(credential.get('repository_selection') == 'selected'
            and credential.get('permissions') == {**PERMISSIONS, 'metadata': 'read'}
            and isinstance(bearer, str) and re.fullmatch(r'[A-Za-z0-9_.-]{16,8192}', bearer),
            'GITHUB_INSTALLATION_TOKEN_SCOPE_DENIED')
    status, raw = transport('GET', '/installation/repositories?per_page=100&page=1', None, bearer, cancel, 15)
    require(status == 200, f'GITHUB_INSTALLATION_SCOPE_HTTP_{status}')
    visible = strict_json(raw, limit=RESPONSE_LIMIT)
    require(type(visible.get('total_count')) is int and visible['total_count'] == 1,
            'GITHUB_INSTALLATION_TOKEN_SCOPE_DENIED')
    GitHubAppReadProvider._repository_row(visible, REPOSITORY_ID, REPOSITORY)
    return {'schema': 'aioa.github-app.v1', 'client_id': str(APP_ID), 'installation_id': installation_id}


def write_private_once(target, data):
    if target.is_file() and not target.is_symlink():
        info = target.stat()
        require(info.st_mode & 0o777 == 0o600 and info.st_uid == os.getuid()
                and info.st_nlink == 1 and target.read_bytes() == data, 'GITHUB_DESTINATION_CONFLICT')
        return
    fd, name = tempfile.mkstemp(dir=target.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name, target, follow_symlinks=False)
    finally:
        os.unlink(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pem', type=Path, help='Local path to the GitHub App RSA PEM')
    args = parser.parse_args()
    try:
        with args.pem.open('rb') as stream:
            pem = stream.read(16385)
        require(0 < len(pem) <= 16384, 'GITHUB_PEM_INVALID')
        key = serialization.load_pem_private_key(pem, password=None)
        require(isinstance(key, rsa.RSAPrivateKey) and 2048 <= key.key_size <= 4096, 'GITHUB_PEM_INVALID')
    except Exception:
        parser.exit(1, 'GITHUB_PEM_INVALID\n')
    try:
        config = discover_installation(key)
        root = Path.home() / '.config/aioa-sparkhat/github'
        root.parent.mkdir(mode=0o700, exist_ok=True)
        root.mkdir(mode=0o700, exist_ok=True)
        info = root.lstat()
        require(root.resolve() == root and root.is_dir() and info.st_uid == os.getuid()
                and info.st_mode & 0o077 == 0, 'GITHUB_PRIVATE_DIRECTORY_REQUIRED')
        write_private_once(root / 'private-key.pem', pem)
        write_private_once(root / 'app.json', canonical(config))
    except Exception:
        parser.exit(1, 'GITHUB_INSTALLATION_SETUP_FAILED\n')
    print(f"Installation ID {config['installation_id']} verified for {REPOSITORY}")


if __name__ == '__main__':
    main()
