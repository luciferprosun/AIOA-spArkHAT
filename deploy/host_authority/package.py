"""Assemble or verify this source/data candidate on an offline work directory."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile


_NAME = re.compile(r'[A-Za-z0-9_./-]{1,512}')
_SHA = re.compile(r'[0-9a-f]{64}')
_FILES = 'package-files.json'
_ENTRY = ('direct-chat-supervisor.py', 'direct-chat-role.py', 'direct-chat-auth-verifier.py')
_PAYLOAD_TYPES = {'.py', '.json', '.sql', '.txt', '.md', '.yaml', '.csv', '.html', '.css', '.js', '.svg', '.ttf', '.cjs'}
_CANDIDATE_SCHEMA = 'aioa.direct-chat.host-package.v1'


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_name(name):
    path = PurePosixPath(name)
    if not _NAME.fullmatch(name) or path.is_absolute() or str(path) != name or '..' in path.parts or name == '.':
        raise ValueError('invalid package path')
    return path


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16_777_216:
        raise ValueError('invalid package file')
    return path.read_bytes()


def _put(root, name, raw):
    path = root / valid_name(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o644)


def source_inventory(source_sums):
    entries = {}
    for line in regular(source_sums).decode('utf-8').splitlines():
        expected, separator, name = line.partition('  ')
        if not separator or not _SHA.fullmatch(expected) or name in entries:
            raise ValueError('invalid source inventory')
        # The full source receipt includes inherited non-runtime documentation
        # names and PDFs that are outside the installed image allowlist.
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or str(path) != name:
            raise ValueError('invalid source inventory path')
        entries[name] = expected
    return entries


def _image_member(name):
    path = PurePosixPath(name)
    return (len(path.parts) > 1 and path.parts[0] in ('runtime', 'web') and path.suffix in _PAYLOAD_TYPES
            and _NAME.fullmatch(name) and all(not part.startswith('.') for part in path.parts)) or name == 'LICENSE'


def _root_inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        relative = valid_name(path.relative_to(root).as_posix()).as_posix()
        if path.is_symlink():
            raise ValueError('package symlinks are denied')
        if path.is_dir() or relative == _FILES:
            continue
        if stat.S_IMODE(path.stat().st_mode) != 0o644:
            raise ValueError('unexpected package mode')
        result[relative] = sha(regular(path))
    return result


def assemble(repo, source_sums, full_patch, index, root, source_head, source_tree):
    """Create a fresh review directory. Never pick up files outside the declared source."""
    if not all(re.fullmatch(r'[0-9a-f]{40}', value) for value in (source_head, source_tree)):
        raise ValueError('invalid source base')
    entries = source_inventory(source_sums)
    root.mkdir(mode=0o700)
    image = {}
    for name, expected in sorted(entries.items()):
        if not (_image_member(name) or name.startswith('deploy/host_authority/')
                or name == 'docs/security/DIRECT_CHAT_HOST_QUALIFICATION_PACKAGE.md'):
            continue
        raw = regular(repo / valid_name(name))
        if sha(raw) != expected:
            raise ValueError('source content changed')
        if _image_member(name):
            image[name] = expected
            _put(root, 'image/' + name, raw)
        else:
            _put(root, name, raw)
    for name in _ENTRY:
        raw = regular(root / 'deploy' / 'host_authority' / (name + '.in'))
        image[name] = sha(raw)
        _put(root, 'image/' + name, raw)
    _put(root, 'etc-material/source-files.json', canonical(image))
    _put(root, 'etc-material/source.patch', regular(full_patch))
    _put(root, 'etc-material/source.index', regular(index))
    _put(root, 'etc-material/source-snapshot.json', canonical({
        'source_head': source_head, 'source_tree': source_tree, 'source_sha256': sha(canonical(image)),
        'full_patch_sha256': sha(regular(full_patch)), 'index_sha256': sha(regular(index)),
    }))
    _put(root, 'source-receipt/SOURCE-FINAL-SHA256SUMS', regular(source_sums))
    manifest = {'schema': _CANDIDATE_SCHEMA, 'activation': 'HELD', 'entries': _root_inventory(root)}
    _put(root, _FILES, canonical(manifest))
    return verify(root)


def verify(root):
    raw = regular(root / _FILES)
    value = json.loads(raw)
    if (canonical(value) != raw or set(value) != {'schema', 'activation', 'entries'}
            or value['schema'] != _CANDIDATE_SCHEMA or value['activation'] != 'HELD'
            or value['entries'] != _root_inventory(root) or stat.S_IMODE((root / _FILES).stat().st_mode) != 0o644):
        raise ValueError('package inventory mismatch')
    inventory = {name.removeprefix('image/'): expected for name, expected in value['entries'].items()
                 if name.startswith('image/')}
    source = canonical(inventory)
    snapshot = regular(root / 'etc-material/source-snapshot.json')
    basis = json.loads(snapshot)
    if (not set(_ENTRY).issubset(inventory) or source != regular(root / 'etc-material/source-files.json')
            or canonical(basis) != snapshot or set(basis) != {'source_head', 'source_tree', 'source_sha256',
                                                             'full_patch_sha256', 'index_sha256'}
            or basis['source_sha256'] != sha(source)
            or basis['index_sha256'] != value['entries']['etc-material/source.index']
            or basis['full_patch_sha256'] != value['entries']['etc-material/source.patch']):
        raise ValueError('image source custody mismatch')
    return value


def dependency_inventory(observed_root, selected, kind):
    """Hash only an explicit public dependency list from a read-only observation tree."""
    result = {}
    for name in regular(selected).decode('ascii').splitlines():
        path = valid_name(name.removeprefix('/'))
        prefix = path.parts
        if kind == 'loaded':
            allowed = prefix[:3] == ('usr', 'lib', 'python3.12') or prefix[:3] == ('opt', 'aioa-direct-chat', 'image')
            allowed &= path.suffix in {'.py', '.pyc', '.so'}
        elif kind == 'native':
            allowed = (prefix[:3] in (('usr', 'lib', 'python3.12'), ('usr', 'lib', 'x86_64-linux-gnu'),
                                      ('opt', 'aioa-direct-chat', 'image')) or name == '/usr/bin/python3.12')
            allowed &= bool(re.search(r'(?:\.so(?:\.\d+)*|/python3\.12)$', name))
        elif kind == 'policy':
            allowed = (prefix[:3] in (('etc', 'polkit-1', 'rules.d'), ('usr', 'share', 'polkit-1'))
                       or prefix[:2] in (('etc', 'pam.d'), ('usr', 'libexec'))
                       or prefix[:3] == ('usr', 'lib', 'polkit-1')
                       or prefix[:4] == ('usr', 'lib', 'x86_64-linux-gnu', 'security')
                       or name in ('/usr/bin/pkcheck', '/usr/bin/env')
                       or prefix[:3] == ('opt', 'aioa-direct-chat', 'image') and path.suffix == '.py')
        else:
            raise ValueError('invalid dependency kind')
        if not allowed or not name.startswith('/') or name in result:
            raise ValueError('invalid public dependency path')
        file_path = observed_root / path
        if file_path.resolve(strict=True) != file_path or not stat.S_ISREG(file_path.lstat().st_mode):
            raise ValueError('dependency symlink or special file')
        result[name] = sha(regular(file_path))
    if not result:
        raise ValueError('empty dependency inventory')
    return canonical(result)


def archive(root, output):
    inventory = verify(root)['entries']
    with output.open('xb') as stream, gzip.GzipFile(filename='', mode='wb', fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for name in sorted((*inventory, _FILES)):
                raw = regular(root / name)
                item = tarfile.TarInfo(name)
                item.size = len(raw)
                item.mode = 0o644
                tar.addfile(item, io.BytesIO(raw))


def verify_archive(root, output):
    expected = sorted((*verify(root)['entries'], _FILES))
    with tarfile.open(output, mode='r:gz') as tar:
        for name in expected:
            item = tar.next()
            if (item is None or item.name != name or not item.isreg()
                    or (item.uid, item.gid, item.mtime, item.mode) != (0, 0, 0, 0o644)
                    or item.size > 16_777_216 or tar.extractfile(item).read() != regular(root / name)):
                raise ValueError('archive member mismatch')
        if tar.next() is not None:
            raise ValueError('extra archive member')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for action in ('assemble', 'verify', 'archive', 'verify-archive'):
        selected = commands.add_parser(action)
        selected.add_argument('package', type=Path)
        if action in ('archive', 'verify-archive'):
            selected.add_argument('archive', type=Path)
        if action == 'assemble':
            for flag in ('repo', 'source-sums', 'full-patch', 'index'):
                selected.add_argument('--' + flag, type=Path, required=True)
            selected.add_argument('--head', required=True)
            selected.add_argument('--tree', required=True)
    selected = commands.add_parser('dependencies')
    selected.add_argument('kind', choices=('loaded', 'native', 'policy'))
    selected.add_argument('observation_tree', type=Path)
    selected.add_argument('public_path_list', type=Path)
    selected.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.command == 'assemble':
        result = assemble(args.repo, args.source_sums, args.full_patch, args.index, args.package, args.head, args.tree)
        print(f'{len(result["entries"])} files verified for owner review')
    elif args.command == 'verify':
        print(f'{len(verify(args.package)["entries"])} files verified for owner review')
    elif args.command == 'archive':
        archive(args.package, args.archive)
    elif args.command == 'verify-archive':
        verify_archive(args.package, args.archive)
    else:
        raw = dependency_inventory(args.observation_tree.resolve(strict=True), args.public_path_list, args.kind)
        with args.output.open('xb') as stream:
            stream.write(raw)


if __name__ == '__main__':
    main()
