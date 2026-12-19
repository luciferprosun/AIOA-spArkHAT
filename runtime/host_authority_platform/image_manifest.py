"""Verify the sealed image, loaded Python origins, and executable mappings."""

import hashlib
import os
from pathlib import Path, PurePath
import re
import stat
import sys

from .launch_contract import ETC, IMAGE, LIBCRYPTO, POLICY_FILES, POLICY_RULE_DIRS, PYTHON, nonzero_hash
from .wire import digest, fields, require


_PATH = re.compile(r'[A-Za-z0-9_./-]{1,512}')
_SYSTEM = (Path('/usr/lib/python3.12'), Path('/usr/lib/x86_64-linux-gnu'))
_SCRIPTS = ('direct-chat-supervisor.py', 'direct-chat-role.py', 'direct-chat-auth-verifier.py')

# The native CPython 3.12 import of the Core registry loads this one
# cryptography 50.0.2 extension from the locked Linux x86_64 distribution.
# Check its identity independently of the manifest, including on the second read.
_CRYPTO_PATH = 'cryptography/hazmat/bindings/_rust.abi3.so'
_CRYPTO_SIZE = 14_434_376
_CRYPTO_SHA256 = '1e5d23fa66915204b9b67202a46993844d81cda56f6ad52cead2def37617ee29'


def _entry_size_allowed(relative, size):
    return size == _CRYPTO_SIZE if relative == _CRYPTO_PATH else size <= 8_388_608


def _entry_digest(relative, measured):
    require(relative != _CRYPTO_PATH or measured == _CRYPTO_SHA256, 'HOST_CRYPTO_IMAGE_CHANGED')
    return measured


def image_files(root):
    """Enumerate regular image bytes, denying overlays, symlinks and special files."""
    inventory = {}
    directories = set()
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=_raise):
        require(len(inventory) + len(names) <= 8192, 'HOST_IMAGE_TOO_LARGE')
        for name in (*dirs, *names):
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if name in names:
                require(_PATH.fullmatch(relative) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and _entry_size_allowed(relative, info.st_size), 'HOST_IMAGE_ENTRY_DENIED')
                with path.open('rb') as stream:
                    inventory[relative] = _entry_digest(relative, hashlib.file_digest(stream, 'sha256').hexdigest())
            else:
                require(_PATH.fullmatch(relative) and stat.S_ISDIR(info.st_mode), 'HOST_IMAGE_ENTRY_DENIED')
                directories.add(PurePath(relative))
    require(directories == {parent for name in inventory for parent in PurePath(name).parents if str(parent) != '.'},
            'HOST_IMAGE_DIRECTORY_OVERLAY')
    return inventory


def _raise(error):
    raise error


def verify_image_inventory(enrollment):
    from .supervisor import _root_bytes, _root_json

    source = _root_json(ETC / 'source-files.json')
    require(all(entry in source for entry in _SCRIPTS)
            and source[_SCRIPTS[0]] == enrollment['supervisor_sha256']
            and source == image_files(IMAGE), 'HOST_SOURCE_INVENTORY_CHANGED')
    # Check ancestry and secure ownership of each selected byte sequence.
    for relative, expected in source.items():
        limit = _CRYPTO_SIZE if relative == _CRYPTO_PATH else 8_388_608
        data = _root_bytes(IMAGE / relative, limit, allow_empty=True)
        require(nonzero_hash(expected) and _entry_size_allowed(relative, len(data))
                and _entry_digest(relative, hashlib.sha256(data).hexdigest()) == expected,
                'HOST_SOURCE_FILE_CHANGED')


def python_inventory(enrollment, *, full=False):
    from .supervisor import _root_bytes, _root_json

    manifest = _root_json(ETC / 'loaded-files.json')
    require(digest(manifest) == enrollment['loaded_dependency_sha256'] and sys.flags.isolated
            and sys.flags.no_site and sys.flags.no_user_site and sys.flags.dont_write_bytecode,
            'HOST_LOADED_MANIFEST_CHANGED')
    origins = {getattr(getattr(module, '__spec__', None), 'origin', None) for module in tuple(sys.modules.values())}
    require(all(origin in (None, 'built-in', 'frozen') or origin in manifest for origin in origins),
            'HOST_LOADED_ORIGIN_UNAPPROVED')
    for path in manifest if full else origins - {None, 'built-in', 'frozen'}:
        selected = Path(path)
        require(_PATH.fullmatch(path) and str(selected) == path and '..' not in selected.parts
                and (selected.is_relative_to(_SYSTEM[0]) or selected.is_relative_to(IMAGE))
                and nonzero_hash(manifest[path])
                and hashlib.sha256(_root_bytes(selected, 64 * 1024 * 1024, allow_empty=True)).hexdigest()
                == manifest[path], 'HOST_LOADED_FILE_CHANGED')


class NativeInventory:
    """Compare /proc maps with the inspected library inodes on every observation."""

    def __init__(self, enrollment):
        from .supervisor import _root_bytes, _root_json, _stamp

        manifest = _root_json(ETC / 'native-files.json')
        require(digest(manifest) == enrollment['native_files_sha256']
                and manifest.get(str(PYTHON)) == enrollment['python_sha256']
                and manifest.get(str(LIBCRYPTO)) == enrollment['libcrypto_sha256'],
                'HOST_NATIVE_INVENTORY_CHANGED')
        self._files = {}
        for name, expected in manifest.items():
            path = Path(name)
            require(_PATH.fullmatch(name) and str(path) == name and '..' not in path.parts
                    and (path == PYTHON or any(path.is_relative_to(root) for root in (*_SYSTEM, IMAGE)))
                    and nonzero_hash(expected)
                    and hashlib.sha256(_root_bytes(path, 64 * 1024 * 1024)).hexdigest() == expected,
                    'HOST_NATIVE_FILE_CHANGED')
            self._files[name] = _stamp(path.lstat())

    def check(self, pid):
        from .supervisor import _stamp

        with open(f'/proc/{pid}/maps', 'rb') as stream:
            maps = stream.read(1024 * 1024 + 1)
        require(0 < len(maps) <= 1024 * 1024, 'HOST_NATIVE_MAP_UNAVAILABLE')
        seen = set()
        for raw in maps.decode('ascii').splitlines():
            row = raw.split(maxsplit=5)
            require(len(row) >= 5, 'HOST_NATIVE_MAP_UNAVAILABLE')
            name = row[-1] if len(row) == 6 else ''
            if name.startswith('/'):
                require(name in self._files, 'HOST_NATIVE_FILE_CHANGED')
                major, minor = (int(value, 16) for value in row[3].split(':'))
                expected = self._files[name]
                require((os.makedev(major, minor), int(row[4])) == expected[:2], 'HOST_NATIVE_INODE_CHANGED')
                seen.add(name)
            elif 'x' in row[1]:
                require(name in ('[vdso]', '[vsyscall]'), 'HOST_UNMEASURED_EXECUTABLE_MAPPING')
        require(str(PYTHON) in seen, 'HOST_PYTHON_MAPPING_CHANGED')
        for name in seen:
            require(_stamp(Path(name).lstat()) == self._files[name], 'HOST_NATIVE_FILE_CHANGED')


def policy_inventory(enrollment):
    from .supervisor import _root_bytes, _root_directory, _root_json, _stamp

    manifest = _root_json(ETC / 'policy-files.json')
    require(digest(manifest) == enrollment['policy_sha256']
            and set(POLICY_FILES).issubset(manifest) and len(manifest) <= 128
            and manifest['/usr/bin/pkcheck'] == enrollment['pkcheck_sha256'], 'HOST_POLICY_MANIFEST_CHANGED')
    stamps = {}
    for name, expected in manifest.items():
        path = Path(name)
        require(path.is_absolute() and str(path) == name and '..' not in path.parts and _PATH.fullmatch(name)
                and nonzero_hash(expected)
                and hashlib.sha256(_root_bytes(path, 64 * 1024 * 1024)).hexdigest() == expected,
                'HOST_POLICY_FILE_CHANGED')
        stamps[path] = _stamp(path.lstat())
    for location in POLICY_RULE_DIRS:
        directory = Path(location)
        fd = _root_directory(directory)
        try:
            stamp = _stamp(os.fstat(fd))
            found = {str(directory / name) for name in os.listdir(fd) if name.endswith('.rules')}
            entries = {name for name in manifest if Path(name).parent == directory and name.endswith('.rules')}
            require(found == entries and stamp == _stamp(os.fstat(fd)) == _stamp(directory.lstat()),
                    'HOST_EFFECTIVE_RULE_SET_CHANGED')
            stamps[directory] = stamp
        finally:
            os.close(fd)
    return stamps
