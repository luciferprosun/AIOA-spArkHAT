"""Initialize owner-private Modular LIVE directories using the existing credential."""
import hmac
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


def private_dir(path, *, create=False):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError


def read_operator(path):
    private_dir(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError
        data = stream.read(1025)
    matched = re.fullmatch(rb'AIOA_QUESTION_TOKEN=([0-9a-f]{64})\n?', data)
    if not matched:
        raise ValueError
    return matched[1]


def prepare(root, previous):
    if root == previous or root.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError
    credential = read_operator(previous / 'operator.env')
    private_dir(root, create=True)
    state, workspace = root / 'state', root / 'workspace'
    private_dir(state, create=True)
    private_dir(workspace, create=True)
    target = state / 'operator.env'
    try:
        existing = read_operator(target)
    except FileNotFoundError:
        # Publish the fully written file without replacing an existing credential.
        with tempfile.TemporaryDirectory(dir=state) as staging:
            staged = Path(staging) / 'operator.env'
            with staged.open('xb') as stream:
                stream.write(b'AIOA_QUESTION_TOKEN=' + credential + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.link(staged, target, follow_symlinks=False)
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    else:
        if not hmac.compare_digest(existing, credential):
            raise ValueError


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) != 3:
        raise SystemExit('Usage: prepare_state.py PRIVATE_ROOT EXISTING_DIRECT_CHAT_STATE')
    try:
        prepare(*(Path(value) for value in sys.argv[1:]))
    except (OSError, ValueError):
        raise SystemExit('Private state setup failed. Check path ownership, permissions and existing operator enrollment.') from None
    print('Owner-private state and workspace are ready.')
