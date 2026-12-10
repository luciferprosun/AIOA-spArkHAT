"""Descriptor-based access to owner paths without following symlinks."""
import os
from contextlib import contextmanager
from pathlib import Path

_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def absolute_path(path: str | Path) -> Path:
    path = Path(path)
    if ".." in path.parts or path.anchor == "//":
        raise ValueError("UNSAFE_OWNER_PATH")
    return path.absolute()


@contextmanager
def open_directory(path: Path):
    fd = os.open(path.anchor, _DIRECTORY)
    try:
        for component in path.parts[1:]:
            child = os.open(component, _DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def read_file(path: Path):
    with open_directory(path.parent) as parent:
        fd = os.open(path.name, _READ, dir_fd=parent)
        with os.fdopen(fd, "rb", buffering=0) as stream:
            yield stream, parent


def stamp(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)
