"""Object IDs for SHA-1 Git repositories and the GitHub Git Data API."""

import hashlib


def git_object(kind, data):
    """Compute a Git object ID. Callers bind reviewed bytes separately with SHA-256."""
    header = kind.encode('ascii') + b' ' + str(len(data)).encode('ascii') + b'\0'
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()
