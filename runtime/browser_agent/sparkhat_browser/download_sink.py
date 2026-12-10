"""Bounded retention of untrusted artifacts from an explicitly enrolled source."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import stat
import threading
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Callable

from ._private_fs import absolute_path, open_directory, read_file, stamp

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
MAX_FILES = 16
_READ_SIZE = 64 * 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}")
_MIME = {
    ".pdf": "application/pdf", ".txt": "text/plain", ".csv": "text/csv",
    ".json": "application/json", ".html": "text/html", ".htm": "text/html",
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
}
_HTML = re.compile(r"(?is)^(?:<!doctype\s+html\s*>|<(?:html|head|body)(?:\s|>))")
_NON_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class DownloadRejected(ValueError):
    """Bounded diagnostic suitable for the owner, with no URL or filename."""


@dataclass(frozen=True)
class DownloadReceipt:
    name: str
    sha256: str
    size: int
    mime: str


@dataclass(frozen=True)
class BrokerDownloadReceipt(DownloadReceipt):
    operation_id: str
    requested_url: str
    source_url: str
    redirects: tuple[str, ...]
    origin: str = "broker"


def _receipt_bytes(receipt):
    return json.dumps(asdict(receipt), sort_keys=True).encode("ascii") + b"\n"


def _reject_type(reason: str, detailed: bool) -> None:
    # Constant diagnostic categories only; no response bytes, URL or filename.
    raise DownloadRejected("DOWNLOAD_TYPE_" + reason if detailed else "DOWNLOAD_TYPE")


def _safe_suffix(name: str, *, detailed: bool = False) -> str:
    if (type(name) is not str or not _NAME.fullmatch(name) or ".." in name
            or name.split(".", 1)[0].upper() in {
                "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)),
                *(f"LPT{i}" for i in range(10)),
            }):
        raise DownloadRejected("DOWNLOAD_NAME")
    suffix = Path(name).suffix.lower()
    if suffix not in _MIME:
        _reject_type("EXTENSION", detailed)
    return suffix


def _valid_json_constant(_):
    raise ValueError("nonfinite JSON value")


def _verified_mime(data: bytes, suffix: str, *, detailed: bool = False) -> str:
    # Exclude ZIP trailers too, including a ZIP appended to a supported artifact.
    if b"PK\x05\x06" in data[-65557:] or data.startswith((b"MZ", b"#!")):
        _reject_type("FORBIDDEN_SIGNATURE", detailed)
    if suffix == ".pdf":
        valid = re.match(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]", data) and data.rstrip().endswith(b"%%EOF")
    elif suffix == ".png":
        valid = (data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR")
                 and data.endswith(b"\x00\x00\x00\x00IEND\xaeB\x60\x82"))
    elif suffix in (".jpg", ".jpeg"):
        valid = data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            _reject_type("ENCODING", detailed)
        stripped = text.lstrip()
        if not stripped:
            _reject_type("EMPTY", detailed)
        if _NON_TEXT.search(text):
            _reject_type("CONTROL_CHARACTERS", detailed)
        if stripped.startswith("#!"):
            _reject_type("FORBIDDEN_SIGNATURE", detailed)
        if suffix in (".html", ".htm"):
            valid = bool(_HTML.match(stripped))
        elif suffix == ".json":
            json.loads(text, parse_constant=_valid_json_constant)
            valid = True
        elif suffix == ".csv":
            rows = csv.reader(io.StringIO(text, newline=""), strict=True)
            width = len(next(rows, ()))
            valid = width > 1 and all(len(row) == width for row in rows)
        else:
            valid = not stripped.startswith("<")
    if not valid:
        _reject_type("CONTENT_SIGNATURE", detailed)
    return _MIME[suffix]


def _anonymous_file(directory: int):
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory)
    return os.fdopen(fd, "w+b")


def _publish(source: BinaryIO, directory: int, name: str) -> None:
    # dst_dir_fd selects linkat, which follows the procfs reference to this open inode.
    os.link(f"/proc/self/fd/{source.fileno()}", name, dst_dir_fd=directory, follow_symlinks=True)


def _same_inode(source: BinaryIO, directory: int, name: str) -> bool:
    info = os.fstat(source.fileno())
    try:
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino)


def _unpublish(source: BinaryIO, directory: int, name: str) -> None:
    if _same_inode(source, directory, name):
        os.unlink(name, dir_fd=directory)


class DownloadSink:
    """One owner enrollment with a fixed destination and per-file/session bounds.

    The destination must already be owned by this UID and mode 0700. This
    object accepts bytes; it grants no browser, network or filesystem authority.
    """

    def __init__(self, destination: str | Path, *, max_bytes: int = DEFAULT_MAX_BYTES):
        if type(max_bytes) is not int or not 1 <= max_bytes <= DEFAULT_MAX_BYTES:
            raise ValueError("DOWNLOAD_LIMIT")
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._retained = 0
        self._diagnostics: deque[str] = deque(maxlen=32)
        try:
            self._destination = absolute_path(destination)
            with open_directory(self._destination) as directory:
                self._identity = self._private_identity(directory)
        except (OSError, ValueError):
            raise DownloadRejected("DOWNLOAD_DESTINATION") from None

    @staticmethod
    def _private_identity(directory: int) -> tuple[int, int]:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DownloadRejected("DOWNLOAD_DESTINATION")
        return info.st_dev, info.st_ino

    def _check_destination(self, directory: int) -> None:
        with open_directory(self._destination) as current:
            if (self._private_identity(directory) != self._identity
                    or self._private_identity(current) != self._identity):
                raise DownloadRejected("DOWNLOAD_DESTINATION")

    @property
    def diagnostics(self) -> tuple[str, ...]:
        return tuple(self._diagnostics.copy())

    def capture(self, name: str, stream: BinaryIO, *, allowed: Callable[[], bool] | None = None) -> DownloadReceipt:
        """Read a streaming source in bounded chunks (at most cap + one byte)."""
        return self._capture(name, stream, allowed=allowed)

    def capture_broker(self, name, stream, *, operation_id, requested_url, source_url,
                       redirects, content_type, protected, allowed):
        def verify(receipt, contents):
            if content_type not in (receipt.mime, "application/octet-stream"):
                _reject_type("HEADER_MISMATCH", True)
            text = contents.decode("utf-8", "replace")
            if protected(text, detect_common=receipt.mime.startswith("text/") or receipt.mime == "application/json"):
                raise DownloadRejected("DOWNLOAD_PROTECTED_VALUE")
            return BrokerDownloadReceipt(
                **asdict(receipt), operation_id=operation_id, requested_url=requested_url,
                source_url=source_url, redirects=redirects)

        return self._capture(name, stream, allowed=allowed, verify_receipt=verify)

    def preflight(self, name):
        _safe_suffix(name, detailed=True)
        try:
            with open_directory(self._destination) as directory:
                self._check_destination(directory)
                for entry in (name, f".{name}.receipt.json"):
                    try:
                        os.stat(entry, dir_fd=directory, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    raise DownloadRejected("DOWNLOAD_EXISTS")
        except OSError:
            raise DownloadRejected("DOWNLOAD_DESTINATION") from None

    def read_broker(self, expected: BrokerDownloadReceipt) -> bytes:
        """Reopen and verify both entries against the session's exact receipt."""
        name = expected.name
        suffix = _safe_suffix(name)
        record_name = f".{name}.receipt.json"
        encoded = _receipt_bytes(expected)
        try:
            with (read_file(self._destination / record_name) as (record, directory),
                  read_file(self._destination / name) as (source, source_directory)):
                self._check_destination(directory)
                self._check_destination(source_directory)
                snapshots = []
                for handle, length in ((record, len(encoded)), (source, expected.size)):
                    info = os.fstat(handle.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                            or info.st_size != length):
                        raise DownloadRejected("DOWNLOAD_RECEIPT_UNAVAILABLE")
                    snapshots.append(stamp(info))
                contents = source.read(self._max_bytes + 1)
                if (len(contents) != expected.size or expected.size > self._max_bytes
                        or hashlib.sha256(contents).hexdigest() != expected.sha256
                        or _verified_mime(contents, suffix) != expected.mime):
                    raise DownloadRejected("DOWNLOAD_RECEIPT_UNAVAILABLE")
                self._check_receipt(record, snapshots[0], directory, record_name, encoded)
                self._check_destination(directory)
                if (not _same_inode(source, directory, name)
                        or stamp(os.fstat(source.fileno())) != snapshots[1]):
                    raise DownloadRejected("DOWNLOAD_RECEIPT_UNAVAILABLE")
                return contents
        except (OSError, ValueError, RecursionError, csv.Error):
            raise DownloadRejected("DOWNLOAD_RECEIPT_UNAVAILABLE") from None

    def quarantine_broker(self, expected: BrokerDownloadReceipt):
        """Remove an unavailable or abandoned pair from its dedicated broker scope."""
        self._quarantine_broker_name(expected.name)

    def _quarantine_broker_name(self, name):
        _safe_suffix(name)
        try:
            with open_directory(self._destination) as directory:
                self._check_destination(directory)
                quarantine = f".quarantine-{uuid.uuid4().hex}"
                os.mkdir(quarantine, 0o700, dir_fd=directory)
                with open_directory(self._destination / quarantine) as isolated:
                    for entry in (name, f".{name}.receipt.json"):
                        try:
                            os.rename(entry, entry, src_dir_fd=directory, dst_dir_fd=isolated)
                        except FileNotFoundError:
                            continue
                    os.fsync(isolated)
                os.fsync(directory)
        except OSError:
            raise DownloadRejected("DOWNLOAD_QUARANTINE_UNAVAILABLE") from None

    def reconcile_broker(self):
        """Check an abandoned private broker directory, without restoring session grants."""
        with self._lock, open_directory(self._destination) as directory:
            self._check_destination(directory)
            names = {}
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = entry.name
                    if name.startswith('.') and name.endswith('.receipt.json'):
                        name = name[1:-len('.receipt.json')]
                    try:
                        _safe_suffix(name)
                    except DownloadRejected:
                        continue
                    info = entry.stat(follow_symlinks=False)
                    regular = (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                               and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
                    names[name] = names.get(name, True) and regular
                    if len(names) > MAX_FILES * 2:
                        raise DownloadRejected("DOWNLOAD_RECOVERY_SCOPE")
            result = {"verified": 0, "quarantined": 0, "held": 0}
            for name, regular in names.items():
                if not regular:
                    result["held"] += 1
                    continue
                try:
                    with read_file(self._destination / f".{name}.receipt.json") as (stream, parent):
                        self._check_destination(parent)
                        raw = stream.read(8193)
                    if len(raw) > 8192:
                        raise ValueError
                    data = json.loads(raw)
                    data["redirects"] = tuple(data["redirects"])
                    receipt = BrokerDownloadReceipt(**data)
                    if (receipt.name != name or receipt.origin != "broker"
                            or type(receipt.size) is not int or not 1 <= receipt.size <= self._max_bytes
                            or _receipt_bytes(receipt) != raw):
                        raise ValueError
                    self.read_broker(receipt)
                except (OSError, ValueError, TypeError, KeyError, RecursionError):
                    self._quarantine_broker_name(name)
                    result["quarantined"] += 1
                else:
                    result["verified"] += 1
            return result

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    def _capture(self, name, stream, *, verify_source=None, allowed=None, verify_receipt=None) -> DownloadReceipt:
        detailed = verify_receipt is not None
        suffix = _safe_suffix(name, detailed=detailed)
        if not self._lock.acquire(blocking=False):
            raise DownloadRejected("DOWNLOAD_BUSY")
        try:
            if self._retained >= MAX_FILES:
                raise DownloadRejected("DOWNLOAD_QUOTA")
            with open_directory(self._destination) as directory:
                self._check_destination(directory)
                with _anonymous_file(directory) as staged:
                    digest = hashlib.sha256()
                    size = 0
                    while True:
                        chunk = stream.read(min(_READ_SIZE, self._max_bytes + 1 - size))
                        if not isinstance(chunk, bytes):
                            raise DownloadRejected("DOWNLOAD_SOURCE")
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > self._max_bytes:
                            raise DownloadRejected("DOWNLOAD_SIZE")
                        digest.update(chunk)
                        staged.write(chunk)
                    if verify_source:
                        verify_source(size)
                    staged.seek(0)
                    contents = staged.read(self._max_bytes)
                    if len(contents) != size or hashlib.sha256(contents).digest() != digest.digest():
                        raise DownloadRejected("DOWNLOAD_STAGE_CHANGED")
                    mime = _verified_mime(contents, suffix, detailed=detailed)
                    receipt = DownloadReceipt(name, digest.hexdigest(), size, mime)
                    if verify_receipt is not None:
                        receipt = verify_receipt(receipt, contents)
                    self._retain(directory, staged, receipt, allowed)
                    self._retained += 1
                    return receipt
        except DownloadRejected:
            raise
        except FileExistsError:
            raise DownloadRejected("DOWNLOAD_EXISTS") from None
        except (ValueError, RecursionError, csv.Error):
            raise DownloadRejected("DOWNLOAD_TYPE_STRUCTURE" if detailed else "DOWNLOAD_TYPE") from None
        except OSError:
            raise DownloadRejected("DOWNLOAD_IO") from None
        finally:
            self._lock.release()

    def _retain(self, directory: int, staged: BinaryIO, receipt: DownloadReceipt, allowed) -> None:
        name = receipt.name
        receipt_name = f".{name}.receipt.json"
        receipt_bytes = _receipt_bytes(receipt)
        with _anonymous_file(directory) as record:
            record.write(receipt_bytes)
            for item in (staged, record):
                os.fchmod(item.fileno(), 0o600)
                item.flush()
                os.fsync(item.fileno())
            self._check_destination(directory)
            if allowed is not None and not allowed():
                raise DownloadRejected("DOWNLOAD_SCOPE")
            _publish(record, directory, receipt_name)
            try:
                record_stamp = stamp(os.fstat(record.fileno()))
                os.fsync(directory)
                self._check_receipt(record, record_stamp, directory, receipt_name, receipt_bytes)
                _publish(staged, directory, name)
                self._check_destination(directory)
                self._check_receipt(record, record_stamp, directory, receipt_name, receipt_bytes)
                os.fsync(directory)
                if allowed is not None and not allowed():
                    raise DownloadRejected("DOWNLOAD_SCOPE")
            except BaseException:
                # A failed rollback of the data must never remove its receipt.
                _unpublish(staged, directory, name)
                _unpublish(record, directory, receipt_name)
                os.fsync(directory)
                raise

    @staticmethod
    def _check_receipt(record, record_stamp, directory, name, expected):
        record.seek(0)
        if (record.read(len(expected) + 1) != expected or not _same_inode(record, directory, name)
                or stamp(os.fstat(record.fileno())) != record_stamp):
            raise DownloadRejected("DOWNLOAD_RECEIPT_CHANGED")

    def _capture_file(self, name: str, path: str | Path, allowed) -> DownloadReceipt:
        path = absolute_path(path)
        with read_file(path) as (source, parent):
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1:
                raise DownloadRejected("DOWNLOAD_SOURCE")
            if before.st_size > self._max_bytes:
                raise DownloadRejected("DOWNLOAD_SIZE")

            def verify(size):
                named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if (size != before.st_size or stamp(before) != stamp(os.fstat(source.fileno()))
                        or stamp(before) != stamp(named)):
                    raise DownloadRejected("DOWNLOAD_SOURCE_CHANGED")

            return self._capture(name, source, verify_source=verify, allowed=allowed)

    def handle(self, download, *, allowed: Callable[[], bool]) -> None:
        """Playwright event handler. Its staging is already downstream of the wire."""
        try:
            if not allowed():
                raise DownloadRejected("DOWNLOAD_SCOPE")
            name = download.suggested_filename
            _safe_suffix(name)
            if self._retained >= MAX_FILES:
                raise DownloadRejected("DOWNLOAD_QUOTA")
            self._capture_file(name, download.path(), allowed)
        except Exception as exc:
            self._diagnostics.append(str(exc) if isinstance(exc, DownloadRejected) else "DOWNLOAD_SOURCE")
            try:
                download.cancel()
            except Exception:
                self._diagnostics.append("DOWNLOAD_CANCEL_FAILED")
        finally:
            try:
                download.delete()
            except Exception:
                self._diagnostics.append("DOWNLOAD_DELETE_FAILED")
