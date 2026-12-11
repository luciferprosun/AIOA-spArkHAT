"""Owner-enrolled documents and explicit session recall for Modular Agent."""
import base64
import hashlib
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser.download_sink import DEFAULT_MAX_BYTES, DownloadRejected, DownloadSink
from runtime.browser_agent.sparkhat_browser.download_stream import DownloadWireBudget
from runtime.mission.project_worker import write_file
from runtime.secret_redaction import contains_sensitive_material
from runtime.tools.admission import PublicFileReads, ReadDenied
from runtime.tools.memory_hats import MemoryHatStore

UPLOAD_LIMIT = 16384
TEXT_LIMIT = 8192  # Existing immutable file-read adapter limit.
MAX_FILES = 12
HATS = re.compile(r'[a-z][a-z0-9_-]{0,47}')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_. -]{0,95}')
PRIVATE_NAME = re.compile(
    r'(?:^|[. _-])(?:env|credentials?|secrets?|passwords?|tokens?|id_rsa|id_ed25519)(?:$|[. _-])',
    re.IGNORECASE,
)
EXTENSIONS = {'.txt', '.md', '.markdown', '.json', '.csv', '.pdf'}
DOWNLOAD_EXTENSIONS = {'.txt', '.json', '.csv', '.pdf', '.html', '.htm', '.png', '.jpg', '.jpeg'}


def recover_abandoned_brokers(state):
    """Reconcile only old temp workspaces under the caller's exclusive state lock."""
    result = {'verified': 0, 'quarantined': 0, 'held': 0}
    for workspace in state.iterdir():
        if not re.fullmatch(r'documents-[a-z0-9_]{8}', workspace.name):
            continue
        try:
            info = workspace.lstat()
            if not (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and stat.S_IMODE(info.st_mode) == 0o700):
                result['held'] += 1
                continue
            broker = workspace / '.broker'
            try:
                broker.lstat()
            except FileNotFoundError:
                continue
            for key, count in DownloadSink(broker).reconcile_broker().items():
                result[key] += count
        except (OSError, DownloadRejected):
            result['held'] += 1
    return result


def safe_name(name, extensions=EXTENSIONS):
    return (type(name) is str and NAME.fullmatch(name) and '..' not in name
            and not PRIVATE_NAME.search(name) and Path(name).suffix.lower() in extensions)


def safe_text(value, maximum, protected):
    if type(value) is not str or not value.strip() or any(
        not char.isprintable() and char not in '\t\r\n\f' for char in value
    ):
        return False
    return (len(value.encode()) <= maximum and not contains_sensitive_material(value)
            and not any(secret and secret in value for secret in protected))


def pdf_text(raw, *, allow_excerpt=False):
    """Use the existing knowledge extractor's local Poppler parser, on stdin only."""
    parser = shutil.which('pdftotext')
    if not parser:
        raise ExactCallError('MOD_PDF_PARSER_UNAVAILABLE')
    if not raw.startswith(b'%PDF-'):
        raise ExactCallError('MOD_PDF_INVALID')
    with tempfile.TemporaryFile() as input_file:
        input_file.write(raw)
        input_file.seek(0)
        try:
            process = subprocess.Popen(
                [parser, '-enc', 'UTF-8', '-nopgbrk', '-', '-'],
                stdin=input_file, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={'LANG': 'C'}, close_fds=True,
            )
        except OSError:
            raise ExactCallError('MOD_PDF_PARSER_UNAVAILABLE') from None
        with process, selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            result = bytearray()
            deadline = time.monotonic() + 3
            try:
                while selector.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(process.stdout.fileno(), TEXT_LIMIT + 1 - len(result))
                    if not chunk:
                        if process.wait(timeout=max(0, deadline - time.monotonic())) or not result.strip():
                            raise ExactCallError('MOD_PDF_TEXT_UNAVAILABLE')
                        return bytes(result)
                    result.extend(chunk)
                    if len(result) > TEXT_LIMIT:
                        if allow_excerpt:
                            import codecs

                            text, _ = codecs.utf_8_decode(bytes(result[:TEXT_LIMIT]), 'strict', False)
                            return text.encode('utf-8')
                        raise ExactCallError('MOD_DOCUMENT_TEXT_LIMIT')
                    if time.monotonic() >= deadline:
                        break
                raise ExactCallError('MOD_PDF_TIMEOUT')
            except subprocess.TimeoutExpired:
                raise ExactCallError('MOD_PDF_TIMEOUT') from None
            finally:
                if process.poll() is None:
                    process.kill()


class AgentDocuments:
    """A private temporary directory and HAT selections for one owner session."""

    def __init__(self, state):
        self.directory = tempfile.TemporaryDirectory(prefix='documents-', dir=state)
        self.root = Path(self.directory.name)
        self.files = {}
        self.entries = {}
        self.hat = 'research'
        self.broker_sink = self.broker_budget = None
        self.downloads = {}

    def close(self):
        self.directory.cleanup()

    def view(self):
        view = {'files': list(self.files.values())}
        if self.downloads:
            view['downloads'] = [
                {'origin': receipt.origin, 'operation_id': receipt.operation_id, 'name': receipt.name,
                 'bytes': receipt.size, 'sha256': receipt.sha256, 'media_type': receipt.mime}
                for receipt in self.downloads.values()
            ]
        return view

    def download_ports(self):
        if self.broker_sink is None:
            destination = self.root / '.broker'
            try:
                destination.mkdir(mode=0o700, exist_ok=True)
                self.broker_sink = DownloadSink(destination)
                self.broker_budget = DownloadWireBudget(attempts=10, wire_bytes=DEFAULT_MAX_BYTES, seconds=60)
            except (OSError, DownloadRejected):
                raise ExactCallError('DOWNLOAD_DESTINATION') from None
        return self.broker_sink, self.broker_budget

    def verified_download(self, operation_id, protected):
        if type(operation_id) is not str or operation_id not in self.downloads:
            raise ExactCallError('DOWNLOAD_RECEIPT_UNAVAILABLE')
        receipt = self.downloads[operation_id]
        try:
            raw = self.broker_sink.read_broker(receipt)
        except DownloadRejected as error:
            self.abandon_download(receipt)
            raise ExactCallError(str(error)) from None
        if not safe_text(receipt.name, 96, protected):
            raise ExactCallError('DOWNLOAD_PROTECTED_VALUE')
        return receipt, raw

    def download_artifact(self, operation_id, protected):
        receipt, raw = self.verified_download(operation_id, protected)
        return {
            'origin': receipt.origin, 'operation_id': operation_id, 'name': receipt.name,
            'bytes': receipt.size, 'sha256': receipt.sha256, 'media_type': receipt.mime,
            'data': base64.b64encode(raw).decode('ascii'),
        }

    def abandon_download(self, receipt):
        self.downloads.pop(receipt.operation_id, None)
        try:
            self.broker_sink.quarantine_broker(receipt)
        except DownloadRejected:
            # The revoked receipt stays undiscoverable through the session API.
            pass

    def change_file(self, body, protected):
        if type(body) is not dict or not safe_name(body.get('name')):
            raise ExactCallError('MOD_DOCUMENT_NAME_DENIED')
        name = body['name']
        if not safe_text(name, 96, protected):
            raise ExactCallError('MOD_DOCUMENT_NAME_DENIED')
        if set(body) == {'name'}:
            if name not in self.files:
                raise ExactCallError('MOD_DOCUMENT_UNAVAILABLE')
            (self.root / name).unlink()
            del self.files[name]
            return self.view()
        if set(body) != {'name', 'data'} or type(body['data']) is not str:
            raise ExactCallError('MOD_DOCUMENT_INVALID')
        if name in self.files or len(self.files) >= MAX_FILES:
            raise ExactCallError('MOD_DOCUMENT_DUPLICATE_OR_LIMIT')
        try:
            raw = base64.b64decode(body['data'], validate=True)
        except (ValueError, TypeError):
            raise ExactCallError('MOD_DOCUMENT_INVALID') from None
        if not 0 < len(raw) <= UPLOAD_LIMIT:
            raise ExactCallError('MOD_DOCUMENT_UPLOAD_LIMIT')
        content = pdf_text(raw) if Path(name).suffix.lower() == '.pdf' else raw
        try:
            text = content.decode('utf-8')
        except UnicodeError:
            raise ExactCallError('MOD_DOCUMENT_UTF8_REQUIRED') from None
        if len(content) > TEXT_LIMIT:
            raise ExactCallError('MOD_DOCUMENT_TEXT_LIMIT')
        if not safe_text(text, TEXT_LIMIT, protected):
            raise ExactCallError('MOD_DOCUMENT_UNSAFE_TEXT')
        directory = os.open(self.root, os.O_DIRECTORY | os.O_NOFOLLOW)
        staging = '.upload-' + uuid.uuid4().hex
        try:
            try:
                write_file(directory, staging, content)
                os.link(staging, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                try:
                    os.unlink(staging, dir_fd=directory)
                except FileNotFoundError:
                    pass
        except OSError:
            raise ExactCallError('MOD_DOCUMENT_ENROLL_FAILED') from None
        finally:
            os.close(directory)
        self.files[name] = {
            'name': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'text_sha256': hashlib.sha256(content).hexdigest(),
        }
        return self.view()

    def read_scope(self, selected):
        if (type(selected) is not list or len(selected) > 3
                or any(not safe_name(name) or name not in self.files for name in selected)
                or len(set(selected)) != len(selected)):
            raise ExactCallError('MOD_DOCUMENT_SCOPE_DENIED')
        return PublicFileReads(self.root, {name: self.files[name]['text_sha256'] for name in selected})

    def memory_view(self, store: MemoryHatStore, enabled, allowed_hats):
        return {'enabled': enabled, 'hat': self.hat, 'hats': [
            name for name in sorted(allowed_hats) if HATS.fullmatch(name) and store.get_hat(name)],
            'entries': self._hat_entries(), 'durable': 'HELD'}

    def _hat_entries(self):
        return [entry for entry in self.entries.values() if entry['hat'] == self.hat]

    def change_memory(self, body, store, enabled, protected, allowed_hats):
        if type(body) is not dict:
            raise ExactCallError('MOD_MEMORY_INVALID')
        if set(body) == {'hat'}:
            hat = body['hat']
            if (type(hat) is not str or not HATS.fullmatch(hat) or hat not in allowed_hats
                    or store.get_hat(hat) is None):
                raise ExactCallError('MOD_MEMORY_HAT_UNAVAILABLE')
            self.hat = hat
        elif set(body) == {'forget'}:
            del self.entries[self._entry(body['forget'])['id']]
        elif set(body) == {'remember'}:
            if not enabled:
                raise ExactCallError('MOD_MEMORY_DISABLED')
            if len(self.entries) >= 16 or not safe_text(body['remember'], 512, protected):
                raise ExactCallError('MOD_MEMORY_ENTRY_DENIED')
            key = uuid.uuid4().hex
            self.entries[key] = {'id': key, 'hat': self.hat, 'text': body['remember'],
                                 'source': 'Owner-saved session entry'}
        else:
            raise ExactCallError('MOD_MEMORY_INVALID')
        return self.memory_view(store, enabled, allowed_hats)

    def _entry(self, key):
        entry = self.entries.get(key) if type(key) is str else None
        if entry is None or entry['hat'] != self.hat:
            raise ExactCallError('MOD_MEMORY_ENTRY_UNAVAILABLE')
        return entry

    def recall(self, key, enabled):
        if key is None:
            return None
        if not enabled:
            raise ExactCallError('MOD_MEMORY_DISABLED')
        return self._entry(key)


class DocumentTools:
    """Functions bound to the exact files selected for this provider turn."""

    SPECS = {
        'file_list': ('List filenames the owner selected for this turn.', {}),
        'file_read': ('Read numbered excerpts. Start at a 1-based line and optionally a 1-based column.', {
            'path': {'type': 'string'}, 'line': {'type': 'integer', 'minimum': 1},
            'column': {'type': 'integer', 'minimum': 1},
        }),
        'file_search': ('Find a case-sensitive literal within the selected files.', {
            'query': {'type': 'string', 'maxLength': 128},
        }),
    }
    DRAFT = ('Draft a new downloadable text or Markdown report for the owner to review.', {
        'path': {'type': 'string'}, 'content': {'type': 'string', 'maxLength': 4096},
    })

    def __init__(self, reads, allow_draft=False):
        self.reads = reads
        self.specs = dict(self.SPECS) if reads.files else {}
        if allow_draft:
            self.specs['draft_report'] = self.DRAFT
        self.artifact = None
        self.excerpts = []

    def definitions(self):
        return [
            {'type': 'function', 'function': {'name': name, 'description': description, 'parameters': {
                'type': 'object', 'properties': fields, 'required': [key for key in fields if key != 'column'],
                'additionalProperties': False,
            }}}
            for name, (description, fields) in self.specs.items()
        ]

    def dispatch(self, name, fields, protected):
        keys = set(fields)
        if name == 'file_read':
            keys.discard('column')
        expected = set(self.specs[name][1]) - {'column'}
        if keys != expected:
            raise ExactCallError('MOD_AGENT_ARGUMENTS_DENIED')
        if name == 'file_list':
            return {'files': list(self.reads.files)}
        if name == 'draft_report':
            path, content = fields['path'], fields['content']
            if (self.artifact is not None or not safe_name(path, {'.md', '.txt'}) or protected(path)
                    or not safe_text(content, 4096, ()) or protected(content)):
                raise ExactCallError('MOD_ARTIFACT_DRAFT_DENIED')
            encoded = content.encode()
            self.artifact = {'name': path, 'text': content, 'bytes': len(encoded),
                             'sha256': hashlib.sha256(encoded).hexdigest()}
            return {'draft_ready': path, 'bytes': len(encoded), 'sha256': self.artifact['sha256']}
        try:
            if name == 'file_read':
                line = fields['line']
                column = fields.get('column', 1)
                if type(line) is not int or line < 1 or type(column) is not int or column < 1:
                    raise ExactCallError('MOD_AGENT_ARGUMENTS_DENIED')
                path = fields['path']
                lines = self.reads.read(path).splitlines()
                if line > len(lines) or column > len(lines[line - 1]) + 1:
                    raise ExactCallError('MOD_DOCUMENT_LINE_UNAVAILABLE')
                hits, next_position = self._read_lines(path, lines, line, column)
                result = {'matches': hits, 'next': next_position}
            else:
                query = fields['query']
                if type(query) is not str or not query.isprintable() or not 0 < len(query.encode()) <= 128:
                    raise ExactCallError('MOD_AGENT_ARGUMENTS_DENIED')
                hits, truncated = self._search(query)
                result = {'matches': hits, 'truncated': truncated}
        except ReadDenied as error:
            raise ExactCallError(str(error)) from None
        if any(protected(hit['excerpt']) for hit in hits):
            raise ExactCallError('MOD_PROTECTED_VALUE')
        for hit in hits:
            hit['text_sha256'] = self.reads.files[hit['path']]
            if hit not in self.excerpts:
                self.excerpts.append(hit)
        return result

    @staticmethod
    def _read_lines(path, lines, line, column):
        hits = []
        budget = 2000
        for number, content in enumerate(lines[line - 1:], line):
            if budget < 4 or len(hits) == 12:
                return hits, {'line': number, 'column': column}
            remainder = content[column - 1:]
            excerpt = remainder.encode()[:budget].decode('utf-8', errors='ignore')
            hits.append({'path': path, 'line_number': number, 'column': column, 'excerpt': excerpt})
            if len(excerpt) < len(remainder):
                return hits, {'line': number, 'column': column + len(excerpt)}
            budget -= len(excerpt.encode())
            column = 1
        return hits, None

    def _search(self, query):
        hits = []
        for path in self.reads.files:
            for number, line in enumerate(self.reads.read(path).splitlines(), 1):
                position = line.find(query)
                if position < 0:
                    continue
                if len(hits) == 6:
                    return hits, True
                start = max(0, position - 48)
                end = position + len(query) + 48
                hits.append({'path': path, 'line_number': number, 'column': start + 1,
                             'excerpt': line[start:end]})
        return hits, False
