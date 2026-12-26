import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from rapid_alpha_browser_fixture import main


ROOT = Path(__file__).resolve().parents[1]
READ_FRAME = '''
import { fstatSync } from 'node:fs';
import { readOperatorPipe } from './tests/live34d_operator_pipe.mjs';
const fd = process.argv[1];
let accepted = false;
try {
  accepted = /^[a-f0-9]{64}$/.test(readOperatorPipe(fd));
} catch (error) {
  if (!/operator pipe/.test(error.message)) throw error;
}
if (/^[0-9]+$/.test(fd ?? '') && Number(fd) > 2) {
  try { fstatSync(Number(fd)); throw new Error('Descriptor left open'); }
  catch (error) { if (error.code !== 'EBADF') throw error; }
}
process.exitCode = accepted ? 0 : 7;
'''


class OperatorPipeTests(unittest.TestCase):
    def test_bounded_read_and_eof(self):
        for frame, keep_writer, accepted in (
            (b'a' * 64, False, True),
            (b'a' * 64, True, False),
            (b'a' * 63, False, False),
            (b'a' * 64 + b'\n', False, False),
            (b'a' * 63 + b'\xe1', False, False),
            (b'a' * 80, False, False),
        ):
            with self.subTest(length=len(frame), keep_writer=keep_writer, accepted=accepted):
                read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
                with os.fdopen(read_fd, 'rb'), os.fdopen(write_fd, 'wb', buffering=0) as writer:
                    writer.write(frame)
                    if not keep_writer:
                        writer.close()
                    result = self.read_frame(str(read_fd), pass_fds=(read_fd,))
                self.assertEqual(result.returncode, 0 if accepted else 7)
                self.assertEqual(result.stdout + result.stderr, b'')

    def test_missing_and_nonpipe_descriptors(self):
        self.assertEqual(self.read_frame().returncode, 7)
        with (ROOT / 'tests/live34d_operator_pipe.mjs').open('rb') as handle:
            fd = handle.fileno()
            self.assertEqual(self.read_frame(str(fd), pass_fds=(fd,)).returncode, 7)

    def test_fixture_sends_only_one_frame_and_keeps_startup_and_files_clear(self):
        with TemporaryDirectory() as name, patch('rapid_alpha_browser_fixture.serve') as serve:
            root = Path(name)
            read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(read_fd, 'rb', buffering=0) as reader:
                main(root, 'live34d', str(write_fd))
                frame = reader.read(65)
                self.assertIsNotNone(re.fullmatch(rb'[a-f0-9]{64}', frame))
                self.assertEqual(reader.read(1), b'')
            self.assertEqual(serve.call_args.args[1], {'transport': 'FIXTURE'})
            for path in root.rglob('*'):
                if path.is_file():
                    self.assertFalse(frame in path.read_bytes(), 'Operator credential reached disk')

    @staticmethod
    def read_frame(*arguments, pass_fds=()):
        return subprocess.run(['node', '--input-type=module', '-e', READ_FRAME, *arguments],
                              cwd=ROOT, pass_fds=pass_fds, capture_output=True, timeout=5, check=False)
