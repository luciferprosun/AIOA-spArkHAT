import {closeSync, fstatSync, readSync} from 'node:fs';

export function readOperatorPipe(argument) {
  if (!/^[1-9][0-9]{0,9}$/.test(argument ?? '')) {
    throw new Error('Expected an inherited operator pipe descriptor');
  }
  const fd = Number(argument);
  if (fd < 3 || fd > 0x7fffffff) throw new Error('Invalid operator pipe descriptor');

  const frame = Buffer.alloc(65);
  let length = 0;
  try {
    if (!fstatSync(fd).isFIFO()) throw new Error('Invalid pipe type');
    while (length < frame.length) {
      // The parent uses a nonblocking pipe and waits for fixture startup,
      // which follows the writer's close. EAGAIN is a framing failure.
      const count = readSync(fd, frame, length, frame.length - length, null);
      if (count === 0) break;
      length += count;
    }
    if (length !== 64 || !/^[0-9a-f]{64}$/.test(frame.toString('latin1', 0, length))) {
      throw new Error('Invalid frame');
    }
    return frame.toString('ascii', 0, length);
  } catch {
    throw new Error('Invalid operator pipe frame');
  } finally {
    frame.fill(0);
    try { closeSync(fd); } catch { /* An invalid descriptor is already closed. */ }
  }
}
