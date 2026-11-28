'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

test('each arm observes a full interval following an independently confirmed delayed mkdir', (t) => {
  // Use the filesystem measured by the paired workflow and its canonical long
  // path. The Windows short TEMP alias can abort libuv before it emits a trace.
  const tmp = fs.realpathSync.native(process.env.RUNNER_TEMP || os.tmpdir());
  const root = fs.mkdtempSync(path.join(tmp, 'watcher-window-regression-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const preload = path.join(root, 'delay.cjs');
  fs.writeFileSync(preload, `
    const fsp = require('node:fs/promises');
    const path = require('node:path');
    const { setTimeout: delay } = require('node:timers/promises');
    const mkdir = fsp.mkdir;
    fsp.mkdir = async (target, ...args) => {
      if (typeof target === 'string' && path.basename(target) === '.qwen') await delay(1500);
      return mkdir(target, ...args);
    };
  `);
  const output = path.join(root, 'result.json');
  execFileSync(process.execPath, ['--require', preload, path.join(__dirname, 'probe.cjs'),
    '--output', output, '--window-ms', '1000', '--pairs', '1'], { timeout: 45000, env: { ...process.env, TEMP: tmp, TMP: tmp, TMPDIR: tmp } });
  const summary = JSON.parse(fs.readFileSync(output, 'utf8'));
  const trace = fs.readFileSync(path.join(root, 'result.trace.jsonl'));
  assert.equal(createHash('sha256').update(trace).digest('hex'), summary.artifacts.raw_trace_sha256);
  assert.equal(summary.artifacts.capture_complete, true);
  assert.equal(summary.artifacts.suppressed_records, 0);
  const rows = trace.toString('utf8').trimEnd().split('\n').map(line => JSON.parse(line));
  for (const name of ['raw', 'normalized']) {
    const arm = summary.pairs[0][name];
    assert.equal(arm.disk.before_creation.error.code, 'ENOENT');
    assert.equal(arm.disk.after_creation.stat.is_directory, true);
    assert.equal(arm.disk.after_creation.observer, 'independent_fs_stat');
    assert.ok(arm.disk.mkdir.completed.elapsed_ms - arm.disk.mkdir.started.elapsed_ms > arm.window.requested_ms);
    assert.ok(arm.window.post_creation_elapsed_ms >= arm.window.requested_ms, 'full window after independent stat: ' + name);
    const events = rows.filter(row => row.pair === 1 && row.arm === name);
    const kinds = ['disk_after_creation', 'post_creation_window_start', 'observation_window_end'];
    assert.deepEqual(events.filter(row => kinds.includes(row.kind)).map(row => row.kind), kinds);
  }
});
