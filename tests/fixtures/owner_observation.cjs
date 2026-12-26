// Feed the in-memory Python test transport into the real UI. No HTTP, browser or desktop.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const {webcrypto} = require('node:crypto');
const read = name => fs.readFileSync(path.resolve(__dirname, '../..', name), 'utf8');
const app = read('web/app.js');
const slice = (s, a, b) => {
  const i = s.indexOf(a), j = s.indexOf(b, i);
  assert.ok(i >= 0 && j > i);
  return s.slice(i, j);
};
const code = slice(app, 'function mountReadReview(', 'function mountPairReview(')
  + slice(app, 'function mountOwnerPublicRead(', 'async function mountModularChat(')
  + slice(read('tests/test_owner_search_scoped_ui.cjs'), 'function node(', 'function mount(view');
const privateView = slice(code, 'function mountPrivateOwnerObservation(', 'function node(');
assert.doesNotMatch(privateView, /\b(?:post|fetch|jsonFetch|localStorage|sessionStorage|indexedDB|clipboard|innerHTML)\b/);
const sample = JSON.parse(fs.readFileSync(0, 'utf8'));

async function render(mode) {
  const {view, reviews, result, body} = structuredClone(sample);
  const calls = [], ui = {}, buttons = new Map(), messages = [];
  let tick, response, finish;
  const ctx = {assert, TextEncoder, crypto:mode === 'no-digest' ? {} : webcrypto,
    setInterval(fn) { tick = fn; return 1; }, clearInterval() { tick = null; },
    setTimeout() { return 1; }, clearTimeout() {},
    addMessage(role, text) { messages.push([role, text]); return ctx.node('article'); },
    async jsonFetch(url) { assert.equal(url, '/api/mod/read-approval'); return response; }};
  vm.runInNewContext(code, ctx, {timeout:2000, contextCodeGeneration:{strings:false, wasm:false}});
  const {node} = ctx;
  ctx.document = {body:node('body')};
  for (const k of ['panel','heading','composer','prompt','send','stop','log','status','activity','receipt']) {
    ui[k] = node(k);
  }
  ctx.mountOwnerPublicRead({...ui, view, node, details:label => node('details', label),
    button(label) { const b = node('button', label); buttons.set(label, b); return b; },
    async post(action, data) {
      calls.push([action, JSON.parse(JSON.stringify(data))]);
      if (action === 'chat') return new Promise(resolve => { finish = resolve; });
      if (action === 'stop') return {state:'STOP_REQUESTED'};
      if (data.action === 'authorize-search') return {state:'APPROVED', scope_digest:view.scope_digest};
      return {state:'APPROVED'};
    }});
  const box = () => ui.panel.children.find(n => n.textContent === 'Prywatny odbiór odpowiedzi');
  assert.equal(box(), undefined);
  const done = ui.send.fire('click');
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls, [
    ['read-approval', {action:'authorize-search', scope_digest:view.scope_digest}], ['chat', body],
  ]);
  for (const [i, row] of reviews.entries()) {
    response = row;
    await tick();
    const approve = buttons.get('Zatwierdź jeden odczyt');
    assert.ok(approve && !approve.disabled, 'review ' + i);
    await approve.fire('click');
    assert.deepEqual(calls[2+i], ['read-approval', {action:'approve', review_digest:row.review_digest}]);
  }
  assert.equal(box(), undefined);
  if (mode === 'stop') await ui.stop.fire('click');
  if (mode === 'unverified') result.sources[0].receipt.worker_closed = false;
  if (mode === 'foreign') result.subject_sha256 = 'f'.repeat(64);
  if (mode === 'duplicate') result.sources[1].receipt.document_sha256 = result.sources[0].receipt.document_sha256;
  if (mode === 'over-budget') result.cost_usd = '0.03368961';
  if (mode === 'note') result.sol_note_sha256 = 'f'.repeat(64);
  if (mode === 'v1') result.qualification = 'PENDING_INDEPENDENT_ACCEPTANCE';
  if (mode === 'authority') result.assistance = 'INDEPENDENT';
  finish(result);
  await done;
  assert.ok(ui.send.disabled && !tick);
  if (['stop','unverified','foreign','duplicate','over-budget','note','v1','authority'].includes(mode)) {
    assert.equal(box(), undefined);
    assert.equal(messages.length, 0);
    return;
  }
  assert.equal(messages.length, 2);
  assert.ok(messages[1][1].includes(result.lines[1]) && messages[1][1].includes(result.lines[0]));
  const record = box().children.find(n => n.tag === 'details');
  const personal = box().children.find(n => n.tag === 'label').children[0];
  const yes = buttons.get('Odpowiedź spełnia moje oczekiwania');
  const no = buttons.get('Mam zastrzeżenia');
  assert.ok(record.hidden && yes.disabled && !personal.checked);
  await yes.fire('click');
  await no.fire('click', false);
  assert.ok(record.hidden);
  if (mode === 'concerns') {
    await no.fire('click');
  } else {
    personal.checked = true;
    await personal.fire('change', false);
    assert.ok(yes.disabled);
    await personal.fire('change');
    assert.ok(!yes.disabled);
    await yes.fire('click', false);
    assert.ok(record.hidden);
    await yes.fire('click');
  }
  assert.ok(personal.disabled && yes.disabled && no.disabled);
  const text = record.children[0].textContent;
  await no.fire('click');
  await yes.fire('click');
  await ui.send.fire('click');
  assert.equal(record.children[0].textContent, text);
  assert.equal(calls.length, 5);
  if (mode === 'no-digest') {
    assert.ok(record.hidden && !text);
    return;
  }
  assert.ok(!record.hidden);
  for (const value of [view.prompt, ...result.sources.flatMap(s => [s.url, s.context])]) assert.ok(!text.includes(value));
  return JSON.parse(text);
}

async function test() {
  const item = await render('own');
  const issue = await render('concerns');
  assert.deepEqual(issue, {...item, observation:'CONCERNS', own_question:false});
  for (const mode of ['unverified','foreign','duplicate','over-budget','stop','no-digest']) await render(mode);
  if (sample.view.profile === 'OWNER_PRIVATE_SEARCH_V1') {
    for (const mode of ['note','v1','authority']) await render(mode);
  }
  process.stdout.write(JSON.stringify(item));
}
test().catch(error => { console.error(error); process.exitCode = 1; });
