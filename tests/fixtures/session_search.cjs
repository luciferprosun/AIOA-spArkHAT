// Feed the two isolated Core responses and the six corresponding reviews into Unified Chat.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const read = name => fs.readFileSync(path.resolve(__dirname, '../..', name), 'utf8');
const app = read('web/app.js');
function slice(s, a, b) {
  const i = s.indexOf(a), j = s.indexOf(b, i);
  assert.ok(i >= 0 && j > i);
  return s.slice(i, j);
}
const code = slice(app, 'function mountReadReview(', 'function mountPairReview(')
  + slice(app, 'function mountOwnerPublicRead(', 'async function mountModularChat(')
  + slice(read('tests/test_owner_search_scoped_ui.cjs'), 'function node(', 'function mount(view');
const {sample, observed} = JSON.parse(fs.readFileSync(0, 'utf8'));
// Replay the same UI events at the timestamp when the first turn started.
class ObservedDate extends Date {
  constructor(...args) { super(...(args.length ? args : [observed])); }
  static now() { return observed; }
}

async function render(fault) {
  const turns = structuredClone(sample);
  const calls = [], ui = {}, buttons = new Map(), messages = [];
  let tick, response, finish, current;
  const ctx = {assert, Date:ObservedDate, crypto:{randomUUID:()=>current.body.id}, setInterval(fn){tick=fn;return 1;},
    clearInterval(){tick=null;}, setTimeout(){return 1;}, clearTimeout(){},
    addMessage(role, text){const n=ctx.node('article'); messages.push({n,role,text}); return n;},
    async jsonFetch(url) {
      if (url === '/api/mod/status') return current.after;
      assert.equal(url,'/api/mod/read-approval');
      return response;
    }};
  vm.runInNewContext(code, ctx, {timeout:3000, contextCodeGeneration:{strings:false, wasm:false}});
  const {node} = ctx;
  ctx.document = {body:node('body')};
  for (const k of ['panel','heading','composer','prompt','send','stop','log','status','activity','receipt']) ui[k]=node(k);
  ctx.mountOwnerPublicRead({...ui, view:turns[0].view, node, details:l=>node('details',l),
    button(l){const b=node('button',l);buttons.set(l,b);return b;},
    async post(action, data) {
      calls.push([action,JSON.parse(JSON.stringify(data))]);
      if (action === 'chat') return new Promise(resolve=>{finish=resolve;});
      if (action === 'stop') return {state:'STOP_REQUESTED'};
      if (data.action === 'prepare-turn') return current.prepared;
      assert.equal(data.action,'approve');
      return {state:'APPROVED'};
    }});
  const toggle=ui.panel.children[1].children[0].children[0];
  assert.ok(!toggle.checked && !toggle.disabled && ui.send.disabled,ui.status.textContent);
  toggle.checked=true;
  await toggle.fire('change',false);
  assert.ok(!toggle.checked && ui.send.disabled);
  toggle.checked=true;
  await toggle.fire('change');
  assert.ok(!ui.send.disabled);
  assert.equal(calls.length,0);
  for (const [i, turn] of turns.entries()) {
    current = turn;
    const {reviews, result, body, request} = current;
    ui.prompt.value = body.prompt;
    await ui.send.fire('click',false);
    await ui.composer.fire('submit');
    const before = i*5;
    assert.equal(calls.length,before);
    const done = ui.send.fire('click');
    await new Promise(resolve=>setImmediate(resolve));
    await ui.send.fire('click');
    assert.deepEqual(calls.slice(before),[['read-approval',request],['chat',body]]);
    for (const row of reviews) {
      response = row;
      await tick();
      const approve = buttons.get('Zatwierdź jeden odczyt');
      assert.ok(approve && !approve.disabled, 'review ' + row.ordinal);
      await approve.fire('click');
      assert.deepEqual(calls.at(-1),['read-approval',{action:'approve',review_digest:row.review_digest}]);
    }
    if (fault && i === 0) {
      if (fault === 'stop') await ui.stop.fire('click');
      if (fault === 'session') result.session_sha256='0'.repeat(64);
      if (fault === 'cleanup') result.sources[0].receipt.worker_closed=false;
      if (fault === 'proposal') result.calls[0].proposal_sha256='0'.repeat(64);
      if (fault === 'price') result.brave_nominal_usd='1.000';
      if (fault === 'citation') result.synthesis[0].quote='This statement was never in evidence.';
      if (fault === 'level') result.sources[0].level='METADATA_ONLY';
      if (fault === 'substitution') result.sources[0].url='https://invalid.example.org/';
      if (fault === 'cost') result.cost_usd='0.0336897';
      if (fault === 'release') result.sol_note_sha256='b'.repeat(64);
    }
    finish(result);
    await done;
    assert.ok(!tick);
    if (fault) {
      assert.equal(messages.length,0);
      assert.ok(ui.send.disabled);
      assert.equal(ui.prompt.value,body.prompt);
      return;
    }
    assert.equal(messages.length,(i+1)*2,ui.status.textContent);
    assert.equal(messages.at(-2).text,body.prompt);
    assert.ok(messages.at(-1).text.includes(result.sources[0].url));
    const details=messages.at(-1).n.children.at(-1);
    assert.equal(details.tag,'details');
    assert.ok(messages.at(-1).text.includes('DOM_READ') && messages.at(-1).text.includes('WEB_USED'));
    assert.ok(details.children[0].textContent.includes(result.calls[0].receipt_sha256));
    assert.equal(ui.prompt.value,'');
    assert.ok(toggle.checked && !ui.stop.disabled);
    assert.equal(ui.send.disabled,i===1);
  }
  assert.ok(messages[1].n.children.at(-1).children[0].textContent.includes(turns[0].result.calls[0].receipt_sha256));
  await ui.stop.fire('click');
  assert.deepEqual(calls.at(-1),['stop',{}]);
  assert.ok(ui.stop.disabled && ui.send.disabled && toggle.disabled && !toggle.checked);
}
(async()=>{
  for (const fault of ['', 'cost', 'price', 'cleanup', 'session', 'release', 'stop', 'proposal', 'citation', 'level', 'substitution']) await render(fault);
  console.log('TWO_TURNS_SIX_REVIEWS_NO_COST_REPROMPT');
})().catch(err=>{console.error(err); process.exitCode=1;});
