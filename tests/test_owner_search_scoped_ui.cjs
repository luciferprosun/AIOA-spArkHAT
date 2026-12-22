// Exercise the real composer without a browser profile, user credentials or network.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const test = require('node:test');
const src = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const parts = (file, a, b) => {
  const i = file.indexOf(a), j = file.indexOf(b, i);
  assert.ok(i >= 0 && j > i);
  return file.slice(i, j);
};
const handlers = parts(src, 'function mountReadReview(', 'function mountPairReview(')
               + parts(src, 'function mountOwnerPublicRead(', 'async function mountModularChat(');
const terms = 'a98445b3fa659dedf055119e98175cc388506f6ec4bcacd6235767a91ebed7d2';
const question = 'Znajdź publikacje naukowe dotyczące neutrin.';
const model = 'openai/gpt-4.1-mini';
const profile = 'OWNER_PUBLIC_SEARCH_V1';
const initial = {
  schema:'aioa.owner.public-question.v1', model, profile, index:'wiby.me', formal_live44:'HELD',
  offline:false, approved:false, transport_scope:'LOCAL', state:'QUESTION_REQUIRED', methods:['GET'],
  automatic_retry:false, busy:false, redirects:0, max_model_calls:3, max_https:9, max_sources:2,
  max_cost_usd:'0.0336896', terms_sha256:terms,
};
const pending = {...initial, state:'AWAITING_AUTHORIZATION', turn:'1'.repeat(32),
  subject_sha256:'2'.repeat(64), prompt:question};
const reviewed = {...pending, state:'REVIEW_REQUIRED', transport_scope:'LIVE', upstream:'openai',
  authorization_sha256:'3'.repeat(64), scope_digest:'4'.repeat(64),
  source:{head:'b'.repeat(40), tree:'c'.repeat(40), seal:'5'.repeat(64), terms_sha256:terms}};

function node(tag, textContent = '') {
  return {tag, textContent, children:[], events:{}, slots:{},
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    querySelector(key) { return this.slots[key] ??= node('element'); },
    setAttribute() {},
    addEventListener(type, cb) { assert.ok(!this.events[type]); this.events[type] = cb; },
    removeEventListener(type, cb) { assert.equal(this.events[type], cb); delete this.events[type]; },
    fire(type, isTrusted = true) {
      return this.events[type]({isTrusted, preventDefault() {}, stopImmediatePropagation() {}});
    }};
}

function mount(view = initial) {
  const calls = [], gets = [], messages = [];
  const ui = {calls, gets, messages, next:pending, reply:async () => pending};
  const ctx = {document:{body:node('body')}, addMessage:(...args)=>{messages.push(args);return node('article');},
    setInterval(fn){ui.tick=fn; return 1;}, clearInterval(){ui.tick=null;}, setTimeout(){return 1;}, clearTimeout(){},
    async jsonFetch(path) { gets.push(path); return ui.next; }};
  vm.runInNewContext(handlers, ctx, {timeout:3000});
  for (const key of ['panel','heading','composer','prompt','send','stop','log','status','activity','receipt']) {
    ui[key] = node(key);
  }
  ctx.mountOwnerPublicRead({...ui, view, node, button:l=>node('button',l), details:()=>node('details'),
    async post(path, body) {
      calls.push([path,JSON.parse(JSON.stringify(body))]);
      return path === 'stop' ? {state:'STOP_REQUESTED'} : ui.reply(path, body);
    }});
  ui.submit = trusted => ui.send.type === 'button' ? ui.send.fire('click', trusted) : ui.composer.fire('submit', trusted);
  return ui;
}

test('A natural question proposes local scope only, rechecking decisions never authorizes or invokes a model', async () => {
  const ui = mount();
  assert.ok(!ui.prompt.readOnly && !ui.send.disabled);
  ui.prompt.value = question;
  await ui.submit(false);
  assert.equal(ui.calls.length,0);
  await ui.submit();
  assert.deepEqual(ui.calls,[['chat',{model,prompt:question}]]);
  assert.ok(ui.prompt.readOnly && !ui.send.disabled);
  await ui.submit();
  ui.next = reviewed;
  await ui.submit();
  assert.match(ui.send.textContent,/Zatwierdź jedno wyszukiwanie/);
  assert.deepEqual(ui.gets,['/api/mod/status','/api/mod/status']);
  assert.ok(ui.prompt.readOnly && !ui.send.disabled);
  assert.equal(ui.calls.length,1);
  assert.equal(ui.send.type,'button');
  await ui.composer.fire('submit');
  await ui.send.fire('click',false);
  assert.equal(ui.calls.length,1,'form submission or untrusted click consumed consent');
  ui.prompt.value = 'What is the role of chlorophyll in photosynthesis?';
  await ui.submit();
  assert.equal(ui.calls.length,1);
  ui.prompt.value = question;
  ui.reply = async () => ({state:'APPROVED', scope_digest:'f'.repeat(64)});
  await ui.submit();
  assert.deepEqual(ui.calls[1],['read-approval',{action:'authorize-search',scope_digest:reviewed.scope_digest}]);
  assert.ok(ui.send.disabled);
  await ui.submit();
  assert.equal(ui.calls.length,2);
  assert.equal(ui.messages.length,0);
});

test('Local intake cannot be activated with test, unsupported, or silently increased terms', async () => {
  for (const changed of [{offline:true},{schema:undefined},{approved:true},{terms_sha256:'0'.repeat(64)},
      {max_model_calls:4},{max_sources:3},{automatic_retry:true},{methods:['POST']},{transport_scope:'TEST'}]) {
    const ui = mount({...initial,...changed});
    ui.prompt.value = question;
    await ui.submit();
    assert.ok(ui.send.disabled);
    assert.deepEqual(ui.calls,[]);
  }
});

test('Reload and status refresh require the same mission, prompt, scope, publisher and costs', async () => {
  for (const changed of [{turn:'e'.repeat(32)}, {subject_sha256:'8'.repeat(64)}, {prompt:'Find other facts'},
      {max_cost_usd:'1'}, {model:'other'}, {index:'other'}, {transport_scope:'TEST'}, {source:{}},
      {state:'OBSERVED'}, {automatic_retry:true}, {formal_live44:'PASS'}]) {
    const ui = mount(pending);
    assert.equal(ui.prompt.value,question);
    ui.next = {...reviewed,...changed};
    await ui.submit();
    await ui.submit();
    assert.deepEqual(ui.calls,[]);
    assert.deepEqual(ui.gets,['/api/mod/status']);
    assert.ok(ui.send.disabled);
  }
});

test('No fallback on a lost proposal, clear rejection allows editing without a hidden retry', async () => {
  for (const message of ['UNKNOWN_HELD','OWNER_SEARCH_QUESTION_DENIED']) {
    const ui = mount();
    ui.prompt.value = question;
    ui.reply = async () => { throw Error(message); };
    await ui.submit();
    assert.equal(ui.send.disabled, message === 'UNKNOWN_HELD');
    assert.equal(ui.prompt.readOnly, ui.send.disabled);
    assert.equal(ui.calls.length,1);
  }
});

test('STOP during submission wins over a late response and blocks replay', async () => {
  const ui = mount();
  ui.prompt.value = question;
  let resolve;
  ui.reply = () => new Promise(done=>{resolve=done;});
  const sent = ui.submit();
  await ui.submit();
  await ui.stop.fire('click',false);
  assert.equal(ui.calls.length,1);
  await ui.stop.fire('click');
  resolve(pending);
  await sent;
  assert.match(ui.status.textContent,/STOP/);
  await ui.submit();
  assert.deepEqual(ui.calls.map(c=>c[0]),['chat','stop']);
  assert.ok(ui.send.disabled && ui.stop.disabled);
});

test('A ready scope is a manual one-turn decision with no external links or markup insertion', async () => {
  const ui = mount(reviewed);
  assert.ok(!ui.send.disabled && ui.prompt.readOnly);
  assert.equal(ui.prompt.value,question);
  assert.doesNotMatch(handlers,/innerHTML|window\.open|location\.|insertAdjacentHTML|\.src\s*=/);
  assert.equal(ui.calls.length,0);
  const unsupported = mount({...reviewed, source:{...reviewed.source,terms_sha256:'e'.repeat(64)}});
  assert.ok(unsupported.send.disabled);
});
