// Exercise the real landing-page composer with an in-memory DOM and transport.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const mount = source.slice(source.indexOf('async function mountModularChat()'),
  source.indexOf('async function bootstrap()'));
const model = 'fixture/chat';
const id = 'a'.repeat(32);

class Element {
  constructor(tag, text = '') {
    this.tag = tag;
    this.value = '';
    this.textContent = text;
    this.children = [];
    this.handlers = {};
    this.classList = {add() {}};
    this.fields = {};
  }
  append(...items) { this.children.push(...items); }
  insertBefore(child, reference) {
    const i = this.children.indexOf(reference);
    assert.ok(i >= 0);
    this.children.splice(i, 0, child);
  }
  replaceChildren(...items) { this.children = items; }
  add(item) { this.append(item); }
  addEventListener(type, fn) { this.handlers[type] = fn; }
  setAttribute(name, value) { this[name] = value; }
  querySelector(name) { return this.fields[name] ??= new Element(name); }
  fire(type, isTrusted = true) {
    return this.handlers[type]({isTrusted, preventDefault() {}, stopImmediatePropagation() {}});
  }
  *all() {
    yield this;
    for (const child of this.children) yield* child.all();
  }
}

async function page({pathname = '/', ready = 'READY', reply, profile, stopState = 'STOP_REQUESTED'} = {}) {
  const calls = [], messages = [], mounts = [];
  let sequence = 0;
  const body = new Element('body'), head = new Element('head');
  const composer = new Element('form'), promptInput = new Element('textarea');
  const send = new Element('button'), actions = composer.querySelector('.composer-actions');
  composer.append(promptInput, actions);
  actions.append(send);
  const view = {
    transport: 'LIVE', modes: {DIRECT_CHAT: ready, SWARM: 'READY', AGENT: 'READY', CODING: 'READY'},
    search_backends: {wiby: 'READY'}, native_auto: true,
    coding_workspace: {}, agent_workspace: {}, commander_workspace: {}, github_workspace: {},
    unified: {release_identity: 'c'.repeat(40), knowledge: [], cpl: {roles: [], state: 'HELD'}, output_tokens: {}},
  };
  if (profile) view.profile = profile;
  if (pathname === '/console') {
    for (const key of ['agent_workspace', 'coding_workspace', 'commander_workspace']) delete view[key];
    view.modes.SWARM = 'HELD';
  }
  const context = {
    elements: {composer, promptInput, chatLog: new Element('section')}, location: {pathname},
    document: {body, head, createElement: tag => new Element(tag), querySelector: () => send},
    Option: class extends Element {
      constructor(text, value) { super('option', text); this.value = value; }
    },
    modularSessionStorage: {getItem: () => null, setItem() {}},
    mountOwnerPublicRead: ({view}) => mounts.push(view.profile),
    addMessage: (role, text) => { messages.push([role, text]); return new Element('article'); },
    renderChatMarkdown() {}, crypto: {randomUUID: () => sequence++ ? 'b'.repeat(32) : id},
    setInterval() { return 1; }, clearInterval() {},
    jsonFetch: async (route, options) => {
      const data = options && JSON.parse(options.body);
      calls.push([route, data]);
      if (route === '/api/mod/status') return view;
      if (route === '/api/mod/connections') return {services: []};
      if (route === '/api/mod/models') return {models: [{
        id: model, name: model, price_class: 'FIXTURE', pricing_usd: {prompt: '0', completion: '0'},
        agent_supported: true,
      }]};
      if (route === '/api/mod/stop') return typeof stopState === 'function' ? stopState() : {state: stopState};
      if (route === '/api/mod/chat') return reply ? reply() : {model, reply: 'OK', state: 'LIVE', cost_usd: '0'};
      throw Error('Unexpected request ' + route);
    },
  };
  await vm.runInNewContext(mount + '\nmountModularChat()', context);
  const nodes = () => [...body.all()];
  const find = text => nodes().find(el => el.textContent === text);
  const select = nodes().find(el => el.id === 'modular-model');
  const refresh = find('Wczytaj modele');
  async function choose() {
    await refresh.fire('click');
    select.value = model;
    select.fire('change');
  }
  return {calls, messages, mounts, nodes, find, send, refresh, composer, promptInput, choose, select};
}

test('standard home only loads local status until the owner requests the catalog', async () => {
  const t = await page();
  assert.ok(t.find('Direct Chat'));
  assert.ok(t.find('Wyszukiwanie i odczyt stron · HELD'));
  assert.ok(t.find('Czat gotowy'));
  assert.equal(t.find('Pełna konsola').href, '/console');
  assert.ok(!t.nodes().some(el => /wiby|Public read · READY/i.test(el.textContent)));
  t.promptInput.value = 'Sprawdź https://example.org';
  t.promptInput.fire('input');
  assert.equal(t.send.disabled, true);
  await t.refresh.fire('click', false);
  await t.composer.fire('submit');
  assert.deepEqual(t.calls, [['/api/mod/status', undefined]]);
  await t.choose();
  assert.equal(t.send.disabled, false);
  assert.match(t.select.children[1].textContent, /0 in \/ 0 out USD per 1M tokens/);
  await t.composer.fire('submit', false);
  assert.equal(t.calls.length, 2);
  await t.composer.fire('submit');
  assert.deepEqual(t.calls.slice(1), [
    ['/api/mod/models', undefined],
    ['/api/mod/chat', {mode: 'DIRECT_CHAT', id, model, prompt: 'Sprawdź https://example.org'}],
  ]);
  assert.equal(t.messages.at(-1)[1], 'OK');
  assert.equal(t.promptInput.value, '');
});

test('Internet is a local choice, never permission to send a held prompt through Direct Chat', async () => {
  const t = await page();
  const box = t.nodes().find(el => el.id === 'direct-internet');
  assert.equal(t.nodes().filter(el => el.type === 'checkbox').length, 1);
  assert.equal(box.checked, false);
  assert.equal(box.disabled, false);
  assert.equal(box.autocomplete, 'off');
  assert.ok(t.find('Internet w czacie'));
  assert.ok(t.nodes().some(el => el.id === 'direct-internet-terms'
    && el.textContent.includes('OpenRouter') && el.textContent.includes('0,0336896 USD')));
  await t.choose();
  t.promptInput.value = 'Jak powstają zorze polarne?';
  t.promptInput.fire('input');
  assert.equal(t.send.disabled, false);
  const routes = () => t.calls.map(([url]) => url);
  for (let i = 0; i < 2; i++) {
    box.checked = true;
    box.fire('change');
    assert.equal(t.send.disabled, true);
    assert.equal(t.refresh.disabled, true);
    assert.equal(t.select.disabled, true);
    assert.ok(t.nodes().some(el => el.id === 'direct-internet-state' && /wstrzymany/.test(el.textContent)));
    await t.refresh.fire('click');
    t.send.disabled = false;
    await t.composer.fire('submit');
    assert.equal(t.send.disabled, true);
    assert.equal(t.promptInput.value, 'Jak powstają zorze polarne?');
    assert.equal(t.messages.length, 0);
    box.checked = false;
    box.fire('change', false);
    assert.equal(box.checked, true);
    box.checked = false;
    box.fire('change');
    assert.equal(t.send.disabled, false);
    assert.equal(t.refresh.disabled, false);
    assert.equal(t.promptInput.value, 'Jak powstają zorze polarne?');
    assert.deepEqual(routes(), ['/api/mod/status', '/api/mod/models']);
  }
  await t.composer.fire('submit');
  assert.deepEqual(routes(), ['/api/mod/status', '/api/mod/models', '/api/mod/chat']);
  assert.deepEqual(t.calls.at(-1)[1], {mode:'DIRECT_CHAT', id, model, prompt:'Jak powstają zorze polarne?'});
});

test('no inherited checkbox, restricted profile, URL, STOP or synthetic change can authorize a search', async () => {
  const t = await page({pathname: '/index.html'});
  const box = t.nodes().find(el => el.id === 'direct-internet');
  box.checked = true;
  box.fire('change', false);
  assert.equal(box.checked, false);
  box.checked = true;
  box.fire('change');
  t.promptInput.value = 'https://example.org';
  t.promptInput.fire('input');
  await t.composer.fire('submit');
  await t.find('STOP').fire('click');
  await t.composer.fire('submit');
  assert.deepEqual(t.calls.map(([url]) => url), ['/api/mod/status', '/api/mod/stop']);
  assert.equal(box.checked, true);
  assert.equal(t.send.disabled, true);
  assert.equal(t.promptInput.value, 'https://example.org');
  const fresh = await page();
  assert.equal(fresh.nodes().find(el => el.id === 'direct-internet').checked, false);
  for (const opts of [{pathname: '/console'}, {profile: 'UNKNOWN'}, {profile: 'OWNER_PRIVATE_SEARCH_V1'}]) {
    const other = await page(opts);
    assert.equal(other.nodes().some(el => el.id === 'direct-internet'), false);
  }
  const unavailable = await page({ready: 'HELD'});
  assert.equal(unavailable.nodes().find(el => el.id === 'direct-internet').disabled, true);
});

test('changing the choice cannot relabel a paid operation already in flight', async () => {
  let finish;
  const t = await page({reply: () => new Promise(resolve => { finish = resolve; })});
  const box = t.nodes().find(el => el.id === 'direct-internet');
  await t.choose();
  t.promptInput.value = 'Ordinary turn';
  const turn = t.composer.fire('submit');
  assert.equal(box.disabled, true);
  box.checked = true;
  box.fire('change');
  assert.equal(box.checked, false);
  finish({model, reply: 'OK', state: 'LIVE', cost_usd: '0'});
  await turn;
  assert.equal(box.disabled, false);
  assert.equal(box.checked, false);
  assert.deepEqual(t.calls.map(([url]) => url), ['/api/mod/status', '/api/mod/models', '/api/mod/chat']);
});

test('missing readiness or unknown profile cannot dispatch a model request', async () => {
  for (const overrides of [{ready: 'HELD'}, {ready: null}, {profile: 'UNKNOWN'}]) {
    const t = await page(overrides);
    assert.ok(t.find('Czat wstrzymany'));
    t.promptInput.value = 'Hello';
    await t.refresh.fire('click');
    await t.composer.fire('submit');
    assert.equal(t.calls.length, 1);
    assert.equal(t.send.disabled, true);
  }
});

test('the dedicated READ host retains its own admission path', async () => {
  for (const profile of ['OWNER_PUBLIC_SEARCH_V1', 'OWNER_PUBLIC_READ_V1', 'OWNER_PRIVATE_SEARCH_V1']) {
    const t = await page({profile});
    assert.deepEqual(t.mounts, [profile]);
    assert.equal(t.calls.length, 1);
    assert.equal(t.refresh, undefined);
  }
});

test('STOP and uncertain replies never replay a turn or present unverified sources', async () => {
  let finish;
  const t = await page({pathname: '/index.html', stopState: 'UNKNOWN',
    reply: () => new Promise(resolve => { finish = resolve; })});
  await t.choose();
  t.promptInput.value = 'Message';
  const turn = t.composer.fire('submit');
  await t.composer.fire('submit');
  await t.find('STOP').fire('click');
  assert.ok(t.find('STOP · brak potwierdzenia · Bez automatycznego ponowienia'));
  finish({state: 'UNKNOWN', sources: ['https://example.org'], reply: 'Unconfirmed'});
  await turn;
  assert.equal(t.messages.length, 1);
  assert.deepEqual(t.calls.map(row => row[0]), [
    '/api/mod/status', '/api/mod/models', '/api/mod/chat', '/api/mod/stop',
  ]);
  assert.ok(t.find('STOP · brak potwierdzenia · Bez automatycznego ponowienia'));
  const receipt = t.nodes().find(el => el.tag === 'pre' && el.textContent.includes('SUPPRESSED_AFTER_STOP'));
  assert.equal(JSON.parse(receipt.textContent).cost_usd, 'UNKNOWN');
});

test('Direct Chat requires a matching reply and never imports tool observations', async () => {
  for (const unexpected of [{state: 'TEST'}, {model: 'different'}, {reply: ''},
    {sources: ['https://example.org']}, {page_reads: [{}]}, {tool_receipts: [{}]}, {native_auto: true}]) {
    const t = await page({reply: () => ({model, state: 'LIVE', reply: 'Not a chat reply', ...unexpected})});
    await t.choose();
    t.promptInput.value = 'Question';
    await t.composer.fire('submit');
    assert.equal(t.messages.length, 1);
    assert.ok(t.nodes().some(el => el.textContent.includes('Bez automatycznego ponowienia')));
    assert.equal(t.calls.filter(([route]) => route === '/api/mod/chat').length, 1);
  }
  const t = await page();
  await t.find('STOP').fire('click');
  assert.ok(t.find('STOP · żądanie przyjęte'));
  assert.deepEqual(t.calls.map(row => row[0]), ['/api/mod/status', '/api/mod/stop']);
});

test('the full console retains AUTO and its local model controls', async () => {
  const t = await page({pathname: '/console'});
  assert.equal(t.refresh, undefined);
  assert.ok(t.find('Refresh models'));
  t.select.value = model;
  t.select.fire('change');
  t.promptInput.value = 'Message';
  await t.composer.fire('submit');
  assert.deepEqual(t.calls.filter(([route]) => route === '/api/mod/chat').map(([, body]) => body.mode), ['AUTO']);
});

test('STOP wins even if a valid reply was in flight, in either response order', async () => {
  for (const ackFirst of [true, false]) {
    let finish, acknowledge;
    const t = await page({
      stopState: () => new Promise(resolve => { acknowledge = resolve; }),
      reply: () => new Promise(resolve => { finish = resolve; }),
    });
    await t.choose();
    t.promptInput.value = 'Question';
    const turn = t.composer.fire('submit');
    const stop = t.find('STOP').fire('click');
    if (ackFirst) {
      acknowledge({state: 'STOP_REQUESTED'});
      await stop;
    }
    finish({state: 'LIVE', model, reply: 'Late answer', cost_usd: '0.001'});
    await turn;
    assert.equal(t.messages.length, 1);
    assert.ok(!t.nodes().some(el => el.textContent.includes('Late answer')));
    if (!ackFirst) {
      assert.equal(t.send.disabled, true);
      acknowledge({state: 'STOP_REQUESTED'});
      await stop;
    }
    assert.ok(t.nodes().some(el => el.textContent.startsWith('STOP · żądanie przyjęte')));
    const receipt = t.nodes().find(el => el.tag === 'pre' && el.textContent.includes('SUPPRESSED_AFTER_STOP'));
    assert.equal(JSON.parse(receipt.textContent).cost_usd, '0.001');
    assert.equal(t.promptInput.value, '');
    assert.equal(t.calls.filter(([route]) => route === '/api/mod/chat').length, 1);
    t.promptInput.value = 'New question';
    const next = t.composer.fire('submit');
    finish({state: 'LIVE', model, reply: 'New answer', cost_usd: '0'});
    await next;
    assert.equal(t.messages.at(-1)[1], 'New answer');
    const ids = t.calls.filter(([route]) => route === '/api/mod/chat').map(([, body]) => body.id);
    assert.deepEqual(ids, [id, 'b'.repeat(32)]);
  }
});

test('a late rejection cannot overwrite the STOP acknowledgement or replay the prompt', async () => {
  let reject;
  const t = await page({reply: () => new Promise((_, fail) => { reject = fail; })});
  await t.choose();
  t.promptInput.value = 'Question';
  const turn = t.composer.fire('submit');
  await t.find('STOP').fire('click');
  reject(new Error('MOD_STOPPED'));
  await turn;
  assert.ok(t.find('STOP · żądanie przyjęte · Bez automatycznego ponowienia'));
  assert.equal(t.messages.length, 1);
  assert.equal(t.calls.filter(([route]) => route === '/api/mod/chat').length, 1);
  assert.equal(t.promptInput.value, '');
});
