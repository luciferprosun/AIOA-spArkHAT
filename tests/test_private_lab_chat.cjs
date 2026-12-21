// UI contract only. In-memory DOM and requests, no server or model.
const {strict: assert} = require('node:assert');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const source = readFileSync(join(__dirname, '../web/app.js'), 'utf8');
const mount = source.slice(source.indexOf('async function mountModularChat()'),
  source.indexOf('async function bootstrap()'));

class Element {
  constructor() {
    this.classList = {add() {}};
    this.children = [];
    this.handlers = {};
  }
  append(...items) { this.children.push(...items); }
  setAttribute() {}
  replaceChildren(...items) { this.children = items; }
  addEventListener(event, fn) { this.handlers[event] = fn; }
  querySelector() { return new Element(); }
}

async function setup(respond, ready = true, summary = false) {
  const calls = [], messages = [];
  const submit = new Element(), controls = new Element();
  const elements = {composer: new Element(), promptInput: new Element(), chatLog: new Element()};
  elements.composer.querySelector = selector => selector === '.composer-actions' ? controls : new Element();
  const lab = {prompt: 'synthetic', profile: 'private-greenhouse-v1', model: 'fixed-model', ready};
  if (summary) Object.assign(lab, {summary_only: true, profile: 'private-greenhouse-report-v1'});
  const context = {
    elements, document: {body: new Element(), querySelector: () => submit, createElement: () => new Element()},
    addMessage: (label, text) => messages.push({label, text}), crypto: {randomUUID: () => 'a'.repeat(32)},
    setInterval() {}, clearInterval() {},
    jsonFetch: async (url, options) => {
      if (url === '/api/mod/status') return {private_lab: lab};
      const data = JSON.parse(options.body);
      calls.push({url, data});
      if (url === '/api/mod/stop') return {state: 'STOP_REQUESTED'};
      assert.equal(url, '/api/mod/chat');
      return respond(data);
    }
  };
  await vm.runInNewContext(mount + '\nmountModularChat()', context);
  return {calls, messages, submit, elements, stop: controls.children[0].handlers.click,
    send: () => elements.composer.handlers.submit({preventDefault() {}, stopImmediatePropagation() {}})};
}

function response(request) {
  return {...request, profile: request.browser_lab, state: 'PRIVATE_LAB_COMPLETE', cost_usd: '0',
    live44: false, events: [], reply: 'unit response'};
}

test('existing composer emits exactly one closed chat request after owner submit', async () => {
  const ui = await setup(response);
  assert.equal(ui.calls.length, 0);
  assert.equal(ui.elements.promptInput.readOnly, true);
  await ui.send();
  await ui.send();
  assert.deepEqual(ui.calls, [{url: '/api/mod/chat', data: {id: 'a'.repeat(32), mode: 'AUTO',
    model: 'fixed-model', prompt: 'synthetic', browser_lab: 'private-greenhouse-v1'}}]);
  assert.equal(ui.messages[1].text, 'unit response');
  assert.equal(ui.submit.disabled, true);
});

test('STOP withholds a late reply', async () => {
  let finish;
  const ui = await setup(data => new Promise(resolve => { finish = () => resolve(response(data)); }));
  const pending = ui.send();
  await ui.stop();
  finish();
  await pending;
  assert.equal(ui.calls[1].url, '/api/mod/stop');
  assert.equal(ui.messages.length, 1);
});

test('reject altered prompts, spent profiles and mismatched receipts', async () => {
  const altered = await setup(response);
  altered.elements.promptInput.value = 'foreign';
  await altered.send();
  assert.equal(altered.calls.length, 0);
  const spent = await setup(response, false);
  await spent.send();
  assert.equal(spent.calls.length, 0);
  const mismatch = await setup(data => ({...response(data), live44: true}));
  await mismatch.send();
  assert.equal(mismatch.messages.length, 1);
});

test('saved readback only sends the separate summary request', async () => {
  const ui = await setup(data => ({...response(data), state: 'PRIVATE_LAB_REPORT_COMPLETE'}), true, true);
  assert.equal(ui.submit.textContent, 'Zapytaj o zapisany wynik');
  await ui.send();
  assert.equal(ui.calls.length, 1);
  assert.equal(ui.calls[0].data.browser_lab, 'private-greenhouse-report-v1');
  assert.equal(ui.messages[1].text, 'unit response');
});
