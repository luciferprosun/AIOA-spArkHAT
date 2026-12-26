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

async function setup(respond, ready = true, summary = false, paid = null) {
  const calls = [], messages = [];
  const submit = new Element(), controls = new Element();
  const elements = {composer: new Element(), promptInput: new Element(), chatLog: new Element()};
  elements.composer.querySelector = selector => selector === '.composer-actions' ? controls : new Element();
  const lab = {prompt: 'synthetic', profile: 'private-greenhouse-v1', model: 'fixed-model', ready};
  if (summary) Object.assign(lab, {summary_only: true, profile: 'private-greenhouse-report-v1'});
  if (paid) Object.assign(lab, {paid: true, funded: true, ceiling_usd: '0.0008192',
    profile: 'private-greenhouse-paid-report-v1', model: 'openai/gpt-4.1-mini', ...paid});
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

test('verified DOM survives a synthesis 429 without impersonating a model or resending', async () => {
  const ui = await setup(data => {
    const error = new Error('PROVIDER_HTTP_429');
    error.status = 429;
    error.labReadback = {id: data.id, profile: data.browser_lab, receipt_sha256: 'b'.repeat(64),
      preview: 'local preview', route: ['one', 'two', 'one']};
    throw error;
  });
  await ui.send();
  await ui.send();
  assert.equal(ui.calls.length, 1);
  assert.deepEqual(ui.messages[1], {label: 'Chromium · odczyt DOM', text: 'local preview\none → two → one'});
});

test('a late 429 cannot display any result after STOP', async () => {
  let finish;
  const ui = await setup(data => new Promise((_resolve, reject) => {
    finish = () => reject(Object.assign(new Error('PROVIDER_HTTP_429'), {status: 429, labReadback: {
      id: data.id, profile: data.browser_lab, receipt_sha256: 'b'.repeat(64),
      preview: 'local preview', route: ['one', 'two', 'one']}}));
  }));
  const pending = ui.send();
  await ui.stop();
  finish();
  await pending;
  assert.equal(ui.messages.length, 1);
});

test('real jsonFetch forwards only a held, private 429 on the chat route', async () => {
  const script = source.slice(source.indexOf('async function jsonFetch('), source.indexOf('function addMessage('));
  const readback = {id: 'offline'};
  const payload = {error: 'PROVIDER_HTTP_429', state: 'HELD', automatic_retry: false,
    live44: false, lab_readback: readback};
  const get = vm.runInNewContext(script + '\njsonFetch', {
    state: {sessionToken: 'offline'}, fetch: async () => ({status: 429, ok: false, json: async () => payload})});
  await assert.rejects(get('/api/mod/chat'), error => error.labReadback === readback);
  await assert.rejects(get('/api/mod/progress'), error => !error.labReadback);
  payload.live44 = true;
  await assert.rejects(get('/api/mod/chat'), error => !error.labReadback);
});

function paidResult(request) {
  const cost_usd = '0.0001408', request_sha256 = 'f'.repeat(64);
  return {...response(request), cost_usd, ceiling_usd: '0.0008192', state: 'PRIVATE_LAB_REPORT_COMPLETE',
    provider: 'openrouter', automatic_retry: false, actions: [],
    generations: [{role: 'SYNTHESIZER', identity: 'EXACT_MATCH', request_sha256, cost_usd}],
    agent_usage: {model: [{state: 'OBSERVED', charged_usd: cost_usd, request_sha256}]}};
}

test('paid summary sends only once, without a DOM or credential in the body', async () => {
  const ui = await setup(paidResult, true, true, {});
  assert.equal(ui.calls.length, 0);
  assert.match(ui.submit.textContent, /płatne/);
  await ui.send();
  await ui.send();
  assert.equal(ui.calls.length, 1);
  assert.equal(ui.calls[0].data.browser_lab, 'private-greenhouse-paid-report-v1');
  assert.deepEqual(Object.keys(ui.calls[0].data).sort(), ['browser_lab', 'id', 'mode', 'model', 'prompt']);
  assert.equal(ui.messages[1].text, 'unit response');
});

test('paid summary enforces budget and rejects a different provider or receipt', async () => {
  const unfunded = await setup(paidResult, true, true, {funded: false});
  await unfunded.send();
  assert.equal(unfunded.calls.length, 0);
  for (const change of [{cost_usd:'0'}, {cost_usd:'0.3'}, {provider:'other'}, {actions:['FILL']},
                        {model:'different'}, {agent_usage:null}, {automatic_retry:true}]) {
    const ui = await setup(data => ({...paidResult(data), ...change}), true, true, {});
    await ui.send();
    assert.equal(ui.messages.length, 1);
  }
});

test('paid STOP suppresses the delayed result', async () => {
  let finish;
  const ui = await setup(data => new Promise(resolve => {finish = () => resolve(paidResult(data));}),
                         true, true, {});
  const pending = ui.send();
  await ui.stop();
  finish();
  await pending;
  assert.equal(ui.messages.length, 1);
  assert.equal(ui.calls[1].url, '/api/mod/stop');
});

const freshLab = {
  profile: 'private-greenhouse-continuous-v1', summary_only: false, ceiling_usd: '0.0016384',
  prompt: 'Sprawdź Spark C0DEC0DE'
};
function freshResponse(request) {
  const calls = ['BROWSER_PROPOSER', 'SYNTHESIZER'].map((role, i) => ({
    role, phase: i ? 'FINAL' : 'INITIAL', identity: 'EXACT_MATCH',
    cost_usd: i ? '0.0001408' : '0.0001232', request_sha256: (i ? 'e' : 'f').repeat(64)
  }));
  return {...response(request), cost_usd: '0.000264', ceiling_usd: freshLab.ceiling_usd,
    prior_record_sha256: null, automatic_retry: false, provider: 'openrouter',
    actions: ['FILL', 'PREVIEW', 'OPEN_DETAILS', 'RETURN'], browser_receipt_sha256: 'b'.repeat(64),
    generations: calls, agent_usage: {model: calls.map(c => ({...c, charged_usd: c.cost_usd,
      model: request.model, session_sha256: 'a'.repeat(64), turn_id_sha256: 'c'.repeat(64), state: 'OBSERVED'}))}};
}

test('continuous sends one host-bound request and accepts the sum of two billed calls', async () => {
  const ui = await setup(freshResponse, true, false, freshLab);
  assert.equal(ui.submit.textContent, 'Uruchom misję w Chromium');
  await ui.send();
  await ui.send();
  assert.equal(ui.calls.length, 1);
  assert.deepEqual(ui.calls[0].data, {id: 'a'.repeat(32), mode: 'AUTO', model: 'openai/gpt-4.1-mini',
    prompt: freshLab.prompt, browser_lab: freshLab.profile});
  assert.equal(ui.messages[1].text, 'unit response');
});

test('continuous refuses mixed scopes, missing funding and a raised ceiling', async () => {
  for (const change of [{summary_only: true}, {ceiling_usd: '0.002'}, {model: 'other'}]) {
    await assert.rejects(() => setup(freshResponse, true, false, {...freshLab, ...change}), /LAB_BUDGET_DENIED/);
  }
  const ui = await setup(freshResponse, true, false, {...freshLab, funded: false});
  await ui.send();
  assert.equal(ui.calls.length, 0);
});

test('continuous rejects a saved DOM, wrong session, partial execution or inconsistent spend', async () => {
  for (const mutate of [
    r => {r.prior_record_sha256 = 'f'.repeat(64);}, r => {r.actions.pop();}, r => {r.generations.pop();},
    r => {r.agent_usage.model[0].session_sha256 = 'e'.repeat(64);},
    r => {r.agent_usage.model[1].turn_id_sha256 = 'e'.repeat(64);},
    r => {r.agent_usage.model[1].state = 'UNKNOWN';}, r => {r.browser_receipt_sha256 = null;},
    r => {r.generations[0].role = 'SYNTHESIZER';}, r => {r.cost_usd = '0.0001408';},
    r => {r.agent_usage.model[0].charged_usd = '0.00011';}, r => {r.live44 = true;}
  ]) {
    const ui = await setup(data => {const result = freshResponse(data); mutate(result); return result;},
      true, false, freshLab);
    await ui.send();
    assert.equal(ui.messages.length, 1);
    assert.equal(ui.submit.disabled, true);
  }
});

test('continuous STOP blocks result and repeat submission', async () => {
  let resume;
  const ui = await setup(data => new Promise(resolve => {resume = () => resolve(freshResponse(data));}),
    true, false, freshLab);
  const pending = ui.send();
  await ui.stop();
  resume();
  await pending;
  await ui.send();
  assert.equal(ui.messages.length, 1);
  assert.deepEqual(ui.calls.map(c => c.url), ['/api/mod/chat', '/api/mod/stop']);
});
