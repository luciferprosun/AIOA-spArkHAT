const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
const markup = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const model = 'qwen/qwen4-35b-a3b';

class Element {
  constructor(id = '') {
    this.id = id;
    this.children = [];
    this.dataset = {};
    this.handlers = new Map();
    this.attributes = new Map();
    this.parts = new Map();
    this.classList = {add() {}, toggle() {}};
    this.value = this.textContent = '';
  }
  get options() { return this.children; }
  addEventListener(event, listener) { this.handlers.set(event, listener); }
  fire(event) { return this.handlers.get(event)?.({target: this, preventDefault() {}}); }
  setAttribute(name, value) { this.attributes.set(name, value); }
  getAttribute(name) { return this.attributes.get(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  replaceChildren(...children) { this.children = children; }
  append(...children) { children.forEach(child => this.appendChild(child)); }
  appendChild(child) { this.children.push(child); child.parentElement = this; }
  prepend(...children) { this.children.unshift(...children); }
  insertBefore(child) { this.appendChild(child); }
  after() {}
  closest(selector) { return selector === '[hidden]' ? null : new Element(); }
  focus() {}
  scrollIntoView() {}
  querySelectorAll() { return []; }
  querySelector(selector) {
    if (!this.parts.has(selector)) this.parts.set(selector, new Element());
    return this.parts.get(selector);
  }
  cloneNode() { return new Element(); }
}

async function openOwner({cached = true, loseStart = false} = {}) {
  const nodes = new Map([...markup.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [id, new Element(id)]));
  const get = id => nodes.get(id);
  for (const id of ['message-template', 'evidence-template']) get(id).content = {firstElementChild: new Element()};
  const modelSelects = ['primary-model', 'critic-1', 'critic-2', 'critic-3'].map((id, index) => {
    const node = get('mission-' + id);
    node.dataset.cplModel = String(index);
    const label = new Element();
    nodes.set(`label[for="${node.id}"]`, label);
    return node;
  });
  get('mission-knowledge').value = 'general';
  get('mission-direct-scope').value = 'TEST';
  get('cpl-cancel').disabled = get('cpl-verify').disabled = true;
  get('mission-catalog-role').children = Array.from({length: 4}, () => new Element());
  const document = {
    body: new Element(),
    getElementById: get,
    querySelector(selector) {
      if (selector.startsWith('#')) return get(selector.slice(1));
      if (!nodes.has(selector)) nodes.set(selector, new Element());
      return get(selector);
    },
    querySelectorAll(selector) { return selector === '[data-cpl-model]' ? modelSelects : []; },
    addEventListener() {},
    createElement() { return new Element(); },
  };
  const requests = [];
  const turns = new Map();
  const response = payload => ({ok: true, json: async () => payload});
  const catalog = {
    schema: 'aioa.openrouter-catalog.v1', authority: 'NONE', live_status: 'LIVE_NOT_AUTHORIZED',
    status: cached ? 'CATALOG_AVAILABLE' : 'CATALOG_HELD', retrieved_at: cached ? 'catalog revision' : null,
    models: cached ? [{id: model, name: 'Qwen proposal', price_class: 'PAID', proposal_selectable: true,
                       input_modalities: ['text'], output_modalities: ['text'], features: {},
                       context_length: 65536, pricing_usd: {}, supported_parameters: []}] : [],
    counts: {paid: 1, free: 0, unknown: 0},
  };
  async function fetch(url, options) {
    const body = options.body && JSON.parse(options.body);
    requests.push({url, body});
    if (url === '/api/session') return response({token: 'session', question_profile: true});
    assert.equal(options.headers['X-AIOA-Session-Token'], 'session');
    if (url === '/api/status') return response({
      question_profile: true, model: 'fixture/synthetic', available_models: ['fixture/synthetic'],
      openrouter_catalog: true, critical_loop: {mode: 'TEST', run_ids: []},
      assistant: {default_mode: 'plain', plain_chat: 'TEST'},
      direct_chat: {preferred_model: model, test_scope: 'TEST', live_status: 'HELD'},
      owner_model_control: {paid_test_model: model},
    });
    if (url === '/api/providers/openrouter/catalog') return response(catalog);
    if (url === '/api/review/scenario') return response({});
    if (url === '/api/chat') {
      const run_id = 'cpl-' + String(turns.size + 1).padStart(32, '0');
      const cpl = body.mode === 'cpl';
      const scope = body.execution_scope || 'TEST';
      const planned = {
        run_id, plan_hash: 'plan-hash', execution_status: 'PLANNED', transport: 'LOCAL_HTTP_FIXTURE',
        plan: {
          scope, prompt: body.prompt, models: Array(cpl ? 4 : 1).fill(body.model_selection.primary),
          roles: cpl ? ['Logic', 'Safety', 'Evidence'] : [], evidence: '{}',
          contract_version: cpl ? 'cpl-1plus3plus1-v1' : 'direct-chat-v1',
          expected_generation_requests: cpl ? 5 : 1,
          cost: {published_rate_estimate_usd: '0.001413120'},
        },
        reviews: [], generation_requests: 0, evidence_chain: {}, provider_results: [],
        ...(scope === 'TEST' && {nonce: 'one-use-test'}),
      };
      turns.set(run_id, planned);
      return response({mode: body.mode, transcript: null, status: scope === 'LIVE' ? 'HELD' : 'PLANNED',
                       [cpl ? 'cpl' : 'direct_chat']: planned});
    }
    if (url === '/api/cpl/start') {
      const planned = turns.get(body.run_id);
      assert.equal(planned.plan.scope, 'TEST');
      assert.equal(body.nonce, 'one-use-test');
      const result = {...planned, generation_requests: 1, execution_status: loseStart ? 'ANSWERING' : 'COMPLETED',
        final_answer: loseStart ? null : 'Local TEST fixture heard ' + planned.plan.prompt,
        provider_results: loseStart ? [] : [{requested_model: model, transport_scope: 'TEST', fixture_request_id: 'local-fixture-1'}]};
      turns.set(body.run_id, result);
      if (loseStart) throw new Error('lost TEST acknowledgment');
      return response(result);
    }
    if (url === '/api/cpl/cancel') {
      const result = {...turns.get(body.run_id), execution_status: 'CANCELLED', final_answer: null, provider_results: []};
      turns.set(body.run_id, result);
      return response(result);
    }
    assert.match(url, /^\/api\/cpl\/runs\/cpl-[a-f0-9]{32}$/);
    return response(turns.get(url.split('/').at(-1)));
  }
  vm.runInNewContext(source, {
    document, location: {pathname: '/'}, fetch, AbortSignal,
    setTimeout: () => 1, clearTimeout() {}, addEventListener() {},
    Option: class extends Element {
      constructor(textContent, value) { super(); Object.assign(this, {textContent, value}); }
    },
    AIOAMetaMissions: {createMissionClient: () => ({})},
    AIOAAgentMissions: {createAgentClient: () => ({}), mountCodingPanel: () => null},
  });
  await new Promise(resolve => setImmediate(resolve));
  return {get, requests};
}

test('Native coding composer sends the enrolled model with only the exact CODING fields', async () => {
  const sent = await sendModularTurn({managedCodingModel: model});
  assert.deepEqual(sent, {id: '1'.repeat(32), prompt: 'Add the duration utility.', model, mode: 'CODING'});
});

test('Nosana sends the exact qualification prompt without Agent workspace or mission fields', async () => {
  const sent = await sendModularTurn({nosana: true});
  assert.deepEqual(sent, {id: '1'.repeat(32), prompt: 'Reply with the single word Juniper.',
    model: 'nosana/demo', mode: 'DIRECT_CHAT'});
});

async function sendModularTurn({managedCodingModel, nosana = false}) {
  const modelId = nosana ? 'nosana/demo' : model;
  const nodes = [];
  const makeNode = () => {
    const node = new Element();
    node.add = option => node.append(option);
    nodes.push(node);
    return node;
  };
  const composer = makeNode();
  const prompt = makeNode();
  const send = makeNode();
  const log = makeNode();
  const modelRow = {id: modelId, name: modelId, price_class: 'PAID', pricing_usd: {},
    agent_supported: !nosana, ...(nosana && {provider: 'nosana'})};
  let submitted;
  const mount = source.slice(source.indexOf('async function mountModularChat()'),
    source.indexOf('async function bootstrap()'));
  await vm.runInNewContext(mount + '\nmountModularChat()', {
    location: {pathname: managedCodingModel ? '/coding' : '/console'},
    document: {body: makeNode(), createElement: makeNode, querySelector: () => send},
    elements: {composer, promptInput: prompt, chatLog: log},
    Option: class extends Element {
      constructor(textContent, value) { super(); Object.assign(this, {textContent, value}); }
    },
    jsonFetch: async (url, options) => {
      if (url === '/api/mod/status') return {
        transport: 'LIVE', managed_coding_model: managedCodingModel, modes: {SWARM: nosana ? 'READY' : 'HELD'},
        unified: {knowledge: [], cpl: {roles: []}, output_tokens: {}},
        ...(nosana && {agent_workspace: {documents: true}}),
      };
      if (url === '/api/mod/models') return {models: [modelRow]};
      if (url === '/api/mod/connections') return {services: []};
      if (url === '/api/mod/mission') return null;
      assert.equal(url, '/api/mod/chat');
      submitted = JSON.parse(options.body);
      return {model: modelId, reply: 'Fixture reply', state: 'TEST'};
    },
    mountAgentWorkspace: () => ({
      panel: makeNode(), show() {}, setSending() {}, clearSelection() {}, showResult() {},
      selection() { assert.fail('Qualification read the Agent workspace selection'); },
    }),
    mountAutonomousMission: () => ({
      configuration: makeNode(), isActive: () => false, setModels() {},
      selection() { assert.fail('Qualification read the autonomous mission selection'); },
    }),
    modularSessionStorage: null, crypto: {randomUUID: () => '1'.repeat(32)},
    addMessage: makeNode, renderChatMarkdown() {}, setInterval() {}, clearInterval() {},
  });
  await new Promise(resolve => setImmediate(resolve));
  const select = nodes.find(node => node.id === 'modular-model');
  select.value = modelId;
  select.fire('change');
  prompt.value = nosana ? 'Reply with the single word Juniper.' : 'Add the duration utility.';
  await composer.handlers.get('submit')({preventDefault() {}, stopImmediatePropagation() {}});
  return submitted;
}

test('owner composer defaults to Plain Chat and uses the same transcript and model', async () => {
  const {get, requests} = await openOwner({cached: false});
  assert.equal(get('assistant-mode').value, 'plain');
  assert.equal(get('mission-primary-model').value, model);
  assert.equal(get('assistant-submit').textContent, 'Wyślij / Send');
  assert.equal(get('cpl-panel').hidden, true);
  assert.equal(get('mission-critic-1').hidden, true);
  for (const message of ['Dowolna wiadomość o zimie.', '/literalne pytanie o poprzednią wiadomość']) {
    get('prompt-input').value = message;
    await get('composer').fire('submit');
    assert.equal(get('prompt-input').value, '');
    const answer = get('chat-log').children.at(-1);
    assert.match(answer.querySelector('.message-role').textContent, /local TEST fixture/);
    assert.equal(answer.querySelector('.message-body').textContent, 'Local TEST fixture heard ' + message);
  }
  const plans = requests.filter(row => row.url === '/api/chat');
  assert.deepEqual(plans.map(row => Object.keys(row.body.model_selection).sort()),
                   Array(2).fill(['catalog_retrieved_at', 'primary']));
  assert.equal(requests.filter(row => row.url === '/api/cpl/start').length, 2);
  get('assistant-mode').value = 'cpl';
  get('assistant-mode').fire('change');
  assert.equal(get('cpl-panel').hidden, false);
  assert.equal(get('mission-critic-1').hidden, false);
  assert.equal(get('mission-primary-model').value, model);
  assert.equal(get('chat-log').children.length, 4);
});

test('explicit LIVE retains the input and uses only proposal preview', async () => {
  const {get, requests} = await openOwner();
  get('mission-direct-scope').value = 'LIVE';
  get('mission-direct-scope').fire('change');
  get('prompt-input').value = 'Please keep this text while LIVE is held.';
  await get('composer').fire('submit');
  assert.equal(get('prompt-input').value, 'Please keep this text while LIVE is held.');
  assert.match(get('mission-submit-status').textContent, /LIVE is held.*protected owner approval.*Indicative/);
  assert.equal(get('chat-log').children.length, 0);
  assert.deepEqual(requests.filter(row => row.body).map(row => row.url), ['/api/chat']);
});

test('explicit CPL previews its five-call plan and preserves the Plain Chat HAT choice', async () => {
  const {get, requests} = await openOwner();
  get('mission-memory').checked = false;
  get('mission-memory').fire('change');
  get('assistant-mode').value = 'cpl';
  get('assistant-mode').fire('change');
  assert.equal(get('mission-memory').checked, true);
  get('prompt-input').value = 'A request for the three CPL critics.';
  await get('composer').fire('submit');
  assert.equal(get('cpl-start').disabled, false);
  assert.match(get('cpl-plan-preview').textContent, /"expected_generation_requests": 5/);
  assert.deepEqual(requests.filter(row => row.body).map(row => row.url), ['/api/chat']);
  assert.deepEqual(requests.at(-1).body.model_selection.critics, [null, null, null]);
  get('assistant-mode').value = 'plain';
  get('assistant-mode').fire('change');
  assert.equal(get('mission-memory').checked, false);
});

test('lost TEST start acknowledgment reads the original turn and STOP cancels it', async () => {
  const {get, requests} = await openOwner({loseStart: true});
  get('prompt-input').value = 'A TEST message with a lost acknowledgment.';
  await get('composer').fire('submit');
  assert.equal(get('mission-stop').disabled, false);
  assert.ok(requests.some(row => row.url.startsWith('/api/cpl/runs/')));
  get('mission-stop').fire('click');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(get('mission-stop').disabled, true);
  assert.equal(get('prompt-input').value, 'A TEST message with a lost acknowledgment.');
  assert.match(get('mission-submit-status').textContent, /TEST cancelled/);
  assert.deepEqual(requests.filter(row => row.body).map(row => row.url),
                   ['/api/chat', '/api/cpl/start', '/api/cpl/cancel']);
});
