import assert from 'node:assert/strict';
import {readFile, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {readOperatorPipe} from './live34d_operator_pipe.mjs';

// Use a single new tab on an existing local Chromium DevTools instance.
const [origin, operatorSource, evidence, debugPort = '9222', profileCheck] = process.argv.slice(2);
assert.match(origin ?? '', /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
assert.match(debugPort, /^[1-9]\d{0,4}$/);
assert.ok(operatorSource && evidence);
const privateProfile = operatorSource !== '-';
const catalogCheck = profileCheck === 'catalog-fixture';
const readinessCheck = profileCheck === 'private-chat-readiness';
const productCheck = profileCheck === 'functional-product';
const zenodoCheck = profileCheck === 'live34d-zenodo';
const ownerModelCheck = profileCheck === 'owner-model-control' || productCheck;
const operator = zenodoCheck ? readOperatorPipe(operatorSource) : privateProfile
  ? /^AIOA_QUESTION_TOKEN=([a-f0-9]{64})\n$/.exec(await readFile(operatorSource, 'ascii'))?.[1] : null;
if (privateProfile && !operator) throw new Error('Invalid TEST operator file');
assert.equal(typeof WebSocket, 'function', 'Use Node.js 22 or newer for the DevTools WebSocket');
process.umask(0o077);

const endpoint = `http://127.0.0.1:${debugPort}/json/version`;
const discovery = await fetch(endpoint, {signal: AbortSignal.timeout(3000)});
assert.equal(discovery.status, 200, 'Chromium did not expose DevTools for this test profile');
const {Browser: browser, webSocketDebuggerUrl} = await discovery.json();
assert.match(browser, /Chrome\/|Chromium\//);
const debuggerUrl = new URL(webSocketDebuggerUrl);
assert.equal(debuggerUrl.origin, new URL(endpoint.replace(/^http:/, 'ws:')).origin);
assert.equal(debuggerUrl.username, '');
assert.equal(debuggerUrl.password, '');
assert.equal(debuggerUrl.search + debuggerUrl.hash, '');
assert.match(debuggerUrl.pathname, /^\/devtools\/browser\/[A-Za-z0-9-]+$/);
const socket = new WebSocket(debuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener('open', resolve, {once: true});
  socket.addEventListener('error', () => reject(new Error('DevTools connection failed')), {once: true});
});

let command = 0, session;
let interceptionFailure;
const pending = new Map(), posts = [], errors = [], external = [], catalogReads = [];
const chatResponses = [];
let sessionRequests = 0, authentication = 0;
const documentId = Math.random().toString(36).slice(2);

function cdp(method, params = {}, targetSession) {
  const id = ++command;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`Timed out: ${method}`));
    }, 5000);
    pending.set(id, {resolve, reject, timer, method});
    socket.send(JSON.stringify({id, method, params, sessionId: targetSession}));
  });
}

socket.addEventListener('message', ({data}) => {
  const value = JSON.parse(data);
  if (value.id && pending.has(value.id)) {
    const {resolve, reject, timer, method} = pending.get(value.id);
    clearTimeout(timer);
    pending.delete(value.id);
    if (value.error) reject(new Error(`DevTools refused ${method}`));
    else resolve(value.result);
    return;
  }
  if (!session || value.sessionId !== session) return;
  const {params} = value;
  const checked = promise => promise.catch(error => { interceptionFailure = error; });
  if (value.method === 'Fetch.requestPaused') {
    const url = new URL(params.request.url);
    if (zenodoCheck && url.href === origin + '/api/mod/chat' && params.responseStatusCode) {
      // Hold delivery of the real Core response long enough to check busy controls.
      void checked(cdp('Fetch.getResponseBody', {requestId: params.requestId}, session).then(({body, base64Encoded}) => {
        const result = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body);
        chatResponses.push({id: params.requestId, status: params.responseStatusCode, result});
      }));
    } else if (zenodoCheck && url.origin === origin && operator) {
      const headers = Object.entries(params.request.headers)
        .filter(([name]) => name.toLowerCase() !== 'authorization')
        .map(([name, value]) => ({name, value}));
      headers.push({name: 'Authorization', value: 'Basic ' + Buffer.from('operator:' + operator).toString('base64')});
      void checked(cdp('Fetch.continueRequest', {requestId: params.requestId, headers}, session));
    } else if (url.origin === origin || ['data:', 'blob:', 'about:'].includes(url.protocol)) {
      void checked(cdp('Fetch.continueRequest', {requestId: params.requestId}, session));
    } else {
      external.push(url.origin);
      void checked(cdp('Fetch.failRequest', {requestId: params.requestId, errorReason: 'BlockedByClient'}, session));
    }
  } else if (value.method === 'Fetch.authRequired') {
    const challenge = params.authChallenge;
    const allow = operator && challenge.source === 'Server'
      && new URL(challenge.origin).origin === origin
      && challenge.scheme.toLowerCase() === 'basic' && challenge.realm === 'AIOA private question';
    if (allow) authentication += 1;
    void checked(cdp('Fetch.continueWithAuth', {requestId: params.requestId, authChallengeResponse: allow
      ? {response: 'ProvideCredentials', username: 'operator', password: operator}
      : {response: 'CancelAuth'}}, session));
  } else if (value.method === 'Network.requestWillBeSent') {
    const url = new URL(params.request.url);
    if (url.origin !== origin) return;
    if (url.pathname === '/api/session') sessionRequests += 1;
    if (url.pathname.startsWith('/api/providers/openrouter/')) catalogReads.push([params.request.method, url.pathname]);
    if (params.request.method === 'POST') posts.push(url.pathname);
  } else if (value.method === 'Runtime.exceptionThrown') {
    errors.push(params.exceptionDetails.text);
  } else if (zenodoCheck && value.method === 'Runtime.consoleAPICalled' && params.type === 'error') {
    errors.push('Browser console error');
  }
});

const call = (method, params) => cdp(method, params, session);
async function evaluate(expression) {
  const {result, exceptionDetails} = await call('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true});
  if (exceptionDetails) throw new Error('Browser assertion expression failed');
  return result.value;
}
async function until(check, label) {
  for (let attempt = 0; attempt < 115; attempt += 1) {
    if (interceptionFailure) throw interceptionFailure;
    const result = await (typeof check === 'function' ? check() : evaluate(check));
    if (result) return result;
    await delay(100);
  }
  throw new Error(label);
}
const selector = value => `document.querySelector(${JSON.stringify(value)})`;
const click = value => evaluate(`${selector(value)}.click()`);
const read = (value, member = 'textContent') => evaluate(`${selector(value)}.${member}`);
const change = (value, member, next) => evaluate(`
  (() => {
    const node = ${selector(value)};
    node.${member} = ${JSON.stringify(next)};
    node.dispatchEvent(new Event('input', {bubbles: true}));
    node.dispatchEvent(new Event('change', {bubbles: true}));
  })()`);
async function viewport(width, height, mobile = false) {
  await call('Emulation.setDeviceMetricsOverride', {
    width, height, screenWidth: width, screenHeight: height, mobile, deviceScaleFactor: 1,
  });
  await call('Emulation.setTouchEmulationEnabled', {enabled: mobile});
}
async function screenshot(name, anchor) {
  await evaluate('document.fonts.ready.then(() => true)');
  if (anchor) {
    const {root} = await call('DOM.getDocument', {depth: 0});
    const {nodeId} = await call('DOM.querySelector', {nodeId: root.nodeId, selector: anchor});
    assert.ok(nodeId, 'Screenshot anchor was not found');
    await call('DOM.scrollIntoViewIfNeeded', {nodeId});
  } else {
    await evaluate('window.scrollTo(0, 0)');
  }
  const {data} = await call('Page.captureScreenshot', {format: 'png', fromSurface: true});
  await writeFile(join(evidence, name), Buffer.from(data, 'base64'));
}
async function keyboardOpen(nav) {
  await evaluate(`${selector(nav)}.focus()`);
  assert.equal(await evaluate(`document.activeElement === ${selector(nav)}`), true, 'Module control was not focusable');
  const enter = {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13};
  await call('Input.dispatchKeyEvent', {type: 'keyDown', text: '\r', ...enter});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', ...enter});
}

const {targetId} = await cdp('Target.createTarget', {url: 'about:blank'});

async function qualifyZenodo() {
  assert.ok(privateProfile);
  const prompt = '#prompt-input';
  const send = '#assistant-submit';
  const log = '#chat-log';
  const clarification = 'Enter one specific title or search term for Zenodo.';
  const turns = [
    {prompt: 'Find my research LuciferSun Constant on Zenodo. Search the internet, read the original sources and provide the title, version, DOI and direct link.',
      state: 'WEB_USED', visible: 'Observed fixture title'},
    {prompt: 'Search Zenodo for LSC and translate it into German.',
      state: 'NEEDS_SCOPE', visible: clarification},
  ];
  await until("Boolean(document.querySelector('.modular-console'))", 'Modular console did not open');
  for (const [index, turn] of turns.entries()) {
    await evaluate(`${selector(prompt)}.focus()`);
    await call('Input.insertText', {text: turn.prompt});
    await until(`!${selector(send)}.disabled`, 'Send stayed disabled before dispatch');
    const {x, y} = await evaluate(`(() => {
      const node = ${selector(send)};
      node.scrollIntoView({block: 'center'});
      const rect = node.getBoundingClientRect();
      return {x: rect.x + rect.width / 2, y: rect.y + rect.height / 2};
    })()`);
    await call('Input.dispatchMouseEvent', {type: 'mousePressed', button: 'left', clickCount: 1, x, y});
    await call('Input.dispatchMouseEvent', {type: 'mouseReleased', button: 'left', clickCount: 1, x, y});
    await until(`${selector(send)}.disabled && ${selector(prompt)}.readOnly`, 'Send did not enter the busy state');
    const {id, status, result} = await until(() => chatResponses[index], 'No Core response to the form submission');
    assert.equal(status, 200);
    assert.equal(result.state, turn.state);
    if (index === 0) {
      assert.equal(result.generation_state, 'NOT_REQUESTED');
      assert.deepEqual(result.sources, ['https://zenodo.org/records/42', 'https://zenodo.org/records/43']);
      assert.deepEqual(result.page_reads.map(page => page.url), result.sources);
      assert.ok(result.page_reads.every(page => /^[0-9a-f]{64}$/.test(page.receipt_sha256)));
    } else {
      assert.equal(result.reason, 'ZENODO_QUERY_SELECTION_REQUIRED');
      assert.equal(result.execution, undefined);
    }
    await call('Fetch.continueRequest', {requestId: id});
    await until(`!${selector(prompt)}.readOnly && ${selector(log)}.innerText.includes(${JSON.stringify(turn.visible)})`,
      'The real response did not render or Send stayed busy');
    assert.ok((await read(log, 'innerText')).includes(turn.prompt), 'The owner turn disappeared');
    assert.equal(await read(prompt, 'value'), index === 0 ? '' : turn.prompt);
  }
  assert.equal(await read(send, 'disabled'), false, 'Send did not recover after clarification');
  await delay(800);
  assert.equal(interceptionFailure, undefined);
  assert.deepEqual(posts, ['/api/mod/chat', '/api/mod/chat']);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await screenshot('live34d-clarification.png');
  return {browser, profile: 'LIVE34D_FIXTURE_TRANSPORT', origin,
    submissions: chatResponses.map(({status, result}) => ({status, state: result.state})),
    retained_turns: 2, busy_cleanup: true, no_redispatch: true,
    browser_errors: errors.length, outside_origin_requests: external.length};
}

async function qualifyReadiness() {
  assert.ok(privateProfile);
  await until("document.querySelector('#view-title')?.textContent === 'Approvals' && !document.querySelector('#mission-chat-readiness')?.hidden",
    'Private readiness did not open');
  assert.equal(await read('#mission-chat-readiness-state'), 'HELD');
  assert.match(await read('#mission-chat-readiness-reason'), /zero all-in cost/);
  const gates = await read('#mission-chat-readiness-gates');
  assert.match(gates, /liquid\/lfm-3-1\.7b:free/);
  assert.match(gates, /MODEL_SELECTED/);
  assert.match(gates, /CREDENTIAL_BOUND/);
  assert.match(gates, /CPL calls for one planned question5/);
  assert.match(gates, /Verified maximumHELD/);
  assert.equal(await read('#mission-chat-readiness-start', 'disabled'), true);
  await click('#mission-chat-readiness-start');
  await click('#mission-chat-readiness summary');
  assert.match(await read('#mission-chat-readiness-limits'), /512 \/ 512 \/ 512/);
  await screenshot('readiness-desktop.png');
  await viewport(390, 844, true);
  assert.ok(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
  await screenshot('readiness-mobile.png');
  await click('#mission-menu');
  await click('[data-view="assistant"]');
  assert.equal(await read('#assistant-submit', 'disabled'), true);
  assert.equal(await read('#cpl-start', 'disabled'), true);
  await click('#mission-menu');
  await click('[data-mission-page="approvals"]');
  assert.equal(await read('#mission-chat-readiness-state'), 'HELD');
  assert.equal(sessionRequests, 1);
  assert.deepEqual(posts, []);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  return {browser, profile: 'PRIVATE_CHAT_READINESS', origin, target_id: targetId,
    status: 'HELD', credential: 'CREDENTIAL_BOUND', dispatch: false, planned_cpl_calls: 5,
    viewport: ['1440x900', '390x844'], browser_errors: errors.length, posts: posts.length,
    outside_origin_requests: external.length};
}

async function qualifyOwnerModelControl() {
  assert.ok(privateProfile);
  const model = productCheck ? 'qwen/qwen4-35b-a3b' : 'liquid/lfm-3-1.7b:free';
  const mainCatalog = '#assistant-view #mission-owner-catalog #mission-openrouter-catalog';
  const results = '#mission-catalog-models';
  await until(`Boolean(${selector(mainCatalog)}) && document.querySelector('#mission-catalog-state').textContent === 'CATALOG_AVAILABLE'`,
    'No real catalog on the Mission Control home screen');
  assert.match(await read('#mission-catalog-provenance'), /OPENROUTER .*https:\/\/openrouter.ai/);
  assert.equal(await read('#mission-catalog-auth'), 'AUTHENTICATION_VERIFIED');
  assert.equal(await read('#mission-live-status'), 'LIVE HELD');
  assert.equal(await read('#mission-catalog-execution'), 'LOCAL TEST ONLY');
  assert.ok(await evaluate("document.fonts.check('700 16px CosmicHeading')"));
  await change('#mission-catalog-price', 'value', productCheck ? 'PAID' : 'FREE');
  await change('#mission-catalog-search', 'value', model);
  assert.equal(await read(`${results} code`), model);
  await click(`${results} button`);
  assert.equal(await read('#mission-primary-model', 'value'), model);
  assert.equal(await read('#mission-critic-1', 'value'), '');
  await screenshot('owner-model-desktop.png');
  await viewport(390, 844, true);
  assert.ok(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
  await change('#mission-catalog-role', 'value', '1');
  await click(`${results} button`);
  assert.equal(await read('#mission-critic-1', 'value'), model);
  await screenshot('owner-model-mobile.png', '#mission-owner-catalog');
  await viewport(1440, 900);
  await change('#mission-catalog-search', 'value', '');
  await change('#mission-catalog-price', 'value', 'PAID');
  const paid = await read(`${results} li:has(button:enabled) code`);
  assert.notEqual(paid, model);
  await change('#mission-critic-2', 'value', paid);
  await change('#prompt-input', 'value', 'How can I verify a claim from its source?');
  await click('[data-mission-page="providers"]');
  assert.ok(await evaluate("Boolean(document.querySelector('#mission-module-panels #mission-openrouter-catalog'))"));
  await click('[data-mission-page="knowledge"]');
  if (productCheck) await until("document.querySelector('#mission-module-status').textContent.includes('Dated references')",
    'Private knowledge registry did not load');
  await click('[data-view="assistant"]');
  assert.ok(await evaluate(`Boolean(${selector(mainCatalog)})`));
  assert.equal(await read('#mission-catalog-price', 'value'), 'PAID');
  assert.equal(await read('#mission-primary-model', 'value'), model);
  assert.equal(await read('#mission-critic-2', 'value'), paid);
  assert.equal(await read('#prompt-input', 'value'), 'How can I verify a claim from its source?');
  if (productCheck) await change('#mission-knowledge', 'value', 'german-law');
  assert.deepEqual(posts, []);
  await click('#assistant-submit');
  await until("document.querySelector('#cpl-state').textContent === 'HELD'", 'Paid critic did not stay held');
  assert.match(await read('#cpl-request-status'), /rates or fees outside the TEST policy/);
  assert.equal(await read('#cpl-start', 'disabled'), true);
  await change('#mission-critic-2', 'value', '');
  await click('#assistant-submit');
  await until("document.querySelector('#cpl-state').textContent === 'PLANNED' && !document.querySelector('#cpl-start').disabled",
    'Exact owner TEST plan is unavailable');
  const plan = await evaluate("JSON.parse(document.querySelector('#cpl-plan-preview').textContent).plan");
  assert.deepEqual(plan.models, Array(4).fill(model));
  assert.equal(plan.scope, 'TEST');
  assert.equal(Number(plan.cost.upper_bound_usd), 0);
  const evidenceContext = JSON.parse(plan.evidence);
  assert.equal(evidenceContext.owner_model_test_binding.transport, 'LOCAL_HTTP_FIXTURE');
  if (productCheck) {
    assert.equal(evidenceContext.knowledge.profile, 'german-law');
    assert.equal(evidenceContext.hat.name, 'research');
    assert.match(await read('#mission-paid-plan'), /alibaba/);
    assert.match(await read('#mission-paid-plan'), /HELD/);
    assert.equal(evidenceContext.owner_model_test_binding.paid_review.dispatch_allowed, false);
    await screenshot('paid-plan-desktop.png', '#mission-exact-plan');
  }
  await change('#mission-critic-1', 'value', paid);
  assert.equal(await read('#cpl-start', 'disabled'), true);
  assert.deepEqual(posts, ['/api/chat', '/api/chat']);
  assert.equal(sessionRequests, 1);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  await call('Page.reload', {});
  await until(`Boolean(${selector(mainCatalog)}) && document.querySelector('#mission-catalog-state').textContent === 'CATALOG_AVAILABLE'
      && document.querySelector('#cpl-state').textContent === 'NOT_STARTED'`, 'Clean owner preview did not open');
  assert.equal(await read('#mission-primary-model', 'value'), '');
  assert.equal(await read('#cpl-start', 'disabled'), true);
  return {browser, profile: productCheck ? 'FUNCTIONAL_PRODUCT_TEST' : 'OWNER_MODEL_CONTROL_TEST', origin, target_id: targetId,
    catalog: 'OPENROUTER', catalog_on_main_screen: true, selectable_optional_critics: true,
    paid_critic: 'HELD', model, authorized_start_requests: 0, shared_session_during_navigation: true,
    ...(productCheck ? {exact_paid_quote_in_test_plan: true, knowledge_memory_in_same_plan: true} : {}),
    clean_owner_view: true,
    viewport: ['1440x900', '390x844'], browser_errors: errors.length, outside_origin_requests: external.length};
}

async function qualifyConversation() {
  assert.equal(await read('#view-title'), 'Mission Control');
  assert.equal(await read('#mission-live-status'), 'LIVE HELD');
  await evaluate(`window.frontendQualificationId = ${JSON.stringify(documentId)}`);
  assert.ok(await evaluate("document.fonts.check('700 16px CosmicHeading') && document.fonts.check('400 14px CosmicBody') && document.fonts.check('400 11px CosmicMono')"));
  assert.equal(await evaluate("document.querySelector('.mission-brand-mark').complete && document.querySelector('.mission-brand-mark').naturalWidth > 0"), true);
  assert.ok(await evaluate("document.querySelector('#prompt-input').getBoundingClientRect().top < window.innerHeight"), 'The desktop composer was below the viewport');
  await screenshot('desktop.png');

  if (catalogCheck) {
    assert.ok(privateProfile);
    await click('[data-mission-page="providers"]');
    await until("document.querySelector('#mission-catalog-note').textContent.includes('REFRESH_REQUIRED') || document.querySelector('#mission-catalog-state').textContent === 'CATALOG_AVAILABLE'", 'No initial catalog status');
    assert.deepEqual(catalogReads, [['GET', '/api/providers/openrouter/catalog']]);
    await click('#mission-catalog-refresh');
    await until("document.querySelector('#mission-catalog-state').textContent === 'CATALOG_AVAILABLE'", 'Catalog fixture did not load');
    assert.match(await read('#mission-catalog-provenance'), /FIXTURE/);
    assert.equal(await read('#mission-catalog-auth'), 'AUTHENTICATION_FIXTURE');
    assert.equal(await evaluate("document.querySelectorAll('#mission-catalog-models > li').length"), 4);
    await change('#mission-catalog-price', 'value', 'PAID');
    assert.equal(await evaluate("document.querySelectorAll('#mission-catalog-models > li').length"), 1);
    assert.match(await read('#mission-catalog-models'), /fixture\/cedar/);
    await change('#mission-catalog-parameter', 'value', 'tools');
    assert.equal(await read('#mission-catalog-match-count'), 'No matches');
    await change('#mission-catalog-price', 'value', '');
    assert.match(await read('#mission-catalog-models'), /fixture\/aurora:free/);
    await click('#mission-catalog-models li button');
    await change('#mission-catalog-parameter', 'value', '');
    await click('#mission-catalog-review-roles');
    assert.equal(await read('#mission-primary-model', 'value'), 'fixture/aurora:free');
    await change('#mission-critic-1', 'value', 'fixture/cedar');
    await change('#mission-critic-2', 'value', 'fixture/delta:free');
    await change('#mission-catalog-search', 'value', 'sable');
    assert.match(await read('#mission-catalog-models'), /fixture\/sable/);
    await change('#mission-critic-3', 'value', 'fixture/sable');
    await change('#mission-catalog-search', 'value', '');
    assert.match(await read('#mission-swarm-state'), /4 SELECTED_FOR_PROPOSAL/);
    assert.deepEqual(posts, []);
    assert.deepEqual(catalogReads, [['GET', '/api/providers/openrouter/catalog'], ['GET', '/api/providers/openrouter/catalog/refresh']]);
    await screenshot('openrouter-selector-desktop.png');
    await viewport(390, 844, true);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth"), true);
    await evaluate("document.querySelector('#mission-swarm-option').scrollIntoView()");
    const {data} = await call('Page.captureScreenshot', {format: 'png', fromSurface: true});
    await writeFile(join(evidence, 'openrouter-selector-mobile.png'), Buffer.from(data, 'base64'));
    await viewport(1440, 900);
    await click('[data-view="assistant"]');
  }

  const prompt = privateProfile ? 'How should this TEST workspace distinguish an advisory draft from approved knowledge?'
    : 'Describe which dated sources this TEST plan contains and which limits apply to their use.';
  if (!privateProfile) await until("!document.querySelector('#review-scenario-title').textContent.includes('Loading')", 'The dated review did not load');
  await change('#prompt-input', 'value', prompt);
  await change('#mission-knowledge', 'value', 'german-law');
  await change('#mission-memory-update', 'checked', true);
  await keyboardOpen('[data-mission-page="knowledge"]');
  await until("document.activeElement?.id === 'view-title' && document.querySelector('#view-title').textContent === 'Knowledge Chats'", 'Knowledge navigation is unavailable');
  await click('[data-mission-page="memory"]');
  await click('[data-view="assistant"]');
  assert.equal(await read('#prompt-input', 'value'), prompt);
  assert.equal(await read('#mission-knowledge', 'value'), 'german-law');
  assert.equal(await read('#mission-memory-update', 'checked'), true);
  const before = posts.length;
  if (privateProfile) {
    await click('#assistant-submit');
    await until("document.querySelector('#cpl-request-status').textContent.includes('German Law retrieval is held')", 'Missing source did not hold the request');
    assert.equal(posts.length, before);
    await change('#mission-knowledge', 'value', 'general');
    assert.equal(await read('#mission-memory', 'checked'), true);
    assert.equal(await read('#mission-critic-1', 'disabled'), !catalogCheck);
    await change('#mission-memory', 'checked', false);
    await click('#assistant-submit');
    await until("document.querySelector('#cpl-request-status').textContent.includes('includes session Memory HAT')", 'Pinned Memory HAT was silently omitted');
    assert.equal(posts.length, before);
    await change('#mission-memory', 'checked', true);
  } else {
    assert.match(await read('#mission-knowledge-state'), /dated references/);
    await change('#mission-memory', 'checked', true);
    await click('#assistant-submit');
    await until("document.querySelector('#cpl-request-status').textContent.includes('no selectable Memory HAT context')", 'Unbound Memory HAT did not remain held');
    assert.equal(posts.length, before);
    await change('#mission-memory', 'checked', false);
    await change('#mission-primary-model', 'value', 'fixture/synthetic');
    assert.equal(await read('#cpl-models', 'value'), Array(4).fill('fixture/synthetic').join('\n'));
  }
  await change('#mission-tool-choices input[value="read"]', 'checked', true);
  await click('#assistant-submit');
  await until("document.querySelector('#cpl-request-status').textContent.includes('separately enrolled mission profile')", 'Tool request did not stay held');
  assert.equal(posts.length, before);
  await change('#mission-tool-choices input[value="read"]', 'checked', false);

  await click('#assistant-submit');
  await until("document.querySelector('#cpl-state').textContent === 'PLANNED' && !document.querySelector('#cpl-start').disabled", 'Exact CPL plan is unavailable');
  const run = await evaluate("JSON.parse(document.querySelector('#cpl-plan-preview').textContent).plan");
  assert.equal(run.prompt, prompt);
  assert.equal(run.scope, 'TEST');
  assert.equal(run.models.length, 4);
  if (catalogCheck) {
    assert.deepEqual(run.models, Array(4).fill('fixture/synthetic'));
    assert.match(await read('#mission-swarm-state'), /4 SELECTED_FOR_PROPOSAL/);
  }
  assert.equal(run.roles.length, 3);
  assert.equal(Number(run.cost.upper_bound_usd), 0);
  if (privateProfile) assert.equal(JSON.parse(run.evidence).scope, 'SESSION_ADVISORY_ONLY');
  else assert.match(run.evidence, /DE-MILOV5-2025/);
  assert.equal(posts.filter(path => path === '/api/cpl/start').length, 0);
  await click('[data-view="review"]');
  await click('[data-view="assistant"]');
  assert.equal(await read('#cpl-start', 'disabled'), false);
  await click('#cpl-start');
  await until("document.querySelector('#cpl-state').textContent === 'COMPLETED'", 'CPL TEST did not complete');
  assert.match(await read('#cpl-run-id'), /requests 5\/5/);
  assert.equal(await evaluate("Array.from(document.querySelectorAll('[data-mission-stage]')).every(node => node.dataset.complete === 'true')"), true);
  await click('[data-mission-page="memory-review"]');
  assert.equal(await evaluate("document.querySelectorAll('#mission-critics details').length"), 3);
  assert.notEqual(await read('#mission-draft-text'), await read('#mission-revision-text'));
  assert.equal(await read('#mission-comparison-text', 'hidden'), false);
  assert.match(await read('#mission-proposal-summary'), /Local proposal outline/);
  assert.equal(await read('#mission-save-patch', 'disabled'), true);
  await screenshot('review-memory.png');

  await click('[data-view="review"]');
  await click('#mission-evidence-verify');
  await until("document.querySelector('#mission-evidence-summary').textContent === 'Core verified the retained evidence.'", 'Evidence readback failed');
  if (!privateProfile) {
    await until("!document.querySelector('#review-scenario-title').textContent.includes('Loading')", 'The dated review did not load');
    await click('#load-stale');
    await click('#run-review');
    await until("document.querySelector('#review-evidence-digest').textContent.length === 64", 'Dated evidence review did not complete');
  }

  await viewport(390, 844, true);
  await click('#mission-menu');
  await click('[data-view="assistant"]');
  assert.equal(await evaluate("document.documentElement.scrollWidth <= window.innerWidth && window.innerWidth === 390"), true);
  assert.equal(await evaluate("document.querySelector('#mission-menu').getAttribute('aria-expanded')"), 'false');
  assert.equal(await read('#prompt-input', 'value'), prompt);
  await screenshot('mobile.png');
  await click('#mission-compose-jump');
  assert.equal(await evaluate("document.activeElement?.id"), 'prompt-input');
  await click('#mission-menu');
  await click('[data-mission-page="memory-review"]');
  await screenshot('mobile-review.png');
  await click('#mission-menu');
  await click('[data-view="assistant"]');
  await change('#prompt-input', 'value', 'Check that STOP can cancel this unstarted TEST plan.');
  await click('#assistant-submit');
  await until("document.querySelector('#cpl-state').textContent === 'PLANNED' && !document.querySelector('#mission-stop').disabled", 'STOP did not admit planned cancellation');
  await click('#mission-stop');
  await until("document.querySelector('#cpl-state').textContent === 'CANCELLED'", 'Core did not acknowledge STOP');
  assert.equal(await read('#cpl-start', 'disabled'), true);
  assert.equal(posts.filter(path => path === '/api/cpl/start').length, 1);
  assert.equal(posts.filter(path => path === '/api/cpl/cancel').length, 1);
  assert.equal(posts.some(path => path.startsWith('/api/memory-patch/')), false);
  assert.equal(sessionRequests, 1);
  assert.equal(await evaluate('window.frontendQualificationId'), documentId);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  return {browser, profile: privateProfile ? 'PRIVATE_QUESTION_TEST' : 'CPL_TEST', origin, target_id: targetId,
    session_requests: sessionRequests, used_operator_authentication: authentication > 0, completed_run: run.run_id,
    cpl_fixture_requests: 5, approvals: 1, stop_receipt: 'CANCELLED', evidence: 'VERIFIED',
    session_preserved: true, unavailable_context_and_tools_held: true, dated_evidence_review: !privateProfile,
    cpl_context: privateProfile ? 'SESSION_ADVISORY_ONLY' : 'DATED_GERMAN_LAW_REFERENCES',
    viewport: ['1440x900', '390x844'], browser_errors: errors.length, outside_origin_requests: external.length,
    catalog_fixture: catalogCheck, catalog_reads: catalogReads};
}

let result;
try {
  ({sessionId: session} = await cdp('Target.attachToTarget', {targetId, flatten: true}));
  await call('Page.enable', {});
  await call('Runtime.enable', {});
  await call('Network.enable', {});
  const patterns = [{urlPattern: '*'}];
  if (zenodoCheck) patterns.push({urlPattern: origin + '/api/mod/chat', requestStage: 'Response'});
  await call('Fetch.enable', {patterns, handleAuthRequests: true});
  await viewport(1440, 900);
  await call('Page.navigate', {url: origin + '/'});
  await call('Page.bringToFront', {});
  if (zenodoCheck) result = await qualifyZenodo();
  else {
    await until("document.querySelector('#mission-environment-mode')?.textContent === 'TEST'", 'Core did not report TEST');
    result = ownerModelCheck ? await qualifyOwnerModelControl()
      : readinessCheck ? await qualifyReadiness() : await qualifyConversation();
  }
  await writeFile(join(evidence, 'browser-results.json'), JSON.stringify(result, null, 2) + '\n');
  await call('Emulation.clearDeviceMetricsOverride', {});
  await call('Emulation.setTouchEmulationEnabled', {enabled: false});
  if (!readinessCheck && !zenodoCheck) await click('[data-view="assistant"]');
  await evaluate('window.scrollTo(0, 0)');
  await call('Page.bringToFront', {});
  console.log(JSON.stringify(result));
} finally {
  if (session) {
    await call('Fetch.disable', {}).catch(() => {});
    await cdp('Target.detachFromTarget', {sessionId: session}).catch(() => {});
  }
  if (!result || !privateProfile || zenodoCheck) await cdp('Target.closeTarget', {targetId}).catch(() => {});
  socket.close();
}
