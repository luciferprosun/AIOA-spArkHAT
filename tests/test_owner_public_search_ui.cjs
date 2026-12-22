// Use the chat's real owner handlers without a browser profile, server or network.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const read = source.slice(source.indexOf('function mountReadReview('), source.indexOf('function mountPairReview('));
const owner = source.slice(source.indexOf('function mountOwnerPublicRead('), source.indexOf('async function mountModularChat('));
const profile = 'OWNER_PUBLIC_SEARCH_V1', model = 'example/tools', id = 'a'.repeat(32);
const question = 'Znajdź publikacje naukowe dotyczące neutrin.';
const digest = i => i.toString(16).padStart(64, '0');
const review = i => 'sha256:' + digest(i);
const target = i => 'https://source' + i + '.example.org/observation';

function element(tag, textContent = '') {
  return {tag, textContent, children: [], events: {}, inputs: {},
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    querySelector(selector) { return this.inputs[selector] ??= element('input'); },
    setAttribute() {},
    addEventListener(event, callback) { this.events[event] = callback; },
    fire(event, isTrusted = true) {
      return this.events[event]({isTrusted, preventDefault() {}, stopImmediatePropagation() {}});
    }};
}

function decision(i, limit) {
  return {state:'REVIEW_REQUIRED', lane:profile, turn:id, ordinal:i+1, model, goal:question, limit,
    route:'offline-search', model_calls:0, transport:'OFFLINE_FIXTURE', method:'GET', redirects:0,
    max_cost_usd:'0', max_model_calls:3, max_gets:limit+1,
    nominal_usd:'0', brave_requests:0, risk_units:1, formal_live44:false, review_digest:review(i+1),
    task:'task', scope:'scope', binding:'binding', epoch:1, session:'session', source:{head:'test',seal:'test'},
    constraints:[], expires:new Date(Date.now()+30000).toISOString(),
    tool:i ? 'web_fetch' : 'web_search', provider:i ? 'owner-public-read' : 'wiby.me',
    arguments:i ? {url:target(i)} : {query:'publikacje naukowe neutrin'}, target:i ? target(i) : 'wiby.me',
    candidate:i ? String(i).repeat(16) : null, base:i ? review(14) : null,
    index_receipt:i ? digest(12) : null, selection_sha256:i ? digest(13) : null};
}

function answer(count, limit = 5) {
  const sources = Array.from({length:count}, (_, k) => {
    const i = k+1;
    return {id:String(i).repeat(16), url:target(i), receipt_sha256:digest(20+i), truncated:i === 1,
      receipt:{profile, request_id:id, review_sha256:review(i+1), state:'OBSERVED', operation:'web_fetch',
        formal_live44:'HELD', transport:'MEDIATED_HTTPS_DOCUMENT', transport_mode:'OFFLINE_FIXTURE',
        transport_closed:true, worker_closed:true, automatic_retry:false, method:'GET', redirects:0,
        render_mode:'OFFLINE_NETWORKLESS_CHROMIUM', chromium_launched:true, profile_cleanup:'VERIFIED',
        receipt_sha256:digest(40+i), document_sha256:digest(60+i), truncated:false}};
  });
  return {profile, id, sources, model_calls:count ? 3 : 1, cost_usd:'0', limit, offline:true, formal_live44:'HELD',
    state:!count ? 'NO_VERIFIED_SOURCES' : count < limit ? 'PARTIAL' : 'OBSERVED', automatic_retry:false,
    index_receipt:digest(12), reviews:Array.from({length:count+1}, (_,i) => review(i+1)),
    lines:sources.map(s => '“Badanie neutrin <b>test</b>”\n' + s.url),
    values:count > 1 ? [{value:'neutrin', ids:sources.map(s => s.id)}] : [],
    common_term:count > 1 ? 'neutrin' : '', matching_ids:count > 1 ? sources.map(s => s.id) : []};
}

function ui(updates = {}) {
  const controls = {}, calls = [], messages = [];
  let tick, response, finish;
  const panel = element('section'), composer = element('form'), prompt = element('textarea');
  const status = element('p'), receipt = element('pre'), stop = element('button'), send = element('button');
  const context = {document:{body:element('body')}, crypto:{randomUUID:()=>id},
    addMessage:(role, body)=>messages.push([role, body]), setInterval(fn){tick=fn; return 1;},
    clearInterval(){tick=null;}, setTimeout(){return 1;}, clearTimeout(){},
    jsonFetch:async url=>{assert.equal(url, '/api/mod/read-approval'); return response;}};
  vm.runInNewContext(read + owner, context);
  const post = async (action, data) => {
    calls.push([action, JSON.parse(JSON.stringify(data))]);
    if (action === 'chat') return new Promise(resolve=>{finish=resolve;});
    if (action === 'stop') return {state:'STOP_REQUESTED'};
    return {state:data.action === 'revoke' ? 'REVOKED' : data.action === 'deny' ? 'DENIED' : 'APPROVED'};
  };
  context.mountOwnerPublicRead({view:{profile, model, state:'REVIEW_REQUIRED', formal_live44:'HELD',
    offline:true, transport_scope:'TEST', index:'wiby.me', max_sources:5, max_model_calls:3, ...updates},
    node:element, button:label=>controls[label]=element('button',label), details:()=>element('details'), post,
    panel, heading:element('h1'), composer, prompt, send, stop, log:element('section'), status,
    activity:element('details'), receipt});
  prompt.value = question;
  const select = composer.querySelector('.composer-actions').children[0];
  const reviewPanel = panel.children.at(-2);
  return {calls, controls, composer, messages, stop, send, reviewPanel, status, receipt, select,
    finish:result=>finish(result),
    async poll(i, changes={}) { response={...decision(i,Number(select.value)), ...changes}; await tick(); },
    async approve(i) {
      await this.poll(i);
      assert.equal(reviewPanel.hidden,false);
      const button = controls['Zatwierdź jeden odczyt'];
      await button.fire('click', false);
      assert.equal(calls.length, i+1);
      await button.fire('click');
      await button.fire('click');
      assert.deepEqual(calls[i+1], ['read-approval', {action:'approve', review_digest:review(i+1)}]);
      assert.equal(calls.length,i+2);
    }};
}

test('Natural question, explicit index decision and five distinct page decisions', async () => {
  const c = ui();
  await c.composer.fire('submit',false);
  assert.equal(c.calls.length,0);
  const done = c.composer.fire('submit');
  assert.deepEqual(c.calls,[['chat',{profile, id, model, prompt:question, limit:5}]]);
  for (let i=0; i<=5; i++) await c.approve(i);
  c.finish(answer(5));
  await done;
  assert.equal(c.messages[0][1],question);
  for (let i=1;i<=5;i++) assert.ok(c.messages[1][1].includes(target(i)));
  assert.match(c.messages[1][1],/„neutrin” \[1\] \[2\] \[3\] \[4\] \[5\]/);
  assert.match(c.status.textContent,/5\/5.*skrócona/);
  assert.equal(JSON.parse(c.receipt.textContent).sources.length,5);
  assert.doesNotMatch(read+owner,/innerHTML|window\.open|location\.assign|eval\(/);
});

test('Reject cross-profile, reordered, unsafe and stale approvals', async () => {
  const c=ui(), done=c.composer.fire('submit');
  for (const invalid of [{lane:'OWNER_PUBLIC_READ_V1'}, {model:'other'}, {transport:'PUBLIC_GET'},
    {provider:'other'}, {arguments:{query:'https://example.org'}}, {limit:6}, {ordinal:2}]) {
    await c.poll(0,invalid);
    assert.ok(c.reviewPanel.hidden);
  }
  await c.approve(0);
  await c.approve(1);
  for (const invalid of [{lane:'native_auto'}, {target:'file:///tmp/test'}, {selection_sha256:digest(853)},
    {index_receipt:digest(99)}, {limit:3}, {task:'new'}, {base:review(12)}, {ordinal:4}, {candidate:'1'.repeat(16)}]) {
    await c.poll(2,invalid);
    assert.ok(c.reviewPanel.hidden);
  }
  c.finish(answer(1));
  await done;
  assert.match(c.status.textContent,/1\/5/);
});

test('Never display forged links, stale receipts, broken cleanup or an unapproved response', async () => {
  for (const mutate of [r=>r.sources[0].url=target(3), r=>r.reviews.reverse(), r=>r.formal_live44='PASS',
    r=>r.lines[0]='“Inna strona”\n'+target(2), r=>r.sources[0].receipt.worker_closed=false,
    r=>r.sources[0].receipt.transport_mode='PUBLIC_GET', r=>r.model_calls=4, r=>r.automatic_retry=true]) {
    const c=ui(), done=c.composer.fire('submit');
    await c.approve(0);
    await c.approve(1);
    const result=answer(1);
    mutate(result);
    c.finish(result);
    await done;
    assert.equal(c.messages.length,0);
    assert.match(c.status.textContent,/wstrzymany/);
  }
});

test('Only TEST, explicit smaller ceiling, no fabricated sources, STOP and revoke suppress late responses', async () => {
  for (const changes of [{offline:false},{transport_scope:'LIVE'},{max_sources:6},{formal_live44:'PASS'}]) {
    const c=ui(changes);
    await c.composer.fire('submit');
    assert.equal(c.calls.length,0);
  }
  const c=ui();
  c.select.value='2';
  const empty=c.composer.fire('submit');
  assert.equal(c.calls[0][1].limit,2);
  await c.approve(0);
  c.finish(answer(0,2));
  await empty;
  assert.match(c.messages[1][1],/Brak potwierdzonych/);
  for (const revoke of [true,false]) {
    const x=ui(), done=x.composer.fire('submit');
    await x.approve(0);
    await (revoke ? x.controls['Odwołaj profil'] : x.stop).fire('click');
    x.finish(answer(0));
    await done;
    assert.equal(x.messages.length,0);
    assert.equal(x.send.disabled,revoke);
  }
});
