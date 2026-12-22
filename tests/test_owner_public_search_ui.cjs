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

function ui(updates = {}, mode = '') {
  const controls = {}, calls = [], messages = [];
  let tick, response, finish, acknowledge, lose;
  const panel = element('section'), composer = element('form'), prompt = element('textarea');
  const status = element('p'), receipt = element('pre'), stop = element('button'), send = element('button');
  const context = {document:{body:element('body')}, crypto:{randomUUID:()=>id},
    addMessage:(role, body)=>messages.push([role, body]), setInterval(fn){tick=fn; return 1;},
    clearInterval(){tick=null;}, setTimeout(){return 1;}, clearTimeout(){},
    jsonFetch:async url=>{assert.equal(url, '/api/mod/read-approval'); return response;}};
  vm.runInNewContext(read + owner, context);
  const post = async (action, data) => {
    calls.push([action, JSON.parse(JSON.stringify(data))]);
    if (action === 'chat') return new Promise((resolve,reject)=>{finish=resolve; lose=reject;});
    if (data.action === 'approve' && mode === 'read-lost') throw Error('READ_UNKNOWN');
    if (data.action === 'authorize-search') {
      const result = {state:'APPROVED', scope_digest:mode==='wrong' ? digest(0) : data.scope_digest};
      if (mode === 'pause') return new Promise(resolve=>{acknowledge=()=>resolve(result);});
      return result;
    }
    if (action === 'stop') return {state:'STOP_REQUESTED'};
    return {state:data.action === 'revoke' ? 'REVOKED' : data.action === 'deny' ? 'DENIED' : 'APPROVED'};
  };
  context.mountOwnerPublicRead({view:{profile, model, state:'REVIEW_REQUIRED', formal_live44:'HELD',
    offline:true, transport_scope:'TEST', index:'wiby.me', max_sources:5, max_model_calls:3, ...updates},
    node:element, button:label=>controls[label]=element('button',label), details:()=>element('details'), post,
    panel, heading:element('h1'), composer, prompt, send, stop, log:element('section'), status,
    activity:element('details'), receipt});
  if (updates.transport_scope !== 'LIVE') prompt.value = question;
  const select = composer.querySelector('.composer-actions').children[0];
  const reviewPanel = panel.children.at(-2);
  return {calls, controls, composer, messages, stop, send, reviewPanel, status, receipt, select,
    finish:result=>finish(result), acknowledge:()=>acknowledge(), lose:()=>lose(Error('CHAT_UNKNOWN')),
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

const liveQuestion = 'Compare the distance to the Andromeda Galaxy from two independent sources.';
const liveModel = 'openai/gpt-4.1-mini';
function subject() {
  return {model:liveModel, offline:false, transport_scope:'LIVE', turn:id, prompt:liveQuestion,
    max_sources:2, max_cost_usd:'0.0336896', max_https:9, upstream:'openai', redirects:0,
    automatic_retry:false, authorization_sha256:digest(456), scope_digest:digest(457),
    source:{head:'b'.repeat(40), tree:'c'.repeat(40), seal:digest(131), terms_sha256:'82190cc8ec3346e0dca562f2c70d3fadea88fcb3d5f1163c34bc4e728b0ff2a1'}};
}
function liveDecision(i) {
  const view=subject();
  return {...decision(i,2), route:'owner-public-search-live', transport:'PUBLIC_GET', max_https:9,
    max_cost_usd:view.max_cost_usd, upstream:'openai', goal:liveQuestion, model:liveModel,
    authorization_sha256:view.authorization_sha256, route_sha256:digest(754), source:view.source,
    source_tree:view.source.tree, arguments:i ? {url:target(i)} : {query:'Andromeda Galaxy'}};
}
function liveAnswer() {
  const res=answer(2,2), view=subject();
  Object.assign(res, {offline:false, cost_usd:'0.0001152', transport_scope:'LIVE', https_requests:9,
    qualification:'PENDING_INDEPENDENT_ACCEPTANCE', authorization_sha256:view.authorization_sha256,
    route_sha256:digest(754), common_term:'light', values:[]});
  res.sources.forEach((s,i)=>{
    const text = (i ? '2.54' : '2.5') + ' million light-years';
    res.lines[i]='“' + text + '”\n' + target(i+1);
    s.context = 'Andromeda Galaxy distance is ' + text;
    res.values.push({value:text, ids:[s.id]});
    Object.assign(s.receipt,{transport_mode:'PUBLIC_GET',render_mode:'NETWORKLESS_CHROMIUM',
      source_sha:view.source.head,capsule_digest:view.source.seal,guard_truncated:false});
  });
  return res;
}
async function startLive(c) {
  const done=c.composer.fire('submit');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(c.calls.length,2);
  assert.deepEqual(c.calls[0],['read-approval',{action:'authorize-search',scope_digest:subject().scope_digest}]);
  assert.deepEqual(c.calls[1],['chat',{profile,id,model:liveModel,prompt:liveQuestion,limit:2}]);
  return {done};
}
async function reviewLive(c) {
  for (let i=0;i<3;i++) {
    await c.poll(i,liveDecision(i));
    assert.equal(c.reviewPanel.hidden,false);
    await c.controls['Zatwierdź jeden odczyt'].fire('click');
    assert.deepEqual(c.calls[i+2],['read-approval',{action:'approve',review_digest:review(i+1)}]);
  }
}
test('LIVE label and fixed owner scope, offline UI cannot grant public access',async()=>{
  for (const change of [{model:'openrouter/auto'}, {max_sources:5}, {max_cost_usd:'1'}, {scope_digest:''},
      {source:{...subject().source,terms_sha256:digest(123)}},
      {state:'HELD'}, {max_https:10}, {automatic_retry:true}, {upstream:'other'}, {prompt:'new prompt'},
      {offline:true}, {transport_scope:'TEST'}, {formal_live44:'PASS'}]) {
    const c=ui({...subject(), ...change});
    await c.composer.fire('submit');
    assert.equal(c.calls.length,0);
  }
  const c=ui(subject());
  assert.equal(c.select.disabled,true);
  assert.match(c.send.textContent,/LIVE/);
  await c.composer.fire('submit',false);
  assert.equal(c.calls.length,0);
  const {done}=await startLive(c);
  for(const change of [{route:'offline-search'},{transport:'OFFLINE_FIXTURE'}, {source_tree:'f'.repeat(40)},
      {max_cost_usd:'0'}, {authorization_sha256:digest(789)}, {max_https:11}]) {
    await c.poll(0,{...liveDecision(0),...change});
    assert.ok(c.reviewPanel.hidden);
  }
  await reviewLive(c);
  c.finish(liveAnswer());
  await done;
  assert.equal(c.messages[0][1],liveQuestion);
  assert.match(c.messages[1][0],/LIVE/);
  assert.match(c.status.textContent,/0.0001152 USD/);
  assert.equal(c.send.disabled,true);
  await c.composer.fire('submit');
  assert.equal(c.calls.length,5);
});

test('LIVE reject inconsistent transport, debit, route, release or cleanup',async()=>{
  for (const mutate of [r=>r.sources[0].receipt.transport_mode='OFFLINE_FIXTURE',
    r=>r.sources[0].receipt.render_mode='OFFLINE_NETWORKLESS_CHROMIUM',
    r=>r.sources[1].receipt.profile_cleanup='SIMULATED', r=>r.sources[1].receipt.source_sha='b',
    r=>r.sources[0].context='M33 at a different distance',r=>r.common_term='',
    r=>r.common_term='other',r=>r.lines[0]='“new ' + r.lines[0].slice(1),
    r=>r.qualification='PASS', r=>r.cost_usd='0.0336897',r=>r.route_sha256=digest(876),
    r=>r.cost_usd='0.03368960000000000001',r=>r.https_requests=10,r=>r.offline=true,r=>r.values.pop()]) {
    const c=ui(subject()), {done}=await startLive(c);
    await reviewLive(c);
    const res=liveAnswer();
    mutate(res);
    c.finish(res);
    await done;
    assert.equal(c.messages.length,0);
    assert.equal(c.send.disabled,true);
    assert.match(c.status.textContent,/wstrzymany/);
  }
});

test('LIVE held reload and lost result allow cancellation alone', async()=>{
  for (const action of ['stop', 'revoke']) {
    const c=ui({...subject(), scope_digest:undefined, state:'HELD', busy:true, stop_available:true});
    const control=action==='stop' ? c.stop : c.controls['Odwołaj profil'];
    assert.equal(control.disabled,false);
    assert.equal(c.send.disabled,true);
    await c.composer.fire('submit');
    await control.fire('click',false);
    assert.equal(c.calls.length,0);
    await control.fire('click');
    await c.composer.fire('submit');
    assert.deepEqual(c.calls,action==='stop' ? [['stop',{}]] : [['read-approval',{action,profile}]]);
  }
  const c=ui(subject()), {done}=await startLive(c);
  c.finish(null);
  await done;
  assert.equal(c.stop.disabled,false);
  await c.stop.fire('click');
  await c.composer.fire('submit');
  assert.deepEqual(c.calls.map(([op])=>op),['read-approval','chat','stop']);
  const other=ui({...subject(),state:'HELD',busy:true,stop_available:false});
  assert.equal(other.stop.disabled,true);
  await other.stop.fire('click');
  assert.equal(other.calls.length,0);
});

test('Missing READ and CHAT replies never remove the last cancellation control',async()=>{
  for (const lost of [false,true]) {
    const c=ui(subject(),'read-lost'), {done}=await startLive(c);
    await c.poll(0,liveDecision(0));
    await c.controls['Zatwierdź jeden odczyt'].fire('click');
    if (lost) c.lose();
    else c.finish(liveAnswer());
    await done;
    assert.equal(c.messages.length,0);
    assert.equal(c.send.disabled,true);
    assert.equal(c.stop.disabled,false);
    await c.stop.fire('click');
    await c.composer.fire('submit');
    assert.deepEqual(c.calls.map(([op])=>op),['read-approval','chat','read-approval','stop']);
  }
});

test('Two literal measurements with different units keep both local contexts', async()=>{
  const c=ui(subject()), {done}=await startLive(c);
  await reviewLive(c);
  const res=liveAnswer();
  res.common_term='';
  res.values[0].value='780 kpc';
  res.sources[0].context='The distance to M31 is 780 kpc';
  res.lines[0]='“780 kpc”\n' + target(1);
  c.finish(res);
  await done;
  assert.match(c.messages[1][1],/The distance to M31 is 780 kpc/);
  assert.match(c.messages[1][1],/2.54 million light-years/);
  assert.doesNotMatch(c.messages[1][1],/Wspólny termin/);
});

test('LIVE approval loss or STOP before acknowledgment never submits chat', async()=>{
  for (const stop of [false,true]) {
    const c=ui(subject(),stop ? 'pause':'wrong');
    const done=c.composer.fire('submit');
    if (stop) {
      await c.stop.fire('click');
      c.acknowledge();
    }
    await done;
    assert.ok(!c.calls.some(([op])=>op==='chat'));
    assert.equal(c.send.disabled,true);
  }
});
