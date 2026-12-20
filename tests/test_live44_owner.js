// Run under Node without a browser. The extracted functions use only this inert DOM and fake endpoint.
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const app = fs.readFileSync('web/app.js', 'utf8');
const readCode = app.slice(app.indexOf('function mountReadReview('), app.indexOf('async function mountModularChat('));
const notes = [];
async function test(label, body) {
  await body();
  notes.push(label);
}
function node(tag, value = '') {
  return {
    tag, textContent: value, hidden: false, children: [], events: {},
    setAttribute(name, val) { this[name] = val; },
    addEventListener(event, fn) { this.events[event] = fn; },
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    get text() { return [this.textContent, ...this.children.map(c => c.text)].join(' '); },
    get buttons() { return this.tag === 'button' ? [this] : this.children.flatMap(c => c.buttons); },
    fire(trusted = true) { return this.events.click({isTrusted: trusted}); }
  };
}
const turn = 'a'.repeat(32);
const digest = 'sha256:' + 'b'.repeat(64);
function later() {
  let yes, no;
  const wait = new Promise((ok, failed) => { yes = ok; no = failed; });
  return {wait, yes, no};
}
function env() {
  let now = 1800000000000;
  let timer = 0;
  const calls = [], timers = new Map(), status = node('p');
  const globals = {
    Date: {now: () => now, parse: Date.parse},
    setTimeout(fn, ms) { timers.set(++timer, {fn, ms}); return timer; },
    clearTimeout(id) { timers.delete(id); },
    crypto: {randomUUID: () => 'f'.repeat(32)}
  };
  const make = vm.runInNewContext(readCode + '\nmountReadReview', globals, {timeout: 1500});
  const data = {
    state:'REVIEW_REQUIRED', target:'https://owner.example/public', turn, task:turn, scope:'c'.repeat(64),
    review_digest:digest, tool:'spark_browser.read', provider:'spark-brokered-dom', model:'model', route:'openrouter',
    nominal_usd:'0', goal:'<b>only text</b>', arguments:{url:'https://owner.example/public'},
    source:{head:'d'.repeat(40), seal:'e'.repeat(64)}, risk_units:1, constraints:['no_files'],
    revision:'0'.repeat(64), binding:'1'.repeat(64), epoch:7, expires:new Date(now + 6000).toISOString()
  };
  const api = {
    read:async () => data, write:async (_path, body) => ({state:body.action === 'approve' ? 'APPROVED' : 'DENIED'})
  };
  const config = {node, button: label => node('button', label), details: label => node('details', label), status,
    get: path => api.read(path), post(path, body) {
      calls.push([path, JSON.parse(JSON.stringify(body))]);
      return api.write(path, body);
    }};
  const scope = make(config);
  scope.start(turn);
  return {api, config, globals, scope, calls, status, data, timers, tick(ms) { now += ms; }};
}
function pairEnv(isolated = false) {
  const e = env();
  let time = 0;
  e.globals.performance = {now:() => time};
  let seq = 0;
  e.globals.crypto = {randomUUID:() => (++seq).toString(16).padStart(32,'0')};
  const make = vm.runInNewContext(readCode + '\nmountPairReview', e.globals, {timeout: 1500});
  const scope = make({...e.config,controls:() => {},isolated});
  const rows = ['AWAITING_LINK','AWAITING_RETURN','AWAITING_STOP'].map((state,i) => ({
    state, turn, task:'9'.repeat(32), first:'https://owner.example/',
    second:'https://owner.example/b', network_requests:0, review_digest:String(i+1).repeat(64),
    automatic_retry:false, heading:i ? 'Public <h1> heading' : null, remaining_ms:13000
  }));
  rows.push({state:'MEASURED_HELD',turn,measurement_sha256:'8'.repeat(64),cleanup:'VERIFIED'});
  e.api.read = async path => {
    assert.equal(path,'/api/mod/progress');
    return {c5:rows[e.calls.length]};
  };
  e.api.write = async (path, body) => {
    assert.equal(path,isolated ? 'spark-p1' : 'connections');
    assert.equal(body.service,'browser_document');
    assert(!('url' in body) && !('heading' in body));
    return {state:['REQUESTED','REVIEW_REQUIRED','STOP_REQUESTED'][e.calls.length-1],
      command_sha256:'b'.repeat(64),automatic_retry:false};
  };
  scope.begin(turn);
  return {...e,scope,rows,tick(ms) { time += ms; }};
}
async function run() {
  function observedLink(data) {
    data.outcome = 2;
    data.base = 'a'.repeat(64);
    data.spark_pair = {schema:'aioa.spark.owner-pair.v2',operation:'spark_browser.click',method:'GET',read:2,
      target:data.target,task_anchor:'c'.repeat(64),automatic_retry:false,
      link:{label:'<b>Visible</b>',source:'https://owner.example/start',reference:'a'.repeat(32),
        snapshot:'b'.repeat(64),receipt:'c'.repeat(64)}};
  }
  await test('owner sees the previous visible link and single GET before approval', async () => {
    const {scope, calls, data} = env();
    observedLink(data);
    await scope.poll();
    assert.equal(scope.panel.hidden,false);
    for (const word of [data.target,'<b>Visible</b>',data.spark_pair.link.source,'GET','Zatwierdź link i jeden odczyt']) {
      assert(scope.panel.text.includes(word));
    }
    assert.equal(calls.length,0);
    data.spark_pair.link.label = 'other';
    await scope.poll();
    assert(scope.panel.hidden && !calls.length);
  });
  await test('owner controls cannot turn a changed link scope into a READ', async () => {
    for (const edit of [v => v.read=1,v => v.automatic_retry=true,v => v.target+='/other',
      v => v.method='POST', v => v.operation='spark_browser.read', v => v.link.source='https://other.example/x',
      v => v.link.source=v.target, v => v.link.label='hidden\u202e', v => v.link.snapshot='?', v => v.link=null]) {
      const {scope, calls, data} = env();
      observedLink(data);
      edit(data.spark_pair);
      await scope.poll();
      assert(scope.panel.hidden && !calls.length);
    }
  });
  await test('visible and inert until an explicit event', async () => {
    const {scope, calls, data, timers} = env();
    await scope.poll();
    assert.equal(scope.panel.hidden, false);
    assert.equal(timers.size, 1);
    for (const val of [data.target, data.goal, data.scope, turn, digest, data.expires, 'no_files', data.tool]) {
      assert(scope.panel.text.includes(val));
    }
    const approve = scope.panel.buttons[1];
    await approve.fire(false);
    await scope.poll();
    assert.equal(scope.panel.buttons[1], approve);
    assert.equal(calls.length, 0);
    await Promise.all([approve.fire(), approve.fire()]);
    await scope.poll();
    assert.deepEqual(calls, [['read-approval', {action:'approve', review_digest:digest}]]);
    assert(scope.panel.hidden && approve.disabled && !timers.size);
  });
  await test('deny and distinct second digest', async () => {
    const {scope, calls, data} = env();
    await scope.poll();
    const [deny, stale] = scope.panel.buttons;
    await deny.fire();
    data.review_digest = 'sha256:' + 'f'.repeat(64);
    await scope.poll();
    await stale.fire();
    assert.equal(calls.length, 1);
    assert.equal(calls[0][1].action, 'deny');
    await scope.panel.buttons[1].fire();
    assert.equal(calls[1][1].review_digest, data.review_digest);
  });
  await test('STOP while GET is waiting', async () => {
    const {scope, calls, data, api} = env();
    const pending = later();
    api.read = () => pending.wait;
    const waiting = scope.poll();
    scope.stop();
    pending.yes(data);
    await waiting;
    assert(scope.panel.hidden && !calls.length);
  });
  await test('old event cannot approve after STOP or new turn', async () => {
    const {scope, calls} = env();
    await scope.poll();
    const button = scope.panel.buttons[1];
    scope.stop();
    scope.start('d'.repeat(32));
    await scope.poll();
    await button.fire();
    assert(scope.panel.hidden && !calls.length);
  });
  await test('expiry and malformed scope suppressed', async () => {
    for (const patch of [{turn:'e'.repeat(32)}, {expires:'bad'}, {nominal_usd:'1'}, {tool:''},
      {provider:'other'}, {target:'https://evil.example/'}, {arguments:{}}, {source:{}}, {state:'IDLE'},
      {review_digest:'a'.repeat(64)}, {target:'https://a.example/\u202e', arguments:{url:'https://a.example/\u202e'}}]) {
      const {scope, calls, data} = env();
      Object.assign(data, patch);
      await scope.poll();
      assert(scope.panel.hidden && !calls.length);
    }
    const {scope, calls, tick} = env();
    await scope.poll();
    tick(6000);
    await scope.panel.buttons[1].fire();
    assert(scope.panel.hidden && !calls.length);
  });
  await test('changed content for same digest held', async () => {
    const {scope, data, calls} = env();
    await scope.poll();
    const button = scope.panel.buttons[1];
    data.goal = 'changed';
    await scope.poll();
    await scope.poll();
    await button.fire();
    assert(scope.panel.hidden && !calls.length);
  });
  await test('transport uncertainty never retries', async () => {
    const {scope, api, calls, status} = env();
    api.write = async () => { throw Error('unknown'); };
    await scope.poll();
    await scope.panel.buttons[1].fire();
    await scope.poll();
    assert(scope.panel.hidden && calls.length === 1 && status.textContent.includes('STOP'));
  });
  await test('late reply cannot mask STOP', async () => {
    const {scope, api, calls, status} = env();
    const pending = later();
    api.write = () => pending.wait;
    await scope.poll();
    const waiting = scope.panel.buttons[1].fire();
    status.textContent = 'STOP';
    scope.stop();
    pending.yes({state:'APPROVED'});
    await waiting;
    assert.equal(status.textContent,'STOP');
    assert.equal(calls.length, 1);
  });
  await test('failed GET revokes stale controls', async () => {
    const {scope, api, calls} = env();
    await scope.poll();
    const button = scope.panel.buttons[1];
    api.read = async () => { throw Error('offline'); };
    await scope.poll();
    await button.fire();
    assert(scope.panel.hidden && !calls.length);
  });
  await test('loaded by review-capable service only', async () => {
    for (const phrase of ['view.owner_read_review === true', 'readReview?.start(id);', 'void readReview?.poll();',
      'consent.before(readReview.panel)', 'readOnly && view.agent_workspace', 'readOnly && view.commander_workspace']) {
      assert(app.includes(phrase));
    }
    assert.equal(app.split('readReview?.stop();').length, 3);
    assert(!readCode.includes('innerHTML'));
    assert(!readCode.includes('localStorage'));
  });
  await test('two retained targets, voluntary return and explicit STOP', async () => {
    const {scope, calls, status, rows} = pairEnv();
    await scope.watch(turn);
    for (let i=0; i<3; ++i) {
      assert(!scope.panel.hidden && scope.busy());
      assert(scope.panel.text.includes(rows[i].second));
      assert.equal(scope.panel.text.includes('Public <h1> heading'), Boolean(i));
      const button = scope.panel.buttons[0];
      await button.fire(false);
      assert.equal(calls.length,i);
      await button.fire();
      await button.fire();
      assert.equal(calls.length,i+1);
      assert.equal(calls[i][1].review_digest,rows[i].review_digest);
    }
    assert.deepEqual(calls.map(c => c[1].action),['show_second','return_first','owner_stop']);
    assert.equal(new Set(calls.map(c => c[1].id)).size,3);
    assert.equal(calls[1][1].text,'Wróć do pierwszej karty');
    assert(status.textContent.includes('Sprzątanie zweryfikowane') && !scope.busy() && scope.panel.hidden);
  });
  await test('early STOP, wrong task, changed digest and network scope held', async () => {
    for (const patch of [{turn:'0'.repeat(32)},{remaining_ms:0},{remaining_ms:20001},{automatic_retry:true},
      {state:'AWAITING_STOP'},{state:'MEASURED_HELD'},{network_requests:1},{first:'http://owner.example'},
      {review_digest:'bad'},{heading:'unexpected'}]) {
      const {scope,calls,rows} = pairEnv();
      Object.assign(rows[0],patch);
      await scope.watch(turn);
      assert(!scope.busy() && scope.panel.hidden && !calls.length);
    }
  });
  await test('emergency STOP clears retained prompt', async () => {
    const {scope,calls,timers} = pairEnv();
    await scope.watch(turn);
    const button = scope.panel.buttons[0];
    scope.stop();
    await button.fire();
    assert(scope.panel.hidden && !scope.busy() && !calls.length && !timers.size);
  });
  await test('no replay of previous step, no substituted destination', async () => {
    for (const patch of [{second:'https://other.example/'},{state:'AWAITING_LINK'},
      {review_digest:'1'.repeat(64)},{task:'3'.repeat(32)},{heading:null}]) {
      const {scope,calls,rows} = pairEnv();
      Object.assign(rows[1],patch);
      await scope.watch(turn);
      await scope.panel.buttons[0].fire();
      assert(!scope.busy() && scope.panel.hidden && calls.length === 1, JSON.stringify(patch));
    }
  });
  await test('no automatic STOP or claim after timeout', async () => {
    const {scope,calls,status,tick} = pairEnv();
    await scope.watch(turn);
    await scope.panel.buttons[0].fire();
    await scope.panel.buttons[0].fire();
    tick(14000);
    await scope.panel.buttons[0].fire();
    assert(!scope.busy() && scope.panel.hidden && calls.length === 2);
    assert(!status.textContent.includes('zweryfikowane'));
  });
  await test('STOP request without cleanup is not acceptance', async () => {
    const {scope,calls,status,rows} = pairEnv();
    rows[3].cleanup = 'UNKNOWN';
    await scope.watch(turn);
    for (let i=0;i<3;i++) await scope.panel.buttons[0].fire();
    assert(calls.length === 3 && !scope.busy() && !status.textContent.includes('zweryfikowane'));
  });
  await test('isolated P1 never opens the general connections route', async () => {
    const {scope,calls} = pairEnv(true);
    await scope.watch(turn);
    for (let i=0;i<3;i++) await scope.panel.buttons[0].fire();
    assert.deepEqual(calls.map(c=>c[0]),['spark-p1','spark-p1','spark-p1']);
    assert(!scope.busy());
  });
  await test('late pair view is inert after disconnect', async () => {
    const {scope,api,rows} = pairEnv();
    const waiting = later();
    api.read = () => waiting.wait;
    const pending = scope.watch(turn);
    scope.stop();
    waiting.yes({c5:rows[0]});
    await pending;
    assert(!scope.busy() && scope.panel.hidden);
  });
  console.log(notes.join('\n'));
  console.log(JSON.stringify({tests:notes.length, browser:false, live:false, failures:0, errors:0, wrong:0,
    skipped:0, denied:0, scratch_empty:true}));
}
run().catch(error => { console.error(error); process.exitCode = 1; });
