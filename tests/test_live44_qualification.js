// UI isolation only. No browser, network service, real decision or qualification.
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const app = fs.readFileSync('web/app.js', 'utf8');
const code = app.slice(app.indexOf('function sparkMeasurement('), app.indexOf('function mountReadReview('));
const {mountSparkQualification, sparkMeasurement} = vm.runInNewContext(
  code + '\n({mountSparkQualification,sparkMeasurement})', {}, {timeout: 1000});
const next = () => new Promise(resolve => setImmediate(resolve));
function node(tag, value) {
  return {
    tag, textContent: value, classList: {add() {}}, children: [], events: {},
    setAttribute() {},
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    addEventListener(name, fn) { this.events[name] = fn; },
    click(isTrusted = true) { this.events.click({isTrusted}); }
  };
}
async function start(initial, send) {
  const calls = [];
  let state = initial;
  const panel = mountSparkQualification({
    node, button: label => node('button', label), details: label => node('details', label), isolated: true,
    get(path) { assert.equal(path, '/api/mod/spark-p1'); return state; },
    post(path, body) {
      assert.equal(path, 'spark-p1');
      calls.push(JSON.parse(JSON.stringify(body)));
      return send(body);
    }
  });
  assert.equal(calls.length, 0);
  panel.open = true;
  panel.events.toggle();
  await next();
  const [label, evidence, actions, refresh, stop] = panel.children;
  return {panel, label, evidence, actions, refresh, stop, calls,
    async replace(value) { state = value; refresh.click(); await next(); }};
}
// Evaluate the actual routing statements with small DOM ports, independently
// of line numbers. Include both landing URLs and the full console.
function checkSettings() {
  const section = app.slice(app.indexOf('async function mountModularChat()'), app.indexOf('async function bootstrap()'));
  function block(start, end) {
    const a = section.indexOf(start), b = section.indexOf(end, a);
    assert.ok(a >= 0 && b > a, start);
    return section.slice(a, b);
  }
  const route = new vm.Script([
    block('const readReview =', 'const pairReview ='),
    block('const live =', 'const directReady ='),
    block('if (view.spark_p1_qualification ===', 'const consent ='),
    block('if (!directHome && !managedCodingModel && !readOnly)', 'settings.append(cpl)'),
    'Boolean(directHome)'
  ].join('\n'));
  const flags = [false, true];
  let checked = 0;
  for (const pathname of ['/', '/index.html', '/console'])
  for (const live of flags)
  for (const managed of flags)
  for (const readOnly of flags)
  for (const review of flags)
  for (const qualification of flags) {
    const view = {transport: live ? 'LIVE' : 'OFFLINE', managed_coding_model: managed,
      read_only_profile: readOnly, owner_read_review: review, spark_p1_qualification: qualification};
    const settings = node('details'), connections = node('details'), hats = {}, panel = {};
    let count = 0;
    const direct = route.runInNewContext({
      view, location: {pathname}, settings, connections, hats,
      node, button: null, details: null, jsonFetch: null, post: null, status: null,
      mountReadReview: () => ({}),
      mountSparkQualification({isolated}) {
        assert.equal(isolated, readOnly);
        count++;
        return panel;
      }
    }, {timeout: 1000, contextCodeGeneration: {strings: false, wasm: false}});
    const ordinary = !managed && !readOnly;
    const landing = pathname !== '/console' && live && ordinary && !review && !qualification;
    assert.equal(direct, landing);
    assert.equal(settings.children.includes(connections), ordinary && !landing);
    assert.equal(settings.children.includes(hats), ordinary && !landing);
    assert.equal(count, Number(qualification && !managed));
    assert.equal(settings.children.includes(panel), qualification && !managed && readOnly);
    assert.equal(connections.children.includes(panel), qualification && ordinary);
    checked++;
  }
  assert.equal(checked, 96);
}

async function run() {
  const sha = '1'.repeat(64);
  const plan = {state:'PLANNED', plan:{plan_sha256:sha}};
  const composed = {state:'COMPOSED', composition_sha256:'2'.repeat(64)};
  {
    const ui = await start(plan, () => composed);
    const first = ui.actions.children[0];
    first.click(false);
    ui.panel.open = false;
    first.click();
    assert.equal(ui.calls.length, 0);
    ui.panel.open = true;
    first.click();
    first.click();
    await next();
    first.click();
    assert.deepEqual(ui.calls, [{action:'approve_plan',plan_sha256:sha}]);
    assert.equal(ui.actions.children.length, 1);
    assert.match(ui.evidence.textContent, /composition_sha256/);
    await ui.replace({state:'COMPOSED', composition_sha256:sha.toUpperCase().slice(1)});
    assert.equal(ui.actions.children.length, 0);
    await ui.replace({state:'PLANNED', plan:{plan_sha256:99}});
    assert.equal(ui.actions.children.length, 0);
  }
  {
    const ui = await start({state:'READY'}, () => plan);
    const stale = ui.actions.children[0];
    await ui.replace({state:'HELD',reason:'P1_BUSY'});
    stale.click();
    assert.equal(ui.actions.children.length, 0);
    assert.equal(ui.calls.length, 0);
    await ui.replace({state:'LIVE_PASS', trial_consumed:true, current_session:false});
    assert.match(ui.label.textContent,/archiwalny/);
    assert.equal(ui.actions.children.length, 0);
    assert.equal(ui.stop.hidden, true);
    await ui.replace({state:'LIVE_PASS', trial_consumed:true, current_session:true, program_attached:false});
    assert.equal(ui.stop.hidden, false);
    assert.match(ui.label.textContent,/Oczekiwanie/);
    await ui.replace({state:'LIVE_PASS', trial_consumed:true, current_session:true, program_attached:true});
    assert.match(ui.label.textContent,/Guardian/);
    assert.equal(ui.calls.length, 0);
  }
  {
    let finish;
    const dispatch = new Promise(resolve => { finish = resolve; });
    const ui = await start(composed, body => body.action === 'stop' ? {state:'STOP_REQUESTED'} : dispatch);
    ui.actions.children[0].click();
    assert.equal(ui.refresh.disabled, true);
    assert.equal(ui.stop.hidden, false);
    ui.stop.click(false);
    assert.equal(ui.calls.length, 1);
    ui.stop.click();
    ui.stop.click();
    await next();
    finish(plan);
    await next();
    assert.deepEqual(ui.calls, [{action:'dispatch',composition_sha256:composed.composition_sha256},{action:'stop'}]);
    assert.equal(ui.label.textContent, 'STOP_REQUESTED');
    assert.equal(ui.actions.children.length, 0);
  }
  {
    const ui = await start(plan, () => { throw Error('TEST_LOST_RESPONSE'); });
    ui.actions.children[0].click();
    await next();
    assert.match(ui.label.textContent,/nieznany/);
    assert.equal(ui.calls.length, 1);
    assert.equal(ui.actions.children.length, 0);
    assert.equal(ui.stop.disabled, false);
  }
  {
    const row = {state:'HELD', live_verified:false, automatic_retry:false, cleanup:'VERIFIED',
      measurement_sha256:sha};
    assert.deepEqual(JSON.parse(JSON.stringify(sparkMeasurement({...row, unwanted:'do not display'}))), row);
    for (const change of [{state:'LIVE'}, {live_verified:true}, {automatic_retry:true}, {cleanup:'PENDING'},
        {measurement_sha256:'0'.repeat(64)}, {measurement_sha256:sha.slice(2)}]) {
      assert.equal(sparkMeasurement({...row,...change}), null);
    }
    assert.equal(sparkMeasurement(null), null);
  }
  checkSettings();
  console.log('S3-07 UI OK. Explicit plan and dispatch, stale controls, STOP, unknown result, scoped readback, settings.');
}
run().catch(error => { console.error(error); process.exitCode = 1; });
