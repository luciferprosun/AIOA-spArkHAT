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
  assert.match(app, /view\.spark_p1_qualification === true && !managedCodingModel/);
  assert.match(app, /\(readOnly \? settings : connections\)\.append\(qualification\)/);
  assert.match(app, /if \(!managedCodingModel && !readOnly\) settings\.append\(connections, hats\)/);
  console.log('S3-07 UI OK. Explicit plan and dispatch, stale controls, STOP, unknown result, scoped readback, settings.');
}
run().catch(error => { console.error(error); process.exitCode = 1; });
