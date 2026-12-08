const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const handlers = source.slice(source.indexOf('function renderDirectChat('), source.indexOf('async function previewCPL('));
const model = 'qwen/qwen4-35b-a3b';
const prompt = 'One protected proposal';

function fixture() {
  const requests = [];
  const transcript = [];
  const statuses = [];
  const state = {cplRevision: 0, directTurn: null};
  const planned = {
    run_id: 'cpl-' + '1'.repeat(32), plan_hash: '2'.repeat(64),
    execution_status: 'PLANNED', transport: 'LIVE_PENDING',
    plan: {scope: 'LIVE', contract_version: 'direct-chat-v1', expected_generation_requests: 1,
           models: [model], prompt, expires_utc: '2099-01-01T00:00:00+00:00'},
  };
  const completed = {
    ...planned, execution_status: 'COMPLETED', transport: 'LIVE_HTTP', generation_requests: 1, final_answer: 'Advisory text.',
    provider_results: [{requested_model: model, reported_model: model, upstream: 'alibaba', identity_status: 'EXACT_MATCH',
                        request_id: 'gen-scripted-fixture', billing: 'VERIFIED', transport_scope: 'LIVE',
                        settlement_sha256: '3'.repeat(64)}],
  };
  const context = {
    state, mission: {catalog: {proposals: [model]}, status: {direct_chat: {protected_proposal: true}}},
    elements: {promptInput: {value: prompt}}, AbortSignal, JSON,
    missionNode: name => ({value: name === 'direct-scope' ? 'LIVE' : 'general', checked: false}),
    inputSignature: () => 'unchanged', setCPLBusy() {}, renderMissionEvidence() {},
    setTimeout: () => 1, clearTimeout() {},
    directChatStatus: text => statuses.push(text), addMessage: (role, text) => transcript.push({role, text}),
    releaseDirectChat: () => { state.directTurn = null; },
    jsonFetch: async (url, options) => {
      requests.push({url, options});
      assert.equal(url, '/api/chat');
      return {status: 'HELD', mode: 'plain', direct_chat: planned};
    },
  };
  vm.runInNewContext(handlers, context);
  return {context, requests, transcript, statuses, state, completed};
}

test('protected LIVE send records a HELD proposal without using HTTP start', async () => {
  const {context, requests, transcript, statuses, state} = fixture();
  await context.sendDirectChat(prompt);
  assert.equal(state.directTurn.scope, 'LIVE');
  assert.match(statuses.at(-1), /Protected owner review required/);
  assert.equal(transcript.length, 0);
  assert.deepEqual(requests.map(request => request.url), ['/api/chat']);
});

test('only an exact settled LIVE receipt reaches the transcript', async () => {
  const {context, transcript, state, completed} = fixture();
  await context.sendDirectChat(prompt);
  const receipt = completed.provider_results[0];
  for (const bad of [{billing: 'UNVERIFIED'}, {reported_model: 'other'}, {request_id: 'local-fixture-1'},
                     {settlement_sha256: null}, {transport_scope: 'TEST'}]) {
    const invalid = {...completed, provider_results: [{...receipt, ...bad}]};
    assert.throws(() => context.renderDirectChat(state.directTurn, invalid), /DIRECT_CHAT_READBACK_UNAVAILABLE/);
    assert.equal(transcript.length, 0);
  }
  context.renderDirectChat(state.directTurn, completed);
  assert.match(transcript.at(-1).role, /LIVE.*verified settlement/);
  assert.equal(state.directTurn, null);
});
