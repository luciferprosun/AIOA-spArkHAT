const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
const handlers = source.slice(source.indexOf('  async function loadConnections()'),
  source.indexOf('  reloadConnections.addEventListener'));
const nextTurn = () => new Promise(resolve => setImmediate(resolve));

function node(tag, textContent = '') {
  return {tag, textContent, children: [], events: {},
    append(...items) { this.children.push(...items); },
    replaceChildren() { this.children = []; },
    addEventListener(name, handler) { this.events[name] = handler; },
    remove() { this.removed = true; },
    add(option) { this.children.push(option); this.value ??= option.value; },
  };
}

test('owner chooses an offered transport, follows one link and disconnects', async () => {
  const origin = 'https://example.org';
  const service = {id: 'browser_document', available: true, operations: [
    {id: 'browser_mediated_read', label: 'HTTPS', available: true},
    {id: 'browser_chromium_document_read', label: 'Broker-fed Chromium', available: true},
  ]};
  const requests = [], messages = [];
  const ctx = {node, button: label => node('button', label), labeled: (_label, input) => input,
    Option: class { constructor(label, value) { this.value = value; } },
    directHome: true, managedCodingModel: false, readOnly: false, connectBusy: false,
    sending: false, stopping: false, autonomous: null,
    documentActions: null, activeDocumentRequest: null, proposal: null, connectionList: node('ul'),
    connectionStatus: node('p'), jsonFetch: async () => ({services: [service]}),
    controls() {}, showConnectEvidence() {}, explain: message => message,
    requestId: () => String(requests.length + 1).padStart(32, '0'),
    addMessage(role) { const result = node('article', role); messages.push(result); return result; },
    post: async (_route, body) => {
      requests.push(body);
      if (body.action === 'disconnect') return {state: 'DISCONNECTED'};
      return {observation: {final_url: body.arguments.url, render_mode: 'OFFLINE_FIXTURE'},
        receipt: {transport: 'BROKER_FED_CHROMIUM_DOCUMENT'},
        navigation: {links: [origin + '/next'], receipt_sha256: 'a'.repeat(64)}};
    },
  };
  vm.runInNewContext(handlers, ctx);
  await ctx.loadConnections();
  assert.equal(ctx.connectionList.children.length, 0);
  ctx.directHome = false;
  ctx.readOnly = true;
  await ctx.loadConnections();
  assert.equal(ctx.connectionList.children.length, 0);
  ctx.readOnly = false;
  await ctx.loadConnections();
  const form = ctx.connectionList.children[0].children.find(child => child.tag === 'form');
  const [site, url, transport] = form.children;
  assert.equal(transport.value, 'browser_mediated_read');
  site.value = origin;
  url.value = origin + '/start';
  transport.value = service.operations[1].id;
  form.events.submit({preventDefault() {}});
  await nextTurn();
  assert.equal(requests[0].navigation, 'open');
  assert.equal(requests[0].operation, service.operations[1].id);
  assert.match(messages[0].textContent, /BROKER_FED_CHROMIUM_DOCUMENT.*OFFLINE_FIXTURE/);
  assert.equal(requests.length, 1);
  const firstControls = messages[0].children[0];
  firstControls.children[0].events.click();
  await nextTurn();
  assert.equal(requests[1].operation, requests[0].operation);
  assert.equal(requests[1].navigation, 'a'.repeat(64));
  assert.equal(requests[1].arguments.url, origin + '/next');
  assert.notEqual(requests[1].id, requests[0].id);
  assert.equal(firstControls.removed, true);
  messages[1].children[0].children.at(-1).events.click();
  await nextTurn();
  assert.equal(requests[2].action, 'disconnect');
  assert.equal(ctx.connectionStatus.textContent, 'Disconnected');
  assert.equal(ctx.documentActions, null);
});
