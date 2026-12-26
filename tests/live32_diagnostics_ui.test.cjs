const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {test} = require('node:test');
const vm = require('node:vm');

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.handlers = {};
  }
  append(...children) { this.children.push(...children); }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(name, listener) { this.handlers[name] = listener; }
}

test('diagnostic buttons dispatch immediately and keep no composer selection', () => {
  const source = fs.readFileSync(path.join(__dirname, '../web/app.js'), 'utf8');
  const start = source.indexOf('function mountCommanderWorkspace(');
  const end = source.indexOf('function mountAutonomousMission(', start);
  const mount = vm.runInNewContext(`${source.slice(start, end)}\nmountCommanderWorkspace`, {
    document: {createElement: tag => new Element(tag)},
  });
  const calls = [];
  const view = mount({
    browser_preview: {selectable: true, status: 'READY'},
    mcp_public_license: {selectable: true, status: 'READY'},
    browser_public: {selectable: false, status: 'HELD'},
  }, null, tool => calls.push(tool));
  const controls = view.panel.children.find(element => element.tag === 'fieldset');
  const actions = controls.children.filter(element => element.tag === 'button');
  assert.equal(controls.children.some(element => element.tag === 'input'), false);
  assert.equal(typeof view.selection, 'undefined');
  assert.deepEqual(calls, []);
  view.setSending(false, false);
  assert.ok(actions.every(action => action.disabled));
  view.setSending(false, true);
  assert.ok(actions.every(action => !action.disabled));
  actions[0].handlers.click();
  assert.deepEqual(calls, ['browser_preview']);
  actions[1].handlers.click();
  assert.deepEqual(calls, ['browser_preview', 'mcp_public_license']);
});
