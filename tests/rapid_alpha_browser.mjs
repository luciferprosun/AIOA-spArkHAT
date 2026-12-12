import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

async function until(check, label, timeout = 12000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      if (!/Execution context was destroyed|Cannot find context/.test(error.message)) throw error;
    }
    await delay(80);
  }
  throw new Error(label);
}

async function readIfReady(path) {
  try { return await readFile(path); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return null;
  }
}

async function end(process, signal) {
  if (process && process.exitCode === null && process.signalCode === null) {
    process.kill(signal);
    await Promise.race([new Promise(resolve => process.once('exit', resolve)), delay(3000)]);
  }
}

process.umask(0o077);
const mode = process.argv[2] === '--python-test' ? 'python-test' : 'alpha';
assert.ok(process.argv.length === 2 || (process.argv.length === 3 && mode === 'python-test'),
  'Expected the default Alpha test or --python-test');
const root = await mkdtemp(join(tmpdir(), 'aioa-alpha-browser-'));
const fixtureSource = fileURLToPath(new URL('./rapid_alpha_browser_fixture.py', import.meta.url));
const server = spawn('/usr/bin/python3', ['-B', fixtureSource, root, mode], {stdio: ['ignore', 'pipe', 'inherit']});
let chrome, socket, denialProxy;
try {
  let startup = '';
  server.stdout.on('data', chunk => { startup += chunk; });
  const fixture = await until(() => {
    if (server.exitCode !== null) throw new Error('Loopback Core fixture exited during startup');
    return startup.includes('\n') && JSON.parse(startup.split('\n')[0]);
  }, 'Loopback Core fixture did not start', mode === 'python-test' ? 60000 : 12000);
  const {origin, scopes} = fixture;
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
  const chromeNetwork = [];
  if (mode === 'python-test') {
    // The native broker needs to inspect peer process identities. Keep the
    // guest test in its network namespace and deny Chrome egress here.
    denialProxy = createServer((_request, response) => {
      response.writeHead(403, {Connection: 'close'});
      response.end();
    });
    denialProxy.on('connect', (_request, peer) => {
      peer.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    });
    await new Promise((resolve, reject) => {
      denialProxy.once('error', reject);
      denialProxy.listen(0, '127.0.0.1', resolve);
    });
    chromeNetwork.push('--proxy-server=http://127.0.0.1:' + denialProxy.address().port,
      '--proxy-bypass-list=127.0.0.1', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--disable-component-update');
  }
  const profile = join(root, 'browser');
  chrome = spawn('/usr/bin/google-chrome', ['--headless=new', '--disable-dev-shm-usage',
    '--disable-background-networking', '--disable-extensions', '--no-first-run',
    ...chromeNetwork,
    '--user-data-dir=' + profile, '--remote-debugging-port=0', 'about:blank'], {stdio: 'ignore'});
  const cdpPort = await until(async () => {
    if (chrome.exitCode !== null) throw new Error('Sandboxed Chrome exited during startup');
    const file = await readIfReady(join(profile, 'DevToolsActivePort'));
    return file?.toString().split('\n')[0];
  }, 'Chrome did not open a loopback CDP port');
  const tabs = await (await fetch('http://127.0.0.1:' + cdpPort + '/json/list')).json();
  socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', reject, {once: true});
  });

  let sequence = 0;
  let lostStart = false;
  let mismatchedCandidate = false;
  let interceptError = null;
  const pending = new Map();
  const startPosts = [];
  socket.addEventListener('message', ({data}) => {
    const incoming = JSON.parse(data);
    if (incoming.method === 'Fetch.requestPaused') {
      const {requestId, responseStatusCode, request} = incoming.params;
      if (request.url.endsWith('/artifact') && responseStatusCode === 200) {
        // Keep the receipt metadata unchanged and corrupt only the received diff.
        void cdp('Fetch.getResponseBody', {requestId}).then(({body, base64Encoded}) => {
          const value = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString('utf-8') : body);
          value.artifact.content += '\nchanged by the browser test\n';
          mismatchedCandidate = true;
          return cdp('Fetch.fulfillRequest', {
            requestId, responseCode: 200, responseHeaders: [{name: 'Content-Type', value: 'application/json'}],
            body: Buffer.from(JSON.stringify(value)).toString('base64'),
          });
        }).then(() => cdp('Fetch.disable')).catch(error => { interceptError = error; });
        return;
      }
      if (responseStatusCode !== 202) {
        interceptError = new Error('AIOA did not accept the intercepted START');
        void cdp('Fetch.continueRequest', {requestId}).catch(error => { interceptError = error; });
        return;
      }
      lostStart = true;
      // The server accepted START. Chrome loses just its acknowledgment.
      void cdp('Fetch.failRequest', {requestId, errorReason: 'Failed'})
        .then(() => cdp('Fetch.disable')).catch(error => { interceptError = error; });
    } else if (incoming.method === 'Network.requestWillBeSent') {
      const {method, url} = incoming.params.request;
      if (method === 'POST' && url.startsWith(origin + '/api/')
          && /\/(alpha|agent)\/missions\/cpl-[a-f0-9]{32}\/start$/.test(url)) {
        startPosts.push(url);
      }
    } else if (pending.has(incoming.id)) {
      const {resolve, reject, timer} = pending.get(incoming.id);
      pending.delete(incoming.id);
      clearTimeout(timer);
      if (incoming.error) reject(new Error(incoming.error.message));
      else resolve(incoming.result);
    }
  });

  function cdp(method, params = {}) {
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(method + ' timeout')), 5000);
      pending.set(id, {resolve, reject, timer});
      socket.send(JSON.stringify({id, method, params}));
    });
  }

  async function evaluate(expression) {
    const result = await cdp('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true});
    if (result.exceptionDetails) throw new Error('Browser evaluation failed');
    return result.result.value;
  }

  function text(id) {
    return evaluate(`document.getElementById(${JSON.stringify(id)})?.textContent`);
  }

  async function prepareMission(goal) {
    await evaluate(`(() => {const goalInput = document.querySelector('#prompt-input');
      goalInput.value = ${JSON.stringify(goal)};
      goalInput.dispatchEvent(new Event('input', {bubbles: true}));
      document.querySelector('#assistant-submit').click();})()`);
    await until(() => evaluate("document.querySelector('#cpl-state')?.textContent === 'AWAITING_APPROVAL' && !document.querySelector('#cpl-start').disabled"),
      'Reviewed mission did not become ready for START');
    assert.match(await text('cpl-run-id'), /0\/4 turns.*0 observations/);
    return evaluate("sessionStorage.getItem('aioa-alpha-mission')");
  }

  async function acceptViewport(viewport, width, height, {dropStart = false} = {}) {
    const mobile = viewport === 'mobile';
    const input = scopes[viewport];
    await cdp('Emulation.setDeviceMetricsOverride', {width, height, mobile, deviceScaleFactor: mobile ? 2 : 1});
    await cdp('Page.navigate', {url: origin + '/alpha'});
    await until(() => evaluate("document.querySelector('#view-title')?.textContent === 'Workspace missions' && !document.querySelector('#alpha-enrollment')?.hidden"),
      'Alpha enrollment was not shown');
    assert.equal(await evaluate(`document.querySelector('#composer').hidden
      && document.querySelector('#operator-mission-options').hidden
      && getComputedStyle(document.querySelector('.sidebar')).display === 'none'`), true);
    await evaluate(`document.querySelector('#alpha-claim-code').value = ${JSON.stringify(input.claim)};
      document.querySelector('#alpha-claim-submit').click();`);
    await until(() => evaluate("!document.querySelector('#composer').hidden && document.querySelector('#alpha-enrollment').hidden"),
      'Alpha session was not admitted');
    assert.equal(await evaluate("document.querySelector('#alpha-claim-code').value === ''"), true);
    const runId = await prepareMission(`Follow the index and tell me the label in the ${viewport} workspace.`);
    if (dropStart) {
      await cdp('Fetch.enable', {patterns: [{urlPattern: `${origin}/api/alpha/missions/${runId}/start`, requestStage: 'Response'}]});
    }
    const startCount = startPosts.length;
    await evaluate("document.querySelector('#cpl-start').click()");
    await until(async () => (await text('cpl-state')) === 'COMPLETED', 'Core did not complete the Alpha mission');
    if (interceptError) throw interceptError;
    assert.equal(startPosts.length - startCount, 1, 'START was repeated');
    if (dropStart) assert.equal(lostStart, true, 'START acknowledgment was not interrupted');
    assert.equal(await text('cpl-final'), input.answer);
    assert.equal(await text('cpl-mode'), 'TEST');
    assert.match(await text('cpl-run-id'), /3\/4 turns.*2 observations/);
    const activity = await text('cpl-draft');
    assert.match(activity, /read_file.*READBACK_VERIFIED/);
    assert.equal(activity.includes(input.relative_path) || activity.includes('index.txt'), false);

    await evaluate("document.querySelector('#cpl-verify').click()");
    await until(() => evaluate("!document.querySelector('#alpha-artifact-preview').hidden && !document.querySelector('#alpha-download').hidden"),
      'Verified preview was not shown');
    const metadata = await text('alpha-artifact-meta');
    const evidenceDigest = metadata.match(/SHA‑256 ([a-f0-9]{64})$/)?.[1];
    assert.ok(evidenceDigest);
    const downloadPath = join(root, 'download-' + viewport);
    await mkdir(downloadPath);
    await cdp('Page.setDownloadBehavior', {behavior: 'allow', downloadPath});
    await evaluate("document.querySelector('#alpha-download').click()");
    const evidence = await until(() => readIfReady(join(downloadPath, 'mission-evidence.json')), 'Evidence file did not download');
    assert.equal(createHash('sha256').update(evidence).digest('hex'), evidenceDigest);
    const result = JSON.parse(evidence);
    assert.equal(result.verified, true);
    assert.equal(result.result.answer, input.answer);
    assert.equal(result.result.mode, 'TEST');
    assert.equal(result.result.observations.length, 2);

    const dimensions = await evaluate("({width: innerWidth, height: innerHeight, scrollWidth: document.documentElement.scrollWidth})");
    assert.equal(dimensions.width, width);
    assert.equal(dimensions.height, height);
    assert.ok(dimensions.scrollWidth <= width, 'Horizontal overflow');
    return runId;
  }

  async function acceptPythonTest() {
    await cdp('Network.setExtraHTTPHeaders', {
      headers: {Authorization: 'Basic ' + Buffer.from('operator:' + fixture.operator_password).toString('base64')},
    });
    await cdp('Emulation.setDeviceMetricsOverride', {width: 390, height: 844, mobile: true, deviceScaleFactor: 2});
    await cdp('Page.navigate', {url: origin + '/'});
    await until(() => evaluate(`document.querySelector('#view-title')?.textContent === 'AIOA Agent'
      && !document.querySelector('#operator-mission-options').hidden`), 'Missing enrolled PYTHON_TEST profile');
    await evaluate(`(() => {
      const profile = document.querySelector('#operator-mission-profile');
      profile.value = 'PYTHON_TEST';
      profile.dispatchEvent(new Event('change', {bubbles: true}));
      const input = document.querySelector('#prompt-input');
      input.value = ${JSON.stringify(fixture.goal)};
      input.dispatchEvent(new Event('input', {bubbles: true}));
      document.querySelector('#assistant-submit').click();
    })()`);
    await until(() => evaluate(`document.querySelector('#cpl-state').textContent === 'AWAITING_APPROVAL'
      && !document.querySelector('#cpl-start').disabled`), 'Enrolled Python plan was not ready for START');
    assert.equal(await text('cpl-mode'), 'TEST fixture model');
    assert.equal(await evaluate("document.querySelector('#private-candidate-download').hidden"), true);
    await cdp('Fetch.enable', {patterns: [{urlPattern: origin + '/api/agent/missions/*/start', requestStage: 'Response'}]});
    await evaluate("document.querySelector('#cpl-start').click()");

    async function checkPhase(target) {
      const phase = await text('cpl-state');
      if (['BLOCKED', 'FAILED', 'HELD', 'STOPPED'].includes(phase)) {
        throw new Error('Enrolled Python mission reached ' + phase + ' · ' + await text('cpl-request-status'));
      }
      return phase === target;
    }

    await until(() => checkPhase('VERIFYING'), 'No sandbox VERIFYING phase observed', 120000);
    assert.equal(await evaluate(`!document.querySelector('#cpl-cancel').disabled
      && document.querySelector('#cpl-start').disabled && document.querySelector('#cpl-verify').disabled`), true);
    await until(() => checkPhase('COMPLETED'), 'Enrolled Python mission did not complete', 300000);
    if (interceptError) throw interceptError;
    assert.equal(lostStart, true);
    assert.equal(startPosts.length, 1, 'Python START was resent');
    assert.equal(await text('cpl-final'), fixture.answer);
    assert.match(await text('cpl-request-status'), /TEST sandbox checks verified/);
    assert.match(await text('cpl-draft'), /FAST_TESTS · PASS[\s\S]*TARGETED_TESTS · PASS[\s\S]*FINAL_TESTS · PASS/);

    await cdp('Fetch.enable', {patterns: [{urlPattern: origin + '/api/agent/missions/*/artifact', requestStage: 'Response'}]});
    await evaluate("document.querySelector('#cpl-verify').click()");
    await until(async () => (await text('cpl-request-status')).includes('could not be verified'),
      'Candidate byte tampering was accepted');
    if (interceptError) throw interceptError;
    assert.equal(mismatchedCandidate, true);
    assert.equal(await evaluate(`document.querySelector('#private-candidate-preview').hidden
      && document.querySelector('#private-candidate-download').hidden`), true);

    for (const [width, height] of [[390, 844], [1440, 900]]) {
      await cdp('Emulation.setDeviceMetricsOverride', {width, height, mobile: width === 390, deviceScaleFactor: 1});
      await evaluate("document.querySelector('#cpl-verify').click()");
      await until(() => evaluate(`!document.querySelector('#private-candidate-preview').hidden
        && !document.querySelector('#private-candidate-download').hidden`), 'Signed Python candidate is unavailable');
      const candidate = await text('private-candidate-content');
      assert.match(candidate, /diff --aioa a\/src\/textutil\.py b\/src\/textutil\.py/);
      const digest = createHash('sha256').update(candidate).digest('hex');
      assert.ok((await text('private-candidate-sha')).endsWith(digest));
      const downloadPath = join(root, 'coding-download-' + width);
      await mkdir(downloadPath);
      await cdp('Page.setDownloadBehavior', {behavior: 'allow', downloadPath});
      await evaluate("document.querySelector('#private-candidate-download').click()");
      const contents = await until(() => readIfReady(join(downloadPath, 'candidate.patch')), 'Python candidate did not download');
      assert.equal(createHash('sha256').update(contents).digest('hex'), digest);
      const dimensions = await evaluate("({width: innerWidth, height: innerHeight, scrollWidth: document.documentElement.scrollWidth})");
      assert.equal(dimensions.width, width);
      assert.equal(dimensions.height, height);
      assert.ok(dimensions.scrollWidth <= width, 'Horizontal overflow');
    }
    await end(server, 'SIGINT');
    const broker = JSON.parse(startup.trimEnd().split('\n').at(-1));
    assert.equal(broker.broker_receipts, 4);
    assert.equal(broker.verified_broker_receipts, 4);
    console.log(JSON.stringify({status: 'PASS', mode: 'TEST', profile: 'PYTHON_TEST', fixture_model: true,
      mobile: '390x844', desktop: '1440x900', verified_broker_receipts: broker.verified_broker_receipts,
      browser_transport: 'NATIVE_LOOPBACK_DENIAL_PROXY',
      verifying_stop_available: true, lost_start_readback: true, no_start_resend: true,
      mismatched_candidate_denied: true, verified_candidate_downloads: 2}));
  }

  await cdp('Page.enable');
  await cdp('Network.enable');
  if (mode === 'python-test') {
    await acceptPythonTest();
  } else {
    const mobileRun = await acceptViewport('mobile', 390, 844, {dropStart: true});
    await cdp('Network.clearBrowserCookies');
    const desktopRun = await acceptViewport('desktop', 1440, 900);
    const foreignStatus = await evaluate(`fetch(${JSON.stringify(`/api/alpha/missions/${mobileRun}/artifacts/read-evidence`)}).then(response => response.status)`);
    assert.equal(foreignStatus, 404);

    const desktopUrl = `${origin}/api/alpha/missions/${desktopRun}`;
    await cdp('Network.setBlockedURLs', {urls: [desktopUrl]});
    await evaluate("document.querySelector('#refresh-status').click()");
    await until(async () => (await text('cpl-state')) === 'UNKNOWN', 'Unavailable readback was not shown as UNKNOWN');
    assert.equal(await evaluate("document.querySelector('#alpha-download').hidden"), true);
    await cdp('Network.setBlockedURLs', {urls: []});
    await evaluate("document.querySelector('#refresh-status').click()");
    await until(async () => (await text('cpl-state')) === 'COMPLETED', 'Core readback did not recover');

    await prepareMission('Follow the approved index again, then stop when instructed.');
    await evaluate("document.querySelector('#cpl-start').click()");
    await until(() => evaluate("['RUNNING','PLANNING','EXECUTING'].includes(document.querySelector('#cpl-state').textContent) && !document.querySelector('#cpl-cancel').disabled"),
      'STOP was not available during the running mission');
    await evaluate("document.querySelector('#cpl-cancel').click()");
    await until(async () => (await text('cpl-state')) === 'STOPPED', 'Core did not acknowledge STOP');

    console.log(JSON.stringify({status: 'PASS', mode: 'TEST', mobile: '390x844', desktop: '1440x900',
      actual_scoped_reads: 4, artifact_previews_and_downloads: 2, foreign_artifact_denied: true,
      browser_transport: 'LOOPBACK_NETWORK_NAMESPACE',
      lost_start_readback: true, no_start_resend: true, unavailable_readback: true, stop_acknowledged: true}));
  }
} finally {
  socket?.close();
  await end(chrome, 'SIGTERM');
  await end(server, 'SIGINT');
  if (denialProxy) {
    denialProxy.closeAllConnections();
    await new Promise(resolve => denialProxy.close(resolve));
  }
  await rm(root, {recursive: true, force: true});
}
