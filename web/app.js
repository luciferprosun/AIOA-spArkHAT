function setupAlphaMissions() {
  const api = '/api/alpha';
  const missions = api + '/missions';
  const node = id => document.getElementById(id);
  const prompt = node('prompt-input');
  const start = node('cpl-start');
  const stop = node('cpl-cancel');
  const verify = node('cpl-verify');
  const download = node('alpha-download');
  const preview = node('alpha-artifact-preview');
  const connection = node('alpha-connection');
  const requestStatus = node('cpl-request-status');
  const claimCode = node('alpha-claim-code');
  const runPattern = /^cpl-[a-f0-9]{32}$/;
  const digestPattern = /^[a-f0-9]{64}$/;
  const activeStates = new Set(['RUNNING', 'PLANNING', 'EXECUTING', 'OBSERVED', 'VERIFYING', 'STOPPING']);
  const validStates = new Set([...activeStates, 'AWAITING_APPROVAL',
    'COMPLETED', 'FAILED', 'BLOCKED', 'UNKNOWN', 'HELD', 'STOPPED']);
  const hintKey = 'aioa-alpha-mission';
  let session = null;
  let mission = null;
  let reviewedGoal = null;
  let pendingPlan = null;
  let sending = false;
  let stopping = false;
  let uncertain = false;
  let poll = null;
  let expiry = null;
  let revision = 0;
  let failures = 0;
  let previewRevision = 0;
  const attemptedStarts = new Set();

  document.body.classList.add('alpha-missions');
  document.title = 'Workspace missions · AIOA spArkHAT';
  node('assistant-view').removeAttribute('role');
  document.querySelector('.topbar .product-name').textContent = 'AIOA spArkHAT';
  node('view-title').textContent = 'Workspace missions';
  node('session-summary').textContent = '';
  node('composer').hidden = true;
  node('cpl-panel').hidden = true;
  node('refresh-status').hidden = true;
  connection.hidden = false;
  connection.textContent = 'Reading Alpha session status…';
  document.querySelector('[for="prompt-input"]').textContent = 'Mission goal';
  prompt.placeholder = 'What should AIOA find in your workspace?';
  prompt.maxLength = 2000;
  node('assistant-submit').textContent = 'Prepare mission';
  node('composer').querySelector('.hint').textContent = 'Review the prepared mission before starting it.';
  node('cpl-panel').querySelector('h3').textContent = 'Mission progress and evidence';
  node('cpl-panel').querySelector('.eyebrow').hidden = true;
  node('cpl-panel').querySelector('.legal-boundary').hidden = true;
  node('cpl-plan-preview').textContent = 'Prepare a mission to see the goal and allowed tools.';
  node('cpl-state').setAttribute('role', 'status');
  node('cpl-inspector').querySelector('summary').textContent = 'Tool observations and answer';
  node('cpl-draft').previousElementSibling.textContent = 'Tool observations';
  node('cpl-final').previousElementSibling.textContent = 'Answer';
  start.textContent = 'Start mission';
  stop.textContent = 'Stop mission';
  verify.textContent = 'Preview evidence';

  async function request(path, {body, binary = false} = {}) {
    const response = await fetch(path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined ? {} : {'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(6000),
    });
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      const code = typeof payload.error === 'string' && /^[A-Z][A-Z_0-9]{0,80}$/.test(payload.error)
        ? payload.error : 'REQUEST_UNAVAILABLE';
      const error = new Error(code);
      error.status = response.status;
      throw error;
    }
    return binary ? response.arrayBuffer() : response.json();
  }

  function getHint() {
    try { return sessionStorage.getItem(hintKey); } catch { return null; }
  }

  function setHint(runId) {
    try {
      if (runId) sessionStorage.setItem(hintKey, runId);
      else sessionStorage.removeItem(hintKey);
    } catch { /* The session can run without a reload hint. */ }
  }

  function invalidateReadback() {
    clearTimeout(poll);
    return ++revision;
  }

  function clearArtifact() {
    previewRevision += 1;
    preview.hidden = true;
    preview.open = false;
    download.hidden = true;
    download.removeAttribute('href');
    node('alpha-artifact-content').textContent = '';
  }

  function resetMission() {
    invalidateReadback();
    clearArtifact();
    mission = null;
    reviewedGoal = null;
    pendingPlan = null;
    prompt.value = '';
    attemptedStarts.clear();
    uncertain = false;
    failures = 0;
    setHint(null);
    node('cpl-state').textContent = 'NOT_STARTED';
    node('cpl-run-id').textContent = '';
    node('cpl-draft').textContent = 'No tool observations yet.';
    node('cpl-final').textContent = 'No result yet.';
    node('cpl-plan-preview').textContent = 'Prepare a mission to see the goal and allowed tools.';
    requestStatus.textContent = 'Ready for a mission.';
    node('cpl-inspector').open = false;
  }

  function setSession(value) {
    clearTimeout(expiry);
    session = value;
    const available = Boolean(session);
    node('alpha-enrollment').hidden = available;
    node('composer').hidden = !available;
    node('cpl-panel').hidden = !available;
    node('cpl-mode').textContent = session?.mode || 'Unavailable';
    node('refresh-status').hidden = false;
    node('session-model').textContent = session?.model || 'Session required';
    node('session-summary').textContent = available ? 'TEST workspace session' : 'Tools available after enrollment';
    if (available) {
      expiry = setTimeout(() => {
        resetMission();
        setSession(null);
        connection.textContent = 'Session expired. Open a new session to continue.';
      }, session.expires_in * 1000);
    }
    updateControls();
  }

  function updateControls() {
    const waiting = mission?.status === 'AWAITING_APPROVAL';
    const active = activeStates.has(mission?.status) || mission?.status === 'UNKNOWN';
    const busy = !session || sending || stopping || active || uncertain;
    prompt.disabled = busy || waiting;
    node('assistant-submit').disabled = busy || waiting;
    start.disabled = busy || !waiting || reviewedGoal !== prompt.value
      || attemptedStarts.has(mission?.run_id) || !digestPattern.test(mission?.review_digest || '');
    stop.disabled = !session || stopping || !mission || !(active || waiting || uncertain);
    verify.disabled = !session || uncertain || mission?.status !== 'COMPLETED' || mission.has_artifact !== true;
  }

  function displayMission(value, expectedId) {
    if (!value || !runPattern.test(value.run_id) || (expectedId && value.run_id !== expectedId)
        || !validStates.has(value.status) || value.mode !== session?.mode) throw new Error('MISSION_STATUS_UNAVAILABLE');
    if (mission?.run_id !== value.run_id || value.status !== 'COMPLETED' || value.has_artifact !== true) clearArtifact();
    mission = value;
    uncertain = false;
    failures = 0;
    setHint(value.run_id);
    const observations = Array.isArray(value.observations) ? value.observations : [];
    node('cpl-state').textContent = value.status;
    node('cpl-mode').textContent = value.mode;
    node('cpl-run-id').textContent = `${value.model} · ${value.turn_count}/${value.turn_limit} turns · ${observations.length} observations`;
    node('cpl-plan-preview').textContent = [
      reviewedGoal || 'Mission read back from Core.',
      'Tools: ' + session.tools.join(', '),
    ].join('\n');
    requestStatus.textContent = value.error || (value.status === 'AWAITING_APPROVAL'
      ? (attemptedStarts.has(value.run_id)
        ? 'Start was attempted. Read back the mission or stop it before preparing another one.'
        : reviewedGoal === prompt.value ? 'The plan is ready. Start when you have reviewed the goal.'
          : 'This plan was opened in another page view. Stop it to prepare a new mission.')
      : value.verification || value.outcome || '');
    if (value.status !== 'UNKNOWN' && value.outcome === 'UNKNOWN') {
      requestStatus.textContent += ' Outcome UNKNOWN.';
    }
    node('cpl-draft').textContent = observations.map(row =>
      [row.operation, row.outcome, digestPattern.test(row.receipt || '') ? row.receipt : ''].filter(Boolean).join(' · ')
    ).join('\n') || 'No tool observations yet.';
    node('cpl-final').textContent = value.status === 'COMPLETED' && typeof value.answer === 'string'
      ? value.answer : 'No result yet.';
    if (observations.length || value.status === 'COMPLETED') node('cpl-inspector').open = true;
    updateControls();
    if (activeStates.has(value.status)) enqueueReadback(value.run_id);
  }

  function enqueueReadback(runId) {
    clearTimeout(poll);
    poll = setTimeout(() => readMission(runId), 1000);
  }

  function showUncertain(message) {
    uncertain = true;
    clearArtifact();
    node('cpl-state').textContent = 'UNKNOWN';
    node('cpl-final').textContent = 'Result pending Core readback.';
    requestStatus.textContent = message;
    updateControls();
  }

  async function readMission(runId) {
    const current = invalidateReadback();
    try {
      const value = await request(`${missions}/${runId}`);
      if (current === revision) displayMission(value, runId);
    } catch (error) {
      if (current !== revision) return;
      if (error.status === 401 || error.status === 403) {
        resetMission();
        setSession(null);
        connection.textContent = 'Session access is unavailable. Core could not confirm the mission state.';
      } else if (error.status === 404) {
        resetMission();
        updateControls();
        connection.textContent = 'Mission is unavailable to this session.';
      } else {
        showUncertain('Core status is unavailable. Use Refresh status to check again.');
        failures += 1;
        if (failures < 2) enqueueReadback(runId);
      }
    }
  }

  async function refreshSession() {
    try {
      const value = await request(api + '/status');
      if (value.mode !== 'TEST' || typeof value.model !== 'string' || !Array.isArray(value.capabilities)
          || !Number.isInteger(value.expires_in) || value.expires_in <= 0 || value.expires_in > 1800) {
        throw new Error('TEST_SESSION_REQUIRED');
      }
      const tools = value.capabilities.map(tool => typeof tool === 'string' ? tool : tool?.operation)
        .filter(tool => typeof tool === 'string');
      setSession({...value, tools});
      connection.textContent = 'Alpha session active.';
      const hint = getHint();
      if (runPattern.test(hint)) await readMission(hint);
    } catch (error) {
      resetMission();
      setSession(null);
      connection.textContent = error.status === 401 ? 'A session code is required.'
        : 'Alpha session status is unavailable. Use Refresh status to check again.';
    }
  }

  node('alpha-claim-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (node('alpha-claim-submit').disabled || !digestPattern.test(claimCode.value)) return;
    node('alpha-claim-submit').disabled = true;
    const claim = claimCode.value;
    claimCode.value = '';
    try {
      await request(api + '/session', {body: {claim_code: claim}});
      resetMission();
      await refreshSession();
    } catch (error) {
      connection.textContent = error.status && error.status < 500 ? 'Session code was refused or has expired.'
        : 'Session opening was unconfirmed. Use Refresh status to check.';
    } finally {
      node('alpha-claim-submit').disabled = false;
    }
  });

  node('composer').addEventListener('submit', async event => {
    event.preventDefault();
    if (node('assistant-submit').disabled || !prompt.value.trim()) return;
    const goal = prompt.value;
    if (new TextEncoder().encode(goal).length > 2048) {
      requestStatus.textContent = 'Use a goal of at most 2,048 UTF‑8 bytes.';
      return;
    }
    pendingPlan = pendingPlan?.goal === goal ? pendingPlan
      : {goal, request_id: crypto.randomUUID().replaceAll('-', '')};
    sending = true;
    updateControls();
    try {
      const value = await request(missions, {body: pendingPlan});
      reviewedGoal = goal;
      pendingPlan = null;
      displayMission(value);
    } catch (error) {
      requestStatus.textContent = error.status && error.status < 500
        ? `Plan unavailable (${error.message}).` : 'Plan response unavailable. You can prepare this exact goal again.';
    } finally {
      sending = false;
      updateControls();
    }
  });
  prompt.addEventListener('input', updateControls);
  prompt.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey && !node('assistant-submit').disabled) {
      event.preventDefault();
      node('composer').requestSubmit();
    }
  });

  start.addEventListener('click', async () => {
    if (start.disabled) return;
    const {run_id: runId, review_digest: digest} = mission;
    attemptedStarts.add(runId);
    sending = true;
    updateControls();
    requestStatus.textContent = 'Requesting start…';
    const current = invalidateReadback();
    try {
      const value = await request(`${missions}/${runId}/start`, {body: {review_digest: digest}});
      if (current === revision) displayMission(value, runId);
    } catch {
      if (current === revision) {
        showUncertain('Start acknowledgment is unavailable. Checking Core status.');
        await readMission(runId);
      }
    } finally {
      sending = false;
      updateControls();
    }
  });

  stop.addEventListener('click', async () => {
    if (stop.disabled) return;
    const runId = mission.run_id;
    const current = invalidateReadback();
    stopping = true;
    updateControls();
    requestStatus.textContent = 'Requesting STOP…';
    try {
      const value = await request(`${missions}/${runId}/stop`, {body: {}});
      if (current === revision) displayMission(value, runId);
    } catch {
      if (current === revision) {
        showUncertain('STOP acknowledgment is unavailable. Checking Core status.');
        await readMission(runId);
      }
    } finally {
      stopping = false;
      updateControls();
    }
  });

  verify.addEventListener('click', async () => {
    if (verify.disabled) return;
    const runId = mission.run_id;
    clearArtifact();
    const current = previewRevision;
    try {
      const source = `${missions}/${runId}/artifacts`;
      const listing = await request(source);
      const artifact = listing.artifacts?.find(item => item.artifact_id === 'read-evidence');
      if (!artifact || artifact.media_type !== 'application/json' || !digestPattern.test(artifact.sha256)
          || !Number.isInteger(artifact.size_bytes) || artifact.size_bytes < 1 || artifact.size_bytes > 65536) {
        throw new Error('ARTIFACT_METADATA_UNAVAILABLE');
      }
      const url = source + '/read-evidence';
      const payload = await request(url, {binary: true});
      const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', payload));
      const digest = Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('');
      if (current !== previewRevision || runId !== mission?.run_id) return;
      if (payload.byteLength !== artifact.size_bytes || digest !== artifact.sha256) throw new Error('ARTIFACT_CHANGED');
      const data = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(payload));
      node('alpha-artifact-content').textContent = JSON.stringify(data, null, 2);
      node('alpha-artifact-meta').textContent = `${artifact.name} · ${artifact.size_bytes} bytes · SHA‑256 ${digest}`;
      preview.hidden = false;
      preview.open = true;
      download.href = url + '?download=1';
      download.hidden = false;
    } catch {
      if (current === previewRevision) requestStatus.textContent = 'Evidence could not be verified. Check mission status.';
    }
  });

  node('refresh-status').addEventListener('click', () => {
    if (sending || stopping || node('alpha-claim-submit').disabled) return;
    if (session && mission) void readMission(mission.run_id);
    else void refreshSession();
  });
  void refreshSession();
}

if (location.pathname === '/alpha') {
  setupAlphaMissions();
} else if (location.pathname !== '/devices') {
const state = {
  currentModel: "",
  scenario: null,
  sessionToken: null,
  codingProfile: null,
  questionProfile: false,
  privateChatReadiness: false,
  readAgent: false,
  privatePythonProfile: null,
  readMission: null,
  readApproval: null,
  readRevision: 0,
  privateCandidateUrl: null,
  cplPlan: null,
  cplStatus: null,
  cplPreset: null,
  cplPoll: null,
  cplRunId: null,
  cplRevision: 0,
  cplRunning: false,
  cplReadRevision: 0,
  cplStopPending: false,
  directTurn: null,
  directMemoryHat: true,
  cplDelivered: new Set(),
  cplAsked: new Set(),
  modelSwitchPending: false,
  personalAI: null,
};

const missionControl = ['/', '/index.html'].includes(location.pathname);
const mission = {
  page: 'assistant',
  status: null,
  cpl: null,
  read: null,
  verified: null,
  models: [],
  moduleObservation: null,
  catalog: {snapshot: null, busy: false, page: 0, proposals: ['', '', '', '']},
};
const openRouterCatalogPath = '/api/providers/openrouter/catalog';
const catalogPageSize = 10;
const missionNode = suffix => document.getElementById(`mission-${suffix}`);
const directChatSelected = () => Boolean(mission.status?.direct_chat)
  && document.querySelector('#assistant-mode').value === 'plain';
const missionModules = {
  knowledge: ['Knowledge Chats', 'German Law uses the bundled, dated wage registry when this TEST profile admits explicit references. Broader legal retrieval needs a scoped Core binding.', 'HELD'],
  memory: ['Memory HAT', 'Session context and durable Memory Patch records have separate controls.', 'Discovery only'],
  swarm: ['Swarm / Model roles', 'Use Mission Composition to assign a model to the main response and to each of the three Core-defined CPL roles.', 'Core validates bindings'],
  tools: ['Coding & Tools', 'Workspace reads, browser inspection and Python execution require a governed mission with an enrolled workspace and permissions.', 'Separate admission'],
  mcp: ['MCP Commander', 'The existing Core bridge exposes scoped capabilities through enrolled runtime profiles. This console has no direct MCP execution endpoint.', 'HELD'],
  providers: ['Providers & Models', 'Inspect the active Core model and browse OpenRouter metadata for future proposals.', 'Readback'],
  approvals: ['Approvals', 'Review the exact CPL plan and use its one-use approval in Mission Control. Knowledge changes require a separate owner decision and receipt.', 'Owner action required'],
  guardian: ['Guardian / Red HAT', 'Review the available authority timeline. Host Authority Custody Normalization remains held.', 'HELD'],
  nonzero: ['NonZero', 'Inspect the current Core policy and its evidence. Effect admission is controlled by the active runtime profile.', 'Readback'],
  android: ['Android Link', 'Native69 is UNKNOWN / HELD. Production Native is disabled. The device console has its own operator admission.', 'HELD'],
  settings: ['Settings', 'Inspect the current runtime and session configuration.', 'Readback'],
  agent: ['AgentRuntime', 'This profile has no enrolled READ or coding mission. A qualified runtime composition must bind tools and their receipts.', 'HELD'],
};

function missionFocus(element) {
  if (!element || element.hidden || element.closest('[hidden]')) return;
  element.focus({preventScroll: true});
  element.scrollIntoView({block: 'nearest'});
}

function setMissionMenu(open) {
  missionNode('menu').setAttribute('aria-expanded', String(open));
  missionNode('sidebar').classList.toggle('mission-menu-open', open);
}

function showMissionPage(page, {focus = true, target} = {}) {
  if (!missionControl) return;
  const canOpenMeta = mission.status?.meta_profile || state.codingProfile;
  const routedPage = page === 'meta' && !canOpenMeta ? 'agent' : page;
  setMissionMenu(false);
  setView(routedPage);
  if (routedPage === 'providers' && mission.status?.openrouter_catalog && !mission.catalog.snapshot) {
    void loadOpenRouterCatalog(false);
  }
  if (focus) missionFocus(target ? document.getElementById(target) : elements.viewTitle);
}

function initMissionControl() {
  if (!missionControl) return;
  document.body.classList.add('mission-control');
  for (const id of ['environment', 'session', 'composition', 'conversation', 'cpl-overview', 'agent-availability',
    'evidence-current', 'footer', 'stop', 'compose-jump']) missionNode(id).hidden = false;
  for (const mark of document.querySelectorAll('[data-mission-brand]')) mark.src = '/white-hole.svg';
  for (const node of document.querySelectorAll('.mission-nav-button, .mission-nav-label, .mission-brand-mark, .mission-brand-caption, .mission-rail-footer')) {
    node.hidden = false;
  }
  missionNode('conversation').insertBefore(elements.chatLog, missionNode('context-sources'));
  cplElement('panel').after(elements.composer);
  missionNode('mode-slot').append(document.querySelector('.assistant-mode-bar'), document.querySelector('#assistant-mode-note'));
  for (const id of ['mission-legacy-model', 'mission-legacy-commands', 'mission-legacy-runtime',
    'mission-runtime-metrics', 'authority-timeline-panel', 'competition-evaluation-panel', 'personal-ai-panel']) {
    missionNode('module-panels').append(document.getElementById(id));
  }
  missionNode('exact-plan').open = false;
  missionNode('plan-controls').open = false;
  for (const button of document.querySelectorAll('[data-mission-page], [data-mission-jump]')) {
    button.addEventListener('click', () => showMissionPage(
      button.dataset.missionPage || button.dataset.missionJump, {target: button.dataset.reviewFocus},
    ));
  }
  missionNode('menu').addEventListener('click', () => {
    setMissionMenu(missionNode('menu').getAttribute('aria-expanded') !== 'true');
  });
  missionNode('compose-jump').addEventListener('click', () => showMissionPage('assistant', {target: 'prompt-input'}));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && missionNode('menu').getAttribute('aria-expanded') === 'true') {
      setMissionMenu(false);
      missionFocus(missionNode('menu'));
    }
  });
  missionNode('stop').addEventListener('click', () => {
    if (state.directTurn) {
      void stopDirectChat(state.directTurn);
      return;
    }
    if (!cplElement('cancel').disabled) cplElement('cancel').click();
  });
  missionNode('evidence-verify').addEventListener('click', () => {
    if (!cplElement('verify').disabled) cplElement('verify').click();
  });
  missionNode('discard-proposal').addEventListener('click', () => {
    missionNode('memory-update').checked = false;
    renderMissionIntent();
  });
  for (const id of ['knowledge', 'memory', 'tool-choices']) {
    missionNode(id).addEventListener('change', () => {
      if (id === 'memory' && directChatSelected()) state.directMemoryHat = missionNode('memory').checked;
      changedCPLInput();
      renderMissionIntent();
    });
  }
  missionNode('memory-update').addEventListener('change', renderMissionIntent);
  missionNode('role-bindings').addEventListener('change', () => {
    const values = [...document.querySelectorAll('[data-cpl-model]')].map(node => node.value);
    if (mission.status?.openrouter_catalog) {
      selectCatalogModels(values);
      return;
    }
    cplElement('models').value = values.some(Boolean) ? values.map(value => value || defaultMissionModel()).join('\n') : '';
    changedCPLInput();
    renderMissionIntent();
  });
  cplElement('models').addEventListener('input', syncMissionModels);
  initOpenRouterCatalog();
  syncMissionModels();
  renderMissionIntent();
  setView('assistant');
}

function defaultMissionModel() {
  if (state.cplStatus?.mode === 'TEST') return 'fixture/synthetic';
  return mission.models.find(model => model.full === state.currentModel)?.exact || '';
}

function selectCatalogModels(values) {
  mission.catalog.proposals = values;
  if (mission.status?.owner_model_control) changedCPLInput();
  renderMissionIntent();
}

function placeOwnerModelCatalog() {
  if (!mission.status?.owner_model_control) return;
  const inConversation = mission.page === 'assistant' || mission.page === 'critical';
  const slot = missionNode('owner-catalog');
  const catalog = missionNode('openrouter-catalog');
  slot.hidden = !inConversation;
  const target = inConversation ? slot : missionNode('module-panels');
  if (catalog.parentElement !== target) target.append(catalog);
  catalog.dataset.missionVisible = String(inConversation || mission.page === 'providers');
  if (inConversation && !mission.catalog.snapshot) void loadOpenRouterCatalog(false);
}

function syncMissionModels() {
  if (!missionControl) return;
  const requested = cplElement('models').value.trim().split(/\r?\n/).filter(Boolean);
  const fallback = defaultMissionModel();
  const proposalOnly = mission.status?.openrouter_catalog === true;
  const owner = mission.status?.owner_model_control;
  const plain = directChatSelected();
  const matches = proposalOnly ? filteredOpenRouterModels().filter(row => row.proposal_selectable) : [];
  const options = state.cplStatus?.mode === 'TEST' ? [fallback]
    : mission.models.filter(model => model.provider === mission.status?.model?.split('/')[0]).map(model => model.exact);
  for (const select of document.querySelectorAll('[data-cpl-model]')) {
    const index = Number(select.dataset.cplModel);
    if (owner) {
      select.hidden = plain && index > 0;
      document.querySelector(`label[for="${select.id}"]`).hidden = select.hidden;
    }
    const value = (proposalOnly ? mission.catalog.proposals[index] : requested[index]) || '';
    const empty = owner ? (index ? 'Use main model' : 'Choose a main model')
      : proposalOnly ? 'No model proposed' : fallback ? `Core default · ${fallback}` : 'Core default';
    select.replaceChildren(new Option(empty, ''));
    if (proposalOnly) {
      for (const row of matches) select.append(new Option(`${row.name} · ${row.id}`, row.id));
      if (value && !matches.some(row => row.id === value)) select.append(new Option(value, value));
    } else {
      for (const model of new Set([...options, value].filter(Boolean))) select.append(new Option(model, model));
    }
    select.value = value;
    select.disabled = proposalOnly ? select.hidden || (owner && state.cplRunning) || (!matches.length && !value)
      : !mission.status || state.questionProfile || state.metaProfile || state.codingProfile || state.cplRunning;
  }
  missionNode('browse-catalog').hidden = !proposalOnly;
  missionNode('role-note').textContent = owner
    ? plain ? 'The main model is a proposal. Core binds the exact ID to this turn.'
      : 'Unset critics use the main model. Core checks enrolled routes for local TEST. LIVE requires separate approval.'
    : proposalOnly
    ? `Proposal only. Core execution stays pinned to ${mission.status.model}. The proposed IDs are kept in this view.`
    : state.questionProfile
    ? 'Core pins the model and critic roles for this private session.'
    : 'Core defines the critic roles and checks the requested model bindings.';
  renderMissionIntent();
}

function initOpenRouterCatalog() {
  const updateFilters = () => {
    mission.catalog.page = 0;
    syncMissionModels();
    renderOpenRouterCatalog();
  };
  missionNode('catalog-search').addEventListener('input', updateFilters);
  missionNode('catalog-price').addEventListener('change', updateFilters);
  missionNode('catalog-parameter').addEventListener('change', updateFilters);
  missionNode('catalog-refresh').addEventListener('click', () => void loadOpenRouterCatalog(true));
  for (const [direction, offset] of [['prev', -1], ['next', 1]]) {
    missionNode(`catalog-${direction}`).addEventListener('click', () => {
      mission.catalog.page += offset;
      renderOpenRouterCatalog();
    });
  }
  missionNode('catalog-review-roles').addEventListener('click', () => openMissionOption('swarm-option', 'primary-model'));
}

function filteredOpenRouterModels() {
  const query = missionNode('catalog-search').value.trim().toLowerCase();
  const price = missionNode('catalog-price').value;
  const parameter = missionNode('catalog-parameter').value;
  return (mission.catalog.snapshot?.models || []).filter(row =>
    (!price || row.price_class === price)
    && (!parameter || row.supported_parameters.includes(parameter))
    && (!query || row.id.toLowerCase().includes(query) || row.name.toLowerCase().includes(query)));
}

async function loadOpenRouterCatalog(refresh) {
  if (mission.status?.openrouter_catalog !== true || mission.catalog.busy) return;
  if (refresh && mission.status?.owner_model_control) changedCPLInput();
  mission.catalog.busy = true;
  renderOpenRouterCatalog();
  try {
    const snapshot = await jsonFetch(openRouterCatalogPath + (refresh ? '/refresh' : ''), refresh
      ? {headers: {'X-AIOA-Intent': 'openrouter-catalog-read-v1'}} : {});
    if (snapshot.schema !== 'aioa.openrouter-catalog.v1' || snapshot.authority !== 'NONE'
        || snapshot.live_status !== 'LIVE_NOT_AUTHORIZED' || !Array.isArray(snapshot.models)) {
      throw new Error('Catalog projection unavailable');
    }
    mission.catalog.snapshot = snapshot;
  } catch {
    mission.catalog.snapshot = {status: 'CATALOG_HELD', reason: 'CORE_CATALOG_READ_UNAVAILABLE', models: []};
  } finally {
    mission.catalog.busy = false;
    mission.catalog.page = 0;
    const parameters = missionNode('catalog-parameter');
    const chosen = parameters.value;
    const all = new Set(mission.catalog.snapshot.models.flatMap(row => row.supported_parameters));
    parameters.replaceChildren(new Option('Any parameter', ''));
    for (const name of [...all].sort()) parameters.append(new Option(name, name));
    parameters.value = all.has(chosen) ? chosen : '';
    syncMissionModels();
    renderOpenRouterCatalog();
  }
}

function catalogModelCard(model) {
  const card = document.createElement('li');
  const header = document.createElement('div');
  header.className = 'mission-catalog-card-head';
  const name = document.createElement('strong');
  name.textContent = model.name;
  const price = document.createElement('span');
  price.className = 'mission-tag';
  price.dataset.tone = model.price_class === 'FREE' ? 'test' : 'neutral';
  price.textContent = {FREE: 'Free', PAID: 'Paid', UNKNOWN: 'Unknown price'}[model.price_class];
  header.append(name, price);
  const identity = document.createElement('code');
  identity.textContent = model.id;
  const summary = document.createElement('p');
  const context = model.context_length?.toLocaleString() ?? 'Unknown';
  summary.className = 'mission-muted';
  summary.textContent = `${context} context tokens · Input ${model.pricing_usd.prompt ?? 'unknown'} · Output ${model.pricing_usd.completion ?? 'unknown'} USD/token`;
  const details = document.createElement('details');
  const caption = document.createElement('summary');
  caption.textContent = 'Modalities, parameters and fees';
  details.append(caption);
  const facts = document.createElement('dl');
  facts.className = 'mission-facts';
  replaceMissionFacts(facts, [
    ['Input', model.input_modalities.join(', ') || 'Unspecified'],
    ['Output', model.output_modalities.join(', ') || 'Unspecified'],
    ['Advertised features', Object.keys(model.features).filter(key => model.features[key]).join(', ') || 'Unspecified'],
    ['Parameters', model.supported_parameters.join(', ') || 'Unspecified'],
    ['Other USD price components', Object.entries(model.pricing_usd).filter(([key]) => !['prompt', 'completion'].includes(key))
      .map(([key, value]) => `${key} ${value ?? 'unknown'}`).join(' · ') || 'Unspecified'],
    ['Price overrides', model.pricing_override_count === 0 ? 'None listed'
      : model.pricing_override_count == null ? 'Unspecified' : `${model.pricing_override_count} listed · terms unverified`],
  ]);
  details.append(facts);
  const assign = document.createElement('button');
  assign.type = 'button';
  assign.className = 'button button-ghost';
  assign.textContent = model.proposal_selectable ? 'Select for proposal' : model.kind === 'ALIAS' ? 'Latest alias' : 'Routing entry';
  assign.disabled = !model.proposal_selectable || (Boolean(mission.status?.owner_model_control) && state.cplRunning);
  assign.addEventListener('click', () => {
    const proposals = [...mission.catalog.proposals];
    proposals[Number(missionNode('catalog-role').value)] = model.id;
    selectCatalogModels(proposals);
    missionNode('catalog-match-count').textContent = `SELECTED_FOR_PROPOSAL · ${model.id}`;
    syncMissionModels();
  });
  card.append(header, identity, summary, details, assign);
  return card;
}

function renderOpenRouterCatalog() {
  const enabled = mission.status?.openrouter_catalog === true;
  const {snapshot, page, busy} = mission.catalog;
  const ready = enabled && snapshot?.status === 'CATALOG_AVAILABLE';
  missionNode('catalog-refresh').disabled = !enabled || busy;
  missionNode('catalog-state').textContent = ready ? 'CATALOG_AVAILABLE' : 'CATALOG_HELD';
  missionNode('catalog-state').dataset.tone = ready ? 'neutral' : 'held';
  missionNode('catalog-auth').textContent = snapshot?.authentication_status || 'NOT_VERIFIED';
  const execution = missionNode('catalog-execution');
  const owner = mission.status?.owner_model_control;
  if (owner) {
    const role = missionNode('catalog-role');
    const plain = directChatSelected();
    role.options[0].textContent = plain ? 'Main model' : 'Main · draft & revision';
    if (plain) role.value = '0';
    for (const option of Array.from(role.options).slice(1)) option.hidden = option.disabled = plain;
    missionNode('catalog-review-roles').textContent = plain ? 'Review main model' : 'Review model roles';
  }
  execution.textContent = owner ? 'LOCAL TEST ONLY' : 'EXECUTION_HELD';
  execution.dataset.tone = owner ? 'test' : 'held';
  missionNode('catalog-note').textContent = busy ? 'Reading OpenRouter metadata…'
    : ready ? 'Prices and features are declared by the catalog. Each role selection is a proposal.'
      : enabled ? `Read-only discovery · ${snapshot?.reason || 'REFRESH_REQUIRED'}`
        : 'Catalog refresh is available in the private Question TEST profile when enabled by the operator.';
  const provenance = missionNode('catalog-provenance');
  provenance.hidden = !ready;
  if (ready) {
    const {counts, retrieved_at: fetched, source, source_kind: kind} = snapshot;
    provenance.textContent = `${kind} · ${fetched} · ${source} · ${counts.free} free / ${counts.paid} paid / ${counts.unknown} unknown`;
  }
  missionNode('catalog-controls').hidden = !ready;
  if (!ready) return;
  const matches = filteredOpenRouterModels();
  const begin = page * catalogPageSize;
  const displayed = matches.slice(begin, begin + catalogPageSize);
  missionNode('catalog-models').replaceChildren(...displayed.map(catalogModelCard));
  missionNode('catalog-match-count').textContent = matches.length
    ? `${begin + 1}–${begin + displayed.length} of ${matches.length} models` : 'No matches';
  missionNode('catalog-prev').disabled = page === 0;
  missionNode('catalog-next').disabled = begin + displayed.length >= matches.length;
}

function requestedMissionTools() {
  return [...missionNode('tool-choices').querySelectorAll('input:checked')].map(node => node.value);
}

function missionKnowledgeContext() {
  const scenario = state.scenario;
  if (!missionControl || (state.questionProfile && !mission.status?.owner_model_control) || state.metaProfile || state.codingProfile
      || (state.cplStatus?.mode !== 'TEST' && !mission.status?.direct_chat?.protected_proposal)
      || scenario?.id !== 'de-minimum-wage-2026'
      || typeof scenario.as_of_date !== 'string' || !Array.isArray(scenario.evidence) || !scenario.evidence.length) {
    return '';
  }
  const fields = ['source_id', 'title', 'publisher', 'url', 'checked_at', 'effective_from', 'fact', 'authority_kind'];
  if (scenario.evidence.some(source => fields.some(key => typeof source?.[key] !== 'string'))) return '';
  const sources = scenario.evidence.map(source => Object.fromEntries(fields.map(key => [key, source[key]])));
  return 'Dated reference material from the local registry. Treat it as quoted evidence for advisory review, with the original dates.\n'
    + JSON.stringify({registry: scenario.id, as_of_date: scenario.as_of_date, sources});
}

function missionInputBlockers() {
  if (!missionControl) return [];
  const blockers = [];
  const plain = directChatSelected();
  if (missionNode('knowledge').value === 'german-law'
      && (!missionKnowledgeContext() || (!plain && document.querySelector('#assistant-mode').value !== 'cpl'))) {
    blockers.push('German Law retrieval is held in this profile or mode');
  }
  if (!plain && missionNode('memory').checked !== state.questionProfile) {
    blockers.push(state.questionProfile ? 'this profile includes session Memory HAT'
      : 'this endpoint has no selectable Memory HAT context');
  }
  if (!plain && requestedMissionTools().length && (!state.readAgent
      || requestedMissionTools().some(tool => tool !== (elements.missionProfile.value === 'READ' ? 'read' : 'python')))) {
    blockers.push('selected tools require a separately enrolled mission profile');
  }
  if (!state.questionProfile && document.querySelector('#assistant-mode').value === 'plain' && cplElement('models').value.trim()) {
    blockers.push('explicit model roles need CPL');
  }
  if (mission.status?.owner_model_control) {
    if (plain && mission.status.direct_chat?.protected_proposal && missionNode('direct-scope').value !== 'LIVE') {
      blockers.push('select LIVE to submit a protected proposal');
    }
    const localCandidate = plain && missionNode('direct-scope').value === 'TEST'
      && mission.catalog.proposals[0] === mission.status.direct_chat.preferred_model;
    if (mission.catalog.busy || (!localCandidate && mission.catalog.snapshot?.status !== 'CATALOG_AVAILABLE')) {
      blockers.push('a current OpenRouter catalog is required');
    } else if (!mission.catalog.proposals[0]) {
      blockers.push('choose a main OpenRouter model');
    }
  }
  return blockers;
}

function requireMissionComposition() {
  const blockers = missionInputBlockers();
  if (!blockers.length) {
    if (missionControl) missionNode('submit-status').hidden = true;
    return true;
  }
  const detail = directChatSelected() && missionNode('direct-scope').value === 'LIVE'
    ? `${directChatReasons.DIRECT_CHAT_HOST_AUTHORITY_REQUIRED} ${blockers.join(' · ')}.`
    : `HELD · ${blockers.join(' · ')}. Adjust Mission Composition to continue.`;
  if (!directChatSelected()) missionNode('plan-controls').open = true;
  missionNode('submit-status').textContent = detail;
  missionNode('submit-status').hidden = false;
  if (state.readAgent) {
    state.readApproval = null;
    cplElement('start').disabled = true;
    cplElement('request-status').textContent = detail;
  } else invalidateCPLPlan(detail);
  missionNode('environment-run').textContent = 'Requested composition HELD';
  return false;
}

function applyMissionStatus(status) {
  if (!missionControl) return;
  if (!mission.status && state.questionProfile) missionNode('memory').checked = true;
  if (!mission.status && status.owner_model_control) missionNode('swarm-option').open = true;
  const initialDirect = !mission.status && status.direct_chat;
  mission.status = status;
  if (initialDirect) {
    mission.catalog.proposals[0] = initialDirect.preferred_model;
    const bar = document.querySelector('.assistant-mode-bar');
    bar.hidden = false;
    missionNode('critical-option').hidden = true;
    missionNode('direct-controls').prepend(bar, document.querySelector('#assistant-mode-note'));
    bar.querySelector('[value="cpl"]').textContent = 'Critical Prompt Loop · 1+3+1';
    bar.querySelector('[value="plain"]').textContent = 'Plain Chat';
    if (initialDirect.protected_proposal) bar.querySelector('[value="cpl"]').disabled = true;
    setAssistantMode(status.assistant.default_mode);
  }
  document.body.classList.toggle('owner-model-control', Boolean(status.owner_model_control));
  const test = status.critical_loop?.mode === 'TEST' || (status.demo === true && status.meta_profile === true);
  const mode = missionNode('environment-mode');
  mode.textContent = test ? 'TEST' : 'LOCAL';
  mode.dataset.tone = test ? 'test' : 'neutral';
  document.body.dataset.missionProfile = state.questionProfile ? 'private'
    : state.metaProfile || state.codingProfile ? 'governed' : 'operator';
  missionNode('live-status').textContent = test || status.critical_loop?.live_enabled !== true
    ? 'LIVE HELD' : 'LIVE · APPROVAL REQUIRED';
  missionNode('mobile-live').textContent = missionNode('live-status').textContent;
  missionNode('session-id').textContent = status.session_id ? `MISSION / ${status.session_id}` : 'MISSION / LOCAL WORKSPACE';
  missionNode('agent-availability-text').textContent = status.unified_profile
    ? 'Core reports an enrolled AgentRuntime profile. The tools below retain their own approvals.'
    : 'This runtime reports no unified coding worker. Any bounded Meta operations are shown below.';
  missionNode('dated-review').hidden = state.questionProfile || state.codingProfile || state.metaProfile;
  syncMissionModels();
  renderOpenRouterCatalog();
  renderPrivateChatReadiness(status.private_chat_readiness);
  renderMissionIntent();
  if (missionModules[mission.page]) renderMissionModule(mission.page);
  placeOwnerModelCatalog();
  renderMissionEvidence();
}

function renderPrivateChatReadiness(readiness) {
  const active = state.privateChatReadiness;
  document.body.classList.toggle('private-chat-readiness', active);
  missionNode('chat-readiness').hidden = !active;
  if (!active) return;
  const projection = readiness?.status === 'HELD' && readiness.dispatch_allowed === false ? readiness : null;
  const limits = projection?.limits;
  missionNode('chat-readiness-state').textContent = 'HELD';
  missionNode('chat-readiness-reason').textContent = projection?.reason === 'OWNER_WORKSPACE_ZERO_COST_EVIDENCE_REQUIRED'
    ? 'The owner must verify zero all-in cost for the bound OpenRouter workspace.'
    : projection?.reason === 'CREDENTIAL_BINDING_REQUIRED'
      ? 'Core could not verify the protected OpenRouter credential binding.'
      : 'Core readiness could not be verified.';
  replaceMissionFacts(missionNode('chat-readiness-gates'), [
    ['Selected model', projection ? `${projection.model} · ${projection.model_status}` : 'Unavailable'],
    ['Protected credential', projection?.credential_status || 'HELD'],
    ['Cost policy', projection?.cost_policy_status || 'HELD'],
    ['Exact plan review', projection?.owner_review_status || 'HELD'],
    ['Final owner dispatch', projection?.final_dispatch_status || 'HELD'],
    ['CPL calls for one planned question', projection?.planned_cpl_calls],
    ['Budget target', projection ? `USD ${projection.target_cost_usd}` : 'Unavailable'],
    ['Verified maximum', 'HELD'],
  ]);
  replaceMissionFacts(missionNode('chat-readiness-limits'), limits ? [
    ['Owner questions', projection.planned_questions],
    ['Input admission units per call', limits.input_tokens],
    ['Output tokens (draft / each critic / revision)', `${limits.draft_tokens} / ${limits.critic_tokens} / ${limits.revision_tokens}`],
    ['Request / CPL deadline', `${limits.request_timeout_seconds} s / ${limits.run_deadline_seconds} s`],
    ['Plan validity', `${projection.plan_ttl_seconds} s`],
    ['Attempts', 'One approval, no automatic retry'],
  ] : []);
}

function renderMissionIntent() {
  if (!missionControl) return;
  const knowledge = missionNode('knowledge').value !== 'general';
  const plain = directChatSelected();
  const datedKnowledge = knowledge && Boolean(missionKnowledgeContext())
    && (plain || document.querySelector('#assistant-mode').value === 'cpl');
  const memory = missionNode('memory').checked;
  const tools = requestedMissionTools();
  const cpl = document.querySelector('#assistant-mode').value === 'cpl';
  const customModels = Boolean(cplElement('models').value.trim());
  const proposals = (plain ? mission.catalog.proposals.slice(0, 1) : mission.catalog.proposals).filter(Boolean).length;
  const owner = mission.status?.owner_model_control;
  const paid = missionNode('paid-role-status');
  paid.hidden = !owner || plain || !mission.catalog.proposals.includes(owner.paid_test_model);
  if (!paid.hidden) {
    const snapshot = mission.catalog.snapshot;
    const route = snapshot?.paid_question_route;
    const keyBudget = snapshot?.paid_question_key_budget;
    paid.textContent = route?.status === 'TARIFF_OBSERVED'
      ? `${owner.paid_test_model} · ${route.upstream} · LIVE HELD. USD ${owner.monthly_budget_proposal_usd}/month proposed. `
        + (keyBudget === 'NO_LIMIT_REPORTED' ? 'OpenRouter reports no key cap.' : 'Review the key cap before approval.')
      : 'Paid upstream quote HELD. Refresh the catalog to check the enrolled route.';
  }
  missionNode('knowledge-state').textContent = datedKnowledge ? 'German Law · dated references'
    : knowledge ? 'German Law · requested · HELD' : 'General workspace';
  missionNode('memory-state').textContent = state.questionProfile
    ? (plain && !memory ? 'HAT context off · conversation history retained'
      : memory ? 'Core session context · included' : 'Core session context · required')
    : (memory ? 'Requested · HELD in this profile' : 'Optional context request');
  missionNode('critical-state').textContent = cpl ? '1 draft · 3 critics · 1 revision' : 'Plain Chat selected';
  missionNode('swarm-state').textContent = owner && proposals ? `${proposals} selected · Core review required`
    : owner ? 'Choose a main model'
    : proposals ? `${proposals} SELECTED_FOR_PROPOSAL`
    : customModels ? 'Requested bindings · Core review required'
    : state.questionProfile ? 'Exact model pinned by Core' : 'Core defaults';
  missionNode('tools-state').textContent = tools.length ? `${tools.length} requested · separate admission` : 'Separate admission';
  if (mission.status) {
    missionNode('session-context').textContent = datedKnowledge
      ? `German Law · dated registry selected for the next ${plain ? 'message' : 'CPL plan'}`
      : knowledge ? 'German Law requested · source binding HELD'
      : state.questionProfile ? 'Private question · session-scoped Memory HAT'
        : state.metaProfile ? 'Governed Meta profile' : 'Assistant / General workspace';
  }
  const sources = missionNode('context-sources');
  sources.replaceChildren();
  for (const [label, tone] of [
    [datedKnowledge ? 'German Law · dated reference' : knowledge ? 'German Law · requested' : 'General workspace',
      knowledge && !datedKnowledge ? 'held' : 'neutral'],
    [plain && !memory ? 'Memory HAT · off' : state.questionProfile ? 'Memory HAT · session'
      : memory ? 'Memory HAT · requested' : 'Memory HAT · not requested',
      memory && !state.questionProfile ? 'held' : 'neutral'],
    [cpl ? 'CPL selected' : 'Plain Chat', 'neutral'],
  ]) {
    const chip = document.createElement('span');
    chip.className = 'mission-tag';
    chip.dataset.tone = tone;
    chip.textContent = label;
    sources.append(chip);
  }
  renderMissionProposal();
}

function renderMissionModule(page) {
  const [title, description, initial] = missionModules[page];
  missionNode('module-title').textContent = title;
  missionNode('module-description').textContent = description;
  const stateTag = missionNode('module-status');
  const status = mission.status;
  const nonzero = status?.nonzero_cloudops;
  const reviewed = mission.moduleObservation?.page === page ? mission.moduleObservation : null;
  stateTag.textContent = reviewed?.status || (
    page === 'knowledge' && missionKnowledgeContext() ? 'Dated references · TEST'
      : page === 'memory' && state.questionProfile ? 'Session context bound'
      : page === 'nonzero' && nonzero ? (nonzero.enabled ? 'Policy reported by Core' : 'Module held')
        : page === 'tools' && (state.readAgent || status?.unified_profile) ? 'Enrolled profile available'
          : initial);
  stateTag.dataset.tone = /held|required|admission/i.test(stateTag.textContent) ? 'held' : 'neutral';
  const observation = missionNode('module-observation');
  observation.hidden = !(reviewed || (page === 'nonzero' && nonzero));
  observation.textContent = reviewed?.detail || (page === 'nonzero' && nonzero
    ? `Core: ${nonzero.backend_status || nonzero.reason_code || (nonzero.enabled ? 'enabled' : 'held')}` : '');
  const action = missionNode('module-action');
  const targets = {
    knowledge: ['Choose a knowledge profile', () => openMissionOption('knowledge-option', 'knowledge')],
    memory: ['Read Memory Patch status', checkMissionMemory],
    swarm: ['Review model roles', () => openMissionOption('swarm-option', 'primary-model')],
    tools: ['Open enrolled tools', () => showMissionPage(state.readAgent ? 'assistant' : 'meta')],
    approvals: ['Review exact plan', () => showMissionPage('critical', {target: 'cpl-panel-title'})],
  };
  action.hidden = !targets[page] || !status || (page === 'tools' && !state.readAgent && !status.unified_profile)
    || (page === 'memory' && (state.questionProfile || state.metaProfile || state.codingProfile));
  action.textContent = targets[page]?.[0] || '';
  action.onclick = targets[page]?.[1] || null;
  missionNode('android-link').hidden = page !== 'android' || !status || state.questionProfile || state.codingProfile;
  for (const child of missionNode('module-panels').children) {
    child.dataset.missionVisible = String(({
      'mission-legacy-model': 'providers',
      'mission-openrouter-catalog': 'providers',
      'mission-chat-readiness': 'approvals',
      'mission-legacy-commands': 'settings',
      'mission-legacy-runtime': 'settings',
      'mission-runtime-metrics': 'settings',
      'authority-timeline-panel': 'guardian',
      'competition-evaluation-panel': 'nonzero',
      'personal-ai-panel': 'approvals',
    })[child.id] === page);
  }
}

function openMissionOption(section, control) {
  missionNode(section).open = true;
  missionFocus(missionNode(control));
}

async function checkMissionMemory() {
  const action = missionNode('module-action');
  action.disabled = true;
  try {
    const payload = await jsonFetch('/api/memory-patch/status', {
      headers: {'X-AIOA-Intent': 'memory-patch-operator-v1'},
    });
    const result = payload.result;
    if (payload.ok !== true || payload.operation !== 'status' || result?.module_id !== 'memory-patch') {
      throw new Error('Memory status response unavailable');
    }
    mission.moduleObservation = {page: 'memory', status: result.enabled === true ? 'Configured status' : 'HELD',
      detail: `Core status: ${result.backend_status} · ${result.reason_code}`};
  } catch {
    mission.moduleObservation = {page: 'memory', status: 'HELD', detail: 'Core memory readback is unavailable.'};
  } finally {
    action.disabled = false;
    if (mission.page === 'memory') renderMissionModule('memory');
  }
}

function replaceMissionFacts(element, facts) {
  element.replaceChildren();
  for (const [label, value] of facts.filter(([, value]) => value != null && value !== '')) {
    const row = document.createElement('div');
    const key = document.createElement('dt');
    const item = document.createElement('dd');
    key.textContent = label;
    item.textContent = String(value);
    row.append(key, item);
    element.append(row);
  }
}

function revisionExcerpt(draft, final) {
  const before = draft.split(/\r?\n/), after = final.split(/\r?\n/);
  let first = 0, lastBefore = before.length, lastAfter = after.length;
  while (first < lastBefore && first < lastAfter && before[first] === after[first]) first += 1;
  while (lastBefore > first && lastAfter > first && before[lastBefore - 1] === after[lastAfter - 1]) {
    lastBefore -= 1;
    lastAfter -= 1;
  }
  const summarize = (lines, end, mark) => {
    const visible = lines.slice(first, Math.min(end, first + 12)).map(line => mark + line);
    if (end > first + 12) visible.push(`… ${end - first - 12} more lines`);
    return visible.join('\n');
  };
  return [summarize(before, lastBefore, '− '), summarize(after, lastAfter, '+ ')].filter(Boolean).join('\n');
}

function renderMissionCPL(result) {
  if (!missionControl) return;
  if (mission.cpl?.run_id !== result.run_id) mission.verified = null;
  mission.cpl = result;
  mission.read = null;
  let paidReview;
  if (mission.status?.owner_model_control && result.plan.scope === 'TEST') {
    try { paidReview = JSON.parse(result.plan.evidence).owner_model_test_binding?.paid_review; } catch {}
  }
  const paidPlan = missionNode('paid-plan');
  paidPlan.hidden = paidReview?.dispatch_allowed !== false;
  if (!paidPlan.hidden) replaceMissionFacts(paidPlan, [
    ['Selected paid model', paidReview.route.model],
    ['Proposed OpenRouter upstream', paidReview.route.upstream],
    ['CPL calls on this route', paidReview.requests_on_paid_route],
    ['Published-rate estimate', `USD ${paidReview.published_rate_estimate_usd}`],
    ['Verified total LIVE limit', 'HELD · owner billing evidence required'],
    ['Current plan', 'Local TEST · USD 0.00'],
  ]);
  const stages = [Boolean(result.draft), ...[0, 1, 2].map(index => Boolean(result.reviews[index])),
    result.execution_status === 'COMPLETED' && Boolean(result.final_answer)];
  const active = ['DRAFTING', 'REVIEWING_1', 'REVIEWING_2', 'REVIEWING_3', 'REVISING'];
  document.querySelectorAll('[data-mission-stage]').forEach((node, index) => {
    node.textContent = stages[index] ? 'Complete' : active[index] === result.execution_status ? 'Running' : 'Not run';
    node.dataset.complete = String(stages[index]);
  });
  missionNode('draft-status').textContent = result.draft ? 'Received · advisory' : 'Not run';
  missionNode('draft-text').textContent = result.draft || 'No draft has been received.';
  const final = result.execution_status === 'COMPLETED' ? result.final_answer : null;
  missionNode('revision-status').textContent = final ? 'Received · advisory' : 'Not delivered';
  missionNode('revision-text').textContent = final || 'No final revision has been delivered.';
  const comparison = result.response_comparison;
  missionNode('comparison-summary').textContent = comparison
    ? `${comparison.draft_only_normalized_lines} draft-only · ${comparison.final_only_normalized_lines} revision-only normalized lines. Semantic equivalence was not evaluated.`
    : 'Text changes are available after a completed revision.';
  const diff = missionNode('comparison-text');
  diff.textContent = comparison && result.draft && final && !comparison.exact_equal ? revisionExcerpt(result.draft, final) : '';
  diff.hidden = !diff.textContent;
  missionNode('critics').replaceChildren();
  result.plan.roles.forEach((role, index) => {
    const review = result.reviews[index];
    const item = document.createElement('details');
    const name = document.createElement('summary');
    name.textContent = `${index + 1} · ${role}${review ? '' : ' · Not run'}`;
    const body = document.createElement('pre');
    body.className = 'mission-readable';
    body.textContent = review ? JSON.stringify(review, null, 2) : 'No critique has been received.';
    item.append(name, body);
    missionNode('critics').append(item);
  });
  missionNode('review-chain').textContent = result.evidence_chain?.terminal_hash
    ? `Evidence chain · ${result.evidence_chain.terminal_hash}`
    : 'Draft → Critic 01 → Critic 02 → Critic 03 → Revision';
  renderMissionProposal();
  renderMissionEvidence();
}

function renderMissionRead(result) {
  if (!missionControl) return;
  if (mission.read?.run_id !== result.run_id) mission.verified = null;
  mission.cpl = null;
  mission.read = result;
  renderMissionProposal();
  renderMissionEvidence();
}

function renderMissionProposal() {
  const requested = missionNode('memory-update').checked;
  const result = mission.cpl;
  const available = requested && result?.execution_status === 'COMPLETED' && result.final_answer
    && result.evidence_chain?.terminal_hash && result.response_comparison?.final_sha256;
  missionNode('update-state').textContent = requested ? 'Requested · durable save HELD' : 'Owner review required before saving.';
  missionNode('proposal-summary').textContent = available
    ? 'Local proposal outline from this CPL revision. Core has not issued a Memory Patch or save approval.'
    : requested ? 'Proposal requested. Review a completed revision and its evidence first.'
      : 'Request a proposal in Mission Composition to review its context here.';
  const sources = missionNode('proposal-sources');
  missionNode('proposal-details').hidden = !available;
  replaceMissionFacts(sources, available ? [
    ['CPL run', result.run_id], ['Scope', result.plan.scope], ['Revision digest', result.response_comparison.final_sha256],
    ['Source context supplied to CPL', result.plan.evidence || 'No explicit context'],
    ['Evidence chain', result.evidence_chain.terminal_hash],
    ['Retained uncertainty', (result.reviews || []).flatMap(review => review.uncertainty || []).join(' · ') || 'See original critic reports'],
  ] : []);
  missionNode('discard-proposal').disabled = !requested;
}

function renderMissionEvidence() {
  if (!missionControl) return;
  const result = mission.cpl || mission.read;
  const runState = result?.execution_status || result?.state || result?.status;
  const summary = missionNode('evidence-summary');
  const verified = mission.verified?.runId === result?.run_id ? mission.verified : null;
  summary.textContent = verified ? (verified.ok ? 'Core verified the retained evidence.' : 'Evidence verification failed.')
    : result ? 'Evidence reported by Core. Verify the retained run before using it.'
      : 'No Core receipt available.';
  replaceMissionFacts(missionNode('evidence-fields'), result ? [
    ['Run', result.run_id], ['Core state', runState], ['Scope', result.plan?.scope || result.transport_scope],
    ['Generation requests', result.generation_requests], ['Terminal hash', result.evidence_chain?.terminal_hash],
  ] : []);
  missionNode('evidence-detail').hidden = !result;
  missionNode('evidence-body').textContent = result
    ? mission.read && !verified ? JSON.stringify({run_id: result.run_id, verification: result.verification,
      observation_count: result.receipts?.length ?? 0}, null, 2) : cplElement('trace').textContent : '';
  missionNode('evidence-verify').disabled = cplElement('verify').disabled;
  missionNode('environment-run').textContent = state.directTurn ? 'Plain Chat · TEST pending'
    : runState || (mission.status ? 'No run started' : 'Waiting for Core');
  missionNode('stop').disabled = state.directTurn ? state.directTurn.stopping
    : cplElement('cancel').disabled || state.cplStopPending;
}

const elements = {
  modelSelect: document.querySelector("#model-select"),
  modelPicker: document.querySelector("#model-picker"),
  currentModelBadge: document.querySelector("#current-model-badge"),
  modelNote: document.querySelector("#model-note"),
  chatLog: document.querySelector("#chat-log"),
  promptInput: document.querySelector("#prompt-input"),
  missionProfile: document.querySelector('#operator-mission-profile'),
  composer: document.querySelector("#composer"),
  sessionModel: document.querySelector("#session-model"),
  sessionSummary: document.querySelector("#session-summary"),
  statusCwd: document.querySelector("#status-cwd"),
  statusBrowser: document.querySelector("#status-browser"),
  statusUrl: document.querySelector("#status-url"),
  statusVault: document.querySelector("#status-vault"),
  metricTools: document.querySelector("#metric-tools"),
  metricCommands: document.querySelector("#metric-commands"),
  metricOutputs: document.querySelector("#metric-outputs"),
  viewTitle: document.querySelector("#view-title"),
  reviewForm: document.querySelector("#review-form"),
  reviewInput: document.querySelector("#review-input"),
  reviewScenarioTitle: document.querySelector("#review-scenario-title"),
  reviewScenarioMeta: document.querySelector("#review-scenario-meta"),
  reviewPrompt: document.querySelector("#review-prompt"),
  reviewAsOf: document.querySelector("#review-as-of"),
  reviewEvidence: document.querySelector("#review-evidence"),
  reviewRequestStatus: document.querySelector("#review-request-status"),
  reviewValueStatus: document.querySelector("#review-value-status"),
  reviewDecision: document.querySelector("#review-decision"),
  reviewCriticalCount: document.querySelector("#review-critical-count"),
  reviewWarningCount: document.querySelector("#review-warning-count"),
  reviewInfoCount: document.querySelector("#review-info-count"),
  reviewFindings: document.querySelector("#review-findings"),
  reviewEvidenceDigest: document.querySelector("#review-evidence-digest"),
  reviewSnapshotHash: document.querySelector("#review-snapshot-hash"),
  reviewNextStep: document.querySelector("#review-next-step"),
  authorityEffectBadge: document.querySelector("#authority-effect-badge"),
  authorityTimelineSummary: document.querySelector("#authority-timeline-summary"),
  authorityTimeline: document.querySelector("#authority-timeline"),
  competitionProviderMode: document.querySelector("#competition-provider-mode"),
  competitionProviderAvailability: document.querySelector("#competition-provider-availability"),
  competitionProviderEvidence: document.querySelector("#competition-provider-evidence"),
  competitionEvaluationSummary: document.querySelector("#competition-evaluation-summary"),
  competitionUseCaseSummary: document.querySelector("#competition-use-case-summary"),
  competitionTaskSuccess: document.querySelector("#competition-task-success"),
  competitionVerifiedEffects: document.querySelector("#competition-verified-effects"),
  competitionDuplicateEffects: document.querySelector("#competition-duplicate-effects"),
  competitionMemoryBackend: document.querySelector("#competition-memory-backend"),
  competitionVerifiedReuse: document.querySelector("#competition-verified-reuse"),
  competitionDynamicsMode: document.querySelector("#competition-dynamics-mode"),
  competitionAuthorityBoundary: document.querySelector("#competition-authority-boundary"),
  competitionMissionHeartbeat: document.querySelector("#competition-mission-heartbeat"),
  competitionReceiptState: document.querySelector("#competition-receipt-state"),
  competitionMeasurementState: document.querySelector("#competition-measurement-state"),
  competitionRestartRecovery: document.querySelector("#competition-restart-recovery"),
  competitionRecoveryStatus: document.querySelector("#competition-recovery-status"),
  competitionNonzeroReadiness: document.querySelector("#competition-nonzero-readiness"),
  competitionNonzeroApproval: document.querySelector("#competition-nonzero-approval"),
  competitionNonzeroReceipt: document.querySelector("#competition-nonzero-receipt"),
  competitionEffectExecutor: document.querySelector("#competition-effect-executor"),
  competitionNonzeroBoundary: document.querySelector("#competition-nonzero-boundary"),
  personalAIProvider: document.querySelector("#personal-ai-provider"),
  personalAIMemory: document.querySelector("#personal-ai-memory"),
  personalAICPL: document.querySelector("#personal-ai-cpl"),
  personalAIVerification: document.querySelector("#personal-ai-verification"),
  personalAIApproval: document.querySelector("#personal-ai-approval"),
  personalAIGuard: document.querySelector("#personal-ai-guard"),
  personalAIReceipt: document.querySelector("#personal-ai-receipt"),
  personalAIReplay: document.querySelector("#personal-ai-replay"),
  personalAIUsage: document.querySelector("#personal-ai-usage"),
  personalAITimeline: document.querySelector("#personal-ai-timeline"),
  personalAIMessage: document.querySelector("#personal-ai-message"),
  personalAIOperation: document.querySelector("#personal-ai-operation"),
  personalAITarget: document.querySelector("#personal-ai-target"),
  personalAIQuery: document.querySelector("#personal-ai-query"),
  personalAIPrepare: document.querySelector("#personal-ai-prepare"),
  personalAIApprove: document.querySelector("#personal-ai-approve"),
  personalAIResume: document.querySelector("#personal-ai-resume"),
  personalAIRestart: document.querySelector("#personal-ai-restart"),
  personalAIReplayButton: document.querySelector("#personal-ai-replay-button"),
  personalAITargetMode: document.querySelector("#personal-ai-target-mode"),
  personalAIEffects: document.querySelector("#personal-ai-effects"),
  personalAIExactAction: document.querySelector("#personal-ai-exact-action"),
};

async function jsonFetch(url, options = {}) {
  const response = await fetch(url, {
    ...(url.startsWith('/api/mod/') ? {cache: 'no-store'} : {}),
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(state.sessionToken ? {"X-AIOA-Session-Token": state.sessionToken} : {}),
      ...(options.headers || {}),
    },
  });
  const payload = await response.json();
  if (!response.ok) {
    const failure=new Error(payload.detail || payload.error || `Request failed: ${response.status}`);
    failure.status=response.status;
    if (url === '/api/mod/chat' && response.status === 429 && payload.error === 'PROVIDER_HTTP_429'
        && payload.state === 'HELD' && payload.live44 === false && payload.automatic_retry === false) {
      failure.labReadback = payload.lab_readback;
    }
    if(response.status===403 && location.pathname==='/coding')closeNativeCoding();
    if (failure.status === 401 && payload.error === 'QUESTION_OPERATOR_REQUIRED'
        && url.startsWith('/api/mod/') && ['/', '/index.html', '/console'].includes(location.pathname)) {
      location.assign('/login');
    }
    throw failure;
  }
  return payload;
}

function addMessage(role, body) {
  const template = document.querySelector("#message-template");
  const node = template.content.firstElementChild.cloneNode(true);
  node.querySelector(".message-role").textContent = role;
  node.querySelector(".message-body").textContent = body || "(empty)";
  if (role === "You") {
    node.classList.add("message-user");
  }
  if (role.startsWith('AIOA spArkHAT') || role.startsWith('AIOA METAGuardiansSPARK')) node.classList.add('message-product');
  elements.chatLog.appendChild(node);
  elements.chatLog.scrollTop = elements.chatLog.scrollHeight;
  if (missionControl) missionNode('empty-conversation').hidden = true;
  return node;
}

function applyStatus(status) {
  state.currentModel = status.model;
  elements.currentModelBadge.textContent = status.model;
  elements.sessionModel.textContent = status.model;
  elements.sessionSummary.textContent = status.question_profile
    ? status.direct_chat ? "Private conversation with optional Memory HAT, dated references and CPL review."
      : "Private question mission with session-scoped Memory HAT context and Critical Prompt Loop review."
    : status.meta_profile
    ? status.demo ? "Meta offline fixture · bounded READ · model and browser LIVE require separate approval."
      : "Meta native Core host · exact spend approval required · browser LIVE blocked."
    : status.demo
    ? "Isolated Personal AI demo · typed fixture target · exact human approval required."
    : status.browser_active
    ? "Browser session is active and ready for operator-approved actions."
    : "Browser is idle. Review available capabilities before requesting execution.";
  elements.statusCwd.textContent = status.cwd;
  elements.statusBrowser.textContent = status.browser_active ? "active" : "inactive";
  elements.statusUrl.textContent = status.current_url || "(none)";
  elements.statusVault.textContent = status.vault_dir;
  elements.metricTools.textContent = String((status.tools || []).length);
  elements.metricCommands.textContent = String((status.previous_commands || []).length);
  elements.metricOutputs.textContent = String((status.recent_outputs || []).length);
  if (status.critical_loop && !status.meta_profile) applyCPLStatus(status.critical_loop);
  if (state.questionProfile && state.readAgent) {
    const live = status.coding_live;
    const test = status.coding_test;
    if (live?.profile === 'PYTHON_LIVE' && live.mode === 'LIVE' && live.public === false
        && live.artifact_evidence_scope === 'TEST') {
      state.privatePythonProfile = 'PYTHON_LIVE';
    } else if (test?.profile === 'PYTHON_TEST' && test.mode === 'TEST' && test.public === false) {
      state.privatePythonProfile = 'PYTHON_TEST';
    } else {
      state.privatePythonProfile = null;
    }
    for (const option of elements.missionProfile.options) {
      option.hidden = option.disabled = !privateMissionProfileAvailable(option.value);
    }
    document.querySelector('#operator-mission-options').hidden = !state.privatePythonProfile;
    if (!privateMissionProfileAvailable(elements.missionProfile.value)) {
      elements.missionProfile.value = state.privatePythonProfile || 'READ';
      state.readApproval = null;
      cplElement('start').disabled = true;
    }
    updateMissionProfile();
  }
  state.metaProfile = status.meta_profile === true;
  if (state.metaProfile) {
    for (const node of document.querySelectorAll('.quick-action, #switch-model, #model-picker button')) node.disabled = true;
    if (!missionControl) for (const tab of document.querySelectorAll('.view-tab')) tab.hidden = tab.dataset.view !== 'meta';
  }
  if (status.demo || status.meta_profile) {
    document.querySelector('#assistant-submit').disabled = true;
    document.querySelector('#assistant-mode').disabled = true;
    elements.modelSelect.disabled = true;
  }
  applyMissionStatus(status);
}

async function refreshStatus() {
  const payload = await jsonFetch("/api/status");
  applyStatus(payload);
  hydrateModelSelect(payload.available_models, payload.model);
  return payload;
}

function renderNativeConsole(payload) {
  const node = document.querySelector('#native-console-metadata');
  if (!node) return;
  node.textContent = payload
    ? JSON.stringify(payload, null, 2)
    : 'Native evidence: UNBOUND';
}

function renderAuthorityTimeline(payload) {
  renderNativeConsole(payload.native_console);
  elements.authorityEffectBadge.textContent = payload.effect_authority || "UNAVAILABLE";
  elements.authorityTimelineSummary.textContent = payload.timeline_is_read_only_projection
    ? "Read-only projection: model, CPL, memory and DVM can advise; only Core/human-bound gates may authorize effects."
    : "Authority projection unavailable.";
  elements.authorityTimeline.replaceChildren();
  for (const event of payload.events || []) {
    const node = document.createElement("article");
    node.className = "finding";
    const authority = document.createElement("span");
    authority.className = "finding-severity";
    authority.textContent = event.authority || "UNKNOWN";
    const body = document.createElement("div");
    const title = document.createElement("h4");
    title.textContent = (event.stage || "stage").replaceAll("_", " ");
    const detail = document.createElement("p");
    detail.textContent = `${event.status || "UNAVAILABLE"} · ${event.source || "runtime"}`;
    body.append(title, detail);
    node.append(authority, body);
    elements.authorityTimeline.appendChild(node);
  }
}

async function refreshAuthorityTimeline() {
  try {
    renderAuthorityTimeline(await jsonFetch("/api/authority-timeline"));
  } catch (error) {
    renderNativeConsole({status: "UNKNOWN", read_only: true, authority: "NONE"});
    elements.authorityEffectBadge.textContent = "UNAVAILABLE";
    elements.authorityTimelineSummary.textContent = "READ failed; prior evidence is unavailable.";
    elements.authorityTimeline.replaceChildren();
    throw error;
  }
}

function renderCompetitionEvaluation(payload) {
  elements.competitionProviderMode.textContent = payload.provider_mode || "EXTERNAL_UNAVAILABLE";
  elements.competitionEvaluationSummary.textContent = payload.status === "PASS"
    ? "PASS · explicit trajectory/outcome metrics only; hidden reasoning is not requested or stored."
    : `${payload.status || "UNAVAILABLE"} · competition evidence is not being presented as a successful run.`;
  elements.competitionTaskSuccess.textContent = Number.isFinite(payload.task_success_rate)
    ? `${Math.round(payload.task_success_rate * 100)}%` : "—";
  elements.competitionVerifiedEffects.textContent = String(payload.tool_usage?.verified_effects ?? "—");
  elements.competitionDuplicateEffects.textContent = String(payload.tool_usage?.duplicate_effects ?? "—");
  const memory = payload.memory || {};
  elements.competitionMemoryBackend.textContent = memory.backend_mode === "LIVE_COCKROACH"
    ? "CockroachDB LIVE"
    : memory.backend_mode === "TEST_FIXTURE"
      ? "Fixture"
      : "Unknown";
  elements.competitionVerifiedReuse.textContent = memory.reuse_zero_write === true
    ? "ZERO_WRITE" : "UNVERIFIED";
  elements.competitionDynamicsMode.textContent = memory.dvm_pheromone_mode || "UNKNOWN";
  const nonzero = payload.nonzero || {};
  elements.competitionNonzeroReadiness.textContent = nonzero.status || "UNAVAILABLE";
  elements.competitionNonzeroApproval.textContent = nonzero.approval_status || "UNVERIFIED";
  elements.competitionNonzeroReceipt.textContent = nonzero.receipt_status || "UNVERIFIED";
  elements.competitionEffectExecutor.textContent = nonzero.competition_effect_executor || "UNKNOWN";
  elements.competitionNonzeroBoundary.textContent = nonzero.nonzero_executor_invoked === false
    ? `Non-Zero ${nonzero.implementation || "UNKNOWN"} · ${nonzero.mode || "UNKNOWN"}/${nonzero.provider || "UNKNOWN"} · ${nonzero.relationship || "read-only"}. Competition receipt stays owned by ${nonzero.receipt_source || "ServiceGuard"}; Non-Zero executor was not invoked.`
    : "Non-Zero boundary unavailable or inconsistent.";
  const reliability = payload.reliability || {};
  elements.competitionAuthorityBoundary.textContent =
    reliability.human_bound_effect_authority === true
    && reliability.provider_output_authority === false
      ? "CORE + HUMAN" : "UNVERIFIED";
  const replay = reliability.restart_replay_status || "UNAVAILABLE";
  const independent = reliability.independent_effect_verified === true ? "VERIFIED" : "UNVERIFIED";
  const verifiedMode = reliability.independent_measurement_state || "UNAVAILABLE";
  const duplicateEffects = payload.tool_usage?.duplicate_effects;
  elements.competitionUseCaseSummary.textContent =
    `Use case: long-running service maintenance. The agent observes and prepares a transition; after the human-bound gate, Service Guard applies one disposable local effect. Verified target state: ${verifiedMode}; duplicate effects after restart: ${duplicateEffects ?? "—"}.`;
  elements.competitionMissionHeartbeat.textContent = reliability.mission_heartbeat_state || "UNAVAILABLE";
  elements.competitionReceiptState.textContent = reliability.durable_receipt_verified === true
    ? "VERIFIED" : "UNVERIFIED";
  elements.competitionMeasurementState.textContent = reliability.independent_measurement_state || "UNAVAILABLE";
  elements.competitionRestartRecovery.textContent = reliability.restart_recovery_state || "UNAVAILABLE";
  const attempts = payload.trajectory_efficiency?.effect_attempts_per_verified_effect;
  elements.competitionRecoveryStatus.textContent =
    `Memory: ${memory.backend_id || "UNKNOWN"} (${memory.schema_profile || "UNKNOWN"}) · receipt: ${reliability.receipt_state || "UNAVAILABLE"} · restart/replay: ${replay} · independent measurement: ${independent} · effect attempts/verified effect: ${attempts ?? "—"}.`;
}

async function refreshCompetitionEvaluation() {
  renderCompetitionEvaluation(await jsonFetch("/api/competition-evaluation"));
}

function renderProviderAvailability(payload) {
  const mode = payload.provider_mode || "UNKNOWN";
  elements.competitionProviderAvailability.textContent = mode;
  if (payload.evidence_available === true) {
    const checked = payload.checked_at_utc || "unknown time";
    const model = payload.model || "unknown model";
    const reason = payload.reason ? ` · reason: ${payload.reason}` : "";
    elements.competitionProviderEvidence.textContent =
      `${payload.status || mode} · ${model} · checked ${checked}${reason} · read-only evidence.`;
  } else {
    elements.competitionProviderEvidence.textContent =
      `${payload.status || "UNAVAILABLE"} · no explicit provider-availability evidence configured.`;
  }
}

async function refreshProviderAvailability() {
  renderProviderAvailability(await jsonFetch("/api/provider-availability"));
}

function renderPersonalAI(payload) {
  state.personalAI = payload;
  const mode = payload.provider?.mode || payload.provider?.execution_mode || "UNKNOWN";
  const provider = payload.provider?.provider_id || "UNKNOWN";
  const model = payload.provider?.model_id || "UNKNOWN";
  elements.personalAIProvider.textContent = `${payload.judge?.provider_kind_badge || ""} · ${payload.judge?.provider_badge || provider} · ${model} · ${payload.judge?.provider_state || mode}`;
  elements.personalAITargetMode.textContent = payload.judge?.target_kind_badge || payload.judge?.target_badge || payload.target?.mode || "UNKNOWN";
  const pending = payload.service_guard?.reconciliation_pending === true;
  const applyCount = !pending && Number.isInteger(payload.effects?.apply_count) ? payload.effects.apply_count : "UNKNOWN";
  const duplicateCount = !pending && Number.isInteger(payload.effects?.duplicate_count) ? payload.effects.duplicate_count : "UNKNOWN";
  elements.personalAIEffects.textContent = `${applyCount} applied · ${duplicateCount} duplicate`;
  elements.personalAIExactAction.textContent = payload.proposal_id ? `${payload.target_id} · ${payload.action?.effect || "SET_MAINTENANCE"} · revision ${payload.action?.expected_target_revision ?? "UNKNOWN"} · proposal ${payload.proposal_id}` : "Not prepared";
  const selected = payload.memory?.selected_count ?? 0;
  elements.personalAIMemory.textContent = `${payload.memory?.status || "UNKNOWN"} · ${selected} bounded reference${selected === 1 ? "" : "s"} · content hidden`;
  elements.personalAICPL.textContent = `${payload.cpl?.status || "UNKNOWN"} · ${payload.cpl?.scope || "NOT_RUN"} · ADVISORY_ONLY`;
  elements.personalAIVerification.textContent = `${payload.verification?.status || "UNKNOWN"} · ${payload.verification?.delta || "UNKNOWN"}`;
  elements.personalAIApproval.textContent = payload.approval?.status || "REQUIRED";
  elements.personalAIGuard.textContent = `${payload.service_guard?.state || "UNKNOWN"} · effect ${payload.service_guard?.outcome || (payload.service_guard?.verified_effect === true ? "VERIFIED" : "NOT VERIFIED")}${pending ? " · RECONCILIATION PENDING" : ""}`;
  elements.personalAIReceipt.textContent = payload.receipt?.id
    ? `${payload.receipt.id} · ${payload.receipt.digest}` : "—";
  elements.personalAIReplay.textContent = payload.replay?.reason
    || (payload.service_guard?.reconciliation_pending ? "RECONCILIATION PENDING" : "—");
  elements.personalAIUsage.textContent = `${payload.provider?.estimated_units ?? "—"} estimated · ${payload.provider?.actual_units ?? "—"} actual`;
  elements.personalAITimeline.replaceChildren();
  for (const row of payload.timeline || []) {
    const item = document.createElement("span");
    item.className = "personal-ai-state";
    item.textContent = row.state || "UNKNOWN";
    elements.personalAITimeline.appendChild(item);
  }
  const current = payload.service_guard?.state;
  elements.personalAIApprove.disabled = current !== "APPROVAL_REQUIRED";
  elements.personalAIResume.disabled = !["APPROVED", "EXECUTED", "RECONCILED"].includes(current);
  elements.personalAIRestart.disabled = !["EXECUTED", "RECONCILED"].includes(current);
  elements.personalAIReplayButton.disabled = !["RECONCILED", "REPLAY_BLOCKED"].includes(current);
  elements.personalAIPrepare.disabled = Boolean(payload.blocked_reason) || (current && !["NOT_PREPARED", "APPROVAL_REQUIRED"].includes(current));
  if (payload.blocked_reason) elements.personalAIMessage.textContent = payload.blocked_reason;
}

async function refreshPersonalAI() {
  renderPersonalAI(await jsonFetch("/api/personal-ai/status"));
}

async function preparePersonalAI() {
  const payload = await jsonFetch("/api/personal-ai/prepare", {
    method: "POST",
    headers: {"X-AIOA-Intent": "personal-ai-prepare-v1"},
    body: JSON.stringify({
      operation_id: elements.personalAIOperation.value.trim(),
      target_id: elements.personalAITarget.value.trim(),
      memory_query: elements.personalAIQuery.value.trim(),
    }),
  });
  renderPersonalAI(payload);
  if (payload.service_guard?.state !== "APPROVAL_REQUIRED") {
    throw new Error("Preparation did not stop at the approval boundary.");
  }
  elements.personalAIMessage.textContent = "Prepared and verified. No effect occurred. Inspect the exact proposal id before approving.";
}

async function approvePersonalAI() {
  if (!state.personalAI?.proposal_id) throw new Error("Prepare an exact proposal first.");
  const payload = await jsonFetch("/api/personal-ai/approve", {
    method: "POST",
    headers: {"X-AIOA-Intent": "personal-ai-approve-exact-v1"},
    body: JSON.stringify({proposal_id: state.personalAI.proposal_id}),
  });
  renderPersonalAI(payload);
  elements.personalAIMessage.textContent = "Exact proposal approved. The effect has not run; Execute / reconcile is a separate action.";
}

async function resumePersonalAI() {
  if (!state.personalAI?.operation_id) throw new Error("Prepare an operation first.");
  const payload = await jsonFetch("/api/personal-ai/resume", {
    method: "POST",
    headers: {"X-AIOA-Intent": "personal-ai-resume-v1"},
    body: JSON.stringify({operation_id: state.personalAI.operation_id}),
  });
  renderPersonalAI(payload);
  elements.personalAIMessage.textContent = payload.service_guard?.state === "REPLAY_BLOCKED"
    ? "Replay blocked by the durable verified receipt. No duplicate effect was sent."
    : "ServiceGuard result loaded from receipt and independent readback.";
}

async function restartPersonalAI() {
  const payload = await jsonFetch("/api/personal-ai/restart", {
    method: "POST", headers: {"X-AIOA-Intent": "personal-ai-restart-v1"},
    body: JSON.stringify({operation_id: state.personalAI.operation_id}),
  });
  renderPersonalAI(payload);
  elements.personalAIMessage.textContent = "Runtime reopened from persistent files. Independent readback reconciled; no dispatch and no second effect.";
}

async function replayPersonalAI() {
  const payload = await jsonFetch("/api/personal-ai/replay", {
    method: "POST", headers: {"X-AIOA-Intent": "personal-ai-replay-v1"},
    body: JSON.stringify({operation_id: state.personalAI.operation_id}),
  });
  renderPersonalAI(payload);
  elements.personalAIMessage.textContent = "REPLAY_BLOCKED · duplicate effects = 0.";
}

function parseModelChoices(availableModels) {
  return (availableModels || []).filter(line => typeof line === 'string').map((line) => {
    const [aliasPart, modelPart = aliasPart] = line.split("->").map((item) => item.trim());
    return {
      label: aliasPart,
      value: modelPart,
    };
  });
}

function hydrateModelSelect(availableModels, currentModel) {
  const choices = parseModelChoices(availableModels);
  elements.modelSelect.innerHTML = "";
  for (const choice of choices) {
    const option = document.createElement("option");
    option.value = choice.value;
    option.textContent = `${choice.label} -> ${choice.value}`;
    option.selected = choice.value === currentModel;
    elements.modelSelect.appendChild(option);
  }

  if (!choices.some((choice) => choice.value === currentModel)) {
    const option = document.createElement("option");
    option.value = currentModel;
    option.textContent = currentModel;
    option.selected = true;
    elements.modelSelect.appendChild(option);
  }
  if (missionControl) {
    mission.models = [...new Set([currentModel, ...choices.map(choice => choice.value)])].filter(Boolean).map(full => {
      const slash = full.indexOf('/');
      return {full, provider: slash >= 0 ? full.slice(0, slash) : '', exact: slash >= 0 ? full.slice(slash + 1) : full};
    });
    syncMissionModels();
  }
  hydrateModelPicker(choices, currentModel);
}

function hydrateModelPicker(choices, currentModel) {
  elements.modelPicker.innerHTML = "";
  for (const choice of choices) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "model-pill";
    button.dataset.model = choice.value;
    button.textContent = choice.label;
    button.title = choice.value;
    button.setAttribute("aria-pressed", String(choice.value === currentModel));
    if (choice.value === currentModel) {
      button.classList.add("model-pill-active");
    }
    button.addEventListener("click", async () => {
      elements.modelSelect.value = choice.value;
      try {
        await switchModel();
      } catch (error) {
        elements.modelNote.textContent = String(error);
      }
    });
    elements.modelPicker.appendChild(button);
  }
}

async function switchModel() {
  invalidateCPLPlan('Model selection changed. Preview a new immutable plan.');
  state.modelSwitchPending = true;
  const model = elements.modelSelect.value;
  elements.modelNote.textContent = `Switching to ${model}…`;
  try {
    const payload = await jsonFetch("/api/model", {
    method: "POST",
    body: JSON.stringify({ model }),
    });
    elements.modelNote.textContent =
    payload.notice || `Assistant model switched to ${payload.model}. Evidence review remains local.`;
    applyStatus(payload.status);
    hydrateModelSelect(payload.status.available_models, payload.status.model);
  } finally {
    state.modelSwitchPending = false;
  }
}

async function sendPrompt(prompt) {
  addMessage("You", prompt);
  const payload = await jsonFetch("/api/chat", {
    method: "POST",
    body: JSON.stringify({ prompt, mode: document.querySelector('#assistant-mode').value }),
  });
  // A command or explicit bypass must never be labeled as a CPL final.
  if (payload.mode === 'cpl') throw new Error('Unexpected plan response; no unapproved final delivered.');
  addMessage(payload.mode === 'plain' ? 'AIOA METAGuardiansSPARK · Plain Chat · NOT CPL reviewed' : 'Core command', payload.transcript);
  applyStatus(payload.status);
}

function setView(view) {
  const modulePage = missionControl && Object.hasOwn(missionModules, view);
  const assistant = view === 'assistant' || view === 'critical';
  for (const tab of document.querySelectorAll(".view-tab")) {
    const selected = tab.dataset.view === view || (view === 'agent' && tab.dataset.view === 'meta');
    tab.classList.toggle("view-tab-active", selected);
    if (selected) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  document.querySelector("#assistant-view").hidden = !assistant;
  document.querySelector("#review-view").hidden = view !== "review";
  document.querySelector("#meta-view").hidden = view !== "meta";
  if (!missionControl) {
    elements.viewTitle.textContent = view === 'meta' ? 'METAGuardiansSPARK Mission Control'
      : view === 'review' ? 'Dated evidence review' : 'Assistant runtime';
    return;
  }
  mission.page = view;
  document.querySelector('.workspace').dataset.missionView = view;
  for (const button of document.querySelectorAll('[data-mission-page]')) {
    if (button.dataset.missionPage === view) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  missionNode('review-view').hidden = view !== 'memory-review';
  missionNode('module-view').hidden = !modulePage;
  if (modulePage) renderMissionModule(view);
  placeOwnerModelCatalog();
  const labels = {
    assistant: ['Mission Control', 'A single conversation. A coordinated swarm.'],
    critical: ['Critical Prompt Loop', 'Inspect the draft, three critiques and the final revision.'],
    meta: ['AgentRuntime', 'Governed missions and existing runtime controls.'],
    review: ['Evidence & Receipts', 'Inspect the current mission and the dated reference registry.'],
    'memory-review': ['Review & memory update', mission.cpl
      ? `${mission.cpl.run_id} · ${mission.cpl.plan.scope} · same mission and source lineage`
      : 'Same mission, source lineage and review history.'],
  };
  const [title, subtitle] = labels[view] || [missionModules[view][0], 'Mission Control'];
  elements.viewTitle.textContent = title;
  missionNode('view-subtitle').hidden = false;
  missionNode('view-subtitle').textContent = subtitle;
  if (mission.status?.direct_chat) updateDirectChatControls();
  renderMissionEvidence();
}

function renderEvidence(evidence) {
  elements.reviewEvidence.innerHTML = "";
  const template = document.querySelector("#evidence-template");
  for (const source of evidence || []) {
    const node = template.content.firstElementChild.cloneNode(true);
    node.querySelector(".evidence-title").textContent = source.title;
    node.querySelector(".evidence-meta").textContent =
      `${source.publisher} · effective ${source.effective_from} · checked ${source.checked_at}`;
    node.querySelector(".evidence-fact").textContent = source.fact;
    const link = node.querySelector(".evidence-link");
    link.href = source.url;
    link.setAttribute("aria-label", `Open official source: ${source.title}`);
    elements.reviewEvidence.appendChild(node);
  }
}

async function loadReviewScenario() {
  const scenario = await jsonFetch("/api/review/scenario");
  state.scenario = scenario;
  if (missionControl) {
    renderMissionIntent();
    if (mission.page === 'knowledge') renderMissionModule('knowledge');
  }
  elements.reviewScenarioTitle.textContent = scenario.title;
  elements.reviewScenarioMeta.textContent =
    `${scenario.jurisdiction} · ${scenario.domain} · ${scenario.risk_domain}`;
  elements.reviewPrompt.textContent = scenario.prompt;
  elements.reviewInput.value = scenario.candidate_answer;
  elements.reviewAsOf.textContent = `as of ${scenario.as_of_date}`;
  renderEvidence(scenario.evidence);
}

function readableStatus(status) {
  return String(status || "unknown")
    .toLowerCase()
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function renderReview(result) {
  elements.reviewValueStatus.textContent = readableStatus(result.value_status);
  elements.reviewDecision.textContent = readableStatus(result.decision_state);
  elements.reviewDecision.className = "badge badge-warning";
  elements.reviewCriticalCount.textContent = String(result.severity_counts.critical);
  elements.reviewWarningCount.textContent = String(result.severity_counts.warning);
  elements.reviewInfoCount.textContent = String(result.severity_counts.info);
  elements.reviewEvidenceDigest.textContent = result.evidence_digest;
  elements.reviewSnapshotHash.textContent = result.snapshot_hash;
  elements.reviewNextStep.textContent = result.operator_next_step;
  renderEvidence(result.evidence);

  elements.reviewFindings.innerHTML = "";
  const template = document.querySelector("#finding-template");
  for (const finding of result.findings) {
    const node = template.content.firstElementChild.cloneNode(true);
    node.classList.add(`finding-${finding.severity}`);
    const severity = node.querySelector(".finding-severity");
    severity.textContent = finding.severity;
    severity.classList.add(`severity-${finding.severity}`);
    node.querySelector(".finding-title").textContent = finding.title;
    node.querySelector(".finding-detail").textContent = finding.detail;
    elements.reviewFindings.appendChild(node);
  }
}

async function runReview() {
  const candidateAnswer = elements.reviewInput.value.trim();
  if (!candidateAnswer) {
    elements.reviewRequestStatus.textContent = "Candidate answer is required.";
    return;
  }
  elements.reviewRequestStatus.textContent = "Running deterministic comparison…";
  const result = await jsonFetch("/api/review", {
    method: "POST",
    body: JSON.stringify({ candidate_answer: candidateAnswer }),
  });
  renderReview(result);
  elements.reviewRequestStatus.textContent =
    `Completed locally as ${result.review_id}; no provider or network call was used.`;
}

document.querySelector("#switch-model").addEventListener("click", async () => {
  try {
    await switchModel();
  } catch (error) {
    elements.modelNote.textContent = String(error);
  }
});

document.querySelector("#refresh-status").addEventListener("click", async () => {
  if (state.codingProfile === null) return;
  if (state.codingProfile) {
    document.querySelector('#coding-refresh').click();
    return;
  }
  if (state.directTurn) {
    await pollDirectChat(state.directTurn);
    return;
  }
  try {
    if (state.readAgent) {
      await refreshStatus();
      if (state.readMission) await pollReadMission(state.readMission.run_id);
      return;
    }
    await Promise.all([refreshStatus(), refreshAuthorityTimeline(), refreshCompetitionEvaluation(), refreshProviderAvailability(), refreshPersonalAI()]);
  } catch (error) {
    if (state.readAgent && state.readMission) {
      nextReadRevision();
      showReadMissionUnknown('Core status is unavailable. Use Refresh status to check again.');
      return;
    }
    addMessage("System", `Refresh failed: ${error}`);
  }
});

for (const tab of document.querySelectorAll(".view-tab")) {
  tab.addEventListener("click", () => {
    if (missionControl) showMissionPage(tab.dataset.view);
    else setView(tab.dataset.view);
  });
}

for (const button of document.querySelectorAll(".quick-action")) {
  button.addEventListener("click", () => {
    setView("assistant");
    elements.promptInput.value = button.dataset.prompt || "";
    elements.promptInput.focus();
  });
}

elements.composer.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (state.privateChatReadiness) return;
  const prompt = elements.promptInput.value;
  if (!prompt.trim() || state.cplRunning) {
    return;
  }
  if (directChatSelected()) {
    if (requireMissionComposition()) await sendDirectChat(prompt);
    return;
  }
  if (!prompt.trimStart().startsWith('/') && !requireMissionComposition()) return;
  if (state.readAgent) {
    await prepareReadMission(prompt);
    return;
  }
  if (document.querySelector('#assistant-mode').value === 'cpl' && !prompt.trimStart().startsWith('/')) {
    await previewCPL();
    return;
  }
  invalidateCPLPlan();
  try {
    await sendPrompt(prompt);
  } catch (error) {
    addMessage("System", `Request failed: ${error}`);
  }
});

elements.promptInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    elements.composer.requestSubmit();
  }
});

elements.reviewForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await runReview();
  } catch (error) {
    elements.reviewRequestStatus.textContent = `Review failed: ${error}`;
  }
});

document.querySelector("#load-stale").addEventListener("click", () => {
  if (state.scenario) {
    elements.reviewInput.value = state.scenario.candidate_answer;
  }
});

document.querySelector("#load-corrected").addEventListener("click", () => {
  if (state.scenario) {
    elements.reviewInput.value = state.scenario.corrected_example;
  }
});

elements.personalAIPrepare.addEventListener("click", async () => {
  try { await preparePersonalAI(); }
  catch (error) { elements.personalAIMessage.textContent = `Preparation stopped: ${error}`; }
});
elements.personalAIApprove.addEventListener("click", async () => {
  try { await approvePersonalAI(); }
  catch (error) { elements.personalAIMessage.textContent = `Approval stopped: ${error}`; }
});
elements.personalAIResume.addEventListener("click", async () => {
  try { await resumePersonalAI(); }
  catch (error) {
    elements.personalAIMessage.textContent = `Outcome unknown or stopped: ${error}. Read status before any further action.`;
    try { await refreshPersonalAI(); } catch (_statusError) { /* remain fail closed */ }
  }
});
elements.personalAIRestart.addEventListener("click", async () => {
  try { await restartPersonalAI(); }
  catch (error) { elements.personalAIMessage.textContent = `Restart/reconciliation stopped: ${error}`; }
});
elements.personalAIReplayButton.addEventListener("click", async () => {
  try { await replayPersonalAI(); }
  catch (error) { elements.personalAIMessage.textContent = `Replay stopped: ${error}`; }
});

function mountAgentWorkspace(post, explain, selectVerifiedPdf) {
  function element(tag, text = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }
  function button(text, action) {
    const node = element('button', text);
    node.type = 'button';
    node.className = 'button';
    node.addEventListener('click', action);
    return node;
  }
  function label(text, field) {
    const node = element('label', text + ' ');
    node.append(field);
    return node;
  }

  const panel = element('details');
  const controls = element('fieldset');
  const files = element('ul');
  const downloads = element('ul');
  downloads.setAttribute('aria-label', 'Verified session downloads');
  const entries = element('ul');
  const memoryStatus = element('p');
  const feedback = element('p');
  feedback.setAttribute('role', 'status');
  panel.append(element('summary', 'Attachments and session memory'), controls, feedback);
  panel.hidden = true;

  const file = element('input');
  file.type = 'file';
  file.accept = '.txt,.md,.markdown,.json,.csv,.pdf';
  const hat = element('select');
  const saved = element('input');
  saved.maxLength = 512;
  const recall = element('select');
  const draft = element('input');
  draft.type = 'checkbox';
  const remember = button('Remember', () => void run(async () => {
    renderMemory(await post('memory', {remember: saved.value}));
    saved.value = '';
  }));
  const enroll = button('Add file', () => void run(async () => {
    const chosen = file.files[0];
    if (!chosen || chosen.size > 16384) throw new Error('MOD_DOCUMENT_UPLOAD_LIMIT');
    const bytes = new Uint8Array(await chosen.arrayBuffer());
    const data = btoa(String.fromCharCode(...bytes));
    renderFiles(await post('files', {name: chosen.name, data}));
    file.value = '';
  }));
  const memoryControls = element('div');
  controls.append(
    element('h3', 'Files'),
    element('p', 'Files stay in this session. Select up to three to share with the chosen model on the next message.'),
    label('Choose file', file), enroll, files, downloads,
    label('Allow a downloadable report draft on the next message', draft), memoryControls,
  );
  memoryControls.append(
    element('h3', 'Memory HAT'), memoryStatus,
    label('HAT profile', hat), label('Session preference', saved), remember, entries,
    label('Share a saved entry with the model on the next message', recall),
  );
  hat.addEventListener('change', () => void run(async () => {
    renderMemory(await post('memory', {hat: hat.value}));
  }));

  let busy = false;
  let sending = false;
  function setSending(value) {
    sending = value;
    controls.disabled = busy || sending;
  }
  async function run(action) {
    if (busy || sending) return;
    busy = controls.disabled = true;
    feedback.textContent = '';
    try {
      await action();
    } catch (error) {
      feedback.textContent = explain(error.message);
    } finally {
      busy = false;
      controls.disabled = sending;
    }
  }
  function renderFiles(result) {
    const selected = new Set(checkedFiles());
    files.replaceChildren(...result.files.map(item => {
      const row = element('li');
      const share = element('input');
      share.type = 'checkbox';
      share.value = item.name;
      share.checked = selected.has(item.name);
      row.append(label(item.name, share), button('Remove ' + item.name, () => void run(async () => {
        renderFiles(await post('files', {name: item.name}));
      })));
      return row;
    }));
    downloads.replaceChildren(...(result.downloads || []).map(artifact => {
      const row = element('li');
      renderArtifact(row, artifact);
      return row;
    }));
  }
  function renderMemory(result) {
    memoryStatus.textContent = (result.enabled ? 'Enabled' : 'Disabled')
      + ' · Profile context and saved session entries · Durable personal memory ' + result.durable
      + ' · Recent chat history is separate.';
    hat.replaceChildren(...result.hats.map(name => new Option(name, name)));
    hat.value = result.hat;
    const previouslySelected = recall.value;
    recall.replaceChildren(new Option('No saved entry', ''), ...result.entries.map(
      entry => new Option(entry.text, entry.id)));
    if (result.enabled && result.entries.some(entry => entry.id === previouslySelected)) {
      recall.value = previouslySelected;
    }
    recall.disabled = saved.disabled = remember.disabled = !result.enabled;
    entries.replaceChildren(...result.entries.map(entry => {
      const row = element('li', entry.text + ' · ' + entry.source + ' ');
      row.append(button('Forget', () => void run(async () => {
        renderMemory(await post('memory', {forget: entry.id}));
      })));
      return row;
    }));
  }
  function checkedFiles() {
    return Array.from(files.querySelectorAll('input:checked'), item => item.value);
  }
  function clearSelection() {
    files.querySelectorAll('input:checked').forEach(item => { item.checked = false; });
    recall.value = '';
    draft.checked = false;
  }
  function selection() {
    if (busy) throw new Error('MOD_BUSY');
    const selected = {files: checkedFiles(), memory: recall.value || null, draft: draft.checked};
    if (selected.files.length > 3) throw new Error('Select up to three files for this message.');
    return selected.files.length || selected.memory || selected.draft ? selected : undefined;
  }
  function show(visible, mission = false) {
    panel.hidden = !visible;
    memoryControls.hidden = mission;
    if (visible) void run(async () => {
      const [fileView, memoryView] = await Promise.all([
        jsonFetch('/api/mod/files'), jsonFetch('/api/mod/memory'),
      ]);
      renderFiles(fileView);
      renderMemory(memoryView);
    });
  }
  function renderArtifact(parent, artifact) {
    const feedback = element('p', (artifact.origin === 'broker' ? 'Public file · HTTPS broker' :
      artifact.media_type === 'application/pdf' ? 'PDF report' : 'Downloadable draft')
      + ' · ' + artifact.bytes + ' bytes · SHA-256 ' + artifact.sha256);
    feedback.setAttribute('role', 'status');
    parent.append(feedback, button('Download ' + artifact.name, async () => {
      try {
        await downloadWorkspaceArtifact(artifact, post);
      } catch (_error) {
        feedback.textContent = 'Artifact verification failed. Download withheld.';
      }
    }));
    if (artifact.origin === 'broker' && artifact.media_type === 'application/pdf') {
      parent.append(button('Analyze PDF', () => selectVerifiedPdf('Analyze', artifact.operation_id)),
        button('Prepare excerpt report', () => selectVerifiedPdf('Export', artifact.operation_id)));
    }
  }
  function showResult(answer, result) {
    if (result.memory_context) {
      const info = result.memory_context;
      answer.append(element('p', 'Memory HAT ' + (info.enabled ? 'enabled' : 'disabled')
        + (info.hat ? ' · ' + info.hat + ' profile' : '')
        + (info.recall_source ? ' · ' + info.recall_source : '')
        + ' · Chat history turns ' + info.history_turns));
    }
    if (result.file_sources?.length) {
      const sources = element('ul');
      sources.setAttribute('aria-label', 'File source excerpts');
      for (const hit of result.file_sources) {
        const row = element('li', hit.path + ' · line ' + hit.line_number);
        row.append(element('blockquote', hit.excerpt));
        sources.append(row);
      }
      answer.append(sources);
    }
    for (const artifact of [result.artifact_draft, result.report_draft].filter(Boolean)) {
      renderArtifact(answer, artifact);
    }
    if (result.download_error) {
      answer.append(element('p', explain(result.download_error)));
    }
    if (result.artifact_error || result.report_error) {
      answer.append(element('p', {
        MOD_PDF_SOURCE_REQUIRED: 'PDF unavailable. A public HTTPS page must be read successfully.',
        MOD_PDF_REPORT_INCOMPLETE: 'PDF unavailable. The report did not complete.',
        MOD_PDF_RENDERER_UNAVAILABLE: 'PDF unavailable. The local renderer is unavailable.',
      }[result.artifact_error || result.report_error] || 'PDF report unavailable · '
        + explain(result.artifact_error || result.report_error)));
    }
  }
  return {panel, show, selection, clearSelection, setSending, showResult};
}

function downloadWorkspaceText(artifact) {
  downloadWorkspaceBlob(artifact.name, new Blob([artifact.text], {type: 'text/plain;charset=utf-8'}));
}

async function downloadWorkspaceArtifact(artifact, post) {
  const broker = artifact.origin === 'broker';
  let encoded = artifact.data;
  if (broker) {
    const stored = await post('files', {download: artifact.operation_id});
    if (!['origin', 'operation_id', 'name', 'bytes', 'sha256', 'media_type'].every(key => stored[key] === artifact[key])) {
      throw new Error('MOD_ARTIFACT_CHANGED');
    }
    encoded = stored.data;
  } else if (artifact.media_type !== 'application/pdf') {
    downloadWorkspaceText(artifact);
    return;
  }
  const bytes = Uint8Array.from(atob(encoded), char => char.charCodeAt(0));
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
    byte => byte.toString(16).padStart(2, '0')).join('');
  if (bytes.length !== artifact.bytes || digest !== artifact.sha256 || (!broker && artifact.name !== 'agent-report.pdf')) {
    throw new Error('MOD_ARTIFACT_CHANGED');
  }
  downloadWorkspaceBlob(artifact.name, new Blob([bytes], {
    type: broker ? 'application/octet-stream' : artifact.media_type
  }));
}

function downloadWorkspaceBlob(name, blob) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function mountCodingWorkspace(post, explain) {
  const panel = document.createElement('section');
  panel.className = 'coding-workspace';
  panel.setAttribute('aria-label', 'Coding project');
  panel.hidden = true;

  function element(tag, text = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }

  const projectStatus = element('p');
  projectStatus.setAttribute('role', 'status');
  const plan = element('details');
  const planText = element('pre');
  planText.className = 'cpl-data';
  plan.open = true;
  plan.append(element('summary', 'Plan'), planText);
  const files = element('div');
  const terminal = element('details');
  terminal.open = true;
  const terminalSummary = element('summary', 'Terminal');
  const effects = element('div');
  const proposalControls = element('fieldset');
  const destination = element('select');
  destination.setAttribute('aria-label', 'Scoped disk destination');
  const diskControls = element('fieldset');
  const diskOutput = element('pre');
  diskOutput.className = 'cpl-data';
  const approval = element('fieldset');
  const localGitSection = element('details');
  const git = element('details');
  const localGitControls = element('fieldset');
  const localGitOutput = element('pre');
  localGitOutput.className = 'cpl-data';
  localGitOutput.setAttribute('role', 'status');
  const publicationControls = element('fieldset');
  const publicationOutput = element('pre');
  publicationOutput.className = 'cpl-data';
  localGitSection.append(element('summary', 'Local Git'), localGitControls);
  git.append(element('summary', 'GitHub publication · HELD'), publicationControls, publicationOutput);
  panel.append(element('h2', 'Python project'), projectStatus, plan, files, diskControls, approval,
    localGitSection, git, terminal);
  terminal.append(terminalSummary, effects, proposalControls);

  let busy = false;
  let sending = false;
  let running = false;
  let poll;
  function updateControls() {
    localGitControls.disabled = publicationControls.disabled = proposalControls.disabled = diskControls.disabled =
      busy || sending || running;
    approval.disabled = busy || sending;
  }
  function setSending(value) {
    sending = value;
    updateControls();
    if (sending) projectStatus.textContent = 'RUNNING · Generating a source draft';
  }

  function button(label, handler) {
    const node = element('button', label);
    node.type = 'button';
    node.className = 'button';
    node.addEventListener('click', async () => {
      if (busy || sending) return;
      busy = true;
      updateControls();
      try {
        await handler();
      } catch (error) {
        projectStatus.textContent = explain(error.message);
      } finally {
        busy = false;
        updateControls();
      }
    });
    return node;
  }

  function render(view) {
    clearTimeout(poll);
    const job = view.effect;
    running = job?.state === 'RUNNING';
    updateControls();
    projectStatus.textContent = view.state + (view.changes.length
      ? ' · Updated ' + view.changes.join(', ') : ' · Session source draft');
    planText.textContent = view.plan || 'No plan yet.';
    files.replaceChildren(element('h3', 'Source files'));
    for (const artifact of view.files) {
      const file = element('details');
      const code = element('pre', artifact.text);
      code.className = 'cpl-data';
      const download = element('button', 'Download ' + artifact.name);
      download.type = 'button';
      download.className = 'button';
      download.addEventListener('click', () => downloadWorkspaceText(artifact));
      const editor = element('details');
      const source = element('textarea');
      source.value = artifact.text;
      source.rows = 10;
      source.setAttribute('aria-label', 'Edit ' + artifact.name);
      editor.append(element('summary', 'Edit draft'), source, button('Stage edit', async () => {
        if (running) return;
        render(await post('coding', {action: 'edit', candidate_sha256: view.terminal.candidate_sha256,
          path: artifact.path, text: source.value, expected_sha256: artifact.sha256}));
      }));
      file.append(element('summary', artifact.path + ' · ' + artifact.bytes + ' bytes'),
        element('p', 'SHA-256 ' + artifact.sha256), download, code, editor);
      files.append(file);
    }
    const result = view.terminal;
    const candidate = result.candidate_sha256;
    const gitJob = job?.action.operation === 'local_git' ? job : null;
    localGitControls.replaceChildren(element('legend', 'Local branch and commit'));
    if (view.local_git?.state === 'ENROLLED') {
      localGitControls.append(element('p', 'TEST · Disposable repository'));
      const context = view.local_git.context;
      const choices = [];
      if (context) {
        localGitControls.append(element('p', 'Repository ' + context.repository_id + ' · ' + context.workspace_id
          + ' · ' + context.task_id + ' · ' + context.base_ref + ' at ' + context.base_sha));
        for (const [path, blob] of Object.entries(context.base_blobs)) {
          const box = element('input');
          box.type = 'checkbox';
          box.checked = view.changes.includes(path);
          const label = element('label');
          label.append(box, document.createTextNode(' ' + path + ' · ' + (blob || 'new file')));
          choices.push({box, path, blob});
          localGitControls.append(label);
        }
      }
      localGitControls.append(button('Review selected files for Git', async () => {
          const request = {action: 'review_local_git', candidate_sha256: candidate};
          if (context) {
            const blobs = Object.fromEntries(choices.filter(row => row.box.checked).map(row => [row.path, row.blob]));
            request.selection = {...context, base_blobs: blobs};
          }
          render(await post('coding', request));
        }), button('Read branch and commit', async () => {
          const {readback} = await post('coding', {action: 'read_local_git'});
          localGitOutput.textContent = JSON.stringify(readback, null, 2);
          const reconcile = localGitControls.querySelector('[data-git-reconcile]');
          reconcile.hidden = !['APPLYING', 'UNKNOWN'].includes(readback.state);
        }));
      const reconcile = button('Reconcile Git readback', async () => {
        render(await post('coding', {action: 'reconcile_local_git'}));
      });
      reconcile.dataset.gitReconcile = '';
      reconcile.hidden = !['APPLYING', 'UNKNOWN'].includes(gitJob?.state);
      localGitControls.append(reconcile, localGitOutput);
      if (gitJob?.result) localGitOutput.textContent = JSON.stringify(gitJob.result, null, 2);
    } else {
      localGitControls.append(element('p', 'HELD · Enroll a same-Core coding and CPL task with a disposable Git target.'));
    }
    publicationOutput.textContent = '';
    publicationControls.replaceChildren(element('legend', 'Draft pull request'));
    if (candidate) {
      const prTitle = element('input');
      prTitle.maxLength = 160;
      const prBody = element('textarea');
      prBody.maxLength = 4000;
      const titleLabel = element('label', 'Pull request title ');
      const bodyLabel = element('label', 'Pull request description ');
      titleLabel.append(prTitle);
      bodyLabel.append(prBody);
      publicationControls.append(titleLabel, bodyLabel, button('Preview synthetic proposal', async () => {
        const {publication} = await post('coding', {action: 'preview_github', candidate_sha256: candidate,
          title: prTitle.value, body: prBody.value});
        const {diff, ...details} = publication;
        publicationOutput.textContent = JSON.stringify(details, null, 2) + '\n\n' + diff;
      }));
    } else {
      publicationControls.append(element('p', 'Create a synthetic source draft to preview publication.'));
    }
    const execution = job && !gitJob && job.action.operation !== 'save' ? job : null;
    terminalSummary.textContent = 'Terminal · ' + (execution?.state || result.state);
    const blockers = element('ul');
    blockers.append(...result.blockers.map(reason => element('li', reason)));
    effects.replaceChildren(blockers,
      element('p', 'Owner approval · ' + result.approval.replaceAll('_', ' ')));
    for (const effect of result.proposals) {
      effects.append(element('p', 'PROPOSED · ' + effect.operation + ' · SHA-256 ' + effect.proposal_sha256));
    }
    if (execution?.error) effects.append(element('p', execution.error));
    if (execution?.stop_requested) effects.append(element('p', 'STOP requested'));
    if (execution?.timeout_requested) effects.append(element('p', 'Execution deadline reached'));
    for (const step of execution?.result?.steps || []) {
      const output = element('pre', [
        step.stage + ' · ' + step.status + ' · Test exit ' + step.exit_code
          + (step.previously_observed ? ' · Prior stage receipt' : ''),
        'Worker exit · ' + (step.worker_exit_code ?? 'unavailable'),
        'Termination · ' + (step.termination_reason ?? 'unavailable'),
        'Worker stdout\n' + (step.stdout || '(empty)'),
        'Worker stderr\n' + (step.stderr || '(empty)'),
        'Evidence SHA-256 · ' + step.evidence_sha256,
      ].join('\n'));
      output.className = 'cpl-data';
      effects.append(output);
    }
    if (execution?.result?.artifact) {
      effects.append(element('p', 'TEST capsule · ' + execution.result.artifact.capsule_sha256));
    }
    if (execution?.result?.readback) {
      const readback = execution.result.readback;
      effects.append(element('p', 'Verified workspace SHA-256 · ' + readback.tree_sha256));
      for (const file of readback.files) {
        effects.append(element('p', file.path + ' · SHA-256 ' + file.sha256));
      }
    }
    if (execution?.formal_cpl?.decision) {
      const decision = execution.formal_cpl.decision;
      effects.append(element('p', 'Formal CPL · ' + decision.verdict + ' · USD ' + decision.cost_usd));
    }
    if (execution?.publication_source) {
      const source = execution.publication_source;
      effects.append(element('p', 'Publication source turn · ' + source.turn_id));
      if (source.spark_report_available) {
        const report = element('section');
        effects.append(report);
        const reviewReport = async documentTransport => {
          const {review} = await post('coding', {action: 'review_spark_report', turn_id: source.turn_id,
            document_transport: documentTransport});
          report.replaceChildren(element('p', review.source_url), element('p', review.document_transport), element('p',
            review.model + ' · Up to ' + review.max_generations + ' calls · Maximum USD ' + review.max_cost_usd),
            element('p', review.path + ' · Review SHA-256 ' + review.review_digest));
          report.append(button('Approve this source and generate PDF', async () => {
            report.replaceChildren(element('p', 'Reading source and generating PDF…'));
            const result = await post('coding', {action: 'approve_spark_report', turn_id: source.turn_id,
              review_digest: review.review_digest});
            const link = element('a', 'Download reviewed PDF');
            link.download = 'agent-report.pdf';
            link.href = 'data:application/pdf;base64,' + result.data;
            report.replaceChildren(link, element('p', 'PDF SHA-256 · ' + result.report.sha256),
              element('p', 'Signed receipt · ' + result.report.receipt_sha256),
              element('p', 'Publication source turn · ' + source.turn_id));
          }));
        };
        report.append(button('Review Spark Browser PDF', () => reviewReport('MEDIATED_HTTPS_DOCUMENT')));
        if (source.spark_chromium_available) {
          report.append(button('Review PDF with broker-fed Chromium', () => reviewReport('BROKER_FED_CHROMIUM_DOCUMENT')));
        }
      }
    }
    if (execution?.evidence_error) effects.append(element('p', execution.evidence_error));

    approval.hidden = !job;
    if (job) {
      approval.replaceChildren(element('legend', 'Owner action · ' + job.state));
      if (job.action.candidate_sha256) {
        approval.append(element('p', (gitJob ? 'Local Git · TEST' : job.action.operation)
          + ' · Candidate SHA-256 ' + job.action.candidate_sha256));
      }
      const review = element('pre', JSON.stringify(gitJob ? {
        repository: job.action.repository, selection: job.action.selection, operation: job.action.core_operation,
        commit_message: job.action.commit_message, saved_receipt: job.action.saved_receipt,
        review_digest: job.review_digest,
      } : {
        destination: job.action.destination, preimage: job.action.preimage, files: job.action.files,
        formal_cpl: job.action.formal_cpl,
        review_digest: job.review_digest, expires_at: job.expires_at,
      }, null, 2));
      review.className = 'cpl-data';
      if (!gitJob || job.review_digest) approval.append(review);
      if (job.action.diff) {
        const diff = element('pre', job.action.diff);
        diff.className = 'cpl-data';
        approval.append(diff);
      }
      if (job.state === 'APPROVAL_REQUIRED') {
        const label = gitJob ? 'Approve exact branch and commit' : job.action.formal_cpl
          ? 'Approve exact tests and CPL up to USD ' + job.action.formal_cpl.max_cost_usd
          : 'Approve exact ' + job.action.operation;
        approval.append(button(label, async () => {
          render(await post('coding', {action: gitJob ? 'approve_local_git' : 'approve', review_digest: job.review_digest}));
        }));
      }
      if (job.error) approval.append(element('p', job.error));
      if (job.result?.receipt && !gitJob) {
        approval.append(element('p', 'Saved ' + job.result.receipt.destination + '/' + job.result.receipt.revision),
          element('p', 'Receipt SHA-256 · ' + job.result.receipt.sha256));
      }
      if (job.warrant_sha256) approval.append(element('p', 'Core warrant · ' + job.warrant_sha256));
    }

    function prepare(operation, target) {
      return post('coding', {action: 'prepare', operation, candidate_sha256: candidate, destination: target})
        .then(render);
    }

    const selected = destination.value;
    const targets = view.destinations || [];
    destination.replaceChildren(new Option('Select destination', ''), ...targets.map(
      target => new Option(target.label, target.id)));
    if (targets.some(target => target.id === selected)) destination.value = selected;
    diskControls.replaceChildren(element('legend', 'Private disk workspace'));
    if (targets.length) {
      diskControls.append(destination, button('Review save or revision', async () => {
        if (!candidate || !destination.value) {
          projectStatus.textContent = 'Generate source and select a workspace first.';
          return;
        }
        await prepare('save', destination.value);
      }), button('Read saved files', async () => {
        if (!destination.value) {
          projectStatus.textContent = 'Select a workspace first.';
          return;
        }
        const {readback} = await post('coding', {action: 'readback', destination: destination.value});
        diskOutput.textContent = readback.receipt ? JSON.stringify(readback, null, 2) : 'No saved revision.';
      }), diskOutput);
    } else {
      diskControls.append(element('p', 'HELD · No private disk destination enrolled.'));
    }
    proposalControls.replaceChildren(element('legend', 'Python execution'));
    if (candidate) {
      for (const [operation, label] of [['run_python', 'Python run'], ['run_tests', 'Pinned tests']]) {
        if (result.blockers.length) continue;
        proposalControls.append(button('Review ' + label, () => prepare(operation, null)));
      }
    }
    if (running || job?.state === 'APPROVAL_REQUIRED') {
      approval.append(button(running ? 'STOP execution' : 'STOP pending review', async () => {
        await post('stop', {});
        render(await jsonFetch('/api/mod/coding'));
      }));
    }
    if (running) {
      poll = setTimeout(async () => {
        try {
          render(await jsonFetch('/api/mod/coding'));
        } catch (error) {
          projectStatus.textContent = 'UNKNOWN · ' + explain(error.message);
        }
      }, 750);
    }
  }

  async function show(visible) {
    panel.hidden = !visible;
    if (visible) render(await jsonFetch('/api/mod/coding'));
  }
  return {panel, render, show, setSending,
    failed(stopped) { projectStatus.textContent = stopped ? 'HELD · STOP requested' : 'UNKNOWN · Draft turn did not settle'; }};
}

function mountCommanderWorkspace(inventory, githubWorkspace, runDiagnostic) {
  const panel = document.createElement('section');
  panel.className = 'review-card agent-workspace commander-workspace';
  panel.hidden = true;
  const heading = document.createElement('h2');
  heading.textContent = 'Offline Browser Lab and MCP diagnostics';
  const options = document.createElement('fieldset');
  const legend = document.createElement('legend');
  legend.textContent = 'Run a diagnostic';
  options.append(legend);
  const names = {
    browser_preview: 'Browser Lab (synthetic, offline)',
    browser_public: 'Spark Browser',
    mcp_git_status: 'MCP Git status',
    mcp_public_license: 'MCP public license',
    'github.official_mcp_license': 'Official GitHub MCP',
  };
  const actions = [];
  const availability = document.createElement('ul');
  for (const [id, tool] of Object.entries(inventory)) {
    const name = names[id] || id;
    if (tool.selectable) {
      const action = document.createElement('button');
      action.type = 'button';
      action.className = 'button';
      action.textContent = 'Run ' + name;
      action.addEventListener('click', () => void runDiagnostic(id));
      actions.push(action);
      options.append(action);
    }
    const item = document.createElement('li');
    item.textContent = [name, tool.status, tool.scope, tool.reason].filter(Boolean).join(' · ');
    availability.append(item);
  }
  const result = document.createElement('div');
  const current = document.createElement('p');
  current.setAttribute('role', 'status');
  current.textContent = 'Browser closed';
  panel.append(heading, options, availability, current, result);
  const github = document.createElement('fieldset');
  const repository = document.createElement('select');
  const branch = document.createElement('select');
  let updateBranches = () => {};
  function labeled(text, field) {
    const label = document.createElement('label');
    label.append(text + ' ', field);
    return label;
  }
  if (githubWorkspace) {
    const legend = document.createElement('legend');
    legend.textContent = 'GitHub working context';
    repository.append(new Option('Choose in your message', ''), ...githubWorkspace.targets.map(
      target => new Option(target.repository, target.repository)));
    updateBranches = () => {
      const target = githubWorkspace.targets.find(target => target.repository === repository.value);
      branch.replaceChildren(...(target?.branches || []).map(ref => new Option(ref, ref)));
    };
    const saveContext = () => {
      if (repository.value && branch.value) {
        modularSessionStorage?.setItem('aioa-github-context', JSON.stringify([repository.value, branch.value]));
      } else {
        modularSessionStorage?.removeItem('aioa-github-context');
      }
    };
    repository.addEventListener('change', () => { updateBranches(); saveContext(); });
    branch.addEventListener('change', saveContext);
    try {
      const saved = JSON.parse(modularSessionStorage?.getItem('aioa-github-context') || '[]');
      if (githubWorkspace.targets.some(target => target.repository === saved[0])) repository.value = saved[0];
      updateBranches();
      if ([...branch.options].some(option => option.value === saved[1])) branch.value = saved[1];
    } catch { updateBranches(); }
    github.append(legend, labeled('Repository', repository), labeled('Branch', branch));
    if (githubWorkspace.publication?.authority_blocker) {
      const publication = document.createElement('p');
      publication.textContent = 'Publication held pending trusted owner enrollment and one-use review.';
      github.append(publication);
    }
    const githubNames = {
      github_repository: 'Repository and files',
      github_source: 'File contents',
      github_diff: 'File diff',
      github_branches: 'Branches',
      github_commits: 'Recent commits',
      github_issues: 'Issues',
      github_pull_requests: 'Latest pull request',
      github_ci: 'Latest Actions run',
      github_codeql: 'CodeQL check',
      github_directory: 'Directory contents',
    };
    Object.assign(names, githubNames);
  }
  function showResult(turn) {
    for (const receipt of turn.tool_receipts || []) {
      const item = (turn.commander_results || []).find(observation => observation.receipt.tool === receipt.tool);
      const section = document.createElement('details');
      section.dataset.tool = receipt.tool;
      section.open = true;
      const title = document.createElement('summary');
      title.textContent = [names[receipt.tool], receipt.state, receipt.reason].filter(Boolean).join(' · ');
      section.append(title);
      const data = item?.observation?.metadata?.data;
      if (receipt.transport === 'LIVE_GITHUB_PUBLIC_GET') {
        const links = [data?.file_url, data?.commit_url, data?.url];
        for (const url of links.filter(value => typeof value === 'string' && value.startsWith('https://github.com/'))) {
          const link = document.createElement('a');
          link.href = url;
          link.textContent = url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          const row = document.createElement('p');
          row.append(link);
          section.append(row);
        }
      }
      if (item?.page) {
        current.textContent = 'Last page · ' + item.page.url + ' · Browser closed';
        const actions = document.createElement('p');
        actions.textContent = item.actions.join(' → ');
        section.append(actions);
        for (const page of [item.initial_page, item.page].filter((page, index, pages) =>
          index === 0 || page.url !== pages[0].url)) {
          const text = document.createElement('pre');
          text.textContent = page.url + '\n\n' + page.text + '\n\n' +
            page.links.map(link => link.label + ' · ' + link.url).join('\n');
          section.append(text);
        }
        if (item.screenshot) {
          const image = document.createElement('img');
          image.src = 'data:image/png;base64,' + item.screenshot;
          image.alt = 'Chromium screenshot of ' + item.page.title;
          section.append(image);
        }
      }
      const proof = document.createElement('pre');
      proof.textContent = JSON.stringify(item?.observation?.metadata || receipt, null, 2);
      section.append(proof);
      const previous = [...result.children].find(entry => entry.dataset.tool === receipt.tool);
      if (previous) previous.replaceWith(section);
      else result.append(section);
    }
  }
  return {
    panel, showResult, contextPanel: githubWorkspace ? github : null,
    prefill(scope) {
      repository.value = scope.repository;
      updateBranches();
      branch.value = scope.branch;
      branch.dispatchEvent(new Event('change'));
    },
    context: () => repository.value && branch.value ? {repository: repository.value, branch: branch.value} : undefined,
    setSending: (value, canDiagnose) => {
      github.disabled = value;
      for (const action of actions) action.disabled = value || !canDiagnose;
    },
  };
}

function mountAutonomousMission(post, showError, codingWorkspace) {
  function node(tag, text = '') {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  }
  const panel = node('section');
  panel.className = 'coding-workspace autonomous-mission';
  panel.hidden = true;
  const configuration = node('details');
  configuration.append(node('summary', 'Mission models and workspace'));
  function field(text, input, parent = configuration) {
    const label = node('label', text + ' ');
    label.append(input);
    parent.append(label);
    return input;
  }
  const roles = Object.fromEntries(['Planner', 'Executor', 'Reviewer'].map(role =>
    [role, field(role + ' model', node('select'))]));
  const targets = codingWorkspace?.destinations || [];
  const destination = field('Save destination', node('select'));
  destination.append(new Option(targets.length ? 'Download only' : 'Download only · workspace writer held', ''));
  for (const target of targets) destination.append(new Option(target.label, target.id));
  const coding = node('input');
  coding.type = 'checkbox';
  if (codingWorkspace) field('Allow coding drafts', coding);
  const headline = node('p');
  headline.setAttribute('role', 'status');
  const display = node('div');
  panel.append(headline, display);
  let latest = null;
  let serialized;
  let approving = false;
  const active = record => ['PLANNED', 'RUNNING', 'APPROVAL_REQUIRED'].includes(record?.state);
  const observer = {
    panel,
    configuration,
    isActive: () => active(latest),
    archive() {
      if (!panel.parentNode) return;
      const archive = panel.cloneNode(false);
      archive.append(headline.cloneNode(true), ...display.childNodes);
      panel.replaceWith(archive);
    },
    setModels(catalog) {
      for (const select of Object.values(roles)) {
        const selected = select.value;
        select.replaceChildren(new Option('Use selected model', ''), ...catalog.filter(model => model.agent_supported)
          .map(model => new Option(model.id, model.id)));
        if ([...select.options].some(option => option.value === selected)) select.value = selected;
      }
    },
    selection() {
      return {
        roles: Object.fromEntries(Object.entries(roles).filter(([, select]) => select.value)
          .map(([role, select]) => [role, select.value])),
        coding: coding.checked, destination: destination.value || null,
      };
    },
    render(record) {
      const signature = JSON.stringify(record);
      if (signature === serialized) return;
      serialized = signature;
      latest = record;
      const evidenceOpen = display.querySelector('details')?.open || false;
      display.replaceChildren();
      if (!record) {
        headline.textContent = '';
        return;
      }
      const cost = record.calls.length
        ? (record.cost_usd == null ? ' · total cost unknown' : ' · ' + record.cost_usd + ' USD') : '';
      headline.textContent = [record.state, record.plan.length
        ? `${record.completed_steps}/${record.plan.length} steps` : '', record.reason].filter(Boolean).join(' · ') + cost;
      const steps = node('ol');
      for (const step of record.plan) {
        const item = node('li');
        item.append(node('strong', step.tool + ' · ' + step.state), node('p', step.criterion),
          node('small', [step.depends_on.length ? 'Requires ' + step.depends_on.join(', ') : '',
            step.reason].filter(Boolean).join(' · ')));
        steps.append(item);
      }
      display.append(node('h3', 'Mission goal'), node('p', record.goal));
      if (steps.childElementCount) display.append(node('h3', 'Plan'), steps);
      if (record.approval) {
        const approval = record.approval;
        const review = node('section');
        const approve = node('button', 'Approve this exact save');
        approve.className = 'button';
        approve.type = 'button';
        approve.disabled = approving;
        approve.addEventListener('click', async () => {
          approving = approve.disabled = true;
          try {
            observer.render(await post('mission', {action: 'approve', id: record.id,
              review_digest: approval.review_digest}));
          } catch (error) {
            showError(error.message);
          } finally {
            approving = approve.disabled = false;
          }
        });
        review.append(node('h3', 'Owner approval required'),
          node('p', 'Save to ' + approval.destination_label + ' · expires ' +
            new Date(approval.expires_at).toLocaleTimeString()),
          node('p', approval.action.destination), node('pre', approval.action.diff),
          node('p', 'Approval digest ' + approval.review_digest), approve);
        display.append(review);
      }
      if (record.result) {
        const result = node('div');
        result.className = 'chat-markdown';
        renderChatMarkdown(result, record.result);
        display.append(node('h3', 'Result'), result,
          node('p', 'Receipt review · ' + record.review.verdict + ' · formal CPL held'));
      }
      for (const artifact of [record.artifact, ...record.coding_files].filter(Boolean)) {
        const link = node('button', 'Download ' + artifact.name);
        link.className = 'button';
        link.type = 'button';
        link.addEventListener('click', () => {
          const url = URL.createObjectURL(new Blob([artifact.text], {type: 'text/plain;charset=utf-8'}));
          const download = node('a');
          download.href = url;
          download.download = artifact.name;
          download.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        display.append(link);
      }
      const evidence = node('details');
      evidence.open = evidenceOpen;
      evidence.append(node('summary', 'Role timeline and receipts'));
      const timeline = node('ol');
      for (const event of record.events) {
        timeline.append(node('li', [event.role, event.step, event.state, event.detail].filter(Boolean).join(' · ')));
      }
      evidence.append(timeline);
      for (const receipt of record.receipts) {
        const detail = node('details');
        const save = receipt.result?.receipt;
        if (save) {
          const summary = node('p', 'Saved and read back · ' + save.destination + '/' + save.revision);
          display.append(summary, ...save.files.map(file =>
            node('p', file.path + ' · ' + file.bytes + ' bytes · SHA-256 ' + file.sha256)));
        }
        detail.append(node('summary', receipt.tool + ' · ' + receipt.state), node('pre', JSON.stringify(receipt, null, 2)));
        for (const source of (receipt.sources || []).filter(value => typeof value === 'string'
            && value.startsWith('https://'))) {
          const link = node('a', source);
          link.href = source;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          const row = node('p');
          row.append(link);
          detail.append(row);
        }
        evidence.append(detail);
      }
      if (record.calls.length) {
        const usage = node('details');
        const returned = record.calls.filter(call => call.generations.length);
        const distinct = new Set(returned.map(call => call.model)).size;
        usage.append(node('summary', 'OpenRouter calls and usage'),
          node('p', distinct + ' model IDs returned receipts across ' + returned.length + ' logical role calls.'),
          node('pre', JSON.stringify(record.calls, null, 2)));
        evidence.append(usage);
      }
      display.append(evidence);
    },
  };
  return observer;
}

function publicLink(value) {
  try {
    const url = new URL(value);
    return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

// Model and tool output is untrusted. Construct only known elements and text nodes.
function renderChatMarkdown(parent, body) {
  function inline(node, text) {
    const tokens = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*|\[([^\]\n]+)\]\(([^\s)]+)\)/g;
    let offset = 0;
    for (const match of text.matchAll(tokens)) {
      node.append(text.slice(offset, match.index));
      const [, code, bold, emphasis, label, href] = match;
      const link = href && publicLink(href);
      if (href && !link) node.append(match[0]);
      else {
        const element = document.createElement(code ? 'code' : bold ? 'strong' : emphasis ? 'em' : 'a');
        element.textContent = code || bold || emphasis || label;
        if (link) {
          element.href = link;
          element.target = '_blank';
          element.rel = 'noopener noreferrer';
        }
        node.append(element);
      }
      offset = match.index + match[0].length;
    }
    node.append(text.slice(offset));
  }
  const lines = body.replace(/\r\n?/g, '\n').split('\n');
  const listItem = /^(?:\s*([-*+]|\d+\.)\s+)(.+)$/;
  const heading = /^(#{1,6})\s+(.+)$/;
  const cells = line => line.trim().replace(/^\||\|$/g, '').split('|').map(cell => cell.trim());
  const tableAt = index => lines[index]?.includes('|') && lines[index + 1]?.includes('|')
    && cells(lines[index + 1]).every(cell => /^:?-{3,}:?$/.test(cell))
    && cells(lines[index]).length === cells(lines[index + 1]).length;
  parent.replaceChildren();
  for (let index = 0; index < lines.length;) {
    const line = lines[index];
    const title = heading.exec(line);
    const item = listItem.exec(line);
    if (!line.trim()) {
      index++;
    } else if (line.startsWith('```')) {
      const pre = document.createElement('pre');
      const code = document.createElement('code');
      const start = ++index;
      while (index < lines.length && !/^```\s*$/.test(lines[index])) index++;
      code.textContent = lines.slice(start, index++).join('\n');
      pre.append(code);
      parent.append(pre);
    } else if (title) {
      const element = document.createElement('h' + Math.min(6, title[1].length + 2));
      inline(element, title[2]);
      parent.append(element);
      index++;
    } else if (tableAt(index)) {
      const wrapper = document.createElement('div');
      wrapper.className = 'chat-table';
      const table = document.createElement('table');
      const width = cells(line).length;
      function row(section, values, tag) {
        const tr = section.insertRow();
        for (let column = 0; column < width; column++) {
          const cell = document.createElement(tag);
          if (tag === 'th') cell.scope = 'col';
          inline(cell, values[column] || '');
          tr.append(cell);
        }
      }
      row(table.createTHead(), cells(line), 'th');
      const section = table.createTBody();
      index += 2;
      while (lines[index]?.includes('|') && !heading.test(lines[index])) row(section, cells(lines[index++]), 'td');
      wrapper.append(table);
      parent.append(wrapper);
    } else if (item) {
      const ordered = /\d/.test(item[1]);
      const list = document.createElement(ordered ? 'ol' : 'ul');
      if (ordered) list.start = Number.parseInt(item[1], 10);
      let match;
      while ((match = listItem.exec(lines[index])) && /\d/.test(match[1]) === ordered) {
        const li = document.createElement('li');
        inline(li, match[2]);
        list.append(li);
        index++;
      }
      parent.append(list);
    } else {
      const paragraph = document.createElement('p');
      const start = index++;
      while (lines[index]?.trim() && !lines[index].startsWith('```')
          && !heading.test(lines[index]) && !listItem.test(lines[index]) && !tableAt(index)) index++;
      inline(paragraph, lines.slice(start, index).join('\n'));
      parent.append(paragraph);
    }
  }
}

const modularSessionStorage = (() => {
  try { return globalThis.sessionStorage; } catch { return undefined; }
})();

// A read is only proposed by a model. Only a separate, current Owner event can submit the displayed digest.
function sparkMeasurement(value) {
  if (value?.state !== 'HELD' || value.live_verified !== false || value.automatic_retry !== false ||
      value.cleanup !== 'VERIFIED' || typeof value.measurement_sha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(value.measurement_sha256) || /^0+$/.test(value.measurement_sha256)) return null;
  return {state: 'HELD', live_verified: false, automatic_retry: false, cleanup: 'VERIFIED',
    measurement_sha256: value.measurement_sha256};
}

function mountSparkQualification({node, button, details, get, post, isolated}) {
  const panel = details('Spark Browser P1 qualification');
  const label = node('p');
  label.setAttribute('role', 'status');
  const evidence = node('pre');
  const actions = node('div');
  const refresh = button('Odśwież stan P1');
  const stop = button('STOP • przerwij kwalifikację');
  stop.classList.add('button-danger');
  stop.hidden = true;
  panel.append(label, evidence, actions, refresh, stop);
  let generation = 0;
  let pending = false;
  function show(state, ticket) {
    const historical = state.trial_consumed && state.state === 'LIVE_PASS' && state.current_session !== true;
    const hint = !isolated ? '' : historical ? 'Wynik archiwalny. Brak aktywnej sesji P1.' :
      state.current_session === true ? (state.program_attached === true ?
        'Host podłączył jedną misję. Nadal wymagane są zgody Core i Guardian.' :
        'P1 aktywne w tej sesji. Oczekiwanie na chroniony host P2.') : '';
    label.textContent = [state.state, state.reason, hint].filter(Boolean).join(' · ');
    evidence.textContent = JSON.stringify(state, null, 2);
    stop.hidden = state.current_session !== true &&
      !['PLANNED', 'COMPOSED', 'RUNNING', 'STOP_REQUESTED'].includes(state.state);
    if (state.trial_consumed || state.current_session === true) return;
    function action(text, payload) {
      const control = button(text);
      control.addEventListener('click', event => {
        if (!event.isTrusted || control.disabled || pending || ticket !== generation || !panel.open) return;
        control.disabled = true;
        void update(payload);
      });
      actions.append(control);
    }
    const valid = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
    if (state.state === 'PLANNED' && valid(state.plan?.plan_sha256)) {
      action('Zatwierdź wyłącznie ten plan', {action: 'approve_plan', plan_sha256: state.plan.plan_sha256});
    } else if (state.state === 'COMPOSED' && valid(state.composition_sha256)) {
      action('Zatwierdź skład i uruchom 13 kontroli', {action: 'dispatch', composition_sha256: state.composition_sha256});
    } else if (['READY', 'HELD', 'STOPPED'].includes(state.state) && state.reason !== 'P1_BUSY') {
      action('Pokaż plan P1', {action: 'plan'});
    }
  }
  async function update(payload) {
    const stopping = payload?.action === 'stop';
    if (pending && !stopping) return;
    const ticket = ++generation;
    pending = true;
    actions.replaceChildren();
    refresh.disabled = true;
    stop.disabled = stopping;
    if (payload) {
      stop.hidden = false;
      label.textContent = stopping ? 'STOP • oczekiwanie na potwierdzenie' : 'P1 • w toku';
    }
    try {
      const result = payload ? await post('spark-p1', payload) : await get('/api/mod/spark-p1');
      if (ticket === generation) show(result, ticket);
    } catch (error) {
      if (ticket === generation) label.textContent = 'Wynik nieznany. Odśwież stan P1. ' + error.message;
    } finally {
      if (ticket === generation) {
        pending = false;
        stop.disabled = refresh.disabled = false;
      }
    }
  }
  panel.addEventListener('toggle', () => { if (panel.open) void update(); });
  refresh.addEventListener('click', () => void update());
  stop.addEventListener('click', event => {
    if (event.isTrusted && !stop.disabled && !stop.hidden) void update({action: 'stop'});
  });
  return panel;
}

function mountReadReview({node, button, details, get, post, status}) {
  const panel = node('section');
  panel.className = 'owner-review';
  panel.setAttribute('aria-label', 'Zgoda na jeden odczyt');
  panel.setAttribute('aria-live', 'polite');
  panel.hidden = true;
  let active = null;
  let ticket = null;
  function clear() {
    if (ticket) {
      clearTimeout(ticket.expiry);
      for (const control of ticket.actions) control.disabled = true;
    }
    ticket = null;
    panel.replaceChildren();
    panel.hidden = true;
  }
  function stop() {
    active = null;
    clear();
  }
  function start(id, owner = null) {
    stop();
    if (/^[0-9a-f]{32}$/.test(id)) active = {id, owner, used: new Set(), reading: false, writing: false};
  }
  function entry(name, value) {
    const field = node('div');
    const exact = node('bdi', typeof value === 'string' ? value : JSON.stringify(value));
    exact.dir = 'ltr';
    field.append(node('strong', name + ' '), exact);
    return field;
  }
  function pairScope(data) {
    if (!Object.hasOwn(data, 'spark_pair')) return true;
    const pair = data.spark_pair;
    const seal = d => typeof d === 'string' && /^[a-f0-9]{64}$/.test(d);
    if (!pair || typeof pair !== 'object' || Array.isArray(pair)
        || data.tool !== 'spark_browser.read' || pair.schema !== 'aioa.spark.owner-pair.v2'
        || pair.target !== data.target || pair.read !== data.outcome || !seal(pair.task_anchor)
        || pair.method !== 'GET' || pair.automatic_retry !== false) return false;
    if (pair.read === 1) return pair.operation === data.tool && pair.link === null && data.base === null;
    const link = pair.link;
    if (pair.read !== 2 || pair.operation !== 'spark_browser.click' || !link || typeof link !== 'object'
        || typeof data.base !== 'string' || !data.base || typeof link.label !== 'string' || link.label.length > 120
        || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(link.label)
        || !seal(link.snapshot) || !seal(link.receipt)
        || typeof link.reference !== 'string' || !/^[a-f0-9]{32}$/.test(link.reference)
        || typeof link.source !== 'string' || link.source === pair.target) return false;
    const owner = url => /^https:\/\/([a-z0-9.-]+)(?:\/[!-\x7e]*)?$/u.exec(url)?.[1];
    return Boolean(owner(link.source)) && owner(link.source) === owner(pair.target);
  }
  function searchScope(data, task) {
    const owner = task.owner, seen = owner.reviews, live = owner.live;
    const personal = live?.profile === 'OWNER_PRIVATE_SEARCH_V1';
    const recurring = live?.profile === 'OWNER_SESSION_SEARCH_V2';
    if (recurring && (live.schema !== 'aioa.owner.session-question.v2'
        || ['session_sha256', 'policy_id', 'policy_sha256', 'sol_note_sha256', 'assistance', 'budget_month',
          'monthly_usd', 'risk_scope'].some(k => !live[k] || data[k] !== live[k]))) return false;
    if (personal && (live.schema !== 'aioa.owner.private-question.v1'
        || ['policy_id', 'policy_sha256', 'adoption_sha256', 'sol_note_sha256', 'assistance']
          .some(k => !live[k] || data[k] !== live[k]))) return false;
    if (live && (data.limit !== (recurring ? live.max_sources : 2) || data.max_https !== (recurring ? live.max_https : 9) || data.upstream !== 'openai'
        || data.authorization_sha256 !== live.authorization_sha256 || data.source_tree !== live.source.tree
        || data.question_schema !== live.schema || data.subject_sha256 !== live.subject_sha256
        || data.source?.head !== live.source.head || data.source?.seal !== live.source.seal
        || !/^[a-f0-9]{64}$/.test(data.route_sha256)
        || (seen.length && data.route_sha256 !== seen[0].route_sha256))) return false;
    if (seen.length !== task.used.size || data.ordinal !== seen.length + 1
        || data.lane !== (personal || recurring ? live.profile : 'OWNER_PUBLIC_SEARCH_V1') || data.route !== (live ? 'owner-public-search-live' : 'offline-search')
        || data.goal !== owner.prompt || data.model !== owner.model || data.formal_live44 !== false
        || data.transport !== (live ? 'PUBLIC_GET' : 'OFFLINE_FIXTURE') || data.method !== 'GET' || data.redirects !== 0
        || data.risk_units !== 1 || data.max_cost_usd !== (live ? '0.0336896' : '0')
        || (!recurring && (data.nominal_usd !== '0' || data.brave_requests !== 0 || data.model_calls !== 0
          || data.max_model_calls !== 3 || data.max_gets !== data.limit + 1))
        || !Number.isInteger(data.limit) || data.limit < 1 || data.limit > owner.limit || data.spark_pair
        || !data.arguments || Object.keys(data.arguments).length !== 1) return false;
    if (recurring) {
      const brave = data.tool === 'web_search' && live.index === 'api.search.brave.com';
      const pin = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
      if (data.max_model_calls !== live.max_model_calls || !Number.isInteger(data.model_calls)
          || data.model_calls <= (seen.at(-1)?.model_calls || 0) || data.model_calls > data.max_model_calls
          || data.max_gets !== live.capacity.total || data.ordinal > data.max_gets
          || data.max_documents !== live.capacity.providers['owner-public-read']
          || seen.filter(r => r.provider === data.provider).length >= live.capacity.providers[data.provider]
          || !pin(data.proposal_sha256) || !/^[a-f0-9]{32}$/.test(data.invocation_id)
          || seen.some(r => r.invocation_id === data.invocation_id || r.proposal_sha256 === data.proposal_sha256)
          || (brave ? data.brave_requests !== 1 || data.nominal_usd !== '0.005'
            || data.brave_limit !== live.brave_limit || data.month !== live.budget_month
            : data.brave_requests !== 0 || data.nominal_usd !== '0' || data.brave_limit !== null || data.month !== null)
          || (seen.length ? !/^sha256:[0-9a-f]{64}$/.test(data.base)
            || ['goal','task','scope','epoch','session','binding'].some(k => data[k] !== seen[0][k])
            || seen.length > 1 && data.base !== seen[1].base : data.base !== null)) return false;
      if (data.tool === 'web_fetch') {
        return seen.length > 0 && data.provider === 'owner-public-read' && data.arguments.url === data.target
          && data.adapter === 'PublicNavigationBroker.render_owner'
          && /^https:\/\/[a-z0-9.-]+(?:\/[a-zA-Z0-9._~/-]*)?$/.test(data.target)
          && !seen.some(r => r.target === data.target || r.candidate === data.candidate)
          && /^[a-f0-9]{16}$/.test(data.candidate) && pin(data.index_receipt) && pin(data.selection_sha256);
      }
      const q = data.arguments.query;
      return (data.tool === 'web_search' && data.provider === live.index && data.adapter === 'public_web.search_pages'
        || data.tool === 'zenodo_search' && data.provider === 'zenodo.org' && data.adapter === 'public_web.search_zenodo')
        && data.target === data.provider && data.index_receipt === null && data.candidate === null
        && data.selection_sha256 === null && typeof q === 'string' && q.trim() && q.length <= 160
        && !/[\p{C}\r\n]/u.test(q) && !seen.some(r => r.tool === data.tool && r.arguments.query === q);
    }
    if (!seen.length) {
      return data.tool === 'web_search' && data.provider === 'wiby.me' && data.target === data.provider
        && data.base === null && data.index_receipt === null && data.candidate === null
        && data.selection_sha256 === null && typeof data.arguments.query === 'string'
        && /^[\p{L}\p{N}]+(?: [\p{L}\p{N}]+){0,15}$/u.test(data.arguments.query);
    }
    const root = seen[0];
    return data.tool === 'web_fetch' && data.provider === 'owner-public-read' && seen.length <= root.limit
      && data.limit === root.limit && data.arguments.url === data.target
      && /^https:\/\/[a-z0-9.-]+(?:\/[a-zA-Z0-9._~/-]*)?$/.test(data.target)
      && ['goal', 'task', 'scope', 'epoch', 'session', 'binding'].every(k => data[k] === root[k])
      && data.source?.head === root.source.head && data.source?.seal === root.source.seal
      && /^sha256:[0-9a-f]{64}$/.test(data.base) && /^[a-f0-9]{16}$/.test(data.candidate)
      && [data.index_receipt, data.selection_sha256].every(s => /^[0-9a-f]{64}$/.test(s))
      && !seen.some(r => r.target === data.target || r.candidate === data.candidate)
      && (seen.length === 1 || ['base', 'index_receipt', 'selection_sha256'].every(k => data[k] === seen[1][k]));
  }
  function paint(data, task) {
    const hash = data.review_digest;
    const expires = Date.parse(data.expires);
    if (data.state !== 'REVIEW_REQUIRED' || data.turn !== task.id || task.used.has(hash) || !pairScope(data)
        || (task.owner?.search ? !searchScope(data, task) : task.owner ? (task.used.size || data.lane !== 'OWNER_PUBLIC_READ_V1' || data.tool !== 'owner_public_read'
          || data.provider !== 'owner-public-read' || data.goal !== task.owner.url
          || data.method !== 'GET' || data.redirects !== 0 || data.model_calls !== 0 || data.nominal_usd !== '0'
          || data.route !== 'networkless-chromium' || data.model !== task.owner.model
          || data.target !== task.owner.url || data.arguments?.url !== task.owner.url
          || data.transport !== (task.owner.url.startsWith('http://') ? 'HTTP_PLAINTEXT' : 'HTTPS')
          || data.formal_live44 !== false || data.spark_pair) : ['OWNER_PUBLIC_READ_V1', 'OWNER_PUBLIC_SEARCH_V1', 'OWNER_PRIVATE_SEARCH_V1', 'OWNER_SESSION_SEARCH_V2'].includes(data.lane))
        || !/^sha256:[0-9a-f]{64}$/.test(hash) || !Number.isFinite(expires) || expires <= Date.now()
        || ![data.target, data.tool, data.provider, data.scope, data.task, data.model, data.route,
          data.nominal_usd, data.source?.head, data.source?.seal].every(s => typeof s === 'string' && s)
        || !Array.isArray(data.constraints) || !data.arguments || typeof data.arguments !== 'object'
        || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(data.target)
        || (data.tool === 'spark_browser.read' && (data.arguments.url !== data.target
          || !data.target.startsWith('https://') || data.provider !== 'spark-brokered-dom'
          || data.nominal_usd !== '0'))) {
      clear();
      return;
    }
    const identity = JSON.stringify(data);
    if (ticket?.identity === identity) return;
    if (ticket?.hash === hash) {
      task.used.add(hash);
      clear();
      status.textContent = 'Zmienione dane decyzji. Odczyt wstrzymany.';
      return;
    }
    clear();
    const deny = button('Odmów');
    const link = data.spark_pair?.link;
    const approve = button(link ? 'Zatwierdź link i jeden odczyt' : 'Zatwierdź jeden odczyt');
    const bound = {hash, identity, actions: [deny, approve]};
    ticket = bound;
    const audit = details('Zakres decyzji i dowody');
    for (const [label, value] of [
      ['Cel', data.goal], ['Zadanie', data.task], ['Tura', data.turn], ['Zakres', data.scope],
      ['Wynik', data.outcome], ['Ograniczenia', data.constraints], ['Źródło', data.source],
      ['Wersja', data.revision], ['Epoka', data.epoch], ['Wiązanie', data.binding],
      ['Limit Brave', data.brave_limit], ['Zapytania Brave', data.brave_requests],
      ['Jednostki ryzyka', data.risk_units], ['Odcisk decyzji', hash]
    ]) audit.append(entry(label, value));
    const actions = node('div');
    actions.className = 'owner-actions';
    actions.append(deny, approve);
    if (link) {
      panel.append(node('strong', 'Widoczny link z pierwszej strony'), entry('Strona źródłowa', link.source),
        entry('Etykieta ze strony • niezaufana treść', link.label || 'Brak tekstu'),
        node('p', 'Zatwierdzasz przejście pod wskazany adres i jeden odczyt GET. Bez ponawiania.'));
      audit.append(entry('Referencja linku', link.reference), entry('Odcisk pierwszego widoku', link.snapshot),
        entry('Pokwitowanie pierwszego odczytu', link.receipt));
    }
    if (task.owner?.search) {
      if (task.owner.live) {
        const session = task.owner.live.profile === 'OWNER_SESSION_SEARCH_V2';
        const scope = session ? 'Odczyt ' + data.ordinal + '/' + data.max_gets + ' · '
          + (data.tool === 'web_fetch' ? 'dokument przez broker' : 'zapytanie do ' + data.provider)
          : data.ordinal === 1 ? 'LIVE · jedno zapytanie do Wiby'
          : 'LIVE · dokument ' + (data.ordinal - 1) + '/2 · jeden GET przez broker';
        panel.append(node('strong', scope),
        node('p', task.owner.live.profile === 'OWNER_SESSION_SEARCH_V2'
          ? 'Sprawdź cel odczytu i niezależność wydawców. Koszt mieści się w limicie sesji.'
          : 'Sprawdź cel i niezależność wydawców. Maks. 9 żądań HTTPS i 0,0336896 USD za całą próbę.'));
        audit.append(entry(task.owner.live.profile === 'OWNER_SESSION_SEARCH_V2' ? 'Upoważnienie tury' : 'Zgoda na próbę', data.authorization_sha256), entry('Trasa OpenRouter', data.route_sha256),
          entry('Drzewo wydania', data.source_tree));
      } else {
        panel.append(node('strong', data.ordinal === 1 ? 'Indeks testowy · jedno zapytanie offline'
          : 'Źródło ' + (data.ordinal - 1) + ' z maksymalnie ' + data.limit + ' · jeden odczyt offline'));
        panel.append(node('p', 'Cała misja · do ' + data.max_gets + ' odczytów GET i do '
          + data.max_model_calls + ' wywołań modelu testowego · maks. 0 USD.'));
      }
      if (data.tool === 'web_fetch') audit.append(entry('Pokwitowanie wyszukania', data.index_receipt),
        entry('Odcisk wyboru', data.selection_sha256), entry('Identyfikator strony', data.candidate));
    } else if (task.owner) {
      panel.append(node('strong', data.transport === 'HTTP_PLAINTEXT'
        ? 'Uwaga! HTTP przesyła adres i treść bez szyfrowania. Wybierz HTTPS, jeśli jest dostępny.'
        : 'HTTPS · jeden GET bez przekierowań. Chromium działa bez sieci.'));
    }
    panel.append(node('strong', 'Jeden odczyt • decyzja Ownera'), entry('Cel odczytu', data.target),
      entry('Argumenty', data.arguments), entry('Narzędzie', data.tool), entry('Dostawca', data.provider),
      entry('Model i trasa', [data.model, data.route]), entry('Koszt odczytu (USD)', data.nominal_usd),
      entry('Ważne do', data.expires), audit, actions);
    panel.hidden = false;
    bound.expiry = setTimeout(() => { if (bound === ticket) clear(); }, Math.max(0, expires - Date.now()));
    async function choose(event, action) {
      if (!event.isTrusted || active !== task || task.writing || ticket !== bound || task.used.has(hash)) return;
      if (Date.now() >= expires) { clear(); return; }
      task.used.add(hash);
      task.writing = true;
      if (task.owner?.search && action === 'approve') task.owner.reviews.push(data);
      else if (task.owner && action === 'approve') task.owner.approval = hash;
      clear();
      try {
        const result = await post('read-approval', {action, review_digest: hash});
        if (result.state !== (action === 'approve' ? 'APPROVED' : 'DENIED')) throw Error('READ_UNKNOWN');
        if (active === task) status.textContent = action === 'approve'
          ? (task.owner?.search && data.ordinal >= 4 && data.ordinal <= data.limit
            ? 'Zgoda przyjęta. Kolejny odczyt może wymagać 30 sekund przerwy.'
            : 'Zgoda przyjęta. Czekam na wynik odczytu.') : 'Odmowa przyjęta.';
      } catch {
        if (active === task) {
          stop();
          if (task.owner?.live) task.owner.decisionUnknown = true;
          else if (task.owner?.search) task.owner.stopped = true;
          status.textContent = 'Nieznany wynik decyzji. Brak ponowienia. Użyj STOP.';
        }
      } finally { task.writing = false; }
    }
    deny.addEventListener('click', event => choose(event, 'deny'));
    approve.addEventListener('click', event => choose(event, 'approve'));
  }
  async function poll() {
    const task = active;
    if (!task || task.reading || task.writing) return;
    task.reading = true;
    const generation = task.used.size;
    try {
      const data = await get('/api/mod/read-approval');
      if (task === active && !task.writing && generation === task.used.size) paint(data, task);
    } catch {
      if (task === active && !task.writing && generation === task.used.size) clear();
    } finally { task.reading = false; }
  }
  return {panel, start, poll, stop};
}

// An existing, privately attached retained pair can only be narrowed here. No URL ever returns to Core.
function mountPairReview({node, button, get, post, status, controls, isolated}) {
  const panel = node('section');
  panel.className = 'owner-review';
  panel.setAttribute('aria-label', 'Dwie karty w Spark');
  panel.setAttribute('aria-live', 'polite');
  panel.hidden = true;
  const phases = [
    ['AWAITING_LINK', 'show_second', 'Pokaż zatwierdzony link w drugiej karcie', 'REQUESTED'],
    ['AWAITING_RETURN', 'return_first', 'Wróć do pierwszej karty', 'REVIEW_REQUIRED'],
    ['AWAITING_STOP', 'owner_stop', 'STOP • zakończ pokaz', 'STOP_REQUESTED']
  ];
  let task = null, ticket = null;
  function clear() {
    if (ticket) {
      ticket.button.disabled = true;
      clearTimeout(ticket.timer);
    }
    ticket = null;
    panel.replaceChildren();
    panel.hidden = true;
  }
  function stop(message) {
    if (task) clearTimeout(task.timer);
    task = null;
    clear();
    if (message) status.textContent = message;
    controls();
  }
  function begin(id) {
    if (task) stop();
    task = {id, watching:false, index:0, seen:new Set()};
  }
  function exact(label, text) {
    const row = node('div');
    const value = node('bdi', text);
    value.dir = 'ltr';
    row.append(node('strong', label + ' '), value);
    return row;
  }
  function paint(current, p, tick) {
    if (p.state === 'HELD') { clear(); return; }
    if (p.state === 'MEASURED_HELD' && current.index === 3 && p.cleanup === 'VERIFIED'
        && /^[a-f0-9]{64}$/.test(p.measurement_sha256)) {
      stop('STOP potwierdzony. Sprzątanie zweryfikowane. Pomiar czeka na niezależny odbiór. ' + p.measurement_sha256);
      return;
    }
    const phase = phases[current.index];
    const hash = p.review_digest;
    const validUrl = url => typeof url === 'string' && /^https:\/\/[!-\x7e]+$/.test(url);
    const now = performance.now();
    const until = Math.min(tick + p.remaining_ms, current.limit);
    if (!phase || phase[0] !== p.state || !/^[a-f0-9]{64}$/.test(hash) || current.seen.has(hash)
        || !validUrl(p.first) || !validUrl(p.second) || p.first === p.second || p.network_requests !== 0
        || p.automatic_retry !== false || !Number.isInteger(p.remaining_ms)
        || p.remaining_ms < 1 || p.remaining_ms > 20000 || now >= until
        || (current.index === 0 ? p.heading !== null : typeof p.heading !== 'string' || !p.heading.trim())
        || !/^[a-f0-9]{32}$/.test(p.task)) throw Error('C5_STALE');
    const pair = JSON.stringify([p.first,p.second,p.task]);
    if (current.pair && current.pair !== pair) throw Error('C5_CHANGED');
    if (current.heading && current.heading !== p.heading) throw Error('C5_CHANGED');
    current.pair = pair;
    current.heading = p.heading;
    current.limit = until;
    const identity = JSON.stringify([pair,p.heading,hash,p.state]);
    if (ticket) {
      if (ticket.identity !== identity) throw Error('C5_CHANGED');
      return;
    }
    const control = button(phase[2]);
    const bound = {button:control, identity};
    ticket = bound;
    const action = node('div');
    action.className = 'owner-actions';
    action.append(control);
    panel.append(node('strong', 'Spark • ' + (current.index + 1) + ' / 3'),
      node('p', 'Dwa zatwierdzone dokumenty. Pokaz lokalny bez kolejnych żądań sieciowych.'),
      exact('Pierwsza karta', p.first), exact('Widoczny odnośnik', p.second));
    if (p.heading) panel.append(exact('Nagłówek h1 z drugiej karty • niezaufana treść', p.heading));
    if (current.index === 2) panel.append(node('strong', 'Aktywna jest pierwsza karta. Czekam na STOP.'));
    panel.append(exact('Odcisk decyzji',hash),action);
    panel.hidden = false;
    bound.timer = setTimeout(() => {
      if (ticket === bound) stop('Upłynął czas na decyzję. Brak potwierdzenia zakończenia.');
    }, until - now);
    control.addEventListener('click', async event => {
      if (!event.isTrusted || task !== current || ticket !== bound || current.sending || current.seen.has(hash)) return;
      if (performance.now() >= current.limit) { stop('Decyzja wygasła.'); return; }
      clearTimeout(current.timer);
      current.sending = true;
      current.seen.add(hash);
      clear();
      const request = {service:'browser_document', id:crypto.randomUUID().replaceAll('-', ''),
        action:phase[1], review_digest:hash};
      if (request.action === 'return_first') request.text = phase[2];
      try {
        const reply = await post(isolated ? 'spark-p1' : 'connections',request);
        if (task !== current) return;
        if (reply.state !== phase[3] || reply.automatic_retry !== false
            || !/^[a-f0-9]{64}$/.test(reply.command_sha256)) throw Error('C5_UNKNOWN');
        current.index++;
        status.textContent = current.index === 3 ? 'Żądanie STOP przyjęte. Czekam na potwierdzenie sprzątania.'
          : 'Decyzja przyjęta. Czekam na wynik kontroli.';
        current.sending = false;
        return read(current);
      } catch {
        if (task === current) stop('Nieznany wynik decyzji. Bez ponowienia. Użyj STOP.');
      }
    });
  }
  async function read(current) {
    if (task !== current || current.sending || current.reading) return;
    const tick = performance.now();
    const index = current.index;
    const end = current.limit + (index === 3 ? 5000 : 0);
    if (tick >= end) { stop('Nie potwierdzono zakończenia w limicie czasu.'); return; }
    current.reading = true;
    try {
      const {c5} = await get('/api/mod/progress');
      if (task !== current || current.sending || index !== current.index) return;
      if (!c5 || c5.turn !== current.id) {
        stop(current.pair ? 'Brak potwierdzenia pomiaru. Sprawdź stan próby.' : null);
        return;
      }
      paint(current,c5,tick);
    } catch {
      if (task === current && !current.sending && index === current.index) {
        stop('Nie można zweryfikować stanu dwóch kart. Użyj STOP.');
      }
    } finally {
      current.reading = false;
      if (task === current && !current.sending) {
        current.timer = setTimeout(() => read(current), current.pair ? 300 : 750);
      }
    }
  }
  function watch(id) {
    if (!task || task.id !== id || task.watching) return;
    task.watching = true;
    task.limit = performance.now() + 60000;
    controls();
    return read(task);
  }
  return {panel, stop, begin, watch, busy: () => Boolean(task?.watching)};
}

function mountOwnerPublicRead({view, node, button, details, post, panel, heading, composer, prompt,
                               send, stop, log, status, activity, receipt}) {
  for (const child of document.body.children) if (child !== panel) child.hidden = true;
  const profile = view.profile;
  const personal = profile === 'OWNER_PRIVATE_SEARCH_V1';
  const recurring = profile === 'OWNER_SESSION_SEARCH_V2';
  const search = personal || recurring || profile === 'OWNER_PUBLIC_SEARCH_V1';
  const live = recurring || search && view.offline === false && view.transport_scope === 'LIVE';
  const bound = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  const schema = recurring ? 'aioa.owner.session-question.v2' : personal ? 'aioa.owner.private-question.v1' : 'aioa.owner.public-question.v1';
  const terms = recurring ? 'bd3bad4f8241d30a36bf025f02f90c09dc977b1ad0444d75b15f3591f1b0b1b1'
    : personal ? '0896dac08cfcd2c550c9c8ba199e87b42c4f62b85ad15bd1b7cca0e44b18a8b9'
    : 'a98445b3fa659dedf055119e98175cc388506f6ec4bcacd6235767a91ebed7d2';
  const assistance = 'AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT';
  const matchesPolicy = v => v.policy_id === 'OPR-PRIVATE-001 v1.0' && v.assistance === assistance
    && v.policy_sha256 === '2a9a639b2e6af8dde5e243c4b760def32776d07a550be4e54608f40f0ef1d8f8'
    && v.adoption_sha256 === '16886816bc159c65fd7f2e29df3b96f109c29ef320dd4836c5d0b13b73068a91'
    && bound(v.sol_note_sha256) && v.sol_note_sha256 !== '0'.repeat(64)
    && v.sol_note_sha256 === view.sol_note_sha256;
  const notice = personal ? 'Prywatny odbiór Ownera z pomocą AI. ' + assistance
    + '. Ty oceniasz wydanie i wynik. Osobny dysponent dopuszcza sesję. ' : '';
  const natural = search && view.schema === schema;
  const proposal = v => typeof v.prompt === 'string' && v.prompt.length >= 3 && v.prompt.length <= 480
    && v.prompt.trim() === v.prompt && !/[\p{C}\r\n]/u.test(v.prompt)
    && /^[a-f0-9]{32}$/.test(v.turn) && bound(v.subject_sha256);
  const supported = v => v.profile === profile && v.schema === schema && v.offline === false
    && (!personal || matchesPolicy(v))
    && v.model === 'openai/gpt-4.1-mini' && v.max_cost_usd === '0.0336896'
    && (recurring ? v.max_model_calls === 10 && v.max_https === 21 && v.max_sources === 4
        && v.max_gets === 8 && v.max_seconds === 180 && v.max_reformulations === 2
        && ['api.search.brave.com', 'wiby.me'].includes(v.index)
      : v.max_model_calls === 3 && v.max_https === 9 && v.max_sources === 2 && v.index === 'wiby.me')
    && v.formal_live44 === 'HELD' && v.busy === false && v.automatic_retry === false
    && v.redirects === 0 && v.methods?.length === 1 && v.methods[0] === 'GET';
  if (recurring) {
    return mountSessionSearch({view, node, button, details, post, panel, heading, composer, prompt,
                               send, stop, log, status, displaySearch, supported, terms, bound});
  }
  if (search && view.transport_scope === 'LOCAL') {
    // Same composer throughout. Submitting a question only drafts the exact scope.
    // The browser cannot supply review packets or start a search on refresh.
    let pending = null, busy = false, stopped = false, held = false, transitioned = false;
    const note = node('p', notice + 'Zadaj własne pytanie na publiczny temat. Najpierw Core sprawdzi je lokalnie. '
      + 'Dwa źródła HTTPS przez Wiby, Chromium bez sieci. Do 3 generacji GPT-4.1 mini przez OpenRouter, '
      + 'łącznie do 9 żądań HTTPS i 0,0336896 USD. Wyszukiwanie wymaga oddzielnej zgody. '
      + (personal ? 'Jedna próba bez ponowienia.' : 'Prywatny odbiór z pomocą AI nie zastępuje niezależnej decyzji o bezpieczeństwie.'));
    const binding = details('Pytanie i zakres do autoryzacji');
    const exact = node('pre');
    binding.append(exact);
    binding.hidden = true;
    composer.querySelector('label[for="prompt-input"]').textContent = 'Pytanie';
    composer.querySelector('.hint').textContent = 'Pomiń adresy, dane osobowe i sekrety. Wpisz jedno pytanie po polsku lub angielsku.';
    composer.querySelector('.composer-actions').append(stop);
    prompt.placeholder = 'Czego chcesz się dowiedzieć?';
    prompt.maxLength = 480;
    prompt.spellcheck = false;
    prompt.autocomplete = 'off';
    prompt.value = '';
    function controls() {
      send.textContent = pending ? 'Sprawdź decyzje' : 'Wyślij pytanie';
      send.disabled = prompt.readOnly = stopped || held || busy;
      if (pending) prompt.readOnly = true;
      stop.disabled = stopped || !(busy || pending || held);
    }
    function hold() {
      held = true;
      status.textContent = 'Brak potwierdzenia zakresu. Wstrzymano wyszukiwanie i ponowienia.';
    }
    function local(v) {
      return supported(v) && v.transport_scope === 'LOCAL' && v.terms_sha256 === terms && v.approved === false;
    }
    function show(v) {
      if (!local(v) || v.state !== 'AWAITING_AUTHORIZATION' || !proposal(v)) return hold();
      pending = v;
      prompt.value = v.prompt;
      exact.textContent = [v.prompt, 'Misja ' + v.turn, 'Przedmiot ' + v.subject_sha256, 'Warunki ' + terms].join('\n');
      binding.hidden = false;
      status.textContent = (personal ? 'Pytanie zapisane lokalnie. Czekam na dopuszczenie platformy i Twoją zgodę. '
        : 'Pytanie zapisane lokalnie. Czekam na decyzje recenzenta, platformy i właściciela. ')
        + 'Sprawdzenie decyzji nie uruchamia połączeń z internetem.';
    }
    async function cancel(event) {
      if (!event.isTrusted || stopped || stop.disabled) return;
      stopped = true;
      controls();
      try {
        const ack = await post('stop', {});
        if (ack.state !== 'STOP_REQUESTED') throw Error();
        status.textContent = 'Core przyjął STOP. Pytanie wstrzymane.';
      } catch {
        status.textContent = 'Brak potwierdzenia STOP. Wstrzymano kolejne działania.';
      }
    }
    async function submit(event) {
      event.preventDefault();
      event.stopImmediatePropagation();
      if (!event.isTrusted || busy || stopped || held || send.disabled) return;
      const text = prompt.value.trim();
      if (!pending && (text.length < 3 || text.length > 480)) {
        status.textContent = 'Wpisz pytanie o długości od 3 do 480 znaków.';
        return;
      }
      busy = true;
      controls();
      try {
        if (!pending) {
          const v = await post('chat', {model: view.model, prompt: text});
          if (stopped) return;
          if (v.prompt !== text) return hold();
          return show(v);
        }
        const v = await jsonFetch('/api/mod/status');
        if (stopped) return;
        if (!supported(v) || !proposal(v) || v.turn !== pending.turn || v.prompt !== pending.prompt
            || text !== pending.prompt || v.subject_sha256 !== pending.subject_sha256) return hold();
        if (v.transport_scope === 'LOCAL') return show(v);
        if (v.transport_scope !== 'LIVE' || v.source?.terms_sha256 !== terms
            || v.state !== 'REVIEW_REQUIRED' || !bound(v.scope_digest)) return hold();
        composer.removeEventListener('submit', submit, true);
        stop.removeEventListener('click', cancel);
        panel.replaceChildren();
        transitioned = true;
        status.textContent = 'Sprawdź pytanie i warunki. Uruchomienie wymaga Twojej decyzji.';
        mountOwnerPublicRead({view: v, node, button, details, post, panel, heading, composer, prompt,
                              send, stop, log, status, activity, receipt});
        return;
      } catch (error) {
        if (stopped) return;
        if (!pending && error.message === 'OWNER_SEARCH_QUESTION_DENIED') {
          status.textContent = 'Podaj publiczny temat bez danych prywatnych i adresów. Zakres obejmuje dwa źródła.';
        } else hold();
      } finally {
        busy = false;
        if (!transitioned) controls();
      }
    }
    if (local(view) && view.state === 'QUESTION_REQUIRED' && view.prompt === undefined
        && view.turn === undefined && view.subject_sha256 === undefined) {
      status.textContent = 'Wpisz pytanie. Na tym etapie nic nie opuszcza komputera.';
    } else show(view);
    controls();
    composer.addEventListener('submit', submit, true);
    stop.addEventListener('click', cancel);
    panel.append(heading, note, log, composer, status, binding);
    document.body.append(panel);
    return;
  }
  const review = mountReadReview({node, button, details, get: jsonFetch, post, status});
  const revoke = button('Odwołaj profil');
  const scope = live && view.model === 'openai/gpt-4.1-mini' && view.upstream === 'openai'
    && (natural ? supported(view) && proposal(view) && view.source?.terms_sha256 === terms
      : !personal && view.schema === undefined && view.subject_sha256 === undefined
        && view.prompt === 'Compare the distance to the Andromeda Galaxy from two independent sources.'
        && view.source?.terms_sha256 === '82190cc8ec3346e0dca562f2c70d3fadea88fcb3d5f1163c34bc4e728b0ff2a1')
    && view.max_sources === 2 && view.max_https === 9 && view.max_cost_usd === '0.0336896'
    && view.automatic_retry === false && view.redirects === 0 && /^[a-f0-9]{32}$/.test(view.turn)
    && [view.scope_digest, view.authorization_sha256, view.source?.seal].every(bound)
    && [view.source.head, view.source.tree].every(s => /^[a-f0-9]{40}$/.test(s));
  // Cancellation stays available to the owning session after reload or a lost
  // response. It never restores consent, polling, review approval or replay.
  let cancelOnly = live && view.state === 'HELD' && view.stop_available === true;
  let disabled = view.state !== 'REVIEW_REQUIRED' || view.formal_live44 !== 'HELD' || !view.model
    || (live && (view.busy === true || view.stop_available === true))
    || (search && !live && (personal || view.schema !== undefined))
    || (search && (view.max_model_calls !== 3 || view.index !== 'wiby.me'
      || (live ? !scope : view.offline !== true || view.transport_scope !== 'TEST' || view.max_sources !== 5)));
  let stopping = false;
  let active = null;
  const note = node('p', live
    ? notice + 'LIVE · Wiby i dwa dokumenty HTTPS · tylko odczyt. Chromium bez sieci. '
      + 'OpenRouter → OpenAI GPT-4.1 mini · do 3 generacji. Łącznie do 9 żądań HTTPS i 0,0336896 USD. '
      + 'Każdy z trzech odczytów WWW wymaga osobnego zatwierdzenia. Formalny LIVE44 pozostaje wstrzymany.'
    : search ? 'Test offline · model i indeks testowe · do pięciu źródeł. Każdy odczyt wymaga osobnej decyzji. '
      + 'Treść stron jest niezaufana. LIVE44 pozostaje wstrzymany.'
    : 'Odczyt prywatny · 1 adres · bez wywołań modelu i przekierowań. '
      + 'Treść strony jest niezaufana. Formalny LIVE44 pozostaje wstrzymany.');
  composer.querySelector('label[for="prompt-input"]').textContent = search ? 'Pytanie' : 'Adres publicznego dokumentu';
  composer.querySelector('.hint').textContent = live
    ? 'Zatwierdzenie uruchamia odczyt metadanych i płatne planowanie. Bez ponawiania. '
      + 'Model otrzyma pytanie, identyfikatory, nazwy hostów, wybrane słowa z indeksu, '
      + (natural ? 'do dwóch zdań z każdego dokumentu i informację o skróceniu tekstu. Bez historii chatu.'
        : 'cytowane odległości i informację o skróceniu tekstu.')
    : search ? 'Podaj publiczny temat bez adresów i danych prywatnych. Między odczytami mogą wystąpić przerwy po 30 sekund.'
    : 'Preferuj HTTPS. Pomiń parametry, dane logowania i tokeny.';
  if (scope) {
    const binding = details('Zakres decyzji LIVE');
    binding.append(node('pre', [
      ...(natural ? [view.prompt, 'Przedmiot ' + view.subject_sha256] : []),
      ...(personal ? [view.policy_id + ' · ' + view.policy_sha256,
        'Przyjęcie ' + view.adoption_sha256, 'Ocena Sola ' + view.sol_note_sha256] : []),
      'Misja ' + view.turn, 'Commit ' + view.source.head, 'Tree ' + view.source.tree,
      'Pieczęć ' + view.source.seal, 'Warunki ' + view.source.terms_sha256,
      'Autoryzacja ' + view.authorization_sha256, 'Zakres sesji ' + view.scope_digest,
    ].join('\n')));
    panel.append(binding);
  }
  const limit = node('select');
  if (search) {
    limit.setAttribute('aria-label', 'Maksymalna liczba źródeł');
    for (let n = live ? 2 : 5; n > (live ? 1 : 0); n--) {
      const option = node('option', n + (n === 1 ? ' źródło' : n === 5 ? ' źródeł' : ' źródła'));
      option.value = String(n);
      limit.append(option);
    }
    limit.value = live ? '2' : '5';
    limit.disabled = live;
    if (!natural) composer.querySelector('.composer-actions').append(limit);
  }
  composer.querySelector('.composer-actions').append(stop, revoke);
  prompt.value = scope ? view.prompt : '';
  prompt.readOnly = live;
  prompt.placeholder = search ? 'Czego chcesz się dowiedzieć?' : 'https://…';
  prompt.spellcheck = false;
  prompt.maxLength = search ? 480 : 1024;
  prompt.autocomplete = 'off';
  send.textContent = natural ? 'Zatwierdź jedno wyszukiwanie' : live ? 'Zatwierdź jedną próbę LIVE' : search ? 'Zaproponuj wyszukiwanie' : 'Sprawdź zakres odczytu';
  function validDocument(source, view, id, snap) {
    const r = source.receipt;
    const validHash = bound;
    return !(r?.profile !== profile || r.request_id !== id || r.operation !== 'web_fetch'
          || r.state !== 'OBSERVED' || r.review_sha256 !== view.review_digest || r.formal_live44 !== 'HELD'
          || r.transport_mode !== (live ? 'PUBLIC_GET' : 'OFFLINE_FIXTURE') || r.transport !== 'MEDIATED_HTTPS_DOCUMENT'
          || r.transport_closed !== true || r.worker_closed !== true || r.automatic_retry !== false
          || r.method !== 'GET' || r.redirects !== 0 || typeof source.truncated !== 'boolean'
          || typeof r.truncated !== 'boolean' || (r.truncated && !source.truncated)
          || !validHash(r.receipt_sha256) || !validHash(r.document_sha256)
          || (live && (r.source_sha !== snap.source.head || r.capsule_digest !== snap.source.seal
              || typeof r.guard_truncated !== 'boolean' || (r.guard_truncated && !source.truncated)))
          || !(r.render_mode === (live ? 'NETWORKLESS_CHROMIUM' : 'OFFLINE_NETWORKLESS_CHROMIUM')
              && r.chromium_launched === true && r.profile_cleanup === 'VERIFIED'
              || !live && r.render_mode === 'OFFLINE_FIXTURE'
              && r.chromium_launched === false && r.profile_cleanup === 'SIMULATED'));
  }
  function displayNative(result, id, active, grant, activity, receipt) {
    const reject = () => { throw Error('OWNER_SEARCH_RECEIPT_DENIED'); };
    const seen = active.reviews, calls = result.calls, sources = result.sources, claims = result.synthesis;
    const web = result.state === 'WEB_USED';
    if (result.id !== id || result.profile !== profile || result.schema !== schema
        || result.offline !== false || result.transport_scope !== 'LIVE' || result.automatic_retry !== false
        || result.qualification !== (web ? 'SESSION_READ_OBSERVED' : 'SESSION_TURN_SETTLED')
        || result.formal_live44 !== 'HELD' || result.limit !== grant.max_sources
        || !['WEB_USED', 'PARTIAL', 'NO_VERIFIED_SOURCES', 'PLAN_FAILED', 'DENIED'].includes(result.state)
        || ['session_sha256', 'policy_id', 'policy_sha256', 'sol_note_sha256', 'assistance', 'budget_month',
          'monthly_usd', 'risk_scope', 'authorization_sha256', 'subject_sha256'].some(k => result[k] !== grant[k])
        || !bound(result.route_sha256) || typeof result.injection_filtered !== 'boolean'
        || typeof result.cost_usd !== 'string' || !/^0(?:\.\d{1,64})?$/.test(result.cost_usd)
        || (result.cost_usd.split('.')[1] || '').padEnd(64, '0') > '0336896'.padEnd(64, '0')
        || !Array.isArray(calls) || !Array.isArray(sources) || !Array.isArray(claims)
        || !Number.isSafeInteger(result.model_calls) || result.model_calls > grant.max_model_calls
        || result.model_calls < calls.length || calls.length > grant.capacity.total
        || result.tool_calls !== calls.length || calls.length !== seen.length
        || result.https_requests !== 3 + result.model_calls + calls.length || result.https_requests > grant.max_https
        || (web && (!claims.length || !sources.length || !calls.length || result.model_calls <= calls.length))
        || JSON.stringify(result.reviews) !== JSON.stringify(seen.map(r => r.review_digest))) reject();
    const brave = seen.filter(r => r.brave_requests === 1).length;
    if (result.brave_requests !== brave || result.brave_nominal_usd !== (0.005 * brave).toFixed(3)) reject();
    const hashes = new Set(), pages = new Map(), indexes = new Map();
    for (const [i, call] of calls.entries()) {
      const review = seen[i];
      if (call.ordinal !== i + 1 || call.tool !== review.tool || call.provider !== review.provider
          || call.proposal_sha256 !== review.proposal_sha256 || call.review_sha256 !== review.review_digest
          || review.route_sha256 !== result.route_sha256 || review.model_calls > result.model_calls
          || !bound(call.receipt_sha256) || hashes.has(call.receipt_sha256) || !Array.isArray(call.citations)) reject();
      hashes.add(call.receipt_sha256);
      if (call.tool === 'web_fetch') {
        if (call.status !== 'PAGE_READ_VERIFIED' || !indexes.has(review.index_receipt) || call.citations.length) reject();
        pages.set(review.candidate, [review, call]);
      } else {
        if (call.status !== 'SEARCH_OBSERVED') reject();
        indexes.set(call.receipt_sha256, call);
      }
    }
    const ids = new Map(), urls = new Set();
    for (const [i, s] of sources.entries()) {
      const index = indexes.get(s.index_receipt);
      if (!/^[a-f0-9]{16}$/.test(s.id) || ids.has(s.id) || urls.has(s.url)
          || !/^https:\/\/[a-z0-9.-]+(?:\/[a-zA-Z0-9._~/-]*)?$/.test(s.url)
          || !index?.citations.some(c => c.id === s.id && c.url === s.url && c.doi === (s.doi || null))
          || s.doi && (index.tool !== 'zenodo_search' || !/^10\.\d{4,9}\/[-._;()/:+a-z0-9]{1,160}$/i.test(s.doi))) reject();
      if (s.level === 'METADATA_ONLY') {
        if (s.receipt || s.excerpt || pages.has(s.id) || s.receipt_sha256 !== s.index_receipt) reject();
      } else {
        const [review, call] = pages.get(s.id) || [];
        if (!review || review.target !== s.url || review.index_receipt !== s.index_receipt
            || s.receipt_sha256 !== call.receipt_sha256 || !validDocument(s, review, id, review)
            || typeof s.excerpt !== 'string' || s.level !== (s.excerpt ? 'DOM_READ' : 'NOT_READ')) reject();
        pages.delete(s.id);
      }
      ids.set(s.id, i);
      urls.add(s.url);
    }
    if (pages.size) reject();
    const lines = claims.map(fact => {
      const pos = ids.get(fact.id), source = sources[pos];
      if (!source || fact.url !== source.url || fact.level !== source.level || fact.level === 'NOT_READ'
          || typeof fact.text !== 'string' || !fact.text.trim() || /[\p{C}<>]|https?:\/\//iu.test(fact.text)
          || typeof fact.quote !== 'string' || !fact.quote.trim()
          || !['excerpt','title','snippet','publication_date'].some(k => source[k]?.includes(fact.quote))) reject();
      return fact.text + ' [' + (pos + 1) + ']' + (fact.quote === fact.text ? '' : '\n„' + fact.quote + '”');
    });
    const labels = {METADATA_ONLY:'tylko metadane', DOM_READ:'odczyt DOM w Chromium', NOT_READ:'brak odczytanego tekstu'};
    const refs = sources.map((s, i) => '[' + (i + 1) + '] ' + s.title + ' · ' + labels[s.level]
      + ' (' + s.level + ')' + (s.truncated ? ' · skrócono' : '') + '\n' + s.url
      + (s.doi ? '\nDOI ' + s.doi : '') + (s.publication_date ? ' · ' + s.publication_date : ''));
    const reasons = {READ_LIMIT:'liczby odczytów', DOCUMENT_LIMIT:'liczby dokumentów', PROVIDER_LIMIT:'dostawcy',
      BRAVE_LIMIT:'zapytań Brave', MODEL_LIMIT:'liczby wywołań modelu', TIME_LIMIT:'czasu',
      COST_LIMIT:'kosztu', CONTEXT_LIMIT:'rozmiaru kontekstu'};
    const notice = web ? '' : result.state === 'PLAN_FAILED'
      ? 'Nie udało mi się przygotować poprawnego planu. Nie ponowiłem żadnego odczytu.'
      : result.state === 'DENIED' ? 'Core odrzucił niedozwolony odczyt.'
      : result.state === 'PARTIAL' && Object.hasOwn(reasons, result.reason)
        ? 'Wynik częściowy. Osiągnięto limit ' + reasons[result.reason] + '.'
        : 'Zebrane dane nie wystarczyły do potwierdzenia odpowiedzi.';
    const summary = result.state + ' · odczyty ' + calls.length + ' · wywołania modelu ' + result.model_calls
      + ' · OpenRouter ' + result.cost_usd + ' USD'
      + (brave ? ' · Brave nominalnie ' + result.brave_nominal_usd + ' USD' : '');
    addMessage('You', active.prompt);
    const answer = addMessage('AIOA spArkHAT · niezaufana treść z sieci',
      [notice, result.injection_filtered ? 'Wykryto i pominięto próbę wpływu na agenta.' : '',
        ...lines, ...refs, sources.length ? '' : 'Brak potwierdzonych źródeł.', summary].filter(Boolean).join('\n\n'));
    receipt.textContent = JSON.stringify(result, null, 2);
    receipt.id = 'sources-' + id;
    const link = node('a', 'Zobacz źródła i pokwitowania');
    link.href = '#' + receipt.id;
    link.addEventListener('click', () => { activity.open = true; });
    answer.append(link, activity);
    activity.hidden = false;
    status.textContent = summary;
    prompt.value = '';
  }
  function displaySearch(result, id, active, view, activity, receipt) {
    if (recurring) return displayNative(result, id, active, view, activity, receipt);
    const [index, ...reads] = active.reviews;
    const validHash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
    const count = reads.length;
    const expected = !count ? 'NO_VERIFIED_SOURCES' : count < index.limit ? 'PARTIAL' : 'OBSERVED';
    const reject = () => { throw Error('OWNER_SEARCH_RECEIPT_DENIED'); };
    if (!index || result.id !== id || result.profile !== profile || result.state !== expected
        || result.offline !== !live || result.formal_live44 !== 'HELD' || result.automatic_retry !== false
        || (live ? count !== 2 || result.transport_scope !== 'LIVE' || result.https_requests !== 9
          || result.qualification !== (recurring ? 'SESSION_READ_OBSERVED'
            : personal ? 'PENDING_PERSONAL_ACCEPTANCE' : 'PENDING_INDEPENDENT_ACCEPTANCE')
          || (recurring && ['session_sha256', 'policy_id', 'policy_sha256', 'sol_note_sha256', 'assistance',
              'budget_month', 'monthly_usd', 'risk_scope'].some(k => !view[k] || result[k] !== view[k]))
          || (personal && !matchesPolicy(result))
          || result.route_sha256 !== index.route_sha256 || result.authorization_sha256 !== view.authorization_sha256
          || typeof result.cost_usd !== 'string' || !/^0(?:\.\d{1,64})?$/.test(result.cost_usd)
          || (result.cost_usd.split('.')[1] || '').padEnd(64, '0') > '0336896'.padEnd(64, '0') : result.cost_usd !== '0')
        || !validHash(result.index_receipt) || result.limit !== index.limit
        || !(count ? result.model_calls === 3 : [1, 2].includes(result.model_calls))
        || !Array.isArray(result.sources) || result.sources.length !== count
        || !Array.isArray(result.lines) || result.lines.length !== count
        || JSON.stringify(result.reviews) !== JSON.stringify(active.reviews.map(v => v.review_digest))) reject();
    const urls = new Set(), hashes = new Set([result.index_receipt]);
    for (const [i, source] of result.sources.entries()) {
      const r = source.receipt, view = reads[i];
      if (view.target !== source.url || view.candidate !== source.id || view.index_receipt !== result.index_receipt
          || !validHash(source.receipt_sha256) || hashes.has(source.receipt_sha256)
          || !validDocument(source, view, id, index)) reject();
      hashes.add(source.receipt_sha256);
      urls.add(source.url);
    }
    for (const [i, line] of result.lines.entries()) {
      if (typeof line !== 'string' || !line.endsWith('\n' + reads[i].target) || !/^“[^\r\n]+”\nhttps:\/\//u.test(line)
          || !urls.delete(line.split('\n')[1]) || line.split('\n').length !== 2) reject();
    }
    const term = result.common_term, matches = result.matching_ids;
    if (typeof term !== 'string' || term && !/^[\p{L}\p{N} ]{3,60}$/u.test(term)
        || !Array.isArray(matches) || new Set(matches).size !== matches.length
        || matches.some(i => !reads.some(v => v.candidate === i))
        || (term || live ? matches.length < 2 : matches.length !== 0)) reject();
    const groups = [], used = new Set();
    if (!Array.isArray(result.values) || result.values.length > matches.length) reject();
    for (const {value, ids} of result.values) {
      if (typeof value !== 'string' || !/^[\p{L}\p{N}_ %°.,+−-]{1,80}$/u.test(value)
          || !Array.isArray(ids) || !ids.length) reject();
      const labels = ids.map(key => {
        const pos = reads.findIndex(v => v.candidate === key);
        if (!matches.includes(key) || used.has(key) || !result.lines[pos].split('\n')[0].includes(value)
            || (live && !natural && (result.lines[pos].split('\n')[0] !== '“' + value + '”'
                || !value.toLowerCase().includes(term.toLowerCase())
                || typeof result.sources[pos].context !== 'string'
                || !/^[A-Za-z0-9 ,.'()=:-]{4,200}$/.test(result.sources[pos].context)
                || !/\b(?:andromeda|m31|messier 31)\b/i.test(result.sources[pos].context)
                || !result.sources[pos].context.includes(value)))) reject();
        used.add(key);
        return '[' + (pos+1) + ']';
      });
      groups.push('„' + value + '” ' + labels.join(' '));
    }
    if (natural) {
      if (result.schema !== schema || result.subject_sha256 !== view.subject_sha256
          || new Set(result.sources.map(s => s.receipt.document_sha256)).size !== 2
          || !Array.isArray(result.synthesis) || result.synthesis.length !== 2 || matches.length !== 2
          || (used.size !== 0 && (used.size !== 2 || !term))) reject();
      for (const [i, fact] of result.synthesis.entries()) {
        const pos = reads.findIndex(r => r.candidate === fact?.id);
        const quote = fact?.quote;
        if (pos < 0 || fact.id !== matches[i] || typeof quote !== 'string' || quote.length < 16 || quote.length > 360
            || !/^[A-Za-zÀ-ÖØ-öø-ÿĀ-ž0-9 (),.'’:%°+−–—-]+[.!]$/u.test(quote)
            || quote !== result.sources[pos].context || result.lines[pos] !== '“' + quote + '”\n' + reads[pos].target
            || (term && !(quote.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).includes(term.toLowerCase()))) reject();
      }
    } else if (live) {
      if (used.size !== 2 || matches.length !== 2) reject();
      const words = result.lines.map(line => (line.split('\n')[0].toLowerCase().match(/[a-z]{3,}/g) || [])
        .filter(word => word !== 'million'));
      const shared = words[0].filter(word => words[1].includes(word));
      if (shared.length ? !shared.includes(term.toLowerCase()) : term !== '') reject();
    }
    const summary = count ? 'Odczytane źródła · ' + count + '/' + index.limit
      : 'Brak potwierdzonych odczytów stron.';
    const common = term ? 'Wspólny termin „' + term + '” w ' + matches.length + ' fragmentach.' : '';
    addMessage('You', active.prompt);
    const comparison = used.size > 1 ? 'Porównanie cytowanych wartości\n' + groups.join('\n') : '';
    const citations = natural ? matches.map(id => {
      const i = result.sources.findIndex(s => s.id === id);
      return '[' + (i+1) + '] ' + result.lines[i];
    }) : result.lines.map((line, i) => '[' + (i+1) + '] '
      + (live ? '„' + result.sources[i].context + '”\n' : '') + line);
    const answer = addMessage('AIOA spArkHAT · ' + (live ? 'LIVE' : 'offline') + ' · niezaufana treść',
      [natural ? 'Odpowiedź na podstawie dwóch źródeł' : summary, common, comparison, ...citations]
        .filter(Boolean).join('\n\n'));
    if (natural) {
      // Only local references. An external link would open the personal browser outside the broker.
      receipt.id = 'sources-' + id;
      const link = node('a', 'Zobacz źródła i pokwitowania');
      link.href = '#' + receipt.id;
      link.addEventListener('click', () => { activity.open = true; });
      answer.append(link);
      if (recurring) answer.append(activity);
    }
    status.textContent = summary + (result.sources.some(s => s.truncated) ? ' · część tekstu skrócona' : '')
      + (live ? ' · ' + result.cost_usd + ' USD · sprawdź niezależność źródeł. LIVE44 wstrzymany.' : '')
      + (personal ? ' Wynik czeka na Twój odbiór. ' + assistance : '');
    receipt.textContent = JSON.stringify({state: result.state, index: result.index_receipt,
      ...(natural ? {subject_sha256: result.subject_sha256, synthesis: result.synthesis} : {}),
      approvals: result.reviews, sources: result.sources, model_calls: result.model_calls,
      cost_usd: result.cost_usd, transport: view.transport_scope, route: result.route_sha256}, null, 2);
    activity.hidden = false;
    prompt.value = '';
  }
  function idleControls() {
    stop.disabled = stopping || !cancelOnly;
    revoke.disabled = stopping || (disabled && !cancelOnly);
    send.disabled = disabled || stopping;
    limit.disabled = prompt.readOnly = live || send.disabled;
  }
  idleControls();
  if (disabled) status.textContent = cancelOnly
    ? 'Próbę można tylko zatrzymać lub odwołać. Bez ponawiania.'
    : 'Profil jest wyłączony. ' + (view.blocker || view.state);
  async function halt(event, permanent) {
    if (!event.isTrusted || stopping || (!cancelOnly && (disabled || (!permanent && !active)))) return;
    stopping = true;
    cancelOnly = false;
    if (active) active.stopped = true;
    review.stop();
    disabled = live || permanent;
    stop.disabled = send.disabled = revoke.disabled = true;
    try {
      const result = await post(permanent ? 'read-approval' : 'stop', permanent ? {action: 'revoke', profile} : {});
      if (result.state !== (permanent ? 'REVOKED' : 'STOP_REQUESTED')) throw Error();
      status.textContent = permanent ? 'Profil odwołany w tej instancji.' : 'Core przyjął STOP. Wynik wstrzymany.';
    } catch {
      disabled = true;
      cancelOnly = live;
      status.textContent = 'Brak potwierdzenia. Wstrzymano kolejne odczyty.';
    } finally {
      stopping = false;
      if (!active || cancelOnly) idleControls();
    }
  }
  stop.addEventListener('click', event => halt(event, false));
  revoke.addEventListener('click', event => halt(event, true));
  async function runRead(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
    if (!event.isTrusted || active || disabled || send.disabled) return;
    const url = prompt.value.trim();
    if (live && (url !== view.prompt || limit.value !== '2')) return;
    const id = live ? view.turn : crypto.randomUUID().replaceAll('-', '');
    const model = view.model;
    active = search ? {stopped: false, search, live: live ? view : null, prompt: url, model,
      limit: Number(limit.value), reviews: []}
      : {stopped: false, url, model, approval: null};
    limit.disabled = true;
    send.disabled = prompt.readOnly = true;
    stop.disabled = false;
    activity.hidden = true;
    receipt.textContent = '';
    status.textContent = live ? 'Sprawdzam zgodę na jedną próbę LIVE.'
      : search ? 'Model testowy przygotowuje zapytanie.' : 'Sprawdzam adres. Wywołanie wymaga Twojej decyzji.';
    review.start(id, active);
    const poll = setInterval(review.poll, 500);
    try {
      if (live) {
        const ack = await post('read-approval', {action: 'authorize-search', scope_digest: view.scope_digest});
        if (active.stopped) return;
        if (ack.state !== 'APPROVED' || ack.scope_digest !== view.scope_digest) throw Error('OWNER_SEARCH_LIVE_DENIED');
        status.textContent = 'LIVE · sprawdzam trasę i limit kosztów.';
      }
      const result = await post('chat', search ? {id, profile, prompt: url, limit: active.limit, model}
        : {id, profile, url, model});
      if (active.stopped) return;
      if (active.decisionUnknown) {
        cancelOnly = live;
        return;
      }
      if (search) {
        displaySearch(result, id, active, view, activity, receipt);
        if (natural && live) mountPrivateOwnerObservation({view, result, node, button, details, panel});
        return;
      }
      const r = result.receipt, doc = result.observation;
      if (result.profile !== profile || result.model_calls !== 0 || r?.profile !== profile
          || !active.approval || r.review_sha256 !== active.approval || r.operation !== 'owner_public_read'
          || r.transport !== (url.startsWith('http://') ? 'BROKER_HTTP_PLAINTEXT' : 'MEDIATED_HTTPS_DOCUMENT')
          || r.request_id !== id || r.state !== 'OBSERVED' || r.formal_live44 !== 'HELD'
          || r.automatic_retry !== false || r.worker_closed !== true || r.transport_closed !== true
          || r.method !== 'GET' || r.redirects !== 0 || r.render_mode !== 'NETWORKLESS_CHROMIUM'
          || r.transport_mode !== 'PUBLIC_GET' || r.profile_cleanup !== 'VERIFIED' || !r.chromium_launched
          || !/^[a-f0-9]{64}$/.test(r.receipt_sha256) || doc?.final_url !== url
          || doc.authority !== 'ADVISORY_ONLY' || doc.render_mode !== r.render_mode
          || doc.content_is_untrusted !== true || doc.can_authorize_effects !== false
          || typeof doc.truncated !== 'boolean' || !/^[a-f0-9]{64}$/.test(doc.document_sha256)
          || doc.truncated !== r.truncated || doc.document_sha256 !== r.document_sha256
          || typeof doc.text !== 'string' || typeof doc.title !== 'string') throw Error('OWNER_RECEIPT_DENIED');
      addMessage('You', url);
      addMessage('AIOA spArkHAT · niezaufany tekst strony', [doc.title, doc.text].filter(Boolean).join('\n\n'));
      status.textContent = 'Chromium zamknięte. ' + (doc.truncated ? 'Wynik został skrócony.' : 'Odczytano fragment DOM.');
      receipt.textContent = JSON.stringify({receipt: r, read: result.read}, null, 2);
      activity.hidden = false;
      prompt.value = '';
    } catch (error) {
      if (!active.stopped) {
        cancelOnly = live;
        const reason = natural && ({
          OWNER_SEARCH_NOT_NEEDED: 'Model nie wybrał wyszukiwania. Indeks nie został odpytany.',
          OWNER_SEARCH_DISTINCT_SOURCES_REQUIRED: 'Brakuje dwóch odrębnych źródeł.',
          OWNER_SEARCH_EVIDENCE_REQUIRED: 'Odczytane dokumenty nie potwierdzają odpowiedzi.',
          OWNER_SEARCH_RECEIPT_DENIED: 'Nie udało się potwierdzić źródła odpowiedzi.',
          OWNER_SEARCH_MODEL_INVALID: 'Odpowiedź modelu nie przeszła weryfikacji.',
        })[error.message];
        status.textContent = 'Odczyt wstrzymany · ' + (reason || error.message) + ' · bez ponowienia.';
      }
    } finally {
      clearInterval(poll);
      review.stop();
      active = null;
      if (live) disabled = true;
      idleControls();
    }
  }
  if (natural) {
    // The global Enter handler uses requestSubmit(). It must never consume a paid consent.
    send.type = 'button';
    composer.addEventListener('submit', event => {
      event.preventDefault();
      event.stopImmediatePropagation();
    }, true);
    send.addEventListener('click', runRead);
  } else {
    composer.addEventListener('submit', runRead, true);
  }
  panel.append(heading, note, log, composer, status, review.panel, activity);
  document.body.append(panel);
}

// The only enrollment path is the trusted desktop. A Send performs a local
// preflight, then submits that exact question. Neither step can widen a grant.
function mountSessionSearch({view, node, button, details, post, panel, heading, composer, prompt,
                             send, stop, log, status, displaySearch, supported, terms, bound}) {
  const profile = 'OWNER_SESSION_SEARCH_V2';
  const schema = 'aioa.owner.session-question.v2';
  const toggle = node('input');
  toggle.type = 'checkbox';
  toggle.id = 'direct-internet';
  toggle.autocomplete = 'off';
  toggle.checked = false;
  toggle.setAttribute('aria-describedby', 'direct-internet-terms read-funds');
  const label = node('label');
  label.htmlFor = toggle.id;
  label.append(toggle, node('span', 'Internet w czacie'));
  const consent = node('p', 'Każde wysłane pytanie może obciążyć OpenRouter do 0,0336896 USD, także bez pełnej odpowiedzi.');
  consent.id = 'direct-internet-terms';
  const funds = node('p');
  funds.id = 'read-funds';
  const row = node('div');
  row.className = 'direct-internet';
  row.append(label, consent);
  const scope = details('Zakres dostępu i rozliczenia');
  const proof = node('pre');
  const limits = node('p');
  scope.append(limits, node('p', 'GPT-4.1 mini przez OpenRouter do OpenAI. Do 180 sekund, 10 generacji i 21 żądań HTTPS. '
    + 'Model dobiera zapytania do wyszukiwarek i proponuje strony z wyników. Zatwierdzasz każdy odczyt. '
    + 'Chromium działa bez sieci. Bez historii i automatycznych ponowień. '
    + 'STOP kończy dostęp. Prywatna ocena z pomocą AI. AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT.'), proof);
  const review = mountReadReview({node, button, details, get: jsonFetch, post, status});
  let grant = null, pending = null, expiry = null, active = null, checked = false, closed = false, held = false;
  const valid = hash => bound(hash) && hash !== '0'.repeat(64);
  const amount = text => {
    if (typeof text !== 'string' || !/^\d{1,6}(?:\.\d{1,64})?$/.test(text)) throw Error('MOD_AGENT_BUDGET_UNAVAILABLE');
    const [main, fraction = ''] = text.split('.');
    return BigInt(main + fraction.padEnd(64, '0'));
  };
  function controls() {
    toggle.disabled = closed || held || !grant || Boolean(active);
    send.disabled = toggle.disabled || !checked || !toggle.checked;
    prompt.readOnly = closed || held || Boolean(active);
    stop.disabled = closed;
  }
  function hold(reason) {
    if (closed) return;
    held = true;
    clearTimeout(pending);
    clearTimeout(expiry);
    controls();
    status.textContent = reason || 'Brak potwierdzenia. Wysyłka wstrzymana. Użyj STOP.';
  }
  function accept(v) {
    if (closed || held) return;
    if (!supported(v) || v.profile !== profile || v.schema !== schema || v.terms_sha256 !== terms
        || v.policy_id !== 'OPR-PRIVATE-001 v2.0' || v.recurring !== true || v.stop_available !== true
        || v.policy_sha256 !== '02f37a5df7ff7fa075c434e304a00dc698dd69b826d9ce3b34a672dd874643f6'
        || v.assistance !== 'AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT') return hold();
    if (!grant && v.state === 'SESSION_PENDING' && v.approved === false && v.transport_scope === 'LOCAL') {
      status.textContent = 'Czekam na decyzje w oknie AIOA READ. Możesz już wpisać pytanie.';
      pending = setTimeout(refresh, 2000);
      controls();
      return;
    }
    if (v.state === 'HELD' && v.blocker === 'OWNER_READ_HISTORY_CAPACITY') {
      return hold('Rejestr READ nie pomieści całego pytania. Użyj STOP i zachowaj rejestr do sprawdzenia.');
    }
    if (v.state === 'HELD' && v.blocker === 'MOD_AGENT_COST_LIMIT') {
      funds.textContent = 'Brak pokrycia pełnego kosztu kolejnego pytania.';
      return hold('Osiągnięto limit. Wysyłka wstrzymana.');
    }
    if (v.state !== 'SESSION_READY' || v.transport_scope !== 'LIVE' || v.approved !== true || v.covered !== true
        || v.upstream !== 'openai' || v.source?.terms_sha256 !== terms
        || v.risk_scope !== 'NATIVE_READ_PER_QUESTION_V2'
        || !Number.isSafeInteger(v.capacity?.total) || v.capacity.total < 1 || v.capacity.total > v.max_gets
        || ![v.index, 'zenodo.org', 'owner-public-read'].every(host => {
          const n = v.capacity.providers?.[host];
          return Number.isSafeInteger(n) && n > 0 && n <= v.capacity.total && (host !== 'owner-public-read' || n <= 4);
        })
        || !Number.isSafeInteger(v.brave_limit) || v.brave_limit < 0
        || (v.index === 'api.search.brave.com') !== (v.brave_limit > 0)
        || ![v.sol_note_sha256, v.session_sha256, v.source.seal].every(valid)
        || ![v.source.head, v.source.tree].every(s => /^[a-f0-9]{40}$/.test(s))
        || !Number.isSafeInteger(v.expires) || v.expires * 1000 <= Date.now()
        || v.budget_month !== new Date().toISOString().slice(0, 7)
        || amount(v.remaining_usd) < amount(v.max_cost_usd)
        || amount(v.charged_usd) + amount(v.remaining_usd) !== amount(v.monthly_usd)
        || (grant && (['session_sha256', 'budget_month', 'monthly_usd', 'sol_note_sha256'].some(k => v[k] !== grant[k])
          || ['head','tree','seal'].some(k => v.source[k] !== grant.source[k])
          || v.index !== grant.index || v.brave_limit !== grant.brave_limit
          || JSON.stringify(v.capacity) !== JSON.stringify(grant.capacity)
          || v.expires > grant.expires || amount(v.charged_usd) < amount(grant.charged_usd)))) return hold();
    grant = v;
    const time = new Date(grant.expires * 1000);
    limits.textContent = 'Na tym stanowisku do ' + v.capacity.total + ' odczytów, w tym do '
      + v.capacity.providers['owner-public-read'] + ' stron na pytanie. Indeksy WWW i publikacji · '
      + v.index + ' i zenodo.org.';
    if (v.brave_limit) limits.textContent += ' Brave · do ' + v.brave_limit
      + ' zapytań miesięcznie po 0,005 USD nominalnie poza OpenRouter.';
    funds.textContent = 'Pozostało w limicie READ ' + v.remaining_usd.replace('.', ',') + ' z '
      + v.monthly_usd.replace('.', ',') + ' USD · sesja do ' + time.toLocaleTimeString('pl-PL');
    proof.textContent = [v.policy_id, 'Miesiąc UTC ' + v.budget_month, 'Rozliczono ' + v.charged_usd + ' USD',
      'Ważność ' + time.toISOString(), 'Sesja ' + v.session_sha256, 'Wydanie ' + v.source.head,
      'Drzewo ' + v.source.tree, 'Pieczęć ' + v.source.seal, 'Warunki ' + terms].join('\n');
    clearTimeout(expiry);
    expiry = setTimeout(() => hold('Upłynął czas sesji. Pytanie pozostało w tej karcie.'), time.getTime() - Date.now());
    if (!checked) status.textContent = 'Sesja gotowa. Zaznacz „Internet w czacie”, aby wysłać pytanie.';
    controls();
  }
  async function refresh() {
    try { accept(await jsonFetch('/api/mod/status')); } catch { hold(); }
  }
  toggle.addEventListener('change', event => {
    if (!event.isTrusted || toggle.disabled) {
      toggle.checked = checked;
      return;
    }
    checked = toggle.checked;
    status.textContent = checked ? 'Internet włączony. Wyślij pytanie, kiedy chcesz.' : 'Internet wyłączony. Pytanie pozostaje tutaj.';
    controls();
  });
  async function halt(event) {
    if (!event.isTrusted || closed) return;
    closed = true;
    if (active) active.stopped = true;
    checked = toggle.checked = false;
    clearTimeout(pending);
    clearTimeout(expiry);
    review.stop();
    controls();
    try {
      const ack = await post('stop', {});
      if (ack.state !== 'STOP_REQUESTED') throw Error();
      try {
        if (typeof modularSessionStorage !== 'undefined') modularSessionStorage?.removeItem('aioa-modular-session');
      } catch { /* The host acknowledgement is independent of browser storage. */ }
      status.textContent = 'STOP przyjęty. Wysyłka wyłączona. Potwierdź zamknięcie na hoście.';
    } catch {
      status.textContent = 'Brak potwierdzenia STOP. Sprawdź zatrzymanie na hoście.';
    }
  }
  async function submit(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
    if (!event.isTrusted || closed || held || active || send.disabled || !checked || !toggle.checked || !grant) return;
    if (grant.expires * 1000 <= Date.now()) return hold('Upłynął czas sesji.');
    const text = prompt.value.trim();
    if (text.length < 3 || text.length > 480 || /\p{C}/u.test(text.replaceAll('\n', ' '))) {
      status.textContent = 'Wpisz publiczne pytanie od 3 do 480 znaków.';
      return;
    }
    const model = grant.model, id = crypto.randomUUID().replaceAll('-', '');
    const task = {search: true, stopped: false, prompt: text, model, limit: grant.max_sources, reviews: []};
    active = task;
    controls();
    status.textContent = 'Sprawdzam dostęp i pozostałe środki.';
    let poll, sent = false;
    try {
      const prepared = await post('read-approval', {action: 'prepare-turn', prompt: text, model, profile, id,
        session_sha256: grant.session_sha256});
      if (closed || held) return;
      if (prepared.state !== 'PREPARED' || prepared.profile !== profile || prepared.schema !== schema
          || prepared.turn !== id || prepared.session_sha256 !== grant.session_sha256
          || ![prepared.scope_digest, prepared.subject_sha256, prepared.authorization_sha256].every(valid)
          || text !== prompt.value.trim() || !toggle.checked || grant.expires * 1000 <= Date.now()) return hold();
      task.live = {...grant, turn: id, prompt: text, scope_digest: prepared.scope_digest,
        subject_sha256: prepared.subject_sha256, authorization_sha256: prepared.authorization_sha256};
      review.start(id, task);
      poll = setInterval(review.poll, 500);
      status.textContent = 'Szukam źródeł. Sprawdź proponowane odczyty.';
      sent = true;
      const result = await post('chat', {id, profile, prompt: text, limit: task.limit, model, scope_digest: prepared.scope_digest});
      if (closed || held) return;
      if (task.decisionUnknown) return hold();
      const activity = details('Pokwitowania tej odpowiedzi');
      const receipt = node('pre');
      activity.append(receipt);
      displaySearch(result, id, task, task.live, activity, receipt);
      await refresh();
    } catch (error) {
      if (closed || held) return;
      if (!sent && error.message === 'OWNER_SEARCH_QUESTION_DENIED') {
        status.textContent = 'Wpisz publiczny temat bez adresów, danych prywatnych i sekretów.';
      } else if (sent && !task.decisionUnknown && ['OWNER_SEARCH_DISTINCT_SOURCES_REQUIRED', 'OWNER_SEARCH_NOT_NEEDED',
                 'OWNER_SEARCH_EVIDENCE_REQUIRED', 'READ_OWNER_DENIED'].includes(error.message)) {
        status.textContent = error.message === 'READ_OWNER_DENIED' ? 'Odmowa przyjęta. Pytanie zakończone.'
          : 'Brak dwóch potwierdzonych źródeł. Sprawdź rozliczenie przed kolejnym pytaniem.';
        await refresh();
      } else {
        hold(error.message === 'MOD_AGENT_COST_LIMIT' ? 'Brak środków na pełne pytanie. Wysyłka wstrzymana.'
          : 'Wyszukiwanie wstrzymane. Zachowano tekst. Bez ponawiania. Użyj STOP.');
      }
    } finally {
      clearInterval(poll);
      review.stop();
      active = null;
      controls();
    }
  }
  panel.className = 'panel modular-console direct-home session-read';
  composer.querySelector('label[for="prompt-input"]').textContent = 'Pytanie';
  composer.querySelector('.hint').textContent = 'Tylko publiczny temat. Pomiń adresy, dane osobowe i sekrety.';
  composer.querySelector('.composer-actions').append(stop);
  prompt.maxLength = 480;
  prompt.placeholder = 'Czego chcesz się dowiedzieć?';
  prompt.spellcheck = false;
  prompt.autocomplete = 'off';
  send.textContent = 'Szukaj';
  send.type = 'button';
  composer.addEventListener('submit', event => {
    event.preventDefault();
    event.stopImmediatePropagation();
  }, true);
  send.addEventListener('click', submit);
  stop.addEventListener('click', halt);
  panel.append(heading, row, funds, log, composer, status, review.panel, scope);
  document.body.append(panel);
  controls();
  try { accept(view); } catch { hold(); }
}

// An unsigned observation of a completed turn. This view has no transport,
// storage, approval or retry callback and cannot act for an issuer.
function mountPrivateOwnerObservation({view, result, node, button, details, panel}) {
  const box = details('Prywatny odbiór odpowiedzi');
  box.open = true;
  const explanation = node('p', 'Sprawdź, czy oba cytaty odpowiadają na Twoje pytanie. '
    + 'Oceń niezależność źródeł, wpływ skrócenia tekstu i koszt. Sol może pomóc w ocenie technicznej jako AI. '
    + 'Twoja ocena zostaje tylko w tej karcie do jej zamknięcia lub odświeżenia.');
  const personal = node('input');
  personal.type = 'checkbox';
  personal.checked = false;
  personal.autocomplete = 'off';
  const label = node('label');
  label.append(personal, ' To moje własne pytanie zadane bez gotowego scenariusza.');
  const yes = button('Odpowiedź spełnia moje oczekiwania');
  const no = button('Mam zastrzeżenia');
  yes.disabled = true;
  const feedback = node('p', 'Ocena jest dobrowolna. Nie uruchamia kolejnego wyszukiwania.');
  feedback.setAttribute('role', 'status');
  const record = details('Zapis do lokalnego porównania z dziennikiem');
  const output = node('pre');
  output.className = 'cpl-data';
  output.tabIndex = 0;
  record.append(output);
  record.hidden = true;
  let closed = false;
  personal.addEventListener('change', event => {
    if (event.isTrusted && !closed) yes.disabled = !personal.checked;
  });
  // V1 uses UTF-8 compact JSON, sorted ASCII field names and no floating point fields.
  async function digest(value) {
    const data = JSON.stringify(value, (_, item) => {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        return Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]));
      }
      return item;
    });
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data));
    return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('');
  }
  async function observe(event, satisfied) {
    if (!event.isTrusted || closed || (satisfied && (yes.disabled || !personal.checked))) return;
    closed = true;
    personal.disabled = yes.disabled = no.disabled = true;
    try {
      const {head, tree, seal, terms_sha256} = view.source;
      const request = {profile: view.profile, id: view.turn, model: view.model, prompt: view.prompt, limit: 2};
      const observation = {
        policy: 'PRIVATE_OWNER_TECHNICAL_ACCEPTANCE', version: 1, authority: 'NONE',
        ...(view.profile === 'OWNER_PRIVATE_SEARCH_V1' ? {policy_id: view.policy_id, policy_sha256: view.policy_sha256,
          adoption_sha256: view.adoption_sha256, sol_note_sha256: view.sol_note_sha256} : {}),
        assistance: 'AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT',
        observation: satisfied ? 'SATISFIED' : 'CONCERNS', own_question: personal.checked,
        profile: view.profile, turn: view.turn, release: {head, tree, seal, terms_sha256},
        subject_sha256: view.subject_sha256, scope_digest: view.scope_digest,
        authorization_sha256: view.authorization_sha256, route_sha256: result.route_sha256,
        request_sha256: await digest(request), answer_sha256: await digest(result),
        reviews: result.reviews, receipts: [result.index_receipt, ...result.sources.map(s => s.receipt_sha256)],
        document_proofs: [await digest(result.sources[0].receipt), await digest(result.sources[1].receipt)],
        cost_usd: result.cost_usd, qualification: result.qualification, formal_live44: result.formal_live44,
      };
      output.textContent = JSON.stringify(observation, null, 2);
      record.hidden = false;
      feedback.textContent = (satisfied ? 'Odpowiedź zgodna z oczekiwaniami.' : 'Masz zastrzeżenia do odpowiedzi.')
        + ' Wpis jest niepodpisany. Porównaj go z dziennikiem i opinią techniczną dla tej wersji. LIVE44 wstrzymany.';
    } catch {
      feedback.textContent = 'Nie udało się utworzyć wpisu. Odbiór wstrzymany. Bez ponawiania wyszukiwania.';
    }
  }
  yes.addEventListener('click', event => observe(event, true));
  no.addEventListener('click', event => observe(event, false));
  const actions = node('div');
  actions.className = 'owner-actions';
  actions.append(yes, no);
  box.append(explanation, label, actions, feedback, record);
  panel.append(box);
}

async function mountModularChat() {
  function node(tag, value = '') {
    const element = document.createElement(tag);
    element.textContent = value;
    return element;
  }
  function details(label) {
    const element = node('details');
    element.append(node('summary', label));
    return element;
  }
  function button(label) {
    const element = node('button', label);
    element.className = 'button';
    element.type = 'button';
    return element;
  }
  function labeled(label, input) {
    const element = node('label', label + ' ');
    element.append(input);
    return element;
  }
  const panel = node('main');
  panel.className = 'panel modular-console';
  const heading = node('h1', 'AIOA spArkHAT');
  const composer = elements.composer;
  const prompt = elements.promptInput;
  const send = document.querySelector('#assistant-submit');
  const log = elements.chatLog;
  const stop = button('STOP');
  let readClarification = null;
  stop.classList.add('button-danger');
  const status = node('p');
  status.setAttribute('role', 'status');
  const activity = details('Activity and receipts');
  const timeline = node('ol');
  const receipt = node('pre');
  activity.append(timeline, receipt);
  activity.hidden = true;
  const post = (action, data) => jsonFetch('/api/mod/' + action, {
    method: 'POST', body: JSON.stringify(data)
  });
  const view = await jsonFetch('/api/mod/status');
  if (view.profile === 'OWNER_PUBLIC_READ_V1' || view.profile === 'OWNER_PUBLIC_SEARCH_V1' || view.profile === 'OWNER_PRIVATE_SEARCH_V1' || view.profile === 'OWNER_SESSION_SEARCH_V2') {
    mountOwnerPublicRead({view, node, button, details, post, panel, heading, composer, prompt,
                          send, stop, log, status, activity, receipt});
    return;
  }
  if (view.private_lab) {
    const lab = view.private_lab;
    for (const child of document.body.children) child.hidden = true;
    const report = lab.summary_only === true;
    const complete = report ? 'PRIVATE_LAB_REPORT_COMPLETE' : 'PRIVATE_LAB_COMPLETE';
    const paid = lab.paid === true;
    const validPrice = value => typeof value === 'string' && /^0\.[0-9]{1,18}$/.test(value) && Number(value) > 0;
    const continuous = paid && lab.summary_only === false && lab.profile === 'private-greenhouse-continuous-v1';
    const units = value => BigInt(value.slice(2).padEnd(18, '0'));
    if (paid && ((!report && !continuous) || lab.model !== 'openai/gpt-4.1-mini'
        || (report && lab.profile !== 'private-greenhouse-paid-report-v1')
        || lab.ceiling_usd !== (continuous ? '0.0016384' : '0.0008192'))) {
      throw new Error('LAB_BUDGET_DENIED');
    }
    const scope = node('p', lab.model + ' · OpenRouter · ' + (report ? '1 generacja' : 'maks. 2 generacje')
      + (paid ? ' · maks. ' + lab.ceiling_usd + ' USD' : ' · 0 USD'));
    const note = node('p', (report ? 'Odpowiedź z zapisanego odczytu. Chromium pozostanie zamknięte. '
      : 'Prywatny Browser Lab. Chromium działa bez sieci. ')
      + 'Model otrzyma tylko poniższe zadanie, komunikat podglądu i nazwy odwiedzonych stron.');
    composer.querySelector('label[for="prompt-input"]').textContent = continuous ? 'Zadanie w Chromium' : 'Zadanie demonstracyjne';
    composer.querySelector('.hint').hidden = true;
    composer.querySelector('.composer-actions').append(stop);
    prompt.value = lab.prompt;
    prompt.readOnly = true;
    send.textContent = continuous ? 'Uruchom misję w Chromium' : paid ? 'Wyślij jedno płatne pytanie'
      : report ? 'Zapytaj o zapisany wynik' : 'Uruchom jeden raz';
    send.disabled = lab.ready !== true || (paid && lab.funded !== true);
    status.textContent = paid && !lab.funded ? 'Brak dostępnego budżetu na odpowiedź.'
      : send.disabled ? 'Profil zajęty lub wykorzystany. Ponowienie jest zablokowane.' : '';
    let stopped = false;
    stop.addEventListener('click', async () => {
      stopped = true;
      send.disabled = stop.disabled = true;
      status.textContent = 'Zatrzymywanie…';
      try {
        await post('stop', {});
        status.textContent = 'Core przyjął STOP. Wynik wstrzymany.';
      } catch {
        status.textContent = 'Brak potwierdzenia STOP. Wynik wstrzymany.';
      }
    });
    composer.addEventListener('submit', async event => {
      event.preventDefault();
      event.stopImmediatePropagation();
      if (send.disabled || stopped || prompt.value !== lab.prompt) return;
      send.disabled = true;
      const id = crypto.randomUUID().replaceAll('-', '');
      addMessage('You', lab.prompt);
      status.textContent = report ? 'Model odczytuje zapisany wynik…' : 'Model wybiera akcje…';
      activity.open = true;
      let polling = false;
      const poll = setInterval(async () => {
        if (stopped || polling) return;
        polling = true;
        try {
          const task = await jsonFetch('/api/mod/progress');
          if (task.task_id === id && !stopped && !stop.disabled && task.events?.length) {
            showActivity(task.events);
            status.textContent = task.events.at(-1).detail;
          }
        } catch { /* The final receipt is authoritative. */ }
        finally { polling = false; }
      }, 750);
      try {
        const result = await post('chat', {id, mode: 'AUTO', model: lab.model,
          prompt: lab.prompt, browser_lab: lab.profile});
        if (stopped) return;
        const charge = result.cost_usd;
        const roles = continuous ? ['BROWSER_PROPOSER', 'SYNTHESIZER'] : ['SYNTHESIZER'];
        const calls = result.generations, ledger = result.agent_usage?.model;
        const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
        const billingOK = paid ? validPrice(charge) && units(charge) <= units(lab.ceiling_usd)
          && result.model === lab.model && result.ceiling_usd === lab.ceiling_usd && result.provider === 'openrouter'
          && result.automatic_retry === false && Array.isArray(result.actions)
          && result.actions.length === (continuous ? 4 : 0)
          && Array.isArray(calls) && calls.length === roles.length
          && Array.isArray(ledger) && ledger.length === roles.length
          && roles.every((role, i) => calls[i].role === role && calls[i].identity === 'EXACT_MATCH'
            && validPrice(calls[i].cost_usd) && units(calls[i].cost_usd) <= units('0.0008192')
            && ledger[i].state === 'OBSERVED' && ledger[i].charged_usd === calls[i].cost_usd
            && digest(calls[i].request_sha256) && ledger[i].request_sha256 === calls[i].request_sha256)
          && calls.reduce((sum, item) => sum + units(item.cost_usd), BigInt(0)) === units(charge)
          && (!continuous || (result.prior_record_sha256 === null && digest(result.browser_receipt_sha256)
            && calls[0].request_sha256 !== calls[1].request_sha256
            && calls[0].phase === 'INITIAL' && calls[1].phase === 'FINAL'
            && roles.every((role, i) => ledger[i].role === role && ledger[i].phase === calls[i].phase
              && ledger[i].model === lab.model && digest(ledger[i].session_sha256) && digest(ledger[i].turn_id_sha256))
            && ledger[0].session_sha256 === ledger[1].session_sha256
            && ledger[0].turn_id_sha256 === ledger[1].turn_id_sha256))
          : charge === '0';
        if (result.id !== id || result.profile !== lab.profile || result.state !== complete
            || result.live44 !== false || !billingOK) throw new Error('LAB_RECEIPT_DENIED');
        addMessage('AIOA spArkHAT · ' + result.model, result.reply);
        showActivity(result.events, {actions: result.actions, observed: result.observed,
          generations: result.generations, browser_receipt_sha256: result.browser_receipt_sha256});
        status.textContent = (report ? 'Zapisany odczyt' : 'Chromium zamknięte')
          + ' · ' + charge + ' USD · ' + (continuous ? 'misja prywatna' : 'pokaz prywatny') + ' bez LIVE44';
      } catch (error) {
        if (stopped) return;
        const dom = error.labReadback;
        if (error.status === 429 && dom?.id === id && dom.profile === lab.profile
            && typeof dom.receipt_sha256 === 'string' && /^[a-f0-9]{64}$/.test(dom.receipt_sha256)
            && !/^0+$/.test(dom.receipt_sha256) && typeof dom.preview === 'string'
            && Array.isArray(dom.route) && dom.route.length === 3 && dom.route.every(item => typeof item === 'string')) {
          addMessage('Chromium · odczyt DOM', dom.preview + '\n' + dom.route.join(' → '));
          showActivity([], {browser_receipt_sha256: dom.receipt_sha256, state: 'HELD'});
          status.textContent = 'Brak odpowiedzi modelu · OpenRouter HTTP 429 · bez ponowienia';
        } else {
          status.textContent = 'Próba wstrzymana · ' + error.message + ' · bez ponowienia';
        }
      } finally {
        clearInterval(poll);
        stop.disabled = true;
      }
    }, true);
    panel.append(heading, scope, note, log, composer, status, activity);
    document.body.append(panel);
    return;
  }
  const readReview = view.owner_read_review === true ?
    mountReadReview({node, button, details, get: jsonFetch, post, status}) : null;
  const readOnly = view.read_only_profile === true;
  const pairReview = readReview && view.owner_pair_review === true && (!readOnly || view.spark_p1_qualification) ?
    mountPairReview({node, button, get:jsonFetch, post, status, controls, isolated:readOnly}) : null;
  const activeRelease = view.unified?.release_identity;
  const live = view.transport === 'LIVE';
  const managedCodingModel = view.managed_coding_model;
  const muse = live && !managedCodingModel && ['/', '/index.html'].includes(location.pathname);
  // A normal owner landing page is a model conversation. The console keeps
  // its existing AUTO contract. Dedicated READ profiles returned above.
  const directHome = muse && !readOnly && !readReview && !view.spark_p1_qualification;
  const directReady = view.modes.DIRECT_CHAT === 'READY' && view.profile == null;
  // A local preference is never a READ grant. Do not send a held Internet
  // request through the ordinary paid chat, even if a model is selected.
  const internet = directHome && view.profile == null ? node('input') : null;
  let internetRequested = false;
  const internetHeld = () => internetRequested || Boolean(internet?.checked);
  const workspace = !directHome && !readOnly && view.agent_workspace ? mountAgentWorkspace(post, explain, (action, operation) => {
    const command = action + ' verified PDF ' + operation;
    if (prompt.value.trim() && prompt.value !== command) {
      status.textContent = 'Your draft is still in the composer. Finish it before selecting a PDF action.';
      return;
    }
    prompt.value = command;
    controls();
    prompt.focus();
  }) : null;
  const coding = !directHome && view.coding_workspace ? mountCodingWorkspace(post, explain) : null;
  const commander = !directHome && !readOnly && view.commander_workspace
    ? mountCommanderWorkspace(view.commander_workspace, view.github_workspace, runDiagnostic) : null;
  const autonomous = !directHome && view.modes.SWARM === 'READY' ? mountAutonomousMission(
    post, code => { status.textContent = explain(code); }, view.coding_workspace) : null;
  const search = node('input');
  search.type = 'search';
  search.placeholder = 'Search models';
  const models = node('select');
  models.className = 'select';
  models.id = 'modular-model';
  const refresh = button(directHome ? 'Wczytaj modele' : 'Refresh models');
  const modelControls = node('div');
  modelControls.className = 'modular-model-controls';
  modelControls.append(labeled('Model', models));
  if (!directHome && view.search_backends) {
    const backends = Object.entries(view.search_backends).map(([name, state]) =>
      name + ' · ' + state);
    modelControls.append(node('span', backends.join(' | ')));
  }
  if (/^[a-f0-9]{40}$/.test(activeRelease || '')) {
    modelControls.append(node('span', 'Release ' + activeRelease.slice(0, 7)));
  }
  const readiness = node('p');
  readiness.setAttribute('role', 'status');
  const settings = details('Settings');
  const connections = details('Connections');
  const connectionList = node('ul');
  const connectionStatus = node('p');
  connectionStatus.setAttribute('role', 'status');
  const reloadConnections = button('Refresh connections');
  connections.append(connectionList, reloadConnections, connectionStatus);
  if (view.spark_p1_qualification === true && !managedCodingModel) {
    const qualification = mountSparkQualification({node, button, details, get: jsonFetch, post, isolated: readOnly});
    (readOnly ? settings : connections).append(qualification);
  }
  const consent = node('div');
  const consentText = node('p');
  const approveRead = button('Approve this GitHub read once');
  consent.append(consentText, approveRead);
  consent.hidden = true;
  const hats = details('Akashic Records');
  const knowledge = node('ul');
  const profile = node('select');
  profile.add(new Option('Off', ''));
  for (const hat of view.unified.knowledge) {
    knowledge.append(node('li', hat.label + ' · ' + hat.detail + (hat.selectable ? '' : ' · Selection held')));
    if (hat.selectable) profile.add(new Option(hat.label, hat.id));
  }
  hats.append(labeled('Turn profile', profile), knowledge);
  const cpl = details('Critical Prompt Loop');
  cpl.append(node('p', 'Off · ' + view.unified.cpl.state + ' · ' + view.unified.cpl.reason));
  for (const role of view.unified.cpl.roles) {
    const model = node('select');
    model.disabled = true;
    model.add(new Option('Formal binding required', ''));
    cpl.append(labeled(role, model));
  }
  if (directHome) {
    search.placeholder = 'Filtruj modele';
    settings.append(labeled('Filtr modeli', search));
    modelControls.append(refresh);
  } else if (live) {
    settings.append(labeled('Search catalog', search), refresh);
  }
  if (!directHome && !managedCodingModel && !readOnly) settings.append(connections, hats);
  settings.append(cpl);
  if (autonomous) settings.append(autonomous.configuration);
  const skills = details('Skills');
  const labels = {
    conversation: 'Conversation', public_read: 'Public read', pdf_report: 'PDF report',
    session_files: 'Session files', scoped_tool: 'Scoped tool', coding_draft: 'Coding draft', mission: 'Mission',
  };
  const skillStates = {
    conversation: view.modes.DIRECT_CHAT,
    public_read: view.modes.AGENT,
    pdf_report: view.modes.AGENT === 'READY' ? view.unified.pdf_renderer : 'HELD',
    session_files: !readOnly && view.agent_workspace ? 'READY · per-message sharing' : 'HELD',
    scoped_tool: commander ? 'Scoped tools · see readiness in Settings' : 'HELD',
    coding_draft: view.modes.CODING,
    mission: view.modes.SWARM,
  };
  const skillList = node('ul');
  for (const [id, label] of Object.entries(labels)) {
    skillList.append(node('li', label + ' · ' + skillStates[id] + ' · up to ' + view.unified.output_tokens[id] + ' output tokens'));
  }
  skills.append(skillList);
  const downloadCapability = view.unified.capabilities?.find(item => item.id === 'public_download');
  if (downloadCapability?.readiness === 'READY') {
    const limits = Object.fromEntries(downloadCapability.limits);
    skills.append(node('p', `Public downloads · ${limits.attempts} attempts · ${limits.wire_bytes / 1048576} MiB total wire · ${limits.seconds} s session budget`));
  }
  if (commander) {
    commander.panel.hidden = false;
    // Transitional compatibility controls: public research does not use this panel.
    // Remove the remaining manual scoped-read controls after automatic GitHub binding is qualified.
    const permissions = details('Diagnostics');
    permissions.append(commander.panel);
    settings.append(permissions);
    if (commander.contextPanel) {
      commander.contextPanel.addEventListener('change', controls);
      settings.append(commander.contextPanel);
    }
  }

  let catalog = Object.entries(directHome ? {} : view.models || {}).filter(([, scope]) => scope !== 'HELD')
    .map(([id, scope]) => ({id, name: id, price_class: scope}));
  let selected = live ? modularSessionStorage?.getItem('aioa-modular-model') || '' : catalog[0]?.id || '';
  let catalogReason = view.provider_readiness?.reason;
  let nosanaReadiness;
  let compatReadiness = view.provider_readiness?.openai_compat;
  let sending = false;
  let loading = false;
  let stopping = false;
  let activeDirectTurn = null;
  let missionCheck = false;
  let missionMessage = null;
  let connectBusy = false;
  let proposal = null;
  let documentActions = null;
  let activeDocumentRequest = null;

  const requestId = () => crypto.randomUUID().replaceAll('-', '');
  const isNosanaModel = id => catalog.some(model => model.id === id && model.provider === 'nosana');

  function showConnectEvidence(parent, result) {
    const evidence = details('Readback and receipt');
    const contents = node('pre', JSON.stringify(result, null, 2));
    contents.className = 'connect-evidence';
    evidence.append(contents);
    parent.append(evidence);
  }

  function githubAppControls(row, service) {
    const enrolled = service.enrollment;
    if (enrolled) {
      const {repository, branch, path, expires_at} = enrolled;
      row.append(node('p', [repository, branch, path].filter(Boolean).join(' · ')),
        node('p', 'Expires ' + new Date(expires_at).toLocaleTimeString()
          + '. Name this repository and branch in the composer. For source, put the enrolled path in backticks.'));
      const disconnect = button('Disconnect GitHub App');
      disconnect.addEventListener('click', () => void changeConnection(service.id, {action: 'disconnect'}));
      row.append(disconnect, node('p', 'Manage GitHub-side access under GitHub → Settings → Applications.'));
      return;
    }

    const handoff = node('a', 'Install or configure your existing GitHub App');
    handoff.href = 'https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app';
    handoff.target = '_blank';
    handoff.rel = 'noopener noreferrer';
    row.append(handoff, node('p', 'On GitHub, choose the account and Only select repositories. '
      + 'Select the repository to enroll here.'));
    if (!service.available) {
      row.append(node('p', 'The owner must bind that installation through the protected GitHub App provider '
        + 'for this runtime. Refresh connections after setup.'));
      return;
    }

    const form = node('form');
    form.className = 'connect-enrollment';
    const fields = {};
    for (const [name, label, maximum] of [
      ['installation_id', 'Installation ID', 16], ['repository', 'Repository (owner/name)', 140],
      ['repository_id', 'Repository ID', 16], ['branch', 'Branch', 120], ['path', 'Source path (optional)', 160],
    ]) {
      const input = node('input');
      input.required = name !== 'path';
      input.maxLength = maximum;
      input.spellcheck = false;
      if (name.endsWith('_id')) {
        input.inputMode = 'numeric';
        input.pattern = '[1-9][0-9]{0,15}';
        input.addEventListener('input', () => input.setCustomValidity(''));
      }
      if (name === 'branch') input.value = 'main';
      fields[name] = input;
      form.append(labeled(label, input));
    }
    const enroll = button('Verify and enroll for this session');
    enroll.type = 'submit';
    enroll.disabled = connectBusy;
    form.append(enroll);
    form.addEventListener('submit', event => {
      event.preventDefault();
      const scope = Object.fromEntries(Object.entries(fields).map(([name, input]) => [name, input.value.trim()]));
      for (const name of ['installation_id', 'repository_id']) {
        scope[name] = Number(scope[name]);
        if (!Number.isSafeInteger(scope[name]) || scope[name] < 1) {
          fields[name].setCustomValidity('Enter a valid GitHub ID.');
          fields[name].reportValidity();
          return;
        }
      }
      if (connectBusy || sending || autonomous?.isActive()) return;
      enroll.disabled = true;
      void changeConnection(service.id, {action: 'enroll', id: requestId(), ...scope})
        .finally(() => { enroll.disabled = false; });
    });
    row.append(form);
  }

  async function loadConnections() {
    if (directHome || managedCodingModel || readOnly) return;
    try {
      const {services} = await jsonFetch('/api/mod/connections');
      connectionList.replaceChildren();
      for (const service of services) {
        const row = node('li');
        row.append(node('strong', service.label),
          node('p', [service.state, service.transport, service.reason].filter(Boolean).join(' · ')));
        if (service.id === 'synthetic') {
          const actions = node('div');
          const enroll = button(service.authorized ? 'Disconnect sample' : 'Connect sample');
          enroll.addEventListener('click', () => void changeConnection(service.id, service.authorized
            ? {action: 'disconnect'} : {action: 'connect', id: requestId()}));
          actions.append(enroll);
          if (service.grant) {
            const read = button('Read sample');
            read.addEventListener('click', () => void changeConnection(service.id,
              {action: 'read', id: requestId(), grant: service.grant.id,
                operation: service.grant.operation, arguments: {}}));
            actions.append(read);
          }
          row.append(actions);
        }
        if (service.id === 'github_public' && service.available) {
          row.append(node('p', 'Name an allowlisted repository in your message. Put the exact source path in backticks.'));
          const disconnect = button('Disconnect Public GitHub');
          disconnect.addEventListener('click', () => void changeConnection(service.id, {action: 'disconnect'}));
          row.append(disconnect);
        }
        if (service.id === 'github_private') githubAppControls(row, service);
        if (service.id === 'browser_document' && service.available) {
          const form = node('form');
          form.className = 'connect-enrollment';
          const origin = node('input');
          const url = node('input');
          origin.type = url.type = 'url';
          origin.required = url.required = true;
          origin.maxLength = 254;
          url.maxLength = 1024;
          origin.spellcheck = url.spellcheck = false;
          const transport = node('select');
          for (const operation of service.operations) {
            if (operation.available) transport.add(new Option(operation.label, operation.id));
          }
          const read = button('Open document');
          read.type = 'submit';
          form.append(labeled('HTTPS origin', origin), labeled('Document URL', url),
            labeled('Transport', transport), read);
          form.addEventListener('submit', event => {
            event.preventDefault();
            if (connectBusy || sending || autonomous?.isActive()) return;
            read.disabled = true;
            void changeConnection(service.id, {action: 'read', id: requestId(),
              operation: transport.value, navigation: 'open',
              arguments: {origin: origin.value, url: url.value}})
              .finally(() => { read.disabled = false; });
          });
          row.append(form);
        }
        if (service.readback || service.binding_evidence) showConnectEvidence(row, service.readback || service.binding_evidence);
        connectionList.append(row);
      }
    } catch (error) {
      connectionStatus.textContent = explain(error.message);
    }
  }

  function clearProposal() {
    proposal = null;
    consent.hidden = true;
  }

  function clearDocumentActions(nextRequest = null) {
    activeDocumentRequest = nextRequest;
    documentActions?.remove();
    documentActions = null;
  }

  async function changeConnection(service, data) {
    if (connectBusy && data.action !== 'disconnect') return;
    const reading = ['read', 'enroll'].includes(data.action);
    if (reading) connectBusy = true;
    if (service === 'browser_document') clearDocumentActions(data.id);
    if (data.action === 'disconnect' && proposal?.service === service) clearProposal();
    controls();
    connectionStatus.textContent = 'Updating connection…';
    let updated = false;
    try {
      const result = await post('connections', {service, ...data});
      updated = true;
      connectionStatus.textContent = {disconnect: 'Disconnected', connect: 'Sample connected',
        enroll: 'Repository enrolled for this session', read: 'Sample read verified'}[data.action];
      if (service === 'browser_document' && result.observation) {
        const doc = result.observation;
        const mode = result.receipt.transport_mode || doc.render_mode;
        const transport = [result.receipt.transport, mode].filter(Boolean).join(' · ');
        const answer = addMessage('Spark Browser · ' + transport,
          [doc.title, doc.final_url, doc.text, doc.truncated ? 'Excerpt truncated' : ''].filter(Boolean).join('\n\n'));
        showConnectEvidence(answer, result.receipt);
        const navigation = result.navigation;
        if (navigation && activeDocumentRequest === data.id) {
          documentActions = node('div');
          for (const url of navigation.links) {
            const follow = button(url);
            follow.addEventListener('click', () => {
              if (connectBusy || sending || stopping || autonomous?.isActive()) return;
              void changeConnection(service, {action: 'read', id: requestId(), operation: data.operation,
                navigation: navigation.receipt_sha256, arguments: {origin: data.arguments.origin, url}});
            });
            documentActions.append(follow);
          }
          const close = button('Close document navigation');
          close.addEventListener('click', () => void changeConnection(service, {action: 'disconnect'}));
          documentActions.append(close);
          answer.append(documentActions);
        }
        connectionStatus.textContent = 'Document read complete · ' + transport;
      }
    } catch (error) {
      connectionStatus.textContent = explain(error.message);
    } finally {
      if (reading) connectBusy = false;
      if (updated || data.action !== 'enroll') await loadConnections();
      controls();
    }
  }

  reloadConnections.addEventListener('click', () => void loadConnections());
  approveRead.addEventListener('click', async () => {
    if (!proposal || sending || connectBusy || autonomous?.isActive()) return;
    const approved = proposal;
    const account = approved.service === 'github_private';
    const connector = account ? 'GitHub App' : 'Public GitHub';
    const message = prompt.value;
    clearProposal();
    sending = true;
    controls();
    status.textContent = 'Reading via ' + connector + '…';
    const submitted = addMessage('You', message);
    try {
      const result = await post('connections', {service: approved.service, action: 'approve', id: approved.id,
        operation: approved.operation, arguments: approved.scope});
      const data = result.data;
      const answer = addMessage(connector, data.text ?? (data.repository + ' · ' + data.branch + ' · ' + data.head_sha));
      appendSources(answer, [data.file_url || data.commit_url]);
      showConnectEvidence(answer, account ? result.receipt : result);
      showActivity([], result.receipt);
      prompt.value = '';
      status.textContent = connector + ' read verified';
    } catch (error) {
      submitted.remove();
      status.textContent = explain(error.message) + ' · Automatic retry disabled';
    } finally {
      sending = false;
      await loadConnections();
      controls();
    }
  });

  function controls() {
    const active = Boolean(autonomous?.isActive());
    const nosanaTurn = isNosanaModel(models.value);
    const githubPrompt = view.github_workspace && (commander?.context() || /\bgithub\b|\b[\w.-]+\/[\w.-]+\b/i.test(prompt.value));
    const capabilityPrompt = /\b(?:czy jestes agentem aioa|jaki masz dostep do githuba?|are you an? aioa agent|what access do you have to github|(?:can|could) you (?:open (?:public )?links|read (?:web )?pages|(?:access|browse|search|use) (?:the )?(?:internet|web))|(?:czy )?mozesz (?:(?:otwierac|otworzyc|czytac) (?:publiczne )?(?:linki|strony)|korzystac z internetu|(?:przeszukiwac|przegladac) (?:internet|siec)))\b/i
      .test(prompt.value.normalize('NFKD').replace(/\p{M}/gu, ''));
    const localPrompt = view.modes.AGENT === 'READY' &&
      (capabilityPrompt || /\bzenodo\b|https:\/\/|\b(?:verified|zweryfikowany) PDF [a-f0-9]{32}/i.test(prompt.value));
    const blocked = directHome
      ? internetHeld() || !directReady || loading || !models.value || !catalog.some(row => row.id === models.value)
      : !models.value && (readOnly || (!githubPrompt && !localPrompt));
    send.disabled = sending || stopping || pairReview?.busy() || connectBusy || active || blocked;
    stop.disabled = stopping;
    approveRead.disabled = sending || connectBusy || active;
    models.disabled = search.disabled = sending || active || internetHeld();
    if (internet) internet.disabled = !directReady || loading || sending || stopping || connectBusy || active;
    profile.disabled = sending || active || nosanaTurn;
    prompt.readOnly = sending;
    refresh.disabled = loading || sending || active || (directHome && (!directReady || internetHeld()));
    workspace?.setSending(sending || active || nosanaTurn);
    commander?.setSending(sending || active || nosanaTurn,
      catalog.some(model => model.id === models.value && model.agent_supported));
  }

  async function runDiagnostic(tool) {
    const diagnosticPrompt = {
      browser_preview: 'Use the Browser Lab for a synthetic offline preview.',
      mcp_git_status: 'Read the isolated checkout through MCP Git status.',
      mcp_public_license: 'Read the public LICENSE through MCP.',
    }[tool];
    if (!diagnosticPrompt || sending || connectBusy || autonomous?.isActive()
        || !catalog.some(model => model.id === models.value && model.agent_supported)) return;
    sending = true;
    controls();
    status.textContent = 'Running diagnostic';
    try {
      const result = await post('chat', {id: requestId(), mode: 'AUTO', model: models.value,
        prompt: diagnosticPrompt, commander: [tool]});
      commander.showResult(result);
      showActivity(result.events || [], {tool_receipts: result.tool_receipts});
      status.textContent = result.reason ? explain(result.reason) : result.agent_state || result.state;
    } catch (error) {
      status.textContent = explain(error.message);
    } finally {
      sending = false;
      controls();
    }
  }
  function showModels() {
    const term = search.value.toLowerCase().trim();
    const matches = catalog.filter(model => model.id === selected ||
      [model.name, model.id, model.price_class, ...(model.aliases || [])].join(' ').toLowerCase().includes(term));
    const placeholder = new Option(directHome ? (matches.length ? 'Wybierz model' : 'Brak modeli')
      : (matches.length ? 'Select a model' : 'No matching models'), '');
    placeholder.disabled = true;
    models.replaceChildren(placeholder);
    for (const model of matches) {
      let label = model.name === model.id ? model.id : model.name + ' (' + model.id + ')';
      label += ' · ' + model.price_class;
      if (!directHome && model.agent_supported) label += ' · Tools';
      if (model.provider === 'openai-compat') label += ' · Direct Chat';
      if (live) {
        const {prompt: input, completion: output} = model.pricing_usd;
        const rate = value => value == null ? 'unknown' : String(Number((Number(value) * 1e6).toPrecision(10)));
        label += ' · ' + rate(input) + ' in / ' + rate(output) + ' out USD per 1M tokens';
      }
      models.add(new Option(label, model.id));
    }
    models.value = matches.some(model => model.id === selected) ? selected : '';
    controls();
  }
  async function loadModels(event) {
    if (directHome && (!event?.isTrusted || !directReady || refresh.disabled || internetHeld())) return;
    loading = true;
    readiness.textContent = directHome ? 'Wczytuję katalog modeli…' : 'Loading model catalog…';
    controls();
    try {
      const result = await jsonFetch('/api/mod/models');
      catalog = managedCodingModel
        ? result.models.filter(model => model.id === managedCodingModel && model.agent_supported)
        : result.models;
      catalogReason = result.reason;
      nosanaReadiness = result.nosana;
      compatReadiness = result.openai_compat;
      autonomous?.setModels(catalog);
    } catch (error) {
      catalog = [];
      catalogReason = error.message;
      nosanaReadiness = undefined;
      compatReadiness = undefined;
    } finally {
      loading = false;
      showModels();
      showCatalogStatus();
      void loadConnections();
    }
  }
  function showCatalogStatus() {
    const openrouter = catalog.filter(model => !model.provider || model.provider === 'openrouter');
    const toolCount = openrouter.filter(model => model.agent_supported).length;
    const openrouterStatus = catalogReason ? 'OpenRouter · ' + explain(catalogReason)
      : directHome ? 'Modele OpenRouter · ' + openrouter.length
      : openrouter.length + ' OpenRouter models · ' + toolCount + ' support tools';
    const nosanaSelected = isNosanaModel(selected);
    const nosanaStatus = nosanaReadiness?.state === 'HELD' ? 'Nosana qualification held'
      : nosanaSelected ? 'Nosana qualification prompt — Reply with the single word Juniper.' : '';
    const compatStatus = compatReadiness?.state === 'CONFIGURED'
      ? 'OpenAI-compatible Llama configured for Direct Chat'
      : compatReadiness?.state === 'HELD' ? 'OpenAI-compatible Llama held until configured' : '';
    readiness.textContent = [openrouterStatus, compatStatus, nosanaStatus].filter(Boolean).join(' · ');
  }
  search.addEventListener('input', showModels);
  prompt.addEventListener('input', () => { clearProposal(); controls(); });
  models.addEventListener('change', () => {
    selected = models.value;
    if (live) {
      if (selected) modularSessionStorage?.setItem('aioa-modular-model', selected);
      else modularSessionStorage?.removeItem('aioa-modular-model');
      showCatalogStatus();
    }
    controls();
  });
  refresh.addEventListener('click', loadModels);

  function showActivity(events, data) {
    timeline.replaceChildren(...events.map(({state, tool, detail}) =>
      node('li', [tool, state.replaceAll('_', ' ').toLowerCase(), detail].filter(Boolean).join(' · '))));
    receipt.textContent = data ? JSON.stringify(data, null, 2) : '';
    receipt.hidden = !data;
    activity.hidden = !events.length && !data;
  }
  function appendSources(answer, sources) {
    const list = node('ul');
    for (const value of sources || []) {
      const url = publicLink(value);
      if (!url) continue;
      const item = node('li');
      const link = node('a', value);
      link.href = url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      item.append(link);
      list.append(item);
    }
    if (list.childElementCount) {
      const disclosure = details('Sources');
      disclosure.open = true;
      disclosure.append(list);
      answer.append(disclosure);
    }
  }
  function answerMessage(label, reply) {
    const answer = addMessage(label, reply);
    const body = answer.querySelector('.message-body');
    body.classList.add('chat-markdown');
    renderChatMarkdown(body, reply || '(empty)');
    return answer;
  }
  function renderMission(record) {
    if (!record) return;
    if (missionMessage?.id !== record.id) {
      autonomous.archive();
      const answer = addMessage('Mission', '');
      const body = answer.querySelector('.message-body');
      body.textContent = '';
      body.append(autonomous.panel);
      autonomous.panel.hidden = false;
      missionMessage = {id: record.id};
    }
    autonomous.render(record);
    controls();
  }
  async function checkMission(recover = false) {
    if (!autonomous || missionCheck) return;
    missionCheck = true;
    try {
      let record = await jsonFetch('/api/mod/mission');
      if (!record && recover) {
        const saved = modularSessionStorage?.getItem('aioa-mission-recovery');
        if (saved) {
          const recovery = JSON.parse(saved);
          try {
            record = await post('mission', {action: 'recover', ...recovery.current});
            modularSessionStorage.removeItem('aioa-mission-recovery');
          } catch (error) {
            if (error.message !== 'MOD_MISSION_RECOVERY_DENIED') throw error;
            if (recovery.previous) record = await post('mission', {action: 'recover', ...recovery.previous});
            modularSessionStorage.removeItem('aioa-mission-recovery');
          }
        }
      }
      renderMission(record);
    } catch (error) {
      status.textContent = explain(error.message);
    } finally { missionCheck = false; }
  }

  function explain(code) {
    const upstream = /^(?:PROVIDER|CATALOG)_HTTP_([0-9]{3})$/.exec(code);
    if (upstream) {
      const guidance = {
        400: 'The provider rejected the request. Check the selected model and try a shorter message.',
        401: 'The project key was rejected. Check the configured OpenRouter credential, then refresh models.',
        402: 'Existing credits or the key limit are insufficient. Check the OpenRouter account or select a free model.',
        403: 'The key or provider policy denied this request. Check the account restrictions.',
        404: 'This model or route is unavailable. Refresh models and select an available route.',
        429: 'Rate limited. Wait before sending another message.',
        503: 'No eligible provider is available for this model. Select another model or try later.',
      };
      return 'OpenRouter ' + upstream[1] + ' · ' + (guidance[upstream[1]] || 'The provider could not complete the request.');
    }
    if (code.startsWith('OPENROUTER_')) return 'Check the existing server-side OpenRouter key configuration (' + code + ').';
    const guidance = {
      NOSANA_SYNTHETIC_PROMPT_REQUIRED: 'Enter the exact qualification prompt shown above the composer.',
      NOSANA_LIVE_QUALIFICATION_REQUIRED: 'Nosana qualification requires an owner-bound provider permit.',
      MOD_EXACT_REPOSITORY_PATH_REQUIRED: 'Specify one repository as owner/repo and the exact file path if needed.',
      MOD_GITHUB_READ_SELECTION_REQUIRED: 'Name one GitHub read, or two reads for the same repository and branch.',
      ZENODO_QUERY_SELECTION_REQUIRED: 'What would you like to find out on Zenodo?',
      MOD_EXACT_SOURCE_REQUIRED: 'Specify the exact public HTTPS page to read.',
      DOWNLOAD_SCOPE: 'Request one exact public HTTPS file without unrelated mission, file, profile or tool selections.',
      DOWNLOAD_TYPE: 'The file did not pass the supported type checks. Download withheld.',
      DOWNLOAD_TYPE_EXTENSION: 'The filename extension is not supported. Download withheld.',
      DOWNLOAD_TYPE_FORBIDDEN_SIGNATURE: 'The file contains a disallowed signature. Download withheld.',
      DOWNLOAD_TYPE_ENCODING: 'The text is not valid UTF-8. Download withheld.',
      DOWNLOAD_TYPE_EMPTY: 'The text file is empty. Download withheld.',
      DOWNLOAD_TYPE_CONTROL_CHARACTERS: 'The text contains disallowed control characters. Download withheld.',
      DOWNLOAD_TYPE_CONTENT_SIGNATURE: 'The contents do not match the requested file type. Download withheld.',
      DOWNLOAD_TYPE_STRUCTURE: 'The file has an invalid structured format. Download withheld.',
      DOWNLOAD_TYPE_HEADER_MISMATCH: 'The response media type does not match the verified file type. Download withheld.',
      DOWNLOAD_TYPE_HEADER_INVALID: 'The response media type header is missing or invalid. Download withheld.',
      ZENODO_RECORD_SELECTION_REQUIRED: 'Name one Zenodo record URL to choose the publication.',
      ZENODO_PDF_AMBIGUOUS: 'The record has multiple PDFs. Specify the exact filename.',
      ZENODO_PDF_UNAVAILABLE: 'The selected Zenodo record has no matching public PDF.',
      ZENODO_PDF_TOO_LARGE: 'The selected Zenodo PDF exceeds the existing download limit.',
      ZENODO_PDF_METADATA_MISMATCH: 'The PDF did not match the selected record metadata.',
      MOD_PDF_SCOPE_DENIED: 'Request the source PDF with the file, profile and tool selections cleared.',
      MOD_PDF_DESTINATION_DENIED: 'Request a PDF download in this session.',
      MOD_AGENT_FETCH_SCOPE_DENIED: 'The model requested a different source. PDF withheld.',
      BROWSER_READBACK_DENIED: 'The source receipt could not be verified. PDF withheld.',
      MOD_AGENT_MODEL_ACK_UNKNOWN: 'The model acknowledgement could not be verified. PDF withheld.',
      MOD_PDF_SOURCE_REQUIRED: 'A source read is required to produce the PDF.',
      MOD_PDF_REPORT_INCOMPLETE: 'The source summary did not complete. PDF withheld.',
      MOD_EXACT_DRAFT_PATH_REQUIRED: 'Specify the exact filename in this session’s coding draft.',
      MOD_REPOSITORY_EDIT_HELD: 'Edits to existing repositories are held. This workspace can stage a new session draft.',
      MOD_UNIFIED_EFFECT_HELD: 'This action requires an existing scoped proposal and owner approval.',
      MOD_EXPLICIT_TOOL_CONSENT_REQUIRED: 'Review Skills → Allow scoped tools and choose the exact read for this message.',
      NEEDS_OWNER_CONNECTION: 'Open Settings → Connections to install and enroll the GitHub App.',
      CONNECT_SCOPE_DENIED: 'Use the exact repository, branch and optional file enrolled in this session.',
      CONNECT_EXPIRED: 'This approval expired. Check the enrollment in Settings → Connections and prepare the read again.',
      CONNECT_NO_REPLAY: 'This request was already claimed. Check its receipt before preparing a new read.',
      GITHUB_APP_REPOSITORY_NOT_VISIBLE: 'GitHub App cannot see this repository. Check the selected repositories in the installation. Sprawdź listę repozytoriów instalacji GitHub App.',
      GITHUB_APP_SCOPED_TOKEN_REJECTED: 'GitHub rejected the token scope (422). Sprawdź ID repozytorium i uprawnienia aplikacji. No automatic retry.',
      GITHUB_APP_ACCESS_LOST: 'GitHub rejected access. Check the installation and repository selection on GitHub, then enroll again.',
      GITHUB_INSTALLATION_BINDING: 'Check the protected installation ID, GitHub account and selected repository access.',
      GITHUB_CREDENTIAL_SCOPE_DENIED: 'GitHub did not confirm the requested read-only scope. Check the installation on GitHub.',
      GITHUB_CREDENTIAL_EXPIRED: 'The GitHub credential expired during verification. Prepare a new read in the composer.',
      GITHUB_APP_UPSTREAM_UNAVAILABLE: 'GitHub did not complete the request. Check the connection receipt.',
      MOD_GITHUB_PRIVATE_REPOSITORY_REQUIRED: 'The enrolled repository identity or visibility changed. Verify the repository before enrolling again.',
      MOD_GITHUB_READ_UNVERIFIED: 'GitHub returned data that could not be verified.',
      MOD_MISSION_CONTEXT_UNSUPPORTED: 'Clear the selected profile or session-memory entry before starting this mission.',
      MOD_CODING_SCOPE_CONFLICT: 'Send the coding draft without unrelated file or tool grants.',
      MOD_SKILL_HELD: 'The requested skill is held in this runtime.',
      MOD_MODEL_CONTEXT_LIMIT: 'The selected model’s context limit was reached.',
      WEB_URL_DENIED: 'Use an eligible public HTTPS URL with no credentials, query, or fragment.',
      MOD_MISSION_HELD: 'Missions are held in this runtime.',
      MOD_MODEL_UNAVAILABLE: 'Refresh models and choose an available model.',
      MOD_AGENT_MODEL_UNAVAILABLE: 'Choose a model with OpenRouter tool calling support.',
      MOD_COMPAT_ROUTE_UNCONFIGURED: 'The configured OpenAI-compatible Llama route is unavailable.',
      SPARK_BROWSER_OWNER_SESSION_REQUIRED: 'Owner login requires a separate private Spark Browser profile and explicit handover.',
      MOD_AGENT_TOOL_CALL_UNSUPPORTED: 'The model returned an unsupported tool call. Choose another tool-capable model.',
      DEADLINE_EXCEEDED: 'The agent reached its time limit. The generation outcome may be unknown.',
      MODEL_IDENTITY_MISMATCH: 'The provider returned a different model ID. The reply was withheld.',
      MOD_NO_TEXT_REPLY: 'The model returned no usable text. Choose another model or shorten the prompt.',
      INCOMPLETE_COMPLETION: 'The model did not return a conversational reply.',
      TRANSPORT_TIMEOUT: 'The provider timed out. The generation outcome is unknown.',
      TRANSPORT_ERROR: 'The provider connection failed. Check connectivity before sending again.',
      MOD_DOCUMENT_UPLOAD_LIMIT: 'Choose a nonempty file up to 16 KiB.',
      MOD_DOCUMENT_TEXT_LIMIT: 'Readable text must fit within 8 KiB.',
      MOD_DOCUMENT_NAME_DENIED: 'Use a supported file type and a simple filename without credential labels.',
      MOD_DOCUMENT_DUPLICATE_OR_LIMIT: 'Use a unique filename. A session can hold up to 12 files.',
      MOD_DOCUMENT_ENROLL_FAILED: 'The private workspace could not enroll this file.',
      MOD_DOCUMENT_UNSAFE_TEXT: 'The file is empty or contains binary data or recognizable credentials.',
      MOD_DOCUMENT_UTF8_REQUIRED: 'Save the document as UTF-8.',
      MOD_PDF_PARSER_UNAVAILABLE: 'The local PDF parser is unavailable.',
      MOD_PDF_TEXT_UNAVAILABLE: 'The local parser returned no selectable PDF text.',
      MOD_PDF_INVALID: 'Choose a valid PDF document.',
      MOD_PDF_TIMEOUT: 'The local PDF parser reached its time limit.',
      MOD_MEMORY_DISABLED: 'Session memory is disabled in this runtime.',
      MOD_MEMORY_ENTRY_DENIED: 'Use a short preference without credentials. A session can hold up to 16 entries.',
      MOD_BUSY: 'A turn, mission or coding action is already active. Wait for it to finish or use STOP in its session.',
      QUESTION_SESSION_REQUIRED: 'The private session expired. Reload the page to start a new session.',
    };
    return guidance[code] || code;
  }

  send.textContent = directHome ? 'Wyślij' : 'Send';
  prompt.placeholder = directHome ? 'Napisz wiadomość do AIOA' : muse ? 'Ask AIOA' : 'Write a message';
  prompt.maxLength = 4096;
  composer.querySelector('label[for="prompt-input"]').textContent = directHome ? 'Wiadomość' : 'Message';
  composer.querySelector('.hint').hidden = true;
  composer.querySelector('.composer-actions').append(stop);
  if (internet) {
    const row = node('div');
    row.className = 'direct-internet';
    const label = node('label');
    internet.type = 'checkbox';
    internet.id = 'direct-internet';
    internet.autocomplete = 'off';
    internet.checked = false;
    internet.setAttribute('aria-describedby', 'direct-internet-terms direct-internet-state');
    label.htmlFor = internet.id;
    label.append(internet, node('span', 'Internet w czacie'));
    const terms = node('p', 'Po uruchomieniu usługi zaznaczenie oznacza zgodę na koszt wyszukiwania '
      + 'do 0,0336896 USD za pytanie z konta OpenRouter.');
    terms.id = 'direct-internet-terms';
    const notice = node('p');
    notice.id = 'direct-internet-state';
    notice.setAttribute('role', 'status');
    row.append(label, terms, notice);
    composer.insertBefore(row, composer.querySelector('.composer-actions'));
    internet.addEventListener('change', event => {
      if (!event.isTrusted || internet.disabled) {
        internet.checked = internetRequested;
        return;
      }
      internetRequested = internet.checked;
      send.textContent = internetRequested ? 'Szukaj' : 'Wyślij';
      notice.textContent = internetRequested
        ? 'Internet wstrzymany. Pytanie zostaje w tej karcie. Nie pobrano opłaty.'
        : '';
      controls();
    });
  }
  for (const child of document.body.children) child.hidden = true;
  if (muse) {
    const stylesheet = node('link');
    stylesheet.rel = 'stylesheet';
    stylesheet.href = '/muse.css';
    document.head.append(stylesheet);
    document.body.classList.add('muse-chat');

    const topbar = node('header');
    topbar.className = 'muse-topbar';
    const brand = node('img');
    brand.src = '/white-hole.svg';
    brand.alt = '';
    brand.width = brand.height = 30;
    const consoleLink = node('a', directHome ? 'Pełna konsola' : 'Full console');
    consoleLink.className = 'muse-console-link';
    consoleLink.href = '/console';
    const site = node('a', 'sparkhat.eu');
    site.href = 'https://sparkhat.eu/';
    site.target = '_blank';
    site.rel = 'noopener noreferrer';
    site.className = 'muse-site-badge';
    const signOut = button('Wyloguj');
    signOut.addEventListener('click', async () => {
      signOut.disabled = true;
      try {
        const response = await fetch('/logout', {method: 'POST', referrerPolicy: 'same-origin'});
        if (!response.ok || !response.redirected) throw new Error('OPERATOR_LOGOUT_FAILED');
        modularSessionStorage?.removeItem('aioa-modular-session');
        modularSessionStorage?.removeItem('aioa-mission-recovery');
        location.assign('/login');
      } catch {
        status.textContent = 'Nie udało się potwierdzić wylogowania.';
        signOut.disabled = false;
      }
    });
    topbar.append(brand, node('strong', 'AIOA spArkHAT'), consoleLink, signOut, site);
    document.body.append(topbar);

    const hero = node('header');
    hero.className = 'muse-hero';
    heading.textContent = directHome ? 'Direct Chat' : 'AIOA Chat';
    hero.append(heading);
    if (directHome) {
      panel.classList.add('direct-home');
      const scope = node('div');
      scope.className = 'direct-scope';
      scope.append(node('strong', directReady ? 'Czat gotowy' : 'Czat wstrzymany'),
        node('span', 'Wyszukiwanie i odczyt stron · HELD'));
      const note = node('p', 'W tym czacie model odpowiada bez przeglądania internetu. '
        + 'Wczytanie katalogu łączy się z dostawcą. Wysłanie wiadomości może wiązać się z opłatą.');
      note.id = 'direct-scope-note';
      prompt.setAttribute('aria-describedby', note.id);
      hero.append(scope, note);
      readiness.textContent = directReady ? 'Wczytaj modele i wybierz jeden do rozmowy.'
        : 'Core nie potwierdził dostępności Direct Chat.';
    }
    hero.append(modelControls, readiness);
    panel.append(hero, log, consent, composer, status, activity, settings);
    if (!directHome) panel.append(skills);
    if (workspace) {
      const files = details('Files & memory');
      files.append(workspace.panel);
      panel.append(files);
    }
  } else {
    if (location.pathname === '/console') {
      const back = node('a', 'AIOA Chat');
      back.href = '/';
      panel.append(back);
    }
    panel.append(heading, modelControls, readiness, settings, skills);
    if (workspace) panel.append(workspace.panel);
    panel.append(log, consent, composer, status, activity);
  }
  if (workspace) workspace.show(true);
  if (readReview) consent.before(readReview.panel);
  if (pairReview) consent.before(pairReview.panel);
  document.body.append(panel);
  showModels();
  if (!directHome) {
    if (live) void loadModels();
    else void loadConnections();
  }
  if (autonomous) {
    void checkMission(true);
    setInterval(() => { if (autonomous.isActive()) void checkMission(); }, 750);
  }
  stop.addEventListener('click', async () => {
    if (stopping) return;
    const turn = activeDirectTurn;
    if (turn) {
      // Mark the current turn before awaiting STOP. Its reply can already be in flight.
      turn.stopped = true;
      status.textContent = 'Wysyłam STOP…';
    }
    stopping = true;
    readReview?.stop();
    pairReview?.stop();
    readClarification = null;
    clearDocumentActions();
    controls();
    try {
      const ack = await post('stop', {});
      if (directHome && ack?.state !== 'STOP_REQUESTED') throw new Error('MOD_STOP_UNKNOWN');
      clearProposal();
      status.textContent = directHome ? 'STOP · żądanie przyjęte' : 'STOP requested';
      void loadConnections();
      if (autonomous?.isActive()) await checkMission();
    } catch {
      status.textContent = directHome ? 'STOP · brak potwierdzenia' : 'STOP · outcome unknown';
    } finally {
      if (turn) status.textContent += ' · Bez automatycznego ponowienia';
      stopping = false;
      controls();
    }
  });

  composer.addEventListener('submit', async event => {
    event.preventDefault();
    event.stopImmediatePropagation();
    if (directHome) {
      controls();
      if (!event.isTrusted || internetHeld()) return;
    }
    if (send.disabled || !prompt.value.trim()) return;
    clearProposal();
    const message = prompt.value;
    const model = models.value;
    const nosanaTurn = isNosanaModel(model);
    const id = crypto.randomUUID().replaceAll('-', '');
    let selection;
    try {
      if (!nosanaTurn) {
        selection = workspace?.selection();
      }
    } catch (error) {
      status.textContent = explain(error.message);
      return;
    }
    // The server decides whether either download form has exact scope.
    // Omit only the empty Swarm selection; never discard an actual conflicting selection.
    const action = message.trim().replace(/^(?:(?:please|prosz[eę])[ ,]+)?(?:can you |could you |(?:czy )?mo[zż]esz )?/i, '');
    const publicDownload = /^(?:download|pobierz)\b/i.test(action);
    const artifactRequest = /^(?:analyze|analyse|export|przeanalizuj|wyeksportuj) (?:verified|zweryfikowany) PDF [a-f0-9]{32}[.!?]?$/i.test(action);
    const missionSelection = !nosanaTurn && autonomous && autonomous.selection();
    const emptyMission = missionSelection && !Object.keys(missionSelection.roles).length
      && !missionSelection.coding && !missionSelection.destination;
    const mission = missionSelection && !((publicDownload || artifactRequest) && emptyMission) ? {
      recovery: crypto.randomUUID().replaceAll('-', '') + crypto.randomUUID().replaceAll('-', ''),
      ...missionSelection} : undefined;
    const saved = modularSessionStorage?.getItem('aioa-mission-recovery');
    if (mission) modularSessionStorage?.setItem('aioa-mission-recovery', JSON.stringify({
      current: {id, recovery: mission.recovery}, previous: saved ? JSON.parse(saved).current : null,
    }));
    const restoreRecovery = () => {
      if (!mission || !modularSessionStorage) return;
      if (saved) modularSessionStorage.setItem('aioa-mission-recovery', saved);
      else modularSessionStorage.removeItem('aioa-mission-recovery');
    };
    const turn = directHome ? {id, stopped: false} : null;
    activeDirectTurn = turn;
    function suppressedAfterStop(result) {
      if (!turn?.stopped) return false;
      prompt.value = '';
      // STOP does not prove that the provider cancelled billing. Never render late content.
      const cost = result?.cost_usd;
      showActivity([], {turn_id: turn.id, display: 'SUPPRESSED_AFTER_STOP',
        cost_usd: typeof cost === 'string' && /^\d+(\.\d+)?$/.test(cost) ? cost : 'UNKNOWN',
        automatic_retry: false});
      activity.open = true;
      return true;
    }
    sending = true;
    controls();
    const submitted = addMessage('You', message);
    coding?.setSending(true);
    status.textContent = directHome ? 'Czekam na odpowiedź modelu…' : 'Waiting for response';
    showActivity([]);
    readReview?.start(id);
    pairReview?.begin(id);
    let polling = false;
    const poll = setInterval(async () => {
      if (turn && (turn.stopped || activeDirectTurn !== turn)) return;
      void readReview?.poll();
      if (polling) return;
      polling = true;
      try {
        const task = await jsonFetch('/api/mod/progress');
        if (turn && (turn.stopped || activeDirectTurn !== turn)) return;
        if (sending && task.task_id === id) showActivity(task.events);
        if (sending && task.c5?.turn === id) void pairReview?.watch(id);
      } catch {
        // The reply or mission record remains the source of truth.
      } finally { polling = false; }
    }, 500);
    try {
      const request = {id, prompt: message, model,
        mode: managedCodingModel ? 'CODING' : (directHome || nosanaTurn) ? 'DIRECT_CHAT' : 'AUTO'};
      if (request.mode === 'AUTO' && readClarification) request.read_clarification = readClarification;
      readClarification = null;
      if (request.mode === 'AUTO' && !readOnly) Object.assign(request, {workspace: selection,
        repository_context: publicDownload || artifactRequest ? undefined : commander?.context(),
        mission, hat: profile.value || undefined});
      const result = await post('chat', request);
      if (directHome && (result.state !== 'LIVE' || typeof result.reply !== 'string' || !result.reply.trim()
          || (nosanaTurn ? result.provider !== 'nosana' : result.model !== model)
          || result.mission || result.execution || result.native_auto || result.coding || result.sources?.length
          || result.page_reads?.length || result.tool_receipts?.length || result.observed_results?.length)) {
        throw new Error('DIRECT_CHAT_READBACK_UNAVAILABLE');
      }
      if (suppressedAfterStop(result)) return;
      const measurement = readOnly ? sparkMeasurement(result.c5_measurement) : null;
      if (measurement) pairReview?.stop();
      else void pairReview?.watch(id);
      if (result.state === 'NEEDS_SCOPE') {
        restoreRecovery();
        if (/^[a-f0-9]{32}$/.test(result.read_clarification || '')) readClarification = result.read_clarification;
        const clarification = result.read_plan && typeof result.reply === 'string' && result.reply
          ? result.reply : explain(result.reason);
        status.textContent = clarification;
        if (!result.connect_proposal && !result.github_suggestion && !result.sources?.length) {
          addMessage('AIOA', clarification);
        }
        if (result.connect_proposal) {
          proposal = result.connect_proposal;
          consentText.textContent = [proposal.binding ? 'GitHub App' : 'Public GitHub',
            proposal.label, ...Object.values(proposal.scope),
            proposal.binding && 'Installation ' + proposal.binding.installation_id].filter(Boolean).join(' · ');
          consent.hidden = false;
          status.textContent = 'Review the exact GitHub target and approve the read.';
        } else if (result.github_suggestion) commander?.prefill(result.github_suggestion);
        else if (result.sources?.length) {
          appendSources(addMessage('Zenodo', 'Choose one publication by its exact record URL.'), result.sources);
        }
        return;
      }
      prompt.value = '';
      profile.value = '';
      workspace?.clearSelection();
      if (result.mission) {
        renderMission(result.mission);
        status.textContent = 'Mission accepted';
        void checkMission();
        return;
      }
      restoreRecovery();
      const skill = result.skill || (managedCodingModel ? 'coding_draft' : 'conversation');
      const answer = answerMessage(labels[skill] + ' · ' + (result.model || 'AIOA Core'), result.reply);
      if (result.execution?.attribution === 'https://wiby.me/') {
        const credit = node('a', 'Wiby · ograniczony indeks WWW / limited web index');
        credit.href = 'https://wiby.me/';
        credit.target = '_blank';
        credit.rel = 'noopener noreferrer';
        answer.append(credit);
      }
      appendSources(answer, result.sources);
      if (result.native_auto && result.observed_results?.length) {
        const candidates = details('Wyniki wyszukiwania bez odczytu / Unread search results');
        const list = node('ul');
        const verified = new Set(result.sources || []);
        const unique = new Set();
        for (const candidate of result.observed_results) {
          if (verified.has(candidate.url) || unique.has(candidate.url)) continue;
          unique.add(candidate.url);
          list.append(node('li', candidate.title));
        }
        if (list.childElementCount) {
          candidates.append(list);
          answer.append(candidates);
        }
      }
      workspace?.showResult(answer, result);
      commander?.showResult(result);
      if (result.tool_receipts?.some(receipt => receipt.transport === 'LIVE_GITHUB_PUBLIC_GET')) activity.open = true;
      if (result.coding) {
        answer.append(coding.panel);
        coding.panel.hidden = false;
        coding.render(result.coding);
      }
      showActivity(result.events || [], {model: result.model, state: result.state,
        generation_state: result.generation_state, task_execution_state: result.task_execution_state,
        execution: result.execution, read_plan: result.read_plan, invocations: result.invocations,
        reason: result.reason, automatic_retry: result.automatic_retry,
        requested_output_tokens: result.requested_output_tokens, finish_reason: result.finish_reason,
        generation_sha256: result.generation_sha256, usage: result.usage, generations: result.generations,
        page_reads: result.page_reads, tool_receipts: result.tool_receipts, artifact: result.artifact_receipt,
        report: result.report_receipt, c5_measurement: measurement || undefined});
      if (measurement) {
        activity.open = true;
        status.textContent = 'STOP potwierdzony. Sprzątanie zweryfikowane. Pomiar czeka na niezależny odbiór. '
          + measurement.measurement_sha256;
        return;
      }
      status.textContent = [directHome ? 'Direct Chat' : labels[skill], result.state,
        result.provider === 'nosana' ? 'Nosana' : '',
        result.cost_usd != null ? result.cost_usd + ' USD' :
          (result.state === 'LIVE' || result.native_auto && result.invocations?.length ? 'cost unknown' : ''),
        result.history_omitted ? 'Shortened conversation context' : '',
        result.finish_reason === 'length' ? 'Output truncated at the model limit' : '',
        result.page_reads?.some(page => page.truncated) ? 'Source excerpt reached the read limit' : '',
        result.agent_state !== result.state ? result.agent_state : '']
        .filter(Boolean).join(' · ');
    } catch (error) {
      if (suppressedAfterStop()) return;
      const code = error.message;
      const beforeDispatch = ['MOD_AGENT_MODEL_UNAVAILABLE', 'MOD_MODEL_UNAVAILABLE', 'MOD_COMPAT_ROUTE_UNCONFIGURED', 'MOD_SKILL_HELD',
        'MOD_MISSION_HELD', 'MOD_MISSION_CONTEXT_UNSUPPORTED', 'MOD_GITHUB_SCOPE_DENIED',
        'MOD_COMMANDER_SCOPE_DENIED', 'MOD_HAT_SCOPE_DENIED', 'MOD_BUSY', 'MOD_INVALID_PROMPT', 'WEB_URL_DENIED',
        'INPUT_LIMIT_EXCEEDED', 'MOD_AGENT_OWNER_DENY', 'MOD_EXACT_SOURCE_REQUIRED', 'MOD_PDF_SCOPE_DENIED', 'MOD_PDF_DESTINATION_DENIED',
        'DOWNLOAD_SCOPE', 'DOWNLOAD_RECEIPT_UNAVAILABLE'].includes(code);
      if (beforeDispatch) {
        restoreRecovery();
        submitted.remove();
      } else {
        prompt.value = '';
        profile.value = '';
        workspace?.clearSelection();
      }
      if (directHome) {
        const reason = code === 'DIRECT_CHAT_READBACK_UNAVAILABLE' ? 'Nie udało się potwierdzić odpowiedzi modelu'
          : code === 'MOD_STOPPED' ? 'STOP · wynik wstrzymany' : explain(code);
        status.textContent = reason + (beforeDispatch ? '' : ' · Bez automatycznego ponowienia');
      } else {
        status.textContent = code === 'MOD_STOPPED' ? 'STOP · outcome held' : explain(code)
          + (beforeDispatch ? '' : ' · Automatic retry disabled');
        if (!beforeDispatch) void checkMission();
      }
    } finally {
      clearInterval(poll);
      activeDirectTurn = null;
      readReview?.stop();
      sending = false;
      coding?.setSending(false);
      controls();
      if (proposal) approveRead.focus();
    }
  }, true);
}

async function bootstrap() {
  try {
    const nativeCoding=location.pathname==='/coding';
    const savedModularSession = !nativeCoding && modularSessionStorage?.getItem('aioa-modular-session');
    if (savedModularSession) {
      state.sessionToken = savedModularSession;
      try {
        const view = await jsonFetch('/api/mod/status');
        if (view.modes || view.profile === 'OWNER_PUBLIC_READ_V1' || view.profile === 'OWNER_PUBLIC_SEARCH_V1' || view.profile === 'OWNER_PRIVATE_SEARCH_V1' || view.profile === 'OWNER_SESSION_SEARCH_V2') {
          await mountModularChat();
          return;
        }
      } catch (_error) {
        modularSessionStorage.removeItem('aioa-modular-session');
        state.sessionToken = null;
      }
    }
    const session=await jsonFetch(nativeCoding?'/api/native-operator/session':'/api/session');
    state.sessionToken=nativeCoding?session.csrf_token:session.token;
    if (session.modular_chat === true) {
      modularSessionStorage?.setItem('aioa-modular-session', session.token);
      await mountModularChat();
      return;
    }
    state.codingProfile=session.coding_profile===true;
    state.questionProfile=session.question_profile===true;
    state.privateChatReadiness=state.questionProfile && session.private_chat_readiness===true;
    state.readAgent=session.agent_read_profile===true;
    if (state.questionProfile) {
      for (const selector of ['.assistant-mode-bar', '#switch-model', '#model-picker',
        '#authority-timeline-panel', '#personal-ai-panel', '#competition-evaluation-panel',
        '#cpl-options', '#cpl-load-preset', '#cpl-preset-status', '#cpl-load-fixture', '#cpl-plan']) {
        document.querySelector(selector).hidden = true;
      }
      document.querySelector('.quick-actions').closest('.panel').hidden = true;
      if (!missionControl) for (const tab of document.querySelectorAll('.view-tab')) tab.hidden = tab.dataset.view !== 'assistant';
      elements.modelSelect.disabled = true;
      if (!missionControl) elements.viewTitle.textContent = 'Ask AIOA';
      elements.modelNote.textContent = 'One model is bound to this profile.';
      elements.promptInput.placeholder = 'Ask a question';
      document.querySelector('#assistant-mode-note').textContent =
        'Ask a question, then review and approve the plan. This session can return an answer and its review evidence.';
      if (state.privateChatReadiness) {
        setCPLBusy(false);
        cplElement('start').disabled = true;
        if (missionControl) {
          missionNode('compose-jump').hidden = true;
          missionNode('empty-conversation').textContent = 'Private chat is held. Open Approvals to review readiness.';
        }
      }
      const questionStatus = await refreshStatus();
      if (missionControl && questionStatus.owner_model_control) await loadReviewScenario().catch(() => {
        state.scenario = null;
        renderMissionIntent();
      });
      if (missionControl && state.privateChatReadiness) showMissionPage('approvals', {focus: false});
      if (state.readAgent) {
        if (!missionControl) elements.viewTitle.textContent = 'AIOA Agent';
        if (missionControl) missionNode('cpl-overview').hidden = true;
        document.querySelector('#assistant-submit').textContent = 'Review mission';
        updateMissionProfile();
        cplElement('panel').querySelector('h3').textContent = 'Mission progress and evidence';
        cplElement('inspector').querySelector('summary').textContent = 'Tool activity, observations and result';
        cplElement('draft').previousElementSibling.textContent = 'Actual observations';
        cplElement('conflicts').previousElementSibling.textContent = 'Mission events';
        cplElement('final').previousElementSibling.textContent = 'Answer';
        cplElement('start').textContent = 'Start mission';
        cplElement('cancel').textContent = 'Stop mission';
        cplElement('verify').textContent = 'Verify evidence';
      } else {
        cplElement('transport-note').textContent += ' Tools, workspace changes and publication are disabled in this profile.';
      }
      return;
    }
    if(state.codingProfile) {
      setView('meta');
      for(const section of document.querySelector('#meta-view').children)section.hidden=section.id!=='coding-panel';
      elements.viewTitle.textContent='Bounded Python coding · Core receipts';
      elements.currentModelBadge.textContent='Not certified';
      elements.sessionModel.textContent='No certified coding model connected';
      elements.sessionSummary.textContent='Task states and effects come from Core receipts.';
      elements.modelNote.textContent='Live inference requires a certified backend and separate approval.';
      elements.modelSelect.disabled=true;
      for(const node of document.querySelectorAll('.quick-action, #switch-model, #model-picker button'))node.disabled=true;
      for(const tab of document.querySelectorAll('.view-tab'))tab.hidden=tab.dataset.view!=='meta';
      return;
    }
    const initialStatus = await refreshStatus();
    if (initialStatus.meta_profile) {
      setView('meta');
      if (initialStatus.unified_profile) await refreshAgentStatus();
      await refreshMetaStatus();
      return;
    }
  } catch (error) {
    if(location.pathname==='/coding')closeNativeCoding();
    addMessage('System', `Local session setup failed: ${error}`);
    return;
  }
  if (!missionControl) addMessage(
    "System", "AIOA METAGuardiansSPARK: Assistant, deterministic Evidence Review and Critical Prompt Loop share one AIOA runtime."
  );
  const [statusResult, scenarioResult, timelineResult, evaluationResult, providerResult, cplPresetResult, personalAIResult] = await Promise.allSettled([
    refreshStatus(),
    loadReviewScenario(),
    refreshAuthorityTimeline(),
    refreshCompetitionEvaluation(),
    refreshProviderAvailability(),
    refreshCPLPreset(),
    refreshPersonalAI(),
  ]);
  if (statusResult.status === "rejected") {
    addMessage("System", `Runtime startup failed: ${statusResult.reason}`);
  }
  if (scenarioResult.status === "rejected") {
    elements.reviewRequestStatus.textContent = `Evidence registry failed to load: ${scenarioResult.reason}`;
  }
  if (timelineResult.status === "rejected") {
    elements.authorityTimelineSummary.textContent = `Authority timeline failed to load: ${timelineResult.reason}`;
  }
  if (evaluationResult.status === "rejected") {
    elements.competitionEvaluationSummary.textContent = `Competition evaluation failed to load: ${evaluationResult.reason}`;
  }
  if (providerResult.status === "rejected") {
    elements.competitionProviderEvidence.textContent = `Provider availability failed to load: ${providerResult.reason}`;
  }
  if (cplPresetResult.status === "rejected") {
    cplElement('preset-status').textContent = `Competition CPL preset failed to load: ${cplPresetResult.reason}`;
  }
  if (personalAIResult.status === "rejected") {
    elements.personalAIMessage.textContent = `Personal AI is not prepared or configured: ${personalAIResult.reason}`;
  }
}

function cplElement(id) {
  return document.querySelector(`#cpl-${id}`);
}

const readMissionsPath = '/api/agent/missions';
const activePrivateMissionStates = new Set(['RUNNING', 'PLANNING', 'EXECUTING', 'OBSERVED', 'VERIFYING']);
const testCandidateDigests = ['capsule_sha256', 'patchset_sha256', 'content_sha256'];

function readMissionRequest(path, options = {}) {
  return jsonFetch(path, {...options, signal: AbortSignal.timeout(6000)});
}

function privateMissionProfileAvailable(profile) {
  return profile === state.privatePythonProfile || (profile === 'READ' && state.privatePythonProfile !== 'PYTHON_LIVE');
}

function updateMissionProfile() {
  const profile = elements.missionProfile.value;
  const coding = profile !== 'READ' && privateMissionProfileAvailable(profile);
  elements.promptInput.placeholder = coding ? 'Enter the exact enrolled Python task' : 'Describe a mission for the enrolled workspace';
  document.querySelector('#assistant-mode-note').textContent = coding
    ? 'Review the enrolled task, admitted tools and mission limits before starting.'
    : 'Review the model, admitted READ tools and mission limits before starting.';
  cplElement('panel').querySelector('.legal-boundary').textContent = coding
    ? (profile === 'PYTHON_LIVE'
      ? 'LIVE model decisions require a separate mission grant. Local sandbox evidence is signed in TEST scope.'
      : 'The TEST fixture model selects tools. The enrolled tests run in the local sandbox under Core approval.')
    : 'Core admits each READ. The answer cites observations from the enrolled workspace.';
  cplElement('transport-note').textContent = 'Private operator session. Tools apply to the enrolled workspace.';
}

function nextReadRevision() {
  clearTimeout(state.cplPoll);
  return ++state.readRevision;
}

function clearPrivateCandidate() {
  const preview = document.querySelector('#private-candidate-preview');
  const download = document.querySelector('#private-candidate-download');
  if (state.privateCandidateUrl) URL.revokeObjectURL(state.privateCandidateUrl);
  state.privateCandidateUrl = null;
  download.hidden = true;
  download.removeAttribute('href');
  preview.hidden = true;
  preview.open = false;
  document.querySelector('#private-candidate-content').textContent = '';
  document.querySelector('#private-candidate-sha').textContent = '';
}

function hasSignedTestCandidate(mission) {
  const candidate = mission?.verified_candidate;
  const expectedEvidence = mission?.plan?.profile === 'PYTHON_LIVE' && mission.plan.mode === 'LIVE'
    && mission.plan.artifact_evidence_scope === 'TEST' && mission.verification === 'LIVE_MODEL_SIGNED_TEST_CANDIDATE';
  const testEvidence = mission?.plan?.profile === 'PYTHON_TEST' && mission.plan.mode === 'TEST'
    && mission.verification === 'SIGNED_TEST_CANDIDATE';
  return mission?.status === 'COMPLETED' && (expectedEvidence || testEvidence)
    && candidate?.type === 'SIGNED_TEST_CANDIDATE' && candidate.status === 'REVIEW_REQUIRED'
    && candidate.scope === 'TEST' && candidate.authority === 'NONE'
    && testCandidateDigests.every(key => typeof candidate[key] === 'string' && /^[a-f0-9]{64}$/.test(candidate[key]));
}

function codingObservation(row) {
  const summary = `${row.operation} · ${row.outcome}`;
  if (!['run_python', 'run_tests'].includes(row.operation)) return summary;
  try {
    const steps = JSON.parse(row.data)?.steps;
    if (Array.isArray(steps)) return [summary, ...steps.map(step => `${step.stage} · ${step.status}`)].join('\n');
  } catch { /* The raw tool payload stays in Core. */ }
  return summary;
}

function renderReadMission(mission) {
  const coding = ['PYTHON_TEST', 'PYTHON_LIVE'].includes(mission.plan.profile);
  const candidate = hasSignedTestCandidate(mission);
  const previous = state.readMission;
  if (!candidate || previous?.run_id !== mission.run_id
      || testCandidateDigests.some(key => previous?.verified_candidate?.[key] !== mission.verified_candidate[key])) {
    clearPrivateCandidate();
  }
  state.readMission = mission;
  const active = activePrivateMissionStates.has(mission.status);
  const waiting = mission.status === 'AWAITING_APPROVAL';
  cplElement('state').textContent = mission.status;
  cplElement('mode').textContent = mission.plan.profile === 'PYTHON_TEST' ? 'TEST fixture model' : mission.plan.mode;
  cplElement('run-id').textContent = `${mission.plan.model} · ${mission.turns.length}/${mission.plan.turn_limit} turns · ${mission.receipts.length} observations`;
  cplElement('plan-preview').textContent = [
    mission.plan.goal,
    `Tools: ${mission.plan.tools.join(', ')}`,
    `Maximum: ${mission.plan.generation_limit} requests, USD ${mission.plan.upper_bound_usd}`,
  ].join('\n');
  cplElement('request-status').textContent = mission.error ||
    (waiting ? (state.readApproval ? 'Review the mission and start when ready.'
      : 'Start was attempted or the plan changed. Read Core status or stop the mission.')
      : mission.status === 'VERIFYING' ? 'Running the enrolled TEST sandbox checks.'
        : candidate ? 'TEST sandbox checks verified. Preview the signed candidate for review.' : mission.verification);
  if (mission.outcome === 'UNKNOWN' && mission.status !== 'UNKNOWN') {
    cplElement('request-status').textContent += ' Outcome UNKNOWN.';
  }
  cplElement('draft').textContent = mission.receipts.map(coding ? codingObservation
    : row => `${row.operation}\n${row.data}`).join('\n\n');
  cplElement('conflicts').textContent = mission.events.map(event =>
    `${event.sequence}. ${event.state}${event.action ? ' · ' + event.action : ''}`).join('\n');
  cplElement('final').textContent = mission.answer || 'Result pending';
  cplElement('start').disabled = !waiting || !state.readApproval;
  cplElement('cancel').disabled = !(active || waiting || mission.status === 'UNKNOWN');
  cplElement('verify').textContent = coding ? 'Preview candidate' : 'Verify evidence';
  cplElement('verify').disabled = coding ? !candidate : mission.status !== 'COMPLETED';
  setCPLBusy(active || mission.status === 'UNKNOWN');
  if (mission.status === 'COMPLETED' && (!coding || candidate) && !state.cplDelivered.has(mission.run_id)) {
    const result = coding ? 'Verified TEST sandbox candidate · review required' : mission.verification;
    addMessage(`AIOA spArkHAT · ${mission.plan.mode} · ${result}`, mission.answer);
    state.cplDelivered.add(mission.run_id);
  }
  if (mission.receipts.length || mission.answer) cplElement('inspector').open = true;
  if (missionControl && waiting) {
    missionNode('plan-controls').open = true;
    missionNode('exact-plan').open = true;
  }
  renderMissionRead(mission);
  clearTimeout(state.cplPoll);
  if (active) state.cplPoll = setTimeout(() => pollReadMission(mission.run_id), 500);
}

function showReadMissionUnknown(message) {
  clearPrivateCandidate();
  state.readApproval = null;
  cplElement('state').textContent = 'UNKNOWN';
  cplElement('request-status').textContent = message;
  cplElement('final').textContent = 'Result pending Core readback.';
  cplElement('start').disabled = true;
  cplElement('verify').disabled = true;
  cplElement('cancel').disabled = !state.readMission;
  setCPLBusy(true);
  if (state.readMission) renderMissionRead({...state.readMission, status: 'UNKNOWN'});
}

async function pollReadMission(runId) {
  const revision = nextReadRevision();
  try {
    const mission = await readMissionRequest(`${readMissionsPath}/${runId}`);
    if (revision === state.readRevision && state.readMission?.run_id === runId && mission.run_id === runId) {
      renderReadMission(mission);
    }
  } catch (error) {
    if (revision === state.readRevision) {
      showReadMissionUnknown('Core status is unavailable. Use Refresh status to check again.');
    }
  }
}

async function prepareReadMission(goal) {
  const profile = elements.missionProfile.value;
  if (!privateMissionProfileAvailable(profile)) return;
  const revision = nextReadRevision();
  const requestId = crypto.randomUUID().replaceAll('-', '');
  state.readApproval = null;
  clearPrivateCandidate();
  cplElement('start').disabled = true;
  cplElement('verify').disabled = true;
  setCPLBusy(true);
  try {
    const payload = {goal, request_id: requestId};
    if (profile !== 'READ') payload.profile = profile;
    const {nonce, ...mission} = await readMissionRequest(readMissionsPath, {
      method: 'POST', body: JSON.stringify(payload),
    });
    if (revision !== state.readRevision) return;
    if (elements.promptInput.value !== goal || elements.missionProfile.value !== profile
        || mission.plan.goal !== goal || (mission.plan.profile || 'READ') !== profile) {
      throw new Error('Review the exact enrolled mission before starting.');
    }
    state.readApproval = {goal, profile, body: {review_digest: mission.review_digest, nonce}};
    renderReadMission(mission);
  } catch (error) {
    if (revision === state.readRevision) {
      setCPLBusy(false);
      cplError(error);
    }
  }
}

async function previewPrivateCandidate() {
  const mission = state.readMission;
  if (!hasSignedTestCandidate(mission)) return;
  const revision = state.readRevision;
  clearPrivateCandidate();
  cplElement('verify').disabled = true;
  try {
    const proof = await readMissionRequest(`${readMissionsPath}/${mission.run_id}/artifact`);
    const artifact = proof.artifact;
    const expectedType = mission.plan.profile === 'PYTHON_LIVE' ? 'CODING_LIVE_MODEL_EVIDENCE' : 'CODING_TEST_EVIDENCE';
    if (proof.type !== expectedType || proof.integrity?.ok !== true
        || proof.result?.run_id !== mission.run_id || proof.result.review_digest !== mission.review_digest
        || !hasSignedTestCandidate(proof.result) || artifact?.filename !== 'candidate.patch'
        || artifact.type !== 'SIGNED_TEST_CANDIDATE' || artifact.status !== 'REVIEW_REQUIRED'
        || artifact.scope !== 'TEST' || artifact.authority !== 'NONE' || typeof artifact.content !== 'string'
        || !testCandidateDigests.every(key => artifact[key] === mission.verified_candidate[key]
          && artifact[key] === proof.result.verified_candidate[key])) {
      throw new Error('CANDIDATE_EVIDENCE_UNAVAILABLE');
    }
    const bytes = new TextEncoder().encode(artifact.content);
    if (!bytes.length || bytes.length > 262144) throw new Error('CANDIDATE_SIZE_INVALID');
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    const digest = Array.from(hash, byte => byte.toString(16).padStart(2, '0')).join('');
    if (revision !== state.readRevision || state.readMission !== mission) return;
    if (digest !== artifact.content_sha256) throw new Error('CANDIDATE_CHANGED');
    const preview = document.querySelector('#private-candidate-preview');
    const download = document.querySelector('#private-candidate-download');
    state.privateCandidateUrl = URL.createObjectURL(new Blob([bytes], {type: 'text/plain;charset=utf-8'}));
    document.querySelector('#private-candidate-sha').textContent = `SHA‑256 ${digest}`;
    document.querySelector('#private-candidate-content').textContent = artifact.content;
    preview.hidden = false;
    preview.open = true;
    download.href = state.privateCandidateUrl;
    download.hidden = false;
    cplElement('request-status').textContent = 'Signed TEST candidate verified for review.';
  } catch {
    if (revision === state.readRevision) {
      cplElement('request-status').textContent = 'The candidate could not be verified. Check Core status.';
    }
  } finally {
    if (revision === state.readRevision) cplElement('verify').disabled = false;
  }
}

function updateDirectChatControls() {
  const plain = directChatSelected();
  const live = missionNode('direct-scope').value === 'LIVE';
  missionNode('direct-controls').hidden = false;
  missionNode('direct-scope').hidden = missionNode('direct-scope-label').hidden = !plain;
  missionNode('memory').checked = !plain || state.directMemoryHat;
  missionNode('memory').disabled = !plain;
  missionNode('tools-option').hidden = plain;
  cplElement('panel').hidden = plain && mission.page !== 'critical';
  document.querySelector('#assistant-submit').textContent = plain ? 'Wyślij / Send' : 'Review mission';
  document.querySelector('#assistant-mode-note').textContent = plain
    ? live ? 'LIVE is held pending protected owner approval, dispatch and billing qualification.'
      : mission.status?.direct_chat?.protected_proposal ? 'Select LIVE to submit a protected proposal.'
        : 'TEST uses a local fixture. Select LIVE to preview the held route.'
    : 'Review the exact CPL plan before authorizing its five calls.';
  document.querySelector('[for="prompt-input"]').textContent = plain ? 'Message' : 'Continue in the same mission';
  elements.promptInput.placeholder = plain ? 'Write a message' : 'Ask a question for CPL review';
  elements.composer.querySelector('.hint').textContent = plain ? 'Enter sends. Shift+Enter adds a newline.'
    : 'Enter previews. Shift+Enter adds a newline.';
  missionNode('empty-conversation').textContent = plain ? 'Write a message to start the conversation.'
    : 'Ask a question to prepare a plan for review.';
}

function setAssistantMode(mode) {
  if (!['cpl', 'plain'].includes(mode)) mode = 'cpl';
  if (state.cplRunning && mode !== 'cpl') {
    document.querySelector('#assistant-mode').value = 'cpl';
    cplElement('request-status').textContent = 'Cancel or finish the active CPL run before selecting Plain Chat.';
    return;
  }
  invalidateCPLPlan();
  document.querySelector('#assistant-mode').value = mode;
  cplElement('panel').hidden = !missionControl && mode !== 'cpl';
  elements.chatLog.hidden = false;
  elements.composer.hidden = false;
  if (mission.status?.direct_chat) {
    missionNode('submit-status').hidden = true;
    updateDirectChatControls();
    syncMissionModels();
    renderOpenRouterCatalog();
    return;
  }
  document.querySelector('#assistant-submit').textContent = mode === 'cpl'
    ? (missionControl ? 'Review mission' : 'Preview CPL plan') : 'Send · Plain Chat';
  document.querySelector('#assistant-mode-note').textContent = mode === 'cpl'
    ? 'CPL DEFAULT · Sending only previews a plan. Exactly five bounded requests require one-use approval. No automatic chat fallback.'
    : 'PLAIN CHAT BYPASS · Responses are NOT CPL reviewed. The existing Core routing, provider and action-approval policies still apply.';
  // No legacy preference can silently opt a fresh page into the old chat path.
  if (missionControl) renderMissionIntent();
}

function applyCPLStatus(status) {
  state.cplStatus = status;
  cplElement('mode').textContent = status.mode === 'TEST' ? 'TEST · local HTTP fixture' : 'LIVE · awaiting configuration and budget';
  cplElement('transport-note').textContent = status.mode === 'TEST'
    ? 'Synthetic responses travel through the real strict HTTP adapter on loopback. No cloud models or model API charges. Ordinary cloud chat is disabled in this explicit test session.'
    : `Live execution requires an enabled strict provider, an explicit cost policy, a run budget and approval of one immutable plan. Session budget: ${status.session_budget_usd || '0'} USD. No automatic fixture fallback.`;
  cplElement('load-fixture').disabled = status.mode !== 'TEST';
  cplElement('load-fixture').hidden = state.questionProfile || status.mode !== 'TEST';
  if (status.enabled === false) {
    cplElement('transport-note').textContent = "Use Prepare Maintenance Demo in the Operator Console. This launcher exposes the bounded Personal AI scenario.";
    cplElement('load-fixture').disabled = true;
  }
  if (!state.cplRunId && status.run_ids && status.run_ids.length) {
    state.cplRunId = status.run_ids[status.run_ids.length - 1];
    jsonFetch(`/api/cpl/runs/${state.cplRunId}`).then(renderCPL).catch(cplError);
  }
}

function renderCPLPreset(preset) {
  state.cplPreset = preset;
  if (preset.enabled === false) {
    cplElement('preset-status').textContent = "Use Prepare Maintenance Demo in the Operator Console · separate synthetic CPL demonstration · ADVISORY_ONLY.";
    return;
  }
  const mapping = [
    `primary ${preset.primary_model}`,
    ...(preset.observer_models || []).map((model, index) => `${preset.roles?.[index] || `observer-${index + 1}`} ${model}`),
  ].join(' · ');
  if (preset.scope === 'TEST') {
    cplElement('preset-status').textContent = `PREPARED · TEST fixture only · ${mapping}. Loading this preset does not call OpenRouter.`;
  } else if (preset.live_preconditions_ready) {
    cplElement('preset-status').textContent = `PREPARED · LIVE preconditions present · ${mapping}. Planning and one-use approval are still required before any provider call.`;
  } else {
    cplElement('preset-status').textContent = `PREPARED · LIVE NOT READY (${(preset.blocking_reasons || []).join(', ') || 'UNKNOWN'}) · ${mapping}. Loading only edits local form fields.`;
  }
}

async function refreshCPLPreset() {
  renderCPLPreset(await jsonFetch('/api/cpl/preset'));
}

function cplError(error) {
  cplElement('request-status').textContent = `CPL request or readback unavailable: ${error}`;
  cplElement('start').disabled = true;
}

function showOwnerModelHold(error) {
  if (!mission.status?.owner_model_control) return false;
  const reasons = {
    OWNER_MODEL_SELECTION_REQUIRED: 'Choose a main model before preparing the plan.',
    OWNER_MODEL_SELECTION_INVALID: 'Review the model selections for all four roles.',
    OWNER_MODEL_CATALOG_REFRESH_REQUIRED: 'Prepare a new plan with the current catalog.',
    OWNER_MODEL_EXACT_ID_REQUIRED: 'Choose an exact model ID from the current catalog.',
    OWNER_MODEL_COST_HELD: 'At least one selected model has rates or fees outside the TEST policy.',
    OWNER_PAID_ROUTE_HELD: 'The exact paid route could not be verified. Refresh the catalog.',
    OWNER_PAID_QUOTE_OR_LIMITS_HELD: 'The paid quote has expired or the route cannot meet the CPL limits.',
    OWNER_KNOWLEDGE_PROFILE_INVALID: 'Choose a knowledge profile enrolled for this TEST session.',
    OWNER_KNOWLEDGE_BINDING_CHANGED: 'The dated reference set changed. Review a new plan.',
    OWNER_MODEL_UPSTREAM_NOT_ENROLLED: 'At least one selected model has no enrolled TEST route.',
    OWNER_MODEL_LIMITS_HELD: 'At least one selected model does not meet the CPL input or output requirements.',
    OWNER_MODEL_PLAN_SUPERSEDED: 'Prepare a new plan before authorizing a TEST run.',
    OWNER_MODEL_PLAN_BINDING_CHANGED: 'The exact model binding changed. Prepare a new plan.',
  };
  if (!Object.hasOwn(reasons, error.message)) return false;
  invalidateCPLPlan(reasons[error.message]);
  cplElement('state').textContent = 'HELD';
  missionNode('environment-run').textContent = 'Model selection HELD';
  return true;
}

function invalidateCPLPlan(message) {
  state.cplRevision += 1;
  state.cplPlan = null;
  cplElement('start').disabled = true;
  if (mission.status?.owner_model_control) missionNode('paid-plan').hidden = true;
  if (message) cplElement('request-status').textContent = message;
}

function setCPLBusy(running) {
  state.cplRunning = running || Boolean(state.directTurn);
  const unavailable = state.cplRunning || state.privateChatReadiness;
  elements.promptInput.disabled = unavailable;
  elements.missionProfile.disabled = unavailable;
  document.querySelector('#assistant-submit').disabled = unavailable;
  for (const element of cplElement('plan-form').querySelectorAll('input,textarea,button')) element.disabled = unavailable;
  cplElement('load-preset').disabled = unavailable;
  if (mission.status?.direct_chat) {
    document.querySelector('#assistant-mode').disabled = unavailable;
    missionNode('direct-scope').disabled = unavailable;
  }
  if (state.cplStatus && state.cplStatus.mode !== 'TEST') cplElement('load-fixture').disabled = true;
  syncMissionModels();
  if (mission.status?.owner_model_control) renderOpenRouterCatalog();
}

function cplInputs() {
  if (mission.status?.owner_model_control) {
    const [primary, ...critics] = mission.catalog.proposals;
    return {prompt: elements.promptInput.value, knowledge_profile: missionNode('knowledge').value, model_selection: {
      primary, critics: [0, 1, 2].map(index => critics[index] || null),
      catalog_retrieved_at: mission.catalog.snapshot.retrieved_at,
    }};
  }
  if (state.questionProfile) return {prompt: elements.promptInput.value};
  const evidence = cplElement('evidence').value;
  const dated = missionControl && missionNode('knowledge').value === 'german-law' ? missionKnowledgeContext() : '';
  const payload = {prompt: elements.promptInput.value, evidence: [evidence, dated].filter(Boolean).join('\n\n'),
    run_budget_usd: cplElement('budget').value};
  const models = cplElement('models').value.split('\n').map(value => value.trim()).filter(Boolean);
  if (models.length) payload.models = models;
  if (cplElement('limits').value.trim()) payload.limits = JSON.parse(cplElement('limits').value);
  return payload;
}

function inputSignature() {
  // Includes raw fields and model selector, so even programmatic edits cannot
  // authorize a stale preview. The server separately verifies hash + nonce.
  return JSON.stringify([elements.promptInput.value, cplElement('evidence').value,
    cplElement('models').value, cplElement('limits').value, cplElement('budget').value,
    elements.modelSelect.value, document.querySelector('#assistant-mode').value,
    mission.status?.owner_model_control ? [mission.catalog.proposals, mission.catalog.snapshot?.retrieved_at] : null,
    missionControl ? [missionNode('knowledge').value, missionNode('memory').checked, requestedMissionTools(),
      directChatSelected() ? missionNode('direct-scope').value : null,
      missionNode('knowledge').value === 'german-law' ? missionKnowledgeContext() : ''] : null]);
}

const directChatReasons = {
  DIRECT_CHAT_HOST_AUTHORITY_REQUIRED: 'LIVE is held. Core needs protected owner approval, an acknowledged dispatch fence and verified billing.',
  DIRECT_CHAT_ROUTE_HELD: 'The selected model has no qualified route in this profile.',
  DIRECT_CHAT_CATALOG_HELD: 'The catalog or its tariff changed or expired. Refresh the metadata and prepare a new message.',
  DIRECT_CHAT_LIMITS_HELD: 'The selected route cannot meet the message limits.',
  DIRECT_CHAT_PLAN_CHANGED: 'The model, quote or conversation context changed. Send again to prepare a new turn.',
  OWNER_MODEL_EXACT_ID_REQUIRED: 'Choose an exact model ID from the catalog.',
  OWNER_MODEL_PLAN_SUPERSEDED: 'A new proposal replaced this turn.',
  INVALID_QUESTION: 'Enter a message of at most 4,096 UTF-8 bytes.',
  INPUT_LIMIT_EXCEEDED: 'The message and its context exceed the input limit.',
  SECRET_SHAPED_INPUT_REJECTED: 'Remove credential-like text before sending.',
  CPL_WORKER_BUSY: 'Wait for the current Core run to finish.',
  PLAN_EXPIRED: 'This turn expired before it could start.',
  QUESTION_STOPPED: 'Core is stopped.',
};

function directChatStatus(message) {
  const status = missionNode('submit-status');
  status.textContent = message;
  status.hidden = !message;
}

function releaseDirectChat(turn) {
  if (state.directTurn !== turn) return;
  clearTimeout(turn.poll);
  state.directTurn = null;
  setCPLBusy(false);
  renderMissionEvidence();
}

function renderDirectChat(turn, result) {
  if (state.directTurn !== turn) return;
  const live = turn.scope === 'LIVE';
  if (result.run_id !== turn.runId || result.plan_hash !== turn.planHash
      || result.plan?.scope !== (live ? 'LIVE' : 'TEST') || result.plan.contract_version !== 'direct-chat-v1'
      || !(live ? ['LIVE_PENDING', 'LIVE_HTTP'].includes(result.transport) : result.transport === 'LOCAL_HTTP_FIXTURE')) {
    throw new Error('DIRECT_CHAT_READBACK_UNAVAILABLE');
  }
  clearTimeout(turn.poll);
  if (result.execution_status === 'COMPLETED') {
    const receipt = result.provider_results?.[0];
    const qualified = live
      ? result.transport === 'LIVE_HTTP' && receipt?.transport_scope === 'LIVE' && receipt.billing === 'VERIFIED'
        && receipt.reported_model === turn.model && receipt.identity_status === 'EXACT_MATCH'
        && receipt.upstream === 'alibaba' && /^gen-[0-9A-Za-z-]{1,112}$/.test(receipt.request_id || '')
        && /^[a-f0-9]{64}$/.test(receipt.settlement_sha256 || '')
      : receipt?.transport_scope === 'TEST' && receipt.fixture_request_id && receipt.reported_model == null;
    if (result.generation_requests !== 1 || typeof result.final_answer !== 'string' || !result.final_answer
        || result.provider_results?.length !== 1 || !qualified || receipt.requested_model !== turn.model) {
      throw new Error('DIRECT_CHAT_READBACK_UNAVAILABLE');
    }
    addMessage('You', turn.prompt);
    addMessage(live ? 'AIOA spArkHAT · Plain Chat · LIVE · verified settlement'
      : 'AIOA spArkHAT · Plain Chat · local TEST fixture', result.final_answer);
    if (elements.promptInput.value === turn.prompt) elements.promptInput.value = '';
    directChatStatus('');
    releaseDirectChat(turn);
  } else if (['FAILED', 'CANCELLED', 'INTERRUPTED'].includes(result.execution_status)) {
    directChatStatus(directChatReasons[result.error] || `${live ? 'LIVE' : 'TEST'} ${result.execution_status.toLowerCase()}. Your message is still in the composer.`);
    releaseDirectChat(turn);
  } else if (live && result.execution_status === 'PLANNED' && Date.parse(result.plan.expires_utc) <= Date.now()) {
    directChatStatus('The protected proposal expired. Your message is still in the composer.');
    releaseDirectChat(turn);
  } else if (!turn.stopping) {
    directChatStatus(live ? (result.execution_status === 'PLANNED' ? 'HELD · Protected owner review required.'
      : 'Waiting for the original LIVE turn and its settlement…') : 'Waiting for the local TEST fixture…');
    if (live || result.execution_status !== 'PLANNED') turn.poll = setTimeout(() => pollDirectChat(turn), live ? 650 : 180);
  }
}

async function pollDirectChat(turn) {
  if (state.directTurn !== turn) return;
  try {
    renderDirectChat(turn, await jsonFetch(`/api/cpl/runs/${turn.runId}`, {signal: AbortSignal.timeout(6000)}));
  } catch {
    if (state.directTurn === turn) directChatStatus(`${turn.scope === 'LIVE' ? 'LIVE' : 'TEST'} outcome is unknown. Use Refresh status to read the original turn.`);
  }
}

async function stopDirectChat(turn) {
  if (turn.stopping || state.directTurn !== turn) return;
  turn.stopping = true;
  clearTimeout(turn.poll);
  directChatStatus('STOP requested. Waiting for Core.');
  renderMissionEvidence();
  try {
    renderDirectChat(turn, await jsonFetch('/api/cpl/cancel', {
      method: 'POST', body: JSON.stringify({run_id: turn.runId}), signal: AbortSignal.timeout(6000),
    }));
  } catch {
    directChatStatus('STOP acknowledgment is unavailable. Checking the original turn.');
  } finally {
    if (state.directTurn === turn) {
      turn.stopping = false;
      renderMissionEvidence();
      await pollDirectChat(turn);
    }
  }
}

async function sendDirectChat(prompt) {
  const scope = missionNode('direct-scope').value;
  const model = mission.catalog.proposals[0];
  const signature = inputSignature();
  const revision = state.cplRevision;
  setCPLBusy(true);
  directChatStatus(scope === 'TEST' ? 'Preparing a local TEST reply…' : 'Checking the proposed LIVE route…');
  try {
    const preview = await jsonFetch('/api/chat', {
      method: 'POST', signal: AbortSignal.timeout(6000),
      body: JSON.stringify({
        mode: 'plain', execution_scope: scope, prompt, knowledge_profile: missionNode('knowledge').value,
        memory_hat: missionNode('memory').checked,
        model_selection: {primary: model, catalog_retrieved_at: mission.catalog.snapshot?.retrieved_at ?? null},
      }),
    });
    if (signature !== inputSignature() || revision !== state.cplRevision) {
      directChatStatus('Message or context changed. Send again to prepare a new turn.');
      return;
    }
    const view = preview.direct_chat;
    if (scope === 'LIVE') {
      if (mission.status?.direct_chat?.protected_proposal && preview.status === 'HELD'
          && view?.execution_status === 'PLANNED' && view.plan?.scope === 'LIVE'
          && view.plan.contract_version === 'direct-chat-v1' && view.plan.models?.length === 1
          && view.plan.models[0] === model && view.plan.prompt === prompt && view.plan.expected_generation_requests === 1
          && /^cpl-[a-f0-9]{32}$/.test(view.run_id) && /^[a-f0-9]{64}$/.test(view.plan_hash || '') && !view.nonce) {
        const turn = {runId: view.run_id, planHash: view.plan_hash, model, prompt, scope, poll: null, stopping: false};
        state.directTurn = turn;
        renderMissionEvidence();
        renderDirectChat(turn, view);
        return;
      }
      const estimate = preview.status === 'HELD' && view?.plan?.scope === 'LIVE'
        ? view.plan.cost?.published_rate_estimate_usd : null;
      directChatStatus(directChatReasons.DIRECT_CHAT_HOST_AUTHORITY_REQUIRED
        + (estimate ? ` Indicative published-rate estimate USD ${estimate}.` : ''));
      return;
    }
    if (preview.mode !== 'plain' || preview.status !== 'PLANNED' || view?.plan?.scope !== 'TEST'
        || view.plan.contract_version !== 'direct-chat-v1' || view.plan.models?.length !== 1
        || view.plan.models[0] !== model || view.plan.prompt !== prompt
        || view.plan.expected_generation_requests !== 1 || view.execution_status !== 'PLANNED'
        || !/^cpl-[a-f0-9]{32}$/.test(view.run_id) || !view.plan_hash || !view.nonce) {
      throw new Error('DIRECT_CHAT_READBACK_UNAVAILABLE');
    }
    const turn = {runId: view.run_id, planHash: view.plan_hash, model, prompt, poll: null, stopping: false};
    state.directTurn = turn;
    renderMissionEvidence();
    try {
      const started = await jsonFetch('/api/cpl/start', {
        method: 'POST', signal: AbortSignal.timeout(6000),
        body: JSON.stringify({run_id: turn.runId, plan_hash: turn.planHash, nonce: view.nonce}),
      });
      renderDirectChat(turn, started);
    } catch (error) {
      if (state.directTurn !== turn || turn.stopping) return;
      if (error.status >= 400 && error.status < 500 && error.message !== 'AUTHORIZATION_ALREADY_CONSUMED') {
        releaseDirectChat(turn);
        throw error;
      }
      await pollDirectChat(turn);
    }
  } catch (error) {
    directChatStatus(`HELD · ${directChatReasons[error.message] || 'Core could not prepare this turn. Your message is still in the composer.'}`);
  } finally {
    if (!state.directTurn) setCPLBusy(false);
  }
}

async function previewCPL() {
  if (missionControl && document.querySelector('#assistant-mode').value !== 'cpl') {
    missionNode('plan-controls').open = true;
    cplElement('request-status').textContent = 'Select Critical Prompt Loop to prepare this plan.';
    return;
  }
  if (!requireMissionComposition()) return;
  if (state.cplRunning || state.modelSwitchPending) {
    cplError('Wait for the active run or model selection to finish.');
    return;
  }
  invalidateCPLPlan('Preparing a bounded plan; no generation has been authorized.');
  if (missionControl) missionNode('plan-controls').open = true;
  ++state.cplReadRevision;
  clearTimeout(state.cplPoll);
  const revision = state.cplRevision;
  const signature = inputSignature();
  try {
    const result = await jsonFetch('/api/chat', {method: 'POST',
      body: JSON.stringify({mode: 'cpl', ...cplInputs()})});
    if (revision !== state.cplRevision || signature !== inputSignature()) return;
    if (result.mode !== 'cpl' || result.cpl.execution_status !== 'PLANNED' || result.transcript !== null) {
      throw new Error('Invalid plan response; no generation authorized.');
    }
    const planned = result.cpl;
    state.cplPlan = {authorization: {run_id: planned.run_id, plan_hash: planned.plan_hash, nonce: planned.nonce}, signature};
    renderCPL(planned);
    if (missionControl) {
      missionNode('exact-plan').open = true;
      if (mission.page === 'assistant' || mission.page === 'critical') missionFocus(cplElement('panel').querySelector('h3'));
    }
    cplElement('start').textContent = planned.plan.scope === 'TEST' ? 'Authorize TEST plan and run fixture' : 'Approve displayed budget and run LIVE plan';
    if (state.questionProfile && planned.plan.scope === 'LIVE') {
      cplElement('start').textContent = `Approve run (up to USD ${planned.plan.cost.upper_bound_usd})`;
    }
    cplElement('start').disabled = false;
  } catch (error) {
    if (revision === state.cplRevision && !showOwnerModelHold(error)) cplError(error);
  }
}

function pollCPL(runId) {
  const revision = state.cplReadRevision;
  return jsonFetch(`/api/cpl/runs/${runId}`).then(result => {
    if (state.cplRunId === runId && revision === state.cplReadRevision) renderCPL(result);
  }).catch(error => {
    if (state.cplRunId === runId && revision === state.cplReadRevision) cplError(error);
  });
}

function renderCPL(result) {
  state.cplRunId = result.run_id;
  if (result.approval && !state.cplAsked.has(result.run_id)) {
    addMessage('You', result.plan.prompt);
    state.cplAsked.add(result.run_id);
  }
  const terminal = ['COMPLETED', 'FAILED', 'CANCELLED', 'INTERRUPTED'].includes(result.execution_status);
  cplElement('state').textContent = result.execution_status;
  cplElement('run-id').textContent = `${result.run_id} · requests ${result.generation_requests}/5 · ${result.authority}`;
  cplElement('draft').textContent = result.draft || 'Not available';
  cplElement('final').textContent = result.execution_status === 'COMPLETED' ? result.final_answer : 'Not delivered';
  if (result.execution_status === 'COMPLETED' && !state.cplDelivered.has(result.run_id)) {
    const product = state.questionProfile ? 'AIOA spArkHAT' : 'AIOA METAGuardiansSPARK';
    const finalNode = addMessage(`${product} · ${result.plan.scope === 'TEST' ? 'TEST fixture · ' : ''}CPL final · advisory / human review required`, result.final_answer);
    finalNode.dataset.cplRunId = result.run_id;
    state.cplDelivered.add(result.run_id);
  }
  cplElement('conflicts').textContent = JSON.stringify({conflicts: result.conflicts,
    uncertainty: (result.reviews || []).flatMap(review => review.uncertainty || [])}, null, 2);
  cplElement('reviews').replaceChildren();
  const roles = result.plan.roles;
  roles.forEach((role, index) => {
    const card = document.createElement('section');
    card.className = 'cpl-stage';
    const title = document.createElement('h4');
    title.textContent = `${index + 1}. ${role}`;
    const body = document.createElement('pre');
    body.className = 'cpl-data';
    body.textContent = result.reviews[index] ? JSON.stringify(result.reviews[index], null, 2) : 'Not completed';
    card.append(title, body);
    cplElement('reviews').appendChild(card);
  });
  cplElement('trace').textContent = JSON.stringify({manifest: result.evidence_chain,
    snapshot_hash: result.snapshot_hash, providers: result.provider_results,
    approval: result.approval, live_provider_status: result.live_provider_status}, null, 2);
  cplElement('plan-preview').textContent = JSON.stringify({plan_hash: result.plan_hash, plan: result.plan}, null, 2);
  cplElement('cancel').disabled = terminal;
  cplElement('verify').disabled = !terminal;
  const running = !terminal && result.execution_status !== 'PLANNED';
  setCPLBusy(running);
  if (result.error) cplError(result.error);
  else cplElement('request-status').textContent = result.execution_status === 'COMPLETED'
    ? 'Run complete. Review the draft, three reports and final revision. Completion is not proof of truth.'
    : (running ? 'Bounded worker is running. Status and cancel remain responsive.' : 'Inspect the exact plan before starting.');
  clearTimeout(state.cplPoll);
  if (running) {
    state.cplPoll = setTimeout(() => pollCPL(result.run_id), 180);
  }
  renderMissionCPL(result);
}

document.querySelector('#assistant-mode').addEventListener('change', event => setAssistantMode(event.target.value));
missionNode('direct-scope').addEventListener('change', () => {
  changedCPLInput();
  directChatStatus('');
  updateDirectChatControls();
});
const changedCPLInput = () => {
  if (state.readAgent) {
    state.readApproval = null;
    cplElement('start').disabled = true;
    return;
  }
  invalidateCPLPlan('Input changed. Preview a new immutable plan; the previous approval cannot authorize these changes.');
};
cplElement('plan-form').addEventListener('input', changedCPLInput);
elements.promptInput.addEventListener('input', changedCPLInput);
elements.modelSelect.addEventListener('change', changedCPLInput);
elements.missionProfile.addEventListener('change', () => {
  if (!state.privatePythonProfile || state.cplRunning) return;
  changedCPLInput();
  updateMissionProfile();
});
cplElement('load-preset').addEventListener('click', () => {
  if (!state.cplPreset || state.cplRunning) return;
  invalidateCPLPlan();
  cplElement('models').value = state.cplPreset.models.join('\n');
  cplElement('budget').value = state.cplPreset.scope === 'LIVE'
    ? state.cplPreset.run_budget_usd_suggestion : '0';
  cplElement('limits').value = '';
  cplElement('options').open = true;
  syncMissionModels();
  invalidateCPLPlan('Competition OpenRouter preset loaded locally. No provider call occurred; preview a new immutable plan before any authorization.');
});

cplElement('load-fixture').addEventListener('click', async () => {
  invalidateCPLPlan();
  const revision = state.cplRevision;
  try {
    const fixture = await jsonFetch('/api/cpl/fixture');
    if (revision !== state.cplRevision) return;
    elements.promptInput.value = fixture.prompt;
    cplElement('evidence').value = fixture.evidence;
    cplElement('models').value = Array(4).fill(fixture.model).join('\n');
    cplElement('budget').value = '0';
    cplElement('limits').value = '';
    syncMissionModels();
    invalidateCPLPlan();
    cplElement('request-status').textContent = 'Synthetic dated example loaded. Preview the plan, then explicitly start the fixture.';
  } catch (error) { cplError(error); }
});
cplElement('plan-form').addEventListener('submit', async event => {
  event.preventDefault();
  await previewCPL();
});
cplElement('start').addEventListener('click', async () => {
  if (state.privateChatReadiness) return;
  if (!requireMissionComposition()) return;
  if (state.readAgent) {
    if (!state.readApproval || state.readApproval.goal !== elements.promptInput.value
        || state.readApproval.profile !== elements.missionProfile.value
        || !privateMissionProfileAvailable(state.readApproval.profile)) return;
    const id = state.readMission.run_id;
    const body = state.readApproval.body;
    const revision = nextReadRevision();
    state.readApproval = null;
    cplElement('start').disabled = true;
    setCPLBusy(true);
    try {
      const mission = await readMissionRequest(`${readMissionsPath}/${id}/start`, {
        method: 'POST', body: JSON.stringify(body),
      });
      if (revision !== state.readRevision) return;
      if (mission.run_id !== id) throw new Error('MISSION_STATUS_UNAVAILABLE');
      renderReadMission(mission);
    } catch {
      if (revision === state.readRevision) {
        showReadMissionUnknown('Start acknowledgment is unavailable. Checking Core status.');
        await pollReadMission(id);
      }
    }
    return;
  }
  if (!state.cplPlan) return;
  if (state.cplPlan.signature !== inputSignature() || state.modelSwitchPending) {
    changedCPLInput();
    return;
  }
  const authorization = state.cplPlan.authorization;
  const readRevision = ++state.cplReadRevision;
  invalidateCPLPlan();
  setCPLBusy(true);
  try {
    const result = await jsonFetch('/api/cpl/start', {method: 'POST', body: JSON.stringify(authorization)});
    if (readRevision === state.cplReadRevision) renderCPL(result);
  } catch (error) {
    if (readRevision !== state.cplReadRevision) return;
    if (showOwnerModelHold(error)) {
      setCPLBusy(false);
      return;
    }
    cplError(error);
    // A lost HTTP response is not proof that the server did not start. Read
    // status; never retry start or unlock into a silent Plain Chat bypass.
    pollCPL(authorization.run_id);
  }
});
cplElement('cancel').addEventListener('click', async () => {
  clearTimeout(state.cplPoll);
  if (state.readAgent) {
    if (!state.readMission || cplElement('cancel').disabled) return;
    const {run_id} = state.readMission;
    const revision = nextReadRevision();
    state.readApproval = null;
    cplElement('start').disabled = true;
    cplElement('cancel').disabled = true;
    setCPLBusy(true);
    renderMissionEvidence();
    try {
      const mission = await readMissionRequest(`${readMissionsPath}/${run_id}/stop`, {method: 'POST', body: '{}'});
      if (revision !== state.readRevision) return;
      if (mission.run_id !== run_id) throw new Error('MISSION_STATUS_UNAVAILABLE');
      renderReadMission(mission);
    } catch {
      if (revision === state.readRevision) {
        showReadMissionUnknown('STOP acknowledgment is unavailable. Checking Core status.');
        await pollReadMission(run_id);
      }
    }
    return;
  }
  const runId = state.cplRunId;
  if (!runId || state.cplStopPending || cplElement('cancel').disabled) return;
  ++state.cplReadRevision;
  state.cplStopPending = true;
  invalidateCPLPlan('STOP requested. Waiting for Core readback.');
  cplElement('cancel').disabled = true;
  renderMissionEvidence();
  try {
    const result = await jsonFetch('/api/cpl/cancel', {method: 'POST', body: JSON.stringify({run_id: runId})});
    if (state.cplRunId === runId) renderCPL(result);
  } catch {
    if (state.cplRunId === runId) {
      cplElement('request-status').textContent = 'STOP acknowledgment unavailable. Reading the original run.';
      await pollCPL(runId);
    }
  } finally {
    state.cplStopPending = false;
    renderMissionEvidence();
  }
});
cplElement('verify').addEventListener('click', async () => {
  try {
    if (state.readAgent) {
      if (['PYTHON_TEST', 'PYTHON_LIVE'].includes(state.readMission?.plan.profile)) {
        await previewPrivateCandidate();
        return;
      }
      const runId = state.readMission.run_id;
      const artifact = await jsonFetch(`${readMissionsPath}/${runId}/artifact`);
      if (state.readMission?.run_id !== runId) return;
      cplElement('trace').textContent = JSON.stringify(artifact.integrity, null, 2);
      cplElement('trace').closest('details').open = true;
      cplElement('request-status').textContent = artifact.integrity.ok ? 'Evidence verified' : 'Evidence verification failed';
      if (missionControl) {
        mission.verified = {runId, ok: artifact.integrity.ok === true};
        renderMissionEvidence();
      }
      return;
    }
    const runId = state.cplRunId;
    const result = await jsonFetch(`/api/cpl/runs/${runId}/trace`);
    if (state.cplRunId !== runId) return;
    cplElement('trace').textContent = JSON.stringify(result, null, 2);
    cplElement('request-status').textContent = result.ok
      ? 'Evidence Chain verified against the local manifest. This is integrity, not truth or external time attestation.'
      : 'Evidence Chain verification FAILED. Do not trust the stored run.';
    cplElement('trace').closest('details').open = true;
    cplElement('inspector').open = true;
    if (missionControl) {
      mission.verified = {runId, ok: result.ok === true};
      renderMissionEvidence();
    }
  } catch (error) { cplError(error); }
});

const metaNode = id => document.querySelector(`#meta-${id}`);
function showMetaError(message) { metaNode('message').textContent = String(message); }
function renderMetaMission(value) {
  const text=AIOAMetaMissions.missionText(value);
  metaNode('boundary').textContent=text.boundary;
  metaNode('provider').textContent = AIOAMetaMissions.providerLabel(value);
  metaNode('state').textContent = value.state;
  metaNode('task').textContent = value.task_id;
  metaNode('sha').textContent = value.source_sha;
  metaNode('budget').textContent = value.mode === 'LIVE'
    ? `Core bound: ${value.budget_usd} USD · actual settlement unverified`
    : `0 USD / ${value.budget_usd} USD · fixture; no actual model charges`;
  metaNode('approval').textContent = text.approval;
  metaNode('correlation').textContent = value.correlation_id || 'none';
  metaNode('origin').textContent = (value.allowed_origins || []).join(', ');
  metaNode('evidence-digest').textContent = value.result?.evidence_digest || 'none';
  metaNode('evidence').textContent = JSON.stringify(value, null, 2);
  metaNode('run').disabled = !(value.state === 'PREVIEWED' || value.state === 'LIVE_PENDING_AUTHORIZATION' && value.native_spend_binding === 'BOUND');
  metaNode('run').textContent = value.mode === 'LIVE' ? 'Run exact Core-approved request' : 'Approve exact fixture READ & run';
  metaNode('stop').disabled = !['PREVIEWED','RUNNING','LIVE_PENDING_AUTHORIZATION'].includes(value.state);
  metaNode('preview').disabled = ['PREVIEWED','RUNNING','LIVE_PENDING_AUTHORIZATION'].includes(value.state);
  for (const id of ['instruction','mode']) metaNode(id).disabled = ['PREVIEWED','RUNNING','LIVE_PENDING_AUTHORIZATION'].includes(value.state);
  metaNode('message').textContent = text.progress;
}
const metaClient = AIOAMetaMissions.createMissionClient({fetchJSON:jsonFetch,render:renderMetaMission,error:showMetaError});
async function refreshMetaStatus({adopt = true} = {}) {
  try {
    const value = await jsonFetch('/api/meta/status');
    const provider = value.provider;
    if (adopt && !value.missions.length) {
      const profile={mode:value.mode,state:value.mode==='OFFLINE_FIXTURE'?'OFFLINE_FIXTURE':'LIVE_PENDING_AUTHORIZATION'};
      metaNode('provider').textContent=AIOAMetaMissions.providerLabel(profile);
      metaNode('boundary').textContent=AIOAMetaMissions.missionText(profile).boundary;
    }
    metaNode('key').textContent = provider.key_configured ? 'yes · metadata only' : 'no';
    metaNode('transport').textContent = provider.transport;
    metaNode('credit').textContent = provider.credit_balance;
    metaNode('spend').textContent = provider.spend_permission;
    metaNode('api-receipt').textContent = provider.last_api_receipt ? 'redacted receipt available' : 'none';
    metaNode('call-state').textContent = provider.call_state;
    metaNode('billing').textContent = provider.billing_status;
    metaNode('attempt').textContent = provider.last_attempt?.attempt_id || 'none';
    metaNode('settled-cost').textContent = provider.settled_cost === null ? 'unverified' : String(provider.settled_cost);
    metaNode('live-receipt').textContent = provider.last_live_receipt ? JSON.stringify(provider.last_live_receipt,null,2) : 'none';
    if (adopt && value.missions.length) {
      const latest = value.active_task_id || value.missions[value.missions.length-1].task_id;
      metaClient.adopt(await jsonFetch(`/api/meta/evidence/${encodeURIComponent(latest)}`));
    }
  } catch (_) { showMetaError('Meta mission runtime not bound. Start the explicit --meta-offline profile.'); }
}
metaNode('form').addEventListener('submit', async event => {
  event.preventDefault();
  try { await metaClient.preview({instruction:metaNode('instruction').value,mode:metaNode('mode').value,target_url:metaNode('source').value}); }
  catch (error) { showMetaError(error.message); }
});
metaNode('run').addEventListener('click', async () => {
  metaNode('run').disabled = true;
  try { await metaClient.run(); } catch(error) { showMetaError(error.message); }
});
metaNode('stop').addEventListener('click', async () => {
  try { await metaClient.stop(); } catch(error) { showMetaError(error.message); }
});
metaNode('refresh').addEventListener('click', async () => {
  const selected = await metaClient.refresh(); await refreshMetaStatus({adopt:selected === null});
});
for (const id of ['instruction','mode']) metaNode(id).addEventListener('input', () => {
  metaClient.invalidate(); metaNode('run').disabled = true;
  showMetaError('Inputs changed. STOP the previous preview before preparing a new mission.');
});

const agentNode=id=>document.querySelector('#agent-'+id);
let selectedAgent=null;
const agentClient=AIOAAgentMissions.createAgentClient({fetchJSON:jsonFetch,
  error:message=>{agentNode('message').textContent=message;},
  saveHint:id=>{sessionStorage.setItem('aioa-agent-pending-v2',id);agentNode('pending').disabled=false;},
  clearHint:()=>{sessionStorage.removeItem('aioa-agent-pending-v2');agentNode('pending').disabled=true;},
  render:value=>{
    selectedAgent=value;const text=AIOAAgentMissions.presentation(value);
    agentNode('state').textContent=value.task_id+' · '+value.state;
    agentNode('model').textContent=text.model;agentNode('effect').textContent=text.effect;
    agentNode('source').textContent=value.source_sha;agentNode('digest').textContent=value.preview_digest;
    agentNode('plan').textContent=JSON.stringify({summary:value.summary,steps:value.steps,files:value.files,
      diff:value.diff,tests:value.tests,operation:value.operation,git:value.git,install_plan:value.install_plan},null,2);
    agentNode('receipt').textContent=JSON.stringify(value.receipt,null,2);
    agentNode('confirm').checked=false;agentNode('run').disabled=true;
    agentNode('stop').disabled=!['AGENT_PENDING','AGENT_APPROVED','AGENT_RUNNING'].includes(value.state);
    agentNode('reconcile').disabled=value.state!=='AGENT_UNKNOWN';
    agentNode('propose').disabled=['AGENT_PENDING','AGENT_APPROVED','AGENT_RUNNING'].includes(value.state);
    agentNode('git').disabled=value.state!=='AGENT_COMPLETED' || !value.receipt?.local_readback_verified
      || value.operation?.operation_class!=='SANDBOX_EXEC';
    agentNode('message').textContent=value.error || text.approval;
  }});
async function refreshAgentStatus() {
  const value=await jsonFetch('/api/agent/status');
  document.querySelector('#agent-workspace').hidden=false;
  agentNode('capabilities').textContent=`Core ${value.capabilities.core} · production owner ${value.capabilities.production_owner}
    · paid inference disabled · local budget ${value.local_budget.money_nano} nanoUSD
    ${value.capabilities.unresolved_intent ? '· UNKNOWN intent requires independent readback' : ''}`;
  const picker=agentNode('provider');picker.replaceChildren();
  for(const row of value.provider_catalog.providers) {
    const option=document.createElement('option');option.value=row.provider_id;option.disabled=!row.selectable;
    option.textContent=`${row.provider_id} / ${row.model_id} · ${row.availability}`;
    option.selected=row.provider_id===value.provider_catalog.selected_provider_id;picker.append(option);
  }
  const history=agentNode('history');history.replaceChildren(new Option('Select a task',''));
  for(const task of value.agent_missions)history.append(new Option(task.task_id+' · '+task.state,task.task_id));
  agentNode('pending').disabled=!sessionStorage.getItem('aioa-agent-pending-v2');
  if(!selectedAgent && value.agent_missions.length) {
    agentClient.adopt(await jsonFetch('/api/agent/tasks/'+value.agent_missions[0].task_id));
  }
}
async function agentAction(action) {
  try { await action();await refreshAgentStatus(); }
  catch(error) {agentNode('message').textContent=error.message;}
}
agentNode('propose').addEventListener('click',()=>agentAction(()=>agentClient.propose(agentNode('provider').value)));
agentNode('refresh').addEventListener('click',()=>agentAction(()=>agentClient.refresh()));
agentNode('pending').addEventListener('click',()=>agentAction(()=>agentClient.proposalReadback(sessionStorage.getItem('aioa-agent-pending-v2'))));
agentNode('history').addEventListener('change',()=>agentAction(async()=>{
  if(agentNode('history').value)agentClient.adopt(await jsonFetch('/api/agent/tasks/'+agentNode('history').value));
}));
agentNode('confirm').addEventListener('change',()=>{agentNode('run').disabled=!(agentNode('confirm').checked && agentClient.canApprove());});
agentNode('run').addEventListener('click',()=>{
  agentNode('run').disabled=true;agentAction(()=>agentClient.approve(selectedAgent.preview_digest));
});
agentNode('stop').addEventListener('click',()=>agentAction(()=>agentClient.stop()));
agentNode('reconcile').addEventListener('click',()=>agentAction(()=>agentClient.reconcile()));
agentNode('git').addEventListener('click',()=>agentAction(()=>agentClient.gitPreview()));
agentNode('install').addEventListener('click',()=>agentAction(()=>agentClient.installPreview(JSON.parse(agentNode('install-plan').value))));

const codingPanel=AIOAAgentMissions.mountCodingPanel(jsonFetch);
function closeNativeCoding(){
  state.sessionToken=null;state.codingProfile=false;codingPanel?.close();
}
if(location.pathname==='/coding')addEventListener('pagehide',closeNativeCoding);
addEventListener('pagehide', () => {
  if (!state.readAgent) return;
  nextReadRevision();
  clearPrivateCandidate();
});
addEventListener('pageshow', event => {
  if (event.persisted && state.readAgent && state.readMission) void pollReadMission(state.readMission.run_id);
});
initMissionControl();
setAssistantMode('cpl');
bootstrap();

}
