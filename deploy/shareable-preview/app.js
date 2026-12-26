const byId = (id) => document.getElementById(id);
const run = byId("run");
const results = byId("results");
const technical = byId("technical");
const feedback = byId("feedback");
const status = byId("status");

async function get(path) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(path, { signal: controller.signal, cache: "no-store" });
    if (!response.ok) throw new Error("Core request failed");
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

function showUnavailable() {
  status.textContent = "Core niedostępny";
  status.dataset.tone = "unavailable";
  feedback.textContent = "Core jest chwilowo niedostępny. Spróbuj ponownie.";
  run.textContent = "Spróbuj ponownie";
}

function nextStep(continuation) {
  const { selection, tasks } = continuation;
  if (selection.status === "NO_ELIGIBLE_SAFE_TASK") {
    return "Core nie wskazał kolejnego kroku.";
  }
  const task = tasks.find(({ task_id }) => task_id === selection.task_id);
  if (selection.status !== "NEXT" || task?.status !== "LOCAL_READY" || typeof selection.task_id !== "string") {
    throw new Error("Unexpected continuation decision");
  }
  const name = selection.task_id === "inspect-fixture"
    ? "sprawdzenie danych przykładowych"
    : `zadanie „${selection.task_id}”`;
  return `Core wskazał ${name}. Ten krok nie został wykonany w demo.`;
}

function showResult(result) {
  const { worker, continuation, license } = result;
  if (result.core !== "ready" || result.mode !== "bounded-offline" || result.live_inference !== false
      || worker.authority !== "NONE" || continuation.effect_authority !== "NONE"
      || continuation.selection.effect_authority !== "NONE"
      || !Array.isArray(worker.events) || !worker.events.includes("CANDIDATE")
      || !worker.events.includes("COMPLETED") || typeof license !== "string"
      || !/^[0-9a-f]{64}$/.test(license)) {
    throw new Error("Unexpected sample evidence");
  }
  byId("next-step").textContent = nextStep(continuation);
  byId("worker").textContent = "Przykładowy proces przygotował propozycję zmiany i zakończył pracę.";
  byId("authority").textContent = "Scenariusz działa tylko do odczytu. AIOA nie ma uprawnień do wprowadzania zmian.";
  byId("payload").textContent = JSON.stringify({ worker, continuation }, null, 2);
  byId("license").textContent = license;
  status.textContent = "Core gotowy";
  delete status.dataset.tone;
  results.hidden = false;
  technical.hidden = false;
  feedback.textContent = "Demo zakończone. Nie musisz nic więcej robić.";
  run.textContent = "Uruchom ponownie";
  byId("evidence-title").focus();
}

async function connect() {
  try {
    const view = await get("/api/demo/status");
    if (view.status !== "ready" || view.mode !== "bounded-offline" || view.live_inference !== false) {
      throw new Error("Unexpected Core status");
    }
    status.textContent = "Core gotowy";
  } catch {
    showUnavailable();
  } finally {
    run.disabled = false;
  }
}

run.addEventListener("click", async () => {
  run.disabled = true;
  run.textContent = "Uruchamianie…";
  results.hidden = true;
  technical.hidden = true;
  technical.open = false;
  feedback.textContent = "Trwa wykonywanie przykładu offline…";
  try {
    showResult(await get("/api/demo/run"));
  } catch {
    showUnavailable();
  } finally {
    run.disabled = false;
  }
});

connect();
