# PH-RAPID-02 Functional Alpha

The canonical web process hosts the existing operator READ profile and the
optional loopback Alpha TEST profile. Both use the same AgentRuntime,
CoreAdmission, CPL, and evidence store. The operator path also accepts an
explicitly enrolled Python TEST task. Provider qualification and public
release have separate gates.

## Launch the closed Alpha

Create a private state directory with mode 0700 outside the repository. Put
the existing `AIOA_QUESTION_TOKEN` configuration in its mode-0600
`operator.env`. Prepare a separate private, digest-pinned owner READ
workspace as described in [PH-RAPID-01](PH_RAPID_READ_AGENT.md).

Create a mode-0600 enrollment file with schema
`aioa.alpha-test.enrollment.v1` and an `enrollments` list. Each entry contains
`tenant_id`, `user_id`, `workspace_id`, `root`, `files`, and `claim_sha256`.
Use an absolute, canonical, mode-0700 directory per workspace and map each
approved relative file to its SHA-256 digest. The owner workspace, guest
workspaces and claim state require separate roots. Generate a fresh random
64-character lowercase hex enrollment code. Store its SHA-256 over the
ASCII characters in the policy. Deliver the code through the trusted local
operator channel. A consumed code remains consumed across restart.

```bash
umask 077
export PYTHONPATH="$PWD:$PWD/runtime"
python3 -B -m runtime.webapp --functional-question --cpl-fixture \
  --agent-read-policy /absolute/path/to/owner-read.json \
  --alpha-test-policy /absolute/path/to/enrollment.json \
  --state-dir /absolute/path/to/private-state --host 127.0.0.1 --port 0
```

Open `/alpha` on the printed IPv4 loopback address. Submit the enrollment
code, prepare a free-form goal, and explicitly start the exact plan. This
profile passes actual pinned workspace observations to a fixture model and
labels activity TEST. For a meaningful end-to-end fixture, use the browser
harness below to supply scripted model responses in the disposable test only.

## Session and evidence contract

Use the same loopback origin for mutations and `Content-Type: application/json`.
An HTTP-only, strict same-site cookie scopes the guest to an exact enrolled
workspace for 30 minutes. The runtime keeps one active mission, applies
separate rate limits to reads and mutations, and keeps STOP available after
these limits are exhausted. The guest has READ and PROPOSE only.

| Route | Request or result |
|---|---|
| `POST /api/alpha/session` | `{claim_code}` |
| `GET /api/alpha/status` | Bound model, mode, current capabilities, expiry |
| `POST /api/alpha/missions` | `{goal, request_id}` |
| `POST /api/alpha/missions/{id}/start` | `{review_digest}`, matched to the originating session |
| `GET /api/alpha/missions/{id}` | Stage, verification, bounded observations, answer |
| `GET /api/alpha/missions/{id}/events?after=0` | Bounded events and next cursor |
| `GET /api/alpha/missions/{id}/artifacts` | Size, digest, media type and artifact ID |
| `GET /api/alpha/missions/{id}/artifacts/read-evidence` | Verified sanitized JSON. Use `?download=1` for attachment. |
| `POST /api/alpha/missions/{id}/stop` | `{}`, including during rate exhaustion |

Treat an ambiguous START response as a status readback. The original request
ID and attempt remain authoritative. A model or tool observation carries
data only. Only a settled known outcome may inform a distinct next step.
Uncertain execution remains HELD. An expired session may lose its local
view while the original evidence remains in Core custody.

## Python TEST operator binding

A trusted host can supply `coding_factory(core, scope, state)` when
constructing `QuestionMission` with its existing READ workspace and fixture
transport. Start this private operator profile separately from guest
enrollment. The broker job ledger keeps its fixed advisory model identity
and CPL uses its loopback fixture binding. Return a `RapidCodingWorkspace` with the same Core and scope,
an exact `CodingRun`, and the corresponding `CoreCodingTasks` journal and
verification principal. The host pins source, editable Python paths,
validation oracle, sandbox and private output root. The fixture in
`tests/rapid_coding_mission_acceptance.py` shows an enrollment using this
same production entrypoint and the actual local Linux broker.

Use the existing private mission creation route with
`{goal, request_id, profile: "PYTHON_TEST"}`. The goal must match the enrolled
task. Approval binds the exact task, adapter, manifest, and workspace
digests. The model chooses tools dynamically within the scope. Python uses
network-off fixed stages. Candidate edits stay in draft until Core
materializes the exact revision. Completion requires CPL receipt citations,
trusted validation and verified readback of a signed TEST candidate. Coding
artifacts carry TEST and no publication authority.

## Qualification commands

- Use the pinned test matrix with both Python versions, loopback-only
  networking, sealed memory files, mode-0700 state and no provider secrets.
- Run `tests/rapid_coding_kernel_acceptance.py` for the staged native-host
  sandbox probe, then `tests/rapid_coding_mission_acceptance.py` for the
  integrated TEST CPL route. The existing systemd user broker, pinned Linux
  dependencies and network-off guest isolation are required.
- Run `tests/rapid_alpha_browser.mjs` with the sandboxed headless Chrome
  fixture. Keep both mobile and desktop receipts.
- Freeze SHA and tree before the independent evaluator supplies mission
  inputs. Record TEST and LIVE qualification separately.

Production Native remains disabled. Native69 original outcomes remain
UNKNOWN/HELD. Any unresolved provider or sandbox execution retains the
original intent and evidence without redispatch.
