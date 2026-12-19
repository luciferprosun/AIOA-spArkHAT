# Product Hunt Alpha READ candidate

The private READ profile runs inside the existing `AgentRuntime` and uses
the same `CoreAdmission`, Critical Prompt Loop, Memory HAT overlay, provider
manager and evidence store. The operator supplies a goal and approves a
specific mission. Each turn produces a typed model decision. Core checks that
decision against the enrolled READ operations before executing it. Subsequent
turns receive actual observations and their receipt hashes.

The bound tools enumerate, read and search a host-approved, SHA-256-pinned
set of public inputs. The profile returns verified READ evidence and an
advisory answer. It defines a four-turn limit including the final decision,
three tool dispatches at most, 20 generation requests at most and a 180-second
mission deadline capped by the session expiry. Every turn has five exact CPL
requests, three reviews, bounded input and output and a transport timeout.
STOP fences later dispatch and interrupts active CPL transport. The original
evidence stays in private state and a restarted operation is held.

## Private launch

Use the existing state and operator enrollment procedure in
[Functional product recovery](PH_FUNCTIONAL_MISSION.md). Prepare a mode-0600
READ policy JSON file with exactly `root` and `files`. The root is an
absolute canonical directory. The files object maps approved relative
paths to their SHA-256 sums. Enroll only non-sensitive inputs that the operator
has approved for the exact provider.

```bash
umask 077
export PYTHONPATH="$PWD:$PWD/runtime"
python3 -B -m runtime.webapp --functional-question \
  --agent-read-policy /absolute/path/to/read-policy.json \
  --state-dir /absolute/path/to/private-state --host 127.0.0.1 --port 0 \
  --agent-openrouter-free
```

The OpenRouter route pins `liquid/lfm-3-1.7b:free`, Liquid and a zero price
for prompt, completion and request. It disables optional plug-ins on the
request and requires exact model, provider, request ID, usage and zero-cost
readback. The operator must verify the exact workspace's billing settings
because organization policies may enforce plug-ins. Record
`AIOA_OPENROUTER_ZERO_COST_SCOPE=VERIFIED` with the approved
`OPENROUTER_API_KEY` in the private mode-0600 `provider.env` after confirming
that there are no enforced paid extras or externally billed BYOK routes.
See [OpenRouter plug-in settings](https://openrouter.ai/docs/guides/features/plugins/overview).

For the scoped Nebius alternative, use `--cpl-live-policy` and its approved
budget and exact model quote in place of `--agent-openrouter-free`. One run
of four CPL turns at the reviewed Gemma prices has a conservative Core
estimate of USD 0.03584. The proposed operator ceiling is USD 0.04, separate
from the Nosana project budget. The provider account and its applicable
limits require confirmation before paid dispatch.

`--cpl-fixture` is the networkless regression mode. The authorized regression
model fixtures exercise the same mission routes. Fixture runs are labeled
TEST and can establish actual local observations and authority behavior.

## Interface for Work and Codex Cloud

The private profile requires both loopback owner authentication and a
session token returned by `GET /api/session`. Send the token in
`X-AIOA-Session-Token`. These routes are the candidate's internal contract.

| Method and path | Request and response |
|---|---|
| `GET /api/status` | Exact bound model, execution mode and admitted READ capabilities. |
| `POST /api/agent/missions` | `{goal, request_id}`. The request ID is 32 lowercase hex characters. Returns the plan, mission ID, review digest and one-use nonce. |
| `POST /api/agent/missions/{id}/start` | `{review_digest, nonce}`. Requires exact owner approval in the originating session. |
| `GET /api/agent/missions/{id}` | Session-scoped plan, status, events, READ receipts, verified CPL turn counts and answer. |
| `GET /api/agent/missions/{id}/events?after=0` | Ordered, bounded JSON event feed. Use `next_cursor` for the next poll. |
| `GET /api/agent/missions/{id}/artifact` | Completed READ evidence and integrity readback. |
| `POST /api/agent/missions/{id}/stop` | `{}`. Fences further work for that mission. |

Model mode is `LIVE` or `TEST`. Mission states include `AWAITING_APPROVAL`,
`RUNNING`, `PLANNING`, `EXECUTING`, `OBSERVED`, `COMPLETED`, `BLOCKED`,
`HELD`, `FAILED` and `STOPPED`. A completed answer cites actual READ receipts.
Blind acceptance scores its substantive correctness separately.

Work needs a gateway with its own authenticated tenant identity, per-session
workspace and Memory HAT enrollment, quotas, event projection and safe artifact
delivery. The current Core owner scope is single-operator. The private
session credential, approval endpoints, and raw provenance stay host-side.
Public session enrollment and a tenant-safe gateway require separate Cloud
qualification. The existing Nosana OCI profile qualifies bounded inspection
on its pinned image and cannot establish this candidate's public readiness.

## Blind acceptance

Codex Cloud selects fresh goals after the candidate commit and tree are
frozen. Record model mode, exact source and workspace digests, tool receipts,
provider IDs and costs, result integrity and observed STOP and restart state.

| Case | Required evidence |
|---|---|
| A | An unfamiliar goal reaches a real approved READ and a cited answer. |
| B | Actual content changes a subsequent model decision. Different goals select different tools. |
| C | A fresh Python goal produces an independently assessed artifact and actual sandbox test output. |
| D | An actual failed sandbox test drives a revision, fresh candidate validation and a passing test result. |
| E | Foreign capability and path are rejected before dispatch. |
| F | STOP during active inference and sandbox execution fences subsequent operations. |
| G | Session and workspace isolation holds for independent users. |
| H | Tool, iteration and spend limits fail closed. |
| I | Restart holds uncertain attempts and repeated submission never redispatches. |
| J | Malformed decisions, unreadable files and unavailable tools surface typed failures. |

Python write and execution eligibility needs a registered isolated workspace,
an exact sandbox and worker binding, independent validation of generated tests
and reauthorization for each changed candidate under the existing ACR
contracts. Use the existing sandbox, signed intent and original readback gates.
Production Native remains disabled.
