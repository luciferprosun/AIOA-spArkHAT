# ACR-01 governed coding review

Core starts from a `REVIEW_REQUIRED` task with the exact Core-signed patch capsule, audited repair result and three settled, passing trusted validation reports. The evidence binds the task and run, repository and workspace, source commit and Git tree, exported base and candidate trees, approved editable paths, validation profile, and patch digest. The selected Nebius path also joins each used worker session to the original signed approval, model observation and settlement from PR #92. Those records stay in the existing Core store. The receipt format has a `memory_refs` field reserved for scoped evidence references. This path supplies an empty list.

## Core entry points

The existing coding controller accepts an optional trusted `CoreCodingCPLBinding` that borrows the existing `CriticalPromptLoopService` and exact `ProviderManager`. A selected coding host can supply that service through the `coding_cpl_service` composition argument. The service can register one coding owner. A host that omits the binding has no coding CPL entry points. The included in-process contract tests use an explicitly enrolled fixture model, known code and synthetic provider and sandbox observations.

| Coding action | Core capability | Exact inputs |
| --- | --- | --- |
| `plan_cpl` | `MANAGE` | `task_id`, `capsule_digest` |
| `approve_cpl` | `OWNER_APPROVAL` | `task_id`, `capsule_digest`, `run_id`, `plan_hash`, `nonce` |
| `get_cpl` | `READ` | `task_id`, `capsule_digest` |

Use `AgentRuntime.coding_request` or the existing authenticated coding console POST routes. The console requires the current session and uses the existing `coding-plan_cpl-v1` and `coding-approve_cpl-v1` intents for those actions. The preview binds the diff, validation summary, exact model IDs, stage limits and cost policy. The owner approval reserves the authority for one run. Core consumes the warrant and reserves risk before the first fixture request. Each stage rechecks Core authority, the candidate, budget and STOP state. The existing trace retains the exact request digest before dispatch and the provider receipt once observed. Core signs the terminal trace reference and joins its disposition to the original journal and governor. An ambiguous request keeps its reservation held. Restart and readback grant no new dispatch.

The existing CPL runs a draft, security and authorization review, architecture and integration review, correctness and test quality review, and final revision. The arbiter returns an advisory digest and verdict. A critical finding, reported uncertainty or evidence conflict precludes acceptance. A changed digest or a revision request yields `REVALIDATION_REQUIRED`. Candidate bytes go through the existing coding and validation flow. A revision needs a fresh signed candidate capsule and an independent review on that exact digest. Reading an old verdict after source, candidate or trace drift returns `INVALIDATED` and retains the historical proof.

## OpenRouter

The optional live preview binds the existing OpenRouter preset and exact provider contract. It needs an operator-supplied CPL cost policy with current model quotes. Coding approval remains held for live scope. Live egress requires the existing account, host and budget gates and one-use approval for each operation, including the final transport boundary. The executable ACR-01 review scope is `TEST` with the explicitly enrolled `fixture/synthetic` model and a zero-dollar budget. Ordinary CPL cannot start a coding plan from its nonce.

## Publication handoff

The signed `aioa.coding-cpl-receipt.v1` is evidence for a future publisher. A minimal non-Native publication input would carry these fields.

- `candidate` with the exact `Task`, `ExecutionCapsule`, `PatchSet` and signed ACR receipt references. Core would resolve them from the same record store, recheck source and candidate bytes, verify a current accepted review and check qualification scope.
- `target` with the operator-approved repository numeric ID, expected base commit and tree, target ref and expected previous ref. The route would build the typed operation from this target and the validated patch.
- `authorization` with the separate Core warrant and reservation bound to the exact operation and its evidence. The existing intent barrier and readback rules would govern any uncertain effect.

`RemoteGitPlan` and `GitHubCreateOnly` currently implement the create-only Muse route and the registered target restrictions. `runtime/meta_hackathon/github_write.py` supplies its Native owner binding. Those contracts remain in force. The ACR-01 readback carries `publication_authorized: false`. Test evidence carries `scope: TEST`. Production Native stays `DISABLED`. Historical Native69 stays `UNKNOWN / HELD` with no replay. Native S1 and S2 keep their separate qualifications.
