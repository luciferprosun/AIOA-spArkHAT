# ACR-01 governed coding review

Core starts from a `REVIEW_REQUIRED` task with the exact Core-signed patch capsule, audited repair result and three settled, passing trusted validation reports. The evidence binds the task and run, repository and workspace, source commit and Git tree, exported base and candidate trees, approved editable paths, validation profile, and patch digest. The selected Nebius path also joins the original failing baseline, each used worker session, signed model approval, observation, settlement and audited sandbox materialization from PR #92. New materialization receipts retain the original worker proposal digest. Earlier receipts bind through the worker session and the audited repair attempt. These records stay in the existing Core store. This path supplies an empty `memory_refs` list.

## Core entry points

The existing coding controller accepts an optional trusted `CoreCodingCPLBinding` that borrows the existing `CriticalPromptLoopService` and exact `ProviderManager`. A selected coding host can supply that service through the `coding_cpl_service` composition argument. The service can register one coding owner. TEST opt-in enrolls the synthetic model at the original Core constructor. The in-process contract tests use known code, a fixture HTTP connection and synthetic provider and sandbox observations.

| Coding action | Core capability | Exact inputs |
| --- | --- | --- |
| `plan_cpl` | `MANAGE` | `task_id`, `capsule_digest` |
| `approve_cpl` | `OWNER_APPROVAL` | `task_id`, `capsule_digest`, `run_id`, `plan_hash`, `nonce` |
| `get_cpl` | `READ` | `task_id`, `capsule_digest` |

Use `AgentRuntime.coding_request` or the authenticated coding console POST routes. The console requires the current session and checks the `coding-plan_cpl-v1` and `coding-approve_cpl-v1` intents. The preview binds the diff, validation summary, exact model IDs, stage limits and cost policy. Owner approval authorizes one run. At the first fixture POST, Core consumes the warrant and reserves risk. Each POST rechecks the candidate, warrant, budget and STOP state under the Core serializer. The trace retains the exact wire digest, stage model and budget digest before the send and retains the provider receipt when the response frame is complete and verified. Core checks the trace against the terminal manifest before signing it and recording settlement in the original journal. An ambiguous request keeps its reservation held. Restart and readback grant no new dispatch.

The existing CPL runs a draft, security and authorization review, architecture and integration review, correctness and test quality review, and final revision. The arbiter returns an advisory digest and verdict. A critical finding, reported uncertainty or evidence conflict precludes acceptance. A changed digest or a revision request yields `REVALIDATION_REQUIRED`. A revision goes through existing trusted validation and needs a fresh signed candidate capsule and a new review on that exact digest. Reading an old verdict after source, candidate or trace drift returns `INVALIDATED` and retains the historical proof.

## OpenRouter

The optional live preview binds the existing OpenRouter preset and exact provider contract. It needs an operator-supplied CPL cost policy with current model quotes. Coding approval remains held for live scope. Live egress requires the existing account, host and budget gates and one-use approval for each operation, including the final transport boundary. The executable ACR-01 review scope is `TEST` with the explicitly enrolled `fixture/synthetic` model and a zero-dollar budget. Ordinary CPL cannot start a coding plan from its nonce.

## Publication handoff

`CoreCodingCPL.verified_artifact(read_principal, task_id, capsule_digest)` resolves a `VerifiedCodingArtifact` for an accepted TEST review. The typed result carries the `Task`, `ExecutionCapsule`, `VerifiedPatchSet` with exact preimages and postimages, Git source tree and snapshot digest, and signed review record ID and digest. Core checks current bytes, corresponding validation and model evidence, the original approval and settled intent, trace integrity and unresolved intents before returning it. The artifact carries `scope: TEST` and `authority: NONE`.

A future publisher will need an operator-approved numeric repository ID, base commit and tree, target ref and expected previous ref. It will also need separate Core authorization of the exact effect and independent verification of the outcome.

`RemoteGitPlan` and `GitHubCreateOnly` currently implement the create-only Muse route and the registered target restrictions. `runtime/meta_hackathon/github_write.py` supplies its Native owner binding. Those contracts remain in force. The ACR-01 readback carries `publication_authorized: false`. Test evidence carries `scope: TEST`. Production Native stays `DISABLED`. Historical Native69 stays `UNKNOWN / HELD` with no replay. Native S1 and S2 keep their separate qualifications.
