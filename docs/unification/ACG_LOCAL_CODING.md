# Local coding with the existing Core

The opt-in host profile `OWNED_LOCAL_CODING_V1` connects an enrolled disposable coding host to the existing Nebius worker. A selected model can propose complete file contents for the repository recipe's editable paths. Core retains the sandbox, test oracle, signing identity, STOP token and local Git route. This profile supports one pinned model, `nvidia/Nemotron-3_5-Lightning`.

## Operator inputs

Use the existing nonproduction host composition, a previously enrolled local operator, a qualified TLS console, a verified sandbox seed and an adopted local disposable Git target. Pin the actual repository, commit, exported tree, workspace and independent Python cases in the private composition. Record the reviewed working tree and test evidence using the existing live-gate procedure for the exact checked-out feature commit. Keep private inputs and the operator connection outside the repository.

Use `aioa.native-host-composition.v2` with `profile=OWNED_LOCAL_CODING_V1`. Populate its single `coding_profiles` entry with the result of `runtime.mission.coding_advice.selected_profile(host_source, selection_id, revision, billing).to_dict()`. Supply the same account review used by the existing worker qualification. Its private inputs are `worker-model/billing.json`, `worker-model/account-review.bin` and the host's provider credential handle. The worker rechecks those inputs when preparing a call. Profile construction performs no inference.

The ordinary selected-model listener leaves the local publication port unbound. The disposable qualification launcher below prebinds the role services and attaches the Git port after Core verifies the selected model's signed response and the capsule.

Start the existing Native listener with the reviewed composition and the existing-profile option on the disposable host. Obtain execution capacity through its normal operator review. Use the authenticated local coding console API. Write requests use the existing console cookie, CSRF token, same-origin protection and exact `coding-<action>-v1` intent.

1. Submit `POST /api/agent/coding/create_task` with the original `Task`. Its repository, workspace and source commit must match the operator manifest. Set explicit output tokens up to 256. Use a task deadline within the host plan.
2. Submit `bind_backend` with `task_id`, `choice` and `run_policy`. Bind the choice to the full selection digest and the policy to the task digest, selection digest, expiry and budgets. A maximum of three calls allows up to two repairs. Budget per-call ceilings of 2048 input units, the task's maximum output and 184320 nano-USD, with at least one risk unit per call. The total policy lifetime is at most five minutes. Choose actual authorized limits for the run.
3. Submit `start`. Core verifies the source and runs the baseline cases through its fixed sandbox route. The model receives editable source text, case identifiers and observed failure types. A repair also receives the prior candidate contents. The host keeps expected oracle values private.
4. Read `GET /api/agent/coding/model-review/<task_id>`. Inspect the exact task, prompt, worktree, model, cost ceiling, authorities and expiry. Submit `approve_model` with the matching task and `review_digest` from the current response. Each material change and each repair needs a fresh approval. A complete HTTP 200 length-limited response with matching model, request ID and verified usage records a failed proposal and its usage. A send with an ambiguous outcome remains held. Inspect the existing journal before considering further work.
5. Follow `GET /api/agent/coding/tasks/<task_id>` and `GET /api/agent/coding/receipts/<task_id>`. When a signed capsule enters review, use the existing `review_effect`, `approve`, `apply` and readback flow for its local Git operation. Verify the parent, final tree and task attribution against the marked disposable bare repository. The registered publisher owns the ref update.
6. For acceptance, retain the baseline and final test counts, actual receipt and request identifiers, per-turn usage, patchset digest, signed local Git receipt and independently read Git objects. Repeat with a different task and repository. Offline transport results qualify regression tests only.

## Reading model evidence after an interruption

The authenticated receipts endpoint returns bounded `model_turns` for the chosen task. It exports the original signed approval, warrant witness, signed release when present, provider observation and signed financial readback. Keep the export in the private evidence store. An approved call may show `OWNER_APPROVED`, a consumed call with an uncertain send shows `STARTED_OUTCOME_UNKNOWN`, and a complete readback shows `SETTLED`. The signed readback contains the request identifier hash, token counts, charge estimate at the approved rates, full reserved ceiling and candidate digest. An unanswered request has no measured token counts or charge. The governor commits its conservative reservation.

After restart, use the existing authenticated `recover` action to classify an interrupted task. When the receipts endpoint shows `RECEIPT_AWAITING_RECONCILIATION`, the enrolled operator can submit `POST /api/agent/coding/reconcile_model` with the original `task_id` and zero-based `attempt`. This accounting operation requires idle `CAPACITY_ADMIN`, the original host signing identity and a valid Core clock. It reads retained evidence and settles the original reservation in one transaction. It grants no new model call, patch, Git operation or task completion. Repeated reads or reconciliations return the same signed settlement. Missing evidence leaves the charge held. The coding task keeps its original recovery classification. An unresolved task still blocks new tasks and capacity activation even after its charge settles. Resuming work on that host requires separate evidence-backed disposition of the task.

## GitHub publication

The local target uses `LOCAL_PATCH_FIXTURE`. Publication requires a reviewed binding from the same signed patch capsule to the existing GitHub route, an approved repository and disposable branch, an authorized GitHub App installation, a distinct remote warrant, observed CI and independent commit/tree/PR readback. Carry the task digest, source SHA, capsule digest and local commit into this binding. Reconcile ambiguous remote outcomes by observation before any future action. Keep the separate production activation gate and historical Native69 hold.

## Disposable qualification launcher

The integrated branch reuses the canonical Core and the cross-UID role supervisor. The selected-model launch prepares its sandbox seed from the original failing tree. It takes no synthetic candidate. After the paid turn and all three validation stages, the foreground Core binds the settled model observation, audited materialization, signed capsule, target repository and exact ref to the existing one-shot publisher. A cold Core reads the original START after writer closure. The separate verifier observes the commit and provides the only evidence that can settle the original Git intent. The supervisor independently checks the commit, tree, original parent, unchanged base ref and Git object integrity.

Install the exact integration revision with the existing reviewed Noble operator kit. Confirm the VM, source tree, runtime snapshots, public TLS roots and manifest over the approved management channel. The Core alone needs managed egress to the approved Nebius TLS endpoint and its resolver. The existing offline S1/S2 modes preserve their own network and authority contracts. The external network operator must verify the restriction for the actual boot. A local file cannot establish that the network policy was enforced.

Copy the prepared workload and its source bundle to a private root-controlled input directory. The workload contains exactly three test cases and a pinned base SHA, tree and bundle digest. Add these private inputs through the operator's existing provisioning channel.

- `operator-plan.json` uses schema `aioa.acg.operator-plan.v1`. Its keys are `schema`, `workload_sha256`, `egress_sha256` and `budget`. The budget specifies `max_calls` (1–3), `seconds` (60–300), `max_output_tokens` (32–256), `max_total_input_units` and `max_total_nano_usd`. The current fixed adapter reserves 2048 input units and 184320 nano-USD per permitted call. The task's output bound must fit the operator's budget.
- `egress.json` uses schema `aioa.acg.provider-egress.v1`. Its fields are `schema`, `source_sha`, `image_sha256`, `boot_sha256`, `endpoint` and `restriction`. Bind the exact boot and image from the approved management receipt. The endpoint is `https://api.tokenfactory.nebius.com/v1/chat/completions` and the attested restriction is `CORE_NEBIUS_ONLY`.
- Supply the existing private `billing.json`, `account-review.bin` and provider handle as `provider-handle`, with mode 0600. The handle is passed only to the foreground Core and is omitted from evidence, Git operations and the independent verifier. Install the host's accepted test evidence for the exact source revision using the existing live-gate format.

From the authorized local Noble seat, use the installed supervisor.

~~~sh
sudo /usr/local/libexec/aioa-native-s1 run-coding \
  --manifest-sha256 "$reviewed_manifest_sha256" \
  --plan "$private_plan" --plan-sha256 "$reviewed_plan_sha256"
~~~

Use a fresh run for each repository. The terminal displays the exact inert target, capacity, model and Git reviews. Enter each reviewed digest to approve its operation. Use `STOP` to request cancellation while the supervisor is waiting or showing a review. A STOP after a send or a missing response leaves uncertain effects held. The local role report contains the provider and test receipts, independent Git readback and separate publication and settlement counts. Retain the output privately. A report with missing or ambiguous evidence cannot qualify the trial.

## Integration dependencies

~~~mermaid
graph LR
    Main["Protected main"] --> Advice["#89 Selected model and test feedback"]
    Main --> Roles["#84 Qualified cross-UID publisher"]
    Roles --> Continuity["#86 Verification and recovery"]
    Advice --> Integration["Local first-positive integration"]
    Continuity --> Integration
~~~

PR #83 is a separate diagnosis of watcher delivery. Its filesystem observations do not establish publication or settlement. This branch's disposable execution scope requires independent review and verification of both actual model-produced commits before acceptance. Production activation and historical incident reconciliation use their own gates.
