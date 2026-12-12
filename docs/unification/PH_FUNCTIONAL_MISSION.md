# Functional product recovery

The existing local web app has a private question profile. It uses the Core
owner assignment, the research Memory HAT overlay, the Critical Prompt Loop
and its Evidence Chain. An operator enters a question, reviews a plan scoped
to one model and approves the exact run. The same browser session can later
reference its most recent completed answer and its evidence hash.

The profile keeps the existing Core in inspection mode for legacy operations.
The question routes can only produce advisory text. The application opens no
workspace executor, GitHub credentials, private HAT store or Native operation.
Session tokens expire after 30 minutes. Reloading creates a new session. The
private disk trace remains available to the operator for review and recovery.
An unresolved LIVE approval holds further dispatch in that state directory.

## Private offline acceptance

Run from the functional worktree with the existing pinned dependencies.

```bash
set -eu
umask 077
export PYTHONPATH="$PWD:$PWD/runtime:$PWD/tests"
export PYTHONDONTWRITEBYTECODE=1
aioa_question_state=$(mktemp -d)
python3 -c 'import secrets; print("AIOA_QUESTION_TOKEN=" + secrets.token_hex(32))' \
  > "$aioa_question_state/operator.env"
python3 -m runtime.webapp --functional-question --cpl-fixture \
  --state-dir "$aioa_question_state" --host 127.0.0.1 --port 0
```

Open the printed loopback address. Sign in as `operator` with the value in
`operator.env`. Enter a question, preview the plan, approve it and use
**Verify Evidence Chain**. The app marks this run TEST and calls the existing
local HTTP fixture. A successful TEST run exercises the integration contract.

Run the private HTTP acceptance tests with the same environment.

```bash
python3 -m unittest -v test_functional_question \
  test_nonzero_core_authority.NativeOperatorAuthorityTests.test_core_deny_is_durable_and_never_mutates
```

The private HTTP tests cover Core denial, plan integrity and one-use approval,
session isolation, STOP during the first request and hold after restart.
The separate NonZero test exercises the existing effect control.

## Mission A live acceptance

The provider candidate is Nebius Token Factory at the fixed global HTTPS
endpoint with `google/gemma-3-27b-it`. At USD 0.10 input and USD 0.30 output
per million tokens, the local conservative bound for five requests is
USD 0.00896. Recheck the [model card and pricing](https://nebius.com/models/google/gemma-3-27b-it).
The provider's billing records establish the actual charge.

After the administrator approves the exact key, model, quote, egress and spend
limit, prepare a separate private state directory as above. Write the scoped
provider credential as `NEBIUS_API_KEY` in a mode-0600 `provider.env` in that
directory. Provide `--cpl-live-policy /absolute/path/to/approved-policy.json`
instead of `--cpl-fixture`. The existing CPL policy takes `live_enabled`,
`session_budget_usd` and model-keyed `quotes`. Each quote binds `currency`
(`USD`), `quoted_utc`, `input_usd_per_million`, `output_usd_per_million`
and `input_bound_policy` (`utf8-bytes-plus-framing-v1`).

Use an operator-selected prompt with a known answer and no private data, such
as “What is 19 × 23? Show the result.” Save its exact text. Approve only the
displayed plan. The checker below verifies the recorded answer, three reviews,
five distinct exact-model response IDs and original local Evidence Chain.

```bash
python3 tests/ph_functional_acceptance.py question-evidence \
  --state-dir /absolute/path/to/live-state --run-id cpl-RUN_ID \
  --prompt-file /absolute/path/to/submitted-question.txt --expected-answer 437
```

## Mission B calculator acceptance

Use a disposable repository and ask the qualified ACR coding worker to create
`src/calculator.py` with `calculate(operation, a, b)`. Support `add`,
`sub`, `mul`, `div`, and return `None` for division by zero or unknown
operations. Generate the trusted recipe against the exact admitted base SHA.

```bash
python3 tests/ph_functional_acceptance.py calculator-recipe \
  --repository-id calculator-acceptance --source-sha "$disposable_base_sha" \
  > "$aioa_question_state/calculator-recipe.json"
```

Enroll the recipe through the existing ACR registration and run the three
fixed test stages through the existing Linux sandbox broker. Require an actual
model proposal, trusted test results and a signed verified artifact bound to
that candidate. Check the original sandbox receipt and read back the artifact.
The recipe has six checks per stage. Mission B remains held for LIVE coding
worker, coding CPL qualification and exact sandbox acceptance.

## Public release gate

Only a private owner profile is implemented here. Public ingress requires
verified per-user identity and HAT scope, effective quotas and abuse controls,
no owner approval from public sessions, explicit provider data handling and
independently accepted exact-head E2E and sandbox tests. Keep Native69 held
and Production Native disabled.
