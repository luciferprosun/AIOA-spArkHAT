# Governed coding missions

ACR-05 uses the existing AIOA conversation, coding console and Core journal. The isolated host binds one enrolled repository, one exact source commit and tree, and one trusted validation recipe. The mission interface is available in that TEST profile. Native execution and live GitHub mutations remain held.

## Run the offline demonstration

From the checkout, use the pinned local test environment. Use the verified Noble interpreter and its pinned library paths when running on Python 3.11.

```sh
umask 077
python -B tests/nz12_source_runner.py tests/test_acr05_mission_demo.py
```

The demonstration starts the existing web handler on an ephemeral loopback port and cleans up its disposable workspace. It submits a natural-language request through `/api/chat` to add a whitespace helper, then drives the mission through the existing coding console API. It presents a plan, explicitly supplies each reviewed digest or CPL nonce, runs the fixed Python unit cases, publishes a fixture commit, branch and draft PR, observes exact-head fixture CI, and independently reads back one fixture completion comment. It prints the mission stages and a `RESULT` record.

Git, the bounded Python test oracle, patch verification, and the Core journal run locally. The coding worker and CPL responses are fixtures. Sandbox and GitHub receipts are scoped `TEST`. A fixture CI pass sets `acceptance_granted` to `false`. Disposable Git object IDs can change with the mission deadline.

## Use the existing API

- `GET /api/agent/coding/mission-capabilities` returns the bound repository ID and slug, workspace ID, source commit and tree, recipe digest, editable paths, supported capabilities, and fixture model. The catalog describes port readiness. Per-mission receipts report observed results.
- `POST /api/chat` requires a session token and `X-AIOA-Intent: coding-coding_mission_intake-v1`. Send `mode` set to `coding-mission`, a natural-language `prompt`, and a `mission` object with `schema` set to `aioa.coding-mission-request.v1`. The mission object carries the catalog's exact repository and source selectors and editable paths, `requested_capabilities`, `expected_deliverables`, `provider_id`, `model_id`, a zero-cost `budget`, and `deadline_at` as Unix seconds. The response contains the mission ID for readback.
- `GET /api/agent/coding/missions/<mission_id>` returns the proposed plan, required approvals, selected model, stage, validation and CPL outcomes, publication and CI evidence, collaboration receipts, blockers, and STOP availability. Evidence references carry TEST scope and are advisory.
- `POST /api/agent/coding/coding_mission_<action>` uses the same session token and the exact `coding-coding_mission_<action>-v1` intent. Requesting work, approving a reviewed plan, and dispatching an effect use different Core capabilities. Publication and the report each require a separate exact approval. An ambiguous effect requires explicit readback and stays held until resolved.

The launch script shows the complete request shape, capability and deliverable pairs, and the ordered calls. The authenticated console API is ready for frontend integration after independent acceptance.

With an existing private connection file, the installed CLI reads the same status and registry.

```sh
aioa-sparkhat mission coding coding_mission_capabilities --connection-file "$AIOA_CONNECTION_FILE" --payload '{}'
```
