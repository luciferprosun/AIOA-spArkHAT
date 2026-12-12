# Plain Chat in private Mission Control

The private owner model-control profile opens in **Plain Chat**. The conversation, main model selector, and Mission Composition panel also serve the optional Critical Prompt Loop (CPL). **Wyślij / Send** runs one local fixture request when **TEST** is selected. **LIVE** previews the proposed route and leaves the message in the composer with the current hold reason. Provider execution remains HELD.

The preferred proposal is `qwen/qwen4-35b-a3b`. The built-in, pinned Qwen proposal can exercise the local fixture with an empty catalog cache. When a catalog is available, Core binds its revision, selected model and route. Other exact IDs remain selectable as proposals. The existing Liquid fixture route is available only when explicitly selected with a current, enrolled binding. A catalog entry alone cannot qualify execution.

## Context and evidence

Each Plain Chat request has one system message, up to three chronological user/assistant pairs from completed turns in the same session and scope, and the current user message. The previous pairs carry their trace hashes. Each previous user message contributes up to 600 UTF-8 bytes and each previous answer up to 900. Memory HAT is on by default and can be toggled for Plain Chat. The German Law profile adds the existing dated reference registry. CPL continues to include its session HAT and most recent completed exchange. The transcript and the CPL evidence stay available when switching modes.

Plain Chat returns advisory text through the existing conversation view. It reads no tools and carries no action authority. The trace stores prompts, bounded context, state transitions and fixture evidence in the existing private state directory. Knowledge promotion uses the existing Memory Patch review and approval path.

## Request and dispatch

`POST /api/chat` accepts `mode: "plain"`, `execution_scope: "TEST" | "LIVE"`, `prompt` and `model_selection` containing the exact `primary` ID and `catalog_retrieved_at`. An empty cached catalog uses null for that revision in the pinned local TEST. `memory_hat` and `knowledge_profile` select the optional context. The existing private HTTP checks protect proposal, nonce, status and cancellation endpoints.

The `direct-chat-v1` plan binds the browser session digest, exact model, proposed upstream, catalog and route hashes, context, message roles, request digest and fixed limits. The shared worker appends one `ANSWERING` dispatch marker before the fixture POST. It checks the current cached model and quote again at the send boundary. The fixture derives its answer from the current input and preceding user message. The trace identifies the local fixture invocation and the requested model. Actual provider identity and billing are unavailable in TEST.

| Direct turn bound | Value |
| --- | --- |
| Current message | 4,096 UTF-8 bytes |
| Input admission | 16,384 UTF-8 and framing units |
| Paid output ceiling | 512 visible and reasoning tokens combined, subject to provider qualification |
| POST response and timeout | 65,536 bytes and 20 seconds |
| Entire turn | 30 seconds, including the bounded settlement readback in the paid wire contract |
| Generation attempts | 1 |
| TEST cost | USD 0 |

The TEST nonce starts only the exact local plan. STOP, an expired plan or a changed binding can stop the attempt before POST. Cancellation and timeout retain evidence of any possible dispatch. Restart interrupts unfinished plans and refuses their nonces. The browser reads the original run after an uncertain acknowledgment.

## Paid Qwen boundary

The one-stage profile uses the same `quote_paid_turn` and `prepare_paid_stage` contracts as the five-stage profile. The prepared POST pins OpenRouter and Alibaba, requires parameters, carries the reviewed rate caps and has one nonstreaming choice. The existing all-in calculation includes cache, fixed and extra fees, tax and rounding. The settlement codec requires the original generation ID, matching usage and billed cost, and a separate bounded readback. The Governor retains the reserved exposure for dispatched or uncertain requests. The published-rate estimate of USD 0.001413120 at the recorded tariff is indicative. Verified spend and any approved budget remain unavailable.

The production platform entry `open_protected_endpoint` remains closed. `CoreReadAdapter` can verify a direct plan as a proposal using the existing Core and Governor. Its `accept_handoff` still holds the effect. LIVE requires an authenticated, fresh owner grant bound to the exact plan and budget, a protected same-Core handoff, an acknowledged durable Governor and Guardian dispatch fence, and qualification of the exact provider route and complete billing. The service and both provider dispatch boundaries reject LIVE direct chat before resolving a service credential or creating a connection.
