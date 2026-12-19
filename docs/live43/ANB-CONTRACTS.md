# LIVE43 — HSEA and ANB contracts

The existing chat endpoint, ModelEntrypoint, WebAgentTurn, AgentUsage and Guardian remain the execution path. A single primary LLM interprets requests and proposes actions. Discovery is optional and available in Native AUTO with AIOA_AGENT_PROGRESSIVE_DISCOVERY=1. The default retains the qualified public registry's current visibility.

| Contract | Implementation used in Stage II |
| --- | --- |
| InputEnvelope | QuestionMission and ModularChat request validation, then ExactRequest and its AgentInvocationContext |
| ModelCapabilities | providers.model_capabilities, projected by ProviderManager and consumed by ModularOpenRouter |
| InfrastructureSnapshot | Existing PublicReadScope, public registry and AgentUsage projected with expiry and bounded limits |
| TaskFrame | modular_hsce, including original input and evidence scope |
| MissionGrant | Existing CoreAdmission and EffectWarrant. ModelEntrypoint ToolGrant binds wire schemas independently |
| ToolSpec | PublicReadTool, existing Commander and document specs |
| ToolProposal / ToolCall | Existing ToolCall at the provider boundary. Core decides whether the proposal can bind to the current task |
| ToolObservation | Existing assistant/tool pair with a checked data envelope and provider correlation |
| ExecutionReceipt | Existing attempt record sealed over effect, outcome, task, session, result and dispatch state |

Progressive discovery reads the authorized turn's public definitions. It reveals a subset for subsequent proposals. HSCE still checks a verbatim owner instruction, restrictions and task binding. The same executor and Guardian checks apply. The model cannot add an executor or assert a verification status.

OpenRouter is the active native AUTO transport. OpenAI-compatible, DeepSeek and local function-call envelopes use the same codec. Gemini and Anthropic normalization is covered offline. Gemini calls without correlation identifiers or with opaque provider state are held. The existing Gemini text route has no governed native execution binding. Anthropic and compatible-local native execution remain held pending adapter composition and endpoint qualification. Declared endpoint capabilities are not promoted to LIVE verification by catalog metadata.

Owner-selected research HAT guidance remains context data. The existing same-session TaskFrame provides context and source links. Native feedback uses a bounded, receipt-linked, tool-free correction. The formal Critical Prompt Loop still uses its existing CoreReadAgent and coding bindings. Its four-model-slot plan, approval, and settlement contracts would require explicit composition before use by public AUTO. Full cross-provider execution and formal CPL integration remain tracked.

The earlier exact proposal fields remain unknown. No payload reconstruction was attempted. Latent Bridge and ANB-RD-01–08 remain held.
