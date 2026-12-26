# UAR-00 Semantic Adapter Audit

## Baseline and decision

The four lanes audited `feat/acr-02-governed-github-publication` at ACR-05 commit `3ce00dd437e87f32215f477f18f9d7ae0855d25e`, tree `75cb343c6e1d00761231e6580917dcbfa2175b92`. ACR-04 remains the direct parent `e0825068340f5a1eb0f5acda4714220759d511bf`, tree `0271f98432781ce4520a8b9d4ccccb7ce48b1520`. The protected local main ref resolved to `26af7a011918a3a553c36fea5a491f7e535f4f3e`.

The retained ACR-05 bundle and test evidence passed checksum and Git bundle verification. A fresh exact-tree Python 3.12.3 smoke run passed 27 tests across intake, owner authority and authenticated HTTP. The baseline one-Core gate and tracked source-provenance gate also passed. The recovered checkpoint provides the existing Muse, Core, coding, CPL, GitHub, CI, collaboration, Memory HAT, status, STOP and recovery integration in the TEST profile. Hosted certification and independent acceptance remain pending.

**Decision** — `SELECTIVE_PORT_REQUIRED`. Extend the canonical ACR capability projection with versioned built-in metadata and bind the digest to existing scoped Core decisions. The assessed port is compatible within the ACR TEST profile.

## Lane A — Historical contracts and provenance

The pinned R3.2 commit `12ceb5a757a3b52f06323dccbd841750d641f75f` has tree `aca28b72e9952533f47e7f7e5ff7f93c2504b44f`. Its direct parent R3.1 `3dcd8f326053ed15706817413514371e040bb877` has tree `7b312067be528b703c8381e56265fa7cc2b00038`. Both exact objects were available locally. The named historical branch was absent from local refs and cached remote-tracking refs.

| Historical path | Git blob | Lines |
| --- | --- | ---: |
| `runtime/execution/adapter_manifest.py` | `5d4eb50096b98b535095fc84ea5581713eed74` | 1549 |
| `runtime/execution/adapter_manifest_registry.json` | `8eeeeb7d0296fa7ece7d1e9df2bb1ec6be4e34d1` | 6 |
| `runtime/execution/canonical_serialization.py` | `f9bba84e193f22a6c2fe54e7d05b017814bc64fd` | 226 |
| `tests/test_adapter_manifest_registry_1a.py` | `ad2ccb2a69e70c4566cc0b7db5fea71ff2b7193f` | 1134 |

The R3.2 JSON registry and its trusted implementation identity map are empty. The canonical empty-registry digest is `f0730a88e2884cb3343cb0a29b4a088f76517883ef5ccdacf8d6c2e649804872`. The audit verified the handoff and freeze chain and inspected the 79 historical tests statically. The historical branch was analyzed by object and stayed outside the active worktree.

| Classification | Contract and disposition |
| --- | --- |
| `ALREADY_PRESENT` | Provider selection and implementation scopes live in `runtime/providers/coding_contracts.py`. Sandbox recipes, MCP allowlists and GitHub operation validators already close their respective command, argument and effect surfaces. |
| `SEMANTIC_EQUIVALENT` | The current capability projection reports advisory readiness. Resource fingerprints, strict JSON parsing, current canonical hashing and immutable retained records cover bounds and integrity in their existing domains. |
| `SELECTIVE_PORT_REQUIRED` | Recover adapter identity/version, implementation fingerprints, closed capability declarations, schema references, destination and filesystem bounds, credential references, resource limits, evidence/redaction/audit rules and source provenance. Carry their canonical digest into ACR owner decisions. |
| `SUPERSEDED` | Use current signed Core admission, warrants, intents, reservation accounting, evidence chaining and liability settlement in place of historical execution contracts. |
| `INCOMPATIBLE` | The old standalone registry, generic resolver, wire digest, repository identity and timeout-denial semantics cannot replace the active ACR contracts. Possible delivery must retain `UNKNOWN / HELD` and independent readback. |
| `MISSING` | ACR-05 has no historical `runtime/execution` tree or shared ACR adapter metadata digest. Historical assets remain available by their exact Git objects. |

The historical loader checked source coverage in one direction and read the complete file before bounding its size. The recovered validation must bound input before parsing and require an exact trusted identity set.

## Lane B — Current inventory and dependency graph

The [structured inventory](UAR00_ADAPTER_INVENTORY.json) records 70 adapter implementations and port boundaries and 49 registry, policy and catalog records. It gives source paths, existing registries or selectors, contracts, authority, credential and access boundaries, STOP and recovery, evidence, coverage, wiring and readiness. Aliases, transport helpers, registry rows and historical Native records are outside the adapter counting boundary.

| Family | Boundaries |
| --- | ---: |
| Model providers | 11 |
| GitHub | 5 |
| MCP | 3 |
| Filesystem | 6 |
| Sandbox and fixed processes | 8 |
| Coding and testing | 8 |
| Memory and persistence | 10 |
| Native | 9 |
| Muse and web | 5 |
| Mobile | 5 |

The inventory identifies overlapping views over provider and coding selections, native tools and brokers, MCP allowlists and typed catalogs, sandbox recipes and fixed processes, GitHub route purpose maps and mission readiness, and Memory HAT parser/storage catalogs. Their owners enforce different constraints. The compatible port extends the existing ACR capability projection. All route selection and transport ownership stay with current Core bindings.

## Lane C — Core authority and lifecycle

| ACR family | Canonical route and evidence |
| --- | --- |
| Repository inspection | `CoreCodingMission._inspect` validates the enrolled source under its target guard, claims the signed stage and retains exact inspection evidence. Coding START requires that evidence. |
| Commit, branch and draft PR | `CoreCodingPublication` binds the accepted TEST CPL artifact to one create-only `ArtifactGitPlan`. `CoreRemoteGitRoute` and `CoreServiceGuard` enforce the owner decision, exact warrant, durable START and one-use step markers. Independent GET verifies the whole effect. |
| CI observation | `CoreCodingCI` uses a bounded fixture GET and exact `GitHubCITarget`. The Core checks repo, PR, head/tree, required policy, workflow, check and attempt. Diagnostics are sanitized advisory evidence. |
| Issue, comments and review replies | `CoreGitHubCollaboration` uses the scoped read and write bindings, an exact `CollaborationPlan`, the existing owner decision and warrant, intent/ACK and independent GET. The unified mission currently publishes its separately approved report to the exact published PR. |

The existing signed mission plan and stage claim already include a `resource_digest`. Publication and collaboration also sign exact owner proof envelopes. These seams support prospective manifest binding without changing the operation ID, warrant dialect or receipt format. Preserve authenticated status, STOP and GET-only reconciliation against original evidence. The active Native-qualification boundaries, liability gates and TEST/production separation are required throughout.

## Lane D — Compatibility and verification

Use `runtime/memory_patch/contracts/serialization.py` for deterministic SHA-256 and `runtime/mobile_gateway/wire.py` for bounded duplicate-key-safe JSON. Use fixed source fingerprints and the existing per-route typed schemas as the actual contracts. Packaged Python module data can extend the existing authenticated `coding_mission_capabilities` projection without a separate config file, loader, registration API or process. The projection stays advisory. Its metadata must be incapable of selecting code, commands, credentials or endpoints.

Verify the manifest with closed-field and identity tests, source-drift and stale-decision tests, and existing Oracle-backed GitHub, STOP, liability, TEST-scope and readback scenarios. Run the ACR regressions serially under `umask 077` with the pinned Noble interpreter and sealed-Git protections. Recheck the committed source-provenance and one-Core policies. Canonical snapshot availability and independent acceptance are separate gates.

## Audit scope note

One early broad historical Git search triggered automatic object downloads into the existing partial-clone cache. The process was stopped, and subsequent historical object reads explicitly disabled lazy fetching. The local refs, ACR-05 checkout and `FETCH_HEAD` remained unchanged. No remote write was made.
