# LIVE42 Stage I offline review · 2026-12-14

All 15 rows have offline implementation evidence. Formal acceptance is pending. This record grants no authority to deploy, spend, replay an effect or run a model.

## Source and test identity

- Implementation `5d47e2d5f100189bbb24aed098ce656c7f7f7986`, tree `10f2b7c12218ed86a08b2b684411391e4b51f55e`.
- Parent `02176885e15178aaee3d8f3ff1799fe3eb2fce23`. The tested change matched the committed full-index diff byte for byte. Its SHA-256 is `4c9c898a56fa3435704df721f9826d6c39a0ad0370a01321e64ca180a41f8040`.
- The existing 299-file source seal is unchanged. It omits the changed catalog module. SHA-256 of `runtime/providers/openrouter_catalog.py` is `065085e63bf6b6a34cc589b6eaf0394de7a244132adf0013d6bbca330c021c5d`.
- Each interpreter ran separately with a read-only source tree, isolated PID and network namespaces, fresh local state and pytest 9.1.1. The 78 ordered pytest node IDs matched across interpreters. SHA-256 of their UTF-8 lines with final LF is `4daacc14128fcae7481e07cdc2ae7810452ec520b233b627dfb5ce002ee6d92a`.

| Python | Selected | Passed | Subtests passed | Deselected | Failures / skips | Time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3.11.18 | 78 | 78 | 27 | 201 | 0 / 0 | 44.59 s |
| 3.12.3 | 78 | 78 | 27 | 201 | 0 / 0 | 53.44 s |

The historical `[coding]` case was run separately on the same runtime and original test before the last validator and ledger-test edits. Its unmodified assertion passed on 3.11.18 (173.19 s) and 3.12.3 (202.26 s). That earlier diff against the same parent has SHA-256 `5c6f5665eca24b58992c13105bf93ba73cfc99695846eed3027a795561524052`. This was a direct pytest run. The two earlier controller stops, incomplete compilation observations and absence of an R1/R2 session receipt remain on record.

## Findings by mission

| Mission | Offline evidence and boundary |
| --- | --- |
| LIVE42-00 | Source identity, [approved roadmap](../roadmap/AIOA_HSEA_ANB_MASTER_ROADMAP_20261213.md), append-only evidence and decision checks. The predecessor ledger SHA-256 is `81eda0d586777fd7a70a8e36a4d697e81b6d3389e90750460b87a0cbb2e2daa6`. |
| LIVE42-01 | HSCE-01, 02 and 05. A malformed task yields a field diagnostic before dispatch. One repair may preserve the effect. Changed arguments, uncovered obligations and invalid references are rejected. The READ tests check intent, consumption, acknowledgment and readback. |
| LIVE42-02 | HSCE-03 and 04. PL to EN and EN to PL preserve the failed task. A foreign session or another task's receipt cannot supply evidence. Capability explanations produce no tool dispatch. |
| LIVE42-03 | CODING-FAIL. The [original denial](HISTORICAL-CODING-RESOLUTION.md) retains UNKNOWN and blocks replay. Two historical performance holds and protected coding LIVE remain separate. |
| LIVE42-04 | D-9, D-10 and D-14 below. The [original ADR](HSEA-ANB-ADR.md) records the historical state. [The decision register](DECISIONS.json) records the current offline scope. |

### D-9 — reviewed reads

Native AUTO and Commander PUBLIC LICENSE share the existing approval path in TEST. The tests cover separate approval of a delta, continued validity of the base, denial, revocation, tampering, duplicate attempts and missing acknowledgment. The earlier evidence at `295333e` covered 91 cases and 10 subtests on each interpreter. This does not qualify the production host, UI or other Commander effects.

### D-10 — Aion 2.0

On 2026-12-14 the [Aion Labs model list](https://api.aionlabs.ai/v1/models) declared tool support for `aion-labs/aion-2.0`. The [OpenRouter endpoint](https://openrouter.ai/api/v1/models/aion-labs/aion-2.0/endpoints) advertised the AionLabs route tagged `aion-labs`, 131072 context, 32768 maximum completion tokens and only `auto` for tool selection. Listed input and output prices were USD 0.80 and 1.60 per million tokens. Catalog metadata cannot attest a completion or an account tariff.

The normalizer intersects model and endpoint limits when building a managed route. For this model, the absence of endpoint flags in a model listing cannot enable forced selection. The fixture injects the upstream tag, simulates two [tool loop](https://openrouter.ai/docs/guides/features/tool-calling) responses and checks both outgoing model IDs, provider constraints, no fallback, matching tool result ID, task identity and zero external effects. It uses the existing `task_bind` schema. The three unsupported choices fail before credential access. No real model response was captured. A successful fixture does not establish production routing, LIVE tool selection, endpoint identity or named recovery.

### D-14 — one execution loop

The same provider continuation path checks five managed TEST families, including the refusal to promote fixtures to LIVE. The earlier continuation results at `3c773de` covered 100 cases per interpreter. No additional Core, tool registry or execution permission is introduced.

## Acceptance and unresolved history

Keep the Q1 failure, its seven missing argument preimages and later LIVE failures in their original grades. Do not reconstruct or replay them. The current diagnostic tests cover new synthetic inputs. An independent review and an explicit owner disposition of the missing history remain outstanding. G5 and later LIVE gates remain outside these 15 rows.

The validator checks the five missions and their obligations before aggregate closure. For a terminal decision the reviewer must verify the referenced evidence and obtain a trusted owner reference and digest independently of the submitted ledger. The digest covers every complete row carrying that reference, keyed by obligation ID, encoded as compact sorted JSON with ASCII escaping. Pass each authenticated pair as `--verified-decision REF SHA256` with `--previous` pointing to the reviewed predecessor. The CLI compares content. It cannot authenticate the owner. Never use a digest from the candidate itself as authorization. No approval is included here.

## Reproducing the offline checks

Use the repository's isolated local test environment. Run one command at a time on each interpreter.

```sh
export PYTHONPATH=.:runtime:tests
python -B -m pytest -p no:cacheprovider -v \
  tests/test_live40_native_auto.py \
  tests/test_live42_stage_i.py \
  tests/test_d9_read.py \
  tests/test_live43_r31.py \
  tests/test_live43_r3.py \
  tests/test_live40_hsce.py \
  tests/test_live43_recovery.py \
  tests/test_provider_continuation.py \
  tests/test_managed_openrouter_route.py \
  tests/test_openrouter_catalog.py \
  -k 'aion or catalog_intersects or live42_stage_i or d9_read or test_f6 or test_f2_byte_offsets_cover or test_via_repair_has_correlated or test_bad_reference_is_terminal or test_capability_does_not_displace or test_task_binding_rejects_foreign or test_cannot_use_an_old_read or test_tool_grant_cannot_override or test_commander_holds_mismatched or test_managed_round or test_fixture_route_never_live or test_managed_openrouter_route or test_authenticated_discovery or test_rejects_malformed_and_credential_bearing_projection or test_latest_alias_and_conditional_pricing'
python -B -m pytest -p no:cacheprovider -v \
  'tests/test_native_openrouter_composition.py::test_native_listener_composition_binds_one_protected_graph[coding]'
```
