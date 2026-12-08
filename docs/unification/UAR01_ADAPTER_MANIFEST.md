# UAR-01 ACR adapter manifests

The authenticated `coding_mission_capabilities` response includes `github_adapter_manifests`. Its four versioned declarations cover nine capabilities and feed the existing readiness projection. `authority` is `NONE`, `scope` is `TEST`, and `production` is `DISABLED`. The HTTPS destinations describe request envelopes used by the registered offline transports. Core continues to own all route selection, credential release and effect admission.

| Declaration | Existing binding |
| --- | --- |
| `acr.repository-inspection` | Inspect the host-enrolled local export, anchored to the exact source commit and tree. |
| `acr.github-publication` | Create the commit, new branch and draft PR as stages of one reviewed `ArtifactGitPlan`. |
| `acr.github-collaboration` | Create an issue, add an issue or PR comment, or reply to a review conversation via the exact `CollaborationPlan`. The unified mission also uses this binding for its separately approved report. |
| `acr.github-ci` | Observe the exact enrolled or published PR head and tree under its required-check policy. |

The schema names refer to the current strict request and result contracts. Repository, host, permission and filesystem declarations describe the bounds enforced by those routes. A detached catalog passes validation only when its bounded strict JSON matches the complete set of source-controlled declarations and their checked implementation pins.

## Source pins and authorization

Each pin is the existing Core canonical SHA-256 of `{"schema":"aioa.acr-adapter-source.v1","files":{path:raw_file_sha256}}` for the declared packaged source files. Each manifest digest covers the entire declaration except `manifest_sha256`. The declared paths document the fingerprint's scope. Changes to those files require an updated, reviewed pin and fresh exact-source verification.

The PR #95 integration updates the affected declarations to version 2. Versions
are explicit. An omitted version selects the current built-in declaration and
an explicit old version is rejected for prospective authority. All prior
transports, permissions and production-disabled settings remain in force.
Earlier signed approvals stay available as historical evidence and cannot
authorize a new effect against a version 2 binding.

The existing signed mission resource digests incorporate the applicable manifest digest. Core rechecks owner plans before approval and stage resources at use. The signed publication and collaboration approvals also carry the digest and enforce it before new remote release, including the serialized START transaction. Policy and source drift therefore deny prospective effects under stale decisions.

The original operation IDs, warrants and receipts remain the basis for readback. A pre-UAR approval or a changed manifest leaves historical evidence inspectable and STOP available. An unresolved intent can still receive its explicit independent GET reconciliation using the original evidence. Any new attempt requires a fresh reviewed Core decision under the current manifest and remains subject to duplicate and liability checks.

The detailed [UAR-00 audit](UAR00_SEMANTIC_ADAPTER_AUDIT.md) records the historical lineage and compatibility decision. Native69 remains `UNKNOWN / HELD`, production Native is `DISABLED` and Native S1/S2 are `NOT_QUALIFIED`.
