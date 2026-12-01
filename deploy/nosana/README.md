# AIOA spArkHAT on Nosana

This branch qualifies the existing Core container and the exact CPL contract in an offline profile. The test drives one draft, three structured reviews, and one revision over a loopback-only transport. Every request binds the Qwen model ID, and the fixture reports zero cost. The container runs the existing bounded Core read launcher. The public WebApp composition, live inference, GPU worker and public ingress are pending.

## Build evidence

From a clean candidate checkout run `bash deploy/nosana/qualify-image.sh /absolute/path/to/new-evidence-dir`. The first authorized push of the release branch triggers the GitHub Actions qualification on the exact pushed SHA and verifies its tree. Manual runs require explicit SHA and tree. The build context is assembled from Git and excludes workstation files. The build exports OCI, extracts SPDX and BuildKit provenance, binds both attestations to the amd64 manifest and smoke-tests the exact image with an isolated network. Local output contains the OCI archive. GitHub Actions retains the evidence JSON only. A published redigest or signed attestation remains a separate release step.

`canary.template.json` is a no-autostart template for an optional Docker pull and runtime smoke on Nosana. Substitute an independently verified image reference by digest after publication and provider approval. The template creates no GPU workload or exposed port. Confirm platform validation with the final image digest before any approved job is created.

## Qualification gates

- In a separately approved paid protocol probe, pin the model and verify model identity, usage accounting including reasoning, true output caps, review JSON schema support, error framing and response-size limits.
- Before a public CPL run, bind the five dispatch stages to the existing Core authority and durable shared reservations. Reconcile STOP, interrupted delivery, restart and account-wide usage. Preserve the USD 20 reserve and unknown liabilities.
- Qualify public session isolation and Memory HAT scope against a separate trusted state root. Gate administrative, shell, Native and GitHub mutation capabilities. Set up an approved ingress and TLS for the public origin.

## Rollback

Stop admitting new sessions and latch STOP. Read back in-flight work and preserve unresolved reservations as HELD. Reconcile provider status and usage before releasing any reservation. Route the approved ingress to the last independently qualified digest and compatible state schema. At the first launch, send traffic to a maintenance page until the trusted service is requalified. Preserve the UAR-03 savepoint without replaying historical effects.
