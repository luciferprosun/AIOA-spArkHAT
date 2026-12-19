# Alpha deployment preparation

The local template is a held preparation envelope. It tracks the existing
bounded offline OCI recipe in the separate Work checkout at commit
`a666cace751febe208add6ea858e452e41f844bd` and tree
`4a41db47eb70646c613cfc5630f559c5b8009301`. Its status applies to that
bounded inspection profile. A frozen Alpha checkout and matching build
evidence are needed for Alpha acceptance.

```bash
python3 -B deploy/rapid-alpha/validate.py
```

The validator reads the envelope locally and reports configuration validity
and outstanding gates. Fill only the immutable image reference
`registry/repository@sha256:<digest>` and the approved market identity in
a review copy. The `deployment` field holds the Nosana schema. The wrapper
also records the observer and budgeting requirements. Keep it together for
review and source provenance.

## Local Alpha image and smoke

The local recipe assembles a TEST image from the existing rootless Docker
cache. It verifies Work's image ID
`sha256:7d9f42644276fcd3335d979d0fc838371a5c4510028ddc0bccbd5acd93b44096`,
its source labels and inherited configuration, and checks the dependency
lock against the exact frozen Alpha checkout. Run preflight from that
checkout with the commit and tree supplied by the freeze record.

```bash
python3 -B deploy/rapid-alpha/qualify-local.py --repository "$PWD" \
  --commit "$CANDIDATE_COMMIT" --tree "$CANDIDATE_TREE"
```

For the authorized local smoke, add `--execute --report "$LOCAL_REPORT"`
with a fresh absolute report directory outside the checkout. The runner
exports the cached base, checks each selected OCI blob, and overlays the
exact Git archive with fixed ownership, modes and timestamps. It builds
the OCI tar twice and compares the SHA‑256 of both archives and their
platform manifest digest. It loads the identical result into the local
engine and starts it by digest with `--pull=never`. The output contains
`aioa-alpha-test.oci.tar`, the exact source archive, a per-file manifest
and the smoke report. Reproduction requires the pinned cached base and
a clean checkout at the stated commit and tree.

The smoke runs as UID/GID 10001 in a read-only root filesystem with
loopback-only networking, all capabilities dropped, no published ports,
bounded tmpfs and fresh synthetic claims. It independently checks the
copied source file hashes and runs the Alpha HTTP tests for isolation,
readiness, quota-before-dispatch, STOP and artifact reads. The result is stored
in `local-alpha-oci.json` with release `HELD`. This runner uses the
cached dependency closure and zero package installs, pulls, publishes
or remote builds. A missing cached dependency is recorded as `BLOCKED`.

## Trust and reproduction

- Keep the Core, authenticated session facade, sandbox, operator credentials,
  Memory HAT and private records on trusted infrastructure. The offline
  inspection canary uses one `SIMPLE` replica, no GPU, no exposed port and
  no environment values or secrets in the job. A separately qualified
  inference worker receives only approved inputs through the existing
  exact provider boundary.
- Work owns the OCI recipe in `AIOA_NOSANA_RELEASE`. At the frozen source,
  retain the pinned base image and wheel hashes. Use Work's existing
  `deploy/nosana/qualify-image.sh` to capture Git archive SHA, exact image
  manifest digest, SBOM, build provenance and the boot, SIGINT, lease
  restart and second shutdown receipts. Run the existing smoke as
  UID/GID 10001, with network disabled and a read-only root filesystem.
  Registry publication, staging and provider scheduling require separate
  approvals. This preparation leaves all of them held.
- On the trusted facade, exact GET `/healthz` indicates process health and
  exact GET `/readyz` indicates ability to admit a bounded mission with
  current policy and intact quota storage. Use HTTP 200 with a minimal
  status and HTTP 503 when unavailable. The present guest facade accepts
  loopback host and origin only and denies forwarded headers. Keep this
  route private. A separately qualified HTTPS edge must enforce tenant
  identity, per-session access, and denial of all operator routes.
- The exported local image runs the closed HTTP smoke as its default
  command and exits. The existing Work image is the bounded Nosana
  inspection canary. Hosted private Core, an HTTPS gateway and provider
  qualification need their own operational evidence before launch.

## Cost limits and reconciliation

- Use the **USD 9.99** planning balance pending eligibility proof. It is
  based on USD 10 purchased less USD 0.01 settled. The USD 70 invitation
  allocation, hackathon eligibility and any credit available to the
  separate inference ledger await confirmation. Reserve USD 2 for qualification,
  USD 3 for infrastructure, USD 2 for pilot missions and USD 2.99 for
  emergencies.
- Bind a single canary to an approved **USD 2.00** lifetime ceiling and a
  current all-in quote within the **USD 1.00/hour aggregate** cap. Refuse
  fresh admission when settled, reserved and pending exposure reaches
  80% of the applicable cap. Treat the emergency reserve as unavailable
  until separately authorized.
- Prepare the job with autostart disabled and `timeout=30` minutes.
  Measure readiness from dispatch and request STOP after 120 seconds
  without verified readiness. Request STOP when usage readback is lost
  or cost cannot be bounded. Preserve the original registration and
  intent. Verify a terminal provider job and reconcile usage or
  settlement before releasing reservations. Keep uncertainty held.
- Roll back by closing admission and latching existing Core STOP. Preserve
  unresolved receipts, Native69 restrictions and the UAR‑03 safepoint.
  Route subsequent allowed work only to a previously approved digest
  with compatible state.

[Work's bounded OCI recipe](../../../AIOA_NOSANA_RELEASE/deploy/nosana/README.md)
· [Nosana deployment options](https://learn.nosana.com/deployments/options.html)
· [Nosana credit accounting](https://learn.nosana.com/api/credits.html)
