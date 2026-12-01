# AIOA spArkHAT on Nosana

This branch qualifies the existing bounded offline Core and a separate status-only ingress facade. The separate CPL tests use synthetic loopback traffic. Live inference, public TLS, authenticated user sessions and production rollout have their own acceptance gates.

## Frozen build and observations

Run `bash deploy/nosana/qualify-image.sh /absolute/path/to/new-evidence-dir SOURCE_SHA SOURCE_TREE` from the exact clean worktree. The GitHub Actions workflow runs on an authorized release branch push. The Git archive digest and individual inputs are bound to OCI labels and the release manifest. The same frozen archive supplies the evidence verifier and smoke scripts. The SBOM and unsigned BuildKit provenance identify the actual amd64 manifest as their subject.

The smoke runs the OCI default command from the verified OCI index and selected amd64 manifest as UID/GID 10001, with network disabled, a read-only root filesystem, a private state volume and no published ports. It observes bounded Core readiness and route denials, sends SIGINT with Docker STOP, records exit status, restarts on the same volume, observes the same lease inode being held again and stops cleanly a second time. The release manifest requires the resulting smoke receipt and captures its digest.

## Closed ingress and staging

The optional ingress binds only to 127.0.0.1:4318 and serves exact anonymous `GET /healthz` with a minimal projection. It uses a fixed local Core status request without forwarding client headers, credentials, query strings or paths. It returns 503 when bounded Core is unavailable. The image default command remains the Core. On a trusted staging host run the ingress in the Core network namespace and keep Core port 4317 private. An approved TLS edge must enforce request timeouts, header bounds and rate limits, expose only the facade route, and pass the final end-to-end TLS and route-denial checks before any public release. The facade provides offline status only.

The Nosana canary template uses the image default command, no exposed port, no GPU, one replica and no autostart. After registry publication approval, substitute the verified image digest and validate the final definition. Separately approve creation and scheduling. Use provider job logs to verify the launcher readiness event, then explicitly stop the canary and verify terminal status and any settlement. Registry support, provider-side default command and STOP remain provider-side checks.

## Rollback

Close admission at the edge, latch STOP through the existing authority and preserve unresolved effects as HELD. Reconcile provider status before releasing reservations. Route to the previous approved digest and compatible state schema or use the maintenance response. Preserve the UAR-03 savepoint and the Native69 restrictions.
