# Unified Live 24 start, stop and rollback

The release target is `127.0.0.1:40917`. Qualification uses `127.0.0.1:40920` with a disposable state root. Run these commands as the service owner in a foreground terminal with shell tracing off. The implementation grant covers offline qualification. Starting 40917 requires a separate owner cutover grant.

## Prepare the release

The supplied source is `69086d2f8b8ddb6a07f1e68d7397ffc7826f5c68` with tree `c628fe2a751f646a45582ca548d70135eef68773` and parent `49ed9d9e01b73237a6ef5f2484490691dc7eed7f`. The workspace's `evidence/aioa-unified-live-24` directory holds the release patch, its digest, the candidate tree and the offline test records. The workspace Git metadata was read-only. Complete the following steps only where the owner has authorized writing Git metadata for this branch.

From the isolated checkout, with `control` set to the absolute evidence directory:

```bash
git rev-parse HEAD 'HEAD^{tree}' HEAD^
(cd "$control" && sha256sum -c SHA256SUMS)
candidate_tree=$(sed -n 's/^candidate_tree=//p' "$control/identity.txt")
```

The implementation files are already applied in the mission checkout. For a fresh, owner-authorized checkout at the exact source SHA, use `git apply --index "$control/unified-live-24.patch"`. For the mission checkout, stage only the affected paths listed in `$control/affected-files.txt`. Before committing, require `git write-tree` to equal `$candidate_tree`. Record the local commit SHA, tree and parent with `git rev-parse HEAD 'HEAD^{tree}' HEAD^` and verify the parent is the supplied source SHA. Keep the evidence directory outside the release. The launcher requires a clean checkout with the reviewed tree and checks for untracked files.

## Qualify on 40920

Use the clean candidate as `$release`. Check RAM, swap activity, disk and CPU PSI before starting it, then check whether 40920 is free.

```bash
free -h
vmstat 1 2
df -h "$release" /tmp
cat /proc/pressure/cpu
ss -H -ltnp '( sport = :40917 or sport = :40920 )'
umask 077
candidate_root=$(mktemp -d /tmp/aioa-live24.XXXXXXXX)
mkdir -m 700 "$candidate_root/state" "$candidate_root/workspace"
python3 -B - "$candidate_root/state/operator.env" <<'PY'
from pathlib import Path
import secrets
import sys
with Path(sys.argv[1]).open('x') as stream:
    stream.write('AIOA_QUESTION_TOKEN=' + secrets.token_hex(32) + '\n')
PY
sh "$release/deploy/unified-aioa/launch.sh" "$candidate_root" "$candidate_tree" --candidate
```

Set `candidate_root` and `release` in the second terminal to the same paths used in the launcher. The local-only probe checks authentication, chat-mode wiring, the Spark Browser connection, held GitHub publication, and held CPL. It uses cached readiness and makes no catalog, model, GitHub or browser request.

```bash
python3 -B "$release/deploy/unified-aioa/probe.py" "$candidate_root/state" --port 40920 --local-only
```

Stop the candidate with Ctrl+C in its terminal. Confirm its process has exited and 40920 has no listener. Preserve the probe output and release identity before removing the exact disposable directory created above. Keep the old service stopped and its state in place throughout qualification.

## Start the canonical runtime

After successful host qualification and a separate owner cutover grant, identify the prior 40917 launch command or service, its original release and private root, and the supported method to resume it. Record these privately and verify there are no in-flight turns or effects with uncertain stop status. Verify 40917 and 40920 are free. Use only the distinct, owner-provisioned Unified private root with mode-0700 `state` and `workspace` directories and its existing owner enrollment. The production process reads `state/operator.env`; keep the credential in the existing protected store.

```bash
sh "$release/deploy/unified-aioa/launch.sh" "$private_root" "$candidate_tree"
```

In a second terminal, run the local-only probe on 40917 and verify the listener is loopback-only and owned by the new process. Record the observed configuration and status. If the owner elects to qualify a real model later, the existing `probe.py --live-model` performs one billed generation and requires a separate exact grant. The deployment template remains available for a separately authorized service installation.

The OpenRouter picker lists observed exact models. The H23 Llama route is searchable by its usual aliases. OpenAI-compatible Llama requires an owner-configured HTTPS endpoint and key through `OPENAI_COMPATIBLE_BASE_URL` and `OPENAI_COMPATIBLE_API_KEY`; the picker exposes it for Direct Chat with its own conversation history. The managed Coding and CPL paths retain their existing route and approval contracts.

The GitHub Agent provides owner-scoped public reads. The existing coding workspace can display a held publication preview. Selected-patch and standalone PDF publication require an independently enrolled owner approval key bound to the exact source, Core instance, device and admission generation, plus a Guardian transaction that checks the exact target, operation, warrant, epoch and expiry and consumes the approval nonce once. The existing possession challenge and protected review verifier are fixture evidence. Polkit, Guardian, STOP and independent readback remain required.

Spark Browser public navigation uses the anonymous HTTPS broker and its same-origin document flow. Owner login uses a separate owner-controlled profile and remains held in the Unified interface. A live owner-login binding needs the guarded `OwnerBrowserSession`, explicit handover and the existing owner egress boundary. Live Chromium and private profiles are outside this qualification.

## Roll back

Stop the new foreground process with Ctrl+C, or use the exact new unit's normal graceful stop if it was installed under separate authorization. Confirm its process and listener have exited. Keep the new state and evidence intact. Recheck for in-flight or unknown effects before any retry or rollback start. With owner approval, start only the preserved prior 40917 service using its recorded original launch command or unit and its original release and state. Verify its owner, loopback listener and existing health check. Retain both release trees and state directories.

## Mission status

- **OFFLINE_PASS** applies to the fixture and policy tests listed in the evidence directory for the candidate tree.
- **LIVE_NOT_VERIFIED** applies to real model inference, GitHub network effects, and Chromium.
- **READY_TO_START** requires a clean owner-reviewed candidate commit and successful host-local qualification on 40920.
- **BLOCKED** applies to this session's local commit and socket startup. Git metadata is read-only and the sandbox denied socket creation with `EPERM`. Production activation and remote publication remain held.
