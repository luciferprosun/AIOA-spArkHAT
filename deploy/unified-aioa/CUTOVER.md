# Unified AIOA private host cutover

The canonical URL is http://127.0.0.1:40917/. Run this on the host as the existing service owner, from a terminal with shell tracing off. Use the reviewed AGENT-07 tree ID, patch and AGENT-06 checkpoint bundle in the accompanying control directory. Port 40920 is for the verified candidate only.

## Stage the reviewed release

Set `control` to the absolute AGENT-07 control directory. Use a fresh release directory. If it already exists, compare its clean Git tree to the reviewed tree before using it.

```bash
set -euo pipefail
umask 077
(cd "$control" && sha256sum -c agent06-checkpoint.sha256 agent-07.patch.sha256)
tree=$(awk -F= '$1 == "feature_tree" {print $2}' "$control/agent-07-tree.txt")
[[ $tree =~ ^[0-9a-f]{40}$ ]]
release="$HOME/.local/share/aioa-unified/releases/$tree"
private_root="$HOME/.local/state/aioa-unified"
legacy_state="$HOME/codex-work/AIOA-MOD-01.20261206-A/host-live-ef12254/state"
test ! -e "$release"
mkdir -p "$release"
git -C "$release" init -q
git -C "$release" bundle verify "$control/agent06-checkpoint.bundle"
git -C "$release" fetch "$control/agent06-checkpoint.bundle" refs/heads/checkpoint/agent-06-sequential-swarm
git -C "$release" checkout -q --detach FETCH_HEAD
test "$(git -C "$release" rev-parse HEAD)" = 1c6d8ef9ff1830ef67602a4d43a53e414bf6fd66
git -C "$release" apply --index "$control/agent-07.patch"
test "$(git -C "$release" write-tree)" = "$tree"
git -C "$release" commit -m 'Consolidate the private AIOA runtime'
test "$(git -C "$release" rev-parse 'HEAD^{tree}')" = "$tree"
test -z "$(git -C "$release" status --porcelain --untracked-files=all)"
mkdir -p "$HOME/.local/state"
python3 -B "$release/deploy/unified-aioa/prepare_state.py" "$private_root" "$legacy_state"
unitdir="$HOME/.config/systemd/user"
mkdir -p "$unitdir"
test ! -e "$unitdir/aioa-unified-live.service"
sed "s/@TREE@/$tree/g" "$release/deploy/unified-aioa/aioa-unified-live.service.in" > "$unitdir/aioa-unified-live.service"
systemd-analyze verify "$unitdir/aioa-unified-live.service"
systemctl --user daemon-reload
```

The stable state is `$HOME/.local/state/aioa-unified/state`. The workspace is `$HOME/.local/state/aioa-unified/workspace`. Both use mode 0700 and the owner is the existing service account. Setup installs the current operator credential once as a private file and checks an existing credential for an exact match. The existing OpenRouter reader still uses its two private host stores. Leave all older state in its original paths. The rollout starts with a fresh journal and does not import candidate files, login sessions, pending approvals, or effects.

## Recheck and preserve rollback material

Do this immediately before any stop. The three exact active services must match their loopback sockets by PID and UID on the host. Require an authenticated and successful 40920 candidate report for the reviewed tree and confirm that the candidate has since released its listener and writer. Ask the owner to pause new submissions in the three older interfaces for the cutover window. Check active sessions and state for running turns, missions, approvals or effects. For a `CLAIMED` turn, check its matching worker or mission state and preserve existing unknown outcomes. Abort the cutover on an unresolved active operation, unexpected socket, different service identity or changed credential source.

```bash
units=(aioa-direct-chat-live.service aioa-agent01-preview.service aioa-agent02-preview.service)
ss -H -ltnp '( sport >= :40917 and sport <= :40920 )'
systemctl --user show "${units[@]}" -p Id -p ActiveState -p MainPID -p FragmentPath -p DropInPaths -p UnitFileState
loginctl show-user "$(id -u)" -p Linger -p State
```

Expected fragments are the 40917 user unit and the two 40918/40919 transient units. Confirm that the old 40917 service is enabled and there are no drop-ins, as in the verified starting inventory. Open the protected launch metadata locally to confirm the state paths and how to restore all three units. Keep the original process and launch metadata in owner-private host storage. If effective settings differ from the expected fragments, preserve and review the difference before proceeding. Keep any credentials out of terminal output and coordinator artifacts.

```bash
rollback=$(mktemp -d "$private_root/rollback.XXXXXXXX")
ss -H -ltnp '( sport >= :40917 and sport <= :40920 )' > "$rollback/listeners"
for unit in "${units[@]}"; do
    systemctl --user show "$unit" -p Id -p MainPID -p ActiveState -p FragmentPath -p DropInPaths -p UnitFileState > "$rollback/$unit.metadata"
    fragment=$(systemctl --user show "$unit" -p FragmentPath --value)
    test -f "$fragment"
    install -m 600 "$fragment" "$rollback/$unit"
done
(cd "$rollback" && sha256sum -- "${units[@]}" > unit-fragments.sha256)
```

Record the rollback path privately. The original source and state stay in place. The two transient services can be restored using their saved effective fragments if systemd has unloaded them, as described below.

## Switch the canonical port

Use the owner’s cutover grant for these exact three services. Stop only the old 40917 service first. The other previews keep serving through the new service’s verification. Run the authenticated probe from the host, including one project-billed generation with the verified exact model. Capture stdout from the probe in the private control directory if evidence is needed.

```bash
systemctl --user stop aioa-direct-chat-live.service
if ! systemctl --user start aioa-unified-live.service ||
   ! python3 -B "$release/deploy/unified-aioa/probe.py" "$private_root/state" --live-model openai/gpt-4.1-mini; then
    systemctl --user stop aioa-unified-live.service
    systemctl --user start aioa-direct-chat-live.service
    exit 1
fi

if ! systemctl --user restart aioa-unified-live.service ||
   ! python3 -B "$release/deploy/unified-aioa/probe.py" "$private_root/state"; then
    systemctl --user stop aioa-unified-live.service
    systemctl --user start aioa-direct-chat-live.service
    exit 1
fi
ss -H -ltnp 'sport = :40917'
systemctl --user show aioa-unified-live.service -p ActiveState -p MainPID -p FragmentPath
```

In an ordinary browser at the canonical URL, verify the existing `operator` login, the default Direct Chat and all four mode controls. Compare the 40917 socket owner and PID to the new unit. Verify the paid receipt is still present in the new state after restart and no additional turn or effect was dispatched. If a probe, login, writer or listener check fails, roll back while both previews are still serving.

After successful checks, disable the old boot entry to avoid a 40917 bind conflict. Enable the new service under the existing user manager, then recheck the preview identities and idleness and stop just those previews.

```bash
systemctl --user disable aioa-direct-chat-live.service
systemctl --user enable aioa-unified-live.service
systemctl --user stop aioa-agent01-preview.service aioa-agent02-preview.service
ss -H -ltnp '( sport >= :40917 and sport <= :40920 )'
systemctl --user show aioa-unified-live.service -p Id -p ActiveState -p MainPID -p UnitFileState -p FragmentPath
```

There should be exactly one listener in that range on 127.0.0.1:40917. Check the stopped services released their writer locks using a read-only nonblocking lock test on the existing lock files. Confirm the login and this listener from outside the development session before marking Unified AIOA ONLINE. When `Linger=yes`, the existing user manager can start the enabled unit at boot without login. Otherwise it starts with the user manager at login. Leave the existing setting in place.

## Roll back on a failed cutover

Stop and disable only the new unified unit, then restore the old canonical service. Restore a preview only if the cutover stopped it. Keep the failed unified state and workspace for readback.

```bash
systemctl --user stop aioa-unified-live.service
systemctl --user disable aioa-unified-live.service
systemctl --user enable aioa-direct-chat-live.service
systemctl --user start aioa-direct-chat-live.service
```

Open 40917 and verify the original owner login and chat. If a preview is now inactive, first check whether its original transient fragment is still loaded. If so, start that exact unit. If systemd garbage-collected it, verify the stored checksum, confirm the preview name is unclaimed, and restore only the matching saved fragment as an owner-private runtime unit.

```bash
(cd "$rollback" && sha256sum -c unit-fragments.sha256)
runtime_units="${XDG_RUNTIME_DIR:?}/systemd/user"
mkdir -p "$runtime_units"
# Execute only for the exact superseded preview that was stopped and unloaded.
test "$unit" = aioa-agent01-preview.service || test "$unit" = aioa-agent02-preview.service
test ! -e "$runtime_units/$unit"
install -m 600 "$rollback/$unit" "$runtime_units/$unit"
systemctl --user daemon-reload
systemctl --user start "$unit"
```

Verify the restored preview’s loopback socket and authenticated UI. The runtime copy is for rollback within the current user manager lifetime. Keep the preserved fragment for reconstruction after a reboot if needed.

## Owner access and persistence

Use browser Basic authentication with username `operator` and the existing password from your password manager. If needed, open `$HOME/.local/state/aioa-unified/state/operator.env` directly in a trusted local editor and use the value of `AIOA_QUESTION_TOKEN`. Enter it only in the browser login dialog. The credential, module settings, turn journals and committed workspace revisions survive a regular restart. Browser session tokens, chat context, enrolled document sessions and session Memory HAT contents require a fresh session. Mission recovery from the initiating browser can display the journal read-only. Pending approvals are fenced and never replayed.
