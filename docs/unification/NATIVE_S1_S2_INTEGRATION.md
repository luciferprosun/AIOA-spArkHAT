# Native S1/S2 integration checkpoint

This checkpoint integrates selected production code from the public Native branches into the current Core. The role and storage APIs are opt-in. The existing Core publication route and normal application startup do not register a Native S1/S2 host launcher.

| Source | Recovered implementation |
|---|---|
| PR #84, `436070d39893e20a1e3462aca9bff5de4c8b7d23` | Typed role, mount and directory pins and the shared read-only Core repository identity. The private repository check uses the same fixed traversal limits and ownership rules as before. |
| PR #86, `7e5a3ef0858b0c5238a696d1a2051a6503a0c590` | The one-shot writer closure, role-bound START schema, persistent volume schema, challenge-bound writer admission, cold successor verification and fenced NBD data path. |
| PR #90, `dc48be8f6dadea129718ed6ff8f3941ce8ad01d1` | Checked for the combined deployment and coding role graph. Its launch path is deferred pending the current Core join below. |

## S1

The role-bound schema verifies the original request challenge against metadata that includes the storage digest. Role readback also checks the exact ref, repository and ref-parent pins. The existing fixture decoder continues to accept its own schema. A signed Core query goes to the pinned verifier peer. The verifier checks the original writer's pidfd closure evidence and matches the signed completion to fresh physical observations before returning a report. Core settlement remains under its existing authority.

The systemd roles, cgroup activation, broker mutation path and cold task bootstrap require a current composition. In particular, the current `NativeQualificationPort.metadata` creates the fixture START and `sequenced_boundary` captures the fixture binding during final release. The role deployment must produce and revalidate the role-bound START from this same authoritative transaction, preserve the current Guardian target guard, pins, typed coding and final Git reconciliation paths, and prove that the provisioned policy confines each role. The historical launcher assumes a distinct host composition and repository plumbing.

## S2

The controller catalogue serializes attach, I/O and generation rotation. Each attachment credential is consumed, including when the attach reply is lost. Cold generations open a read-only descriptor and the operation checks current posture inside the same serialized transaction before any write. The NBD adapter advertises that posture. The domain check compares the exact pinned XML, Unix backend and attached generation and requires the cold VM disk to declare read-only. Management writer readback signs only the armed, attached writer generation.

Cross-boot readback binds the original START, signed completion, durable closure, volume identity, generation and current Core policy epoch to the existing signed management receipt verifier. An invalid or incomplete proof cannot yield a supported settlement. The archived full guest/controller entrypoints need a qualified launch composition. The older guest requires a writable persistent mount, which is incompatible with a cold read-only NBD successor. This checkpoint carries the portable domain/plan checks and storage adapter. It does not import the archived VM power cut, mount or role activation scripts.

## Verification levels

The focused tests use disposable files, local sockets and generated identities. The writer lifecycle test uses a real child pidfd with synthetic cgroup and storage authority. These results establish offline behavior. A qualified pinned Noble environment must exercise cross-UID peers, AppArmor policy and cgroup closure, then a separate disposable KVM/libvirt/NBD scenario must establish cold succession. HOST_QUALIFIED and LIVE_VERIFIED remain open.

Cloud DEMO-17 and Muse RECOVERY-12, RECOVERY-12.1/seal-fix and RECOVERY-13 are separate source-transfer inputs.
