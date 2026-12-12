# NZ12 target binding review for LIVE-32

The previous target blobs are recorded in the inventory at integration commit
`a7c54b326299dfb407fe46fd3253edbeb1b749a7`. The repaired inventory records the Git
blob and SHA-256 for each current target and recomputes Python definitions and
call sites from its bytes. The source inventory still describes the 69 original
modules at `392487849eddc7444f5159994b66b72e73f15934` with their original
provenance and dispositions.

The base already drifted at 15 inventory bindings and six additional
graph-only targets. Review compared the old blob bytes, definition anchors and
call sites with the current source for each target.

| Target | Current anchor and reviewed boundary |
| --- | --- |
| `runtime/core_admission.py` | `CoreAdmission` still binds session, purpose and scope. Deployment store mode and fixture guest assignments have separate, bounded admission. |
| `runtime/main.py` | `AgentRuntime` and `main` still compose Core. Read-agent delegation requires its bound graph and shares runtime shutdown. |
| `runtime/mcp_bridge/github_remote.py` | The GitHub adapter still uses a scoped App installation, admitted create-only plans, workflow-path review and independent readback. |
| `runtime/mcp_bridge/native_read.py` | Selected GitHub context binds protected main, commit, tree, selected paths and verified preimages, and checks for credential disclosure. |
| `runtime/meta_hackathon/native_authority.py` | Native capture checks source and composition identity, lease, TLS and admission generation. Managed sandbox adoption checks the current STOP epoch and reviewed owner digest. |
| `runtime/meta_hackathon/native_tools.py` | The existing registry, dispatcher and readback validate the selected operation, resource, source and observation. |
| `runtime/meta_hackathon/runtime_adapter.py` | `current_source` seals the finite declared closure. Native composition still requires the corresponding host spec and binds its graph before admitting operations. |
| `runtime/mission/coding_tasks.py` | `CoreCodingTasks` keeps owner approval, bounded effect ownership and distinct dispatch and read-only reconciliation paths. |
| `runtime/mission/git_publish.py` | `CoreRemoteGitRoute` and `LocalPatchGitPlan` still bind plans to a reviewed target and candidate. Selected paths and PDF artifacts add closed plan types with source and content identity checks. |
| `runtime/mission/intent.py` | `CoreIntentJournal` still fences the active epoch and journal transition. Managed settlement requires its transaction context and matching resolution. |
| `runtime/mission/liability.py` | `CoreLiabilityLedger` opens and settles the existing liability through the Guardian producer boundary. |
| `runtime/mission/patch_capsule.py` | `ExecutionCapsule` still binds the declared scope and input. `CorePatchCapsules` retains the warrant and marks reviewed construction as a Native producer. |
| `runtime/mission/repair_validation.py` | `CoreSandboxValidation` still settles read-back validation receipts. Managed observations additionally bind peer PID, cgroup, teardown and receipt digest. |
| `runtime/mission/sandbox_linux.py` | `LinuxSandboxBroker` still checks pinned source, mount and ownership. Managed dispatch adds a final target check and a locked release/STOP transition. |
| `runtime/mission/target_projection.py` | Managed read access requires a typed transaction view with a Guardian attempt. Sandbox settlement requires the bound ACK, matching readback and target root. |
| `runtime/mission/tools.py` | `CoreToolRoute` keeps the warrant/lease boundary. Managed execution revalidates the adopted target before release and reconciles the original receipt under Guardian. |
| `runtime/mission/warrant.py` | `CoreWarrantLedger` keeps scoped issuance, one-time consumption and current-epoch checks through the existing Guardian producer boundary. |
| `runtime/mobile_gateway/chrome_console.py` | A disposable profile is checked by owner and inode before cleanup. Startup keeps a bounded handshake and navigation retains its no-retry result. |
| `runtime/providers/coding_contracts.py` | Coding profiles remain data-only. Model slugs use bounded per-segment validation and fixed-format UTC parsing retains its existing bound. |
| `runtime/providers/config.py` | `ProviderManager` keeps credential-store access and exact adapter binding under the selected authority. Strict coding rejects legacy exact entry before inspecting request data. |
| `runtime/webapp.py` | Loopback question admission retains operator authentication, Origin and session checks. The Native listener and protected sockets retain their separate composition checks. |

This review covers target identity and the roles recorded in the historical
inventory. Live and installed qualification remain separate gates.
