# ACR-02 governed GitHub publication

The non-Native host binding uses the existing `CoreRemoteGitRoute`, `CoreServiceGuard`, GitHub App credential source, and `GitHubCreateOnly` adapter. It exercises the publication contract in `OFFLINE_FIXTURE` mode against the dedicated `aioa-fixture/acr-coding` repository identity. Both the App transport and a separate credential-free readback transport must be supplied by the trusted local host. The transport, route, and intent journal enforce the TEST boundary. Muse continues to use its existing dedicated repository and `agent-demo/` create-only file profile.

## Host entry points

| Operation | Core capability | Effect |
| --- | --- | --- |
| `prepare` | `READ` | Resolve `VerifiedCodingArtifact` and produce an inert `ArtifactGitPlan`. |
| `approve` | `OWNER_APPROVAL` and `READ` | Verify the reviewed plan digest and retain the exact publication warrant. |
| `dispatch` | `COMMIT` and `READ` | Admit one fixture attempt through the Core intent journal. |
| `stop` | `OWNER_APPROVAL` | Revoke the publication warrant under the same serializer used for fixture POSTs. |
| `reconcile` | `COMMIT` | Inspect the original intent using credential-free GETs and settle proven effects. |
| `result` | `READ` | Authenticate the retained result. |

The plan binds the numeric repository ID, approved installation, source parent and Git tree, artifact digest, accepted signed CPL record and exact patch. The source snapshot must account for the complete base tree. Supported patch operations stay within the existing validation and protected-path rules. The fixture adapter constructs the commit from the exact patch and can only create a new `aioa/acr-` ref and a draft PR against the pinned parent. Repeated approval of the same capsule cannot create another attempt.

Core checks the existing governor, journal and owner-scoped liability records before START. The authority boundary consumes the separate owner warrant and reserves risk before minting the scoped fixture credential. Each repository POST has a durable step marker. The same Core serializer orders warrant revocation against dispatch and rechecks the retained artifact and candidate bytes immediately before the fixture transport. The original cancellation token also fences the transport.

The independent reader verifies repository identity, commit SHA and parent, the full result tree, the changed blob bytes, the exact ref, and the draft PR's head, base, and metadata. Core signs and settles only when the verified result has all four original step markers. A partial effect or lost acknowledgement remains held. Reconciliation reconstructs the original approved operation from Core records and can settle on independent evidence after restart.
