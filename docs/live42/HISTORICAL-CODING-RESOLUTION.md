# Historical protected coding failure

The exact test reproduced INVALID_PROVIDER_RESPONSE in place of MOD_OUTCOME_UNKNOWN. The pre-send provider quote check raises WarrantError when the enrolled price changes. WarrantError derives from ValueError, and the adapter classified it as transport or reply decoding failure. The adapter now propagates WarrantError to the owning turn boundary in the HTTP and agent paths. The original boundary retains UNKNOWN and automatic_retry=false. The fixture verifies the stale quote causes zero additional model dispatches and that the claimed turn cannot replay.

The same unmodified test passed in the Stage I consolidated run, 123 passed. The two historical LOCAL_PERFORMANCE_HELD cases were preserved. Protected coding LIVE availability remains held.
