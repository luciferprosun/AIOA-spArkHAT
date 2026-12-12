# Native S2 continuity receipt verification

S2 qualification requires an independently controlled persistent volume and
exclusive writer generation that survive a guest reboot or snapshot restore.
The offline receipt verifier checks the management plane's signed claim.
Production Native S2 remains unqualified. The original Core effect stays held
until the existing authority independently verifies every required proof.

## Verify the management receipt

Obtain the expected binding, management public key and their SHA-256 pins
through an independently trusted management channel. The binding identifies
the original START, intent, reservation, policy epoch, volume, predecessor
boot and generation, predecessor public key, and the original witness,
completion and writer-closed digests. It also identifies the successor boot,
advanced generation, reader and challenge.

```sh
python3 -B -m scripts.unification.native_s2_receipt \
  --expected "$trusted_expected" --expected-sha256 "$trusted_expected_sha256" \
  --receipt "$management_receipt" --authority-spki "$management_spki" \
  --authority-spki-sha256 "$trusted_management_spki_sha256"
```

A successful verification returns the signed receipt digest with
`writer_enabled` and `settlement_performed` both set to false. Missing,
invalid or expired evidence requires the original operation to remain held.

## Qualification boundary

A signature records the management plane's assertion of predecessor
exclusion. The storage provider must separately demonstrate that an old
writer, a stale snapshot and a cloned volume cannot recover write authority.
A cold Core acceptance run must verify the physical volume, original Git
objects, effect witness and authenticated writer closure against the original
intent before the existing atomic settlement boundary can be considered.
The verifier leaves the journal, Git refs and execution policy untouched.
