# Binohash Appendix B real compact-signature pool

A funded bare-legacy `n=120,t=8` spend executes the corrected Appendix B.1
single-round script with **120 distinct real nine-byte ECDSA signatures** and
recovered public keys. The [checked Core v30.3 report](../../tests/data/binohash-appendix-b-compact-pool-v30.3.json)
accepts two separately signed selections in alternative blocks and rejects
swapped-key, wrong-opening, and alternate-subset-with-unchanged-puzzle-signature
controls. This instance is `differentially-validated` and
`consensus-validated`; default policy rejects the bare input.

Every embedded pool signature has `r=1`, a distinct one-byte `s=1..120`, and
flag `0x03`. Recovery ID 0 yields 120 distinct compressed keys for the
out-of-range `SIGHASH_SINGLE` constant digest. The puzzle uses
`SIGHASH_ALL`; deleting the eight selected embedded signature pushes changes
its host-computed digest relative to an alternate subset. The fixture signs
each subset's digest and checks a **71-byte** DER-plus-sighash item. The first
subset used two deterministic nonce-data candidates and the alternate used one.
This
is a low-work test-only size, not the paper's 55-byte puzzle or a grinding
distribution.

The final policy-produced bare locking script is 4,017 bytes with 131 static
non-push opcodes and a conditional Core charge of 140 if nine keys reach
`OP_CHECKMULTISIG`. The two-input, one-output legacy spend is 723 bytes and
2,892 WU, including a 584-byte selected scriptSig. It has zero witness items
and zero witness bytes. Its 25 script-entry items include one puzzle signature,
eight indices, and 16 auxiliary pubkey/preimage hints, all coexisting at
entry. The Core stack peak and executed-opcode count were not instrumented.
After `OP_CHECKMULTISIG`, 224 unselected pool items remain below the Boolean:
`2(n-t)+1 = 225` stack items for `n=120,t=8`. A `CLEANSTACK` composition
must remove those residual items while preserving the Boolean.
The bare output is required because a 4,017-byte script cannot be a P2SH
redeemScript under the 520-byte push limit.

The [implementation README](../../research/binohash-appendix-b-compact-pool/README.md)
records the deterministic key construction, fixture transactions, controls,
cost boundary, and reproduction commands. The signature/key pool is public
test material. This result establishes two compact-pool selections under Core;
it does not validate the 55-byte puzzle, the paper's pinning or two-round
construction, Script-readable digest authentication, collision security, or
relay policy. Those obligations remain [OP-011](../open-problems.md#op-011--reproduce-binohash).
