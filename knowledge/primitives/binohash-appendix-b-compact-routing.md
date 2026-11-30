# Compact Binohash Appendix B routing

The [alternate generator](../../examples/support/binohash_appendix_b_compact.rs)
keeps the Appendix B.1 multisig dummy immediately after the embedded pools.
It adjusts all selector depths for that item and pulls Appendix B.2's
reverse-pushed selected keys nearest first. This eliminates the baseline's
`2t` alt-stack dummy round trip and `t-1` terminal key-reversal rolls without
changing the caller's push order. The retained signature selector still skips
the selected-signature prefix and dummy.

The [checked profile](../../tests/data/binohash-appendix-b-compact-routing.json)
compares final policy-produced one-round locking scripts at matched `n,t`.
At `n=120,t=8`, compact routing uses 3,965 bytes and 92 static non-push
opcodes, versus 3,993 bytes and 115 opcodes for the corrected baseline. Its
conditional legacy Core charge is 101, versus 124. The strict diagnostic
provides all 25 legacy entry items, including 16 auxiliary pubkey/preimage
hints, and measures a 268-item combined main-plus-alt peak. It executes in
the repository's tapscript context with `OP_CHECKMULTISIG` replaced by
clean-stack drops. All four static rows are `locally-reproduced` and
`unclassified`.

A separate [funded Core fixture](../../tests/data/binohash-appendix-b-compact-order-v30.3.json)
executes the alternate routing with real distinct ECDSA keys for selected
entries A,C at `n=3,t=2`. The valid transaction is accepted in a Bitcoin
Core v30.3 block; swapping the selected keys fails. This size-adjusted
instance is `differentially-validated` and `consensus-validated`. The fixture
uses a 72-byte puzzle-signature size check, so it does not validate the
profiled 55-byte puzzle. Default relay policy rejects the valid spend under
`CONST_SCRIPTCODE`.

This one-round layout does not solve two-round composition. The naive sum of
two isolated 101-charge rounds and the paper's 13-opcode pinning stage is 215,
already above 201; that is an estimate, not final compiled two-round
bytecode. The full round-to-round stack contract and cleanup remain under
[OP-011](../open-problems.md#op-011--reproduce-binohash). The [implementation
README](../../research/binohash-appendix-b-compact-routing/README.md) records
the complete comparison, input counts, reproducible tests, and limits.
