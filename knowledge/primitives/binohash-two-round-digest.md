# Reduced two-round Binohash selector export

The [funded fixture](../../research/binohash-two-round-digest/README.md)
extends two independent one-of-two legacy `FindAndDelete` rounds with a
Script-readable selector pair. The two raw scriptSig selector items are copied
once before either branch consumes them, restored after both
`OP_CHECKMULTISIGVERIFY` operations, checked for canonical empty/`01`
encoding, and folded into an ordered value `2*s1+s2`. A fixed `HASH160(02)`
commitment and a caller-supplied raw claim consume that value. A wrong claim
reaches this terminal predicate without changing either signature.

Pinned Bitcoin Core v30.3 accepts the valid funded P2SH spend in a block and
rejects changed-selection, reordered, wrong-size, noncanonical-selector, and
wrong-claim controls at their expected boundaries. This gives the toy
instance `differentially-validated` evidence and `consensus-validated`
execution. Default policy rejects the valid spend under `CONST_SCRIPTCODE`.
The [checked report](../../tests/data/binohash-two-round-digest-v30.3.json)
records exact transactions and Core provenance.

The P2SH scriptPubKey is 23 bytes, the final policy-produced redeemScript is
503 bytes with 43 static non-push opcodes, and the complete valid transaction
is 794 bytes / 3,176 WU. Both legacy multisig checks would add four Core
pubkey charges, for a conditional total of 47. Seven scriptSig data items
coexist at entry, including one claimed pair value, two dummies, two puzzle
signatures, and two selectors; there are zero hint and witness items. An
instrumented combined stack peak and executed-opcode count are not measured.

The pools contain only two public test signatures apiece, and both puzzle
checks use cheap 71-byte targets. The pair is a public toy output, not a
security-scale Binohash, one-time authentication, full transaction pinning,
or a 42-bit two-round grind. Duplicate choices in independent rounds are not
intrinsically invalid; the duplicate controls fail because they change this
fixed signed instance. See the [comparison](../comparisons/introspection.md)
and [OP-011](../open-problems.md#op-011--reproduce-binohash).
