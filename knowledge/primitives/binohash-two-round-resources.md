# Binohash corrected two-round resources

The [policy-produced generator](../../examples/binohash_two_round_resource.rs)
composes two corrected Appendix B.1 rounds with the paper's 13-opcode Stage 1
syntax. Its checked [resource report](../../tests/data/binohash-two-round-resource.json)
uses deterministic nine-byte DER-shaped signature placeholders, distinct
HASH160 openings and fixed public keys. Its bytecode and strict stack-only
diagnostic are `locally-reproduced`; it does not execute legacy signatures.

At `n=120,t=8`, raw concatenation is 8,188 bytes and 244 static non-push
opcodes. It is not stack-composable: after the first multisig, `2(n-t)`
unselected pool items hide the second round's caller data. Clearing the pools
between and after rounds produces 8,414 final policy bytes and 470 static
non-push opcodes. The conditional Core charge if both nine-key multisigs
executed would be 488, but the **static 470 alone exceeds the 201-opcode
legacy consensus limit**. The raw layout also exceeds that limit at 244.
Thus both measured `n=120` variants are `consensus-incompatible` without any
assumption about signature validity. The cleared `n=147/151` variants are
10,174/10,430 bytes and also exceed the 10,000-byte script limit. A small
`n=10,t=5` cleared variant is 1,152 bytes/172 static opcodes and remains
`unclassified`, as its signatures are placeholders.

The static locking measurement has zero input and hint items. The required
`t=8` legacy caller has 54 coexisting entry items: four Stage 1 signature
operands, two round puzzle signatures, 16 indices and 32 auxiliary
pubkey/preimage hints. The separately compiled strict tapscript stack-only
diagnostic supplies all items, replaces legacy signature checks with
stack-equivalent drops, and measures a combined main-plus-alt peak of 292 for
the cleared `n=120` case. It is not a legacy spend, and no transaction or
scriptSig serialization is measured. See the [implementation README](../../research/binohash-two-round-resources/README.md)
for all four configurations, boundaries and reproduction commands.

This is a negative result for the **measured corrected layout**, not an
impossibility proof for Binohash. Redesigning the inter-round stack contract
and obtaining a funded signed verdict remain open under
[OP-011](../open-problems.md#op-011--reproduce-binohash).
