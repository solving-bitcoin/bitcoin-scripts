# Binohash Appendix B single-round resource profile

The [static generator](../../examples/binohash_appendix_b_resources.rs) follows
the paper's Appendix B.1 single-round construction with a stack correction and
compiles it through the repository's script policy. The [checked report](../../tests/data/binohash-appendix-b-resources.json)
records `n=10,t=5` and `n=120/147/151,t=8`. Evidence is
`locally-reproduced` for serialized sizes and static opcode counts; execution
is `unclassified`.

The printed Appendix pushes the multisig dummy above the embedded pools, so
its first selector roll reaches a 20-byte hash instead of the caller's index.
The local generator instead parks the selected signatures on the alt stack,
inserts the dummy immediately below them, and restores them. This adds `2t`
opcodes while preserving the subsequent puzzle and pubkey offsets.

At `n=120,t=8`, the final policy-produced locking script is 3,966 bytes,
versus the paper's approximate 3,964-byte single-round expression. It has 100
serialized non-push opcodes and would incur a 109-opcode Core count if its
`OP_CHECKMULTISIG` with nine public keys executes. The `n=147` and `n=151`
scripts are 4,819 and 4,943 bytes, 18 bytes above the corresponding paper
approximations. Number-push encoding changes across pool-size boundaries;
the approximate formula is not an exact byte budget. These are one-round
figures and exclude pinning and a second round.

The embedded nine-byte DER-shaped values are placeholders without ECDSA key
recovery; the twenty-byte values are not authenticated preimage commitments.
No unlocking script or witness is built. The static measurement supplies zero
input and hint items. Appendix B.2 requires `1 + 3t` legacy script-entry
items per round: one puzzle signature, `t` indices, and `2t` auxiliary
pubkey/preimage hints. This is 16 items with 10 hints for `t=5`, or 25 items
with 16 hints for `t=8`; all would coexist at entry. They are scriptSig data,
not SegWit witness items. The report embeds compiler and available-interpreter
provenance while marking interpreter execution false. The [implementation README](../../research/binohash-appendix-b-resources/README.md)
defines the cost boundary and Core opcode accounting. The actual
stack peak, complete transaction weight, consensus verdict, and full
protocol resource margin remain open under [OP-011](../open-problems.md#op-011--reproduce-binohash).

A focused `n=3,t=2` strict diagnostic executes the corrected prefix with real
HASH160 openings and checks every terminal stack item after replacing only the
disabled tapscript `OP_CHECKMULTISIG`; it succeeds at a 15-item peak. This
locally reproduces the stack route but does not execute legacy ECDSA, classify
deployment, or measure the larger static configurations dynamically.
