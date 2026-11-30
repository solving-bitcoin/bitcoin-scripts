# Binohash Appendix B single-round resource profile

The [static generator](../../examples/binohash_appendix_b_resources.rs) follows
the paper's Appendix B.1 single-round construction with a stack correction and
compiles it through the repository's script policy. The [checked report](../../tests/data/binohash-appendix-b-resources.json)
records `n=10,t=5` and `n=120/147/151,t=8`. Evidence is
`locally-reproduced` for serialized sizes and static opcode counts; those
profiled configurations remain `unclassified`.

The printed Appendix pushes the multisig dummy above the embedded pools, so
its first selector roll reaches a 20-byte hash instead of the caller's index.
The local generator instead parks the selected signatures on the alt stack,
inserts the dummy immediately below them, and restores them. This adds `2t`
alt-stack opcodes while preserving the subsequent puzzle and pubkey offsets. The
signature pool also retains the `i` signatures selected in earlier rounds;
round `i` therefore adds `i` to the shrinking-pool selector before its final
signature `OP_ROLL`. Without this offset, distinct nonzero selections can
authenticate one commitment subset while forwarding another signature subset.
Appendix B.2 supplies selected keys in reverse order; the terminal rolls
otherwise expose them opposite the selected signatures. Depth-`j` rolls for
`j=1..t-1` reverse the selected key block before the puzzle key is pushed.

At `n=120,t=8`, the final policy-produced locking script is 4,017 bytes,
versus the paper's approximate 3,964-byte single-round expression. It has 131
serialized non-push opcodes and would incur a 140-opcode Core count if its
`OP_CHECKMULTISIG` with nine public keys executes. The `n=147` and `n=151`
scripts are 4,870 and 4,994 bytes, 69 bytes above the corresponding paper
approximations. Number-push encoding changes across pool-size boundaries;
the approximate formula is not an exact byte budget. These are one-round
figures and exclude pinning and a second round.

The embedded nine-byte DER-shaped values are placeholders without ECDSA key
recovery; the twenty-byte values are not authenticated preimage commitments.
No unlocking script or witness serialization is built. The static byte
measurement supplies zero input and hint items. The strict diagnostic supplies
all `1 + 3t` Appendix B.2 legacy script-entry
items per round: one puzzle signature, `t` indices, and `2t` auxiliary
pubkey/preimage hints. This is 16 items with 10 hints for `t=5`, or 25 items
with 16 hints for `t=8`; all would coexist at entry. They are scriptSig data,
not SegWit witness items. The diagnostic uses distinct deterministic openings
and HASH160 commitments, whereas the static size profile uses distinct hash
placeholders. The separately policy-compiled scripts have equal byte and
non-push-opcode counts for each row but different literal bytes. With the
terminal `OP_CHECKMULTISIG` replaced by clean-stack drops, strict execution
measures combined peaks of 39/268/322/330 for `n=10/120/147/151`. The report
therefore marks interpreter execution true. The [implementation README](../../research/binohash-appendix-b-resources/README.md)
defines the cost boundary and Core opcode accounting. The diagnostic locally
reproduces stack selection and cleanup; one `n=3,t=2` zero-selector regression
checks the exact pre-multisig operand order, another checks distinct openings
with a nonzero selector, and `n=4,t=3` covers all 24 shrinking-pool selector
paths. A separate [pinned Core report](../../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
validates one funded legacy P2SH `n=3,t=2` spend with distinct pool keys and
selected signatures A,C. Bitcoin Core v30.3 accepts it in a block and rejects
the swapped-key control. That size-adjusted instance is
`differentially-validated` and `consensus-validated`; its 72-byte puzzle
signature, 368-byte redeemScript, 534-byte Binohash scriptSig, and 2,692-WU
transaction do not validate the profiled 55-byte puzzle. Default policy
rejects the valid spend under `CONST_SCRIPTCODE`. The static rows do not
classify deployment, serialize unlocking data, or establish a complete
transaction or full protocol margin under
[OP-011](../open-problems.md#op-011--reproduce-binohash).

Every loop checks `0 <= selector < n-i` before either pool roll. Negative and
upper-bound selectors fail in the strict diagnostic. This is numeric range
validation; alternate Script-number encodings remain an explicit caller
obligation. The fragment leaves `2(n-t)` unselected pool items beneath its
terminal Boolean, so a `CLEANSTACK` composition needs cleanup.

A separate [real compact-pool Core fixture](binohash-appendix-b-compact-pool.md)
instantiates the corrected `n=120,t=8` round with 120 distinct nine-byte
ECDSA signatures and recovered public keys. It passes consensus with a
test-only 71-byte puzzle check, while the profiled 55-byte predicate and
complete two-round protocol remain unclassified.
