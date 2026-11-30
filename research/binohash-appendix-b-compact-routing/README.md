# Binohash Appendix B compact routing

- **Question:** Can a corrected Appendix B.1 round keep its multisig dummy in
  place and select the caller's reverse-pushed public keys in signature order
  without the baseline's alt-stack round trip and key-reversal pass?
- **Comparison objective:** Compare final policy-produced single-round bytes,
  static non-push opcodes, conditional legacy Core charges, and strict local
  stack peaks against the [corrected baseline](../binohash-appendix-b-resources/README.md)
  at identical `n,t` and data shapes.
- **Evidence:** `locally-reproduced` for the four static/diagnostic rows.
  **Execution:** `unclassified` for those rows. A separate size-adjusted
  `n=3,t=2` funded legacy fixture is `differentially-validated` and
  `consensus-validated` under pinned Bitcoin Core v30.3; default relay policy
  rejects it under `CONST_SCRIPTCODE`.

## Layout

The [generator](../../examples/support/binohash_appendix_b_compact.rs) pushes
the multisig dummy immediately after the embedded pools, as in the paper's
printed Appendix B.1, but corrects every depth it shifts. Round `i` retrieves
its caller index from depth `2n-i+1`, uses `n+2` for hash selection, and rolls
the matching preimage from `2n+t-2i+1`. The retained index selects its
signature at depth `i+1+selector`: the `i` earlier selected signatures and
the dummy are above the shrinking unselected pool. After the loop, the
selected signatures already sit above the dummy. The terminal key rolls use
depths `2n+3-t` through `2n+2`, pulling the nearest caller key first, so the
last selected key is topmost when `OP_CHECKMULTISIG` pops signatures and keys.
The Appendix B.2 caller push order is unchanged.
Before either pool roll, the script requires `0 <= selector < n-i`; negative
and upper-bound values fail instead of selecting caller or non-pool items.
This checks numeric range, not canonical Script-number encoding.

The [example](../../examples/binohash_appendix_b_compact_routing.rs) checks
the complete pre-multisig stack against the baseline for every one of the 24
`n=4,t=3` shrinking-pool selector paths, with distinct openings, signatures,
and key markers. Wrong preimages, short puzzle signatures, negative selectors,
and indices at the shrinking pool's upper bound fail. This is
strict local tapscript-context selection evidence with the terminal legacy
`OP_CHECKMULTISIG` removed. The separate
[Core report](../../tests/data/binohash-appendix-b-compact-order-v30.3.json)
tests real distinct ECDSA keys and signatures for selected A,C at `n=3,t=2`:
Core accepts the valid P2SH transaction in a block and rejects swapped keys.
Its real puzzle signature is 72 bytes, so the fixture uses a test-only
72-byte size check. It does not validate the measured 55-byte puzzle.

## Matched resource boundary

The [checked static report](../../tests/data/binohash-appendix-b-compact-routing.json)
uses the same nine-byte DER-shaped pool placeholders and 20-byte hash
placeholders as the baseline. Both sides compile the entire single-round
locking script through `compile_with_policy()` with `CompileOptions::ALL`;
all rows are below the 32-KiB optimizer cutoff. Neither static byte boundary
includes caller pushes, unlocking serialization, pinning, or a second round.
It supplies zero input and hint items. The separately instantiated strict
diagnostic supplies all Appendix B.2 `1+3t` legacy entry items: one puzzle
signature, `t` indices, and `2t` auxiliary pubkey/preimage hints. All items
coexist at entry. Its HASH160 commitments match distinct deterministic
openings; its literal bytes differ from the static placeholder script, while
each pair has equal policy-produced byte and static opcode counts. The
diagnostic replaces `OP_CHECKMULTISIG` with clean-stack drops and reports a
combined main-plus-alt-stack peak.

| `n,t` | Baseline bytes | Compact bytes | Baseline static ops | Compact static ops | Compact Core charge if multisig executes | Entry items / auxiliary hints | Strict peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `10,5` | 484 | 469 | 83 | 69 | 75 | 16 / 10 | 40 |
| `120,8` | 4,017 | 3,989 | 131 | 108 | 117 | 25 / 16 | 269 |
| `147,8` | 4,870 | 4,842 | 131 | 108 | 117 | 25 / 16 | 323 |
| `151,8` | 4,994 | 4,966 | 131 | 108 | 117 | 25 / 16 | 331 |

At `n=120,t=8`, the layout removes 23 static/conditional charged opcodes and
28 bytes. Its earlier dummy raises the isolated strict peak by one item
against the baseline. The 117 Core charge is conditional arithmetic from
the final serialized script and [pinned Core's multisig accounting](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp),
not an observed trace of the large script. For the size-adjusted funded
`n=3,t=2` instance, the compact redeemScript is 363 bytes; the complete
transaction is 2,672 WU with a 529-byte Binohash scriptSig and zero witness
items. The only auxiliary hints are the two selected keys and two openings,
which coexist with the puzzle signature and two indices in the legacy
scriptSig entry stack. The exact Core stack peak was not measured.

## Composition limit

Even a naive sum of two isolated compact eight-signature rounds and the
paper's 13-opcode pinning stage is `2*117+13=247`, above Bitcoin's 201-opcode
legacy limit. That sum is an **estimate**, not a compiled two-round script:
cross-round rewrites, cleanup of leftover pools, and a terminal predicate
must be measured together. This one-round improvement does not establish
full-protocol consensus compatibility, a 55-byte puzzle, grinding work, or
collision resistance. After a successful `OP_CHECKMULTISIG`, `2(n-t)`
unselected pool items remain beneath the Boolean; a `CLEANSTACK` consumer
must remove them. See [NR-114](../../knowledge/negative-results/index.md#nr-114-compact-appendix-b-routing-does-not-settle-two-round-feasibility)
and [OP-011](../../knowledge/open-problems.md#op-011--reproduce-binohash).

## Reproduce

```sh
cargo test --locked --example binohash_appendix_b_compact_routing --example binohash_appendix_b_compact_order
cargo test --locked --test primitive_metrics binohash_appendix_b_compact_metrics_are_current
python3 tools/binohash_appendix_b_compact_order_regtest.py --download-core
python3 -m unittest discover -s tools -p 'test_binohash_appendix_b_compact_order_regtest.py'
```
