# Binohash Appendix B single-round resource profile

- **Question:** What serialized locking-script sizes and legacy opcode charges
  result from a stack-corrected version of the paper's Appendix B.1
  single-round generator at its illustrative and proposed pool sizes?
- **Comparison objective:** Measure the repository policy-compiled bytecode
  alongside the paper's `244 + 31n` per-round size estimate for the same `n`
  and `t`. Keep this fragment separate from Stage 1 and two-round composition.
- **Evidence:** `locally-reproduced` for bytecode and static counts.
  **Execution class:** `unclassified`; this profile does not sign or spend.

## Construction

`examples/binohash_appendix_b_resources.rs` follows the construction in
[Binohash Appendix B.1](https://robinlinus.com/binohash.pdf), with three
stack-layout corrections. The printed locking script pushes the multisig dummy
above both embedded pools. Its first `{ 2*n-i } OP_ROLL` therefore selects a
20-byte hash rather than the caller's index, and the following `OP_MIN` cannot
decode that value as a four-byte Script number. The local generator leaves the
selection loop unshifted, temporarily parks its `t` selected signatures on the
alt stack, pushes the dummy below them, and restores the signatures before
moving the puzzle signature. This preserves the later puzzle and pubkey roll
offsets and places the dummy where `OP_CHECKMULTISIG` consumes it. A second
correction makes the final signature roll skip the `i` signatures already
selected in round `i`: a retained selector `s` indexes the shrinking hash
pool but reaches its matching signature at depth `i+s` in the signature
pool. Without the offset, selecting openings A,C from a three-entry pool
authenticates their hashes while forwarding signatures 0,1 rather than 0,2.
After the caller pushes selected public keys in reverse order as Appendix B.2
specifies, the terminal public-key rolls expose them in the opposite order
from the selected signatures. The generator reverses the top `t` selected
public keys with depth-`j` `OP_ROLL` for `j=1..t-1` before pushing the puzzle
key, so `OP_CHECKMULTISIG` sees each signature with its corresponding key.
These corrections add `2t` alt-stack opcodes, one selector addition per round,
and `t-1` key-order rolls to the printed listing. The generator
uses `n` distinct, deterministic, nine-byte DER-shaped signature placeholders,
`n` deterministic 20-byte hash placeholders, and a fixed compressed puzzle
public key. The source PDF had SHA-256
`1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a`
when fetched on 2026-11-09. There is no random seed. The signatures are **not** recovered ECDSA
signatures and the hashes are **not** commitments to supplied preimages.
The example calls `ScriptCompilation::compile_with_policy()` on the complete
single-round generated script and counts the resulting serialized instructions.
All four configurations are below the 32 KiB optimizer cutoff, so their
reported bytes are the final optimized serialization.
The report records the compiler and interpreter identities resolved from the
`Cargo.lock` embedded in the generator build. For every profiled configuration,
the strict diagnostic supplies all `1 + 3t` caller items with matching HASH160
openings. Each diagnostic is a separate policy-compiled instantiation using
`n` distinct deterministic HASH160 commitments of UTF-8 openings
`deterministic Appendix B opening {i}` for `i=0..n-1`; `t` zero selectors
choose the first `t` commitments. The static byte profile uses distinct
placeholder hash values. The two locking scripts have
the same measured byte and non-push-opcode counts at each `n,t`, but their
literal bytes differ. Because `OP_CHECKMULTISIG` is disabled in the
repository's tapscript executor, the diagnostic removes that terminal opcode
from its own policy-produced prefix and appends clean-stack drops. A separate
`n=3,t=2` zero-selector regression checks the exact `N`, puzzle key, selected
pubkeys, `M`, puzzle signature, selected signatures, and empty dummy. A
distinct-opening/nonzero-selector regression checks the selected and unselected
pools; a three-selection regression covers every valid selector path for
`n=4,t=3`. A separate pinned Core fixture uses a test-only 72-byte
puzzle-signature size check to exercise the terminal legacy
`OP_CHECKMULTISIG` with distinct keys. The measured profile still fixes that
size at 55 bytes. Its diagnostic runs measure the combined main-plus-alt-stack
peak and replace `OP_CHECKMULTISIG`.

## Distinct-key legacy execution

The [fixture generator](../../examples/binohash_appendix_b_legacy_order.rs)
builds one funded `n=3,t=2` P2SH spend with three distinct pool keys and a
distinct puzzle key. It selects openings and signatures A,C with Appendix B.2
reverse caller pushes, signs the out-of-range legacy `SIGHASH_SINGLE` bug
digest, and changes only the two selected key pushes for the wrong-order
control. [Bitcoin Core v30.3](https://github.com/bitcoin/bitcoin/tree/49faec4f87f5cd19c88db01a82e5c68b087c8227)
accepts the valid transaction in a block and rejects the swapped-key control.
The checked [Core report](../../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
records a 368-byte redeemScript, 534-byte Binohash scriptSig, and 2,692-WU
complete transaction. This one instance is `differentially-validated` and
`consensus-validated`. Default relay policy rejects the valid spend under
`CONST_SCRIPTCODE` because a signature appears in `scriptCode`.
The fixture records build-embedded compiler provenance, and the Core harness
checks it against the locked Cargo graph and pinned compiler commit.

The real DER-plus-sighash puzzle signature is 72 bytes, so the fixture sets
its size check to 72. It tests selected signature/key order, not the profiled
55-byte puzzle or the paper's proposed security parameters. The larger static
rows, pinning, and full two-round protocol remain `unclassified`.

Core's legacy `EvalScript` counts each opcode greater than `OP_16` and adds
the public-key count when `OP_CHECKMULTISIG` executes. The profile therefore
reports both the static non-push count and the conditional Core count with
`t+1` pubkeys. The conditional count is an arithmetic projection from
the serialized script and [Core v30.3 source](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp),
not an observed execution trace.

## Measured boundary

The checked [report](../../tests/data/binohash-appendix-b-resources.json)
records `n=10,t=5`, `n=120,t=8`, `n=147,t=8`, and `n=151,t=8`. Its locking
script includes the embedded signature and hash pushes, selection and hash
checks, puzzle-size check, puzzle public key, and terminal
`OP_CHECKMULTISIG`. It excludes the four pinning signatures, a second round,
any HORS/Lamport consumer, the unlocking script, funding and spending
transactions, and unlocking serialization. The locking-script-only byte
profile supplies **zero input and zero hint items**. The strict diagnostic
execution separately supplies Appendix B.2's
required legacy script-entry shape: one puzzle signature, `t` selected public
keys, `t` preimages, and `t` indices, or `1 + 3t` items. We classify the
public keys and preimages as **2t auxiliary hint items**; the signature is a
verification operand and the indices are selection/digest data. These are
scriptSig data pushes for a legacy spend, **not SegWit witness items**. All
`1 + 3t` caller items coexist at diagnostic entry. Their serialized scriptSig
bytes remain unmeasured.

| `n,t` | Diagnostic entry items | Puzzle signature | Index data | Pubkey hints | Preimage hints | Total auxiliary hints | Strict combined peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `10,5` | 16 | 1 | 5 | 5 | 5 | 10 | 39 |
| `120,8` | 25 | 1 | 8 | 8 | 8 | 16 | 268 |
| `147,8` | 25 | 1 | 8 | 8 | 8 | 16 | 322 |
| `151,8` | 25 | 1 | 8 | 8 | 8 | 16 | 330 |

The peaks include the embedded signature/hash pools, every caller item, and
script temporaries on both stacks. Each isolated corrected round remains below
Bitcoin's 1,000-item limit. Repeated rounds and surrounding protocol state need
their own combined execution; the isolated peaks are not compositional bounds.

| `n,t` | Final policy bytes | Paper one-round estimate | Byte delta | Static non-push opcodes | Core charge if multisig executes | P2SH redeem limit |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `10,5` | 484 | not defined for `t=5` | — | 83 | 89 | fits 520 bytes |
| `120,8` | 4,017 | 3,964 | +53 | 131 | 140 | exceeds 520 bytes |
| `147,8` | 4,870 | 4,801 | +69 | 131 | 140 | exceeds 520 bytes |
| `151,8` | 4,994 | 4,925 | +69 | 131 | 140 | exceeds 520 bytes |

For `t=8`, each round contains `31n` bytes of nine-byte signature and
20-byte hash payloads including one-byte push prefixes. The residual 297
bytes at `n=120` and 313 bytes at `n=147/151` include the puzzle public key,
selection code, constants, the stack correction, and whole-script optimizer
effects. Larger pool indices cross Script number encoding boundaries. The paper's expression is
an approximation; the measured delta grows across those boundaries.
The `n=10,t=5` row is an illustrative fragment, so the paper's `t=8` byte
formula is not applied to it. The 140-opcode Core charge for `t=8` includes
nine pubkey charges added at `OP_CHECKMULTISIG`; counting only 131 serialized
non-push opcodes would understate the legacy limit.

The generated locking script is a corrected fragment of the proposed protocol,
not a byte-for-byte reproduction of the printed Appendix B listing. It has
a terminal `OP_CHECKMULTISIG` boolean only if valid signatures, openings,
indices, and public keys are supplied in the required stack order. This
profile does not establish ECDSA validity, index
canonicality, relay policy, or consensus validity. The generator checks
`0 <= index < n-i` before selecting from the shrinking pool; this bounds the
numeric index but does not require a canonical Script-number encoding.
After multisig, `2(n-t)` unselected pool items remain beneath the terminal
Boolean, so a caller requiring `CLEANSTACK` must remove them as part of its
composition. See [NR-110](../../knowledge/negative-results/index.md#nr-110-clamped-hors-openings-do-not-bind-raw-binohash-indices)
for the separate raw-index binding issue.

## Reproduce

```sh
cargo test --locked --example binohash_appendix_b_resources
cargo run --locked --quiet --example binohash_appendix_b_resources
cargo test --locked --example binohash_appendix_b_legacy_order
python3 tools/binohash_appendix_b_legacy_order_regtest.py --download-core
```

The [parameter frontier](../binohash-parameters/README.md) remains a paper
formula and independent-subset model. A complete two-round, signed Core
fixture is required before its full-script size, stack bound, and work-factor
claims can be upgraded.
