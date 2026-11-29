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
[Binohash Appendix B.1](https://robinlinus.com/binohash.pdf), with one necessary
stack-layout correction. The printed locking script pushes the multisig dummy
above both embedded pools. Its first `{ 2*n-i } OP_ROLL` therefore selects a
20-byte hash rather than the caller's index, and the following `OP_MIN` cannot
decode that value as a four-byte Script number. The local generator leaves the
selection loop unshifted, temporarily parks its `t` selected signatures on the
alt stack, pushes the dummy below them, and restores the signatures before
moving the puzzle signature. This preserves the later puzzle and pubkey roll
offsets and places the dummy where `OP_CHECKMULTISIG` consumes it. The
correction adds `2t` alt-stack opcodes to the printed listing. The generator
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
The report records the compiler and available interpreter identities resolved
from the `Cargo.lock` embedded in the generator build. The interpreter was
**not executed** in this static experiment.

A separate focused test executes the exact corrected locking prefix at
`n=3,t=2` with matching HASH160 openings and deterministic placeholder
signatures. Because `OP_CHECKMULTISIG` is disabled in the repository's
tapscript executor, the test replaces only that terminal opcode with assertions
for the exact `N`, puzzle key, selected pubkeys, `M`, puzzle signature,
selected signatures, and empty dummy, then clears the residual pool. The strict
execution succeeds and peaks at 15 combined main-plus-alt-stack items. This is
local reproduction of the stack route, not legacy signature execution,
consensus validation, or a stack measurement for the profiled configurations.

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
transactions, and witness serialization. The static measurement supplies
**zero input and zero hint items**. Appendix B.2 separately specifies the
required legacy script-entry shape: one puzzle signature, `t` selected public
keys, `t` preimages, and `t` indices, or `1 + 3t` items. We classify the
public keys and preimages as **2t auxiliary hint items**; the signature is a
verification operand and the indices are selection/digest data. These are
scriptSig data pushes for a legacy spend, **not SegWit witness items**. All
`1 + 3t` caller items would coexist at entry to the locking script. The
generator does not construct those pushes or measure their serialized bytes,
dynamic stack peak, or execution.

| `n,t` | Required caller items | Puzzle signature | Index data | Pubkey hints | Preimage hints | Total auxiliary hints | Static profile inputs/hints |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `10,5` | 16 | 1 | 5 | 5 | 5 | 10 | 0 / 0 |
| `120,8` | 25 | 1 | 8 | 8 | 8 | 16 | 0 / 0 |
| `147,8` | 25 | 1 | 8 | 8 | 8 | 16 | 0 / 0 |
| `151,8` | 25 | 1 | 8 | 8 | 8 | 16 | 0 / 0 |

The embedded signature/hash pools and script temporaries also occupy the
combined main-plus-alt stack. The caller count alone cannot establish a
margin under Bitcoin's 1,000-item limit, especially for repeated rounds or
surrounding protocol state.

| `n,t` | Final policy bytes | Paper one-round estimate | Byte delta | Static non-push opcodes | Core charge if multisig executes | P2SH redeem limit |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `10,5` | 454 | not defined for `t=5` | — | 64 | 70 | fits 520 bytes |
| `120,8` | 3,966 | 3,964 | +2 | 100 | 109 | exceeds 520 bytes |
| `147,8` | 4,819 | 4,801 | +18 | 100 | 109 | exceeds 520 bytes |
| `151,8` | 4,943 | 4,925 | +18 | 100 | 109 | exceeds 520 bytes |

For `t=8`, each round contains `31n` bytes of nine-byte signature and
20-byte hash payloads including one-byte push prefixes. The residual 246
bytes at `n=120` and 262 bytes at `n=147/151` include the puzzle public key,
selection code, constants, the stack correction, and whole-script optimizer
effects. Larger pool indices cross Script number encoding boundaries. The paper's expression is
an approximation; the measured delta changes sign across those boundaries.
The `n=10,t=5` row is an illustrative fragment, so the paper's `t=8` byte
formula is not applied to it. The 109-opcode Core charge for `t=8` includes
nine pubkey charges added at `OP_CHECKMULTISIG`; counting only 100 serialized
non-push opcodes would understate the legacy limit.

The generated locking script is a corrected fragment of the proposed protocol,
not a byte-for-byte reproduction of the printed Appendix B listing. It has
a terminal `OP_CHECKMULTISIG` boolean only if valid signatures, openings,
indices, and public keys are supplied in the required stack order. This
profile cannot establish clean-stack behavior, ECDSA validity, index
canonicality, relay policy, or consensus validity. In particular, Appendix
B.1's `OP_MIN` bounds an index but does not bind its raw value, as documented
in [NR-110](../../knowledge/negative-results/index.md#nr-110-clamped-hors-openings-do-not-bind-raw-binohash-indices).

## Reproduce

```sh
cargo test --locked --example binohash_appendix_b_resources
cargo run --locked --quiet --example binohash_appendix_b_resources
```

The [parameter frontier](../binohash-parameters/README.md) remains a paper
formula and independent-subset model. A complete two-round, signed Core
fixture is required before its full-script size, stack bound, and work-factor
claims can be upgraded.
