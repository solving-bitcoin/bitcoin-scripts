# Real compact-signature Appendix B pool

- **Question:** Can the corrected Appendix B.1 `n=120,t=8` single-round script
  use 120 distinct *real* nine-byte legacy ECDSA signatures and recovered
  public keys, rather than DER-shaped placeholders, in one Core-accepted spend?
- **Comparison objective:** Check two separately signed valid subsets in
  alternative funded bare-legacy blocks, plus swapped-key, wrong-opening,
  and alternate-subset-with-stale-signature controls.
  Compare the host's selected `SIGHASH_ALL` puzzle digest with one alternate
  subset. This does not test the paper's 55-byte puzzle or two-round scheme.
- **Evidence:** `differentially-validated` for this size-adjusted instance;
  **execution:** `consensus-validated`. Default relay policy rejects the bare
  input as nonstandard.

## Construction and parameters

The [generator](../../examples/binohash_appendix_b_compact_pool.rs) uses the
corrected [Appendix B.1 layout](../binohash-appendix-b-resources/README.md).
For pool entry `i=0..119`, set `r=1`, `s=i+1`, recovery ID 0, and sighash byte
`0x03`. All 120 resulting DER-plus-sighash items are exactly nine bytes and
distinct; their recovered compressed public keys are also distinct. The
generator verifies every pair with libsecp256k1 against the out-of-range
legacy `SIGHASH_SINGLE` digest `01 00…00`. These signatures and keys are public
test material and authenticate no transaction fields while the bug applies.
The 120 openings are deterministic UTF-8 strings
`compact Appendix B opening {i}`, committed with `HASH160` in the locking
script. There is no RNG seed.

The selected input is index 1 of a two-input, one-output transaction. The
caller pushes one puzzle signature, eight selected public keys in Appendix
B.2 reverse order, eight selected preimages in reverse order, and eight zero
indices: **25 legacy script-entry items**, of which the eight keys and eight
preimages are **16 auxiliary hints**. All coexist at entry. These are scriptSig
data, not SegWit witness items. The selected and alternate subset
`[0,1,2,3,4,5,6,8]` yield distinct host `SIGHASH_ALL` puzzle digests after
opcode-boundary `FindAndDelete` of the selected pool signatures. The puzzle
key signs each subset's digest with deterministic nonce data
`SHA256("compact Appendix B puzzle nonce" || counter_le_u32)`, checking
counters from zero. The second candidate for the first-eight subset and the
first candidate for the alternate subset are each 71 bytes including the
sighash byte, so the fixture uses a **test-only 71-byte size check**. These
one- and two-trial observations are not work-factor estimates.

The final script is compiled with `ScriptCompilation::compile_with_policy()`.
At 4,017 bytes it uses `CompileOptions::ALL`, below the 32 KiB cutoff. The
checked report carries the build-embedded compiler commit
[`124b561ed75ac3ec4c6ad99207d8dcdd3bc67180`](https://github.com/BitVM/rust-bitcoin-script/tree/124b561ed75ac3ec4c6ad99207d8dcdd3bc67180).
The [paper PDF](https://robinlinus.com/binohash.pdf) had SHA-256
`1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a`
when recorded by the underlying Appendix B resource profile on 2026-11-09.
The
script is too large for a P2SH redeemScript's 520-byte push limit, so the
funding transaction places it directly in a bare legacy output via Core's
`generateblock` RPC. The easy input spends a P2SH `OP_TRUE` output. No
unrelated outputs, witness data, or fee costs are omitted from the complete
spend figure.

## Core verdict and measured boundary

The [checked report](../../tests/data/binohash-appendix-b-compact-pool-v30.3.json)
pins Bitcoin Core v30.3 commit
[`49faec4f87f5cd19c88db01a82e5c68b087c8227`](https://github.com/bitcoin/bitcoin/tree/49faec4f87f5cd19c88db01a82e5c68b087c8227)
with verified release archive and binary hashes. Both selected subsets enter
connected blocks at height 103 in alternative chains; the harness invalidates
the alternate block before testing the first-eight subset. Swapping two selected
key pushes fails the
terminal multisig boolean; changing one preimage fails `OP_EQUALVERIFY`.
Opening `[0,1,2,3,4,5,6,8]` with matching keys and preimages but reusing the
first subset's puzzle signature fails the terminal multisig check; signing its
own digest succeeds. This confirms the subset-dependent puzzle digest boundary.
Default `testmempoolaccept` rejects the valid spend as
`bad-txns-nonstandard-inputs` because the bare input is nonstandard.

| Boundary | Observed result |
| --- | ---: |
| Final bare locking script | <!-- metric:binohash_compact_pool_lock -->4017<!-- /metric:binohash_compact_pool_lock --> bytes |
| Static non-push opcodes | <!-- metric:binohash_compact_pool_static_ops -->131<!-- /metric:binohash_compact_pool_static_ops --> |
| Conditional Core charge including nine pubkeys | 140 |
| Selected input scriptSig | <!-- metric:binohash_compact_pool_scriptsig -->584<!-- /metric:binohash_compact_pool_scriptsig --> bytes |
| Complete two-input, one-output spend | 723 bytes, <!-- metric:binohash_compact_pool_weight -->2892<!-- /metric:binohash_compact_pool_weight --> WU |
| Witness items / serialized witness bytes | 0 / 0 |
| Caller entry items / auxiliary hint items | 25 / 16 |

After `OP_CHECKMULTISIG`, the script leaves 224 unselected pool items below
the Boolean (`2(n-t)+1 = 225` stack items for `n=120,t=8`). A composition
that enforces `CLEANSTACK` must remove those items while preserving the Boolean.

The funding transaction is separate and excluded from the 723-byte spend
figure. The exact combined main-plus-alt-stack peak and executed opcode count
were not instrumented in Core. The earlier strict tapscript diagnostic for a
separately instantiated 120-of-8 prefix measured 268 combined items after
replacing `OP_CHECKMULTISIG` with clean-stack drops; that is a distinct
execution boundary and does not supply this Core instance's peak.

## Reproduce

```sh
cargo test --locked --example binohash_appendix_b_compact_pool
python3 tools/binohash_appendix_b_compact_pool_regtest.py --download-core
python3 -m unittest discover -s tools -p 'test_binohash_appendix_b_compact_pool_regtest.py'
cargo test --locked --test primitive_metrics binohash_appendix_b_compact_pool_metrics_are_current
```

The real compact pool validates two selections and Core legacy semantics; it
does not establish the 55-byte puzzle, subset-grinding distribution, four
pinning puzzles, a second round, authenticated Script-readable digest,
collision resistance, or default-relay deployability. P2SH cannot carry this
locking script as a redeemScript. P2WSH and tapscript have different signature
semantics and were not tested. See [OP-011](../../knowledge/open-problems.md#op-011--reproduce-binohash).

Primary sources: [Binohash Appendix B](https://robinlinus.com/binohash.pdf)
and pinned [Bitcoin Core legacy interpreter](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp).
