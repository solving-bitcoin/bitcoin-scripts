# Two-round Binohash selector export in a funded legacy spend

- **Question:** Can one exact pair of raw selector items survive two independent
  `FindAndDelete` signature checks and drive a later Script predicate?
- **Comparison objective:** Extend the [reduced two-round fixture](../binohash-two-round-subsets/README.md)
  with one downstream committed consumer, keeping both 71-byte puzzle checks,
  and compare a valid spend with changed selections, malformed encodings, and
  wrong consumer claims under pinned Bitcoin Core v30.3.
- **Evidence:** `differentially-validated` for this reduced instance;
  **execution:** `consensus-validated`. Default relay policy rejects it under
  `CONST_SCRIPTCODE`.

## Parameters and construction

There are two independent one-of-two embedded ECDSA signature pools. The
selected transaction input is index 1 of a two-input, one-output funded P2SH
spend, so each pool signature uses the historical out-of-range
`SIGHASH_SINGLE` digest. The puzzle signatures use `SIGHASH_ALL`; the first
selection is pool index 0 and the second is pool index 1. Each puzzle
signature must be exactly 71 bytes including its sighash byte. The public
keys and nonce data are deterministic public test fixtures. The target is a
low-work shape constraint, not a security parameter.

The scriptSig supplies, bottom to top, the claimed one-byte pair value `02`,
round 2 dummy and puzzle signature, round 1 dummy and puzzle signature, and
the two raw selectors `01` and empty. All **seven script-entry data items**
coexist before the redeemScript executes; there are **zero auxiliary hints**
and **zero SegWit witness items**. One `OP_2DUP` preserves the *same two raw
selector items* on altstack before either `OP_IF` consumes them. After both
`OP_CHECKMULTISIGVERIFY` checks, the script restores them in original order,
requires each to be exactly empty or `01`, and computes `2*s1+s2`. It checks
`HASH160(02)` against an embedded commitment and compares the resulting raw
value to the caller's `02` claim. The final `OP_EQUAL` leaves one truthy item
for the valid spend, with an empty altstack. The claim gives a directly
observable downstream consumer: a wrong claim changes no signatures but
fails after both signature checks.

The [checked Core report](../../tests/data/binohash-two-round-digest-v30.3.json)
records all transactions, candidate digests and signatures, compiler and Core
provenance, and consensus/policy results. The generator uses the first
deterministic pool variant and a bounded funding-template search to preserve
the same redeemScript after substituting the real funding txid. The checked
run takes **one then two** subset candidates in the two rounds and selects
funding-template adjustment **29** (30 attempts starting at zero). No RNG is
used. These are fixture observations, not work-factor estimates.

## Measured boundary

The policy-produced P2SH redeemScript is
**<!-- metric:binohash_two_round_digest_redeem -->503<!-- /metric:binohash_two_round_digest_redeem --> bytes**, below the 520-byte
push limit. It contains
<!-- metric:binohash_two_round_digest_static_ops -->43<!-- /metric:binohash_two_round_digest_static_ops -->
static non-push opcodes; its conditional legacy
Core charge is 47 if both two-key `OP_CHECKMULTISIGVERIFY` operations execute.
The P2SH locking scriptPubKey is
**<!-- metric:binohash_two_round_digest_lock -->23<!-- /metric:binohash_two_round_digest_lock --> bytes**.
The complete valid spend is **794 stripped and total bytes /
<!-- metric:binohash_two_round_digest_weight -->3176<!-- /metric:binohash_two_round_digest_weight --> WU**,
with scriptSig sizes **<!-- metric:binohash_two_round_digest_easy_sig -->2<!-- /metric:binohash_two_round_digest_easy_sig --> and
<!-- metric:binohash_two_round_digest_main_sig -->655<!-- /metric:binohash_two_round_digest_main_sig --> bytes**.
It has no witness serialization. The funding transaction is
excluded from the spend cost. The exact combined main-plus-alt-stack peak
and executed opcode count were not instrumented; the fixed seven-item entry
shape alone is not a peak measurement. The script is below the 1,000-item
combined stack limit for this Core-validated instance, but no bound for larger
pools or repeated compositions follows.

## Controls and limits

Core accepts the valid spend into a connected block. Flipping either
selector, reordering the pair, or duplicating a selected choice while keeping
the puzzle signatures fails a multisig check. A valid wrong-size puzzle
signature fails its size check. A wrong claimed pair and a nonminimal encoding
of the same numeric claim reach the downstream predicate and fail. Nonminimal
true (`0100`) and negative zero (`80`) selectors take the same respective
branches as their canonical values, pass the signature checks, then fail the
explicit raw-encoding predicates. These controls separate branch aliases
from signature failures. Duplicating a *choice across different rounds* is
not inherently forbidden by Binohash; the duplicate controls fail here
because they disagree with this fixed signed instance.

Default mempool policy rejects the valid spend as `Signature is found in
scriptCode` (`CONST_SCRIPTCODE`). P2WSH and tapscript have different sighash
semantics and are outside this fixture. The retained pair is a public toy
Script value, not a collision-resistant Binohash, an authenticated HORS or
Lamport message, a security-scale grind, or transaction pinning. The paper's
full [two-round design](https://robinlinus.com/binohash.pdf) and
[OP-011](../../knowledge/open-problems.md#op-011--reproduce-binohash) remain open.

## Reproduce

```sh
cargo test --locked --example binohash_two_round_digest
python3 tools/binohash_two_round_digest_regtest.py --download-core
python3 -m unittest discover -s tools -p 'test_binohash_two_round_digest_regtest.py'
```

The pinned Core revision is
[`49faec4f87f5cd19c88db01a82e5c68b087c8227`](https://github.com/bitcoin/bitcoin/tree/49faec4f87f5cd19c88db01a82e5c68b087c8227).
