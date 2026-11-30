# Corrected Appendix B two-round resource boundary

- **Question:** What does the complete policy-produced bytecode cost when two
  corrected Appendix B.1 rounds and Appendix A's 13-opcode pinning syntax are
  placed in one legacy locking script?
- **Comparison objective:** Measure raw concatenation and a stack-composable
  variant that clears unselected pools, at `n=10,t=5` and
  `n=120/147/151,t=8`, against the paper's two-round byte/opcode estimates.
- **Evidence:** `locally-reproduced` bytecode, static opcode counts and strict
  stack-only diagnostics. All four cleared configurations are
  `consensus-incompatible`: the `t=8` scripts exceed the legacy 201-opcode
  rule statically, while `n=10,t=5` reaches 204 when both multisigs execute.

## Construction and boundary

The [generator](../../examples/binohash_two_round_resource.rs) embeds two
instances of the corrected single-round [Appendix B.1 generator](../../examples/binohash_appendix_b_resources.rs).
Each has distinct, deterministic nine-byte DER-shaped **placeholder** pool
signatures and actual HASH160 commitments to deterministic openings
`two-round Appendix B opening {round}:{index}`. Appendix A's syntactic first
stage embeds a nine-byte anchor-shaped value and checks four 55-byte signature
items against fixed compressed public keys. It has 13 serialized non-push
opcodes, as in the [paper](https://robinlinus.com/binohash.pdf), but its
signature values are not signed or validated. This is not a pinning-security
test. The source PDF SHA-256 is
`1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a`.

The raw whole script places `OP_VERIFY` after round 1 and then begins round
2. Round 1's `OP_CHECKMULTISIG` leaves `2(n-t)` unselected hashes/signatures
on top of round 2's caller items, so this layout is **not stack-composable**.
The cleared variant drops those items after round 1. After round 2, it parks
the result, drops that round's leftovers, and restores the sole terminal
boolean. A strict `n=3,t=2` stack-only diagnostic confirms raw failure and
cleared success; bad opening, short puzzle and missing key-hint controls fail.
The diagnostic replaces each legacy multisig with stack-equivalent drops and
truth and skips actual Stage 1 signature checks. It runs in the repository's
strict tapscript-context interpreter with the 1,000-item combined stack limit
enabled. It establishes stack routing only, not legacy ECDSA or consensus.

The whole raw and cleared scripts each pass through
`ScriptCompilation::compile_with_policy()` before measurement. Every
configuration is below the 32 KiB optimizer cutoff, so the listed sizes are
the final optimized serialization. Whole-script optimizer effects are included
in each total; the independently compiled round and Stage 1 sizes are shown in
the checked [report](../../tests/data/binohash-two-round-resource.json) only
for attribution, not summed as a substitute for the whole script.

| `n,t` | Raw bytes | Raw static ops | Cleared bytes | Cleared static ops | Cleared conditional Core charge | Strict diagnostic peak | Deployment class, cleared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `10,5` | 1,170 | 180 | 1,182 | 192 | 204 | 55 | `consensus-incompatible` |
| `120,8` | 8,236 | 276 | 8,462 | 502 | 520 | 293 | `consensus-incompatible` |
| `147,8` | 9,942 | 276 | 10,222 | 556 | 574 | 347 | `consensus-incompatible` |
| `151,8` | 10,190 | 276 | 10,478 | 564 | 582 | 355 | `consensus-incompatible` |

The raw `t=8` scripts already contain 276 serialized non-push opcodes. That
exceeds the 201-opcode legacy consensus limit **without depending on whether
multisig executes**. The conditional charge adds nine public keys at each
multisig; it is an arithmetic projection from [pinned Bitcoin Core v30.3's
interpreter](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp),
not an execution trace. The cleared `n=147/151` scripts also exceed the
10,000-byte consensus script limit. At `n=120,t=8`, the paper estimates 8,028
bytes and 199 opcodes for two rounds plus pinning; raw and cleared whole
bytecode are 208 and 434 bytes above that estimate. These results apply to
the measured corrected generator and its stated cleanup, not every possible
implementation of Binohash.

At `n=120,t=8`, the raw 8,236 bytes equal the two independently compiled
4,017-byte rounds, the measured 201-byte Stage 1, and one `OP_VERIFY` byte;
there is no cross-component byte delta for this layout. Of its 208-byte gap
from the paper's approximation, 101 bytes are Stage 1's measured 201 versus
the paper's approximate 100, 106 bytes are the two corrected rounds, and one
byte is `OP_VERIFY`. The cleared whole script adds 226 policy-produced bytes
and 226 static operations at this pool size; the optimizer reduces paired
`OP_DROP` instructions to `OP_2DROP`. This attribution describes bytecode
costs, not executed work.

## Caller items and compatibility

The locking-script-only measurement supplies **zero inputs and zero hints**.
An Appendix B.2 caller for each round needs one puzzle signature, `t` indices,
`t` selected public-key hints and `t` preimage hints. The syntactic Stage 1
adds four signature operands. For `t=8`, all **54 legacy script-entry items**
coexist: 4 Stage 1 signatures, 2 round puzzle signatures, 16 index data
items, and **32 auxiliary hint items** (16 keys and 16 preimages). For `t=5`,
the corresponding counts are 36 total items and 20 hints. These are legacy
scriptSig data items, not SegWit witness items; there are zero witness items
and zero witness bytes. No scriptSig serialization or complete transaction was
built, so transaction weight and relay policy are unmeasured. The strict
stack-only peaks include all caller items and both main and alt stacks. They
are not legacy execution peaks or proof of a full protocol margin under the
1,000-item limit.

The `t=8` script cannot be a P2SH redeemScript because it exceeds the 520-byte
element limit. A bare legacy output is the relevant legacy script context,
but these generated versions fail the opcode rule (and the `n=147/151`
cleared versions fail size too). P2WSH and tapscript use different signature
semantics and do not reproduce legacy `FindAndDelete` behavior.
The toy cleared `n=10,t=5` script has 192 static non-push opcodes, but any
successful path through both six-key multisigs would incur 12 more Core
charges, crossing the 201-opcode limit. This is a conditional count from Core's
specified accounting, not a legacy execution trace.

## Reproduce

```sh
cargo test --locked --example binohash_two_round_resource
cargo run --locked --quiet --example binohash_two_round_resource | python3 -m json.tool
cargo test --locked --test primitive_metrics binohash_two_round_resource_metrics_are_current
python3 tools/kb.py validate
```

This resource failure does not settle whether a different algorithmic stack
layout can fit the limits. A signed, funded two-round fixture, exact
transaction serialization, low-difficulty grinding and security analysis
remain under [OP-011](../../knowledge/open-problems.md#op-011--reproduce-binohash).
