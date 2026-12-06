# Legacy transaction introspection

This module contains host-side research helpers for transaction-dependent
legacy Script behavior and a separate local tapscript composition fixture.
The legacy sighash helpers are not tapscript fragments and must not be
executed with the repository's default tapscript-only assumptions.

## Binohash core

`binohash::find_and_delete` removes canonical serialized signature pushes only
when they occur at parsed Script opcode boundaries. It removes repeated exact
pushes, but leaves non-minimal encodings and matching bytes inside another
push's payload untouched. This matches Bitcoin Core v30.3 commit
`49faec4f87f5cd19c88db01a82e5c68b087c8227`; truncated payload and
incomplete `PUSHDATA2`/`PUSHDATA4` length-header tests check parser parity
only and are not consensus-valid Script evidence.
`binohash::binohash_digest` then passes the mutated `scriptCode` to
rust-bitcoin's legacy sighash implementation. This reproduces the deterministic
mutation boundary used by a Binohash-style subset grind. A separate
[funded Core fixture](../../research/binohash-legacy-core/README.md)
constructs fixed ECDSA signatures and executes two complete P2SH spends. The
proof-of-work search and digest extraction into Script remain outside this
helper.

The focused tests cover canonical direct/`PUSHDATA1`/`PUSHDATA2` deletion,
embedded and non-minimal encodings, malformed parser termination,
subset-dependent digests, the legacy `SIGHASH_SINGLE` bug constant, invalid
selections, invalid input indices, and out-of-byte-range sighash flags. The host helper alone remains
`unclassified`; the separate funded configuration is
`differentially-validated` against Core v30.3 and `consensus-validated`, but
fails default relay policy. The PUSHDATA boundary tests use arbitrary byte
vectors to exercise the public host helper; they do not claim that vectors
larger than Bitcoin's DER-signature bound are valid signatures.

The public digest API accepts a `u32` for compatibility but rejects values
above `0xff`: a legacy ECDSA signature appends one sighash byte. The focused
boundary test shows that rust-bitcoin's raw `0x00` and `0x100` digests differ
for one fixed template, although `0x100` cannot be selected by such a
signature. See [NR-111](../../knowledge/negative-results/index.md#nr-111-high-byte-legacy-sighash-types-are-host-only-digests).

The [2-of-3 subset fixture](../../research/binohash-subset/README.md) separately
uses `OP_ROLL` to choose two embedded signatures and consumes their canonical
indices in a later Script predicate. Its public preimages and small size
filter demonstrate execution only; the full protocol remains open.

The [reduced two-round fixture](../../research/binohash-two-round-subsets/README.md)
executes two separate one-of-two embedded-signature selections in one funded
legacy P2SH spend. Its selected indices are `[0,1]` across the rounds. Core
mines the valid spend, rejects either flipped selector and a valid wrong-size
signature, while default policy rejects the valid spend under `CONST_SCRIPTCODE`.

| P2SH scriptPubKey | RedeemScript | Complete spend | Easy scriptSig | Selected scriptSig | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_two_round_lock -->23<!-- /metric:binohash_two_round_lock --> bytes | <!-- metric:binohash_two_round_redeem -->454<!-- /metric:binohash_two_round_redeem --> bytes | <!-- metric:binohash_two_round_weight -->2976<!-- /metric:binohash_two_round_weight --> WU | <!-- metric:binohash_two_round_easy_sig -->2<!-- /metric:binohash_two_round_easy_sig --> bytes | <!-- metric:binohash_two_round_main_sig -->605<!-- /metric:binohash_two_round_main_sig --> bytes | 0 | 0 |

The separate [two-round digest export](../../research/binohash-two-round-digest/README.md)
preserves the original two raw selectors through both signature checks,
requires canonical encoding, and consumes their ordered value in a committed
terminal predicate. The funded valid pair `[0,1]` passes Core consensus;
wrong claims and noncanonical aliases fail after both signature checks.
Default policy rejects this spend under `CONST_SCRIPTCODE`. Seven legacy
script-entry data items coexist, with zero auxiliary hints and witness items.

| P2SH scriptPubKey | RedeemScript | Complete spend | Easy scriptSig | Selected scriptSig | Static redeem non-push opcodes |
| ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_two_round_digest_lock -->23<!-- /metric:binohash_two_round_digest_lock --> bytes | <!-- metric:binohash_two_round_digest_redeem -->503<!-- /metric:binohash_two_round_digest_redeem --> bytes | <!-- metric:binohash_two_round_digest_weight -->3176<!-- /metric:binohash_two_round_digest_weight --> WU | <!-- metric:binohash_two_round_digest_easy_sig -->2<!-- /metric:binohash_two_round_digest_easy_sig --> bytes | <!-- metric:binohash_two_round_digest_main_sig -->655<!-- /metric:binohash_two_round_digest_main_sig --> bytes | <!-- metric:binohash_two_round_digest_static_ops -->43<!-- /metric:binohash_two_round_digest_static_ops --> |

The composed bare-legacy fixture advances both reduced boundaries by executing
the four pinning checks and both subset rounds in the same funded input.

| Bare locking script | Complete spend | Selected scriptSig | Caller items at script entry | Auxiliary hint items | Witness items |
| ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_composed_lock -->613<!-- /metric:binohash_composed_lock --> bytes | <!-- metric:binohash_composed_weight -->2300<!-- /metric:binohash_composed_weight --> WU | <!-- metric:binohash_composed_scriptsig -->436<!-- /metric:binohash_composed_scriptsig --> bytes | <!-- metric:binohash_composed_entry_items -->10<!-- /metric:binohash_composed_entry_items --> | 0 | 0 |

The [exact-HORS 2-of-3 consumer](../../research/binohash-hors-subset/README.md)
uses one opening's checked index pair for both HORS authentication and
`OP_ROLL` selection of three toy numeric tags. All three canonical pairs pass
strict local tapscript execution; malformed openings fail. It has no second
witness selector, ECDSA check, legacy sighash, or Core verdict. The full
policy-produced script is 153 bytes, the four-item serialized witness is 38
bytes, the combined stack peak is 12, and the static non-push opcode count is
68; there are zero hint items.

| Same `[0,2]` opening | Final script | Serialized data witness | Combined stack peak | Static non-push opcodes |
| --- | ---: | ---: | ---: | ---: |
| Clamped HORS alone | <!-- metric:binohash_hors_clamped_script -->89<!-- /metric:binohash_hors_clamped_script --> bytes | 38 bytes | <!-- metric:binohash_hors_clamped_stack -->9<!-- /metric:binohash_hors_clamped_stack --> items | <!-- metric:binohash_hors_clamped_static_ops -->19<!-- /metric:binohash_hors_clamped_static_ops --> |
| Exact HORS alone | <!-- metric:binohash_hors_exact_script -->110<!-- /metric:binohash_hors_exact_script --> bytes | 38 bytes | <!-- metric:binohash_hors_exact_stack -->10<!-- /metric:binohash_hors_exact_stack --> items | <!-- metric:binohash_hors_exact_static_ops -->35<!-- /metric:binohash_hors_exact_static_ops --> |
| Exact HORS plus selection consumer | <!-- metric:binohash_hors_subset_script -->153<!-- /metric:binohash_hors_subset_script --> bytes | <!-- metric:binohash_hors_subset_witness -->38<!-- /metric:binohash_hors_subset_witness --> bytes | <!-- metric:binohash_hors_subset_stack -->12<!-- /metric:binohash_hors_subset_stack --> items | <!-- metric:binohash_hors_subset_static_ops -->68<!-- /metric:binohash_hors_subset_static_ops --> |

The checked Core report fixes its complete-transaction measurement boundary:

| Pair | P2SH scriptPubKey | RedeemScript in scriptSig | Complete spend | First scriptSig | Selected scriptSig | Hint items |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `[0,1]` | <!-- metric:binohash_subset_lock -->23<!-- /metric:binohash_subset_lock --> bytes | <!-- metric:binohash_subset_redeem -->493<!-- /metric:binohash_subset_redeem --> bytes | <!-- metric:binohash_subset_first_weight -->2908<!-- /metric:binohash_subset_first_weight --> WU | <!-- metric:binohash_subset_first_easy_sig -->2<!-- /metric:binohash_subset_first_easy_sig --> bytes | <!-- metric:binohash_subset_first_main_sig -->588<!-- /metric:binohash_subset_first_main_sig --> bytes | 0 |
| `[0,2]` | 23 bytes | 493 bytes | <!-- metric:binohash_subset_second_weight -->2908<!-- /metric:binohash_subset_second_weight --> WU | <!-- metric:binohash_subset_second_easy_sig -->2<!-- /metric:binohash_subset_second_easy_sig --> bytes | <!-- metric:binohash_subset_second_main_sig -->588<!-- /metric:binohash_subset_second_main_sig --> bytes | 0 |
| `[0,1]` nonminimal puzzle push | 23 bytes | 493 bytes | <!-- metric:binohash_subset_first_nonminimal_weight -->2912<!-- /metric:binohash_subset_first_nonminimal_weight --> WU | 2 bytes | <!-- metric:binohash_subset_first_nonminimal_main_sig -->589<!-- /metric:binohash_subset_first_nonminimal_main_sig --> bytes | 0 |
| `[0,2]` nonminimal puzzle push | 23 bytes | 493 bytes | <!-- metric:binohash_subset_second_nonminimal_weight -->2912<!-- /metric:binohash_subset_second_nonminimal_weight --> WU | 2 bytes | <!-- metric:binohash_subset_second_nonminimal_main_sig -->589<!-- /metric:binohash_subset_second_nonminimal_main_sig --> bytes | 0 |

There are six scriptSig data pushes and zero witness items. The report does
not measure a combined stack peak or executed opcode count.
For each pair, Core accepts the nonminimal and canonical encodings in
alternate blocks spending the same prevout at the same height. Their txids
differ, though both are rejected by default relay policy.

The separate [Appendix B.1 resource profile](../../research/binohash-appendix-b-resources/README.md)
compiles a stack-corrected single-round locking script with deterministic
placeholder data. It relocates the printed listing's misplaced multisig dummy
below the selected signatures using `2t` alt-stack opcodes, offsets round
`i`'s final signature roll by the `i` previously selected signatures, and
reverses the selected key block before adding the puzzle key.
At `n=120,t=8`, it measures
<!-- metric:binohash_appendix_b_n120_lock -->4017<!-- /metric:binohash_appendix_b_n120_lock -->
policy-produced bytes and
<!-- metric:binohash_appendix_b_n120_static_ops -->131<!-- /metric:binohash_appendix_b_n120_static_ops -->
static non-push opcodes. The conditional Core charge is 140 if
`OP_CHECKMULTISIG` executes. It builds no unlocking
script or transaction and remains `unclassified` for execution.
Appendix B.2 requires 25 coexisting legacy script-entry data items at
`t=8`, including 16 auxiliary pubkey/preimage hints. The strict diagnostic
supplies all 25 items with distinct matching openings and measures a 268-item combined
main-plus-alt-stack peak after replacing only the disabled tapscript
`OP_CHECKMULTISIG` with clean-stack drops. It is a separate policy-compiled
instantiation: byte/opcode counts equal the static placeholder script, while
literal hash bytes differ. Distinct-opening/nonzero-selector regressions check
the exact pre-multisig signature subset. These static rows remain
`unclassified`. A separate [pinned Core fixture](../../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
accepts one funded `n=3,t=2` legacy P2SH spend with distinct selected keys
and rejects a swapped-key control. Its real puzzle signature needs a test-only
72-byte size check; it does not validate the static profile's 55-byte puzzle.
Default policy rejects the valid spend under `CONST_SCRIPTCODE`.

The [corrected two-round resource profile](../../research/binohash-two-round-resources/README.md)
adds the paper's 13-opcode Stage 1 syntax to two Appendix B.1 rounds. Raw
concatenation leaves the first round's unselected pools above the second
round's caller items and is not stack-composable. At `n=120,t=8`, the final
policy-produced raw script is 8,236 bytes/276 static non-push opcodes. The
version that clears those leftovers between and after rounds is
<!-- metric:binohash_two_round_resource_n120_lock -->8462<!-- /metric:binohash_two_round_resource_n120_lock -->
bytes with
<!-- metric:binohash_two_round_resource_n120_static_ops -->502<!-- /metric:binohash_two_round_resource_n120_static_ops -->
static non-push opcodes. Both exceed legacy's 201-opcode consensus limit;
the conditional nine-key multisig charges would add 18 if execution could
reach both checks. The static measurement supplies zero input/hint items.
The required legacy caller has 54 coexisting entry items at `t=8`, including
32 auxiliary pubkey/preimage hints. A separate strict tapscript stack-only
diagnostic supplies all 54 and measures a 293-item combined peak after
replacing legacy signature checks. The signatures are placeholders: no
signed spend, relay-policy verdict, or full-protocol security claim follows.

The separate [compact Appendix B routing experiment](../../research/binohash-appendix-b-compact-routing/README.md)
keeps the dummy before selection with corrected depths and pulls the caller's
selected keys nearest first. At `n=120,t=8`, its one-round policy-produced
script is <!-- metric:binohash_appendix_b_compact_n120_lock -->3989<!-- /metric:binohash_appendix_b_compact_n120_lock -->
bytes with <!-- metric:binohash_appendix_b_compact_n120_static_ops -->108<!-- /metric:binohash_appendix_b_compact_n120_static_ops -->
static non-push opcodes; conditional Core charge is 117. Its strict tapscript
diagnostic includes all 25 caller items/16 auxiliary hints and peaks at 269
combined items with legacy `OP_CHECKMULTISIG` replaced. A size-adjusted
`n=3,t=2` funded Core fixture validates distinct-key order but not the
profiled 55-byte puzzle or a composable two-round protocol.

The [real compact-pool fixture](../../research/binohash-appendix-b-compact-pool/README.md)
executes one funded bare-legacy `n=120,t=8` round with 120 distinct real
nine-byte ECDSA signatures and recovered keys under pinned Core. Two
separately signed selections pass consensus in alternative blocks, while
swapped-key, wrong-opening, and unchanged-puzzle alternate-subset controls
fail. Its 71-byte puzzle-size check is test-only; the 55-byte puzzle remains
unvalidated. The 4,017-byte bare locking script exceeds the P2SH redeemScript
push limit, and default policy rejects the bare input. The checked final
locking script is
<!-- metric:binohash_compact_pool_lock -->4017<!-- /metric:binohash_compact_pool_lock -->
bytes with
<!-- metric:binohash_compact_pool_static_ops -->131<!-- /metric:binohash_compact_pool_static_ops -->
static non-push opcodes. The complete 723-byte spend weighs 2,892 WU and
includes a 584-byte selected scriptSig; its Core stack peak was not measured.

The focused tests cover opcode-boundary deletion, subset-dependent digests,
the legacy `SIGHASH_SINGLE` bug constant, invalid selections, and invalid input
indices. The host helper alone remains `unclassified`; the separate funded
configuration is `differentially-validated` against Core v30.3 and
`consensus-validated`, but fails default relay policy.

The [six-mode mutation matrix](../../research/binohash-sighash-matrix/README.md)
checks which transaction-field changes affect the selected digest in a fixed
host-side template. It also isolates the non-committing out-of-range
`SIGHASH_SINGLE` case; this result alone remains `unclassified` for execution.

The [reduced four-mode pinning fixture](../../research/binohash-four-mode-pinning/README.md)
adds a complete funded bare-script spend with four ordered checks and six
field-mutation controls. Pinned Core accepts the signed spend and rejects all
six altered spends; default relay policy rejects the bare input. Its 71-byte
size predicates are low-work execution probes, not a security bound.

| Bare locking script | Complete spend | Selected scriptSig | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_four_mode_lock -->159<!-- /metric:binohash_four_mode_lock --> bytes | <!-- metric:binohash_four_mode_weight -->1756<!-- /metric:binohash_four_mode_weight --> WU | <!-- metric:binohash_four_mode_scriptsig -->288<!-- /metric:binohash_four_mode_scriptsig --> bytes | 0 | 0 |

The [signed six-mode matrix](../../research/binohash-signed-sighash-matrix/README.md)
checks the same eight field boundaries in funded two-input P2SH transactions
against pinned Core. It uses ordinary `OP_CHECKSIG` signatures and calls the
Binohash digest helper without selected FindAndDelete candidates. The six
baselines and changed-digest rejections have direct block verdicts;
unchanged-digest variants have default-policy acceptance verdicts.

The selected P2SH scriptPubKey is <!-- metric:binohash_signed_matrix_lock -->23<!-- /metric:binohash_signed_matrix_lock -->
bytes and its redeemScript is 35 bytes in scriptSig. The complete `ALL`
baseline weighs 1,152 WU; the `ANYONECANPAY|NONE` baseline weighs 1,156 WU.
Both have zero witness and hint items. The separate funding transaction is
excluded.

The [exact DER-size nonce probe](../../research/binohash-der-size-grind/README.md)
keeps one legacy digest fixed while varying deterministic ECDSA nonce data.
Its first 70-byte signature appears after 188 trials. A funded P2SH spend
passes pinned Core consensus and default policy; valid but wrong-size and
same-size invalid-ECDSA controls fail.

| P2SH scriptPubKey | RedeemScript | Complete spend | scriptSig | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_der_lock -->23<!-- /metric:binohash_der_lock --> bytes | <!-- metric:binohash_der_redeem -->39<!-- /metric:binohash_der_redeem --> bytes | <!-- metric:binohash_der_weight -->820<!-- /metric:binohash_der_weight --> WU | <!-- metric:binohash_der_scriptsig -->111<!-- /metric:binohash_der_scriptsig --> bytes | 0 | 0 |

The 23-byte scriptPubKey has two static non-push opcodes; the separate
39-byte redeemScript has three. The checked report records the build-embedded
compiler identity for the policy-produced redeemScript.

The [raw sighash-byte census](../../research/binohash-sighash-flags/README.md)
independently signs all 256 flag values in P2SH spends. Its canonical `01`
sample has this complete-transaction boundary:

| P2SH scriptPubKey | RedeemScript in scriptSig | Complete spend | scriptSig | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_flag_lock -->23<!-- /metric:binohash_flag_lock --> bytes | <!-- metric:binohash_flag_redeem -->35<!-- /metric:binohash_flag_redeem --> bytes | <!-- metric:binohash_flag_weight -->808<!-- /metric:binohash_flag_weight --> WU | <!-- metric:binohash_flag_scriptsig -->108<!-- /metric:binohash_flag_scriptsig --> bytes | 0 | 0 |

The sample uses a plain `OP_CHECKSIG`, without Binohash subset selection or
grinding. Stack peak and executed opcode count remain unmeasured.

The [10-choose-5 host probe](../../research/binohash-ten-choose-five/README.md)
enumerates all 252 ascending subsets for one fixed transaction and scriptCode.
It finds distinct local digests for this fixture, while permutations and
duplicate index vectors alias unless a Script consumer validates them. It does
not execute ECDSA or Core consensus.

The [nine-byte SINGLE anchor](../../research/binohash-single-anchor/README.md)
is another raw legacy P2SH fixture. A recovered public key verifies an
embedded minimum-size ECDSA signature when input index 1 is outside the
one-output range. Pinned Core accepts that spend and rejects adding an output
or moving the anchor to input index 0. Its checked complete-transaction
boundary is:

| P2SH scriptPubKey | RedeemScript in scriptSig | Complete spend | Easy scriptSig | Anchor scriptSig | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_anchor_lock -->23<!-- /metric:binohash_anchor_lock --> bytes | <!-- metric:binohash_anchor_redeem -->45<!-- /metric:binohash_anchor_redeem --> bytes | <!-- metric:binohash_anchor_weight -->732<!-- /metric:binohash_anchor_weight --> WU | <!-- metric:binohash_anchor_easy_sig -->2<!-- /metric:binohash_anchor_easy_sig --> bytes | <!-- metric:binohash_anchor_main_sig -->46<!-- /metric:binohash_anchor_main_sig --> bytes | 0 | 0 |

Combined stack peak and executed opcode count were not measured. The valid
spend is consensus-valid but fails default relay policy under
`CONST_SCRIPTCODE`.

The [SINGLE pinning-skip regression](../../research/binohash-single-bug-pinning-skip/README.md)
keeps that same embedded signature valid across version, locktime, input,
sequence, and output mutations while input index 1 is outside the one-output range.
Pinned Core mines nine disjoint variants and rejects the two controls that
make the selected output exist. This is a consensus boundary result; default
relay policy still rejects the valid spends.

| P2SH scriptPubKey | RedeemScript | Anchor scriptSig | Complete spend range | Witness items | Hint items |
| ---: | ---: | ---: | ---: | ---: | ---: |
| <!-- metric:binohash_pinning_skip_lock -->23<!-- /metric:binohash_pinning_skip_lock --> bytes | <!-- metric:binohash_pinning_skip_redeem -->45<!-- /metric:binohash_pinning_skip_redeem --> bytes | <!-- metric:binohash_pinning_skip_scriptsig -->46<!-- /metric:binohash_pinning_skip_scriptsig --> bytes | <!-- metric:binohash_pinning_skip_weight_min -->688<!-- /metric:binohash_pinning_skip_weight_min -->–<!-- metric:binohash_pinning_skip_weight_max -->732<!-- /metric:binohash_pinning_skip_weight_max --> WU | 0 | 0 |

These complete legacy transactions include the other 2-byte scriptSig and
exclude the separate funding transaction. The output-script and combined
mutations weigh 688 WU; the other seven variants weigh 732 WU. Combined stack
peak and executed opcode count remain unmeasured.

The separate [CODESEPARATOR fixture](../../research/binohash-codesep/README.md)
requires its caller to identify the suffix after the last executed separator
and to omit all parsed separator opcodes before calling rust-bitcoin's legacy
sighash API. Two funded Core spends validate selected embedded signatures on
both sides of that boundary, plus an unexecuted separator. This does not turn
the host helper into a Script evaluator: arbitrary control flow still requires
an independently established execution path.
