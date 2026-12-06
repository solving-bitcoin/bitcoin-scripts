# Open research problems

Each problem has a falsifiable completion criterion. Update comparisons and
negative results when closing one.

## OP-043 — Exact sorting certificate frontier

The [destructive-selection sorter](primitives/u4-sort.md) uses `n-1` hints and
linear script growth. At 32 canonical nibbles it measures 969 script bytes,
122 representative data-witness bytes, 31 hints / 63 total entry items,
718 executed non-push opcodes and a 66-item combined stack peak. Its zero-hint
selection-network baseline measures 3,044 + 63 bytes and a 36-item peak. These
are `locally-reproduced`, `unclassified` fragment results, not a sorting optimum.

**Complete when:** compare an exact canonical sort against an optimized
Batcher/bitonic network and at least one compressed-selector schedule at widths
8, 16 and 32, including encoding validation, hint/data serialization, all
entry items, output restoration, actual executed operations, and preserved
state. Publish a reproducible Pareto frontier for combined bytes and combined
stack peak, and retain malformed-hint, duplicate-multiplicity and out-of-pool
selector tests. Any claim of consensus or relay acceptance additionally needs
a complete validated spend; local stack enforcement alone is insufficient.

**Next priority (2026-09-28): OP-001, remaining Taproot transaction context.**
The interpreter repairs and explicit context-free consensus/policy profiles
are adopted. Complete-witness budgeting and annex signature context now have
an explicit constructor and a [funded comparison](tapscript-budget-validation.md).
The complete-witness preflight now validates the revealed script and control
block against the P2TR output. Seven funded depth-one fixtures compare valid,
mutated, and malformed control paths with pinned Core. The recorded comparisons
are `differentially-validated`; the preflight is not a complete transaction
validator. A separate [confirmed-output BIP68 comparison](tapscript-csv-validation.md#confirmed-output-bip68-maturity-follow-up-2026-09-28)
now matches Core immediately before and at exact height/MTP maturity while
preserving a missing-context `Unsupported` result.
The [absolute-finality comparison](tapscript-finality-validation.md) now checks
`nLockTime` at exact height and parent-MTP boundaries against Core, including
the all-final-sequence escape. It is a separate preflight, not an integration
with commitment, BIP68 and script validation. Next, validate the remaining
transaction context:
**complete when** valid and mutated Taproot commitments, annexes and Schnorr
signatures produce supported local verdicts that agree with pinned Core,
including budgets initialized from the full serialized witness. Unsupported
cases must remain distinct from rejection. The independent Core harness is the
oracle; local fragment acceptance must not be promoted to complete-transaction
validity before those checks exist.

The [checked PRINCE experiment](prince-core-validation.md) adds another bounded
primitive: three exact funded computation leaves are `policy-validated`, and
17 invalid-input/ciphertext fixtures reject. All 40 local/Core profile
comparisons match. The local API still checks only the leaf; complete
transaction and commitment checks come from Core.

The [signature differential experiment](tapscript-signature-validation.md)
isolates 13 remaining disagreements at the resource-repaired interpreter pin,
including six panics. Its complete funded transactions cover CODESEPARATOR,
unknown-key empty signatures, invalid x-only keys and disabled multisig opcodes.
All 20 local/Core comparisons agree after adopting `702544c9`, with zero panics
and two identical reports. These focused repairs are prerequisites to the full
transaction API; fixing them does not itself implement commitment, annex or
full-witness budget checks. The context-free profiles retain their guard.

The [budget follow-up](tapscript-budget-validation.md) adds `Exec::new_tapscript`
and a fallible dry-run helper, deriving the script, annex and initial signature
budget from the complete selected-input witness. Structurally invalid contexts
return constructor errors. Commitment verification, full transaction and policy
validation remain open; accepting the leaf or its budget cannot close OP-001.

## OP-025 — BLAKE3 derive-key boundary

Add a mode-correct derive-key construction to the tracked-stack BLAKE3 backend.
**Complete when:** a deterministic implementation matches the official
context/material vectors for an empty context, a short context, and a
multi-block context; records both `DERIVE_KEY_CONTEXT` and
`DERIVE_KEY_MATERIAL` phases, the derived chaining-key handoff, script bytes,
witness shape, and combined stack peak; and either executes under the 1,000-item
limit or records a measured negative result. See [NR-061](negative-results/index.md).

**Closed (2026-10-11).** `Blake3Mode::derive_key` runs the
`DERIVE_KEY_CONTEXT` phase on the host, because BLAKE3 requires a hardcoded
context. The context key becomes the generation-time chaining value of the
in-Script `DERIVE_KEY_MATERIAL` root compression. The short direct-u4 profile
matches the official derive-key vectors up to 8 bytes, plus every length up
to 32 for empty, short, and 150-byte (three-block) contexts against the
`blake3` crate. For the 32-byte message it measures 59,521 script bytes, a
111-byte representative witness of 64 data items, zero hints, and a 527-item
strict peak. Evidence is `differentially-validated`; deployment is
`unclassified`. Contexts over 1,024 bytes are rejected by the host helper.
Remeasured on 2026-10-16 with the stack-modelled generator: 43,928 bytes and
a 499-item strict peak.
See the corrected [NR-061](negative-results/index.md#nr-061-blake3-derive-key-mode-is-not-a-drop-in-unkeyed-extension).

## OP-019 — PRINCEv2 M-hat circuit frontier

Find a smaller repeated M-hat circuit for generation-time-key encryption.
**Complete when:** a fragment below 5,000 policy-produced bytes, including
table setup and cleanup and excluding plaintext pushes/output comparison,
matches the pinned upstream C fixtures plus seeded random keys/plaintexts,
uses zero hints and 16 input data items, and executes with the combined
1,000-item stack limit enabled. Report zero and nonzero keys separately.
The current zero-key baseline is 6,136 bytes and a 633-item peak. Table packing
and algebraic sketches without a priced executable circuit do not satisfy
this criterion; see [the layout search](negative-results/princev2-layout.md).
The new checked 6,426-byte zero-key leaf measures input validation and a
terminal predicate as well; it is a separate boundary and does not advance
the sub-5,000-byte fragment objective.

Progress: the reusable standalone `prince_m_layer()` fragment now measures
1,707 policy-produced bytes with 16 input data items, zero hints, and a strict
633-item peak. It includes canonical per-nibble checks (rejecting out-of-range
values and non-minimal encodings), packed table setup/cleanup, all four M-hat
blocks, and output restoration. This clears the byte target for the
linear-layer fragment, but does not yet demonstrate the complete
generation-time-key encryption circuit against the pinned C fixtures and
seeded random key/plaintext set, so OP-019 remains open.

## OP-021 — Taproot Merkle-path verifier

Resolve the missing dynamic byte boundary for Taproot `TapBranch` verification.
**Complete when:** either a sound native-opcode or Script-circuit verifier
accepts hostile leaf/sibling/direction inputs with exact tagged SHA256
semantics and reports script, witness, hints, stack, and execution costs, or a
machine-checkable lower-bound argument establishes that the current opcode set
cannot bind the two 32-byte nodes without a general byte-concatenation circuit.
The current inspected negative result is [NR-057](negative-results/index.md#nr-057-native-taproot-merkle-branch-adapter-is-not-available).
PR #17 is a measured fixed-prefix u4 boundary, but it does not close this
problem: ordering, native byte handling, and complete-spend validation remain
open.

## OP-022 — Constant-composition Script decoder

Recover the canonical 20-byte message from the 49-digit fixed-composition
Winternitz encoding inside Script. **Complete when:** a decoder rejects hostile
length, radix, composition, and unused-rank inputs; returns exactly 20
canonical bytes; reports script, witness, hint, stack, executed-opcode, and
execution-class costs; and is compared against the host `decode_message` helper
on deterministic boundary vectors. The current inspected non-composable
boundary is documented in `research/constant-composition-decoder-negative`.

## OP-001 — Strict execution matrix

Add explicit legacy/P2WSH/tapscript strict and research-unlimited execution
modes. **Complete when:** every cataloged local configuration records its mode,
strict tests enforce relevant limits, and relaxed success is visibly labeled.

Initial progress (2026-09-10): the shared tapscript wrapper checked the initial
1,000-item limit, the 520-byte witness-element limit, and combined main/alt
depth after every instruction, including data pushes. Ten deterministic
[resource regression tests](../tests/execution_limits.rs) cover the boundaries
and all helper paths; the first six reproduced false acceptance before the
repair. `ExecuteInfo` records the stack-limit choice and labels count-disabled
execution `research-unlimited`. These are `locally-reproduced` resource checks,
with deployment `unclassified`, not a completed strict consensus matrix.
The [support README](../src/support/README.md) records upstream limitations.

Adoption follow-up: immutable interpreter integration
`4b7269a415f21be3fccee9730547f1426eb80326` contains resource checks, stack-index
bounds, and executed-only minimal-push validation (upstream PRs #18, #19, #20).
The Cargo patch covers both direct execution and `bitcoin-script-stack`;
duplicate wrapper checks are removed. Ten resource tests, 15 profile tests and
the three-slot isolated Winternitz malformed-index regression pass against
that dependency. Historical `ba96bc2` measurements retain their original pins.

The new `support::tapscript` API separates consensus numeric rules from policy
minimality and 80-byte witness-item limits, preserves mandatory `MINIMALIF`,
and implements the sequential `OP_SUCCESSx` pre-scan with correct resource
and parsing precedence. It disables experimental concatenation. Typed outcomes
distinguish executed scripts, pre-scan success, policy rejection, invalid syntax
and unsupported contexts; unsupported cases return no verdict. Existing
research helpers retain their defaults and explicit stack-limit distinction.
Local evidence is `locally-reproduced`, deployment `unclassified` by itself.

Remaining criteria include legacy/P2WSH modes, transaction/commitment
validation, broader signature-context coverage, full relay policy, malformed
input handling in older research helpers, and configuration-by-configuration
migration and revalidation. Signature operations, CODESEPARATOR, CLTV/CSV and
policy's upgradeable NOP handling are currently refused conservatively by the
context-free profiles, including when their opcodes appear in dead branches.
The [funded CSV comparison](tapscript-csv-validation.md) repairs a five-byte
operand panic and checks 19 complete spends against Core. The local executor
compares transaction version and `nSequence`; it does not know the funding
height or median-time history needed for BIP68 transaction finality. A new
host-side preflight accepts ordered confirmed-prevout heights, their prior-block
MTPs and a candidate block's height/parent MTP. Two funded CSV5 spends match
pinned Core both one height/time unit before and exactly at maturity. Missing or
inconsistent chain context returns `Unsupported`, never transaction rejection.
This satisfies the height/time boundary criterion for the recorded confirmed
prevouts, while same-block and mempool parents, chain-fact authentication,
absolute finality and full transaction validity remain open under OP-001.

The current [53-fixture Core experiment](core-validation.md) reproduces every
consensus/policy expectation and rejection diagnostic, with all 106 combined
local commitment/profile verdicts matching Core. Its depth-one mutations
preserve the separate leaf result, demonstrating that successful leaf execution
alone cannot establish commitment validity. The earlier 44- and 46-fixture
reports remain historical snapshots.

## OP-002 — Bitcoin Core differential harness

Validate complete leaves and transactions against a pinned Bitcoin Core
regtest. **Complete when:** deterministic fixtures compare local execution,
consensus acceptance, and `testmempoolaccept` policy results with a recorded Core
commit.

**Completed 2026-09-10 for the initial fixture scope.** The
[pinned Core harness](core-validation.md) compares 24 deterministic complete
Taproot spends against Bitcoin Core v30.3 commit
`49faec4f87f5cd19c88db01a82e5c68b087c8227`. It records local execution, independent
block acceptance, standard-policy acceptance, rejection diagnostics, full
witness sizes and transaction weights. All expectations pass. The isolated
HASH160/Preimage16 Winternitz leaf is `differentially-validated` and
`policy-validated` for the recorded message; other catalog configurations retain
their existing classes. Extending coverage to signatures, annexes,
legacy/P2WSH, and other primitives remains under OP-001 and their own deployment
criteria. [NR-045](negative-results/index.md#nr-045-core-differentials-expose-local-executor-boundaries)
records the historical local divergences. The adoption follow-up extends the
oracle to 44 fixtures with explicit local consensus/policy comparisons and
`OP_SUCCESSx`/minimality boundaries. Its separately recorded report preserves
the original 24-fixture baseline and its immutable interpreter provenance.

The PRINCE follow-up records 20 more complete spends, including canonical
nibble and exact-input-count enforcement under consensus. All expectations and
40 local profile comparisons pass, with two identical fresh-node reports.
Coverage of other keys, compositions and primitives remains an explicit
per-configuration obligation.

## OP-003 — Complete metric surface

Add executed opcodes, validation weight, complete witness size, and combined
stack peaks where currently null. **Complete when:** every active catalog record
has a representative configuration with a checked boundary or an explicit
reason the metric is instance-specific.

Progress (2026-09-10): the BLAKE3 table-lifecycle test now measures cleanup
independently, using its declared input layout. Its earlier subtraction of
optimized setup from an optimized unused setup/cleanup pair underflowed on
the unmodified `20a7fb2` baseline. Existing 353-byte setup and 166-byte cleanup
values are retained; no primitive snapshot was refreshed. See
[NR-044](negative-results/index.md#nr-044-optimized-lifecycle-lengths-do-not-isolate-cleanup-cost).

Validation-runtime follow-up: the first 2026-09-10 broad run with
`--skip fields::` was stopped after 22 minutes, so that run is not a full-suite
pass. The exhaustive u8 AND/OR/XOR tests formerly rebuilt table scripts for
all 65,536 pairs. The tests now compile each fixed operation once and supply
canonical ScriptNum witnesses, preserving every pair, carry/borrow result,
rotation amount, and host arithmetic comparison. Selected u4/u32 and RNS loops
receive the same treatment; touched random tests use fixed seeds. All 25
focused arithmetic tests pass in 19.36 seconds in the debug test profile on
macOS ARM64 (one diagnostic run, no timing-dispersion claim). Production
primitive generators and metric snapshots are unchanged. The ten resource
regressions, five active metric snapshots, knowledge validation, upstream-C
host PRINCE check, and corrected BLAKE3 lifecycle test also pass.

The subsequent default-pin broad run completed 408 unit tests with 21 existing
ignored tests and no observed failures. It was stopped after 2,310.48 seconds
with only the old BLAKE3 maximum-altstack test still running, before integration
tests. This run is incomplete. The
[compiler investigation](negative-results/compiler-validation-runtime.md)
found redundant unchanged-run searches, submitted as
[compiler PR #15](https://github.com/BitVM/rust-bitcoin-script/pull/15), and a
separate test-design flaw: constant BLAKE3 results plus unused-output cleanup
allow the optimizer to erase the source-level stack peak. The candidate
compiler reproduces all five active metrics and exact bytes for all 24 Core
fixture records, but remains an isolated experiment rather than the lab's
dependency pin.

The repaired BLAKE3 resource test subsequently passes all 34 configurations
under the unchanged compiler pin in 185.57 seconds, with all 56
[boundary measurements](../tests/data/blake3-resource-boundaries.json)
matching the candidate. Separate default-pin integration tests pass 18 checks
with three existing ignores; six documentation tests pass. Together, the
broad/targeted/integration/doc runs verify all 409 active non-field unit tests,
18 integration tests and six doc tests under the retained pins. The isolated
candidate also completes one uninterrupted non-field suite with those same
pass counts (135.316 seconds command wall time, diagnostic concurrent sample).
The original default-pin broad run remains explicitly incomplete.
**Validation-runtime follow-up completed 2026-09-10.** With repaired interpreter
`4b7269a4` and unchanged compiler `124b561e`, one full
`cargo test --locked -- --skip fields::` run passes 448 tests, with 24 existing
ignores and 143 field tests filtered. It uses
`CARGO_PROFILE_TEST_OPT_LEVEL=1 CARGO_TARGET_DIR=target/nonfield-opt1` to optimize
the host test binaries; debug assertions and overflow checks retain their
defaults, and Script compilation policy is unchanged. Wall time is 175.76
seconds in one reused-build run on Apple M3 Max/macOS ARM64, a diagnostic sample
without dispersion. All five active metric baselines pass unchanged. An earlier
attempt finished the library but encountered a not-yet-written Core report link
in knowledge validation; the final complete run follows publication of that
artifact and passes every integration and documentation test. The broader
OP-003 metric-surface criterion remains open.

Checked-PRINCE follow-up: three new active snapshot rows measure complete leaf,
data witness, full Taproot witness and combined stack peaks separately. Each
has exactly 16 entry data items, zero hints and 18 complete witness items.
Core verifies the full transaction weights. Executed non-push counts remain
null because input validation has branches; static counts are recorded
separately. Existing fragment baselines and their historical pins are retained.
With the provenance and checked-leaf additions, the full non-field suite passes
460 tests (24 existing ignores, 143 field tests filtered), including all six
active metric tests. Three fixture example tests and 30 Python tests pass
separately. The CI workflow now enforces these checks and all three Core
harnesses while retaining the field-test filter.

## OP-004 — Prime-log RNS frontier

Complete the exact-256-bit-product prime RNS deployment and batching frontier.
**Complete when:** a full tapleaf and transaction are differentially validated
against a pinned Bitcoin Core revision, complete witness/weight and validation
behavior are recorded, and prime-major batch crossover curves are measured for
stated reuse counts and live operand-state budgets.

Progress: the 15,626-byte, 183-item no-carry 75-prime table/Horner hybrid
remains the baseline. The current `locally-reproduced` flagship instead uses a
42-prime carry-optimized basis whose product is 513 bits. Packed coordinate
groups verify exact signed carry equations, and an
18-coordinate remainder-complement subbasis with product greater than
`2^257` establishes `r < N` once its values are globally bounded. For the
secp256k1 field modulus, the fragment is 10,950 locking-script bytes with a
301-byte serialized hint and a strict 231-item peak. The 144 hint items are 42
quotient residues, 42 remainder residues, 42 relation carries, and 18
complement residues. It is table-free, so none of those 10,950 bytes is
amortizable lookup setup.

A second `locally-reproduced` profile now supplies the previously missing
global binding inside the arithmetic fragment. It represents `lhs`, `rhs`,
quotient, and remainder with 16 centered base-`2^16` limbs each, derives four
canonical RNS vectors with exact binding carries, proves `lhs`, `rhs`, and
remainder below the target, and checks the modular relation over a 47-prime,
513-bit basis. It is 51,047 locking-script bytes with an 868-byte complete
299-item data witness, 32,772 static non-push opcodes, and a strict 305-item
peak. The script is table-free: 38,796 bytes are the four residue bindings,
10,794 are modular relations, 1,057 are range checks, and 400 are routing.
For programs that retain certified values, the separate one-value binder costs
9,773 bytes and returns both the 16 limbs and 47 residues, proving the value
is below `2^256`. Its `bind_value_below(N)` variant costs 9,860 bytes and also
proves the field bound required for operands and remainders.

A third `locally-reproduced` 46-prime profile makes that certificate boundary
composable. Its 9,832-byte binder consumes a 195-byte, 62-item `N-1` witness
and returns only 46 certified field residues at a 72-item peak. A 31,278-byte
multiplication consumes two such verified-path certificates, locally binds q
and r, and returns a new certificate. The `(N-1)^2` incremental witness is 471
bytes/170 items, the gate peak is 267, and its 20,799 static non-push opcodes
split across 443 bytes of validation, 9,851 q binding, 9,663 r binding, 10,799
relation, and 522 routing/output. Both fragments are table-free. The basis
product is 513 bits and 1.01865 times `2^512`.

The ordinary-product batch frontier is now reproduced for one through six
coordinate-major products. Six cost 64,462 bytes with outputs on the altstack,
or 64,912 after restoring all 450 outputs, at a strict 900-item peak. This is
30.8% below six independent returned-output fragments. Seven products begin
with 1,050 operands and are impossible under the current stack limit. A
two-proof no-carry modular batch was also executed and is dominated: 52,048
bytes versus 51,536 independently because routing exceeded table savings.

All profiles remain `unclassified`. The 10,950-byte profile is still
conditional: all supplied coordinates must be externally tied to canonical
encodings of corresponding unsigned integers below `2^256`, and operands must
be below the target. The 51,047-byte profile closes that binding boundary for
one operation, but it is still a fragment rather than a complete tapleaf or
transaction. The 31,278-byte composable gate closes q/r locally and inherits
lhs/rhs certificates, but assumes those vectors and its hints are already
adjacent. Its two-gate unit test inserts later inputs as script constants and
therefore establishes certificate-state reuse, not an all-witness-at-entry
layout. Bitcoin Core consensus and policy validation, executed-opcode and
validation-budget measurement, complete witness and transaction weight, and a
measured circuit scheduler with certificate fan-out/reordering remain open.

## OP-005 — SHAKE256 composable output

Avoid the 1,024-item raw-output failure. **Complete when:** a parameterized or
incremental squeeze passes strict stack checks and is differentially validated
against FIPS 202 for boundary message/output lengths.

Progress: `shake256_prefix` now parameterizes the output length. Prefixes of
1, 32, 135, 136, 137, and 256 bytes match the independent reference, and the
32-byte prefix peaks at 813 items and the rate-crossing 137-byte prefix peaks
at 893 items under the strict local executor. A complete 32-byte Taproot spend
with the 2,000,144-byte terminal fragment is accepted by pinned Bitcoin Core
v30.3 consensus; relay policy and an incremental consumer remain open.

## OP-006 — BN254 hinted-operation inventory

Catalog full costs and binding equations for every hint-producing field and
group operation. **Complete when:** each has adversarial-hint tests, witness
bytes, script bytes, stack peak, and reference comparison.

Progress: deterministic fragment bytes and combined main-plus-alt stack peaks
are recorded for addition across `Fq`, `Fr`, `Fq2`, `Fq6`, and `Fq12`, for
hinted multiplication and square across `Fq`, `Fq2`, `Fq6`, and `Fq12`, and
for `Fq` inversion. Witness bytes, adversarial-hint coverage, sparse and
Frobenius variants, retained-operand paths, and the group inventory remain.

## OP-007 — Pairing/Groth16 reproducible configuration

Define one stable four-pair verification instance. **Complete when:** script,
hints, vectors, deterministic generation, total metrics, and arkworks comparison
are checked without relying on an undocumented test fixture.

## OP-008 — Chunked verifier protocol cost

Map a full Groth16 verifier into strict challenge leaves. **Complete when:**
every chunk has authenticated input/output state, strict execution evidence,
transaction weight, and a complete challenge-graph security argument.

## OP-009 — One-time authentication security profiles

Turn parameters into concrete protocol guidance. **Complete when:** Lamport,
HORS, and Winternitz records include domain separation, key lifecycle,
multi-target bounds, message encoding, and end-to-end state transport costs.

Progress: `FastWinternitz` now fixes chain-start domain separation, typed
message/checksum encoding, a consuming in-process key API, numeric witness
bounds, mixed-radix checksum encoding, canonical bitwise witnesses, and
measured Wots32 time/size/stack profiles, including the explicit
script-size/witness-size and raw-chain-length tradeoffs. Durable crash-safe and
distributed one-time state, concrete multi-target bounds, raw ScriptNum
canonicality, and complete state-transport transaction costs remain open.

The original HORS-like helper upper-clamps witness indices, so its successful
openings do not bind the raw index sequence ([NR-110](negative-results/index.md#nr-110-clamped-hors-openings-do-not-bind-raw-binohash-indices)).
A distinct exact-index API now requires canonical in-range and strictly
increasing openings; focused local tests reject out-of-range, negative,
nonminimal ScriptNum, duplicate, reordered, and wrong-preimage controls.
The clamped API remains available. **Remaining acceptance criterion:** validate
the exact variant in an independently pinned Bitcoin Core spend, compare
complete transaction costs, and connect it to authenticated Binohash index
consumption in a funded legacy signature spend. The local script, serialized
witness, combined stack peak, and static non-push opcode comparison is
recorded in the HORS implementation README.
At toy `n=3,t=2` scale, a separate local fixture now routes one exact-HORS
opening's indices into `OP_ROLL` pool-tag selection without a second witness
selector. Its tags are not ECDSA signatures, so funded Core and full-protocol
integration remain open.

Compatible follow-up improvements add an exact verifier that carries the
residual digit and a staged Horner checksum. Exhaustive chain-digit tests
retain strict range and node-length checks. The relevant cost objective is
script plus serialized witness bytes for the same output contract, since a
smaller locking fragment can require a larger witness. An explicit clamped
lookup profile saves 134 script bytes by adopting the legacy upper-saturation
relation; strict raw-digit rejection remains separate. These improvements do
not resolve the remaining protocol criteria.

Hash choice is now executable for HASH160, SHA-256, and SHA-256 chains with
HASH160 endpoint commitments, including separate
derivation domains, all verifier profiles, independent host vectors, and
compiled cost measurements that account for SHA256-pair fusion. Still open:
quantify concrete forgery bounds for each choice at fixed chain count and
reuse policy. **Acceptance criterion:** a reviewed multi-target analysis of
this unkeyed construction for all three choices, paired with complete-transaction
costs for the same protocol and security target; hash-width bounds alone do
not satisfy it. The default `Preimage16` mode now shortens initial secrets,
while retaining native full-width hash outputs and the selected commitment
width. Include this
mode and the explicit `FullWidth` mode in that analysis: quantify the effect
of the 128-bit start-search space, chain counts, and multi-target attacks,
then compare complete transaction costs under the same stated forgery target.
A 128-bit start is not itself evidence of 128-bit collision resistance or
128-bit end-to-end forgery security.

The SHA-256/HASH160 hybrid now separates 32-byte internal nodes from 20-byte
public commitments. Its bitwise terminal is 3,812 script bytes; a strided
quotient/bit terminal uses 3,961 script bytes but reduces the Preimage16
zero-message fragment-plus-data total to 5,318 bytes. The latter uses 201
coexisting entry data items, zero auxiliary hints, and a 209-item combined
peak, versus 333/0/333 for bitwise. These are `locally-reproduced`,
`research-unlimited` metric results, with separate strict-stack tests. They
do not settle complete-transaction costs or the security criterion above.
Include the hybrid's 160-bit commitment width, approximately 80-bit generic
collision bound, maximum-digit raw-width relaxation, and strided quotient
clamping in the reviewed security model. **Cost acceptance criterion:**
compare all retained profiles over a specified message/checksum distribution
and the same complete protocol transaction, with strict consensus execution;
report both expected and worst-case total weight at the stated forgery target.

The earlier `ConstantSumWinternitz20` implementation losslessly encodes
all unchanged 20-byte inputs into 41 mixed-radix coordinates with sum 321,
eliminating checksum chains. HASH160/Preimage16 measures 2,680 script bytes
and an attained 944-byte maximum signer witness, totaling 3,624 bytes; exact
host counting gives mean total approximately 3,611.841783370768 over all
`2^160` messages, versus the baseline's exactly counted mean of approximately
3,795.262466089252. Its 82 entry data items, zero hints, and 93-item combined
peak are `locally-reproduced`, `research-unlimited` measurements. Independent
Python vectors and exact integer moments do not establish consensus validity
or a cryptographic reduction.

Constant-sum WOTS+ is covered by source `constant-sum-wots-2023`; the additional
Script-specific omission of individual upper-digit guards is a local
inference. Overflow selectors may read foreign stack values. Security relies
on the exact whole-vector sum forcing a decrease in some in-range coordinate
relative to the canonical signer vector, under honestly generated keys and
the chain inversion/collision assumptions. The bounded method adds radix
checks but still accepts valid fixed-sum codewords outside the host's
rank-below-`2^160` image. Neither method recovers or binds original bytes
onchain, and both retain the size-profile raw-width relation.

**Additional acceptance criteria:** independently review a reduction for the
overflow-tolerant whole-vector relation, including foreign-table reads,
mixed radices, raw ScriptNum encodings, and both numeric and strided witnesses;
validate boundary indices and complete leaves against pinned Bitcoin Core;
then compare complete transactions under the same forgery target. The former
`ba96bc2` executor panic at the exact `OP_PICK` bound is repaired by `4b7269a4`
and the exact fixture agrees with Core rejection. Strict table-escape tests
still do not validate all indices or the constant-sum complete protocol.
Any protocol claiming canonical 20-byte binding must additionally implement
and cost-check a rank/byte consumer, or explicitly require only the larger
terminal relation. See the [constant-sum primitive](primitives/winternitz-constant-sum20.md)
and [NR-041](negative-results/index.md#nr-041-20-byte-winternitz-search-and-overflow-relation-boundaries).

The newer [constant-composition implementation](primitives/winternitz-constant-composition20.md)
preserves arbitrary 20-byte inputs using 49 keys and radix-25 multiplicities
`[1 × 15, 2 × 7, 3 × 2, 14]`. Fourteen maximum-digit keys are implicit,
leaving 35 openings and 35 selectors. HASH160/Preimage16 reaches
1,598 + 802 = 2,400 maximum script-plus-signer-witness bytes when the entire
main stack is isolated by an explicit 70-item depth guard. Its combined peak
is 119; the composable 2,498-byte alternative peaks at 120. Both have zero
auxiliary hints. These `locally-reproduced`, `research-unlimited` results
supersede the earlier 3,624-byte combined frontier for terminal verification.

The [mixed-stage constant-sum implementation](primitives/winternitz-constant-sum-mixed20.md)
now improves the same boundary to 1,491 + 844 = 2,335 bytes with an entry
guard, or 2,334 bytes with its staged guard. It exactly validates a structured
union of 32,768 composition classes, but its parameter search remains heuristic.
The large gap between that union and the full constant-sum level leaves both a
smaller verifier and a more complete optimum certificate open.

**Further acceptance criteria:** validate the shrinking-pool invariant and
all selector boundaries against pinned Core, extending the exact upper-bound
fixture already repaired locally and checked against Core; review the
fixed-multiset one-time argument with cross-target chains, short starts, and
same-message witness aliases; and reproduce a BitVM3 consumer that binds the
reversible assignment and handles unused ranks without assuming an onchain
byte decoder. A claimed optimum must cover constructions beyond the bounded
composition/routing search. See [NR-042](negative-results/index.md#nr-042-constant-composition-search-and-endpoint-sharing-limits).

## OP-010 — External coverage review

Continuously compare this atlas with primary papers and active upstream Bitcoin
Script repositories. **Complete for a review cycle when:** sources are pinned,
new constructions are recorded even if unimplemented, superseded records are
linked, and the catalog-wide `as_of` date is advanced.

## OP-011 — Reproduce Binohash

The deterministic core is locally reproduced: selected serialized signature
pushes are removed at opcode boundaries before rust-bitcoin's legacy sighash,
including the out-of-range `SIGHASH_SINGLE` constant. A reduced two-choice
fixture now uses valid ECDSA signatures and confirms selected funded P2SH
spends and wrong-selection failures against pinned Core v30.3. Default Core
relay policy rejects the valid spends under `CONST_SCRIPTCODE`. A second toy
fixture now checks 2-of-3 `OP_ROLL` selection, a signature-size condition, and
an index-selected preimage predicate against pinned Core, including malformed
controls. A host-side six-mode matrix identifies which transaction-field
mutations change each canonical legacy sighash in one fixed template. The
[signed six-mode matrix](../research/binohash-signed-sighash-matrix/README.md)
now compares eight mutations per mode against pinned Core: all six baselines
are policy accepted and mined, 34 changed-digest variants are consensus
rejected, and 14 unchanged-digest variants are policy accepted. Those ordinary
P2SH signature checks do not embed signatures for `FindAndDelete` or establish
transaction pinning. A separate funded bare-legacy fixture now
combines four ordered signature-size checks (`82`, `02`, `81`, `01`) in one
Core-validated spend. It verifies mutation dependencies with cheap 71-byte
predicates; it does not impose the paper's security-scale pinning work. The
full protocol remains open because two-round grinding, authenticated Script
extraction, and complete protocol costs are not reproduced. A stronger
pinning result must reproduce the paper's work target and show the committed
template cannot be changed without that work under the stated threat model.

The [SINGLE pinning-skip regression](../research/binohash-single-bug-pinning-skip/README.md)
confirms nine funded field-mutation variants with the same embedded signature
while input index 1 is outside the one-output range. Two controls that restore
an existing selected output fail Core consensus. This counterexample requires
a full protocol to bind those fields with another authenticated predicate or
ensure the selected output exists; it does not establish pinning security.

The same 2-of-3 fixture now accepts two scriptSig encodings of the identical
signature stack in alternate Core blocks at the same height, with distinct
txids. A full protocol must specify and test whether its pinning or downstream
consumer binds the scriptSig serialization it relies on. The acceptance
criterion is a funded full-protocol Core fixture in which every allowed
scriptSig encoding has an explicitly checked transaction identity and
consumer outcome.

A [reduced two-round fixture](../research/binohash-two-round-subsets/README.md)
now executes two independent one-of-two embedded-signature pool selections
and puzzle checks in one funded P2SH spend. It establishes the sequential
legacy Script mechanics under Core consensus, including two selector-flip
failures, but uses tiny pools and cheap size checks. The selected indices are
consumed, so no authenticated Script-readable Binohash emerges. The full
two-round grind, pinning security, and complete protocol costs remain open.

A separate [reduced selector-export fixture](../research/binohash-two-round-digest/README.md)
copies the *same raw selectors* before those two signature checks and consumes
their canonical ordered value in a committed downstream Script predicate.
Pinned Core accepts one funded `[0,1]` instance and rejects wrong claims and
noncanonical selector aliases after the signatures. This closes only the
small-scale stack-routing/consumer gap: the output is public and is not
HORS/Lamport-authenticated, security-scale ground, or pinned to all transaction
fields. **Remaining acceptance criterion:** connect a security-scale two-round
grind and complete transaction pinning to an authenticated canonical consumer,
and validate its mutation and serialization boundaries under pinned Core.

A [combined funded fixture](../research/binohash-pinning-two-round-composition/README.md)
now executes the four-mode low-work pinning stage and both reduced subset
rounds in one bare-legacy input. This removes the prior uncertainty about
whether the two toy stages compose mechanically, including their shared
`OP_CODESEPARATOR` suffix and ten-item entry stack. It does not satisfy OP-011:
the pools are one-of-two, size checks are cheap, selectors are consumed, and no
authenticated Script-readable digest reaches a later consumer. Acceptance
still requires a funded Core fixture at the paper's stated work/security scale
that exports and consumes the authenticated digest with complete costs.

A [fixed-digest nonce-size probe](../research/binohash-der-size-grind/README.md)
now finds one 70-byte ECDSA signature after 188 deterministic trials and
validates its P2SH size check under Core consensus and default policy. A
different-size valid signature and a same-size invalid ECDSA signature fail
their distinct checks. This is a single low-work predicate, not a measurement
of the full subset grind or a security-scale work factor.

The [8-of-n planning report](../research/binohash-parameters/README.md)
establishes `C(120,8)=840,261,910,995` and finds that `n=147` first reaches
`2^42` combinations at fixed `t=8`. Under an independent uniform-hit model,
the paper's `n=120` setting has a 17.39% chance of at least one 42-bit puzzle
hit per round for a fixed transaction. Its size and opcode margins remain
paper-formula estimates, not measured Script or Core validation. Reproduce the
full script and actual grind distribution before drawing protocol conclusions.

An [Appendix B.1 static profile](../research/binohash-appendix-b-resources/README.md)
now measures policy-produced single-round locking scripts after correcting the
printed listing's misplaced multisig dummy and signature-selector offset:
4,017 bytes for `n=120,t=8` and a conditional 140-opcode Core charge if its
multisig executes. The correction parks `t` selected signatures on the alt
stack, inserts the dummy below them, restores them, and adds the selected-prefix
length `i` to the retained selector in each round. It also reverses the top
`t` selected public keys before the puzzle key so the terminal key order
matches the selected signatures while preserving Appendix B.2's caller order.
The printed pre-loop placement instead
shifts the first selector onto a 20-byte hash and cannot reach the intended
terminal check; relocating only the dummy can authenticate a different subset
than the signatures forwarded to multisig.
Appendix B.2 requires 25 legacy entry items per `t=8` round, including 16
auxiliary pubkey/preimage hints. Strict diagnostics now supply all caller items
with distinct deterministic matching HASH160 openings and measure combined main-plus-alt-stack peaks
of 39/268/322/330 for `n=10/120/147/151`. They replace the disabled tapscript
`OP_CHECKMULTISIG` with clean-stack drops, so they do not execute
legacy signatures or establish a consensus verdict. The static-profile values
are deterministic placeholder data. The diagnostic and static policy-produced
scripts have equal byte/opcode counts at each row but different literal hash
bytes; a separate distinct-opening nonzero-selector regression checks the
pre-multisig signature subset. A [pinned Core fixture](../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
uses a test-only 72-byte puzzle-signature size check and real distinct keys:
Core accepts the selected A,C spend in a block and rejects a swapped-key
control. Default policy rejects the valid spend under `CONST_SCRIPTCODE`.
This one `n=3,t=2` instance is `differentially-validated` and
`consensus-validated`; the static 55-byte-puzzle rows remain
`unclassified`. A separate [whole-script two-round profile](../research/binohash-two-round-resources/README.md)
now shows the corrected Appendix B.1 rounds cannot simply be concatenated:
the first round's `2(n-t)` unselected pool items cover the second caller's
data. At `n=120,t=8`, raw concatenation is 8,236 bytes/276 static non-push
opcodes, already past the 201-opcode legacy consensus limit. Clearing both
rounds' leftovers produces 8,462 bytes/502 static opcodes; at `n=147/151`
it also exceeds 10,000 bytes. Those specific generated layouts are
`locally-reproduced` and `consensus-incompatible`; the strict 54-item,
32-hint stack diagnostic is tapscript-only with signature checks substituted.
The remaining resource acceptance criterion is a different, stack-composable
two-round algorithm that fits 201 legacy opcodes and 10,000 bytes at stated
parameters, followed by a funded signed spend with exact scriptSig
serialization, composed stack peak and consensus/policy verdicts.

An [alternate compact routing profile](../research/binohash-appendix-b-compact-routing/README.md)
keeps the dummy before the loop with corrected depths and pulls the caller's
keys nearest first. It removes the alt-stack round trip and terminal key
reversal: at `n=120,t=8`, the final one-round script is 3,989 bytes with 108
static non-push opcodes and a conditional 117-opcode Core charge. Its strict
diagnostic includes all 25 caller items/16 hints and peaks at 269 combined
items. A separate `n=3,t=2` distinct-key Core spend passes consensus with a
test-only 72-byte puzzle check. The large static rows remain `unclassified`.
Even `2*117+13=247` from two isolated compact rounds plus the paper's
pinning count exceeds 201; this is a non-compositional estimate, so the
complete locking script and leftover-pool cleanup still require measurement.

A further [real compact-pool fixture](../research/binohash-appendix-b-compact-pool/README.md)
executes one `n=120,t=8` round with 120 distinct nine-byte ECDSA signatures
and recovered keys in a funded bare-legacy Core spend. Two separately signed
subsets pass block consensus in alternative blocks with the 71-byte test
puzzle, while swapped-key, wrong-opening, and unchanged-puzzle alternate-subset controls
fail; default policy rejects the bare input. The 4,017-byte locking script
cannot be pushed as a P2SH redeemScript. This does not validate the paper's
55-byte puzzle, four pinning checks, or two-round security profile. The acceptance criterion for
the remaining resource gap is a complete two-round signed spend with exact
locking bytes, unlocking serialization, full composed stack peak, Core opcode
charge and consensus/policy verdicts.

A separate pinned-Core raw sighash-byte census confirms that all 256 byte
values admit signed legacy P2SH spends, but only six canonical bytes pass
default `STRICTENC` policy. A fixed host template yields 256 distinct digests;
this does not establish independent or usable entropy after the full
Binohash script, pinning and grinding constraints are imposed.
The host digest helper now rejects `u32` sighash types above `0xff` because
the ECDSA signature carries only one flag byte. The raw host library does
produce a distinct `0x100` digest in one fixed template, but that value is
outside the signed-spend domain ([NR-111](negative-results/index.md#nr-111-high-byte-legacy-sighash-types-are-host-only-digests)).

A host-only 10-choose-5 enumeration now finds distinct digests for all 252
ascending subsets of one fixed template. It also shows reversed order and
duplicate selections alias unless the eventual Script consumer validates
length, range, uniqueness, order, and canonical encoding. The experiment uses
DER-shaped deletion targets rather than Core-validated ECDSA signatures.

If HORS is used to authenticate the Script-readable Binohash index sequence,
the original clamped verifier is insufficient for exact index binding; a
separate exact-index verifier now has strict local checks. See
[NR-110](negative-results/index.md#nr-110-clamped-hors-openings-do-not-bind-raw-binohash-indices)
and the remaining Core/integration acceptance criterion in OP-009. This local
HORS observation does not establish a flaw in the paper's complete protocol.
The [2-of-3 local consumer](primitives/binohash-hors-subset-local.md) now
reuses the same checked pair for HORS and `OP_ROLL` tag selection, but does
not execute the legacy signature path or bind a Binohash transaction digest.

A separate nine-byte anchor fixture confirms the out-of-range `SIGHASH_SINGLE`
signature boundary against Core but does not commit to transaction fields.

A separate two-spend fixture differentially checks an executed separator, a
dead-branch separator, legacy separator stripping, and before/after-boundary
`FindAndDelete` against pinned Core v30.3. It closes that exact scriptCode-view
gap without establishing the full protocol.

Implement the specified legacy signature-grinding construction and validate it
against a pinned Bitcoin Core regtest. **Complete when:** extraction correctness,
collision/work parameters, full transaction costs, mutation boundaries, and
malformed/grinding failure cases are reproduced from deterministic fixtures;
document how any policy barrier is handled without claiming default relay.

## OP-012 — Audit BN254 residue-witness subfield constraints

Determine whether the local `c`, `c_inv`, and `wi` pairing path enforces every
condition required by “On Proving Pairings,” including relevant proper-subfield
constraints highlighted by GHSA-76mq-v757-53gr. **Complete when:** the required
equations are documented, adversarial witnesses are tested, and either the
checks are proven present or the verifier is fixed. Do not infer local
vulnerability from the adjacent advisory without this analysis.

## OP-013 — BLAKE3 circuit-superoptimization frontier

The checked short-input frontier is 43,930 bytes and 499 stack items for 32
bytes (2026-10-16). It comes from a stack-modelled generator that stores
addition outputs and carries biased so that most lookup values are directly
`OP_PICK` depths, folds constants into lookup offsets, packs the XOR rows as
superstring pieces, and fixes a searched G-call order; see the
[primitive page](primitives/blake3-short-u4.md). It replaced the 59,529-byte
tracked-stack frontier, whose digit-routing searches (superstring XOR table,
fused modulo suffix, delayed tables, independent-nibble rotation orders) are
recorded with alternate radices, expanded witness schedules, eager routing,
little-endian state, raw-sum add-to-XOR fusion, final-round pair fusion, and
extra low-XOR planes in the negative-results index. Generator variants that
did not pay are in [NR-086](negative-results/index.md#nr-086-short-blake3-generator-variants-that-did-not-pay).
Operand fetches, mostly 3-byte rolls of deep state nibbles and 4-byte message
picks, are about 45% of the bytes. There are 501 items of strict stack
headroom in the representative short configuration.

**Complete when:** a reproducible joint circuit search or proof-producing
superoptimizer covers a precisely stated space of digit lifetimes, G-stage
fusion, lookup layouts, value biases, and per-call schedules on the same
checked `fragment-with-memory` boundary; every retained candidate passes all
short lengths, modes and malformed inputs; and it either beats 43,930 bytes
below the 1,000-item peak or records a machine-checkable lower bound for that
search space.

## OP-023 — BLAKE3 parent-tree composition

Add a standalone `PARENT` compression fragment over two 32-byte child chaining
values and compose it with at least two strict 1,024-byte chunk outputs.
**Complete when:** parent and two-chunk root outputs match pinned BLAKE3
reference vectors; malformed child-word encodings and extra witness items are
rejected; the complete tree reports locking-script bytes, serialized witness
bytes, static/executed opcode evidence where available, and combined main/alt
stack peaks; and the result is labeled with its actual consensus/policy
execution class rather than inherited from the current single-chunk fragment.

## OP-014 — Total-domain ScriptNum right-shift frontier

Determine whether a one-item ScriptNum representation can beat the four-byte
u32 backend for logical right shifts after all representation costs are
included. **Complete when:** shifts `1..=31` are correct for every semantic
32-bit boundary class including `0x80000000`; accepted raw encodings and any
negative-zero special case are explicit; input/output conversion, shared-table
setup, script bytes, executed opcodes, and strict stack peaks are compared on
the same boundary; malformed encodings are rejected; and a complete tapscript
leaf is differentially validated against a pinned Bitcoin Core revision.

Progress: `u32_compressed_rshift(shift)` now passes deterministic boundary and
malformed-input tests for every shift in `1..=31`. At shift 8 it costs 500
fragment bytes and peaks at five items, versus 499 bytes and seven items for a
local decode-byte-shift-reencode baseline. The full OP-014 criterion remains
open because the comparison is local and the complete Core differential is
not yet present.

The [historical PR #3 comparison](negative-results/index.md#historical-pr-3-rotate-and-mask-loses-on-the-tested-compressed-input-shifts)
reports dominance only for the tested compressed-input configurations. The
byte-oriented API remains unresolved: identify a caller and compare direct
four-byte shifting with compression, compressed shifting, and conversion back,
including validation and table setup/cleanup at the same boundary.

## OP-040 — Byte-competitive variable run-length decoder

`u4_expand_canonical_runs` fixes the run count in the locking script. On the
measured width-16 shapes it costs more script-plus-witness bytes than checking
the expanded nibbles in place. [NR-083](negative-results/index.md#nr-083-fixed-count-u4-run-length-expansion-loses-combined-bytes)
records those boundaries.

**Complete when:** one fragment accepts every canonical run count from 1
through a stated width, rejects zero-length, overlong, adjacent-equal,
non-canonical, and sum-mismatch witnesses at every pair, and either undercuts
the in-place canonical-nibble script-plus-witness total on a stated repetitive
witness or records a new measured negative result at that same boundary. A
single compile-time run count does not close this.

## OP-026 — Total-domain compressed-u32 shift pair

Determine whether a canonical one-item compressed u32 representation can
provide both logical shifts as a composable alternative to byte expansion.
**Complete when:** left and right shifts `1..=31` have like-for-like input and
output conversion costs, executed-opcode and strict combined-stack metrics,
malformed-wire rejection, complete tapscript leaves, and pinned Bitcoin Core
differential validation; any shift width dominated by byte expansion is
recorded rather than omitted.

Progress: deterministic local left-shift tests cover all widths and the direct
shift-8 fragment measures 492 bytes and five stack items versus a 490-byte,
seven-item local decode/shift/re-encode baseline. The result is a stack-shape
tradeoff, not a byte win, and the deployment criterion remains open.

## OP-015 — Native secp256k1 field circuit frontier

Turn the native 20,503-byte ordinary multiplication, 20,450-byte factor-16
multiplication, and 14,541-byte square fragments into a complete field-circuit
cost model. **Complete when:** a scheduler records
operand introduction, certificate fan-out, all-witness-at-entry routing, table
lifetime, and output consumption for a deterministic multi-gate circuit;
factor-16 encode/decode boundaries and domain-compatible addition/squaring are
charged explicitly;
representative and maximum witness serialization, executed opcodes, validation
weight, complete tapleaf/transaction weight, and preserved-state headroom are
measured; and at least one complete leaf is differentially validated against a
pinned Bitcoin Core revision. The current ordinary three-multiply and
five-square batches peak at 993 and 998 items, so any claimed larger batch must demonstrate
an explicit strict layout rather than extrapolate byte amortization.

## OP-016 — Spend-time explicit BIP340 verification

Remove the fixed-instance generator trust boundary without falling back to
`OP_CHECKSIG`. **Complete when:** one tapleaf accepts a signature selected in
the unlocking witness, binds `r` and `s` to the BIP340 tagged-hash challenge,
verifies the complete double-scalar multiplication with hostile intermediate
state, stays within consensus stack/element/transaction limits, and is
differentially validated against a pinned Bitcoin Core revision. The current
8,292,228-byte affine prototype meets the hostile spend-time input and
double-scalar semantics under `research-unlimited` execution, but its 32,556-
item witness, 33,589-item peak, and transaction weight are consensus-
incompatible. The separate 58,596-byte construction stays below the stack
limit only by fixing the key, message, and signature before generation and
trusting public challenge/GLV/wNAF/Jacobian work. Neither meets the complete
deployment criterion.

## OP-017 — Point-lock security and deployment validation

Close the remaining gap between functional point-lock tests and protocol
security. The exact funded committed-ECDSA P2SH fixture is now
`differentially-validated` and `policy-validated` against pinned Bitcoin Core
v30.3, with signature-substitution and output-count controls; its off-chain
setup proof remains unvalidated. **Complete when:** the three-check ECDSA lock
is executed as a complete bare and P2SH transaction against a pinned Bitcoin
Core revision, its
related-scriptCode reduced-sighash collision assumption receives a concrete
single- and multi-instance analysis, and its high-S completeness fallback is
confirmed under legacy consensus; the best generic forgery attack against the
60-byte `G/2` ECDSA predicate is reproduced or tightly bounded, reconciling the
conservative roughly 80-bit estimate with the Binohash paper's approximately
97-bit smaller-R search; all ECDSA leaves have configuration-specific
validation against a pinned Bitcoin Core revision under consensus and
applicable relay policy (the funded `G/2` and committed P2SH success fixtures
now pass both); the
committed-ECDSA setup statement has a byte-exact circuit and proof transcript
for at least one pinned zkVM backend; and the Schnorr adaptor flow is tested
against an independently maintained implementation with explicit nonce,
parity, transcript, and extraction checks.

## OP-018 — Complete explicit Ed25519/EdDSA verification

Build a spend-time Ed25519 verifier on a documented base-field representation.
**Complete when:** canonical compressed-point decoding, curve membership,
the selected subgroup/small-order policy, scalar canonicality modulo the
Ed25519 group order, SHA-512 challenge construction, and the full EdDSA
verification equation are implemented with hostile witness tests; a scheduler
accounts for field-value certification, fan-out, multiplication/squaring,
table lifetime, and authenticated chunk boundaries; complete script, witness,
stack, opcode, validation-weight, and transaction metrics are recorded; and a
deterministic fixture is compared against an independent RFC 8032
implementation and a pinned Bitcoin Core execution environment where
applicable.

Progress: the current ordinary-domain `u5_balanced_table` multiplication uses a
51-digit biased centered radix-32 stack encoding, 663 operand-bound lookups,
one scalar quotient, and 50 carries. Its certified-input gate is 9,893 bytes
with a 245-byte/51-item incremental hint and a strict 523-item peak; the
11,180-byte raw wrapper consumes a representative 398-byte/153-item complete
data witness. The retained bigint9 factor-8 gate is 19,903 bytes with a
31-byte/29-item incremental hint and a 719-item peak, so it remains a distinct
circuit-domain/witness tradeoff rather than the size winner. Both results are
`locally-reproduced` and `unclassified`. Generated-Script boundary and
adversarial tests for the radix-32 backend remain ignored by default.

A fixed-base group layer is now also present. The G29 schedule validates a
canonical scalar from eight packed words, selects one of 29 position tables,
and verifies 28 signed/identity-safe affine transitions. Its byte-minimizing
entry contains 672 hostile trace-data items, 84 direct quotient-hint items
(three per transition), and eight scalar items: exactly 764 items, all
coexisting at entry. Honest quotients use signed 23-bit slots and at most three
ScriptNum payload bytes. A 61-item packed quotient alternative is the physical
minimum for the same 1,932 bits, but adds a 25,570-byte raw decoder and is
therefore not the byte-minimizing choice.

The generator now produces one actual fragment containing the scalar validator
and stream, authenticated bit tries, sign/identity routing, trace and quotient
consumption, and every real affine kernel. Policy-precompiling the signed
kernels' smaller semantic steps saves 78,498 bytes; the final multi-megabyte
composition is 3,881,402 policy-produced bytes, 118,598 below the four-million-
byte comparison line.
The integrated strict schedule has been executed with those control paths and
peak-equivalent arithmetic stubs; scalar zero, one, and `l-1` each reach at
most 993 combined stack items. The positive, negative, and identity kernels
were executed separately before that size-only transformation; the optimized
kernels and full 28-kernel arithmetic schedule were deliberately not run
because generated long-running tests are opt-in. This fixed-base result is
`locally-reproduced` and `unclassified`, not a complete leaf or transaction.
An inspected depth-zero one-input/one-output projection is 3,886,238 WU before
the missing terminal point consumer, leaving 113,762 WU below the block limit
before block-level overhead and exceeding default transaction policy by nearly
an order of magnitude.

For a custom, key-specialized BLAKE3 variant, the fixed transcript prefix
`D32 || A32` can be compiled into the chaining value. The remaining exact
compression of `R32 || M32` measures 65,208 raw bytes, 128 checked u4 data
items, exactly zero hint items, and an analytic local peak of at most 591. The
host chaining computation matches standard unkeyed BLAKE3, but the generated
Script has not been executed. A direct composition with G29 is 3,946,610 bytes
before routing or curve glue but exceeds the stack limit whichever component
runs first. Packing 64 transcript bytes into the spare high bits of 64 existing
q items repairs that narrower coexistence problem with zero additional entry
items: the inspected model projects roughly 3.957 MB at the same 764-item entry
and 993-item frontier. Its final metric run was skipped, and it still omits the
entire `[h]A` side. The best inspected joint `[s]B-[h]A` radix-16 schedule is
instead near 7.59 MB and begins with at least 1,701 trace/hint packet items.
These are scoped results for the current affine trace, not a universal
impossibility result.

A newer candidate maps the verification equation to Montgomery coordinates
and certifies a slope chain with two relations per transition.
Using a 128-bit custom BLAKE3 challenge gives 45 selected groups and 44
transitions. Each transition packet has two packed trace fields (16 circuit-
data items) and exactly **two quotient-hint items**, so all 704 trace-data
items plus all 88 quotient hints total 792 raw witness items at entry. The
schedule carries the scalar inside later q hints; predecoding it into eight
words while restoring q returns 800 items. A full item-accurate synthetic
router is locally reproduced with a 25,231-byte raw/unoptimized fragment and a
strict combined main-plus-alt-stack peak of 813 items. Its complete strict
probe exceeds the centralized policy's 32 KiB cutoff and uses no optimizer. A
correlation-free radix-32 interval model matches the
prototype's exact sparse coefficient representation: the square product uses
`[4x12,3x1]`, sparse u/a fields and continuity products use `[4x3,3x13]`, and
sparse b/v fields use the staggered nine-limb layout `[4,6x7,5]` at offsets
`0,4,10,16,22,28,34,40,46`. The symmetry-specialized square groups doubled
cross terms before folding. Its q lies in `[-3,404,320,3,631,275]`, its
maximum reverse carry is 63,966,197, and maximum modeled ScriptNum arithmetic
is 2,046,918,304, leaving 100,565,343 of headroom. Regular continuity q remains
in `[-3,686,931,3,686,931]`; its complete coefficient, reverse-carry, and
maximum-arithmetic bounds are 2,072,011,424, 66,330,611, and 2,122,579,552.
The latter leaves 24,904,095 below the four-byte limit even after both
sign-routed b inputs are widened to the union `[-16*S_w,16*S_w]`. The first
one-product continuity relation is narrower: with its selected b input widened
the same way, its coefficient is 1,590,195,040, q remains in
`[-1,843,466,1,843,466]` (signed 22-bit), reverse carry is 50,483,722, and
maximum arithmetic is 1,615,479,104. Starting b/v directly with eight
six-digit limbs and one three-digit limb is unsafe at 2,746,042,313 maximum
arithmetic; the staggered four-digit first limb moves the wide sparse terms
away from the largest low product coefficients.

Limbwise sign routing is algebraically valid but creates an important boundary
condition. Negating all grouped limbs reconstructs the exact integer negative
of the original centered representative and hence the correct field element
`-v` modulo `p`; the largest possible six-digit limb is only 554,189,328.
That literal negative is not necessarily the backend's canonical centered
representative of `p-v`. It can differ by `p`, so regrouping the canonical
residue can shift the required continuity quotient by one per affected term.
The implementation now exposes a signed-direct-limb hint/witness boundary that
uses exactly the limbs emitted by the authenticated table. Focused strict
negative first and chained fixtures both pass; each chosen fixture demonstrates
a continuity quotient one below the canonically regrouped helper's value.

Using both ScriptNum signs gives each signed-23-bit q carrier nine metadata
bits, while the first signed-22 continuity q carries ten. The 56 q hints
consumed by the first 28 response transitions therefore carry 505 transcript
bits. The concrete schedule extracts and clears the normally-zero padding bit
from eight early packed trace fields. All eight enter `R32 || M32` in its chunk
order, and the final response q-metadata bit is the forced-zero 513th bit,
without touching future challenge-side packets or adding entry items. Across
all 88 q hints the exact mixed-width channel is 793 bits. Twenty-nine final
challenge-side signed-23 q items provide 261 bits for the 253-bit scalar. The
entry stores response packets before challenge packets so these scalar
carriers are shallow. The q-restoring predecode/repack route is strictly
executed at the synthetic 792-item packet boundary by
`examples/ed25519_h16_scalar_carrier_router.rs`; its raw size is 25,231 bytes,
and a 2,032-byte zero-growth block transpose then creates
challenge-first/response-last execution order. The width-parametric compact
carrier decoder, one-chunk-per-transition pair combiner, and padding-bit codec
are strictly executed by `examples/ed25519_slope_carrier_codec.rs`. The algebra
and interval models are respectively
`examples/ed25519_montgomery_slope_chain_model.rs` and
`examples/ed25519_montgomery_slope_bounds.rs`; carrier fragments, the router,
and the bound model are `locally-reproduced` and `unclassified` at their stated
boundaries.

The historical generation-only linker serialized the matching 45 direct-limb
tables,
all 44 transition bodies, fixed-message BLAKE3 compression, scalar carrier
router and transpose, validator/stream, pair/padding decoders, canonical
transcript unpacking, a 128-byte consume-and-drop message binding, H16
recoding, all physical routing, and the endpoint clean-stack predicate. After
correcting the hash fragment's compilation policy, those components project a
**3,828,057-byte** leaf; the superseded pre-policy whole serialization was
3,826,949 bytes and the corrected whole has not been regenerated. Challenge
byte `b_i` is independently recoded as
`e_i=b_i-127` in `[-127,128]`, with
`h=sum(e_i*2^(8i))+0x7f7f...7f`; the fixed negative bias multiple is absorbed
by the response initializer. This removes the carry chain and shrinks the
challenge-top table from 257 to 129 leaves. Tables plus recoding save 12,575
bytes without changing the 45 tables, 44 transitions, entry items, or hints.
Its corrected component partition sums exactly to the additive projection. Short
strict linker probes reproduce
packet/table/q/prior-state ordering, signed selection, remaining-q decoding,
and fixed-message preservation/rejection. The fixed-message compressor folds
the eight constant `M32` words into table addresses: binder plus hash is 64,118
bytes versus 65,315 for the corrected republish-and-variable-message pair, and
the strict host-differential hash probe peaks at 864 rather than 928. Both need
zero hint items. The strict whole control execution
substitutes peak-equivalent bodies for the multi-megabyte arithmetic and hash
fragments and reaches 999 combined items; the real first/chained local peaks
used at the critical rows are separately reproduced. The superseded whole was
generated but not executed; the corrected whole was not regenerated. See
[`ed25519-blake3-montgomery-slope.md`](primitives/ed25519-blake3-montgomery-slope.md)
for the component boundaries and custom signature definition.

A parallel G29 q-free construction derives each signed-22/23-bit quotient from the
completed relation accumulator instead of accepting it as witness data. Its
entry is exactly 704 trace-data items plus eight scalar words: **712 coexisting
data items and zero auxiliary hints**. It removes the q router, metadata
channel, and packet transpose. Its corrected components project a policy-
compliant **3,896,335-byte** leaf. The sole pre-policy generation produced a
3,895,323-byte whole with 2,087,154 static
non-push opcodes; no corrected whole opcode count is claimed without
regeneration. The projection is 68,278 bytes larger than the hinted projection
because its 44 derived kernels cost 2,982,140 bytes and its later-certified
packed-R hash boundary costs 67,806 bytes. Strict synthetic routing peaks at 763, the packed-R hash
strict-peaks at 824 and matches host BLAKE3, and separately executed derived
kernels imply an analytical worst complete-schedule frontier of **912**. The
multi-megabyte leaf was not executed.

The current successor combines three further changes. First, it uses the
bounded-search G32 response partition—width eight everywhere except lower
positions 21, 25, and 29 at width seven—plus the existing sixteen independent
challenge bytes, for 47 transitions. Second, its final challenge packet carries
51 canonical radix-32 `Rtilde` digits instead of eight packed words; the hash
helper checks and copies those digits into BLAKE3 while preserving the original
field for the fused terminal relation. Third, each curve relation uses a
symmetry-specialized square, and quotient derivation shares Script-authored
power-of-two pools within two phases. The current first transition uses fifteen
powers for bits 16 through 30; later transitions use sixteen powers for bits
15 through 30. The pools add no witness data or hints and leave no residue
across the hash boundary.
The exact entry is **803 coexisting circuit-data items and zero auxiliary hint
items per transition and in total across all 47 transitions**. The analytical
combined main-plus-alt-stack maximum is **995**, including the
script-authored pools; focused routing and individual kernel/hash interfaces
are strict-executed separately. Generated long-running tests and whole-leaf
execution remain opt-in.

The current implementation replaces full-word expansion with partial
decoding into the consumer's exact representation: 46 grouped-u decodes and
47 lambda-digit decodes consume eight data items each, require zero auxiliary
hints per invocation and in total, and have strict local peaks of 62 and 93
items including sixteen temporary Script-authored powers. Its relation
reducers use a single Horner residue and fuse sparse coefficient passes.
[NR-036](negative-results/index.md) records the bounded fragment comparisons.
Acceptance for a further reduction is a smaller policy-produced complete leaf
with all 803 entry items and zero hints retained, a combined-stack bound below
1,000 including decoder/pool coexistence, and focused malformed-input checks
against the original exact relation. Whole-leaf execution and Bitcoin Core
validation remain separate unmet acceptance criteria.

The final policy-produced G32 serialization is **2,834,653 bytes** and contains
1,663,690 static non-push opcodes. Its disjoint component account is exact with
zero cross-component optimizer delta: 1,821,324 response bytes, 945,029
challenge bytes, 67,137 canonical-u5 fixed-message BLAKE3 bytes, 389 recoder
bytes, and 774 scalar-validator bytes. Because the whole leaf exceeds 32 KiB,
the compilation policy applies `CompileOptions::NONE`; the reported whole size
is unoptimized by upstream fixpoint passes. The deterministic production-shaped
host fixture serializes all 803 argument items to 3,863 bytes and commits them
with BLAKE3 digest
`896812f002f5c8b1a2816eed80ceb84e9822a9202ae226771a48091a6ef8c5d1`.
Its exact complete-witness, target, and minimum-block formulas are `S+3,902`,
`S+4,280`, and `S+5,048`; at the measured `S`, they are 2,838,555 bytes,
2,838,933 WU, and 2,839,701 WU, leaving 1,160,299 WU below four million. A
representation-aware conservative argument instead gives target/minimum-block
formulas `S+5,034` and `S+5,802`, leaving 1,159,545 WU.

A historical measured but non-selected lifecycle at `f7bb0c2` carries the
later 16-item Script-authored
power pool through canonical-u5 BLAKE3 and the recoder. It is technically
feasible, uses zero hints, and strict-peaks at 934 inside that boundary, but
saves only 25 bytes: 2,999,958 versus that revision's 2,999,983-byte split. It
also couples the hash and recoder to a nonempty alt stack. Production keeps the
explicit empty hash/final boundaries; [NR-035](negative-results/index.md)
records this operational tradeoff.

The historical hinted G29 transaction envelope is parameterized independently
of its glue. For any final leaf size `S` between 65,536 and `2^32-1`, a conservative
maximum-payload, depth-zero, one-input/one-P2TR-output fixture with these 792
entry arguments has an `S+4,706`-byte witness field and weighs `S+5,084` WU:
the witness has a three-byte count for 794 items, 704 trace values serialized
at their five-byte payload maximum, 88 q carriers at their four-byte maximum,
a five-byte leaf length, and a 33-byte control block. The exact hint count
remains two per transition and 88 total; all hints coexist with all 704
trace-data items at script entry. A minimum current-height witness-committing
coinbase plus the block header and two-transaction count costs another 768 WU.
Thus 3,994,148 bytes is the conservative leaf-size ceiling under that argument
upper bound and minimum block envelope; real miner coinbase data or extra
outputs lower it. At projected leaf size `S=3,828,057`, the transaction is
3,833,141 WU and the minimum block is 3,833,909 WU, leaving 166,091 WU. The deterministic
`examples/ed25519_montgomery_h16_envelope_model.rs` fixture reproduces these
CompactSize, serialized-size, and weight equations with the pinned
`rust-bitcoin` serializer. This serialization evidence is
`locally-reproduced`; deployment remains `unclassified`, and the transaction
is necessarily non-standard under the 400,000-WU default policy limit.
The deterministic honest fixture now fills all 792 argument slots and
serializes them to 3,958 bytes. For that fixture the exact target and
minimum-block formulas improve to `S+4,375` and `S+5,143` WU respectively;
at the projected linked size they leave 166,800 WU. The conservative formulas above
remain the content-independent planning bounds.

For the G29 q-free leaf, the deterministic 712-item argument witness is 3,561
bytes and the exact complete-witness/target/minimum-block formulas are
`S+3,600`, `S+3,978`, and `S+4,746`. At projected `S=3,896,335`, target and minimum block
are 3,900,313 and 3,901,081 WU, leaving 98,919 WU. The five-byte-payload
conservative target/minimum formulas are `S+4,692` and `S+5,460`; they give
3,901,027 and 3,901,795 WU, leaving 98,205 WU. All counts include exactly zero
hint items.

Canonical Edwards-point decoding, a subgroup/small-order policy for runtime
keys, standard SHA-512 challenge construction and reduction, and independent
RFC 8032 differential fixtures remain necessary for the original Ed25519
objective. The BLAKE3 slope construction instead defines a key-specialized
custom scheme with a torsion-shifted Montgomery-u commitment; it is not RFC
8032. The linked benchmark binds the same deterministic `M32` used by its host
signing fixture, but its disclosed fixture secret `a=987654321` makes the
exact leaf forgeable. The fixed `M32` is not a Bitcoin transaction digest and
provides no transaction authorization or replay protection. The custom scheme
also lacks a specified domain-separated nonce derivation; nonce reuse with
Ed25519 or another scheme under the same scalar would disclose the key. Its
pinned challenge takes digest bytes 0 through 15 as a little-endian integer,
and its response transports the 253-bit `C+s` value with three checked zero
high bits. Authorized transaction-message binding, nonce specification,
independent security review, complete transaction execution, and Bitcoin Core
validation remain open. The external-key generator and concrete honest
792-item hinted, 712-item G29 q-free, and 803-item G32 q-free witnesses exist at
host-generation boundaries. The G32 host probe audits all 47 transition pairs
and all 94 exact scalar relations without serializing q; the G29 q-free probe
does the same for its 44 pairs and 88 relations. None has been validated by
executing a complete leaf or by Bitcoin Core.

For the historical hinted baseline, one remaining byte experiment is to leave
the BLAKE3 backend's 330 lookup-table items below `prefix | digest` instead of
moving the 337-item prefix during hash cleanup. An isolated 2026-09-16 probe
removed the park/restore around cleanup, but generation stopped at the tracked
stack-variable topmost assertion before a Script was serialized. That only
establishes a current generator/API boundary; a hand-written linker remains
unexplored. **Accept when:** an exact linker variant preserves all routing and
clean-stack semantics, stays below 1,000 combined items in a strict schedule,
matches the standard BLAKE3 digest in a focused execution, and reports a
policy-produced leaf smaller than the 3,828,057-byte projection with the same 792 entry items
and exactly 88 hints.

## OP-020 — Bound-start hash paths and Binohash composition

The [pinned checkpoint experiment](primitives/pinned-hash-path-chain.md) now
prices a SHA-256 start pin and reproduces the substitution rejection in Core
v30.3. This covers the pinned start and checkpoint stream; the retained-bit
Lamport/Binohash consumer and general binding analysis remain open.

The optional-SHA256 binary path has a deterministic first-bit substitution
when its starting preimage is free (NR-056). **Complete when:** a complete
wrapper independently binds the start, rejects the known substituted opening,
uses normalized retained bits in any Lamport binding, and is checked against a
pinned Bitcoin Core revision in each claimed script context. Report pinning,
signature and binding costs, complete witness items (including zero or explicit
hint counts), combined stack peak, static legacy opcodes and policy results.
State the remaining cryptographic assumptions separately from execution tests.

## OP-030 — Ternary commitment composition frontier

Determine whether the ternary mixed-hash path becomes useful when a protocol
consumes native three-valued state rather than reconstructing an ordinary
integer (NR-072). **Complete when:** at least one ternary protocol composition
is implemented with its terminal predicates and surrounding state, compared on
a like-for-like boundary against binary and four-way alternatives with explicit
hint-item counts and combined stack peaks, and the three-codeword mixed-hash
binding assumption receives an independent analysis or a pinned Core
differential fixture.

## OP-024 — BLAKE3 XOF output frontier

Price a reusable BLAKE3 root-output continuation beyond the first 32-byte
digest. **Complete when:** a generation-time output length supports at least a
64-byte XOF vector, matches the independent BLAKE3 implementation, records the
additional output-block compression/routing/cleanup and witness shape, and
passes the combined 1,000-item stack check for the documented composition.

**Closed (2026-10-11) for 64 bytes.** The first 64 XOF bytes are the
complete root compression output, so no output-block compression is needed.
`blake3_short_mode_compute_script(.., 64)` copies `v[8..16]`, XORs it with
the constant chaining value through fixed XOR-table rows, and returns 128 u4
items. For the 32-byte message it measures 60,131 script bytes (+597 over the
digest), 64 data items, zero hints, and a 527-item strict peak including the
verifier. Remeasured on 2026-10-16 with the stack-modelled generator: 44,500
bytes (+570) and a 499-item peak. It matches the `blake3` crate in all three modes for every length up
to 32. Output beyond 64 bytes, which needs a counter-1 root compression, and
a multi-block limb-API XOF remain unimplemented. Neither is tracked as an open
problem until a caller needs it. See the corrected
[XOF record](negative-results/blake3-xof-output.md).

## OP-027 — Integrate signed-window decoding into a complete scalar schedule

The signed radix-32 decoder is only a representation bridge. A deterministic
composition now consumes its sign/magnitude output in a high-to-low U256 Horner
reconstruction, checks the exact scalar, and leaves a clean terminal result.
It is `locally-reproduced` under the strict combined stack limit: the table
loses through eight digits, then saves 166 bytes at 16 digits and 598 bytes at
32, while using 136 more peak items at both boundaries. **Accept when:** the
decoder is integrated into an actual elliptic-curve scalar multiplication
schedule with its existing point state, or a measured curve-level comparison
shows the composed layout is dominated. The current result does not close this
problem because the repository's curve schedules use width-8/9 windows and no
Bitcoin Core differential validation has been performed. This entry supersedes
the signed-window problem previously recorded under a second `OP-019` heading,
which collided with the PRINCEv2 M-hat frontier; that entry's scalar-level
criterion (a complete schedule measured under the strict limit that either
beats the branch schedule or records the layout as dominated) is answered by
the reconstruction above, so the remaining work is curve-level.

The current CSFS curve-level probe is a negative result: parameterizing its
fixed-base generator MSM for width 5 uses 52 windows and is 4,880,087 bytes,
versus 3,557,157 bytes for width 8. It also grows from 16,129 to 25,489
witness items. This makes the present CSFS target a no-go for radix-32
integration; OP-027 remains open only for a different curve schedule whose
window width and point-table costs are compatible.

## OP-028 — BLAKE3 keyed-mode frontier

Price a keyed BLAKE3 construction for the existing 32-byte input profile.
**Complete when:** a deterministic key-and-message vector matches the
independent BLAKE3 implementation, records the eight key words and
`KEYED_HASH` flag handling, reports witness and combined-stack costs, and
compares the result with the unkeyed profile under the same compilation policy.

## OP-065 — Complete Adler-state leaf validation

Build a complete, independently bound error-detection computation leaf for
the canonical Adler-32 state fragment. **Complete when:** a funded fixture
validates both residue predicates against a pinned Bitcoin Core revision,
rejects noncanonical bytes, wrong A/B, and over-limit composed state, and
records full leaf/control-block/data witness serialization, transaction
weight, consensus and relay-policy outcomes separately. Include explicit
zero hint counts and combined stack peaks. Keep the documented checksum
collision and lack of authentication explicit; Core acceptance must not be
represented as cryptographic security or inherited by other configurations.

## OP-031 — Positional nibble checksum composition

The new [modulo-17 integer residue](primitives/u4-mod17.md) is locally reproduced
with canonical runtime witnesses and an exact strict stack bound. **Accept when:**
a complete leaf with a caller-bound vector length and independently fixed residue
passes an immutable Bitcoin Core consensus differential harness, rejects all
single-symbol changes and unequal adjacent swaps in deterministic vectors, and
reports complete Taproot witness size, combined peak with surrounding state,
terminal predicate, compiler/interpreter/leaf pins and policy acceptance separately.
Record cancelling changes and same-parity permutations as expected collisions;
no authentication or Winternitz anti-forwarding claim follows from this checksum.

## OP-032 — U32 Fermat residue composition

The [paired-lane modulo-65,537 adapter](primitives/u32-mod65537.md) is locally
reproduced under strict resource checks, but its complete computation leaf has
not been exercised in a real spend. **Accept when:** a pinned Bitcoin Core
harness differentially tests the exact final leaf with unsigned boundary words,
all hostile witness positions, raw numeric aliases and wrong expected residues;
records compiler/interpreter/code/leaf pins, full transaction and witness sizes,
terminal predicate and combined stack with surrounding state; and reports
consensus and policy evidence separately. The 17-bit output interpretation and
expected modulus must be bound by its consumer; modular collisions are expected,
not authentication failures.


## OP-033 — Complete prefix-scan oracle

Validate a complete canonical modulo-16 prefix-vector leaf against an independent
Bitcoin Core transaction oracle. **Accept when:** the measured n32 complete
leaf and every-position malformed/canonical-alias vectors have differential
verdicts tied to exact leaf bytes, witness, transaction and Core revision;
record policy separately and include leaf/control block in witness weight.
The local997-item frontier and delta round trip do not close this criterion.


## OP-034 — Complete quarter-square product oracle

**Accept when:** a complete 32-pair exact-product leaf plus malformed and alias
vectors has differential verdicts against an immutable Bitcoin Core transaction
oracle, with exact leaf/witness/transaction hashes and full witness weights.
Record relay policy separately and test output ScriptNum sign-padding values
128..225. Local 483-pair resource acceptance and host products do not satisfy
that complete transaction criterion.

## OP-036 — Stable selection protocol composition

Determine whether stable filtering improves a real authenticated variable-output
consumer after binding selector meaning, retained count/vector and cleanup.
**Accept when:** an identified protocol composes the selector with its actual
caller state and terminal predicates, prices reverse and matched forward flag
schedules and the sparse indexed schedule where the count is fixed, records
all costs on the same boundary, records all preloaded data items and exactly
zero or explicit hint items, observes a combined peak no greater than 1,000,
and validates complete transactions against an immutable Bitcoin Core revision.
Report policy separately, including oversized discarded payloads and whole-leaf
optimizer options. A locally accepted routing fragment or constant literal
consumer alone does not close this criterion; see NR-078.

If the consumer requires one contiguous interval, bind the decoded start and
length to its actual payload positions. Price that guard and its entire entry
flag vector on the same boundary. See the
[single-run mask decoder](primitives/single-run-mask.md).

The [stable bipartition](primitives/stable-bipartition.md) retains both
groups. For a two-group consumer, use the same acceptance criteria and
include both output stacks and the cleanup of every payload. Compare the
single-cursor and recomputed-depth schedules at a width that both support.

## OP-037 — Authenticated decimal transducer composition

Determine whether the Damm table schedule is useful inside a real authenticated
numeric decimal protocol after message meaning, fixed length and order are
bound. **Complete when:** implement a consumer that independently authenticates
those properties and every checksum result, compare resident/row-table/branch
schedules on the same complete boundary (including routing, cleanup, witness
serialization and caller state), reject known forgeable codewords and numeric
alias attacks as appropriate to the consumer's encoding contract, and record
explicit ordinary data and hint-item counts per invocation and composed
configuration with combined peak at most 1,000. Any claimed consensus/policy
class needs a pinned Bitcoin Core differential fixture for that exact leaf.
The 28-message checksum-only composition and checks against literal final states
do not close this criterion; a freely recomputable check digit authenticates
neither the message nor its source.

## OP-038 — Unsigned-word integer-root frontier

Extend the floor-root operation beyond one nonnegative four-byte ScriptNum.
**Complete when:** a checked ordinary unsigned 32-bit word representation
supports 0..=2^32-1 and returns the exact canonical root, executes square-boundary
and malformed-limb/alias tests with compiled validation bypasses and unchanged
valid controls, records all conversion/routing/cleanup/terminal costs and
per-invocation plus composed data/hint counts, and compares against the
31-bit schedule on matched overlapping inputs. If hints are used, bind them and
count all live hints/inputs/results within the combined 1,000-item limit.
Any consensus/policy claim requires a pinned Core fixture for that exact leaf.
A five-byte single ScriptNum is rejected rather than a valid wider encoding,
and the 996-root 31-bit composition does not close this criterion.

## OP-039 — Streamed CRC-8 frontier

Can a smaller table lifecycle, bounded bit circuit or shared feedback layout
improve the complete-message byte/stack frontier? The current numeric
CRC-8 feedback constructor stops at 406 bytes because 812 entry nibbles
plus 188 items reach 1,000. Serial admits more input but is much larger.

Acceptance criterion: deterministically reproduce the same zero-init, MSB-first
0x07/no-xor CRC for at least 407 complete bytes, all inputs present at entry,
zero hints, combined main-plus-alt peak at most 1,000, and a final
policy-produced fragment at most 43,345 bytes. Include the same hostile
numeric domain, all setup/cleanup/packing and caller-state obligations;
label NONE results unoptimized. Audit every state/nibble transition, exhaustive
two-byte messages, malformed/alias/short inputs at every live position, actual
compiled guard/terminal/order mutations caught by the same assertions, exact
resource boundaries and repeated-message composition. Pin source/dependencies,
profiles, witness/hint counts, script and input hashes. Strengthened deployment
classes additionally need the appropriate complete Core/relay evidence. The
existing serial baseline does not meet the byte target.

**Closed (2026-10-11).** Keyed mode with a key fixed when the script is
generated replaces the IV with the key words and adds `KEYED_HASH`. Witness
shape and routing are unchanged. For the 32-byte message and official key, it
measures 59,532 script bytes versus 59,534 unkeyed, under the same compilation
policy and the same 527-item strict peak, with zero hints. Script size varies
slightly with the key; the all-`0x42` key gives 59,557. A key supplied in the
witness is not implemented. Remeasured on 2026-10-16 with the stack-modelled
generator: 43,915 bytes keyed (43,904 with the all-`0x42` key) versus 43,930
unkeyed, at a 499-item peak. See the retracted
[keyed record](negative-results/blake3-keyed-mode.md).

## OP-041 — Permutation decoding consumer frontier

The bounded factoradic decoder reduces witness items and stack peak but loses
combined bytes to separate Lehmer digits at widths 4/8/12 (NR-084).
**Accept when:** a concrete consumer uses the decoded permutation, preserves its
required live main/alt state, and measures both encodings on equal complete-leaf
boundaries with data bytes/items, exact hint counts, executed non-push opcodes
and combined peaks; either demonstrate a useful composition enabled by the
packed representation or record the consumer as dominated. Complete-spend/Core
validation is required before strengthening deployment claims. The 49-key
signature multiset representation is outside the present four-byte rank domain.

## OP-044 — Packed bounded-choice consumers

The [checked bounded divider](primitives/scriptnum-bounded-div.md) decodes
`x=31*a+b` for choice domains 32 and 31 with one operand, zero additional
arithmetic hints and a four-item combined peak. Its 85-byte fragment costs
more locking bytes than the matched 42-byte hinted verifier, which needs a
second entry item and peaks at eight. This decoder alone does not measure
sorting or other protocol composition; the packed choice payload would itself
be a protocol hint when it carries auxiliary selector choices.

**Complete when:** integrate paired decoding into an exact selector/operand
consumer at widths 16 and 32, compare with independent selectors under the
same semantics, and publish final whole-script bytes, full data-witness bytes,
every hint/operand item at entry, executed operations and combined peak.
Include routing, retained outputs, caller state and malformed/out-of-pool
selector tests. Record a negative result if decoding/routing erases the saving;
zero auxiliary arithmetic hints cannot substitute for protocol hint accounting.

## OP-042 — Reflection witness consumer frontier

Half-vector expansion improves complete-leaf bytes and entry items over raw
symmetry verification for the measured equal/complement domains. **Accept when:**
a polynomial or authenticated-state consumer requires this precise relation,
consumes the expanded vector with its live protocol state, and compares both
encodings on an equal boundary with witness bytes/items, exact hint counts,
executed opcodes and combined peaks. Record either a consumer-level improvement
or dominance. A general compression or deployment claim requires its own
semantics and full-spend/Core validation; odd complement centers remain excluded.

## OP-044 — Multiset-equality consumer frontier

The packed histogram test is measured standalone. **Accept when:** a concrete
consumer (for example a permutation check on witness-supplied nibbles) uses
it with its live protocol state and compares it against a hinted sorted-order
certificate on equal complete-leaf boundaries, with script and witness bytes,
data and hint items, executed opcodes and combined peaks; record either the
winning regime or dominance. A cheaper table schedule (reusing one table
across words) is also open. Complete-spend/Core validation is required before
any deployment claim.

## OP-045 — Sub-quadratic inversion counting

The pairwise count is quadratic in script bytes. **Accept when:** a Script
construction computes the same exact count for hostile 32-nibble vectors in
fewer policy-compiled script bytes than 3,709 plus witness bytes on the same
complete-leaf boundary, with exact hint counts, executed opcodes and combined
peaks, or a consumer of the count (permutation parity, Kendall-tau distance)
measures a hinted certificate that dominates it. Core validation is required for
any deployment claim.

## OP-046 — Hex-text consumer frontier

The decoders are measured standalone. **Accept when:** a concrete consumer
(for example comparing a witness-supplied hex digest text with a computed hash
or authenticating a textual commitment) uses a decoder together with its live
protocol state and compares it with a raw-byte witness encoding on equal
complete-leaf boundaries, with witness bytes and items, exact hint counts,
executed opcodes and combined peaks; record either a winning regime or
dominance. Base32, Bech32 and Base58 alphabets are unmeasured. Core validation
is required for any deployment claim.

## OP-047 — Bracket-structure consumer frontier

The balanced check is measured standalone. **Accept when:** a concrete consumer
(for example validating a serialized tree-shape or nested-script commitment)
uses it with its live protocol state and compares it with an alternative
encoding such as depth lists on equal complete-leaf boundaries, with witness
bytes and items, exact hint counts, executed opcodes and combined peaks.
Byte-wide (256-entry) summary tables are unmeasured. Core validation is required
for any deployment claim.

## OP-048 — Table-free Hamming distance

The fused-table Hamming distance pays a fixed cost of about 410 bytes and 258
extra stack items. **Accept when:** a Script construction computes the same
distance for hostile 16-nibble vectors without a resident table in fewer
policy-compiled script bytes than 874 on the same boundary, with exact peaks and
hint counts, or a consumer (a proximity or error-bound check) shows the
table-free metrics suffice. Core validation is required for any deployment claim.

## OP-049 — Cheaper hint-free ScriptNum expansion

The hint-free ladder costs about 57 script bytes per nibble. **Accept when:** a
Script construction expands a hostile 16-bit ScriptNum into four canonical
nibbles with no hints in fewer than 235 total script-plus-witness bytes on the
same boundary (the hint-checked form totals 72), or a protocol consumer shows the
hint-free form is required and measures its complete-leaf cost. Core validation
is required for any deployment claim.

## OP-050 — Frequent-element generalization

Boyer-Moore decides only a strict majority. **Accept when:** a Script construction
decides, for hostile 16-nibble vectors, whether any nibble exceeds a threshold
`n/k` for `k > 2` (a Misra-Gries summary with a verification pass), rejects
out-of-range nibbles, and reports script bytes, witness items, hint count, peak
and executed opcodes on the same boundary as the 486-byte majority fragment, or
a consumer shows the strict-majority form suffices. Core validation is required
for any deployment claim.

## OP-051 — Residue-check consumer frontier

The residues are measured standalone. **Accept when:** a concrete consumer (for
example a cheap necessary check on witness-supplied limb arithmetic) combines
casting-out residues with its live protocol state and compares them with an
exact check on equal complete-leaf boundaries, with witness bytes and items,
hint counts, executed opcodes and combined peaks, recording either a winning
regime or dominance. A delayed-reduction variant of the modulo-65,537 and
Damm schedules is unmeasured. Core validation is required for any deployment
claim.

## OP-052 — Luhn-with-repair consumer frontier

Luhn is measured standalone. **Accept when:** a protocol consumer that must
authenticate decimal codes (see OP-037) uses Luhn, Damm, or a cheaper
quasigroup together with its live protocol state, and compares them on equal
complete-leaf boundaries with witness bytes and items, hint counts, executed
opcodes, combined peaks and the measured undetected-error classes, or a
construction closes the `0`/`9` blind spot at less than Damm's 766 bytes for 32
digits. Core validation is required for any deployment claim.

## OP-053 — Delayed reduction in other table-backed folds

The delayed-reduction ladder replaces a resident table for modulus 16. **Accept
when:** the same replacement is measured for another table-backed or per-step
normalized fold in the repository (for example the exact-sum and mod-3 batch
projections) on equal fragment boundaries with script bytes, hints, peaks and
executed opcodes, recording a win or the regime where the table remains better.
Core validation is required for any deployment claim.

## OP-054 — Authenticated amount-to-checksum composition

The expansion is measured against Damm but not inside an authenticated protocol.
**Accept when:** a consumer binds the amount, its decimal meaning and the check
digit to an authenticated source (see OP-037), compares hint-free, hint-checked
and digits-only witnesses on equal complete-leaf boundaries with witness bytes
and items, hint counts, executed opcodes and combined peaks, and handles amounts
above 2^31 - 1 or records the limit as a constraint. Core validation is required
for any deployment claim.

## OP-055 — Composition-check consumer frontier

The composition check is measured standalone. **Accept when:** a concrete
consumer (for example a constant-composition one-time signature verifier or a
permutation-valued witness) uses it with its live protocol state and compares it
with a destructive-selection or hint-based design on equal complete-leaf
boundaries with witness bytes and items, hint counts, executed opcodes and
combined peaks, recording either a winning regime or dominance. A cheaper
table schedule that reuses one table across words is unmeasured. Core
validation is required for any deployment claim.

## OP-056 — Small-message Lamport versus Winternitz crossover

Lamport digits may beat Winternitz for very short messages. **Accept when:** the
Winternitz constructions are measured at 8, 16, 32 and 160 bits on the same
fragment-plus-serialized-signature boundary with 16-byte secrets and the
crossover (or its absence) is recorded against the 479, 958 and 1,916-byte
two-bit Lamport totals (and 9,580 bytes at 160 bits), including the conversion
each design needs to deliver the same authenticated data to an identical
consumer and terminal predicate. Core validation is required for any deployment claim.

## OP-057 — Rank-certificate consumer and network comparison

The claim check and the pairwise selector are measured standalone. **Accept when:**
the pinned zero-hint sorting baseline is composed with selection and cleanup,
then reproduced with the same single-result boundary at 16 and 32 nibbles and compared with the claim check
including the hint item, and a consumer (for example a median-of-reports or
threshold-ordering protocol) uses the winner with its live state, recording witness
bytes and items, hint counts, executed opcodes and combined peaks. Core validation
is required for any deployment claim.

## OP-058 — Hex text round trip and digest-text consumer

Encoding and decoding hexadecimal text are measured separately. **Accept when:** a
consumer (for example comparing a witness-supplied hexadecimal digest text with a
computed digest) combines the decoder and encoder with its live protocol state and
compares text, nibble and raw-byte witnesses on equal complete-leaf boundaries
with witness bytes and items, hint counts, executed opcodes and combined peaks.
Core validation is required for any deployment claim.

## OP-059 — MINIMALIF differential and subset-sum consumer

The canonical-selector behavior rests on the local tapscript executor. **Accept
when:** a complete Taproot spend containing the plain and explicit verifiers is
validated against a pinned Bitcoin Core revision with canonical, aliased and
negative-zero selectors, recording consensus and policy outcomes, and a concrete
consumer (for example a partition or cardinality condition) compares the plain
form with an alternative encoding on equal complete-leaf boundaries with witness
bytes and items, hint counts, executed opcodes and combined peaks.

## OP-060 — Ordered-sibling assertion and Taproot consumer

The comparison returns a Boolean over hostile vectors. **Accept when:** a Taproot
node-ordering consumer uses the packed comparison with `tapbranch-u4` and its live
state, and compares it with a hinted first-difference-index assertion (claimed
position, prefix equality and one nibble comparison) on equal complete-leaf
boundaries with witness bytes and items, exact hint counts, executed opcodes and
combined peaks, recording either a winning regime or dominance. Complete-spend and
Core validation are required for any deployment claim.

## OP-061 — Hinted presence composition and duplicate detection

The hinted presence bits are measured standalone with 32 hints per invocation.
**Accept when:** a consumer such as a distinctness or set-equality check (the flags
sum to `n` exactly when the vector has no duplicates) uses it with its live protocol
state and compares it with the zero-hint projection, the packed composition check
and the pairwise comparator on equal complete-leaf boundaries, with witness bytes
and items, cumulative hints for repeated use under the 1,000-item bound, executed
opcodes and combined peaks. Core validation is required for any deployment claim.

## OP-062 — Hinted conversions inside compressed u32 operations

`u32_compressed_add` uses the bit-ladder conversion; the direct compressed shift pair operates on the normalized magnitude instead. **Accept when:** a compressed operation is rebuilt with
the hint-checked conversion, correctness is preserved on every semantic boundary
class including `0x80000000`, and the complete operation is compared with the
existing one on an equal boundary with script bytes, witness bytes and items, hint
counts per invocation and in batches, executed opcodes and combined peaks. Core
validation is required for any deployment claim.

## OP-063 — Parity certificates for other GF(2)-linear maps

The lane-sum parity certificate verifies a position-independent XOR. **Accept when:**
the technique is extended to a position-dependent GF(2)-linear map such as a CRC or a
Hamming syndrome of a fixed-length message, with exact hint counts, soundness
established by exhaustive hint search on a small case, and script bytes, witness
bytes and items, executed opcodes and combined peaks compared with the existing
table-driven construction on an equal boundary. Supporting 213 nibbles and a
two-word lane split for vectors at 214 or above are also open. Core validation is required for any deployment claim.

## OP-064 — Histogram consumers and table reuse

The hinted histogram repushes its 16-entry table once per accumulator word. **Accept
when:** a schedule that reuses one table across words (or a two-sided multiset
comparison built on the same lanes) is measured on the same boundary, and a consumer
such as a sortedness or entropy-style certificate uses the histogram with its live
state, recording witness bytes and items, hint counts under repeated use, executed
opcodes and combined peaks. Core validation is required for any deployment claim.

## OP-068 — Zeckendorf consumer and composition cost

The [canonical Zeckendorf decoder](primitives/zeckendorf.md) proves a unique
binary positional numeral and can expose its decoded value to another fragment,
but no downstream consumer is measured. Its width-12 leaf uses 300 bytes plus 16
data-witness bytes versus 196 plus 16 for matched ordinary binary (NR-113).

**Complete when:** an actual consumer uses the exact decoded value and compares
its full boundary with ordinary binary and an ordinary scalar-only relation.
Record script bytes, exact data and auxiliary-hint item counts and serialized
bytes for every measured invocation or batch, combined main/alt stack peak,
static and executed non-push opcodes, and the depth/output-checking boundary.
Include malformed, adjacent-set-bit and wrong-output witnesses, caller-owned
state, the fixed terminal predicate, and the maximum-width cost or a precise
reason it cannot compose. A bounded arithmetic consumer is sufficient for the
first experiment; do not infer a protocol, compression or scalar-multiplication
win from representation uniqueness alone. Core differential validation is
required for any deployment claim.
