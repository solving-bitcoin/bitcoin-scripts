# Negative, dominated, and boundary results

These records prevent repeated dead ends. They are scoped observations, not
universal impossibility proofs.

## NR-111: High-byte legacy sighash types are host-only digests

The rust-bitcoin 0.32.102 legacy sighash API accepts a `u32` and serializes all
four bytes into the signing preimage. Bitcoin Core's legacy ECDSA path instead
reads the hash type from the signature's final **one byte**. For one fixed
two-output transaction and scriptCode, a deterministic local test finds that
raw rust-bitcoin digests for `0x00` and `0x100` differ. The latter is a host
digest that no legacy ECDSA signature can select; varying high `u32` bits must
not be counted as extra Binohash flag choices.

The Binohash host helper keeps its `u32` API but rejects every value above
`0xff` with `InvalidHashType`. The focused test accepts `0x00` and `0xff`,
compares each with the raw library result, and rejects `0x100`, `0x101`, and
`u32::MAX`. This is `locally-reproduced`, `unclassified` host evidence. It
does not add a funded Core spend or establish default relay policy for
`0xff`; the separate [raw-byte census](../../research/binohash-sighash-flags/README.md)
covers those boundaries. See [OP-011](../open-problems.md#op-011--reproduce-binohash),
the pinned [rust-bitcoin source](https://docs.rs/bitcoin/0.32.102/src/bitcoin/crypto/sighash.rs.html#1015),
and [Bitcoin Core v30.3's interpreter](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp).

## NR-112: Corrected Binohash rounds exceed the legacy opcode budget when composed

The [two-round resource report](../../research/binohash-two-round-resources/README.md)
places two corrected Appendix B.1 rounds and the paper's 13-opcode Stage 1
syntax in one final policy-produced script. Raw concatenation is
**structurally non-composable**: `OP_CHECKMULTISIG` leaves `2(n-t)` unselected
hash/signature pool items above the next round's caller data. A strict
stack-only `n=3,t=2` diagnostic fails without cleanup and succeeds when the
leftovers are removed. The diagnostic substitutes signature checks and is not
a legacy consensus spend.

At `n=120,t=8`, raw concatenation has 8,236 bytes and **276 static non-push
opcodes**. Clearing both unselected pools yields 8,462 bytes and **502 static
non-push opcodes**. Both already exceed Bitcoin's 201-opcode legacy consensus
rule before either `OP_CHECKMULTISIG` adds its public-key charge. The cleared
`n=147/151` variants also exceed the 10,000-byte script limit (10,222/10,478
bytes). These generated layouts are `locally-reproduced` and
`consensus-incompatible` by exact serialized counts against the documented
consensus rules. This is not a lower bound for every possible Binohash
algorithm; a different representation of the pool and caller state could
change the cost. No valid signatures, funded spend, or collision-security
claim is established. See [OP-011](../open-problems.md#op-011--reproduce-binohash).

## NR-113: Canonical Zeckendorf validation costs more than matched power-of-two binary

The [canonical Zeckendorf decoder](../primitives/zeckendorf.md) adds
byte-canonical binary inputs, Fibonacci weights and a no-adjacent-set-bit rule
to one exact scalar decoder. Its matched power-of-two control uses the same
raw-canonicity checks, conditional weight additions and exact scalar comparison,
with no adjacency requirement. Neither one is a generic rank decoder or an
application-level commitment.

| Width-12 complete leaf, value 100 | Zeckendorf | Power-of-two binary |
| --- | ---: | ---: |
| Script bytes | 300 | 196 |
| Data witness bytes/items | 16 / 12 | 16 / 12 |
| Auxiliary hint items / bytes | 0 / 0 | 0 / 0 |
| Combined main-plus-alt peak | 16 | 16 |
| Static non-push operations | 210 | 133 |
| Executed non-push operations | 201 | 124 |
| Script + data-witness bytes | 316 | 212 |

The no-adjacency representation therefore costs 104 more leaf bytes on this
fixture, with no saving on this particular witness and no peak reduction.
Expected decoded value 100 is a locking-script constant, not a supplied scalar
or an auxiliary hint. Static counts include all branch bodies; executed counts
include branch delimiters but omit unexecuted `OP_ADD` bodies. The boundary is
complete-leaf, with terminal output checks and cleaning, not complete-spend.
Both are `CompileOptions::ALL` policy products under strict local tapscript
execution. Evidence is `locally-reproduced`; execution is `unclassified`.

Every one of the 4,096 width-12 masks is examined: 377 no-adjacent masks
decode bijectively onto `0..=376`; the rest reject. A prototype used `offset+1`
for the second `OP_PICK` after copying the first bit. This reselected that copy,
rejecting valid sparse vectors but leaving zero-only cases apparently correct.
The retained implementation uses `offset+2`, with adjacent-copy depth comments
and exhaustive falsification. This is a corrected scheduler bug, not an argument
that the numeral form is invalid. [OP-068](../open-problems.md#op-068--zeckendorf-consumer-and-composition-cost)
covers whether a real consumer needs the canonical form enough to repay its cost.

## NR-110: Clamped HORS openings do not bind raw Binohash indices

The existing [HORS-like verifier](../primitives/hors-hash160.md) intentionally
uses `OP_MIN` to upper-clamp each witness index. A deterministic `n=32,t=8`
strict local tapscript test changes the final canonical index from 31 to 32
without changing its preimage; both openings succeed. A wrong preimage for
the clamped commitment fails. Thus the verifier authenticates the *clamped*
subset relation, not the exact supplied index sequence. Reusing it unchanged
to sign Script-readable Binohash indices would leave an index alias.

The same test shows nonminimal `0100`, `00`, and negative-zero `80` hex
encodings are rejected by the local executor's default `MinimalData` check.
With `require_minimal=false`, they authenticate the corresponding numeric
indices, because the HORS script itself does not compare raw index bytes to a
canonical encoding. The Bitcoin Script reference classifies `MINIMALDATA` as
policy, not consensus. Both local tapscript profiles enforce the combined
1,000-item stack limit; both remain `unclassified` for deployment. Neither is
a Bitcoin Core legacy spend or proof that a composed Binohash protocol is
forgeable.

The clamping API and its measured 809-byte `n=32,t=8` script remain
available. A separate exact-index variant now rejects out-of-range and
noncanonical encodings and requires strictly increasing indices, excluding
duplicates and reorderings. That result is local tapscript evidence; it does
not yet authenticate a complete Binohash spend or establish Core consensus.
An `n=3,t=2` [local subset consumer](../primitives/binohash-hors-subset-local.md)
now routes one checked pair into `OP_ROLL` pool-tag selection without a second
selector witness; it still does not execute legacy ECDSA or Core.
See [OP-009](../open-problems.md#op-009--one-time-authentication-security-profiles)
and [OP-011](../open-problems.md#op-011--reproduce-binohash).

## Eager mismatch state exceeds the 500-pair frontier

The [unique-mismatch boundary](opaque-unique-mismatch.md) shows that
allocating a state item before consuming any pair fails at width 500.
The fused scan consumes the first pair before allocating state and
reaches exactly 1,000 combined items. Evidence is `locally-reproduced`;
execution is `unclassified`.

## NR-087: Hinted u4 sorting loses at small widths

The [exact sorter](../primitives/u4-sort.md) replaces repeated min/max scans
with `n-1` bounded destructive-selection hints. Against the checked zero-hint
selection network in `src/arithmetic/u4/sort.rs`, two inputs cost 37 script + 6
serialized data-witness bytes versus 30 + 5; four cost 97 + 14 versus 88 + 9.
The hinted form loses combined bytes by 8 and 14, respectively, without
reducing the stack peak. At eight inputs the measured combined cost reverses
to 247 versus 283, at the expense of seven hint items and an 18 versus 12-item
peak. This is a measured crossover against this baseline, not an impossibility
or optimum claim. Evidence is `locally-reproduced`; execution `unclassified`.

All operands and hints coexist at entry: width 32 carries 31 hints plus 32
operands, and width 499 carries 498 hints plus 499 operands. Deriving a batch
capacity from hints alone would overstate composability. The exact combined
peak is `2*n+2` for `n>=2`; width 499 reaches 1,000. An extra preserved item
rejects. The caller cannot treat sorted output as an order-sensitive message
binding: sorting removes order, and valid equal-value hint schedules are not
unique. The existing nondecreasing predicate only checks existing order and
does not prove multiset equality with an unrelated sorted witness.

Reproduce with `cargo test --locked arithmetic::u4::sort --lib -- --nocapture`.
The experiment includes full canonical checks on both sides, all stack
routing and cleanup, and final policy-produced bytes. Terminal comparisons and
transaction context are excluded on both sides. No optimized Batcher/bitonic
network has yet been measured; see OP-043.

The [raw multiset comparison](opaque-multiset.md) tests the distinct
problem of exact multiplicity across two opaque lists. It records why
checking membership without consuming matches is insufficient.


## Earliest u4 minimum schedules

The [packed argmin table](u4-argmin-schedules.md) loses on script bytes,
executed instructions and combined peak at width four. At width 128 it trades
additional stack items for smaller code and fewer operations. A minimum-only
scan cannot bind the earliest position, and resident state limits composition.

## Signed progression wide cross-sums and the three-input cost

The [progression counterexample](signed-progression.md) shows how numeric
equality can reject canonical five-byte cross-sums. The checked cross-sum
schedule uses byte equality and beats a carried difference by one script
byte and one operation for three inputs. Evidence is `locally-reproduced`;
execution is `unclassified`.

## NR-078: Forward stable filtering and redundant flag guards

The [stable-selection experiment](stable-selection.md) reproduces 970/1,070
fragment/leaf bytes and peak 66 for forward routing with reversal versus
496/596/65 for backward consumption, with the same 32 opaque payloads, native
MINIMALIF, 64 ordinary data items, zero hints and 129 witness bytes. Explicit
guards raise the backward fragment to 816 bytes and peak to 68, reducing its
frontier to 498 pairs. Discarding cannot repair entry element or policy limits.
Evidence is `locally-reproduced`; deployment `unclassified`.

In the [common-prefix experiment](opaque-common-prefix.md), counting all
equal pairs would include matches after the first mismatch. The matched
forward prefix state is correct but uses more bytes and one more peak item.

## Sliding modulo-three window limits

The [rolling-window comparison](u4-sliding-mod3.md) loses at width one,
retains the rescan stack peak, and shares a 16-entry lookup boundary
that cannot address the maximal width-eight initial sum. Its entire
output vector can collide for two different valid input vectors.

## Opposite-case ASCII gap admits punctuation

The [gap-only counterexample](ascii-pair-checks.md) shows that two exact
one-byte items separated by 32 can be punctuation. Checking the lower
value's uppercase interval and both byte widths closes that gap.
Evidence is `locally-reproduced`; execution is `unclassified`.

## NR-071: u4 MSB lookup table is dominated by grouped thresholds at n=32

The former 16-entry lookup implementation measured 440 locking-script bytes
and a 50-item peak. The first direct range-checked `nibble >= 8`
implementation measured 446 bytes and a 34-item peak at the same 32-nibble
boundary. That was a bytes-for-stack tradeoff, not domination: the lookup was
six bytes smaller. A per-nibble `OP_WITHIN` threshold measured 286 bytes and a
35-item peak, and the current schedule, which range-checks nibbles in groups of
three, measures 250 bytes and a 35-item peak, so the threshold dominates the
lookup on both counts. Its two-nibble-group variant keeps the 34-item peak at
277 bytes. See the [primitive page](../primitives/u4-msb.md#schedule-comparison).
This is scoped to `n=32`. Evidence is `locally-reproduced` for the retained
and lookup rows; deployment is `unclassified`.

## Carry checks for compact nibble sets

The [distinct-mask comparison](u4-distinct-mask.md) records the fixed
threshold cost at small widths and a duplicate carry that passes a
sum-only wrapper. Valid set masks preserve membership but discard order.

## Recomputed stable split depth fails at 499 pairs

The [stable bipartition boundary](stable-bipartition.md) shows why carrying
the live width allows 499 pairs while recomputing each roll depth exceeds
1,000 combined items. Evidence is `locally-reproduced` and execution
is `unclassified`.

## NR-049: Signature opcodes still diverge after resource repairs

The [funded signature experiment](../tapscript-signature-validation.md) records
20 complete Taproot transactions against pinned Core v30.3. At interpreter
`4b7269a415f21be3fccee9730547f1426eb80326`, 13 local results disagree with Core:
four CODESEPARATOR signature verdicts, three empty unknown-key signature
verdicts, four invalid-x-only-key panics and two executed-multisig panics.
Every Core consensus/policy expectation and exact diagnostic passes.
Adopted integration `702544c9` resolves all 13 disagreements; two fresh runs
produce identical final reports. [Upstream #21](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/21)
and [#22](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/22) carry the new
repairs, alongside the existing CODESEPARATOR fix and supplemental tests.

CODESEPARATOR must commit to the opcode position, counting pushes and skipped
instructions once each, rather than the byte offset. Unknown nonzero key types
do not turn empty signatures into success. Invalid 32-byte curve points must
produce signature failure after applicable signature hash-type validation.
Executed Tapscript multisig opcodes fail with their dedicated error; skipped
instances are ignored. These are local interpreter defects, not Bitcoin bugs.

Evidence is `differentially-validated` for these exact funded comparisons;
local execution alone is `unclassified`. Each fixture has zero auxiliary hints,
two ordinary padding items, and two to five total entry data items; the complete
Taproot witness adds script/control block. The report records all counts, full
witness bytes, transaction weights and combined stack peaks (null for panics).
No batched configuration or signature-budget boundary is measured. Existing
catalog configurations keep their original evidence and deployment classes.

## Serialized witness-data cap shortcuts

The [byte-cap experiment](witness-data-size.md) gives a concrete
CompactSize undercount at the first unsafe cap. Exact branch-free
accounting reduces code size while executing more operations on short
items. A standalone data-vector cap excludes the full witness count
and the script-path items.

## NR-048: Minimal-push policy must follow execution

Can numeric and push-minimality policy be selected independently of tapscript
consensus rules? The historical `bitcoin-scriptexec` revision
`ba96bc2bd76774c9d1b011461cb79d983c2c43a1` parsed the entire script with
`instructions_minimal()` whenever `require_minimal` was enabled. That rejected
syntactically valid nonminimal pushes inside branches that never execute.
The constructor also rejected an executed nonminimal push before the caller
could obtain an ordinary execution error.

Bitcoin Core v30.3 commit `49faec4f87f5cd19c88db01a82e5c68b087c8227`
[checks push minimality only while executing a push](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp#L477).
It still rejects pushes larger than 520 bytes in skipped branches and requires
minimal `IF`/`NOTIF` operands as a tapscript consensus rule. Numeric minimality
is checked when an opcode consumes a number; dropping the same bytes does
not perform that check.

The narrow repair is [upstream PR #20](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/20),
commit `7978c73c5e48c623a685785962de84d9fefc1165`. Its seven regression groups
cover executed and skipped nonminimal pushes, encoding boundaries, malformed
syntax, numeric consumption, `MINIMALIF`, and oversized-push precedence in
legacy, Segwit-v0 and tapscript contexts. Four groups fail on the unchanged
baseline; all seven pass with the repair. Numeric-consumption and dedicated
`MINIMALIF` cases have one entry data item; the other groups start with zero.
Every case has zero auxiliary hints. These are interpreter behavior checks,
not primitive cost measurements:
evidence is `locally-reproduced`, deployment `unclassified`.

The lab now adopts the immutable fork revision
[`4b7269a415f21be3fccee9730547f1426eb80326`](https://github.com/adrienlacombe/rust-bitcoin-scriptexec/commit/4b7269a415f21be3fccee9730547f1426eb80326),
combining only the reviewed resource-limit, selector-bound and minimal-push
repairs from upstream PRs #18, #19 and #20. At that integration revision,
`cargo test --locked --workspace --all-features` passes all 34 upstream tests.
The shared driver delegates resource enforcement to that dependency.
The [explicit local profiles](../../src/support/README.md) separate supported
consensus rules from policy checks; research helpers retain their existing
default options. Unsupported context or policy opcodes produce no verdict.
These APIs still do not validate complete transactions or Taproot commitments.
Historical metric and Core reports retain their original `ba96bc2` provenance;
adoption alone does not relabel their evidence or execution classes. Current
Core revalidation is recorded separately in the [differential experiment](../core-validation.md).

## Exact-count boundaries for packed XOR

The [packed XOR lane experiment](u4-xor-lanes.md) reproduces unsigned
overflow at width 128. Signed centering covers width 254, but a single
canonical four-byte ScriptNum has too few states to encode all exact
count tuples at width 255. Equal XOR values do not bind distinct inputs.

## NR-047: Constant cleanup erases the stack peak under test

The former BLAKE3 maximum-altstack test computed a known digest, dropped it
and its constant padding, and returned `OP_TRUE`. Both the baseline and
candidate compilers reduce bounded reproductions to that single byte, erasing
the temporary peak. The [reproduction and scope](compiler-validation-runtime.md#constant-cleanup-erases-the-resource-being-tested)
record exact inputs, output hashes, and the timeout on the larger baseline
probe. Resource tests need an observable output boundary after compilation.

## Uniform circular step limits

The [Lee-step comparison](u4-lee-step.md) records a small-width loss and
counterexamples to using directed-delta equality or equal total distance
as substitutes for uniform circular distance.

## NR-046: Unchanged stack runs repeat redundant optimizer searches

The [compiler-runtime experiment](compiler-validation-runtime.md) reproduces
1,411,036 symbolic-window queries for an unchanged 512-operation stack run.
A pass-local reuse of the unchanged result reduces this to 5,566 with identical
output bytes. The correction is submitted upstream; the lab retains its
compiler pin and primitive snapshots. Diagnostic timings do not establish a
general compile-time speedup or a Bitcoin execution-cost improvement.

## Distinct SHA-256 pool openings

The [two-opening comparison](sha256-pair-pool.md) reproduces acceptance
of a repeated index by the HORS opening helper under its own contract.
Destructive ranks enforce distinct slots and sometimes save a selector
byte. A zero-hint scan uses a much smaller stack peak.

## NR-045: Core differentials expose local executor boundaries

The [initial v30.3 report](../../tests/data/core-validation-v30.3.json) compared
24 complete Taproot spends with the historical `ba96bc2` executor after the
local stack-resource wrapper repair. All expected consensus/policy outcomes
and diagnostics were reproduced. The observed discrepancies were tooling
limitations, not Bitcoin consensus bugs:

- Exact `OP_PICK` and `OP_ROLL` upper bounds, including the isolated Winternitz
  pool bound, panicked locally; Core rejected them with invalid-stack-operation.
- Mutating the control-block parity bit leaves local leaf execution successful,
  while Core rejects the witness program commitment. The fragment helper does
  not check the output commitment.
- A nonminimal selector is consensus-valid but policy-rejected by Core; the
  local helper rejects under its default minimal-number option.
- 81- and 520-byte dropped witness elements are consensus-valid but policy
  rejected. A 521-byte element violates consensus as well. Passing a local
  resource check does not establish relay acceptance.

Evidence is `differentially-validated` for these exact comparisons. Rejected
transactions are `consensus-incompatible`; accepted nonstandard witnesses are
`consensus-validated`; the honest Winternitz fixture is `policy-validated`.
The local mode is stack-limited tapscript, deployment `unclassified` by itself.
Winternitz has 70 data items, zero auxiliary hints, all items present at entry,
and local combined peak 119. Invalid fixtures retain their explicit counts and
peaks (null for panics) in the original report. No batched configuration was
measured; all surrounding live state shares the 1,000-item bound.

The selector-bound correction is submitted as
[upstream PR #19](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/19), commit
`c91b3e6958703a801ab328bf97f5b9c557ef4bdb`. Two new regression groups panic on
the unchanged upstream revision; the patch passes all 18 upstream tests.
The lab now adopts repaired pin `4b7269a` as described in
[NR-048](#nr-048-minimal-push-policy-must-follow-execution). The historical report
retains its original local panic outcomes; current profile revalidation is
reported separately in the [Core experiment](../core-validation.md).

## Centered positional moment limits

The [binomial moment experiment](u4-binomial-moments.md) reproduces an
eager initialization stack failure and a collision across three exact
outputs. The uncentered quadratic sum exceeds four-byte numeric range
for an all-15 vector at width 952.

## NR-044: Optimized lifecycle lengths do not isolate cleanup cost

The BLAKE3 `packed_table_lifecycle_metrics` test formerly computed cleanup
bytes by subtracting standalone setup bytes from an optimized setup/cleanup
pair with no intervening consumer. The optimizer can erase unused table
pushes, making the whole pair smaller than the 353-byte setup. The unsigned
subtraction panicked at `utils.rs:1411` on the unmodified `20a7fb21a48efac1fc098d93c7536546a1d8992f` baseline,
reproduced from an archive with a separate build directory on 2026-09-10.

The corrected test declares the same table input layout and invokes the
actual cleanup method in isolation, retaining its 166-byte expectation and
the existing eager/late setup expectations. No generated hash implementation
or primitive snapshot changed. This is `locally-reproduced` compilation
evidence, with deployment `unclassified`; it does not execute a script or
claim that component costs are additive under whole-script optimization.
The [cost model](../cost-model.md#compilation-policy) still requires accounting
for any optimizer delta when combining independently measured components.

## Runtime rotation limits

The [rotation comparison](opaque-runtime-rotation.md) shows that copying
both vectors reaches the combined stack limit at width 499. It also
reproduces distinct canonical offsets producing the same rotated bytes
for periodic data.

## NR-043: Upstream stack-limit enforcement misses entry and data pushes

On 2026-09-10, six deterministic tests reproduced false acceptance through
the former shared execution helpers with pinned `bitcoin-scriptexec`
`ba96bc2bd76774c9d1b011461cb79d983c2c43a1`. Merely setting
`Options.enforce_stack_limit = true` did not establish the documented bound:

- An initial 1,001-item witness passed when cleanup immediately reduced it.
- A 521-byte witness item passed when immediately dropped, in both modes.
- A data push from 1,000 to 1,001 items passed when followed by a drop.
- A 1,001-item combined peak passed with 1,000 items on main and one on alt.
- A no-witness script could push 1,001 empty items and then clean up.
- The compiled strict witness helper also accepted the oversized-item case.

All fixtures use zero auxiliary hints. The complete entry data counts are
1,001, one, 1,000, 999, zero, and one respectively; all data coexist at entry.
These are resource-boundary counterexamples, not primitive cost comparisons.
Raw bytecode preserves push/drop sequences that the optimizer could erase.

The original [shared wrapper](../../src/support/README.md) repair rejected
these cases before cleanup could conceal the violation. It also recorded
stack-limit mode and included failed-step live depth in peak statistics. Ten checked
[tests](../../tests/execution_limits.rs) establish these corrections and valid
neighboring boundaries. Evidence is `locally-reproduced`; deployment remains
`unclassified`. Unlimited count tests are explicitly `research-unlimited`.

The applicable entry and live-depth rules were `inspected` in Bitcoin Core
v30.0, commit `d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3`
([interpreter source](https://github.com/bitcoin/bitcoin/blob/d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3/src/script/interpreter.cpp)).
These fixtures contain no `OP_SUCCESSx`, whose Core prescan bypasses the later
resource checks. The later [v30.3 harness](../core-validation.md) independently
validates representative entry/push boundaries as complete Taproot spends;
that `differentially-validated` evidence does not retroactively upgrade earlier
strict-helper results. The dependency repair is submitted as
[upstream PR #18](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/18).
The lab now pins integration revision `4b7269a`, and the shared driver delegates
these checks to the repaired dependency; see
[NR-048](#nr-048-minimal-push-policy-must-follow-execution). Earlier measurements
keep their original tool provenance and evidence classes.

A separate [wide negative ScriptNum result discrepancy](scriptnum-wide-sum.md)
occurs when numeric equality reparses an internally computed five-byte
negative sum. Pinned Core rejects that funded leaf while the current local
interpreter accepts it.

## Weighted quorum limits

The [weighted Schnorr comparison](weighted-schnorr-quorum.md) shows that
grouping singleton keys increases cost and leaves the signature charge
unchanged. It also checks that malformed nonempty signatures still
reject after enough valid weight is present.

## Eager lag counting loses its final input slot

The [lag-count frontier](opaque-lag-count.md) shows that pushing an
initial count causes a stack-limit failure at width 999. Deferring
initialization to the first comparison reaches 1,000 exactly.
Evidence is `locally-reproduced`; execution is `unclassified`.

## NR-061: BLAKE3 derive-key mode is not a drop-in unkeyed extension

**Status (2026-10-11): reasoning retracted; derive-key is implemented.** The
two-phase observation below is correct. The conclusion that a port must
"duplicate the full compression schedule" is not. BLAKE3 requires the
derive-key context to be a hardcoded string. The context phase therefore runs
on the host when the script is generated, and only the material phase runs in
Script. That phase is one root compression from a constant context key with
`DERIVE_KEY_MATERIAL`, priced like keyed mode. For the 32-byte `00 01 ... 1f`
message and the official context, it measures 59,521 bytes, 41,131 static
non-push opcodes, a 527-item strict peak, 64 data items, and zero hints
(43,928 bytes, 28,856 opcodes and 499 items with the 2026-10-16
stack-modelled generator). It
matches the official vectors and the `blake3` crate for empty, short, and
three-block contexts. Evidence is `differentially-validated`; deployment is
`unclassified`. This closes
[OP-025](../open-problems.md#op-025--blake3-derive-key-boundary). See the
[short-profile page](../primitives/blake3-short-u4.md). The original text
follows.

The local BLAKE3 backend implements the unkeyed mode with the fixed BLAKE3 IV,
unkeyed flags, and one message-hashing schedule. The reference specification
defines derive-key mode as two distinct phases: hash the context under
`DERIVE_KEY_CONTEXT`, then hash the material under `DERIVE_KEY_MATERIAL` using
the context digest as the chaining key. Prepending the context to the material
or merely changing the final flags therefore does not implement the mode.

An inspection of `src/hashes/blake3/mod.rs` and its compression helper found no
API for a runtime context, a derived chaining value, or mode-specific flags;
the README explicitly limits the implementation to unkeyed 32-byte output.
No partial derive-key port is retained because it would either silently claim
the wrong domain or duplicate the full compression schedule without a measured
stack boundary. Evidence: `inspected`, against the
[BLAKE3 specification and reference implementation](https://github.com/BLAKE3-team/BLAKE3).

This is a scope boundary, not a claim that derive-key mode cannot fit. A future
implementation must match official context/material vectors, report both
compression phases and their mode flags, and measure the derived-key boundary
under the combined 1,000-item stack limit.

## CompactSize item decoding limits

The [decoder comparison](compactsize-u16-items.md) reproduces raw
negative zero being interpreted as numeric zero and prices the
additional script needed to keep exact byte semantics.

## NR-037: PRINCEv2 shared-selector corrections outweigh memory savings

The [PRINCEv2 layout search](princev2-layout.md) records the discarded shared
final-selector variant, invalid fixed-address row-removal experiment, and
bounded global scheduling/CNOT searches. The retained full encryption result is
a 6,136-byte zero-key fragment with zero hints and a strict 633-item combined
peak. A standalone packed M-hat fragment now measures 1,707 bytes, but it does
not replace the complete encryption circuit or prove that the rejected layout
variants improve the full keyed construction.

## NR-001: Raw 1,024-byte SHAKE256 output exceeds the stack limit

The current byte-lane SHAKE256 leaves 1,024 output items, already exceeding the
1,000 combined main/altstack consensus limit. A strict construction must reduce
the requested output or consume it incrementally. Evidence: source-level output
shape and implementation README.

## NR-002: F257 log/exp memory cannot coexist with a 512-item state

The 385-item memory plus protocol state and operation temporaries reaches a
measured peak of 900 at the documented depth; the exact-square table uses a
separate 129 items. The implementation documentation concludes the two memories
cannot coexist with a 512-coefficient state and should be phased. Evidence:
checked metric snapshots and stack-limit tests.

## NR-003: Legacy RNS multiplication leaves little composition headroom

The measured legacy RNS multiply peaks at 903 items. It is locally correct, but
only 97 items remain for unrelated state under the consensus ceiling. The
exact-256-bit-product prime-log profile uses a different 513-bit modulus and 75
canonical residues. Its table/Horner hybrid peaks at 183 items, leaving 817
items for unrelated state, but it is not a drop-in replacement at fixed value
range or encoding.

## NR-004: Larger dense-log primes lose byte efficiency

For the streamed signed-log construction, a prime contributes `log2(p)` range
bits while its dense table occupies linear-in-`p` items. An inspected search
found that reducing the exact-product profile to roughly 54 primes in the
587–941 range requires more than three times the table items of the selected
75-prime basis. Larger primes reduce witness coordinates but are dominated for
one-shot locking-script bytes under this lookup model. This result does not
apply when exact relation carries eliminate the dense tables: the separate
carry-optimized verifier uses a 42-prime, 513-bit basis.

## NR-005: Monolithic pairing execution is not a deployment result

The full BN254 Miller-loop test is expensive, ignored by default, and uses a
relaxed executor. Passing it establishes algorithmic evidence, not consensus or
policy feasibility. Protocol chunking and authenticated boundaries are required.

## NR-006: SHA-1 is dominated for new collision-resistant protocols

SHA-1 remains useful for compatibility research, but practical collision
attacks invalidate the ideal collision claim. Its local script is also not
smaller than BLAKE3's measured 64-byte configuration. Semantics differ, so this
is not a universal byte comparison.

## NR-007: Large fragments do not become deployable through opcode compatibility

Many primitives use opcodes present in legacy and tapscript yet exceed script,
opcode, validation, stack, or relay-policy limits once composed. Compatibility
tables must never be interpreted as blanket standardness.

## NR-008: Coordinate carry checks do not provide global RNS binding

The 42-prime carry-optimized modular-product fragment checks exact signed
equations coordinate by coordinate, but those equations alone do not prove
that the supplied vectors encode the claimed unsigned integers below
`2^256`. With product-basis modulus `M`, the unbound witness
`lhs = rhs = 0`, `q = floor(M/N)`, and `r = M mod N` satisfies
`q*N + r = M` and therefore every RNS relation, yet `r` is not the modular
product; the excluded quotient is 257 bits. Separately, because operand
coordinates are not locally range-checked, replacing `lhs_i` by `lhs_i + p_i`
and adjusting the signed carry preserves coordinate acceptance.

These are trust-boundary counterexamples, not failures under the construction's
stated preconditions. Sound use must bind every operand and hint coordinate to
the canonical residues of one corresponding global unsigned value below
`2^256`; the 18-coordinate complement subbasis then supplies the independent
`r < N` argument. Evidence for the implemented verifier and metrics is
`locally-reproduced`; deployment remains `unclassified`.

The separate 47-prime `carry::bound` profile closes this particular boundary
inside its fragment. It range-checks four shared 16-limb values, derives every
canonical coordinate through exact binding carries, proves `lhs`, `rhs`, and
`r` below the target, and only then checks the product relation over a 513-bit
basis. It therefore rejects detached coordinate representatives and needs no
remainder complement. That standalone work costs 51,047 script bytes with an
868-byte, 299-item data witness and a strict 305-item peak. This does not erase
the counterexamples above: they still apply to the smaller 10,950-byte
coordinate-only API and any equivalent verifier that omits global binding.

## NR-009: Square tables and no-hint radix-4 lose to binary carry arithmetic

The prime-RNS optimization search evaluated two multiplication alternatives
that are not selected. A `locally-reproduced` half-square-table prototype used
the identity `4ab = (a+b)^2 - (a-b)^2` but compiled to 32,244 bytes with a
497-item peak before the final carry-basis improvements. It avoided relation
carries, yet remained much larger than the exact-carry verifier.

For the retained 75-prime no-carry representation, an exact generator-cost
comparison measured raw/centered/per-coordinate-best radix-4 variable cores at
24,513/22,019/21,354 bytes, versus 17,703/16,575/16,558 for binary Horner.
Radix-4 won zero coordinates, so adding it to generation cannot shrink the
selected script. These are construction-specific negative results, not claims
that square tables or wider radices are universally inferior.

## NR-010: Two no-carry modular proofs do not amortize their tables

After binary-Horner endpoint optimization, one 75-prime no-carry secp256k1
modular-product verifier is 25,768 bytes. It contains only 123 bytes of table
pushes and 60 bytes of cleanup. A global two-proof strategy search selected
shared tables for 25 coordinates and had an ideal zero-relayout lower bound of
50,657 bytes, 897 below two independent fragments.

The executable proof-major, coordinate-lockstep prototype instead measured
52,048 locking-script bytes, 955 serialized hint-witness bytes, and a strict
753-item peak. Offset-aware table queries and proof-to-coordinate routing added
1,391 bytes, making it 512 bytes larger than the independent 51,536-byte
locking scripts. Three proofs cannot enter this layout because their five
75-coordinate input vectors require 1,125 items before any transient. This is
a `locally-reproduced` negative result for the current layout, not a general
claim against batch verification.

## NR-011: Alternative global-binding layouts lose to centered exact-dot bindings

The global-binding search tested deterministic conversion before selecting the
retained centered base-`2^16` design. Direct power-radix/Horner conversion of
all four values produced roughly 623–647 kB of aggregate generated binding
script across the tested layouts. A tighter 34-prime mixed-radix construction
reduced the complete modular-product verifier to 238,885 bytes, but remained
well above both the former 88,225-byte exact-dot verifier and the current
51,047-byte, 47-prime verifier.

The later capped-basis search also rejected two closer alternatives. Its best
centered mixed-radix layout was estimated at 52,352 intrinsic bytes before
range validation and routing, or more than approximately 53.5 kB as a complete
standalone fragment. An unsigned base-`2^15` hybrid was 53,517 intrinsic bytes
before range validation and routing. Both already exceed the retained 51,047-
byte standalone verifier before their missing boundary work is added.

For the composable profile, a direct fused-`qN` construction derived each
`q*N mod p_i` term from the quotient limbs inside the product relation, using
grouped equal/opposite coefficients plus joint-NAF and common-factor choices.
Its best executable scratch result was 31,953 bytes, 672 bytes larger than the
retained 31,278-byte separate quotient-binding gate. Eliminating the explicit
q binding therefore reduced witness structure but did not minimize locking
script bytes for the searched bases.

The discarded generators are not retained as public deterministic fixtures.
The early Horner/mixed-radix measurements, capped centered/unsigned estimates,
and fused-`qN` scratch execution are therefore recorded as `inspected`
design-search evidence rather than cataloged `locally-reproduced`
configurations. The retained 51,047-byte standalone and 31,278-byte composable
profiles are `locally-reproduced` by source, tests, and checked metrics. These
comparisons show domination for the tested bases, representations, and stack
layouts; they do not establish global optimality of centered limbs, explicit q
binding, or exact dot products.

## NR-012: Direct four-opcode hash paths have deterministic aliases

A naïve four-way path that maps digits to SHA256, HASH256, RIPEMD160, and
HASH160 is not binding as a digit sequence. Write SHA-256 as `S` and
RIPEMD-160 as `R`. HASH256 is exactly `SS`, while HASH160 is exactly `SR`.
Consequently, the two-digit path `[1, 2]` executes `SS` followed by `R`, and
the distinct path `[0, 3]` executes `S` followed by `SR`; both are the identical
function `SSR` for every preimage. No cryptanalytic collision is required.

The implemented four-way construction avoids this structural ambiguity by
assigning every digit a fixed two-hash codeword: `SS`, `SR`, `RS`, or `RR`.
For a fixed digit count, distinct digit strings then produce distinct
SHA-256/RIPEMD-160 schedules unless an underlying or cross-function collision
is found. This removes the exact alias but does not turn the non-standard
mixed-hash construction into a cryptographically reviewed scheme.

## An opaque unordered match can admit both orientations

[Selecting the first matching orientation](opaque-pair-orientation.md)
accepts an all-equal quartet and produces a deterministic bit without
certifying uniqueness. The matched branch checks distinctness explicitly
on the straight path and implies it from the reversed path. Evidence is
`locally-reproduced`. Execution is `unclassified`.

A separate [joint-digest experiment](dual-digest-preimage.md) reuses the
shared SHA-256 pass in HASH160 and HASH256. It reduces derived compression
work while increasing Script bytes and leaves the common collision
dependency intact.

## NR-013: The published combined nibble table is misaligned

The combined table in `split-into-bits.md` creates four equal indices and then
performs four `OP_PICK OP_TOALTSTACK` queries. Because each query consumes one
index, the first through fourth lookups see three, two, one, and zero remaining
indices above the table. A direct 64-entry table grouped by nibble does not
compensate for those offsets; for example, the as-published layout maps nibble
`2` to four zero bits rather than `0010`.

The retained u4 implementation uses the same equal-index mechanism with a
corrected 61-item staggered table: table depths `4*x-3 ..= 4*x` hold the four
big-endian bits of each nonzero nibble, while nibble zero is answered by its
zero-valued indices. Corrected behavior is `locally-reproduced` exhaustively
over `0..=15`; the upstream-layout diagnosis is `inspected` source analysis.
Source: `coins-bitcoin-scripts-8f442e4b` at
[`split-into-bits.md`](https://github.com/coins/bitcoin-scripts/blob/8f442e4bf8a744dd9bf69b2937bdebcaed5cae77/split-into-bits.md).

## NR-014: The generic roll-table splitter is not a wide-limb improvement

The same upstream page's generic `ROLL` splitter does not directly return
canonical bits. For each high input bit it leaves zero when the bit is set and
the corresponding power of two when it is clear; the low bit remains the final
remainder. Normalizing each high output with `OP_NOT` makes the result
comparable to the existing branch splitter.

Inspected scratch ports measured normalized roll-table versus existing branch
fragments at 36/39 bytes for 4 bits, 92/95 for 8, 204/200 for 15, and 468/418
for 29. The table uses another `2*(n-1)` live items. It saves three bytes only
at the two smallest tested widths and loses for the local 15- and 29-bit limb
uses, so it is not retained as a general splitter. This is an `inspected`
frontier for the tested widths, not a universal domination claim.

## Exact signed extrema from a sum can require a five-byte operand

[Recovering the larger input from the sum and the minimum](signed-min-max.md)
fails for the valid four-byte pair `[2147483646, 2147483647]` because the
next subtraction consumes the five-byte sum. Also, the paired schedule's
fewer value comparisons leave the measured width-997 total executed count
unchanged when every conditional swap runs. Evidence is
`locally-reproduced`. Execution is `unclassified`.

## Even-only midpoint equality rejects odd sums

The [midpoint counterexample](hinted-midpoint.md) shows that comparing
only with twice the proposed value rejects the correct floor of a
negative odd sum. Deriving parity avoids a separate hint and raises
the tested batch frontier from 249 to 332.
Evidence is `locally-reproduced`. Execution is `unclassified`.

## NR-015: The single-ScriptNum right shift omits one 32-bit word

The pinned `op_rshift.md` construction treats ScriptNum's sign as logical bit
31 and the magnitude as the lower 31 bits. That represents almost every raw
32-bit word compactly, but `0x80000000` corresponds to Script's negative-zero
encoding. Numeric comparison sees it as zero, so the construction shifts it to
zero instead of `0x10000000` for a three-bit shift. A protocol that requires
all `2^32` words therefore needs a separate representation or explicit raw-byte
special case.

Inspected scratch ports measured fixed shifts by 3, 7, and 10 at 547, 539, and
525 script bytes with 224, 216, and 210 static non-push opcodes. The existing
four-byte u32 fragments were 545, 266, and 610 bytes respectively, excluding
their shared Boolean-table setup. The ScriptNum method can win for a specific
shift and saves stack items, but these are not like-for-like workload costs and
all three inspected variants exceed the 201-opcode legacy/P2WSH consensus
limit. Tapscript removes that opcode-count limit, but total-domain correctness,
encoding, conversion, and strict Bitcoin Core validation remain open under
OP-014. Source: `coins-bitcoin-scripts-8f442e4b` at
[`op_rshift.md`](https://github.com/coins/bitcoin-scripts/blob/8f442e4bf8a744dd9bf69b2937bdebcaed5cae77/op_rshift.md).

## Multiply-first negabinary loses a valid boundary value

The [negabinary counterexample](negabinary-decoder.md) produces a
five-byte intermediate double even though the final signed result
fits in four bytes. The two-subtraction schedule keeps its first
intermediate in range. Evidence is `locally-reproduced`.
Execution is `unclassified`.

## NR-016: Half XOR tables lose BLAKE3 byte efficiency

The BLAKE3 generator's half-table mode saves 120 persistent stack items, but it
adds sorting and symmetry-recovery work to every nibble XOR. A deterministic
single-block, 29-bit-limb design probe with the selected G-call order measured
87,507 optimized bytes for half tables versus 76,556 for full tables before the
shared limb-validator improvement: a 10,951-byte regression. BLAKE3 performs
1,856 nibble XOR lookups per block, so the per-query penalty dominates the
smaller setup. This is an `inspected` generator result for the current lookup
layout, not a universal claim that half tables are inferior when stack items
are the primary objective.

The retained full-lookup semantics no longer require a rectangular 256-item
matrix. Overlapping the 16 fixed-orientation rows produces a 171-item shortest
common superstring; exhaustive subset DP proves 171 minimal for those rows.
Together with its 16-item selector, it is smaller than the half-table design
without adding symmetry-recovery work to any query.

## NR-017: Consuming both BLAKE3 output halves does not save bytes

Compression finalization currently consumes the first eight state words,
copies the second eight through nibble XOR, and then drops those copied words.
A consume-both prototype removed the final 32 `OP_2DROP` operations, but moving
the second operand changes each lookup depth and required 64 `OP_1SUB`
adjustments. Shallower routing recovered most, but not all, of that cost: on the
pre-scheduling 64-byte, 29-bit baseline it measured 77,781 raw and 76,699
optimized bytes versus 77,777 and 76,695 for the retained copy-and-drop layout,
a four-byte regression in both cases. The prototype passed a deterministic
64-byte differential check. This is an `inspected` result for the current
depth-table lookup scheme; a fused output schedule may have a different
frontier.

The same consume-both idea was retested after short-input specialization. It
passed every length from 0 through 32 but measured 61,083 bytes versus the
61,074-byte copy-and-drop comparison point, a nine-byte regression at the same
peak. This is `locally-reproduced` confirmation that the result persisted on
the later layout.

## NR-018: Eager BLAKE3 routing and message expansion increase script size

Sparse 32-byte u4 prototypes tested moving active lanes into an altstack
quartet, stashing the outputs of early G calls, and pre-expanding permuted
message schedules. Against a 65,532-byte sparse baseline, stashing the first
one, two, or three G outputs measured 66,234, 66,232, and 66,963 bytes. A full
pre-gather search over all 24 quartet layouts bottomed at 71,169 bytes. In a
separate schedule-expansion harness, the 65,718-byte no-expansion case beat the
best nonempty expansion mask at 66,060 bytes; expanding every reusable schedule
reached 68,063 bytes and a peak of 962 items. The retained incremental tracker
therefore avoids the extra `TOALTSTACK`, `FROMALTSTACK`, and routing work.

The active-quartet candidates and representative no-expansion scripts passed
local differential checks. These are `inspected` generator results tied to the
recorded stack layout, not a proof against every fused scheduler. A
branch-based two-input carry prototype was also dominated by 351 bytes at 32
bytes.

A later explicit witness-expanded design supplied seven 64-nibble schedule
copies, range-checked one canonical copy, and equality-bound the other six. It
fit the limit at 906 items but measured 65,651 bytes versus the contemporary
62,647-byte single-copy backend. Without binding or range checks it was 63,091
bytes; destructive per-round consumption saved only four compression bytes,
so input parking and equality checks could not amortize. The bound construction
matched the independent BLAKE3 implementation and rejected unequal copies.

Interleaving the eight dependent stages across four disjoint G calls was also
dominated. Stage chunk sizes one through eight measured 66,433, 64,739, 63,600,
63,763, 63,205, 63,221, 63,125, and 62,647 bytes; whole-G execution was the
minimum. A within-G prototype streamed all three aligned XOR-to-add chains but
reached 66,170 bytes before digest-order cleanup. Even crediting all 2,184 bytes
needed to restore canonical retained-word order leaves a 63,986-byte lower
bound above its 62,647-byte comparison point. The expanded-witness and
stage-chunk results are `locally-reproduced`; the unfinished streamed lower
bound is `inspected` design-search evidence.

On the later independent-digit scheduler, exhaustively restoring the next
message pair before each first-round column bottomed at 61,055 bytes versus
61,026 for retaining the message, a 29-byte regression. Seven witness-supplied
message schedules would fit after packed-table reduction at a projected
927-item peak, but binding six hostile duplicates costs at least 896 bytes
while destructive use can save at most 384 copy bytes. The resulting
512-byte lower-bound regression rules out that expansion before layout and
range-check overhead.

## NR-019: Alternate BLAKE3 digit representations are size-dominated by sparse u4

A byte-radix prototype generated 95,788 bytes before its quick register
scheduler was made output-correct, already roughly 30 kB above the contemporary
sparse-u4 result. The u4 backend benefits structurally because rotations by 16,
12, and 8 bits are nibble permutations and only the seven-bit rotation crosses
digit boundaries. The u8 experiment was stopped rather than polished because
correctness cleanup could not erase the existing size gap. This is an
`inspected` rejected prototype, not a differentially validated u8 construction.

Correct clean-sheet radix-u2 and bitwise backends settled the smaller-radix
side of the same question. For a checked 32-byte input they measured 131,443
bytes at a 450-item peak and 202,577 bytes at a 792-item peak, respectively,
versus the 62,647-byte u4 comparison point. Both implemented all seven rounds,
sparse message words, checked hostile input, and standard u4 digest output, and
matched the independent BLAKE3 crate on deterministic short lengths. A checked
byte-to-u4 input bridge alone was 1,168 bytes versus 451 for direct u4 input.
These results are `differentially-validated` local generator evidence: smaller
tables do not repay doubled or quadrupled digit routing, while byte and wider
radices lose the free 12-bit nibble rotation.

Later clean-sheet kernel searches extended the comparison against the
60,866-byte, 543-item checked direct-u4 frontier. A correct radix-u3 XOR word
costs 132 bytes with 51 table items, versus 88 bytes and 187 items for u4;
two- and three-input additions cost 167 and 221 bytes versus 116 and 155.
Across the measured 224 XOR, 164 two-add, and 52 three-add sites, even an
ultra-favorable XOR-only projection exceeds 69.6 kB, while applying the
measured addition penalties projects roughly 81.5 kB before top-limb and
cross-rotation handling.

Raw-sum add-to-XOR fusion is stack-feasible with the packed XOR rows, but its
repeated 48-entry row selector adds 101 lifecycle bytes and 32 peak items. In a
favorable mixed-phase kernel where aligned rotations are metadata, fused
two-input add/ROR16 costs 227 bytes versus 219 separate and streamed add/ROR7
costs 348 versus 323. Whole-word little-endian storage likewise costs 701 bytes
for a two-input add versus 696 in the retained big-endian layout. Deferred
seven-bit-rotation representations measured 63,358/658 and 62,485/628, while
an extra low-XOR plane measured 62,018/884; none crosses the retained frontier.

The u3, raw-sum, endian, and deferred-rotation kernels executed correctly on
deterministic boundary vectors, so their measured comparisons are
`locally-reproduced`. The full-backend u3 projections and mixed-boundary search
are `inspected` bounds: among eight digit boundaries, canonical u4 uniquely
maximizes aligned boundaries for rotations 7, 8, 12, and 16; a ninth boundary
adds a digit to every add and XOR for only one additional alignment. These
results bound the tested representation families, not every possible BLAKE3
circuit or future opcode set.

## NR-020: Unadjusted BLAKE3 quotient/modulo interleaving is incorrect

An attempted 96-item table placed `sum % 16` and `sum / 16` at adjacent depths
so one absolute index could fetch both. The first lookup retained a copy of that
index, however, shifting the depth seen by the second `OP_PICK`; deterministic
digest comparison exposed the error. The rejected layout must not be cited as a
size improvement.

The retained correction accounts for that shift instead of abandoning
interleaving. Top-relative depths `2*s` and `2*s+1` hold `s mod 16` and
`floor(s/16)`. The first lookup uses an absolute base one item deeper because
the index is retained; after the modulo result moves to altstack, consuming the
unchanged index selects the adjacent carry. At this search stage, a separate
48-item modulo table avoided doubling the most-significant sum whose carry was
discarded, and literal first-column nibbles were folded into the address. The
production backend later replaced that table with two row-zero cycles appended
to the reversed packed-XOR superstring.

On the previous 62,647-byte checked 32-byte backend, corrected interleaving plus
the final-modulo table measured 61,188 bytes; constant-address folding and the
exact-32 final operand order reduced the retained result to 61,074 bytes at a
628-item peak. Every declared length from 1 through 32 matched the independent
BLAKE3 implementation, and an exhaustive sum test covers table indices 0
through 47. The rejected unadjusted form and retained correction are therefore
`locally-reproduced` for this generator. Subsequent XOR/modulo fusion, delayed
table introduction, peepholes, and independent-digit scheduling reduce the
combined frontier to 59,529 bytes; the 61,074-byte figure remains the
like-for-like measurement of the addition change itself. The later
stack-modelled generator replaces this backend for the short profile; see
[NR-086](#nr-086-short-blake3-generator-variants-that-did-not-pay).

## NR-021: Higher Winternitz radices lose locking-script bytes

For a 256-bit message, the committed list-pick parameter sweep measured bases
16, 32, 64, 128, and 256 at respectively 4,908, 5,631, 7,169, 10,585, and
16,916 locking-script bytes. Larger radices reduce the number of public
endpoints from 67 to 55, 45, 39, and 34, but the longer static hash/list logic
per chain grows faster than the endpoint commitment shrinks. Base 16 is
therefore the selected locking-size radix among the implementation's supported
power-of-two parameters. This is a `locally-reproduced` result for the current
list-pick layout and fixed 256-bit message, not a proof that base 16 is globally
optimal for every Winternitz verifier, message length, or checksum encoding.

## NR-022: Radix-256 clean-sheet field multipliers lose to normalized radix-512

The native secp256k1 clean-sheet search built executable scratch generators for
several byte-digit layouts before retaining the 29-digit radix-512 design. Full
one-shot sizes for radix-256 schoolbook, one-level Karatsuba, recursive
Karatsuba with cutoff four, a 16-bit quotient layout, and the best asymmetric
centered layout were respectively 28,002, 26,574, 25,666, 24,874, and 23,870
bytes. Their measured strict peaks were 710, 799, 810, 794, and 794. Static
non-push counts were 18,471, 16,198, 15,104, 14,504, and 14,695.

All five paid 1,649 bytes to push and 256 bytes to drop their lookup memory.
The closest asymmetric candidate also needed 111 incremental hint items (113
serialized bytes for its sparse `(p-1)^2` witness), compared with 67 items and
94 bytes for the retained ordinary input. A later asymmetric radix-512 split
reduced the production ordinary gate to 20,503 bytes at a 757-item peak; the
factor-16 encoded profile is 20,450 bytes at a 719-item peak. Both retain the
1,795-byte table lifecycle.

A historical separate 57-slot destructive recombination illustrates why
domination depends on the workload. In that search round it was 21,709 bytes
for one multiplication, 418 bytes larger than the then-retained isolated
layout, but its lower peak permitted a strict three-product shared-table batch.
Current production selects a remapped destructive layout only for the
three-gate dispatcher and keeps the smaller 85-coefficient layout for one and
two ordinary products.

The radix-256 scratch generators are not retained as deterministic fixtures,
so those measurements are `inspected` design-search evidence. They establish a
frontier for the tested radices, quotient layouts, cutoff rules, and stack
schedules, not a proof that radix 512 or one-level Karatsuba is globally
optimal.

## NR-023: Other bounded bitwise checksum partitions do not beat 3+3+4

For the 0–960 `FastWots32` checksum range, a deterministic local search
enumerates one through five power-of-two checksum digits, with one through six
canonical bits per digit and total capacity of at least ten bits. It measures
the exact current bit-branch verifier fragment, including positional
accumulator constants and embedded endpoints. The selected low-to-high widths
`[3, 3, 4]` cost 169 locking bytes and match the minimum of that search; common
`[5, 5]`, `[2, 4, 4]`, and four-or-more-digit layouts are dominated once hash
blocks, endpoint pushes, and ScriptNum constant sizes are included.

This is `locally-reproduced` by
`bitwise_checksum_partition_search_selects_three_three_four`. It establishes an
optimum only within the enumerated canonical-bit branch model and bounds. It is
not a proof against non-positional checksums, Taproot leaf specialization,
different message encodings, or future opcodes.

## NR-024: Additional recursive and one-pass secp256k1 folds are dominated or invalid

The final clean-sheet round tested exact executable schedules around the
asymmetric 14/15-digit radix-512 product. Adding a second Karatsuba layer to the
15-digit normalized-difference branch saved 117 bytes in leaf-product code but
added 176 bytes of recombination and 8 bytes of cleanup, a net 67-byte loss.
A one-layer radix-256 design measured 24,995 bytes. A centered 32-digit
radix-256 recursive product with the secp256k1 monic fold measured 24,211 bytes;
even the impossible lower bound obtained by deleting all 2,261 routing bytes
would have remained 1,426 bytes above the then-retained 20,503-byte gate.

A direct one-pass factor-16 fold looked attractive because
`16*512^28 = p + 32*512^3 + 977`, but its honest boundary residual reached
68,719,492,368 and therefore cannot be consumed by four-byte ScriptNum numeric
opcodes. The retained factor-16 construction folds the degree-28..31 tail a
second time, recodes 977 as `-47 + 2*512`, and pipelines shared coefficient
multiples. It measures 20,450 bytes with a 719-item peak and does not inherit
the oversized residual.

These scratch variants are `inspected` because their temporary generators are
not retained as repository fixtures. The 20,503-byte ordinary and 20,450-byte
factor-16 endpoints are `locally-reproduced` production configurations. The
factor-16 endpoint is not an ordinary-domain drop-in: it requires stored
`E(x)=x/16 mod p` values, so omitted conversions can reverse its 23-byte
one-shot advantage.

## NR-025: BLAKE3 cross-G and final-output fusion do not repay routing

Several bounded searches attempted to consume related BLAKE3 values together
instead of shortening the existing absolute lookups. Pairing final-round G
calls with their output XORs produced a best strict two-lane construction of
60,983 bytes and a relaxed retain-one-lane construction of 60,912 bytes against
the then-current 60,866-byte exact-32 baseline. Both matched the independent
Rust BLAKE3 implementation for every declared short length, but the extra
`OP_1SUB` depth corrections and grouped cleanup exceeded the saved copies.

Within a G call, streaming three aligned XOR results directly into the next
addition generated 66,170 bytes, 3,523 bytes above its comparison point; even
granting free word-order normalization left it larger. A dual-output XOR table
was 8,294 bytes larger, branch-based carry splitting added 1,640 bytes, a
corrected single-base quotient hoist added 1,352 bytes, and a carry-on-altstack
layout added 4,448 bytes. On the packed-table backend, consuming both halves of
the final output remained nine bytes larger. A trace of all 1,792 dynamic XOR
queries found only eight shallow first operands and no adjacent source pair for
which native pair operators repaid the required result preservation.

Table-boundary fusion was likewise bounded. Aliasing the zero at the shift/XOR
boundary saved one pushed value but crossed ScriptNum-width boundaries in two
selector constants, a net one-byte regression. Raw-sum add-to-XOR selectors
and extra low-XOR planes are recorded in NR-019. The retained construction
instead delays shift/addition memory, uses scalar hot-path queries, and only
destructively consumes the final single XOR lookup. These rejected generators
and their deterministic digest checks are `locally-reproduced`; the routing
trace is an `inspected` lower bound for the enumerated native-pair patterns, not
a proof against every fused BLAKE3 circuit.

## NR-026: Three general products are dominated in the fixed Schnorr equation

The affine BIP340 relation needs two products and one square. Treating all three
as ordinary native secp256k1 products gives a 63,219-byte raw-certified shared
batch and a 993-item peak. Three independent raw multipliers total 65,316
bytes. Scheduling the specialized square first while preserving two pending
product groups, then consuming those products in one batch, costs 57,241 bytes
and peaks at 882. It saves 5,978 bytes (9.5%) against the shared all-general
batch and 8,075 bytes (12.4%) against isolated gates.

This is `locally-reproduced` for the exact fixed-instance affine certificate
boundary. It does not establish that affine verification globally dominates a
runtime GLV/Jacobian trace, an x-only proof, or a future batch-constraint
system; those alternatives close different trust and input boundaries.

## NR-027: Untrusted Jacobian public inputs do not shrink the fixed Schnorr leaf

Providing BIP340's public key and nonce as affine `(x,y)` values merely moves
the generator's even-y lift into the witness: Script must still bind x, prove
`y^2 = x^3 + 7`, and enforce normalized even y. Providing arbitrary Jacobian
`(X,Y,Z)` adds a nonzero-Z check plus `x=X/Z^2`, `y=Y/Z^3`, curve, and parity
constraints. The retained generator already promotes trusted lifted affine
points to `(x,y,1)` and uses Jacobian coordinates internally, so neither input
shape removes one of the final 2M/1S affine relations.

This is an `inspected` boundary argument, not a measured universal lower bound.
Full points may still help a spend-time verifier whose surrounding protocol
already authenticates normalized affine coordinates or projective state.

## Counting ascents can accept multiple peaks

The [signed peak counterexample](signed-single-peak.md) has two
ascents and two descents. Counting its ascents returns an index
without proving that all ascents precede all descents. The checked
phase transition rejects it. Evidence is `locally-reproduced`.
Execution is `unclassified`.

## NR-028: Projective and GLV machinery do not shrink the standalone CSFS trace

In the spend-time verifier, affine inversion is already an off-chain hint.
Script binds the slope to its numerator and denominator with one field product,
so a general affine transition executes 2M+1S and a doubling executes 2M+2S.
Representative mixed-Jacobian formulas instead require roughly 7M+4S per
addition and 2M+5S per doubling before complete exception handling or final
normalization. An untrusted `(X,Y,Z)` input adds nonzero-Z, curve,
normalization, affine-x, and even-y obligations. This is an `inspected`
operation-count comparison; no projective CSFS configuration is claimed as
locally executed.

GLV is likewise dominated for the current position-specific lookup layout.
Splitting both 256-bit dynamic scalars into four roughly 128-bit components
retains approximately the same aggregate number of fixed-window positions,
table entries, and affine additions, while adding scalar-decomposition, sign,
and range constraints. Dynamic wNAF lowers the honest number of nonzero
digits, but an unrolled Script must still carry conditional group logic for
every possible position or authenticate a compressed position list. These are
construction-specific boundary results, not universal claims against GLV,
wNAF, or projective arithmetic.

## NR-029: A 2^32-leaf taptree saves one 32-bit lookup at absurd setup cost

One locally executed CSFS leaf commits to the low 32 bits of `s`, embeds their
signed fixed-base contribution, verifies the corresponding four recoded
digits, and removes four table selections and complete affine transitions.
For the deterministic Schnorr fixture, the ordinary leaf is 8,292,228 bytes
and the specialized leaf is 7,850,893 bytes: 441,335 locking-script bytes
(5.32%) are saved. Arithmetic/input witness serialization falls from 81,740 to
77,869 bytes. A depth-32 control block adds 1,026 serialized bytes relative to
a depth-zero block, leaving a net 444,180-byte reduction in the representative
revealed script-path witness.

The single-leaf result is `locally-reproduced`; the full-tree resource estimate
is `inspected`. A naïve `2^32` materialization at roughly 7.85 MB per leaf is
about 33.7 PB of script data plus billions of hashes, even though only the root
is placed in the output and one path is revealed. The trick does not repair
the verifier's 33,589-item relaxed stack peak or block-weight infeasibility.
Specializing another independent 32-bit chunk through the same Cartesian
lookup raises the conceptual space to `2^64` leaves.

## NR-030: Unbound 4-bit limb tables do not verify 26-by-26-bit products

The proposed Ed25519 multiplier decomposes one 26/25-bit limb into 4-bit
digits and looks up `d*a_i` from a 16-entry table. Each lookup is at most 30
bits and fits positive ScriptNum, but the required shifted sum is a 51–52-bit
integer. Bitcoin Script cannot shift, multiply, or even feed that integer to
an arithmetic opcode. Storing only `d*a_i mod 2^k` also loses the high quotient;
poison gaps constrain a table address but do not bind those omitted bits.

A sound version needs extra digit decomposition plus exact quotient/carry
relations (or an independently bound residue representation) for every shifted
partial. Those checks are absent from the stated roughly 80-byte column loop,
so the roughly 2.3 KB total is not a valid verifier cost.

The repair search retained the operand-derived table idea but changed the
arithmetic granularity. A sound factor-8 radix-16 candidate uses thirteen
balanced 20-bit left limbs, 64 certified right nibbles, 832 lookups, one scalar
quotient, and 63 carries. It measured 11,337 policy-compiled bytes at a
341-item strict peak. The current size winner instead uses 51 biased centered
radix-32 digits, thirteen signed 32-entry tables, 663 lookups, one scalar
quotient, and 50 carries. It measured 9,893 bytes for previously certified
operands and 11,180 bytes with raw operand certification, at a 523-item strict
peak. The retained normalized-Karatsuba factor-8 baseline is 19,903 bytes.

These repaired backends are `locally-reproduced` and `unclassified`; their
strict measurements use `bitcoin-scriptexec` in tapscript context rather than
a complete Bitcoin Core transaction. Generated-Script boundary and
adversarial suites for the new radix-table backends remain ignored by default.
The measured gap between 2.3 KB and 9,893 bytes is principally the cost of
binding all selected products and the complete carry relation, not an omitted
peephole. This result rejects the specified hot loop, not every possible
26/25-bit or 4-bit-table construction.

## NR-031: Packed Ed25519 relation quotients lose to direct q at G29

The byte-minimized mixed affine transition has three exact relation quotients,
all conservatively represented as signed 23-bit values. The 28 transitions in
the G29 fixed-base schedule therefore carry 84 logical hints and 1,932 payload
bits. An executable optimal-item codec stores those bits in 61 physical
compressed-u32 items: 56 transition-local words plus five global bit-plane
words. Sixty-one is the information-theoretic item minimum
`ceil(1932/32)`. All 61 items coexist at entry with 672 trace-data items and
eight scalar items, giving 741 complete entry items. The codec is 23,769
policy-compiled bytes, but 25,570 raw bytes in a multi-megabyte leaf; its
deterministic hint witness is 222 serialized bytes and its focused strict run
peaks at 762 combined main-plus-alt-stack items.

That item-minimum encoding is dominated for the four-million-byte objective.
Keeping every quotient as its own ScriptNum uses 84 hint items, three per
transition, and raises complete entry to 764. Each honest value needs a signed
23-bit slot and at most three payload bytes, not a full 32-bit item. No explicit
range decoder is needed in the integrated path: once the coefficient sources
have their documented bounds, the accepted integer recurrence is `H=q*p`.
Since p is nonzero, q is unique, and the bound on H implies the honest 23-bit
range. A longer-than-four-byte item fails when consumed by Script arithmetic;
an at-most-four-byte nonminimal alias is the same integer and affects policy or
witness malleability, not relation soundness. Direct q thus removes 25,570 raw
locking bytes for 23 additional entry items.

The winning G29 layout has one top width-9 group, twenty lower width-9 groups,
and eight lower width-8 groups. Its identity-safe MSB-first hybrid tries are
923,727 raw bytes. The 28 signed/zero-safe shared-tau relation kernels total
2,940,987 raw bytes: one 116,418-byte packed-current kernel, nineteen
107,259-byte packed-constant chained kernels, and eight 98,331-byte
direct-constant chained kernels. Each signed kernel compiles its smaller
boundary-preserving semantic steps through the repository policy before the
larger wrapper takes the raw path. This saves 78,498 bytes without changing
its input/output contract. Positive, negative, and identity cases were
executed separately before this size-only precompilation change; the optimized
bytecode was regenerated but deliberately not executed. The direct-q
schedule's first arithmetic frontier has an 811-item boundary: 737 unrelated
preserved items plus the 74-item local input. Its previously measured 256-item
local kernel peak gives a modeled 993 combined items; every later arithmetic
frontier is lower.

The previous 31-group candidate is dominated on the joint objective. Its
nonmixed positive subtotal was already 4,093,913 bytes before a sound
signed/zero wrapper, selection routing, output consumption, or transaction
overhead. It could touch exactly 1,000 stack items only by using a larger
sequential first kernel. Moving to 29 groups, mixed negative-product limb
layouts, the bit tries, signed identity tuple, and direct q is what opens both
byte and stack headroom. The superficially similar `27*8 + 4*9` schedule is not
a substitute because it covers only 252 source bits and cannot encode every
canonical scalar below `l`.

The integrated G29 generator now serializes the actual scalar validator and
stream, authenticated tables, sign/identity controls, trace/quotient routing,
and all 28 real kernels. The exact policy-produced fragment is 3,881,402 bytes:
923,727 table bytes, 2,940,987 precompiled-kernel bytes, 791 scalar-validator
bytes, and 15,897 scalar-stream/sign/packet-routing bytes. The final
multi-megabyte composition itself receives `CompileOptions::NONE`. Its
whole-schedule strict execution substitutes peak-equivalent arithmetic bodies
while retaining the real scalar and control path; scalars zero, one, and `l-1`
peak at 993 items. The optimized kernels and full 28-kernel arithmetic run are
deliberately not executed because the generated long-running tests are opt-in.
This distinction prevents the serialized-byte result from being misreported
as a full arithmetic execution.

The codec, pre-step-compilation individual kernels, and integrated
serialization/control schedule are `locally-reproduced`; the optimized kernel
serialization is generation-measured only. Deployment is `unclassified`. This is a
`fragment-only` fixed-base `[s]B` construction, not a complete leaf,
transaction, or EdDSA verifier. Output comparison, clean terminal truth,
complete witness and taproot serialization, executed opcodes, validation
weight, and Bitcoin Core validation remain excluded. Finally, 4,000,000 is a
block-weight limit rather than an available locking-script byte allowance:
transaction and witness overhead must still fit beside any revealed tapleaf.

## NR-032: A monolithic EdDSA-BLAKE3 verifier does not fit the current affine trace

Replacing SHA-512 with BLAKE3 does not remove the double-scalar verification
equation. For a key-specialized custom scheme the remaining group check is

```text
[s]B - [h]A = R,
h = BLAKE3(D32 || A32 || R32 || M32).
```

With fixed `D32,A32`, the first 64-byte BLAKE3 block can be compressed by the
generator. The resulting one-on-chain-compression candidate is 65,208 raw
bytes, consumes exactly 128 checked u4 data items for `R32 || M32`, uses
exactly zero hint items, returns 64 digest nibbles, and has an analytic local
peak of at most 591 items. A host-only deterministic check reconstructs the
same 128-byte unkeyed BLAKE3 digest from the embedded chaining value. The
generated Script itself has not been executed, so these hash-generator results
are `inspected`, not local Script correctness evidence. The ordinary
`BLAKE3(R32 || A32 || M32)` two-compression candidate is 125,687 raw bytes,
uses 192 checked data items and zero hints, and has an analytic local peak of
at most 655.

An initially reported 63,766-byte low-128 fragment attempted to preserve the
H16 linker's 337-item prefix without moving it below BLAKE3's lookup memory.
That layout is invalid: the packed-XOR backend derives table addresses from
`OP_DEPTH`, so its first `OP_PICK` reads the wrong item when a caller prefix is
below the tables. Correct table placement makes the variable-message hash
65,123 bytes and strict-peaks at 928. For the linked fixed message, verifying
and consuming its 64 nibbles before a constant-word compressor instead gives a
64,118-byte policy-compiled binder/hash pair and an 864-item strict peak; both corrected paths
match ordinary host BLAKE3. The invalid 63,766-byte number is not a composable
optimization result.

An isolated 2026-09-16 generator probe also removed the temporary
park/restore around table cleanup, leaving the 337-item prefix above the 330
table items. Generation stopped at the stack tracker assertion that a tracked
variable must be topmost before `TablesVars::drop` can remove it. This is a
generator boundary, not a Script execution result, and does not establish a
lower bound for a hand-written `OP_ROLL` linker; the existing park/restore is
still required by the current tracked-variable API.

The optimized G29 `[s]B` fragment and the key-specialized hash total 3,946,610
raw bytes before transcript routing, digest use, `R` binding, the `[h]A` side,
or a terminal predicate. They cannot merely be concatenated under the stack
limit: keeping the hash's 128 input items live raises the scalar frontier from
993 to 1,121, while hashing first would preserve the scalar's 764 entry items
under a hash-local peak of up to 591.

There is a promising transport repair for this narrower hash-plus-`[s]B`
composition. Sixty-four of the 84 q items can carry one transcript byte each
as the injective positive 31-bit value
`P=(byte<<23)+(q+2^22)`. A 139-byte decoder recovers two u4 digits and the exact
signed-23-bit q; using only the last 64 q slots leaves the critical early
frontier unchanged. The complete entry remains 764 items and still contains
84 logical quotient hints, while `R32||M32` adds zero physical items. The
focused decoder/routing model projects approximately 3.957 MB and a 993-item
peak for `[s]B` plus the key-specialized hash. Its final metric run and the real
BLAKE/arithmetic execution were deliberately skipped, so this is an inspected
composition estimate, not a reproduced complete fragment. It also leaves only
about 43 kB of script room and does not address `[h]A`.

The best inspected direct joint-window candidate uses 64 centered radix-16
positions and tables for `s_i*16^i*B - h_i*16^i*A`. It needs 63 affine
transitions. Even granting every transition the smallest currently measured
direct-constant signed kernel, the precompiled kernel subtotal is at least
6,212,940 bytes; approximately 1.31 MB of joint tables puts the construction
near 7.59 MB with the key-specialized hash, before routing, point decoding,
`R` validation, or final comparison.

The stack failure is independent. The current exact affine certificate uses
24 packed trace-data items and three signed-23-bit quotient hints per
transition. Sixty-three transitions therefore require 1,512 trace items and
189 direct hint items, or 1,701 packet items before scalar/hash/R state. Even a
globally optimal packing of the 4,347 quotient bits needs 136 physical items,
leaving 1,648 packet items. Algebraically eliminating the packed `tau` and its
quotient lowers a nonidentity packet to 18 items, but the two next coordinates
alone need `63*16 = 1,008` items. It also replaces six bilinear convolutions
with four bilinear plus two trilinear convolutions: 275,706 elementary digit
terms instead of 15,606, a 17.67-fold expansion. Materializing `x*y` restores
bilinearity but restores the removed witness field and quotient.

This is an `inspected`, `unclassified` negative result for the present exact
affine-certificate and authenticated fixed-window design, not a lower bound on
all possible Ed25519 verification systems. A sound one-coordinate trace,
succinct proof system, or interactive/optimistic trace protocol could change
the boundary. Wider radix, quotient packing, ordinary Straus/JSF recoding,
projective coordinates, and local BLAKE3 optimization do not.

## Two changed nibbles can cancel the erasure check

The [erasure counterexample](u4-erasure-recovery.md) reproduces
two distinct three-nibble vectors with identical residues. The
single-substitution proof requires distinct coordinate weights.
Width 18 violates that requirement under modulus 17. Evidence is
`locally-reproduced`. Execution is `unclassified`.

## NR-033: Carry-centered H16 challenge recoding wastes the top table

The former challenge schedule propagated a centered carry through the low
fifteen bytes and left the high digit in `0..=256`. Although valid, that made
the last authenticated challenge table contain 257 leaves while every other
challenge table contained only 129. Its recoder was 580 bytes and the 45
tables occupied 838,456 bytes.

Independently setting `e_i=byte_i-127` gives `e_i in [-127,128]` and
`h=sum(e_i*2^(8i))+K_127`, where `K_127=0x7f7f...7f`. Folding
`-[K_127]A` into the response initializer costs 57 table bytes, but reducing
the challenge-top table to 129 leaves saves 12,441 bytes and removing the
carry chain saves another 191. The resulting 826,072-byte tables and 389-byte
recoder are **12,575 bytes smaller** in the linked leaf. They retain 45 tables,
44 transitions, 792 coexisting entry items, and exactly 88 quotient hints.

Focused host algebra checks the response boundaries, bias identity, torsion
translations, and endpoint; strict Script checks cover byte boundaries
`00,7f,80,ff` with the real 337-item prefix and peak at 371. Both old and new
table serializations were generated without executing the large scripts. This
is `locally-reproduced` at those fragment boundaries and `unclassified`; it is
an exact dominance result for this H16 table layout, not for arbitrary scalar
recodings.

## NR-034: Generic squaring and per-transition powers are dominated in the G32 slope chain

This historical comparison records the `f7bb0c2` G32 layout. The zero-hint
Montgomery-slope relation originally reused the general
bilinear product schedule for `lambda^2` and rebuilt every power of two inside
every quotient-derivation kernel. Both choices preserve correctness, but lose
locking-script bytes in the repeated G32 schedule.

The symmetry-specialized square groups doubled cross terms before the
pseudo-Mersenne fold. In isolation it is 7,984 bytes instead of 10,870 and
reduces variable table updates from 663 to 351. Integrated routing saves 2,887
bytes per transition, or exactly 135,689 across all 47 transitions. Reusing a
four-item `2^23..2^26` pool at the first response transition and a 16-item
`2^15..2^30` pool in each later response/challenge phase saves another 19,365
bytes. The four-item first pool spends 37 bytes relative to the five-item byte
minimum in exchange for a one-item stack margin. These constants are authored
by Script, not witness hints, and add zero entry or witness items.

With the corrected hash compilation policy, the complete-leaf account moves
from 3,155,037 bytes before these two changes, to 3,019,348 after the square
specialization, and finally to the exact 2,999,983-byte serialization with the
split pools. Focused square and pool probes are `locally-reproduced`; the
resulting complete leaf was serialized but not executed. Overall verifier
evidence remains `inspected` and deployment remains `unclassified`. The result
is specific to this radix-32 relation and exact 47-transition layout.

## NR-035: A cross-hash persistent power pool saves 25 bytes but weakens the composition boundary

This historical comparison records the `f7bb0c2` G32 layout, before the
partial-word/Horner changes in NR-036. Keeping the same 16 Script-authored
power constants on the alt stack through
canonical-u5 BLAKE3 and the independent-byte recoder is technically feasible.
A focused strict sentinel probe passes at a combined peak of 934 rather than
the hash helper's empty-boundary peak of 918. It adds no witness data, retains
the same 803 coexisting entry-data items, and uses exactly zero auxiliary hint
items per each of 47 transitions and in total.

The layout makes the response finalizer eight bytes larger because it parks
the pool, then saves 33 bytes by omitting the challenge initializer: a net
25-byte reduction, from that revision's 2,999,983-byte leaf to a projected
2,999,958 bytes. That small win couples both BLAKE3 and the recoder to a
nonempty alt stack and removes their explicit phase-neutral interface. The
production layout therefore retains split response/challenge pools and empty
hash/final alt-stack boundaries. This is a non-selected composability tradeoff,
not a claim that the persistent layout is unsound or larger. The focused
boundary is `locally-reproduced`; the projected alternate whole was not
generated and neither multi-megabyte leaf was executed, so overall evidence
remains `inspected` and deployment `unclassified`.

## NR-036: Full word expansion and separate coefficient passes cost repeated bytes

The retained fast packed decoder expands every signed word through the
31-bit splitter, even where its consumer immediately regroups those bits.
Partial-word decoding keeps the low piece numeric and uses sixteen shared
Script-authored powers for the remaining comparisons. Returning 51 certified
digits costs 4,072 instead of 4,644 policy-produced bytes, but raises the
local combined-stack peak from 81 to 93. This is a byte/stack tradeoff, not
unconditional dominance. Directly returning sixteen centered slope-product
limbs costs 3,590 bytes and peaks at 62 items; it avoids subsequent regrouping.
Each boundary consumes eight coexisting data items and zero hints. The G32
schedule uses 47 digit and 46 grouped decodes, still with zero cumulative
hints. Decoder powers are temporary and included in all peak counts.

The relation generator also avoids five separately reduced low residues,
repeated sparse-coefficient traversals, and a subtraction-oriented carry
recurrence. A reducing Horner pass retains one residue; fused linear updates
retain the same coefficients; starting the carry at `-q` permits addition.
These changes preserve both exact quotient relations, with zero hints per
relation and zero across all 94 invocations. Bounds and source binding are
unchanged; the largest newly introduced Horner temporary is 2,072,011,424.

Against `f7bb0c2`, the first kernel saves 3,700 bytes, each of 45 ordinary
later kernels saves 3,520, and the final u5 kernel saves 1,943: 164,043 kernel
bytes in total. Endpoint-specialized table selection saves another 1,287.
The exact complete serialization decreases from 2,999,983 to 2,834,653 bytes,
a 165,330-byte reduction, while retaining 803 entry data items and zero hints.
The analytical combined peak decreases from 999 to 995. The first-kernel
204-item local bound is checked over all 679 conditional branches by
`ed25519_montgomery_first_stack_bound`, giving 991 with its 787-item prefix;
the schedule maximum occurs at the following transition.

The bounded probes `ed25519_packed_grouped_decode_probe`,
`ed25519_slope_quotient_horner_probe`, and
`ed25519_montgomery_slope_optimized_probe` cover these fragment boundaries.
Decoder outputs are `differentially-validated` against host bit extraction;
relation execution evidence is `locally-reproduced`. Deployment remains
`unclassified`; these probes do not execute a complete scalar/signature leaf.
The whole serialization is `locally-reproduced` at the generation boundary;
the overall verifier remains `inspected` and `unclassified`.

## NR-038: Alternative Winternitz digit witnesses do not improve the compatible frontier

The chain-verifier search considered encoding a low two-bit digit as the
length of a padding item, with two separate canonical high bits. Retrieving
and converting that item requires `OP_PICK OP_SIZE OP_NIP`; numeric residual
validation and reconstructing the recovered nibble cost more than the
existing canonical-bit branch layout. Mixed numeric/bitwise lookup variants
also lost their branch savings to range checks, stack routing, and digit
reconstruction. These are `inspected` local design comparisons, not an
exhaustive optimum over witness encodings.

A terminal checksum prototype combined ordinary bitwise message chunks with
checksum chunks laid out for direct digit recovery. It measured 4,201
policy-produced bytes and a 334-item combined peak in local strict-stack
runs for zero, all-maximum, and varied messages. It needed a different
checksum witness layout: preserving the established layout requires ten
additional routing opcodes, yielding an estimated 4,211 bytes. The retained
compatible terminal verifier uses 4,206 bytes after fusing its accumulator
initialization with the first authenticated bit. Thus the prototype's
five-byte absolute saving does not justify introducing another witness
format for the compatibility objective.

Both layouts have 333 complete data items at entry and zero auxiliary hint
items; stack peaks include the checksum accumulator. The prototype generator
was exploratory and is not retained, so its recorded result is `inspected`
and `unclassified`. The production initialization-fusion test is
`locally-reproduced`. None of these comparisons establishes Bitcoin Core
consensus or policy acceptance.

A second terminal prototype reused the existing bitwise recovery witness and
destructively summed its recovered digits. It measured 4,263 policy-produced
script bytes and a 334-item strict stack peak for `[0;32]`, `[0xff;32]`, and
`[0x5a;32]`; serialized witnesses were 1,680, 1,932, and 1,808 bytes. The
zero-message total is 5,943 bytes, above the retained clamped numeric terminal
profile's 5,885 bytes. More generally, the recovery bit encoding adds 199
data-item length prefixes plus two witness-count bytes, and its bit payload
is never shorter than the numeric digit payload. Its witness disadvantage is
therefore at least 201 bytes, exceeding its 146-byte locking advantage over
the clamped terminal fragment. The same argument applies to recovery. This
dominance assumes that the protocol permits the clamped numeric relation.

The remaining-distance bitwise terminal profile has a different payload
distribution and is not covered by that argument; it can still win for
messages with many maximum digits. The recovery-witness terminal scratch
generator was removed, leaving this experiment `inspected` and `unclassified`.
It consumed 333 entry data items and zero auxiliary hints.


## NR-039: Wider Winternitz chains cost more despite SHA-256 pair fusion

For the 67-chain, 32-byte-message fixture with explicit `FullWidth` starts,
SHA-256 adds 804 endpoint bytes and 804 serialized witness bytes to the
corresponding HASH160 profile.
The policy compiler fuses SHA256 pairs into HASH256, saving 461 script bytes
for exact/bitwise profiles and 264 for lookup profiles. Net same-profile
script-plus-witness increases are therefore 1,147 or 1,344 bytes. SHA-256 is
dominated for this byte-only objective, but retained as an explicit wider-hash
option. This is `locally-reproduced` by hash-choice and metric tests, not an
argument that the security profiles are interchangeable.

All profiles use zero auxiliary hint items. Numeric witnesses have 134 entry
data items and peaks 137–143; bitwise has 333 entry data items and peaks
334/333 for recovery/terminal. Every item coexists at entry and is included
in the combined main/alt peak. Metric execution is `research-unlimited`
tapscript with the stack check disabled; separate strict-stack tests pass,
without establishing Core consensus or policy acceptance.

A 16-byte master secret cannot make native SHA-256 or HASH160 chain outputs
16 bytes. Their native outputs are 32 and 20 bytes, and current standard
tapscript has no native 128-bit truncation operation. Truncating every chain
step on the host would disagree with these native Script steps, so full-chain
truncation is not offered. This limitation is `inspected`; no general
impossibility claim about alternative 128-bit commitment constructions is
made.

The default `Preimage16` mode avoids that mismatch by truncating only the
initial secret and leaving every hash output full width. It therefore saves
witness bytes only for zero-valued digits, not every chain item or public
commitment. For the zero-message fixture, the SHA-256 versus HASH160 witness
difference falls from 804 to a measured 12 bytes, since 66 initial
secrets now have the same 16-byte width. The corresponding clamped terminal
sum difference is measured at 552 bytes instead of 1,344; retain the
FullWidth result above under its original boundary. These whole-fragment
results are `locally-reproduced` with the same `research-unlimited` tapscript
metric helper and measurement boundary.

Strict exact and lookup verification must distinguish a 16-byte zero-digit
start from a native-width positive-digit node. The candidate width check
compiles to 11 bytes instead of the FullWidth four-byte check; alternative
arrangements measured 11 and 12 bytes through the centralized policy.
Helper-only exhaustive strict-stack checks covered all digits 0–15 and input
widths 0–33. That helper result is `locally-reproduced`, with deployment still
`unclassified`; it is not whole-profile execution evidence. The separately measured
469-byte whole-fragment cost for 67 chains can exceed HASH160 witness savings.
The size/clamped/bitwise profiles already permit short unhashed inputs and
need no additional width checks. Short starts require no new witness items
or auxiliary hints; their counts and coexistence are unchanged from above.

These same-profile comparisons do not establish that SHA-256 must also use
32-byte public commitments. NR-040 separates the chain hash from its endpoint
commitment and obtains a smaller locking fragment.

## NR-040: Winternitz radix and encoding changes have profile-specific costs

The question was whether the 256-bit-message terminal verifier could use
fewer locking-script bytes by changing its radix, checksum representation, or
endpoint commitment. An independent executable search retained canonical
remaining-distance bits and compared whole fragments through
`compile_with_policy()`. It confirmed that SHA-256 chains with a final HASH160
commitment reduce the ordinary base-16 terminal fragment from 4,206 to
**3,812 bytes**, without changing its `[3,3,4]` checksum widths. This hybrid
is retained as `Sha256Hash160`; the alternative encodings below are not.

The hybrid hashes full-width 32-byte intermediate nodes and commits to
`HASH160(completed_node)` with a 20-byte constant. SHA256 pairs compile to
HASH256. Relative to direct SHA-256 commitments, the final HASH160 opcode
costs one byte and saves twelve endpoint bytes per chain. The endpoint has
160 output bits and an approximately 80-bit generic collision bound, not a
128-bit collision bound. Default 16-byte initial secrets have at most
128-bit exhaustive-search resistance; they do not shorten later nodes.

The independent base-16 execution fixtures used initial node `i` filled with
byte `i`, for chain indices 0–66, at the selected initial width. Message
fixtures were `[0;32]`, `[0xff;32]`, and byte `i = (37*i) mod 256`:

| Message | Initial bytes | Script bytes | Serialized witness bytes | Script + witness bytes |
|---|---:|---:|---:|---:|
| Zero | 16 | 3,812 | 1,686 | 5,498 |
| Zero | 32 | 3,812 | 2,742 | 6,554 |
| All `ff` | 16 | 3,812 | 2,442 | 6,254 |
| All `ff` | 32 | 3,812 | 2,490 | 6,302 |
| Varied | 16 | 3,812 | 2,493 | 6,305 |
| Varied | 32 | 3,812 | 2,621 | 6,433 |

All six fragments have 2,192 static non-push opcodes, **zero auxiliary hint
items**, **333 complete witness/data items at entry**, and a measured
**333-item combined main/alt-stack peak**. Every item coexists at entry.
The isolated peak leaves 667 slots below the 1,000-item limit; surrounding
protocol state and composition still require a combined measurement.
Script size excludes the terminal `OP_TRUE`, input pushes, consumer checks,
control block, script-item witness framing, and transaction overhead. Witness
size includes the item count and all item length prefixes. The execution
check appends `OP_TRUE` for clean-stack success. These sums are not complete
transaction weights.

All six roundtrips passed. Independently corrupting each of the 333 witness
items for every fixture produced 1,998 rejected malformed witnesses. The
search used strict-stack tapscript execution with
[`bitcoin-scriptexec` revision `ba96bc2`](https://github.com/BitVM/rust-bitcoin-scriptexec/tree/ba96bc2bd76774c9d1b011461cb79d983c2c43a1)
and the centralized
[`bitcoin-script` revision `124b561e`](https://github.com/BitVM/rust-bitcoin-script/tree/124b561ed75ac3ec4c6ad99207d8dcdd3bc67180)
compiler; all measured fragments were below the optimizer cutoff. This
independent execution result is `locally-reproduced`, with deployment still
`unclassified`: the stack check was enabled, but no Bitcoin Core consensus
or policy comparison was performed. Executed-opcode and validation-budget
measurements were not collected. The exploratory generator is not retained
in the repository; production profile tests and metrics are recorded in the
[primitive page](../primitives/winternitz-fast-base16.md).

The power-of-two radix sweep found these alternatives:

- HASH160 still selected base 16 for script size: bases 8, 16, and 32 used
  4,282, 4,206, and 4,605 bytes respectively.
- For the hybrid, replacing checksum widths `[3,3,4]` with `[5,5]` reduced
  base-16 script size to 3,806 bytes. Its zero-message witness was 1,669 bytes
  with 16-byte starts or 2,709 with 32-byte starts; both used 332 entry data
  items and peaked at 332. Six bytes do not justify changing the established
  key, signature, and checksum layout in this compatible profile.
- Hybrid base 32 with checksum widths `[3,4,4]` used 3,878 script bytes. Its
  zero-message witnesses were 1,514/2,346 bytes for 16/32-byte starts, with
  322 entry data items and a 322-item peak. It loses script bytes but can win
  the script-plus-witness objective, so it is not universally dominated.
- Direct SHA-256 favors different layouts: base 16 with `[5,5]` used 4,532
  bytes, while base 32 with `[5,6]` used 4,478. The latter's zero-message
  witnesses were 1,481/2,313 bytes, with 321 entry data items and a 321-item
  peak. A balanced partition of 48 five-bit and four four-bit message digits
  is estimated to reduce that script to 4,461 bytes; this partition was not
  executed. These formats would change the byte/nibble recovery contract.

Each executed radix candidate had zero auxiliary hints and all its data
items present at entry, with the same strict local execution classification
and inclusion boundary as above. The sweep and checksum alternatives are
`locally-reproduced` exploratory results; the balanced-partition estimate is
`inspected`. None establishes an optimum outside the tested encoding family.

A further constant-sum encoding is only an `inspected` design direction. The
coefficient of `x^495` in `(1+x+...+x^15)^66` exceeds `2^256`, so 66 base-16
digits constrained to sum to 495 can injectively encode a 256-bit message.
An enumerative encoder could replace the weighted checksum with one constant
sum check. The projected terminal fragment is 3,768 bytes, 44 bytes below the
compatible profile; a compile-only check confirms that serialization, but
no signer, witness measurement, or complete execution test is implemented.
Its recovered values would be enumerative code digits rather
than message nibbles; protocols requiring the original bytes would also need
an onchain decoder or a different binding construction. This unmeasured
composition cost prevents treating the estimate as a drop-in improvement.

The later, separately keyed 20-byte constant-sum implementation is now
locally reproduced; see NR-041 below. It does not validate this 256-bit
prototype or supply its missing onchain byte recovery.

## NR-041: 20-byte Winternitz search and overflow-relation boundaries

The 20-byte search minimizes policy-produced locking-script plus serialized
signature-witness bytes for terminal verification of the unchanged input.
The construction retained by that earlier search is
[`ConstantSumWinternitz20`](../primitives/winternitz-constant-sum20.md), using
41 coordinates with radices `[16 × 32, 18 × 4, 20 × 5]` and fixed sum 321.
HASH160/Preimage16 gives 2,680 script bytes and a 944-byte attained maximum
signer witness, or 3,624 bytes combined. The existing 20-byte base-16 clamped
profile uses 2,819 plus 990 bytes, or 3,809. These are `locally-reproduced`,
`research-unlimited` metric results, not complete transaction weights.

The search also considered arbitrary rectangular mixed-radix message
encodings, with checksum chains retained. A dynamic program maximized exact
integer capacity at each component byte budget using measured numeric and
strided chain generators for radices 2 through 64. Within those measured
generator/layout families and before checksum/global-framing costs, the
signer-witness upper-bound objective selected 40 radix-16 HASH160 message
chains or 32 radix-32 hybrid message chains. Mixed rectangular radices did
not improve that restricted objective. This does not prove optimality over
other chain algorithms, checksum encodings, or antichains. The exploratory
component search is `inspected`; the production constant-sum encoder and
its exact witness moments are reproducible independently.

Tight rectangular candidates included 36 radix-20 plus one radix-22 digit,
34 radix-24 plus one radix-18, 32 radix-26 plus two radix-28, and 19 radix-28
plus 14 radix-30. Each product exceeds `2^160` with little unused capacity.
Their smaller average radix did not outweigh their extra chain commitments
and signature nodes under the measured component costs. Uniform radix
rounding alone was therefore an insufficient search, but the tested mixed
rectangles were still dominated for the retained combined objective.

For an ordinary 20-byte base-16 checksum range of 0–600, non-power-of-two
checksum partitions `[8,8,10]` or `[32,20]` avoid unused top-chain capacity.
These are `inspected` alternatives, not retained whole-script measurements.
Adding a fixed checksum bias is also sound at the encoding level if the
positive-weight sum and checksum capacity are adjusted consistently. For
example, bias 40 turns the zero-message checksum into `[0,0,10]` under
`[8,8,16]`, exposing one more short initial secret. That saves four HASH160
or sixteen SHA-256-family witness bytes on that fixture, but does not
establish an average- or maximum-cost improvement. Optimizing the zero
fixture alone is not an adequate uniform-message objective.

The retained enumerative encoder uses the first `2^160` lexicographic
fixed-sum vectors and performs no message padding, nonce search, or input
truncation. Host ranking and decoding are exact. Script deliberately does not
enforce that final rank bound, so even its bounded verifier accepts a larger
antichain than the host's 20-byte image. Recovering enumerative digits would
not recover the original bytes. A protocol needing canonical onchain byte
binding must add a consumer/decoder and measure it; the present terminal
costs cannot be used as its complete cost.

The smallest terminal method additionally omits individual upper-digit
guards. A large `OP_PICK` index can select a matching preceding stack item,
so a chain fragment by itself no longer authenticates a bounded coordinate.
That behavior is intentional and covered by trap tests, not silently treated
as strict range validation. Under honestly generated keys and canonical
one-time signer vectors, any distinct vector with the same exact sum must
decrease a coordinate; a decreased digit is in range and its own chain table
requires an earlier node. This is an `inspected` local security inference for
the complete composition, not a proof from
[ePrint 2023/850](https://eprint.iacr.org/2023/850). That source establishes
the general constant-sum research context; it does not analyze these unkeyed
Script chains or foreign-table reads. Explicit bounded verification remains
available and rejects upper-range digits before chain processing.

There was an independent local executor limitation: the historical
`bitcoin-scriptexec` revision
`ba96bc2bd76774c9d1b011461cb79d983c2c43a1` could panic when `OP_PICK` indexed
outside the entire stack. The adversarial tests exercise a foreign-table
trap that is still inside the complete stack. They do not prove the executor
correctly rejects every genuinely out-of-stack index. The later
[v30.3 Core experiment](../core-validation.md) confirms consensus rejection
at the exact `OP_PICK`/`OP_ROLL` boundaries and the isolated
constant-composition pool bound; it does not validate the constant-sum
construction's complete protocol. Repaired pin `4b7269a` addresses the bounds
bug; see [NR-048](#nr-048-minimal-push-policy-must-follow-execution). The historical
panic was an executor limitation, not consensus success or a Bitcoin consensus
vulnerability, and the original measurements are not relabeled.

The default metric has **82 complete data items**, **zero auxiliary hint
items**, and a **93-item combined main/alt-stack peak**; the baseline has
86/0/95. SHA-256 variants have 123 entry data items and zero hints, with their
own measured peaks. All items coexist at entry, and tables, sum state, and
unrelated protocol state share the 1,000-item limit. Published metric helpers
disable that stack check in tapscript and append `OP_TRUE`, hence
`research-unlimited`; separate strict-stack tests remain `unclassified`
deployment evidence. Script sizes include commitments, chain checks, sum
verification, and cleanup but exclude the final predicate and transaction
framing. Witnesses include item-count and item-length prefixes.

Independent [Python vectors and exact moments](../../src/signatures/winternitz/constant_sum/tests/vectors.py)
cover the full `2^160` encoder image without importing the Rust implementation.
The exact mean witness is approximately 931.841783370768 bytes, versus
976.262466089252 bytes for the baseline. Both now come from exact counts over
all `2^160` messages; initial sampled estimates are superseded. Including
their locking fragments, the mean total decreases by approximately
183.420682718484 bytes (4.83%). Host-counting
evidence, strict local execution, complete-transaction cost, and the
cryptographic whole-vector argument are separate claims.

## NR-042: Constant-composition search and endpoint-sharing limits

The subsequent search retains
[constant-composition Winternitz](../primitives/winternitz-constant-composition20.md):
49 independently keyed chains, radix 25, and digit counts
`[1 × 15, 2 × 7, 3 × 2, 14]`. Assignments encode arbitrary unchanged 20-byte
messages reversibly. Fourteen maximum-digit keys require no serialized
opening; the other 35 slots have fixed hash distances and destructively
select distinct endpoints from a trusted pool. HASH160/Preimage16 costs
1,598 + 802 = 2,400 maximum script-plus-signer-witness bytes when isolated,
or 1,696 + 802 = 2,498 when preserving unrelated main-stack state. These
supersede NR-041's earlier 3,624-byte frontier without changing that earlier
experiment's measurements.

A rejected commitment-sharing shortcut put several independently indexed
coordinates on the same underlying hash chain. Revealing its earliest node
then reveals every later node, allowing the digit assignments to be
redistributed without inversion. Fixed sums or multiplicities do not repair
this loss of independent authentication. This is an `inspected` local attack
argument; the retained pool contains separate commitments and removes each
selected key exactly once. It does not aggregate or share chain secrets.
Parameter and witness-layout searches are bounded: the retained result is
not a proof of the smallest possible one-time signature, antichain, or
Bitcoin Script construction.

Isolation permits removal of per-selector clamps only after checking exactly
70 main-stack items and staging all of them to altstack. Otherwise foreign
main-stack items can be selected as if they were trusted endpoints. The
composable method retains a pool bound. Equal-digit slot reorderings and
clamped selectors can alias an assignment; the construction claims one-time
message unforgeability under its stated hash assumptions, not strong
unforgeability of witness bytes. Host decoding checks the first `2^160`
ranks; Script accepts the full fixed-composition codebook and does not return
bytes. BitVM3 integration must bind that representation and specify unused-rank
handling.

All profiles have 70 complete entry data items and zero auxiliary hints.
Measured combined peaks are 119 isolated, 120 clamped, and 121 explicitly
bounded. Script-plus-witness measurements are `locally-reproduced`,
`research-unlimited` with stack checks disabled and `OP_TRUE` supplied by the
metric harness; the terminal predicate and transaction framing are excluded.
Separate strict tests remain `unclassified`. At a selector exactly equal to
the remaining pool length, historical `bitcoin-scriptexec`
`ba96bc2bd76774c9d1b011461cb79d983c2c43a1` checked bounds before removing the
selector and then unwrap-panicked. The original test reproduced that panic;
it must not be counted as a clean local rejection. The later v30.3
[Core differential experiment](../core-validation.md) confirms consensus and
policy rejection independently and validates one complete isolated HASH160
leaf. Negative and larger positive indices are tested separately. Repaired
pin `4b7269a` addresses the executor bounds bug; see
[NR-048](#nr-048-minimal-push-policy-must-follow-execution). Historical measurements
retain their original evidence; complete-protocol validation remains under OP-009.

## Raw wide sums fail numeric ordering

The [wide-sum counterexample](wide-scriptnum-sum.md) shows that direct
numeric ordering fails on the five-byte sums `M+1` and `M+2`, and that
clipping to `M` collapses their order. The split representation
preserves their order with two canonical numeric items. Evidence is
`locally-reproduced`; execution is `unclassified`.

## NR-050: Signed-window lookup tables lose short batches

The seed-directed signed radix-32 decoder uses ScriptNum's native sign and a
156-item staggered magnitude table. It is not a universal replacement for
conditional extraction: the deterministic checked sweep measured 286/75 bytes
for one digit, 439/303 for four, 643/607 for eight, and 1,051/1,215 for
sixteen (table/branch). The table therefore loses through eight digits and
wins only after setup amortization. Its 32-digit row saves 564 bytes but peaks
at 348 items versus 194 for branches, which can dominate in a composed scalar
schedule. These are `locally-reproduced` tapscript measurements for the stated
boundary, not a claim about all signed-digit layouts.
## NR-051: Compressed u32 addition loses locking bytes

The canonical compressed ScriptNum adapter for modulo-`2^32` addition measures
1,016 locking bytes, 11 representative witness bytes, and an 11-item strict
peak. The ordinary four-byte carry chain measures 78 locking bytes, 20 witness
bytes, and a 10-item peak at the same two-word boundary. The compressed form
saves nine witness bytes and six entry items, but adds 938 locking bytes and is
dominated whenever script size or combined local cost is primary. It remains a
locally reproduced option for protocols whose binding constraint is witness
width; this is not a universal lower-bound claim.
## Consecutive compressed carry tags collide

The [compressed carry counterexample](compressed-u32-carry.md) has one
carrying and one noncarrying operand pair with the same sum of tags
`0,1,2`. The checked schedule uses `0,2,3` and checks the signed sum
in the ordinary mixed case. Evidence is `locally-reproduced`;
execution is `unclassified`.

## NR-052: Compressed u32 equality trades locking bytes for witness shape

`u32_compressed_equal()` compares two canonical compressed u32 ScriptNums
directly. Against the existing four-byte `u32_equal()` fragment it costs 37
instead of 18 locking bytes, but reduces the representative witness from
eight data items and 17 serialized bytes to two items and 11 bytes. The
maximum `0x80000000` sentinel witness is 13 bytes. This is useful when live
stack items or witness width dominate, but it is dominated for locking-script
bytes and is not a general byte win. Evidence is `locally-reproduced`;
deployment is `unclassified`.
## NR-053: Compressed u32 ordering trades locking bytes for witness shape

`u32_compressed_lessthan()` performs total unsigned ordering directly over two
canonical compressed u32 ScriptNums. Against the existing byte-oriented
`u32_lessthan()` fragment it costs 124 instead of 38 locking bytes, but reduces
the representative witness from eight data items and 17 serialized bytes to
two items and 11 bytes. The sentinel-boundary witness is 8 bytes and the
measured peak is 6 rather than 9 items. This is useful when witness shape or
live stack items dominate, but it is dominated for locking-script bytes and
is not a general byte win. Evidence is `locally-reproduced`; deployment is
`unclassified`.
## NR-054: Full SHAKE256 output remains non-composable; prefixing only fixes the stack boundary

The fixed 1,024-byte SHAKE256 output materializes 1,024 stack items and has a
1,709-item local peak, so it remains consensus-incompatible. A parameterized
32-byte prefix reduces the peak to 813 and preserves the FIPS 202 output, but
still generates a 2,000,127-byte fragment. The prefix is therefore a useful
stack-boundary experiment, not a deployable replacement or a complete
incremental squeeze protocol. Larger prefixes require their own strict
measurement because the live state, lookup table, and output all coexist.
## NR-055: Binohash legacy core does not establish the full protocol

The local helper reproduces opcode-boundary `FindAndDelete`, subset-dependent
legacy sighashes, and the historical `SIGHASH_SINGLE` constant. A separate
two-choice fixture verifies fixed signatures in complete funded P2SH spends
against pinned Core v30.3, but default relay policy rejects them under
`CONST_SCRIPTCODE`. A 2-of-3 toy additionally validates `OP_ROLL` selection,
a size filter, and index-selected preimage checking. A six-mode host matrix
maps field commitments in one template but does not prove transaction pinning
under Core. None of these proves Binohash's two-round collision resistance,
meaningful grinding work, a security-scale Script-readable digest, or
downstream one-time authentication. Those remain under OP-011. A separate
[reduced selector-export fixture](../primitives/binohash-two-round-digest.md)
does preserve the exact two raw selector items through both signed rounds and
consume their ordered value in a committed terminal predicate. It rejects
numeric aliases that follow the same signature branches, but its public
one-bit-per-round value does not change the full-protocol conclusion.

A separate raw-byte census confirms that 250 noncanonical legacy sighash flag
bytes can sign under consensus but fail default `STRICTENC` relay policy. The
fixed-template digest distinction is not a measured independent entropy gain
for Binohash's full grind; treating all 256 bytes as policy-deployable or as
eight proven extra security bits would overstate this result.

In a fixed 10-choose-5 host probe, permutations of the same selected set
produce the same digest, and a repeated index aliases a shorter selection.
Distinct digests for the 252 canonical subsets therefore do not make an
unvalidated index vector a canonical or collision-resistant protocol digest.

The printed Appendix B.1 locking script also places the `OP_CHECKMULTISIG`
dummy above its embedded hash and signature pools. With the Appendix B.2
caller layout, the first `{2*n-i} OP_ROLL` therefore selects a 20-byte hash
instead of an index and fails the following four-byte Script-number operation.
Moving the dummy alone leaves a second defect: after `i` selections, those
signatures remain above the unselected signature pool, while the matching hash
pool has shrunk. For `n=3,t=2`, openings A,C with selectors consumed as 0,1
authenticate commitments 0,2 but forward signatures 0,1 to multisig. The
corrected generator parks the selected signatures on altstack to insert the
dummy beneath them and adds `i` to the retained selector before the final
signature `OP_ROLL` in round `i`. Distinct-opening/nonzero-selector regressions
check the corrected subset routing. A further terminal-order defect remains
if the selected public keys retain Appendix B.2's reverse caller order: the
terminal rolls present them opposite the selected signatures. Reversing the
top `t` selected keys with depth-`j` `OP_ROLL` for `j=1..t-1` aligns their
CHECKMULTISIG order. The strict diagnostics do not execute the terminal
signature check or validate the full protocol. A separate
[pinned Core fixture](../../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
does execute a size-adjusted `n=3,t=2` legacy spend with distinct keys:
selected A,C passes consensus, while swapped keys fail. Its 72-byte puzzle
check does not establish the profiled 55-byte puzzle or full protocol.
Strict diagnostics execute every profiled corrected prefix with distinct
matching HASH160 openings, all `1+3t` caller items and all `2t` auxiliary
hints, and measure combined peaks of 39/268/322/330 at `n=10/120/147/151`
after replacing only `OP_CHECKMULTISIG` with clean-stack drops. These
diagnostics are separately instantiated from the static placeholder script:
their policy-produced byte/opcode counts match, but literal hash bytes differ.
Those narrower results do not establish the larger legacy configurations or
the two-round protocol.
The [real 8-of-120 compact-pool spend](../primitives/binohash-appendix-b-compact-pool.md)
requires a bare legacy output: its 3,993-byte locking script cannot be pushed
as a P2SH redeemScript under the 520-byte element limit. Core accepts that
bare spend with a test-only 71-byte puzzle signature, but default policy
rejects the bare input; this is no default-relay deployment route.

## NR-114: Compact Appendix B routing does not settle two-round feasibility

The [compact one-round routing experiment](../../research/binohash-appendix-b-compact-routing/README.md)
keeps the dummy before selection but adjusts the shifted depths, and pulls
Appendix B.2's reverse-pushed keys nearest first. At `n=120,t=8` it reduces
the policy-produced single-round script from 4,017 to 3,989 bytes and static
non-push opcodes from 131 to 108. Conditional Core multisig charges fall from
140 to 117. All 24 `n=4,t=3` selector paths match the corrected baseline's
final stack, while a size-adjusted `n=3,t=2` distinct-key spend passes Core
consensus and the swapped-key control fails.

This is a useful one-round improvement, but it leaves the paper's complete
two-round resource question open. `2*117+13=247` is a naive sum of two
isolated conditional charges and the paper's 13-opcode pinning stage; it
exceeds the 201-opcode limit but is **not** a compiled composed script or an
executed Core trace. Cross-round optimization, leftover-pool cleanup, and
terminal output validation must be measured together. The static large rows
remain `locally-reproduced`/`unclassified`; the small Core instance is
`differentially-validated`/`consensus-validated` only for its 72-byte
test puzzle and default-policy-rejected under `CONST_SCRIPTCODE`.

A separate nine-byte `SIGHASH_SINGLE` anchor validates the constant-digest
boundary under Core, but that digest commits to no transaction field.

A funded fixture also validates one exact composition of executed/dead
`OP_CODESEPARATOR` views and before/after-boundary `FindAndDelete`. Default
policy rejects it at the executed separator; broader protocol claims remain open.

## NR-056: Optional-SHA256 hash paths do not bind a free starting preimage

For `F0(x)=R(x)` and `F1(x)=R(S(x))`, `F1(x)=F0(S(x))` exactly.
An opener can change the first bit from 1 to 0 and replace the starting
preimage by its SHA256. Both preimages may be 32 bytes. Any common suffix
preserves the equality; normalization of saved bits does not repair it.

Evidence is `locally-reproduced` by
`commitments::hash_path::tests::unbound_preimage_allows_first_bit_substitution`
in the local Legacy interpreter with stack checks enabled. Deployment remains
`unclassified` for this test: no complete transaction or Core comparison.
Independently binding the starting state is necessary; its cost is outside the
fragment metrics. Dedicated mixed-hash cryptanalysis remains open (OP-020).

The [pinned Core comparison](../primitives/pinned-hash-path-chain.md) confirms
that both the unbound leaf and a 32-byte length guard admit the same forged
opening. An independent SHA-256 start pin rejects it. This is evidence about
the recorded substitution, not a binding proof for the mixed-hash path.

The older binary path with explicit selector checks is also opcode-dominated:
its 9/11 counted opcodes per bit can be replaced by 5/7 with changed digests.
Keeping its old hash function permits 7 counted opcodes for saved normalized
bits, plus the old terminal hash. These alternatives must not share digests.

## Full length-keyed digest table loses its caller frontier

The [length-keyed SHA-256 resource test](length-keyed-sha256.md) shows a
521-entry table failing with 478 preserved caller items. Eight-entry
blocks verify the same digest mapping with those caller items.
Evidence is `locally-reproduced`; execution is `unclassified`.

## NR-057: Native Taproot Merkle-branch adapter is not available

Taproot `TapBranch` requires tagged SHA256 over the lexicographically ordered
concatenation of two hostile 32-byte nodes. Current Script can hash one stack
item but has no enabled native byte concatenation/splitting boundary, so a
compact adapter cannot bind separately supplied nodes to a 64-byte witness
blob. The repository's mixed-hash path commits to nested SHA256/RIPEMD160
outputs and is not TapBranch. PR #17 provides a fixed-prefix u4 circuit for
already ordered nibble-encoded nodes; its generated script is unoptimized and
not a compact native primitive, and the fragment remains unclassified until a
complete-spend validation. This inspected result is tracked under OP-021.
## NR-058: Constant-composition byte recovery is not yet a composable Script primitive

The fixed-composition Winternitz verifier locally authenticates 49 digit slots,
but its 20-byte decoder remains host-side. Exact rank recovery needs dynamic
multinomial buckets and 160-bit arithmetic; a static replacement would need a
large position/count/digit table whose Script lifetime and stack cost are not
yet established. Treating the host `decode_message` helper as Script evidence
would overstate the construction. The boundary remains under OP-022.
## NR-059: The current BLAKE3 fragment stops at one chunk

The public BLAKE3 generator accepts at most 1,024 bytes. Its existing block
flags implement chunk compression but expose no `PARENT` compression or binary
tree scheduler, so a 1,025-byte message is rejected rather than priced as a
multi-chunk tree. The existing boundary tests reproduce acceptance at exactly
1,024 bytes and rejection at 1,025 bytes. This is a
`locally-reproduced` API boundary and `inspected` missing-construction result,
not an impossibility claim; the follow-up criterion is recorded in OP-023.
## NR-060: BLAKE3 XOF output is outside the current generator contract

**Status (2026-10-11): corrected; 64-byte output is implemented.** The text
below says that a longer output requires "the extra compression". That is
wrong for the first 64 bytes. They are the complete root compression output:
the second half is `v[i+8] ^ cv[i]`, which needs no new compression. The
short profile now returns them for 60,131 bytes, versus 59,534 for the
digest, at the same 527-item peak. Remeasured on 2026-10-16 with the
stack-modelled generator: 44,500 versus 43,930 bytes at a 499-item peak. See
the corrected
[XOF record](blake3-xof-output.md). Output beyond 64 bytes, and a 64-byte XOF
in the multi-block limb API, remain unimplemented. The original text follows.

The local BLAKE3 generators stop at the unkeyed 32-byte digest and do not
implement the root-output block counter needed for XOF continuation. A
deterministic probe over the 32-byte message `00 01 ... 1f` obtains 64 bytes
from the independent `blake3` crate while the local generator exposes only the
32-byte output contract. The existing 32-byte compute profile remains the
priced baseline; this is a missing-composition boundary, not an impossibility
proof. Reproducing a longer output requires pricing the extra compression,
routing, cleanup, and combined stack peak. Evidence is `locally-reproduced`;
see [the probe](../../examples/blake3_xof_boundary.rs) and [OP-024](../open-problems.md#op-024--blake3-xof-output-frontier).

## NR-062: Direct compressed u32 right shift is a stack-shape tradeoff

`u32_compressed_rshift(8)` avoids four-byte expansion but measures 500 locking
bytes versus 499 for a local decode-byte-shift-reencode baseline. It does save
two live stack items, peaking at 5 instead of 7, with the same one-item witness.
It is therefore not a general byte win. Evidence is `locally-reproduced` and
deployment is `unclassified`; the result does not close OP-014.

## NR-063: Direct compressed u32 left shift is not a byte win

`u32_compressed_lshift(8)` performs a total-domain modulo-`2^32` left shift
directly over one canonical ScriptNum, but costs 492 locking bytes versus 490
for a local decode-byte-shift-reencode baseline. It saves two live stack items,
peaking at 5 instead of 7, with the same one-item witness. The construction is
retained as a stack-shape primitive and a complete-width correctness result,
not as a general script-byte optimization. Evidence is `locally-reproduced`;
deployment is `unclassified`; OP-026 remains open.

## Historical PR #3: rotate-and-mask loses on the tested compressed-input shifts

The question is whether the rotate-and-mask construction proposed in
[PR #3](https://github.com/solving-bitcoin/bitcoin-scripts/pull/3) improves
logical right shifts when both alternatives consume the same canonical
compressed u32 input. The
[review published on 2026-09-18](https://github.com/solving-bitcoin/bitcoin-scripts/pull/3#issuecomment-5725210260)
reports that PR #8 is smaller at each tested shift: `1, 7, 8, 16, 24, 31`.
The review provides the following exact measurements for input `0xa5c319e7`:

| Shift | PR #3 script bytes | PR #8 script bytes | PR #3 combined peak | PR #8 combined peak |
| --- | ---: | ---: | ---: | ---: |
| 7 | 1,141 | 519 | 272 | 5 |
| 31 | 1,136 | 58 | 272 | 5 |

Boundary: `fragment-only:` policy-compiled operation size excludes input
pushes and terminal checks on both sides; combined main/alt-stack peaks
include identical result checks. Each isolated invocation has one entry data
item, zero hint items, and six serialized data-witness bytes, excluding script
and control block. No repeated configuration is reported. Executed-opcode,
validation-budget, and complete-transaction measurements are unavailable.

Provenance: PR #3's reviewed implementation is pinned at
[`e9cbd4788962a727945eb8d8dc618a8696693fdb`](https://github.com/solving-bitcoin/bitcoin-scripts/blob/e9cbd4788962a727945eb8d8dc618a8696693fdb/src/arithmetic/u32/rshift.rs);
PR #8's implementation is pinned at
[`e6159c65edd10f57a77833888dfb3e14a4fa66b2`](https://github.com/solving-bitcoin/bitcoin-scripts/blob/e6159c65edd10f57a77833888dfb3e14a4fa66b2/src/arithmetic/u32/shift.rs).
These are historical measurements, separate from NR-062's shift-by-eight
decode/re-encode comparison. They must not replace current metric snapshots.

Evidence for this archived comparison is `reported`: the reviewer labels the
probes `locally-reproduced` using strict local execution, but this documentation
change does not rerun them. Deployment remains `unclassified`. The review
does not supply the exact comparison harness or interpreter revision; a fresh
reproduction must pin those, compile both fragments through
`compile_with_policy()`, and use identical witness and result-check boundaries.
It must also test malformed encodings and semantic boundaries before extending
the claim beyond the reported input and shifts.

The measured compressed-input configurations justify retiring PR #3 as a
competing implementation. They do not establish dominance over its standalone
four-byte `u32_bytes_rshift()` API. That remains an open comparison under
[OP-014](../open-problems.md#op-014--total-domain-scriptnum-right-shift-frontier):
for an identified byte-oriented caller, compare direct byte shifting with
compression, PR #8's shift, and conversion back, including validation,
table setup/cleanup, routing, and the same output checks on both sides.

## A committed short key can bypass native Schnorr verification

The [HASH160 signer-set counterexample](hash160-schnorr-keyset.md)
commits to a one-byte value. Without a key-width guard, the
native signature opcode accepts a nonempty dummy signature in the
local unknown-key path. The guarded leaf rejects before charging
the check. Evidence is `locally-reproduced`. Execution is
`unclassified`.

## NR-064: Data-only signature budgets falsely reject complete spends

The [complete-witness budget experiment](../tapscript-budget-validation.md)
compares `Exec::new` and `Exec::new_tapscript` at the same immutable interpreter
revision `f678467784475b1072557de70166514e52753f66`, against funded Bitcoin Core
v30.3 spends. Data-only initialization disagrees on 16 of 32 cases: 15 false
rejections and one wrong rejection category. The full-witness path agrees on
all 32. This is a same-revision constructor counterexample, not a historical
before/after report.

An 11-byte leaf repeats CHECKSIGVERIFY four times. It has three data items,
five complete witness items, zero hint items/bytes per invocation and across all
four checks, and a measured combined stack peak of four. All data coexist at
entry under the 1,000-item limit. Data serialize to 104 bytes; script and control
raise the full witness to 150 bytes. The legacy budget is 154, below the 200-unit
cost; the complete-witness budget is exactly 200. Core accepts this spend under
consensus and default policy. Evidence is `differentially-validated`; the exact
funded fixture is `policy-validated`. Legacy local rejection does not establish
consensus incompatibility of the transaction.

Composition lesson: include the complete witness count, item prefixes, script,
control block and annex when pricing repeated signature checks. Reusing a
signature does not remove its per-check charge. The additive constructor fixes
this boundary while legacy fragment APIs intentionally retain compatibility;
commitment and complete-transaction validation remain separate obligations.

The [sparse threshold comparison](sparse-tapscript-threshold.md) uses the
full-witness constructor and observes the same signature charge for indexed
and dense witnesses even when their complete sizes differ.


## NR-065: Narrowing five-byte CSV operands before masking panics

BIP112 accepts a positive five-byte ScriptNum even when it exceeds `u32`. The
original `bitcoin-scriptexec` converted that full operand to `u32` with `expect`
in `check_sequence`, after which a valid `2^32` operand panicked. This was
`locally-reproduced` on upstream `ba96bc2` with transaction version 2 and
input sequence zero. Under BIP68 the operand's type bit and low 16 bits are
zero, and the high bit 32 has no meaning. Pinned Core v30.3 accepts the funded
spend under consensus and default policy.

The [funded CSV experiment](../tapscript-csv-validation.md) measures the fixed
interpreter integration `a09e87af444034698697f0a2267e755cf72f9aed` on 19
cases: all local consensus/numeric-policy results and rejection categories
match Core. The smallest direct counterexample has a three-byte locking leaf,
one five-byte data item, three complete witness items, a 45-byte serialized
complete witness and a combined one-item stack peak. It uses zero hint items
per invocation and in total; all data coexist at entry under the 1,000-item
limit. Evidence for this exact spend is `differentially-validated`; deployment
is `policy-validated` for the pinned funded transaction.

Mask the type bit and low 16 bits in a wide integer before narrowing. Do not
mask before checking the negative, overlong or operand-disable cases. A local
leaf verdict still does not establish BIP68 maturity or complete transaction
validity.

## NR-066: Standard Merkle branch composition without `OP_CAT`

The conventional Bitcoin Merkle step is `HASH256(left || right)`, while the
current Script opcode set has no enabled native concatenation. The existing
mixed-hash path is unary and is not a Merkle proof. A compile-only probe of the
byte-oriented `sha2_u32::sha256(64)` backend measures 1,060,200 unoptimized
script bytes and 770,481 static non-push opcodes before double hashing or
routing; 64 one-byte items serialize to a 129-byte fixture witness, while
64 canonical two-byte payloads serialize to 193 bytes. This is a
`locally-reproduced`, backend-specific profile, not a universal lower bound,
complete verifier, consensus result, or policy result. Ordinary Merkle
composition is distinct from Taproot `TapBranch`; see [NR-057](#nr-057-native-taproot-merkle-branch-adapter-is-not-available),
[OP-021](../open-problems.md#op-021--taproot-merkle-path-verifier), and the
[full record](merkle-branch-composition.md).

## NR-067: Signed-window tables are not a universal scalar-schedule win

Composing the signed-radix-32 decoder with an exact U256 Horner consumer and
terminal equality check produces a real scalar-reconstruction boundary, but the
156-item table remains dominated through eight digits: it measures
1,545/5,271/10,238 bytes versus 1,336/5,137/10,204 for conditional branches at
1/4/8 digits. It wins by 166 bytes at 16 digits and 598 bytes at 32, while
adding 136 peak combined stack items; both 32-digit schedules remain below
1,000 items. This is `locally-reproduced` and `unclassified`, and does not
establish a drop-in elliptic-curve multiplication or complete-transaction
construction.

## NR-068: Width-5 fixed-base CSFS is dominated by width 8

The existing fixed-base secp256k1 generator MSM was parameterized for a
five-bit signed window as a curve-level integration probe. It executes
successfully under the relaxed tapscript helper, but 52 width-5 windows cost
4,880,087 script bytes, 63,917 witness bytes, and 25,489 witness items; the
like-for-like 32-window width-8 schedule costs 3,557,157 bytes, 40,471 bytes,
and 16,129 items. Width 5 is therefore 37.1% larger in script and 58.0%
larger in witness items before adding any shared signed-window decoder.
Evidence is `locally-reproduced`; execution is `research-unlimited` and the
result is not a consensus or policy deployment claim. Reproduce it with:
`cargo test --locked 'signatures::schnorr::csfs::tests::generator_window_width5_probe' --lib -- --ignored`.

## NR-069: BLAKE3 keyed mode is outside the current generator contract

**Status (2026-10-11): retracted; keyed mode is implemented.** With a key
fixed when the script is generated, keyed mode changes only constants: the key
replaces the IV, and the flags gain `KEYED_HASH`. Witness shape and stack
routing do not change. The keyed hash measures 59,532 bytes with the official
test key, versus 59,534 unkeyed, at the same 527-item peak and zero hints
(43,915 versus 43,930 bytes at 499 items with the 2026-10-16 stack-modelled
generator). See
the [retracted keyed record](blake3-keyed-mode.md). The original text follows.

The local BLAKE3 generators accept no key and set no `KEYED_HASH` mode flag.
A deterministic probe over `00 01 ... 1f` with a 32-byte `0x42` key produces a
keyed digest different from the current unkeyed digest, while the existing
32-byte compute profile remains the only priced script. This is a
`locally-reproduced` interface boundary and not an impossibility proof; the
missing key-word layout, flags, witness shape, and stack/routing cost remain
to be priced under OP-028. See [the probe](../../examples/blake3_keyed_boundary.rs).

## NR-072: Ternary mixed-hash paths lose to four-way integer paths

The ternary path was implemented as a native three-valued alternative using
`0 -> SS`, `1 -> SR`, and `2 -> RS`, with explicit canonical trit checks and
an integer-width check before the final `3*acc + trit` step. At 31 bits and a
32-byte preimage it measures 947 script bytes, 63 serialized witness bytes,
21 data items with zero hints, and a 24-item combined peak, versus 438/61/17/19
for the four-way path. It is therefore dominated for the measured ordinary
integer objective and is not retained as a byte-efficiency improvement. The
result does not rule out a ternary path when protocol state is naturally
three-valued or when a different consumer amortizes its dispatcher; see
[OP-030](../open-problems.md#op-030--ternary-commitment-composition-frontier).

## NR-109: Adler byte validation overlapping accumulators loses capacity

The initial interleaved canonical-byte schedule peaks at n+5 and rejects
n996/997 with typed StackSize. Prevalidating before allocating A/B reaches
n+3 and accepts n997 at exactly 1,000 items, without increasing bytes. All
997 data items coexist at entry, zero hints, 2,994 witness bytes. Naive
per-byte reduction is also dominated at n32 by prefix-bounded streaming,
which in turn costs 740 versus 636 deferred bytes. See the
[reproduced counterexample and scope limits](adler32-scheduling.md).
Evidence is `locally-reproduced`, deployment `unclassified`; no Core claim.

## NR-073: Forward modulo-17 nibble routing loses to a reverse fold

For the same canonical big-endian residue boundary and runtime witness,
forward `OP_ROLL`/altstack scheduling costs 746 bytes at 32 inputs versus
670 for the reverse subtraction fold, with the same 35-item peak and zero
hints. It remains comparison-only code. See the
[reproducible negative result](u4-mod17-forward-routing.md).

## NR-074: Bitwise u32 remainder loses to the Fermat lane identity

For a canonical four-byte word reduced modulo 65,537, general bitwise Horner
reduction costs 1,137 fragment bytes and a 35-item peak, versus 100 bytes and
seven items for two checked 16-bit lanes and a signed difference. Both have
four data items, the same 13-byte witness and zero hints. See the
[exact-boundary negative result](u32-mod65537-bitwise.md).

The [joint small-residue result](u32-dual-residue.md) records a dominated
separate reduction and an exact collision between distinct u32 words under
the same pair of residue checks.

## NR-075: Prefix-scan table/branch Pareto frontier

The table-free canonical prefix scan uses31 fewer live items than its31-entry
table baseline for n>=2, but the table saves93 bytes at n128 and n966.
The [measured tradeoff](u4-prefix-table-tradeoff.md) is locally reproduced;
neither is a universal script-size winner and execution remains unclassified.


## NR-076: Quarter-square modulo memory does not always save script bytes

The 31-entry modulo table saves 225 live items versus the full 256-entry grid.
It is 209 bytes smaller at n32 but 175 bytes larger at n128 and 1143 larger at
n370 under the same canonical lifecycle boundary. The [measured tradeoff](u4-quarter-square-modulo.md)
keeps this branch variant as a research comparison; exact products have a
separate API and evidence. Classification: locally-reproduced/unclassified.

## NR-079: Damm table bytes consume composition capacity

A resident 100-entry decimal transition table wins measured bytes from two
digits against row-table dispatch, but loses at one digit and adds 94 peak
items versus row tables. Standalone resident capacity is 896 digits; 28
preloaded 32-digit folds reach exactly 1,000 combined items and a 29th rejects
StackSize. All invocations have zero hints. A ten-state checksum is forgeable:
000 and 130 are distinct equal-length zero-state codewords. This is
`locally-reproduced`/`unclassified`, not authentication or Core validation.
See [the complete negative result](damm-finite-state.md).

The [Hamming decoder comparison](hamming84-decoder.md) has a different
correction contract. It records a three-bit corruption that decodes to
another nibble and the stack cost of sharing a full byte lookup table.

## NR-080: Integer-root trials lose small widths and do not widen ScriptNum

Residual root-bit trials cost 27/48/72 bytes at 1/4/6 bits versus threshold
18/34/70, while using five instead of three peak items. They win measured bytes
from seven bits, but a repeated whole script can cross the optimizer cutoff:
996 preloaded roots use a 615,528-byte unoptimized NONE fragment and peak 1,000
with 996 ordinary inputs and zero hints. Five-byte positive inputs remain
outside the arithmetic domain; root calculation is not input authentication.
See [the complete record](integer-root-bounds.md), locally-reproduced/unclassified.

See also the [saturating-addition boundary](scriptnum-saturation.md), where
numeric clamping after addition fails on a five-byte result and regrouping
mixed-sign saturated sums changes their output.

## NR-081: CRC-8 feedback startup and memory frontier

[CRC-8 nibble feedback](crc8-nibble-feedback.md) wins code growth from two
bytes but loses at one byte and uses N+188 combined stack items versus
serial N+13. Every input, table and parked output is counted; all hints are
zero. Independent nine-byte calls switch compilation policy at 25/26 and
reach the resource frontier at 45/46. Evidence is locally-reproduced;
deployment is unclassified.

## NR-083: Fixed-count u4 run-length expansion loses combined bytes

The question is whether a canonical run-length witness is a smaller way to
supply a width-16 u4 vector than checking those nibbles in place. Both sides
are policy-compiled fragments. The run-length side includes validation and
expansion to the nibble vector. The baseline checks each nibble in place with
the same range and canonical-encoding tests and leaves that vector on the
stack. Input pushes inside the script are excluded; witness bytes are the
consensus serialization of the payload only. Neither side includes a terminal
predicate, transaction weight, or validation budget. Hint items are zero on
both sides, and every payload item coexists at script entry.

| Witness shape | Payload items | Witness bytes | Script bytes | Script + witness | Combined stack |
| --- | ---: | ---: | ---: | ---: | ---: |
| In-place check of eight `0` nibbles and eight `15` nibbles | 16 | 25 | 206 | 231 | not the dominance criterion |
| Two runs, `(0, 8)` then `(15, 8)` | 4 | 8 | 321 | 329 | 20 |
| Eight runs of length 2, symbols alternating `0, 1` | 16 | 29 | 867 | 896 | 21 |
| Sixteen runs of length 1, symbols `0..=15` | 32 | 64 | 698 | 762 | not separately peaked |

The two-run witness cuts entry items from 16 to 4 and witness bytes from 25
to 8, but the expander adds 115 script bytes. Combined fragment bytes rise
from 231 to 329. Length-2 runs tie the item count and increase both witness
and script bytes. Length-1 runs double the item count. The two-run policy
script is SHA256
`00c8ca6ef44237329a54df1e49adeb7944393d22a7f1ed7065a207b0849d08f1`.
Its static non-push count is 271, above the 201-opcode bare/P2SH/P2WSH limit.
Evidence is `locally-reproduced`. Deployment is `unclassified`.

A raw multi-value length cannot drive `OP_IF` under BIP342 minimal-if. A
one-item control with length 1 completes; length 2 fails with
`TapscriptMinimalIf` before `OP_1SUB`. The generator therefore counts down
with `OP_GREATERTHAN` against zero. That failed flag encoding is not a second
cost entry.

The shape-wide stack bound `max(2*run_count+5, width+run_count+2)` is pinned
separately from these witness-specific peaks. For eight runs of width 16 the
bound is 26, above the length-2 fixture's 21. No variable run count and no
byte-winning layout is claimed. See [OP-040](../open-problems.md#op-040--byte-competitive-variable-run-length-decoder).

## NR-088: Hint-free bounded division loses combined bytes

The [checked bounded divider](../primitives/scriptnum-bounded-div.md) replaces
a quotient hint with binary threshold subtraction. In matched complete leaves,
divisor 31 / maximum 991 costs 92 script + 4 data-witness bytes versus 49 + 6
for the existing hinted verifier with the same canonical dividend/range checks
and canonical outputs. Combined bytes rise by 41 while the peak falls from 8
to 4 and one mandatory hint/entry item disappears. Divisor 17 / maximum 271
loses 32 combined bytes (79 versus 47); the full 31-bit divisor-31 fixture
loses 474 (538 versus 64). These are scoped results, not universal domination.

The full-range leaf has 229 static non-push operations, though only 145 execute
on the measured input. Legacy/P2WSH's 201-opcode cap counts the static total;
the 532-byte complete leaf also exceeds P2SH's 520-byte element bound. Local
tapscript stack enforcement does not establish complete-spend validity.

All direct rows have one operand and zero auxiliary arithmetic hints. Each
baseline has that operand plus one quotient hint, both at entry; baseline
normalization allows harmless numeric aliases, making the smaller witness
maxima 9 bytes rather than their 6-byte canonical representatives. A payload
used as a surrounding protocol's selector certificate remains a protocol hint
even when arithmetic decoding requires no additional hints. Evidence is
`locally-reproduced`; execution `unclassified`. OP-044 tracks that consumer.

For interval decoding, [plain transition count](single-run-mask.md) accepts
both a single run and a split mask with the same number of changes.

## NR-084: Packed permutation ranks lose combined bytes

Canonical, hint-free factoradic decoding saves data witness items and stack peak,
but loses complete-leaf script plus data-witness bytes to separate Lehmer digits
at widths 4/8/12 (105/317/639 versus 64/144/224). Both explicitly check hostile
encodings, clean up their trusted symbol pool and compare every output. This
`locally-reproduced`, `unclassified` tapscript result uses strict stack checks
and zero hints. See [the measurements](factoradic-permutation.md) and OP-041.

## NR-085: Odd nibble complement reflection has no center

A vector constrained by `v[i]+v[n-1-i]=15` cannot have odd width over integer
nibbles: its middle coordinate would require `2*x=15`. The half-vector
[reflection adapter](../primitives/u4-reflection.md) therefore rejects odd
complement widths at generation time. Odd equal reflection is supported and
retains its center once. This is a domain-specific algebraic obstruction, not
a claim that another involution or alphabet cannot have an odd fixed point.
Local shape-rejection tests reproduce the API boundary; deployment remains
`unclassified`.

## NR-070: Output prefixes do not reduce fixed-hash compression cost

The RIPEMD-160, SHA-1, and SHA-256 byte/u4 prefix adapters execute the complete
underlying compression schedule and only route fewer digest items at the
terminal boundary. For 32-byte inputs, the representative prefix fragments are
240,251 bytes (RIPEMD-160), 205,586 bytes (SHA-1), 512,468 bytes (SHA-256
u32), and 332,970 bytes (SHA-256 u4); the corresponding full fragments are
240,223, 205,558, 512,428, and 332,942 bytes. The measured prefix peaks are
406, 632, 856, and 969 items, respectively, under the local
`research-unlimited` boundary.

The prefixes are useful only as explicit result-shape choices. An 8-byte
prefix has at most a 32-bit generic collision bound and an ideal 64-bit
preimage bound; an 8-nibble prefix has at most a 16-bit generic collision
bound and an ideal 32-bit preimage bound. This is locally reproduced and
differentially checked against the underlying hash references; it is not a
consensus or relay-policy deployment claim.

## NR-082: The u4 byte-unpack table loses bytes and stack at small batches

Matched checked table and scalar fixtures include the same byte validation and
output staging/restoration, with output-drop and terminal-truth harness
excluded from script bytes and static opcode counts. Both use `n` witness data
items encoding 255 as `[0xff, 0x00]`, and zero hints. Strict stack runs compile
both fragments with the same output-drop and truth harness. At 16 inputs the
scalar path is smaller and shallower
(1,066 bytes / 34 items versus 1,168 / 546), although the table has fewer
static non-push opcodes (544 versus 682). At 18 the scalar remains smaller and
shallower (1,200 / 38 versus 1,218 / 550). The table becomes 24 bytes smaller
at 19 inputs (1,243 versus 1,267), but still uses 552 versus 40 items. At its
243-input ceiling it reaches exactly 1,000 combined main/alt-stack items, so
its 6,843-byte script has no room for unrelated state despite being smaller
than the 16,275-byte, 488-item scalar path there. All script-byte figures are
from policy-produced scripts; opcode figures are static non-push counts, not
dynamic counts. Strict
local tapscript execution is `locally-reproduced`; deployment remains
`unclassified`, with no Bitcoin Core validation claim. The reproduced rows
are in the [u4 implementation README](../../src/arithmetic/u4/README.md) and
`primitive_metrics::u4_unpack_metrics_are_current`.

The [raw-byte adapter experiment](raw-scriptnum-byte.md) records a separate
serialization boundary. Hashing a numeric byte directly changes the
message at zero and at values from 128 through 255.

## NR-086: Short BLAKE3 generator variants that did not pay

Porting the stack-modelled short-input generator onto upstream `374d076`
reduced the 32-byte unkeyed fragment from 59,534 to 44,305 bytes. Packed XOR
rows, a searched G-call order and more XOR nibble orders then reached 43,930
bytes at a 499-item peak. Several variants measured on the same boundary did
not pay. A fully packed 295-item table moved the shift table away from the top
and made every steady-state shift adjustment push two data bytes: 44,646
bytes at a 492-item peak, 341 more than its 44,305-byte baseline. Pushing the
initial state instead of folding it, or leaving message low nibbles unbiased,
was longer in all 96 unkeyed length and output configurations (+149 and +146
bytes at 32 bytes). A biased round-6 shift table saved 16 bytes for 16 more
peak items, one-operation XOR-order lookahead saved 2 bytes for about three
times the generation time, and a greedy XOR order saved nothing. The natural
witness layout would save 3 bytes and was not adopted. Byte counts are
`locally-reproduced`; the retained construction is `differentially-validated`
and deployment is `unclassified`. See the
[generator record](blake3-short-generator.md).

## NR-088: Repeated counting helpers cost more for sampled u4 multisets

Deciding whether two u4 vectors have equal multisets by counting each of the
sixteen symbols in each vector via separately compiled `u4_nibbles_count`
helpers gives a naive repeated-helper estimate of 8,512 script bytes at 16 + 16
nibbles, versus 1,158 for the packed form. The helpers destroy their inputs, so
the omitted copies and comparisons add costs. This is not a lower bound on a
shared counting construction, which may reuse checks and avoid repeated cleanup. Packing everything into one word is not available either: a
lane base of `2n + 1` leaves only 20/10/7/6 lanes per four-byte word at
`n = 1/4/8/16`, so 16 symbols need 1/2/3/3 words and 6 words at `n = 489`.
Byte figures are `locally-reproduced`; the baseline figure is an estimate, and
deployment is `unclassified`. See the [primitive](../primitives/u4-multiset-equal.md).

## NR-089: Inversion count is dominated as a sortedness test

Testing `inversions == 0` instead of calling the nondecreasing predicate costs
822 versus 263 script bytes at 16 nibbles, 3,709 versus 588 at 32, and 15,629
versus 1,244 at 64, because it compares all `n(n-1)/2` pairs while sortedness
needs only the `n-1` adjacent ones. Every figure is a policy-compiled fragment
under strict local `unclassified` tapscript rules, `locally-reproduced`. The
count is justified only when its magnitude is consumed. Sums of lane-packed
histograms were not attempted: extracting a lane would need division or
remainder, and no such opcode is available, which is reasoning rather than
measurement. See the [primitive](../primitives/u4-inversions.md).

## NR-090: The arithmetic hex fold is dominated at digest length

For hexadecimal text the table-free fold loses to a resident 55-entry table
beyond a short crossover: 1,470 versus 1,299 bytes at 64 lowercase characters
(12%), 2,174 versus 1,299 for either-case input (40%), with the table first strictly smaller at 22
lowercase, 43 uppercase and 6 either-case characters. The fold keeps its niche
only when the extra 55 live stack items are unaffordable. Branchy classification
cost 23 to 34 bytes per character, which is why folding case ranges together
was not enough. All figures are policy-compiled fragments under strict local
`unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-ascii-hex.md).

## NR-091: One-item-per-bracket balance scanning is dominated

Scanning a bracket string with one stack item per bracket costs 2,059 script
bytes, 193 witness bytes and a 133-item peak at 128 brackets, versus 895, 65 and
69 for the nibble-packed summary check, and 4,107 versus 1,727 bytes at 256.
It is smaller only at four brackets (75 versus 89 bytes), because the packed
form pays a fixed 63-byte table cost. All figures are policy-compiled fragments
under strict local `unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-balanced.md).

## NR-092: XOR-then-popcount Hamming composition is dominated by a fused table

Composing the shared 256-entry XOR table with a 16-entry popcount table costs
443, 962 and 2,698 script bytes at 1, 16 and 64 nibbles, against 415, 874 and
2,410 for one fused `popcount(a ^ b)` table, and needs 16 more resident items
(306 versus 290 peak at 16 nibbles). The composition never wins in the measured
range because the second lookup costs about four bytes per pair that the fused
table avoids. Byte figures are policy-compiled fragments under strict local
`unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-distance.md).

## NR-093: Hint-free ScriptNum nibble expansion is dominated by hint-checked expansion

Lacking division, a compare-and-subtract ladder expands a ScriptNum at about 57
script bytes per nibble (230 bytes at four nibbles, 501 at eight), while
verifying witness nibbles against the Horner sum costs about 17 per nibble (59 and
127). Counting witness bytes, the ladder totals 235 versus 72 bytes at four
nibbles, so it never wins on bytes in the measured range; its only advantage is
zero hint items and a one-item witness. Byte counts are policy-compiled
fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`. See the
[primitive](../primitives/u4-scriptnum-nibbles.md).

## NR-094: Naive repeated counts cost more for strict majority

A naive sum of sixteen destructive `u4_nibbles_count` helpers costs
4,256 script bytes at 16 nibbles (before
vector copies and comparisons), against 486 bytes for a Boyer-Moore vote plus
verification count, a factor of 8.8 that grows with length (18,448 versus 2,046
at 64). The counting figure repeats validation and cleanup, is not a built comparator,
and is not a lower bound on shared counting constructions; the
Boyer-Moore figure is a policy-compiled fragment under strict local
`unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-majority.md).

## NR-095: Per-step modular normalization is dominated beyond three nibbles

Normalizing the residue after every addition costs about 19 script bytes per
nibble for modulo 15 and about 21 for the existing modulo-17 fold, against
about 13 and 14 when the sum stays exact and one ladder reduces it at the end:
1,214 versus 833 and 1,342 versus 894 at 64 nibbles, and 20,926 versus
13,066 at 997 for modulo 17. The running form wins only below four nibbles
(mod 17 at one nibble: 10 versus 31 bytes). Figures are policy-compiled
fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`. See the [primitive](../primitives/u4-mod15.md).

## NR-096: A cheaper Luhn fold does not replace Damm

The table-free Luhn check is 46% smaller than the Damm fold at 32 digits (411
versus 766 script bytes) and needs a quarter of its stack (35 versus 136), but a
Rust-model comparison over all 1,000 three-digit messages finds that it misses
60 of 2,700 changed adjacent transpositions, every one a `0`/`9` swap, which Damm always
detects. Both detect all 36,000 single-digit substitutions. Luhn is therefore a
cost-saving option only where that blind spot is acceptable. Byte counts are
policy-compiled fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`; the detection counts come from models, not Script. See the
[primitive](../primitives/u4-luhn.md).

## NR-097: The table-driven modulo-16 sum is dominated

The existing schedule keeps 31 table entries live and looks up the reduced sum
after every nibble. A delayed-reduction ladder beats it at every measured length:
10 versus 65 script bytes at one nibble, 429 versus 592 at 32, 1,603 versus 2,224
at 128, and 11,680 versus 16,453 at 965, with a combined peak 31 items lower
(35 versus 66 at 32) and a larger batch limit (997 versus 965). The table
schedule has no measured advantage in script bytes or stack. Figures are
policy-compiled fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`. See the [primitive](../primitives/u4-sum-ladder.md).

## NR-098: Hint-free decimal expansion costs more script-plus-witness bytes

Binding a ScriptNum amount to its nine decimal digits costs 582 script bytes with
a compare-and-subtract ladder and 153 with Horner-checked digit hints (about 65
versus 17 bytes per digit). In a complete leaf with the Damm fold the hint-free
form totals 914 script-plus-witness bytes against 503 hint-checked, 1.82 times
more. The hint-free form saves nine hint items and witness bytes, and the isolated
fragment peaks one item lower, so this comparison does not establish dominance
on those resources. Byte counts are policy-compiled leaves
under strict local `unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-scriptnum-decimal.md).

## NR-099: Repeated fixed-symbol helpers cost more for the sampled compositions

Verifying that a vector has an exact public composition by running a fixed-symbol
count for each of the 16 symbols costs 4,256 script bytes at 16 nibbles
and 8,976 at 32 as a naive repeated-helper estimate (excluding the vector copies
and sixteen comparisons), against
649 and 1,172 bytes for packed count lanes: 6.6 and 7.7 times larger. The pairwise
comparator is not dominated by the lane check at 16 nibbles: it is 27% larger but
needs 18 fewer combined stack items (19 versus 37). Lane figures are
policy-compiled fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`; the repeated-helper figure is an estimate and not a lower bound on shared
counting constructions. See the
[primitive](../primitives/u4-composition.md).

## NR-100: Lamport digit widths and unmatched Winternitz outputs

The radix-four Lamport fixture costs 9,580 script-plus-witness bytes at 160 bits;
one-bit digits cost 12,242 and four-bit digits 15,118. The existing 2,334- and
2,400-byte Winternitz `and_clear` totals leave no authenticated output, while
Lamport returns 80 digits. These boundaries do not establish a like-for-like
ranking for consumers requiring authenticated data. Matching output and terminal
contracts remains open. Measurements are locally reproduced and unclassified.
See the [primitive](../primitives/lamport-digits.md).

## NR-101: Pairwise rank selection grows quadratically

Selecting the k-th smallest nibble without a hint by ranking every element against
every other costs 286, 956, 3,512 and 14,223 script bytes at 4, 8, 16 and 32
nibbles, growing quadratically, against 88, 162, 312 and 656 for verifying a
claimed value with two linear passes. The pinned sorting reference reports a zero-hint
min/max selection network at 3,044 script bytes plus 63 witness bytes for 32
inputs (reported there, not reproduced here). That fragment returns all sorted
items; the cost of selecting one and cleaning up is unmeasured, so these output
boundaries do not establish like-for-like dominance. The claim check cannot
select: it only accepts a correct claim. Figures are policy-compiled fragments
under strict local `unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-order-statistic.md).

## NR-102: The arithmetic hex encoder is dominated beyond a few nibbles

The branching arithmetic encoder costs about 18 script bytes per nibble, against
about 10 per nibble plus a 40-byte fixed cost for the 16-entry table form: 70
versus 80 bytes at four nibbles but 142 versus 120 at eight, 574 versus 360 at 32
and 1,150 versus 680 at 64 (41% smaller). The arithmetic form keeps its niche only
for the shortest strings or where the 16 extra live stack items are unaffordable
(peak 67 versus 83 at 64 nibbles). Byte counts are policy-compiled fragments under
strict local `unclassified` tapscript rules, `locally-reproduced`. See the
[primitive](../primitives/u4-ascii-hex-encode.md).

## NR-103: Explicit selector checks are dominated in tapscript

Adding a numeric `0..=1` range check and a reserialization check to every
subset-sum selector raises the verifier from 7 to 17 script bytes per weight
(224 to 544 bytes at 32 weights, 896 to 2,176 at 128) and the peak from 33 to
36, while tapscript MINIMALIF already aborts every selector other than the empty
item and `[1]`. The explicit form is therefore only for contexts without consensus
MINIMALIF (legacy and segwit v0), which the local tapscript executor cannot
exercise. Byte counts are policy-compiled fragments under strict local
`unclassified` tapscript rules, `locally-reproduced`; the BIP 342 rule itself is
not re-verified against Bitcoin Core here. See the
[primitive](../primitives/subset-sum.md).

## NR-104: The per-nibble comparator costs more locking-script bytes

The existing `lexicographic_le` costs 3,532 script bytes at 64 nibbles and 7,500 at
128, while packing each vector into seven-nibble words and comparing the words
costs 2,171 and 4,486: 39% and 40% smaller at a peak four items higher
(`2n + 7` versus `2n + 3`) and with maximum width 496 rather than 498. The older form remains useful where stack capacity is binding. Packed words are smaller at every measured width from
one nibble (29 versus 44 bytes) and also use fewer static non-push opcodes (1,650
versus 2,178 at 64). Figures are policy-compiled fragments with checking-leaf peaks under the explicit local consensus numeric
profile and stack enforcement, `unclassified` tapscript, `locally-reproduced`, and the two forms agree on 120
deterministic vector pairs. See the [primitive](../primitives/u4-compare-packed.md).

## NR-105: The 16-scan presence projection is dominated when hints are allowed

Scanning the vector once per symbol costs 95 script bytes per nibble at 16 nibbles
(1,526 bytes) and grows to 6,733 at 64 and 13,709 at 128, against 509, 1,029 and 1,765
for verifying prover-supplied flags with `n + 16` lookups. Counting 32 extra hint
items (95 to 312 witness bytes) the hinted form totals 604 versus 1,558 bytes at 16
nibbles and 1,217 versus 6,858 at 64. The zero-hint form keeps its niche for
fewer than about five nibbles, where the hinted total is higher (431 versus 421
at four), and where 32 hint items or a peak of `n + 36` are unaffordable. Figures
are policy-compiled fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`. See the [primitive](../primitives/u4-presence-hinted.md).

## NR-106: The u32 bit-ladder decoder is dominated when byte hints are allowed

Expanding a compressed u32 with the 31-step compare-and-subtract ladder costs 431
script bytes (323 static non-push opcodes), while checking four prover-supplied
bytes against their 76-byte recompression costs 135 bytes (107 opcodes), 69% less,
and 153 versus 437 bytes including witness, for four hint items and five more
combined stack items. The ladder keeps its role where the prover does not hold the
bytes or hints are forbidden. Figures are policy-compiled fragments under strict
local `unclassified` tapscript rules, `locally-reproduced`, and the two forms agree
on seven words including `0x80000000`. See the
[primitive](../primitives/u32-uncompress-hinted.md).

## NR-107: Table-driven XOR versus hinted packed lanes

For the 32-item fixture, the table-driven XOR fragment costs 1,122 script bytes,
63 witness bytes and a 289-item peak; hinted packed lanes cost 617 script bytes,
72 witness bytes and a 59-item peak with five hints. The table remains relevant
when hints are unavailable or beyond the conservative 212-item implementation
cap. The packed arithmetic bound fits at 213 and first exceeds the four-byte
range at 214. Non-32 script sizes are pinned separately, but their prior witness
and peak figures are not established by the recorded fixtures. Results are
`locally-reproduced`, `unclassified` local execution. See the
[primitive](../primitives/u4-xor-hinted.md).

## NR-108: Sixteen counting passes are dominated for a full histogram

Obtaining all 16 symbol counts with the fixed-symbol count primitive costs at least 4,256
script bytes at 16 nibbles, 18,448 at 64 and 37,424 at 128 (sixteen passes, excluding the
vector copies they need), against 956, 3,158 and 5,988 bytes for verifying
prover-supplied counts with packed lane words: 78%, 83% and 84% smaller, for 16 hint
items. The counting route keeps its role when only one symbol is needed or hints are
forbidden. The baseline is an estimate, not a built comparator; the hinted figures are
policy-compiled fragments under strict local `unclassified` tapscript rules,
`locally-reproduced`. See the [primitive](../primitives/u4-histogram.md).
