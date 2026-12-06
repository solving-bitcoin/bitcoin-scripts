# Transaction introspection with Binohash

Binohash is an external reported construction whose primary source uses legacy
signature behavior and proof-of-work grinding to expose a collision-resistant
transaction digest to Script without a consensus change.

```text
Transaction mutations and legacy sighash
├── FindAndDelete / OP_CHECKMULTISIG behavior
├── subset and nonce grinding
├── two-round digest extraction
├── Script-readable digest
└── Lamport authentication into a later verification protocol
```

The repository has a [legacy core reproduction](../primitives/binohash-legacy-core.md)
for opcode-boundary deletion, subset-dependent legacy sighashes, and the
`SIGHASH_SINGLE` bug constant. A reduced two-choice fixture now validates two
complete funded P2SH spends against pinned Bitcoin Core v30.3. Both selected
spends satisfy consensus but fail default relay policy; flipping selection
without re-signing fails consensus. This is not the two-round grinding
protocol, ECDSA nonce search, or Script-readable digest. A separate
[CODESEPARATOR fixture](../primitives/binohash-codesep-core.md) validates the
operative suffix, a dead-branch separator, separator stripping during legacy
sighash serialization, and selected signature pushes on both sides of the
boundary. Its eight wrong-view spends fail Core consensus while two correctly
signed spends enter blocks. Do not model Binohash
with the default tapscript executor: its legacy signature context and
transaction template are essential semantics. Full reproduction still needs
grinding parameters, mutation constraints, Script extraction, and full costs.
The [reduced four-mode pinning fixture](../../research/binohash-four-mode-pinning/README.md)
adds one funded bare-script transaction with four sequential signature-size
checks and confirms their field-dependency order under Core consensus. Its
71-byte predicates cost only a few deterministic trials and provide no
security-scale pinning bound. Default relay policy rejects the bare input.
If a consumer uses the HORS-like helper to authenticate extracted indices,
its upper-clamped openings do not bind the raw index sequence; see
[NR-110](../negative-results/index.md#nr-110-clamped-hors-openings-do-not-bind-raw-binohash-indices).
The separate exact-index HORS fragment locally checks canonical, in-range,
strictly increasing openings but has not been connected to the funded
Binohash toy or validated in a Core spend.
An additional [local 2-of-3 consumer](../primitives/binohash-hors-subset-local.md)
now routes one exact-HORS-checked index pair into `OP_ROLL` selection. It uses
numeric pool tags, so the funded legacy ECDSA connection remains open.
See `introspection/binohash` and `OP-011`.

The [exact DER-size nonce probe](../primitives/binohash-der-size-grind.md)
isolates the paper's signature-length mechanism with one fixed legacy digest.
It records 188 deterministic attempts for a 70-byte signature and validates
the resulting P2SH spend under Core consensus and default policy. The probe
does not include subset selection, multiple pinning checks, or a second round.

A separate [2-of-3 toy subset](../primitives/binohash-subset-toy.md) now
exercises the paper's dynamic `OP_ROLL` selection, a small signature-size
condition, and a downstream Script predicate selected by the surviving
indices. Pinned Core accepts two disjoint funded P2SH spends selecting
`[0,1]` and `[0,2]` and rejects malformed selectors and mismatched preimages
for each. The preimages are public, and the
fixture has no transaction pinning, two-round grind, or meaningful security
parameter. Default policy still rejects both consensus-valid spends.

The [signed six-mode matrix](../primitives/binohash-signed-sighash-matrix.md)
checks the host field-commitment predictions with funded ordinary P2SH
signatures and pinned Core verdicts. It omits embedded-signature deletion,
grinding, and pinning, so it is a boundary check rather than a protocol proof.

The [reduced two-round fixture](../primitives/binohash-two-round-subsets.md)
executes two independent one-of-two signature-pool selections and puzzle
checks in one funded legacy spend. Core accepts the valid combination and
rejects selector flips. The selectors are consumed, so this does not yet
expose an authenticated Script-readable digest or reproduce security-scale
two-round grinding. Default policy rejects the valid spend.

A separate [Appendix B.1 resource profile](../primitives/binohash-appendix-b-resources.md)
measures one policy-compiled single-round locking script at four pool sizes.
It corrects the printed listing's pre-loop multisig dummy, which shifts the
first selector onto a hash, by inserting the dummy below the selected
signatures after the loop. Round `i` also offsets the signature roll by the
`i` already selected signatures; otherwise authenticated commitments can
name a different signature subset. The selected public keys are reversed before
the puzzle key is pushed so their CHECKMULTISIG order matches the selected
signatures while retaining Appendix B.2's reverse caller pushes. At
`n=120,t=8` the corrected fragment is 4,017 bytes
with 131 static non-push opcodes and a conditional 140-opcode Core count if its
nine-key `OP_CHECKMULTISIG` executes.
Appendix B.2 requires 25 legacy caller items at `t=8`, including 16
auxiliary pubkey/preimage hints. The strict diagnostic supplies all 25 and
measures a 268-item combined peak with distinct matching openings, but replaces
the disabled tapscript `OP_CHECKMULTISIG` with clean-stack drops. The diagnostic
is a separate policy-compiled instantiation with equal byte/opcode counts to
the static placeholder script but different literal hash bytes. Nonzero-selector
regressions check the pre-multisig signature subset. Its signatures remain
placeholders. Numeric selectors are checked against the shrinking pool,
but Script-number encoding remains a separate obligation. After multisig,
`2(n-t)` unselected pool items remain under the Boolean and require cleanup
in a `CLEANSTACK` composition. A separate [pinned Core fixture](../../tests/data/binohash-appendix-b-legacy-order-v30.3.json)
uses real signatures and distinct keys in a funded `n=3,t=2` P2SH spend;
Core accepts selected A,C and rejects a swapped-key control. Its test-only
72-byte puzzle-size check does not validate the profiled 55-byte puzzle or
the larger configurations. Default policy rejects the accepted spend under
`CONST_SCRIPTCODE`. These are not two-round protocol costs or a verdict for
the complete construction.

A separate [selector-export fixture](../primitives/binohash-two-round-digest.md)
preserves the two original raw selectors through both signed rounds and
consumes their canonical ordered value in a committed downstream predicate.
Core accepts one funded `[0,1]` pair and rejects wrong claims and raw-encoding
aliases. The public toy pair is not HORS/Lamport-authenticated, pinned, or
security-scale ground; default policy still rejects `CONST_SCRIPTCODE`.

The [corrected two-round resource profile](../primitives/binohash-two-round-resources.md)
composes the Appendix B.1 layout with syntactic Stage 1 checks. Raw
concatenation leaves each round's unselected pools on the stack, so round 2
cannot reach its caller inputs. Clearing the pools produces 8,462
policy-compiled bytes and 502 static non-push opcodes at `n=120,t=8`; the raw
variant already has 276 static opcodes. Both exceed the legacy consensus
limit of 201. The strict stack-only diagnostic substitutes signature checks;
no signed two-round spend or security conclusion follows. A different
inter-round algorithm is required before the full protocol can be classified
as executable.

The [compact routing variant](../primitives/binohash-appendix-b-compact-routing.md)
retains Appendix B.2's caller push order while adjusting the printed
pre-loop dummy offsets and pulling selected keys nearest first. At
`n=120,t=8`, its isolated one-round cost is 3,989 bytes, 108 static non-push
opcodes, and a conditional 117-opcode legacy Core charge. Its strict
tapscript diagnostic peaks at 269 combined items with all 25 caller items
and 16 auxiliary hints present. A distinct-key size-adjusted `n=3,t=2`
legacy Core fixture passes; no large-round or two-round consensus claim
follows.

The [real compact-pool fixture](../primitives/binohash-appendix-b-compact-pool.md)
then replaces the placeholders with 120 distinct nine-byte ECDSA signatures
and recovered keys. Two separately signed subsets of a funded bare-legacy
`n=120,t=8` round pass pinned Core consensus in alternative blocks; swapped-key,
wrong-opening, and unchanged-puzzle alternate-subset controls fail. Its 71-byte puzzle
size is test-only, and default policy rejects the bare input. This validates
one full-size round's compact pool, not the 55-byte puzzle, pinning, or a
second round.

The [combined fixture](../primitives/binohash-pinning-two-round-composition.md)
closes the mechanical gap between that result and the earlier four-mode
fixture: one funded bare-legacy input consumes four ordered pinning signatures
and then executes both subset rounds. Its ten caller items coexist at script
entry with zero auxiliary hints. The combined 613-byte program cannot be a
P2SH redeemScript under the 520-byte element limit, and default policy rejects
both the canonical and nonminimal-selector bare inputs even though Core mines
each in separate blocks. This advances composition evidence only; the
security-scale grind and authenticated Script-readable digest remain open.

The [raw sighash-byte census](../primitives/binohash-sighash-flags.md)
confirms that 256 byte values can be signed under legacy consensus while
default relay policy accepts only six canonical values. This is an input to
grinding-space analysis, not a measurement of independent nonce entropy or a
full transaction-introspection protocol.

The [pinning-skip regression](../primitives/binohash-single-bug-pinning-skip.md)
shows that nine individual/combined field mutations retain the same embedded
signature while the selected output is absent; two Core controls reject after
that boundary is crossed. It therefore supplies an adversarial check for any
pinning argument that relies on this signature to bind transaction fields.

The [nine-byte SIGHASH_SINGLE anchor](../primitives/binohash-single-anchor.md)
confirms under pinned Core that a hardcoded legacy signature can use the
out-of-range constant digest. Adding an output or moving it to an earlier
input invalidates the same signature. This is an anchor primitive, not proof
that transaction fields are pinned or that a nonce is authenticated.

The [host-only 10-choose-5 probe](../../research/binohash-ten-choose-five/README.md)
finds distinct digests for all 252 ascending subsets of one fixed template.
Reordering a selected set or repeating an index can alias another selection,
so this does not replace Script-side checks for count, range, uniqueness,
order, and canonical encoding. Its DER-shaped deletion targets are not
Core-validated signatures.
