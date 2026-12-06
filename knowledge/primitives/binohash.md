# Binohash transaction digest

Binohash is a reported 2026 construction that combines the legacy
`FindAndDelete`/`OP_CHECKMULTISIG` behavior with signature grinding to create a
transaction-dependent digest that Bitcoin Script can extract and authenticate.

- **Position:** external state-of-the-art transaction introspection construction
  that requires no consensus change, according to its primary source.
- **Evidence:** the full protocol remains `reported`; the
  [deterministic legacy core](binohash-legacy-core.md) is locally reproduced,
  and a reduced two-choice funded P2SH configuration is differentially
  validated against pinned Core v30.3 under consensus but rejected by default
  relay policy. A [2-of-3 toy subset](binohash-subset-toy.md) additionally
  validates dynamic selection, a size filter, and downstream index consumption.
  A separate [raw sighash-byte census](binohash-sighash-flags.md) validates 256
  signed P2SH spends under pinned Core consensus; only the six canonical byte
  values pass default relay policy.
  A [CODESEPARATOR fixture](binohash-codesep-core.md) differentially validates
  selected signature pushes on both sides of the operative legacy boundary.
  A [fixed-digest nonce-size probe](binohash-der-size-grind.md) validates a
  70-byte ECDSA signature and two controls in a funded, default-policy-accepted
  P2SH spend.
  A [reduced four-mode pinning fixture](../../research/binohash-four-mode-pinning/README.md)
  validates one funded bare-script spend and six field-mutation controls, using
  low-work exact signature-size predicates.
  A [reduced two-round fixture](binohash-two-round-subsets.md) executes two
  separate one-of-two signature pools in one funded P2SH spend under Core
  consensus, without exporting authenticated indices.
  A [separate reduced export fixture](binohash-two-round-digest.md) preserves
  the same two raw selector items through both signature checks and consumes
  their canonical ordered value in a committed downstream predicate.

  A [corrected two-round resource profile](binohash-two-round-resources.md)
  finds that raw Appendix B.1 concatenation is non-composable and its
  `n=120,t=8` whole bytecode already exceeds the 201-opcode legacy limit;
  the stack-cleared variant also exceeds it. This is a static negative result
  for that layout, not a signed protocol verdict or general impossibility proof.

  An [Appendix B compact-routing profile](binohash-appendix-b-compact-routing.md)
  saves 23 static non-push opcodes at `n=120,t=8` against the corrected
  single-round baseline; a small size-adjusted distinct-key instance passes
  Core consensus, but the large profile is local and two-round feasibility
  remains open.

  A [real compact-pool fixture](binohash-appendix-b-compact-pool.md) executes
  one corrected 8-of-120 bare-legacy round with 120 distinct nine-byte ECDSA
  signatures and recovered keys under Core consensus, using a test-only
  71-byte puzzle-size check.
- **Reported profile:** the paper proposes a two-round nonce extraction design
  with tunable work/collision parameters and a Lamport-signable output.
- **Execution context:** relies on legacy signature semantics, not the local
  tapscript-only executor defaults.
- **Research need:** reproduce security-scale transaction pinning, the full two-round grind,
  and cryptographically authenticated Script extraction,
  catalog its complete costs and mutation boundaries, and model grinding
  economics. The reduced Core fixtures do not establish these properties.

The [8-of-n parameter frontier](../../research/binohash-parameters/README.md)
computes the exact subset counts for the paper's `n=120,t=8` example and
evaluates its byte/opcode formulas as **estimates**. It is host-side arithmetic,
not a measured full script, grind, or deployment result.

See source `binohash-paper`, the [transaction-introspection discussion](https://delvingbitcoin.org/t/binohash-transaction-introspection-without-softforks/2288),
and open problem `OP-011`.
