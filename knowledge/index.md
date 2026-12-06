# Bitcoin Script primitive atlas

This directory is the knowledge layer of Bitcoin Lab. It maps the known design
space, normalizes evidence and costs, and connects protocol requirements to
reproducible constructions. The local Rust library is one source of evidence;
it is not the boundary of the atlas.

The catalog is explicitly time-scoped. Its current review date is
**2026-09-16**. A record's `as_of` field says when its claims were last checked.
Missing records are unknown coverage, not proof of nonexistence.

## How to answer a research question

1. Identify the primitive class in the [taxonomy](taxonomy.md).
2. Read the applicable [comparison](comparisons/index.md).
3. Filter the [machine-readable catalog](catalog.json) by objective and
   execution class.
4. Check the record's evidence level and follow its source and test links.
5. Check [negative results](negative-results/index.md) and
   [open problems](open-problems.md) before starting new work.
6. For a complete construction, follow the dependency graph in
   [protocol maps](protocols/index.md).

Useful commands:

```sh
python3 tools/kb.py list
python3 tools/kb.py search lookup
python3 tools/kb.py show hash/sha256-u4
python3 tools/kb.py best hash/sha256 script_bytes
python3 tools/kb.py validate
```

## Knowledge map

- [Schema and required fields](schema.md)
- [Terminology and taxonomy](taxonomy.md)
- [Normalized cost model](cost-model.md)
- [Evidence and confidence](evidence.md)
- [Pinned Bitcoin Core validation](core-validation.md)
- [Taproot signature differential experiment](tapscript-signature-validation.md)
- [Complete-witness signature-budget experiment](tapscript-budget-validation.md)
- [Five-byte CSV differential experiment](tapscript-csv-validation.md)
- [Absolute transaction-finality differential experiment](tapscript-finality-validation.md)
- [Binohash legacy Core comparison](primitives/binohash-legacy-core.md)
- [Binohash exact DER-size nonce probe](primitives/binohash-der-size-grind.md)
- [Reduced four-mode Binohash pinning fixture](../research/binohash-four-mode-pinning/README.md)
- [Binohash 2-of-3 subset Core comparison](primitives/binohash-subset-toy.md)
- [Binohash signed six-mode field matrix](primitives/binohash-signed-sighash-matrix.md)
- [Binohash reduced two-round subset composition](primitives/binohash-two-round-subsets.md)
- [Binohash Appendix B single-round resource profile](primitives/binohash-appendix-b-resources.md)
- [Binohash reduced two-round selector export](primitives/binohash-two-round-digest.md)
- [Binohash corrected two-round resource boundary](primitives/binohash-two-round-resources.md)
- [Compact Binohash Appendix B routing](primitives/binohash-appendix-b-compact-routing.md)
- [Binohash real nine-byte Appendix B pool](primitives/binohash-appendix-b-compact-pool.md)
- [Binohash pinning and two-round composition](primitives/binohash-pinning-two-round-composition.md)
- [Nine-byte Binohash SIGHASH_SINGLE anchor](primitives/binohash-single-anchor.md)
- [Binohash SIGHASH_SINGLE pinning-skip regression](primitives/binohash-single-bug-pinning-skip.md)
- [Binohash CODESEPARATOR and FindAndDelete comparison](primitives/binohash-codesep-core.md)
- [Checked PRINCEv2 complete-leaf experiment](prince-core-validation.md)
- [Primitive entries](primitives/index.md)
- [Reusable implementation techniques](techniques/index.md)
- [Cross-construction comparisons](comparisons/index.md)
- [Protocol dependency maps](protocols/index.md)
- [Primary-source registry](references/index.md)
- [Negative and dominated results](negative-results/index.md)
- [Open research problems](open-problems.md)
- [Research contribution workflow](research-workflow.md)

## Coverage snapshot

The stack-support layer includes [stable selection of opaque payloads](primitives/stable-selection.md)
under native tapscript binary flags and
[sparse indexed selection](primitives/indexed-selection.md), with matched
routing comparisons and explicit caller-state frontiers.

The initial catalog covers all primitive families documented or actively
implemented in this repository: ScriptNum, u4/u32/u31/bigint/RNS (including checked
factoradic/Lehmer decoding), native
secp256k1 and other prime-field arithmetic, integer commitments, SHA-1,
SHA-256, RIPEMD-160, BLAKE3, SHAKE256,
AES-128, PRINCEv2, Lamport/HORS/Winternitz one-time constructions, and BN254
field/group/pairing operations, Ed25519 field and scalar experiments, and a
custom BLAKE3-128 Montgomery-slope signature-verifier candidate.

Most local execution evidence comes from `bitcoin-scriptexec`, frequently in a
tapscript context and sometimes without the consensus stack limit. Therefore
the initial catalog is stronger as a map of constructions and relative local
measurements than as a deployability database. Closing that gap is tracked in
[open problems](open-problems.md).

The [numeric decimal Damm fold](primitives/u4-damm.md) adds a fixed-state
checksum comparison: resident tables, row tables and balanced dispatch are
measured on matched numeric inputs with zero hints. Its strict local tests,
including preloaded independent folds, remain `locally-reproduced` and
`unclassified`; they do not extend deployment evidence for other primitives.

The [integer floor-root schedule](primitives/scriptnum-isqrt.md) adds a
zero-hint nonlinear ScriptNum operation and a matched threshold-dispatch
comparison. Its finite arithmetic argument and all-entry composition are local
results; every configuration remains locally-reproduced/unclassified.

The [CRC-8 nibble feedback experiment](primitives/crc8-smbus.md) adds a checked
noncryptographic checksum frontier: zero hints, exact all-entry limits, matched
serial/canonical families, and immutable local artifacts; deployment remains
unclassified.
