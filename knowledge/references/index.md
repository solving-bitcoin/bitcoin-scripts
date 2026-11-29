# Primary-source registry

The machine-readable registry is [`sources.json`](sources.json). Catalog records
refer to source IDs rather than embedding mutable URLs repeatedly.

Source classes include:

- Bitcoin consensus and script-version specifications;
- Bitcoin Core and execution tooling;
- local upstream implementation repositories and pinned dependency revisions;
- cryptographic standards and original papers;
- protocol papers and active upstream implementations.

A rolling branch is discovery evidence, not immutable reproduction provenance.
Before promoting a reported result, record the exact commit or document version
used by the reproduction.

The execution-resource audit uses `bitcoin-core-v30-resource-limits`, pinned
to v30.0 commit `d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3`.
`ExecuteWitnessScript` and `EvalScript` were inspected for entry and per-step
stack limits, including `OP_SUCCESSx` precedence. The associated local tests
reproduce wrapper corrections; they do not execute Bitcoin Core.

The separate `bitcoin-core-v30.3-regtest` source pins the executable oracle to
`49faec4f87f5cd19c88db01a82e5c68b087c8227` (v30.3). The
[Core differential experiment](../core-validation.md) records verified official
archive and binary SHA256 hashes, block acceptance and policy results for 24
complete Taproot spends. Its evidence is `differentially-validated` within that
fixture scope.

The `bitcoin-core-v30.3-findanddelete` source pins the legacy
`FindAndDelete` implementation and `OP_CHECKMULTISIG` call site at the same
v30.3 commit. It establishes that deletion comparisons occur at parsed opcode
boundaries against canonical serialized signature pushes, and that multisig
applies the operation to every supplied signature
([call site](https://github.com/bitcoin/bitcoin/blob/49faec4f87f5cd19c88db01a82e5c68b087c8227/src/script/interpreter.cpp#L1137-L1149)).
The focused local tests inspect host-helper parity, including parser
termination on truncated push payloads and incomplete length headers; they do
not execute Core or classify malformed Script as consensus-valid.

The `bitcoin-core-v30.3-legacy-sighash` source pins the same revision's
`src/script/interpreter.cpp` for the legacy CODESEPARATOR boundary,
FindAndDelete, and scriptCode serialization paths inspected by the funded
Binohash boundary fixture. The executable result remains attributed separately
to `bitcoin-core-v30.3-regtest`.

The resource-profile experiment uses `bitcoin-scriptexec-repaired-20260910` at
`4b7269a415f21be3fccee9730547f1426eb80326`, an immutable fork integration of
upstream PRs #18, #19 and #20. The Cargo patch applies to both the lab and its
stack-tracking dependency. The existing `bitcoin-scriptexec-locked` source
remains at `ba96bc2` for historical measurements, including skipped field
experiments; adoption does not rewrite that attribution. The
[support guide](../../src/support/README.md) records the new profiles, supported
scope, regression tests and acceptance criterion for returning upstream.

The signature experiment uses `bitcoin-scriptexec-signatures-20260910` at
`702544c9a045ac4fc14846da6da6559e2b7cd9d1`. It retains those resource repairs,
adopts Sander Bosma's CODESEPARATOR fix (`4c9bf94`) with additional regression
tests (`474a6b6`), and adds unknown-key empty-signature handling (`f4e05a4`),
invalid-key/multisig errors (`2efd48f`) and SIGHASH_SINGLE error ordering
(`47e0806`). The [funded signature comparison](../tapscript-signature-validation.md)
preserves a `4b7269a4` baseline separately from the repaired integration.
Older catalog configurations and report artifacts retain their recorded pins.

The budget experiment uses `bitcoin-scriptexec-witness-budget-20260920` at
`f678467784475b1072557de70166514e52753f66`. It retains the signature integration
and adds the standalone complete-witness constructor repair `9b1eddeb`
([upstream PR #23](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/23)).
The [budget experiment](../tapscript-budget-validation.md) compares this explicit
API with Core and with the preserved legacy data-only constructor on the same
revision. It does not relabel historical evidence.

The current interpreter uses `bitcoin-scriptexec-csv-20260920` at
`a09e87af444034698697f0a2267e755cf72f9aed`. It retains the budget integration and adds the CSV
mask-before-narrowing repair `6bb5e342` ([upstream PR #24](https://github.com/BitVM/rust-bitcoin-scriptexec/pull/24)).
The [funded CSV comparison](../tapscript-csv-validation.md) ties the repair to
BIP112 and pinned Core v30.3. Older budget, signature and PRINCE reports remain
at their original interpreter revisions.

The [checked PRINCE experiment](../prince-core-validation.md) records
`bitcoin-core-v30.3-regtest` and the historical
`bitcoin-scriptexec-signatures-20260910` pin (`702544c9`), together with
`bitcoin-script-locked` and the independent
`princev2-reference` C vectors at `0c6172dc`. Its three exact valid complete
spends are `policy-validated`. New Rust generator metadata comes from
`support::provenance`, using the lockfile embedded in the binary; the source
registry continues to describe immutable historical evidence.


The Fast Winternitz hash-choice comparison inspects Bitcoin Core **v29.0**
native SHA256/HASH160/HASH256 semantics (`bitcoin-core-v29-hashes`). Its local
compiled measurements use `bitcoin-script-locked` at
`124b561ed75ac3ec4c6ad99207d8dcdd3bc67180`, including SHA256-pair fusion.
That Core source inspection is not a Core execution or policy reproduction.

The separate `bitcoin-script-unchanged-run-candidate` source records optimizer
commit `eb91d10de3e3adfbcc37c708924306dc9a7e58cd`, submitted upstream as PR #15.
The [compiler experiment](../negative-results/compiler-validation-runtime.md)
compares it against the retained `124b561e` dependency pin. This candidate is
not the compiler used for the catalog's published primitive measurements.

The default Preimage16 discussion uses `nist-hash-security-strengths` for the
distinction between collision, preimage, and second-preimage resistance. The
128-bit initial-secret exhaustive-search ceiling is a local inference from
the 16-byte secret space, before multi-target effects; the NIST table is not
a security proof for the custom Winternitz construction.

The 20-byte constant-sum Winternitz construction cites
`constant-sum-wots-2023` for the established encoding approach. Its mixed
radix selection, Bitcoin Script byte measurements, and whole-vector argument
for omitting individual upper bounds are local results. The paper is not a
security proof for this unkeyed native-hash implementation. The reversible
encoder has an independent Python reproduction in
[`src/signatures/winternitz/constant_sum/tests/vectors.py`](../../src/signatures/winternitz/constant_sum/tests/vectors.py).

Bitcoin Core v29.0 rejects `OP_PICK` indices outside the entire stack in
[`interpreter.cpp`, lines 759–769](https://github.com/bitcoin/bitcoin/blob/v29.0/src/script/interpreter.cpp#L759-L769).
That source inspection is distinct from the historical `ba96bc2` executor's
panic on some out-of-stack positive indices, repaired in the current `4b7269a4`
integration. The later v30.3 differential fixtures
confirm rejection for exact `OP_PICK`/`OP_ROLL` boundaries and the isolated
constant-composition selector; other primitive-specific indices are untested.

The fixed-composition construction uses `nist-dlmf-multiset-permutations`,
NIST DLMF §26.16 version 1.2.7 (2026-06-15), for exact multiset capacity.
Its key-pool verifier, parameter search and Script measurements are local results;
neither that counting reference nor the constant-sum WOTS+ paper proves this
custom unkeyed signature. Independent host vectors are in
[`constant_composition/tests/vectors.py`](../../src/signatures/winternitz/constant_composition/tests/vectors.py).

The binary hash-path optimization also inspects `bitcoin-core-v29-hashes`
(Bitcoin Core v29.0 interpreter.cpp) for CastToBool, static opcode counting and
MINIMALIF. Executable local results use rust-bitcoin-scriptexec revision
`702544c9a045ac4fc14846da6da6559e2b7cd9d1`, not Bitcoin Core execution.

`rfc-1950-adler32` pins RFC 1950, May 1996, version 3.3, for the two-sum
Adler-32 recurrence, wire order and previously known delayed reduction.
The ScriptNum bounds, canonical-witness checks, stack schedule and byte
costs are local specializations, not new Adler algorithms. Independent
zlib output vectors are reproducible from
[`oracle.py`](../../research/adler32-delayed-reduction/oracle.py); no Core
execution or transaction evidence is inherited from that result oracle.


The exact nibble product specializes the already-inspected identity in
`bitcoin-scripts-quarter-square-20261002`, pinned to bf9ee0bb34987a9130ad9dc13a06e18fef137296.
Only the mathematical identity is reused; its field carry/hint/deployment claims
are not inherited and field arithmetic tests remain excluded.

The stable opaque-item selector uses `cpp-draft-stable-copy-if-20261002`,
Eelis/draft `c7015b485cc3db8efaa9dfb9ff0809c5394a4ed1`, [alg.copy], solely
for established stable-subsequence semantics. Native exact binary flags use
BIP342's tapscript MINIMALIF context. Its local source/artifact report pins the
retained `bitcoin-script-locked` compiler and `bitcoin-scriptexec-csv-20260920`
interpreter; neither semantic source nor local execution establishes deployment.

The [Damm experiment](../../research/damm-finite-state/README.md) uses
`damm-checkdigits-net-20261002`, CheckDigits.Net commit
`734afa2d3596862ef4c3bb3ec404b512b96b8965`, as primary implementation evidence.
Exact table/fold/license bytes are preserved and SHA256-bound. Independent
Python checks compare the Rust transcription and every local fold result;
row/column permutations, the zero diagonal and all 1,000 adjacent-pair state
relations are reproduced. The original C# implementation has not been executed.
The upstream ASCII API rejects empty text; returning zero for an empty numeric
fold is an explicit local extension. The 2004 thesis was unavailable, so no
thesis proof inspection or cryptographic security claim is made.

The [integer-root experiment](../../research/integer-root-bounds/README.md)
records Linux v6.18 commit `7d0a66e4bb9081d75c82ec4957c50034cb0ea449`
(`integer-root-linux-v618`) as established shift/subtract context, without
porting its code or executing Linux as an oracle. The Script schedule derives
the square-difference identity locally. Independent exact Python math.isqrt
checks use `integer-root-cpython-v3147`, CPython v3.14.7 source commit
`823f0323ee6ec1402088b73bce1a38473cac36dc`; each verifier prints its actual runtime
version. The original prototype compared complete 16-bit output streams and all
31-bit square endpoints against that exact-integer oracle. Source/artifact/Cargo
bindings, numeric versus canonicality contracts and local execution classes
are recorded separately; algorithm context is not a deployment proof.

## CRC-8 primary sources

- `crc8-smbus-v31`: [SMBus Specification v3.1, 2018-03-19](https://smbus.org/specs/SMBus_3_1_20180319.pdf),
  section 6.4.1.3 (p.37); PDF SHA256
  ae22a791184fdd649c3101f70c3ce238c35b08c7f5b736458e740b903d1bf386.
- `crc8-linux-v618`: [Linux generic CRC-8](https://github.com/torvalds/linux/blob/7d0a66e4bb9081d75c82ec4957c50034cb0ea449/lib/crc/crc8.c),
  v6.18 immutable commit 7d0a66e4bb9081d75c82ec4957c50034cb0ea449. Algorithm
  context only; not copied/executed, and its generic caller-selected state
  does not replace the explicit zero/no-xor local profile.

The bounded permutation decoder cites `tarau-factoradic-2008`,
[arXiv:0808.0554v1](https://arxiv.org/html/0808.0554v1), for factoradic and Lehmer
permutation encoding. Its Script threshold subtraction, hostile-witness checks
and complete-leaf comparison are local results, not claims from that paper.

`gao-palindromic-2021` pins [arXiv:2109.09006v1](https://arxiv.org/abs/2109.09006v1),
2021-09-18, for the interpretation of equal-reflected coefficients as palindromic.
The u4 half-witness adapter's complement rule, Script implementation and measured
costs are local contributions; no polynomial irreducibility or security claim
is imported from the paper.

The Luhn arithmetic definition is sourced to [US patent 2,950,048](https://patents.google.com/patent/US2950048A/en), granted 1960-08-23 (`luhn-us2950048a`). The repository’s example vector is local test data, not attributed to the patent.

The 32-item sorting baseline is pinned to [u4-sort at commit 55a61e5](https://github.com/solving-bitcoin/bitcoin-scripts/blob/55a61e5cecb4cc767dc4aa6788f76cd6fe01f3a6/knowledge/primitives/u4-sort.md), source ID `u4-sort-baseline-55a61e5`. Its output is a sorted vector, not a selected scalar.

The [pinned-chain experiment](../primitives/pinned-hash-path-chain.md) uses the existing immutable compiler, interpreter and Core v30.3 source IDs. Its committed report records the verified release binary and distinguishes Core verdicts from the local transaction trace.

The canonical Zeckendorf work uses `mathworld-zeckendorf-representation` for
its explicit adjacent-epsilon-product rule, `oeis-a035517` for greedy
expansions and the checked `100 = 3 + 8 + 89` example, and
`fraenkel-systems-numeration-1985` as bibliographic background. The original
JSTOR page was not locally retrievable; no quotation or algorithm is imported
from it. Pairwise position validation, the first-copy depth correction, direct
raw canonical checks, adversarial masks and measured costs are local results.
See [the primitive](../primitives/zeckendorf.md).
