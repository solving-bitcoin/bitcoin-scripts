# Transaction introspection

These rows separate the reported full Binohash protocol, host-side mechanics,
and reduced funded Core fixtures. Consensus acceptance does not establish
default relay acceptance.

| Construction | Boundary | Evidence | Execution | Main limitation |
| --- | --- | --- | --- | --- |
| Binohash transaction digest | Full two-round signature grinding, transaction mutation, and Script extraction | reported | unclassified | No complete local reproduction or Core regtest |
| Binohash legacy core | Opcode-boundary `FindAndDelete` plus legacy sighash | locally-reproduced | unclassified | No grinding, complete spend, or Script consumer |
| Binohash six-mode mutation matrix | Eight field mutations per canonical legacy sighash mode on a fixed host template | locally-reproduced | unclassified | No signed spends or Core validation; out-of-range SINGLE is non-committing |
| Binohash exact DER-size nonce probe | Fixed-digest deterministic nonce-data search for one 70-byte signature, with size and ECDSA controls | differentially-validated | policy-validated | One P2SH signature, no subset, field pinning, two-round grind, or Script-readable digest |
| Binohash four-mode pinning fixture | Four ordered exact-size signatures in one funded bare-legacy spend, with six field-mutation controls | differentially-validated | consensus-validated | Low-work 71-byte predicates; default policy rejects bare input; no two-round grind or Script-readable digest |
| Binohash signed six-mode field matrix | Six signed P2SH baselines and 48 field mutations against pinned Core | differentially-validated | policy-validated | Baselines policy accepted and mined; changed-digest variants consensus rejected; no embedded signature or pinning puzzle |
| Binohash 10-choose-5 host probe | All 252 ascending subsets over one fixed template | locally-reproduced | unclassified | Dummy deletion targets; order/duplicate aliases need Script-side canonicalization |
| Binohash two-choice fixture | Two signed P2SH spends with selected embedded signatures and a wrong-selection control | differentially-validated | consensus-validated | Default policy rejects `CONST_SCRIPTCODE`; no grinding or Script consumer |
| Binohash 2-of-3 toy subset | `OP_ROLL` chooses two embedded signatures; size filter, selected-index preimage check, and alternate scriptSig push encoding | differentially-validated | consensus-validated | Same signature stack can have distinct valid txids; toy nonce space, public preimages, no pinning/two-round grind; default policy rejects `CONST_SCRIPTCODE` |
| Binohash reduced two-round subsets | Two separate one-of-two embedded-signature pools and puzzle checks in one funded P2SH spend | differentially-validated | consensus-validated | Low-work 71-byte checks, selectors consumed, no pinning or authenticated digest extraction; default policy rejects `CONST_SCRIPTCODE` |
| Binohash reduced two-round selector export | Same two one-of-two signed rounds with raw canonical selectors retained for a committed downstream pair predicate | differentially-validated | consensus-validated | Public toy pair and cheap 71-byte checks; no HORS/Lamport authentication, pinning, or security-scale grind; default policy rejects `CONST_SCRIPTCODE` |
| Binohash pinning plus two rounds | Four ordered low-work pinning checks followed by both one-of-two pools in one funded bare-legacy spend | differentially-validated | consensus-validated | Advances the separate four-mode and two-round fixtures to one input; 613-byte script cannot fit P2SH, default policy rejects the bare input, and no authenticated digest is exported |
| Binohash exact-HORS subset consumer | One HORS opening supplies both authenticated 2-of-3 indices and `OP_ROLL` tag selection | locally-reproduced | unclassified | Local tapscript toy with numeric tags, not legacy ECDSA or a Core spend |
| Binohash Appendix B.1 corrected resources | Policy-compiled single-round scripts and strict stack diagnostics at `n=10/120/147/151`; relocate the dummy, offset signature selection, and reverse the selected key block | locally-reproduced | unclassified | Distinct nonzero selector tests bind opened commitments to selected signatures; diagnostics include all 16/25 caller items and 10/16 hints but replace `OP_CHECKMULTISIG`; no full protocol cost |
| Binohash Appendix B.1 distinct-key legacy order | Funded `n=3,t=2` P2SH spend selects A,C signatures and distinct keys; swapped-key control fails | differentially-validated | consensus-validated | Test-only 72-byte puzzle-size check, not the profiled 55-byte puzzle; default policy rejects `CONST_SCRIPTCODE`; no pinning or two-round protocol |
| Binohash corrected two-round resources | Whole policy-compiled two-round Appendix B.1 script plus syntactic Stage 1, with and without unselected-pool cleanup | locally-reproduced | consensus-incompatible | At `n=120,t=8`, raw 8,236 bytes/276 static opcodes is non-composable; cleared 8,462 bytes/502 static opcodes exceeds the 201-opcode legacy rule; signatures are placeholders |
| Binohash compact Appendix B routing | Matched one-round static/strict profiles at `n=10/120/147/151` and a separate distinct-key `n=3,t=2` Core spend | locally-reproduced | unclassified | At `n=120,t=8`, 3,989 bytes/108 static ops/117 conditional Core charge; strict peak 269 with 25 caller items/16 hints; large rows do not execute legacy multisig or settle two-round feasibility. The small size-adjusted Core spend is separately differentially-validated/consensus-validated and default-policy-rejected |
| Binohash Appendix B.1 real compact pool | Funded bare-legacy `n=120,t=8` spend with 120 distinct real nine-byte ECDSA signatures and recovered keys | differentially-validated | consensus-validated | Two separately signed subsets accepted in alternative blocks; three controls rejected; test-only 71-byte puzzle, bare input rejected by default policy, no pinning or second round |
| Binohash raw flag census | 256 disjoint signed P2SH spends plus fixed-template host digests | differentially-validated | consensus-validated | Only six canonical flags pass default policy; no subset grind or security bound |
| Binohash nine-byte SINGLE anchor | Hardcoded minimal DER signature verifies only under out-of-range `SIGHASH_SINGLE` in a funded P2SH spend | differentially-validated | consensus-validated | The bug digest commits to no transaction fields; default policy rejects `CONST_SCRIPTCODE` |
| Binohash SINGLE pinning-skip regression | Nine field mutations retain the fixed bug digest and two boundary controls fail in Core | differentially-validated | consensus-validated | Valid spends are policy-rejected under `CONST_SCRIPTCODE`; no full pinning protocol |
| Binohash CODESEPARATOR fixture | Executed/dead separator boundaries plus before/after-boundary `FindAndDelete` in two funded P2SH spends | differentially-validated | consensus-validated | Default policy rejects executed legacy `OP_CODESEPARATOR`; no grinding or full protocol |

The host-side core has no script, witness, stack, or validation-weight metric.
The funded fixture has a 23-byte P2SH locking scriptPubKey, a 220-byte
redeemScript, and complete transaction weights
of 1,744/1,740 WU; it has zero witness/hint items and no measured stack peak.
The 2-of-3 toy has a 23-byte P2SH locking scriptPubKey, a 493-byte redeemScript,
and two 2,908-WU complete spends, also with zero witness/hint items and no measured
stack peak. The 71-byte size filter is a toy condition, not a work estimate.
The separate two-round selector export has a 23-byte P2SH scriptPubKey, a
503-byte redeemScript, and one 3,176-WU complete valid spend. Seven legacy
script-entry data items coexist, with zero hint and witness items. Its exact
combined stack peak and executed-opcode count are not instrumented.
The signed six-mode matrix uses a 23-byte P2SH locking scriptPubKey, a
35-byte selected redeemScript, and complete spend weights of 1,152–1,156 WU.
It has zero witness/hint items and no measured stack peak.
The separate exact-HORS subset consumer is a 153-byte local tapscript
predicate with a 38-byte serialized four-item data witness, zero hints, a
12-item combined stack peak, and 68 static non-push opcodes. These fragment
costs do not include a transaction or ECDSA signatures and are not comparable
to the complete P2SH spend weight.
The raw-flag census uses a 23-byte P2SH locking scriptPubKey, a 35-byte
redeemScript, and complete spend weights of 804–812 WU. It has zero
witness/hint items and no measured stack peak. Its six canonical flag rows
are additionally `policy-validated` for the pinned node options.
The nine-byte anchor has a 23-byte P2SH scriptPubKey, a 45-byte redeemScript,
and a 732-WU complete valid spend, also with zero witness/hint items.
The pinning-skip regression uses the same 23-byte P2SH lock and 45-byte
redeemScript in nine complete 688–732-WU spends, with zero witness/hint items.
The CODESEPARATOR fixture has a 23-byte P2SH scriptPubKey, a 229-byte
redeemScript and two 1,780-WU complete transactions. It also has zero
witness/hint items and no measured stack peak.
The composed pinning-plus-two-round fixture has a 613-byte bare locking script,
a 2,300-WU complete spend, and 2-/436-byte scriptSigs. Its ten caller items
(two dummies, two puzzle signatures, two selectors, and four pinning
signatures) coexist at selected-script entry; it has zero auxiliary hints and
zero witness items. Unlike the earlier rows it establishes execution of both
reduced stages in one input, but it still does not export an authenticated
digest or establish a security-scale work factor.
Full protocol costs remain [OP-011](../open-problems.md#op-011--reproduce-binohash).
The corrected two-round static profile has no complete-transaction weight or
legacy signature execution. Its cleared `n=120,t=8` strict tapscript
stack-only diagnostic supplies all 54 caller items including 32 hints and
measures a 293-item combined peak after substituting the signature checks.
The `n=147/151` cleared scripts additionally exceed 10,000 bytes. This is a
negative result for the measured layout, not a general impossibility proof.
The [8-of-n planning report](../../research/binohash-parameters/README.md)
separately checks exact subset counts and applies the paper's approximate
resource formulas. Its modeled hit probabilities depend on independent uniform
trials; they are not a Core execution or security result.
