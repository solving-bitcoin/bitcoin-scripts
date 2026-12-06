# Binohash pinning and two-round composition

One funded bare-legacy spend executes four ordered 71-byte signature checks
(`82`, `02`, `81`, `01`) and then two one-of-two embedded-signature selections.
The policy-compiled locking script is 613 bytes. The complete valid spend is
575 bytes / 2,300 WU, with 2- and 436-byte scriptSigs, zero witness items, and
zero hint items. All four embedded pool signatures are constructed over the
out-of-range `SIGHASH_SINGLE` digest for input index 1 with one output. Core
executes and validates two selected signatures, one per round; the two
inactive-branch signatures are not validated by this spend. The final fee is
20,003 satoshis after the output-value search.

Pinned Bitcoin Core v30.3 accepts the complete spend in a block and rejects a
flipped selection and all six field mutations. Adding output index 1 makes the
pool signatures in-range and rejects, but also changes the `ALL` pinning
digests; this is not claimed as an isolated pool-signature test. Re-encoding
the true selector as a nonminimal direct push changes the txid while preserving
the consensus result. Both valid encodings are rejected by default policy as
nonstandard bare inputs.

This result is `differentially-validated` and `consensus-validated` only for the
bounded fixture. It demonstrates executable composition, not security-scale
work, collision security, authenticated Script extraction, or deployability.
See the [research README](../../research/binohash-pinning-two-round-composition/README.md)
and [checked Core report](../../tests/data/binohash-pinning-two-round-v30.3.json).
