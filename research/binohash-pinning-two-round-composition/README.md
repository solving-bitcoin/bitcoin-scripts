# Bounded pinning plus two-round legacy composition

## Question and result

Can the four-mode low-work pinning stage and both reduced embedded-signature
rounds execute in one funded transaction? Yes: Bitcoin Core v30.3 mined the
575-byte complete spend produced here. The four pinning checks run first,
followed by two selected `OP_CHECKMULTISIGVERIFY` rounds.

The combined program is 613 bytes, so it cannot be a P2SH redeemScript because
that would violate the 520-byte stack-element limit. It uses the bare-legacy
boundary from the four-mode fixture and remains below the 10,000-byte legacy
script limit. Default policy rejects it as `bad-txns-nonstandard-inputs`;
direct block construction establishes only consensus validity.

The selected input is index 1 and the valid transaction has one output. Four
embedded pool signatures are constructed over the historical out-of-range
`SIGHASH_SINGLE` (`03`) digest. This one-of-two spend executes and validates
only the selected signature in each round; the other two remain in inactive
branches. Two 71-byte `SIGHASH_ALL` puzzle signatures
select distinct indices `[0,1]`. Four 71-byte signatures use `82`, `02`, `81`,
and `01`; their checked deterministic size-search attempts are `[1,1,4,1]`.
The output-value search reduces the final output by three satoshis, so the
actual fee is 20,003 satoshis.
The whole script uses `compile_with_policy()`, and both subset rounds sign the
exact suffix after the last executed `OP_CODESEPARATOR`.

The compiler provenance embedded in the checked fixture is
`bitcoin-script 0.4.0` from
[`rust-bitcoin-script@124b561ed75ac3ec4c6ad99207d8dcdd3bc67180`](https://github.com/BitVM/rust-bitcoin-script/tree/124b561ed75ac3ec4c6ad99207d8dcdd3bc67180).
Consensus and policy verdicts come from Bitcoin Core v30.3 at
[`49faec4f87f5cd19c88db01a82e5c68b087c8227`](https://github.com/bitcoin/bitcoin/tree/49faec4f87f5cd19c88db01a82e5c68b087c8227),
using the archive and executable hashes recorded in the checked report.

The spend is 575 bytes / 2,300 WU. Its scriptSigs are 2 and 436 bytes. There
are no witness or auxiliary hint items; exactly ten caller data items coexist
at selected script entry: two `CHECKMULTISIG` dummy items, two puzzle
signatures, two Boolean selectors, and four pinning signatures.
An instrumented stack peak and executed-opcode count were not measured.

Controls flip a selection, mutate six transaction fields, add output index 1,
and nonminimally encode the true selector. The added-output control also
changes the `ALL` pinning digests, so it is a composition-level boundary, not
an isolated attribution. The nonminimal encoding changes the txid while Core
mines both encodings; default policy rejects both bare inputs.

This is toy `differentially-validated`, `consensus-validated` evidence. It is
not a security-scale grind, collision-security result, authenticated Script
extraction, or deployment result.

```sh
cargo test --locked --example binohash_pinning_two_round_composition
python3 tools/binohash_pinning_two_round_regtest.py --download-core
python3 tools/kb.py validate
```
