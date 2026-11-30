//! Real nine-byte ECDSA pool in one corrected Appendix B.1 legacy round.
//!
//! The pool signatures use the out-of-range SIGHASH_SINGLE digest. The
//! selected puzzle uses SIGHASH_ALL over the FindAndDelete-modified scriptCode.
//! This is one size-adjusted round, not the paper's 55-byte puzzle or protocol.

#[allow(dead_code)]
#[path = "binohash_appendix_b_resources.rs"]
mod appendix_profile;

use bitcoin::{
    absolute,
    consensus::serialize,
    hashes::{hash160, sha256, Hash},
    hex::{DisplayHex, FromHex},
    script::Instruction,
    secp256k1::{
        ecdsa::{RecoverableSignature, RecoveryId, Signature},
        Message, PublicKey, Secp256k1, SecretKey,
    },
    transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bitcoin_lab::{
    introspection::binohash::{binohash_digest, push_data},
    support::{provenance, script::ScriptCompilation},
};
use serde_json::{json, Value};
use std::{collections::HashSet, str::FromStr};

const N: usize = 120;
const T: usize = 8;
const PUZZLE_BYTES: usize = 71; // test-only low-work size, not the paper's 55
const INPUT_VALUE: u64 = 1_000_000;
const FEE: u64 = 10_000;

fn bug_message() -> Message {
    let mut digest = [0_u8; 32];
    digest[0] = 1;
    Message::from_digest(digest)
}

fn compact_pool(secp: &Secp256k1<bitcoin::secp256k1::All>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut signatures = Vec::with_capacity(N);
    let mut pubkeys = Vec::with_capacity(N);
    let mut unique_keys = HashSet::new();
    for s in 1..=N {
        let mut compact = [0_u8; 64];
        compact[31] = 1;
        compact[63] = s as u8;
        let recoverable = RecoverableSignature::from_compact(
            &compact,
            RecoveryId::from_i32(0).expect("fixed recovery ID"),
        )
        .expect("one-byte r,s are valid scalars");
        let key = secp
            .recover_ecdsa(&bug_message(), &recoverable)
            .expect("r=1 point has a recoverable key");
        let bytes = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, s as u8, 0x03];
        let signature = Signature::from_der(&bytes[..8]).expect("strict DER");
        secp.verify_ecdsa(&bug_message(), &signature, &key)
            .expect("recovered key verifies fixed digest");
        assert!(unique_keys.insert(key.serialize()), "pool key collision");
        signatures.push(bytes);
        pubkeys.push(key.serialize().to_vec());
    }
    (signatures, pubkeys)
}

fn sign_puzzle(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    secret: &SecretKey,
    digest: [u8; 32],
) -> (Vec<u8>, u32) {
    let message = Message::from_digest(digest);
    let (bytes, trials) = (0_u32..10_000)
        .find_map(|counter| {
            let nonce_data = sha256::Hash::hash(
                &[
                    b"compact Appendix B puzzle nonce".as_slice(),
                    &counter.to_le_bytes(),
                ]
                .concat(),
            )
            .to_byte_array();
            let signature = secp.sign_ecdsa_with_noncedata(&message, secret, &nonce_data);
            let mut bytes = signature.serialize_der().to_vec();
            bytes.push(0x01);
            (bytes.len() == PUZZLE_BYTES).then_some((bytes, counter + 1))
        })
        .expect("bounded 71-byte puzzle signature search");
    secp.verify_ecdsa(
        &message,
        &Signature::from_der(&bytes[..bytes.len() - 1]).unwrap(),
        &PublicKey::from_secret_key(secp, secret),
    )
    .expect("puzzle signature verifies selected digest");
    (bytes, trials)
}

fn tx_input(txid: Txid, vout: u32, script_sig: ScriptBuf) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid, vout },
        script_sig,
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

fn p2sh_true() -> ScriptBuf {
    ScriptBuf::from_bytes(
        [
            vec![0xa9, 0x14],
            hash160::Hash::hash(&[0x51]).to_byte_array().to_vec(),
            vec![0x87],
        ]
        .concat(),
    )
}

fn stack_push(item: &[u8]) -> Vec<u8> {
    if item.len() == 1 && (1..=16).contains(&item[0]) {
        vec![0x50 + item[0]]
    } else {
        push_data(item)
    }
}

fn script_sig(items: &[Vec<u8>]) -> ScriptBuf {
    ScriptBuf::from_bytes(items.iter().flat_map(|item| stack_push(item)).collect())
}

fn tx_record(tx: &Transaction) -> Value {
    json!({
        "hex": serialize(tx).to_lower_hex_string(),
        "txid": tx.compute_txid().to_string(),
        "weight": tx.weight().to_wu(),
        "base_bytes": tx.base_size(),
        "total_bytes": tx.total_size(),
        "vsize": tx.vsize(),
        "script_sig_bytes": tx.input.iter().map(|input| input.script_sig.len()).collect::<Vec<_>>(),
        "witness_items": 0,
    })
}

fn generate(funding_txid: Txid, destination: ScriptBuf) -> Value {
    let compiler = provenance::compiler().expect("build-embedded compiler provenance");
    let secp = Secp256k1::new();
    let (pool_signatures, pool_pubkeys) = compact_pool(&secp);
    let openings = (0..N)
        .map(|i| format!("compact Appendix B opening {i}").into_bytes())
        .collect::<Vec<_>>();
    let hashes = openings
        .iter()
        .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
        .collect::<Vec<_>>();
    let puzzle_secret = SecretKey::from_slice(&[4_u8; 32]).expect("fixed puzzle key");
    let puzzle_pubkey = PublicKey::from_secret_key(&secp, &puzzle_secret)
        .serialize()
        .to_vec();
    let locking = appendix_profile::locking_script_with_puzzle_size(
        N,
        T,
        &hashes,
        &pool_signatures,
        puzzle_pubkey,
        PUZZLE_BYTES,
    )
    .compile_with_policy();
    assert!(locking.len() > 520 && locking.len() <= 10_000);
    let static_non_push_opcodes = locking
        .instructions()
        .filter(|instruction| {
            matches!(instruction, Ok(Instruction::Op(opcode)) if opcode.to_u8() > 0x60)
        })
        .count();
    assert!(static_non_push_opcodes + T + 1 <= 201);
    let base = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            tx_input(funding_txid, 0, script_sig(&[vec![0x51]])),
            tx_input(funding_txid, 1, ScriptBuf::new()),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(2 * INPUT_VALUE - FEE),
            script_pubkey: destination.clone(),
        }],
    };
    let selected = (0..T).collect::<Vec<_>>();
    let digest = binohash_digest(&base, 1, &locking, &pool_signatures, &selected, 0x01)
        .expect("selected puzzle digest");
    let alternate_selection = [0, 1, 2, 3, 4, 5, 6, 8];
    let alternate_digest = binohash_digest(
        &base,
        1,
        &locking,
        &pool_signatures,
        &alternate_selection,
        0x01,
    )
    .expect("alternate puzzle digest");
    assert_ne!(digest, alternate_digest);
    let (puzzle_signature, nonce_trials) = sign_puzzle(&secp, &puzzle_secret, digest);
    let (alternate_signature, alternate_nonce_trials) =
        sign_puzzle(&secp, &puzzle_secret, alternate_digest);
    let mut entry = vec![puzzle_signature.clone()];
    entry.extend(
        selected
            .iter()
            .rev()
            .map(|index| pool_pubkeys[*index].clone()),
    );
    entry.extend(selected.iter().rev().map(|index| openings[*index].clone()));
    entry.extend((0..T).map(|_| Vec::new()));
    assert_eq!(entry.len(), 1 + 3 * T);
    let mut valid = base;
    valid.input[1].script_sig = script_sig(&entry);
    let mut wrong_key_order = valid.clone();
    let mut swapped_entry = entry.clone();
    swapped_entry.swap(1, 2);
    wrong_key_order.input[1].script_sig = script_sig(&swapped_entry);
    let mut wrong_opening = valid.clone();
    let mut broken_entry = entry;
    broken_entry[1 + T][0] ^= 1;
    wrong_opening.input[1].script_sig = script_sig(&broken_entry);
    let mut alternate_entry = vec![alternate_signature.clone()];
    alternate_entry.extend(
        alternate_selection
            .iter()
            .rev()
            .map(|index| pool_pubkeys[*index].clone()),
    );
    alternate_entry.extend(
        alternate_selection
            .iter()
            .rev()
            .map(|index| openings[*index].clone()),
    );
    // Select the first seven entries, then index 8 from a pool missing 0..6.
    // Selector 1 is deepest because the loop consumes caller indices top-first.
    alternate_entry.push(vec![1]);
    alternate_entry.extend((0..T - 1).map(|_| Vec::new()));
    let mut alternate_valid = valid.clone();
    alternate_valid.input[1].script_sig = script_sig(&alternate_entry);
    let mut wrong_subset = alternate_valid.clone();
    alternate_entry[0] = puzzle_signature.clone();
    wrong_subset.input[1].script_sig = script_sig(&alternate_entry);
    json!({
        "experiment": "binohash-appendix-b-compact-pool",
        "compiler": {"name": compiler.name, "version": compiler.version,
                     "source": compiler.source, "commit": compiler.commit},
        "funding_txid": funding_txid.to_string(),
        "input_value_sat": INPUT_VALUE,
        "fee_sat": FEE,
        "n": N,
        "t": T,
        "selected_indices": selected,
        "pool_rule": "r=1, s=i+1 for i=0..119; recovery ID 0; SIGHASH_SINGLE 0x03 on out-of-range input 1",
        "pool_signatures_hex": pool_signatures.iter().map(|signature| signature.to_lower_hex_string()).collect::<Vec<_>>(),
        "pool_pubkeys_hex": pool_pubkeys.iter().map(|key| key.to_lower_hex_string()).collect::<Vec<_>>(),
        "puzzle_signature_hex": puzzle_signature.to_lower_hex_string(),
        "puzzle_signature_bytes": PUZZLE_BYTES,
        "puzzle_nonce_trials": nonce_trials,
        "selected_puzzle_digest_hex": digest.to_lower_hex_string(),
        "alternate_selection": alternate_selection,
        "alternate_puzzle_digest_hex": alternate_digest.to_lower_hex_string(),
        "alternate_puzzle_signature_hex": alternate_signature.to_lower_hex_string(),
        "alternate_puzzle_nonce_trials": alternate_nonce_trials,
        "locking_script_hex": locking.as_bytes().to_lower_hex_string(),
        "locking_script_bytes": locking.len(),
        "static_non_push_opcodes": static_non_push_opcodes,
        "conditional_core_opcode_charge": static_non_push_opcodes + T + 1,
        "required_legacy_entry_items": 1 + 3 * T,
        "required_auxiliary_hint_items": 2 * T,
        "easy_script_pubkey_hex": p2sh_true().as_bytes().to_lower_hex_string(),
        "destination_script_pubkey_hex": destination.as_bytes().to_lower_hex_string(),
        "valid": tx_record(&valid),
        "alternate_valid": tx_record(&alternate_valid),
        "wrong_key_order": tx_record(&wrong_key_order),
        "wrong_opening": tx_record(&wrong_opening),
        "wrong_subset": tx_record(&wrong_subset),
    })
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    assert_eq!(
        args.len(),
        3,
        "usage: binohash_appendix_b_compact_pool FUNDING_TXID DESTINATION_SCRIPT_HEX"
    );
    let funding = Txid::from_str(&args[1]).expect("funding txid");
    let destination =
        ScriptBuf::from_bytes(Vec::<u8>::from_hex(&args[2]).expect("destination hex"));
    println!("{}", generate(funding, destination));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_pool_is_distinct_and_every_signature_verifies() {
        let secp = Secp256k1::new();
        let (signatures, keys) = compact_pool(&secp);
        assert_eq!(signatures.len(), N);
        assert_eq!(keys.len(), N);
        assert_eq!(keys.iter().collect::<HashSet<_>>().len(), N);
        for (signature, key) in signatures.iter().zip(keys) {
            assert_eq!(signature.len(), 9);
            assert_eq!(signature[8], 0x03);
            let parsed = Signature::from_der(&signature[..8]).unwrap();
            secp.verify_ecdsa(
                &bug_message(),
                &parsed,
                &PublicKey::from_slice(&key).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn selected_puzzle_digest_and_transaction_shape_are_distinct() {
        let fixture = generate(Txid::all_zeros(), ScriptBuf::from_bytes(vec![0x51]));
        assert_eq!(fixture["locking_script_bytes"], 3993);
        assert_eq!(fixture["static_non_push_opcodes"], 115);
        assert_eq!(fixture["conditional_core_opcode_charge"], 124);
        assert_eq!(fixture["required_legacy_entry_items"], 25);
        assert_eq!(fixture["required_auxiliary_hint_items"], 16);
        assert_ne!(
            fixture["selected_puzzle_digest_hex"],
            fixture["alternate_puzzle_digest_hex"]
        );
        assert_ne!(fixture["valid"]["txid"], fixture["wrong_key_order"]["txid"]);
        assert_ne!(fixture["valid"]["txid"], fixture["wrong_opening"]["txid"]);
        assert_ne!(fixture["valid"]["txid"], fixture["wrong_subset"]["txid"]);
        assert_ne!(fixture["valid"]["txid"], fixture["alternate_valid"]["txid"]);
    }
}
