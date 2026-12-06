//! Funded legacy Core fixture for distinct-key Appendix B.1 selection.
//!
//! Real DER signatures use the legacy out-of-range SIGHASH_SINGLE digest.
//! The puzzle-size check is set to the actual signature length, so this tests
//! selection and CHECKMULTISIG ordering without claiming the 55-byte puzzle.

#[allow(dead_code)]
#[path = "binohash_appendix_b_resources.rs"]
mod appendix_profile;
#[allow(dead_code)]
#[path = "support/binohash_appendix_b_compact.rs"]
mod compact_generator;

use bitcoin::{
    absolute,
    consensus::serialize,
    hashes::{hash160, Hash},
    hex::{DisplayHex, FromHex},
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey},
    transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bitcoin_lab::{
    introspection::binohash::push_data,
    support::{provenance, script::ScriptCompilation},
};
use serde_json::{json, Value};
use std::str::FromStr;

const INPUT_VALUE: u64 = 1_000_000;
const FEE: u64 = 10_000;

fn key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn bug_signature(secp: &Secp256k1<bitcoin::secp256k1::All>, key: &SecretKey) -> Vec<u8> {
    let mut digest = [0_u8; 32];
    digest[0] = 1;
    let mut signature = secp
        .sign_ecdsa(&Message::from_digest(digest), key)
        .serialize_der()
        .to_vec();
    signature.push(0x03); // input 1 is beyond the one output
    signature
}

fn p2sh(redeem: &ScriptBuf) -> ScriptBuf {
    ScriptBuf::from_bytes(
        [
            vec![0xa9, 0x14],
            hash160::Hash::hash(redeem.as_bytes())
                .to_byte_array()
                .to_vec(),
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

fn script_sig(items: &[Vec<u8>], redeem: &ScriptBuf) -> ScriptBuf {
    let mut bytes = Vec::new();
    for item in items {
        bytes.extend(stack_push(item));
    }
    bytes.extend(push_data(redeem.as_bytes()));
    ScriptBuf::from_bytes(bytes)
}

fn tx_input(txid: Txid, vout: u32, script_sig: ScriptBuf) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid, vout },
        script_sig,
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

fn tx_record(tx: &Transaction) -> Value {
    json!({
        "hex": serialize(tx).to_lower_hex_string(),
        "txid": tx.compute_txid().to_string(),
        "weight": tx.weight().to_wu(),
        "script_sig_bytes": tx.input.iter().map(|input| input.script_sig.len()).collect::<Vec<_>>(),
    })
}

fn generate(funding_txid: Txid, destination: ScriptBuf) -> Value {
    generate_with_layout(funding_txid, destination, false)
}

pub(crate) fn generate_compact(funding_txid: Txid, destination: ScriptBuf) -> Value {
    generate_with_layout(funding_txid, destination, true)
}

fn generate_with_layout(funding_txid: Txid, destination: ScriptBuf, compact: bool) -> Value {
    let compiler = provenance::compiler().expect("build-embedded compiler provenance");
    let secp = Secp256k1::new();
    let pool_keys = [key(1), key(2), key(3)];
    let puzzle_key = key(4);
    let pool_pubkeys = pool_keys
        .iter()
        .map(|key| PublicKey::from_secret_key(&secp, key).serialize().to_vec())
        .collect::<Vec<_>>();
    let puzzle_pubkey = PublicKey::from_secret_key(&secp, &puzzle_key)
        .serialize()
        .to_vec();
    let signatures = pool_keys
        .iter()
        .map(|key| bug_signature(&secp, key))
        .collect::<Vec<_>>();
    let puzzle_signature = bug_signature(&secp, &puzzle_key);
    let openings = [
        b"opening A".to_vec(),
        b"opening B".to_vec(),
        b"opening C".to_vec(),
    ];
    let hashes = openings
        .iter()
        .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
        .collect::<Vec<_>>();
    let redeem = if compact {
        compact_generator::compact_locking_script(
            3,
            2,
            &hashes,
            &signatures,
            puzzle_pubkey,
            puzzle_signature.len(),
        )
    } else {
        appendix_profile::locking_script_with_puzzle_size(
            3,
            2,
            &hashes,
            &signatures,
            puzzle_pubkey,
            puzzle_signature.len(),
        )
    }
    .compile_with_policy();
    assert!(redeem.len() <= 520, "P2SH redeemScript exceeds 520 bytes");
    let easy_redeem = ScriptBuf::from_bytes(vec![0x51]);
    let stack = vec![
        puzzle_signature.clone(),
        pool_pubkeys[2].clone(),
        pool_pubkeys[0].clone(),
        openings[2].clone(),
        openings[0].clone(),
        vec![1],
        Vec::new(),
    ];
    let valid = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![
            tx_input(funding_txid, 0, script_sig(&[], &easy_redeem)),
            tx_input(funding_txid, 1, script_sig(&stack, &redeem)),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(2 * INPUT_VALUE - FEE),
            script_pubkey: destination.clone(),
        }],
    };
    let mut wrong_key_order = valid.clone();
    let mut swapped_stack = stack.clone();
    swapped_stack.swap(1, 2);
    wrong_key_order.input[1].script_sig = script_sig(&swapped_stack, &redeem);
    json!({
        "experiment": "binohash-appendix-b-legacy-distinct-key-order",
        "compiler": {"name": compiler.name, "version": compiler.version,
                     "source": compiler.source, "commit": compiler.commit,
                     "policy": "ScriptCompilation::compile_with_policy"},
        "routing_layout": if compact { "pre-loop-dummy-adjusted-depths" } else { "post-loop-altstack-dummy" },
        "funding_txid": funding_txid.to_string(),
        "input_value_sat": INPUT_VALUE,
        "fee_sat": FEE,
        "selected_indices": [0, 2],
        "selector_items_bottom_to_top": [1, 0],
        "selected_pubkeys_bottom_to_top_hex": [pool_pubkeys[2].to_lower_hex_string(), pool_pubkeys[0].to_lower_hex_string()],
        "pool_pubkeys_hex": pool_pubkeys.iter().map(|key| key.to_lower_hex_string()).collect::<Vec<_>>(),
        "pool_signatures_hex": signatures.iter().map(|signature| signature.to_lower_hex_string()).collect::<Vec<_>>(),
        "puzzle_signature_bytes": puzzle_signature.len(),
        "redeem_script_bytes": redeem.len(),
        "redeem_script_hex": redeem.to_bytes().to_lower_hex_string(),
        "easy_script_pubkey_hex": p2sh(&easy_redeem).to_bytes().to_lower_hex_string(),
        "binohash_script_pubkey_hex": p2sh(&redeem).to_bytes().to_lower_hex_string(),
        "destination_script_pubkey_hex": destination.to_bytes().to_lower_hex_string(),
        "valid": tx_record(&valid),
        "wrong_key_order": tx_record(&wrong_key_order),
    })
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    assert_eq!(
        args.len(),
        3,
        "usage: binohash_appendix_b_legacy_order FUNDING_TXID DESTINATION_SCRIPT_HEX"
    );
    let funding = Txid::from_str(&args[1]).unwrap();
    let destination = ScriptBuf::from_bytes(Vec::<u8>::from_hex(&args[2]).unwrap());
    println!("{}", generate(funding, destination));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_distinct_key_fixture_shape() {
        let row = generate(Txid::all_zeros(), ScriptBuf::from_bytes(vec![0x51]));
        assert_eq!(row["selected_indices"], json!([0, 2]));
        assert_eq!(row["pool_pubkeys_hex"].as_array().unwrap().len(), 3);
        assert_eq!(row["pool_signatures_hex"].as_array().unwrap().len(), 3);
        assert_ne!(row["valid"]["txid"], row["wrong_key_order"]["txid"]);
        assert!(row["redeem_script_bytes"].as_u64().unwrap() <= 520);
        assert!(row["puzzle_signature_bytes"].as_u64().unwrap() > 55);
    }
}
