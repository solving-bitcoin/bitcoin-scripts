//! Four-mode low-work pinning followed by two embedded-signature subset rounds.
//!
//! This bounded bare-legacy fixture composes the two existing experiments in
//! one funded spend. Its tiny pools and 71-byte predicates are execution
//! probes, not collision-security or production-work parameters.

use bitcoin::{
    absolute,
    consensus::serialize,
    hashes::Hash,
    hex::{DisplayHex, FromHex},
    opcodes::all::OP_CODESEPARATOR,
    script::Instruction,
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey},
    sighash::SighashCache,
    transaction, Amount, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use bitcoin_lab::introspection::binohash::{binohash_digest, push_data};
use bitcoin_lab::support::provenance;
use bitcoin_lab::support::script::{script, ScriptCompilation};
use serde_json::{json, Value};
use std::{collections::HashSet, str::FromStr};

const INPUT_VALUE: u64 = 1_000_000;
const FEE: u64 = 20_000;
const TARGET: usize = 71;
const MAX_VARIANTS: u8 = 64;
const FLAGS: [u8; 4] = [0x82, 0x02, 0x81, 0x01];

fn strip_separators(script: &Script) -> ScriptBuf {
    let mut out = Vec::new();
    let mut copied = 0;
    for item in script.instruction_indices() {
        let (index, instruction) = item.expect("valid fixture script");
        if instruction == Instruction::Op(OP_CODESEPARATOR) {
            out.extend_from_slice(&script.as_bytes()[copied..index]);
            copied = index + 1;
        }
    }
    out.extend_from_slice(&script.as_bytes()[copied..]);
    ScriptBuf::from_bytes(out)
}

fn script_codes(locking: &Script) -> [ScriptBuf; 4] {
    let mut starts = vec![0];
    for item in locking.instruction_indices() {
        let (index, instruction) = item.expect("valid fixture script");
        if instruction == Instruction::Op(OP_CODESEPARATOR) {
            starts.push(index + 1);
        }
    }
    assert_eq!(starts.len(), 4);
    std::array::from_fn(|i| strip_separators(Script::from_bytes(&locking.as_bytes()[starts[i]..])))
}

fn digest(tx: &Transaction, code: &Script, phase: usize) -> [u8; 32] {
    SighashCache::new(tx)
        .legacy_signature_hash(1, code, u32::from(FLAGS[phase]))
        .unwrap()
        .to_byte_array()
}

fn signed(tx: &Transaction, code: &Script, phase: usize, key: &SecretKey) -> Vec<u8> {
    let secp = Secp256k1::new();
    let mut signature = secp
        .sign_ecdsa(&Message::from_digest(digest(tx, code, phase)), key)
        .serialize_der()
        .to_vec();
    signature.push(FLAGS[phase]);
    signature
}

fn input(txid: Txid, vout: u32) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid, vout },
        script_sig: ScriptBuf::new(),
        sequence: Sequence(0xffff_fffe),
        witness: Witness::new(),
    }
}

fn record(tx: &Transaction) -> Value {
    json!({
        "hex": serialize(tx).to_lower_hex_string(), "txid": tx.compute_txid().to_string(),
        "weight": tx.weight().to_wu(), "vsize": tx.vsize(), "base_bytes": tx.base_size(),
        "total_bytes": tx.total_size(),
        "input_script_sig_bytes": tx.input.iter().map(|i| i.script_sig.len()).collect::<Vec<_>>(),
    })
}

fn locking_script(
    pool: &[[Vec<u8>; 2]; 2],
    pin_pub: &[Vec<u8>; 4],
    puzzle_pub: &[Vec<u8>; 2],
    pool_pub: &[Vec<u8>; 2],
) -> ScriptBuf {
    // The four pinning signatures are consumed first. The remaining stack is
    // dummy2, puzzle2, dummy1, puzzle1, selector1, selector2.
    script! {
        OP_SIZE { TARGET as i64 } OP_EQUALVERIFY { pin_pub[0].clone() } OP_CHECKSIGVERIFY
        OP_CODESEPARATOR
        OP_SIZE { TARGET as i64 } OP_EQUALVERIFY { pin_pub[1].clone() } OP_CHECKSIGVERIFY
        OP_CODESEPARATOR
        OP_SIZE { TARGET as i64 } OP_EQUALVERIFY { pin_pub[2].clone() } OP_CHECKSIGVERIFY
        OP_CODESEPARATOR
        OP_SIZE { TARGET as i64 } OP_EQUALVERIFY { pin_pub[3].clone() } OP_CHECKSIGVERIFY
        OP_TOALTSTACK
        OP_IF { pool[0][0].clone() } OP_ELSE { pool[0][1].clone() } OP_ENDIF
        OP_OVER OP_SIZE { TARGET as i64 } OP_EQUALVERIFY OP_DROP
        OP_2 { puzzle_pub[0].clone() } { pool_pub[0].clone() } OP_2 OP_CHECKMULTISIGVERIFY
        OP_FROMALTSTACK
        OP_IF { pool[1][0].clone() } OP_ELSE { pool[1][1].clone() } OP_ENDIF
        OP_OVER OP_SIZE { TARGET as i64 } OP_EQUALVERIFY OP_DROP
        OP_2 { puzzle_pub[1].clone() } { pool_pub[1].clone() } OP_2 OP_CHECKMULTISIGVERIFY
        OP_TRUE
    }
    .compile_with_policy()
}

fn script_sig(
    pinning: &[Vec<u8>; 4],
    puzzles: &[Vec<u8>; 2],
    choices: [usize; 2],
    nonminimal_true_selector: bool,
) -> ScriptBuf {
    let first = if choices[0] == 0 {
        if nonminimal_true_selector {
            vec![0x01, 0x01]
        } else {
            vec![0x51]
        }
    } else {
        vec![0x00]
    };
    let second = if choices[1] == 0 {
        if nonminimal_true_selector {
            vec![0x01, 0x01]
        } else {
            vec![0x51]
        }
    } else {
        vec![0x00]
    };
    let mut bytes = vec![0x00];
    bytes.extend(push_data(&puzzles[1]));
    bytes.push(0x00);
    bytes.extend(push_data(&puzzles[0]));
    bytes.extend(first);
    bytes.extend(second);
    for signature in pinning.iter().rev() {
        bytes.extend(push_data(signature));
    }
    ScriptBuf::from_bytes(bytes)
}

fn generate(funding: Txid, destination: ScriptBuf) -> Value {
    let compiler = provenance::compiler().expect("embedded compiler provenance");
    let secp = Secp256k1::new();
    let pin_keys: [SecretKey; 4] =
        std::array::from_fn(|i| SecretKey::from_slice(&[i as u8 + 1; 32]).unwrap());
    let pool_keys = [
        SecretKey::from_slice(&[11; 32]).unwrap(),
        SecretKey::from_slice(&[12; 32]).unwrap(),
    ];
    let puzzle_keys = [
        SecretKey::from_slice(&[21; 32]).unwrap(),
        SecretKey::from_slice(&[22; 32]).unwrap(),
    ];
    let pin_pub = pin_keys.map(|key| PublicKey::from_secret_key(&secp, &key).serialize().to_vec());
    let pool_pub =
        pool_keys.map(|key| PublicKey::from_secret_key(&secp, &key).serialize().to_vec());
    let puzzle_pub =
        puzzle_keys.map(|key| PublicKey::from_secret_key(&secp, &key).serialize().to_vec());
    let easy_redeem = vec![0x51];
    let easy_script = {
        let h = bitcoin::hashes::hash160::Hash::hash(&easy_redeem);
        ScriptBuf::from_bytes([vec![0xa9, 0x14], h.to_byte_array().to_vec(), vec![0x87]].concat())
    };
    let mut base = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![input(funding, 0), input(funding, 64)],
        output: vec![TxOut {
            value: Amount::from_sat(2 * INPUT_VALUE - FEE),
            script_pubkey: destination,
        }],
    };
    base.input[0].script_sig = ScriptBuf::from_bytes(push_data(&easy_redeem));
    let mut bug_digest = [0_u8; 32];
    bug_digest[0] = 1;

    for variant in 0..MAX_VARIANTS {
        let pool: [[Vec<u8>; 2]; 2] = std::array::from_fn(|round| {
            std::array::from_fn(|choice| {
                let mut nonce = [0_u8; 32];
                nonce[0] = variant;
                nonce[1] = round as u8;
                nonce[2] = choice as u8;
                let mut sig = secp
                    .sign_ecdsa_with_noncedata(
                        &Message::from_digest(bug_digest),
                        &pool_keys[round],
                        &nonce,
                    )
                    .serialize_der()
                    .to_vec();
                sig.push(0x03);
                sig
            })
        });
        let locking = locking_script(&pool, &pin_pub, &puzzle_pub, &pool_pub);
        assert!(locking.len() <= 10_000);
        let flattened = [
            pool[0][0].clone(),
            pool[0][1].clone(),
            pool[1][0].clone(),
            pool[1][1].clone(),
        ];
        assert_eq!(flattened.iter().collect::<HashSet<_>>().len(), 4);
        let codes = script_codes(&locking);
        let mut tx = base.clone();
        let mut pinning: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
        let mut attempts = [0_usize; 4];
        for phase in 0..4 {
            let limit = if phase == 0 { 4096 } else { 64 };
            for candidate in 0..limit {
                match phase {
                    0 => tx.input[1].sequence = Sequence(0xffff_fffe - candidate as u32),
                    1 => tx.input[0].previous_output.vout = candidate as u32,
                    2 => {
                        tx.output[0].value = Amount::from_sat(
                            2 * INPUT_VALUE - FEE - u64::try_from(candidate).unwrap(),
                        )
                    }
                    _ => tx.input[0].sequence = Sequence(0x8000_0000 + candidate as u32),
                }
                attempts[phase] += 1;
                let sig = signed(&tx, &codes[phase], phase, &pin_keys[phase]);
                if sig.len() == TARGET {
                    pinning[phase] = sig;
                    break;
                }
            }
            if pinning[phase].len() != TARGET {
                continue;
            }
            for earlier in 0..=phase {
                assert_eq!(
                    signed(&tx, &codes[earlier], earlier, &pin_keys[earlier]),
                    pinning[earlier]
                );
            }
        }
        if pinning.iter().any(|sig| sig.len() != TARGET) {
            continue;
        }

        let mut candidates: [Vec<Value>; 2] = std::array::from_fn(|_| Vec::new());
        let mut chosen: [Option<(usize, Vec<u8>, [u8; 32])>; 2] = [None, None];
        for round in 0..2 {
            for choice in 0..2 {
                let digest =
                    binohash_digest(&tx, 1, &codes[3], &flattened, &[2 * round + choice], 0x01)
                        .unwrap();
                let mut signature = secp
                    .sign_ecdsa(&Message::from_digest(digest), &puzzle_keys[round])
                    .serialize_der()
                    .to_vec();
                signature.push(0x01);
                candidates[round].push(json!({"choice": choice, "digest_hex": digest.to_lower_hex_string(), "signature_bytes": signature.len(), "passes_size": signature.len() == TARGET}));
                if chosen[round].is_none() && signature.len() == TARGET {
                    chosen[round] = Some((choice, signature, digest));
                    break;
                }
            }
        }
        let (Some(first), Some(second)) = (chosen[0].clone(), chosen[1].clone()) else {
            continue;
        };
        if first.0 == second.0 {
            continue;
        }
        let choices = [first.0, second.0];
        let puzzles = [first.1.clone(), second.1.clone()];
        tx.input[1].script_sig = script_sig(&pinning, &puzzles, choices, false);
        let valid = record(&tx);

        let mut nonminimal = tx.clone();
        nonminimal.input[1].script_sig = script_sig(&pinning, &puzzles, choices, true);
        assert_ne!(valid["txid"], record(&nonminimal)["txid"]);
        let mut in_range_single = tx.clone();
        in_range_single.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a]),
        });
        let mut flip_first = tx.clone();
        flip_first.input[1].script_sig =
            script_sig(&pinning, &puzzles, [1 - choices[0], choices[1]], false);
        let digests: Vec<String> = (0..4)
            .map(|i| digest(&tx, &codes[i], i).to_lower_hex_string())
            .collect();
        let mut mutations = Vec::new();
        for name in [
            "version",
            "selected_sequence",
            "locktime",
            "other_prevout",
            "output_data",
            "other_sequence",
        ] {
            let mut changed = tx.clone();
            match name {
                "version" => changed.version = transaction::Version(tx.version.0 + 1),
                "selected_sequence" => {
                    changed.input[1].sequence = Sequence(tx.input[1].sequence.0 - 1)
                }
                "locktime" => changed.lock_time = absolute::LockTime::from_consensus(1),
                "other_prevout" => {
                    changed.input[0].previous_output.vout =
                        (tx.input[0].previous_output.vout + 1) % 64
                }
                "output_data" => {
                    changed.output[0].value = Amount::from_sat(tx.output[0].value.to_sat() - 1)
                }
                "other_sequence" => {
                    changed.input[0].sequence = Sequence(tx.input[0].sequence.0 + 1)
                }
                _ => unreachable!(),
            }
            let changed_digests: Vec<String> = (0..4)
                .map(|i| digest(&changed, &codes[i], i).to_lower_hex_string())
                .collect();
            let changed_modes: Vec<bool> =
                (0..4).map(|i| changed_digests[i] != digests[i]).collect();
            mutations.push(json!({"name": name, "changed_modes": changed_modes, "transaction": record(&changed)}));
        }
        return json!({
            "experiment": "binohash-pinning-two-round-composition",
            "compiler": {"name": compiler.name, "version": compiler.version, "source": compiler.source, "commit": compiler.commit, "policy": "ScriptCompilation::compile_with_policy"},
            "funding_txid": funding.to_string(), "input_value_sat": INPUT_VALUE,
            "fee_sat": 2 * INPUT_VALUE - tx.output[0].value.to_sat(),
            "easy_script_pubkey_hex": easy_script.to_bytes().to_lower_hex_string(),
            "locking_script_hex": locking.to_bytes().to_lower_hex_string(), "locking_script_bytes": locking.len(),
            "script_codes_hex": codes.iter().map(|s| s.to_bytes().to_lower_hex_string()).collect::<Vec<_>>(),
            "flags_hex": FLAGS.iter().map(|f| format!("{f:02x}")).collect::<Vec<_>>(), "target_signature_bytes": TARGET,
            "pinning_attempts": attempts, "pinning_signatures_hex": pinning.iter().map(|s| s.to_lower_hex_string()).collect::<Vec<_>>(),
            "pinning_digests_hex": digests, "selected_pool_variant": variant, "pool_variant_attempts": variant + 1,
            "selected_indices": choices, "round_candidate_counts": [candidates[0].len(), candidates[1].len()], "round_candidates": candidates,
            "selected_digests_hex": [first.2.to_lower_hex_string(), second.2.to_lower_hex_string()],
            "selected_puzzle_signatures_hex": puzzles.iter().map(|s| s.to_lower_hex_string()).collect::<Vec<_>>(),
            "pool_signatures_hex": flattened.iter().map(|s| s.to_lower_hex_string()).collect::<Vec<_>>(),
            "script_entry_data_items": 10, "hint_items": 0, "witness_items": 0,
            "transactions": {"valid": valid, "flip_first": record(&flip_first), "single_in_range": record(&in_range_single), "nonminimal_selector": record(&nonminimal)},
            "mutations": mutations,
        });
    }
    panic!("no bounded pool variant composed both rounds and all pinning predicates");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: binohash_pinning_two_round_composition FUNDING_TXID DESTINATION_SCRIPT_HEX"
    );
    println!(
        "{}",
        generate(
            Txid::from_str(&args[1]).unwrap(),
            ScriptBuf::from_bytes(Vec::<u8>::from_hex(&args[2]).unwrap())
        )
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn composes_ordered_pinning_and_distinct_rounds() {
        let fixture = generate(Txid::all_zeros(), ScriptBuf::from_bytes(vec![0x51]));
        assert_eq!(fixture["flags_hex"], json!(["82", "02", "81", "01"]));
        assert_ne!(
            fixture["selected_indices"][0],
            fixture["selected_indices"][1]
        );
        assert_ne!(
            fixture["transactions"]["valid"]["txid"],
            fixture["transactions"]["nonminimal_selector"]["txid"]
        );
    }
}
