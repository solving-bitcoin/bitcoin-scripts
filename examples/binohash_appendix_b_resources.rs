//! Static, policy-compiled resource profile of a stack-corrected Appendix B.1.
//!
//! The embedded 9-byte values are distinct DER-shaped placeholders, not
//! recovered ECDSA signatures. This measures a single-round locking script;
//! it does not execute or establish consensus validity for the full protocol.

use bitcoin::{
    hashes::{hash160, Hash},
    script::Instruction,
    secp256k1::{PublicKey, Secp256k1, SecretKey},
};
use bitcoin_lab::support::{
    execution::execute_raw_script_with_inputs_strict,
    provenance,
    script::{script, Script, ScriptCompilation},
};
use serde_json::{json, Value};

fn locking_script(
    n: usize,
    t: usize,
    hashes: &[Vec<u8>],
    signatures: &[Vec<u8>],
    puzzle_pubkey: Vec<u8>,
) -> Script {
    locking_script_with_puzzle_size(n, t, hashes, signatures, puzzle_pubkey, 55)
}

pub(crate) fn locking_script_with_puzzle_size(
    n: usize,
    t: usize,
    hashes: &[Vec<u8>],
    signatures: &[Vec<u8>],
    puzzle_pubkey: Vec<u8>,
    puzzle_signature_size: usize,
) -> Script {
    assert!(t > 0 && t <= n && hashes.len() == n && signatures.len() == n);
    assert!((1..=520).contains(&puzzle_signature_size));
    script! {
        for hash in hashes.iter().rev() { { hash.clone() } }
        for signature in signatures.iter().rev() { { signature.clone() } }
        for i in 0..t {
            { 2 * n - i } OP_ROLL
            // The witness index must name the shrinking pool. Clamping it
            // would let an out-of-range value route into caller data.
            OP_DUP OP_0 { n - i } OP_WITHIN OP_VERIFY
            OP_DUP
            { n + 1 } OP_ADD OP_ROLL
            { 2 * n + t - 2 * i } OP_ROLL
            OP_HASH160 OP_EQUALVERIFY
            // Earlier selected signatures remain above the unselected pool.
            // Skip that prefix to route the same index as the hash selection.
            { i } OP_ADD OP_ROLL
        }
        // The printed Appendix places this dummy before the loop, shifting
        // the selector depth. Insert it below the selected signatures only
        // after selection, preserving the subsequent roll offsets.
        for _ in 0..t { OP_TOALTSTACK }
        OP_0
        for _ in 0..t { OP_FROMALTSTACK }
        { 2 * n + 1 } OP_ROLL
        OP_SIZE { puzzle_signature_size } OP_EQUALVERIFY
        { t + 1 }
        for _ in 0..t { { 2 * n + 2 } OP_ROLL }
        // The caller pushes selected keys in reverse order. Match the
        // selected-signature pop order used by CHECKMULTISIG.
        for depth in 1..t { { depth } OP_ROLL }
        { puzzle_pubkey }
        { t + 1 } OP_CHECKMULTISIG
    }
}

fn diagnostic_openings(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("deterministic Appendix B opening {i}").into_bytes())
        .collect()
}

fn diagnostic_locking_script(
    n: usize,
    t: usize,
    signatures: &[Vec<u8>],
    puzzle_key: Vec<u8>,
) -> bitcoin::ScriptBuf {
    let hashes = diagnostic_openings(n)
        .iter()
        .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
        .collect::<Vec<_>>();
    locking_script(n, t, &hashes, signatures, puzzle_key).compile_with_policy()
}

// Run a separately instantiated, policy-produced diagnostic prefix. The
// support interpreter runs only tapscript, so replace legacy CHECKMULTISIG
// with clean-stack drops. This is selection/stack evidence, not a spend.
fn diagnostic_script(n: usize, t: usize, signatures: &[Vec<u8>], puzzle_key: Vec<u8>) -> Vec<u8> {
    let mut bytes = diagnostic_locking_script(n, t, signatures, puzzle_key).to_bytes();
    assert_eq!(bytes.pop(), Some(0xae));
    bytes.extend(
        script! {
            for _ in 0..(2 * n + 5) { OP_DROP }
            OP_TRUE
        }
        .compile_with_policy()
        .to_bytes(),
    );
    bytes
}

fn diagnostic_witness(n: usize, t: usize) -> Vec<Vec<u8>> {
    let openings = diagnostic_openings(n);
    let mut entry = vec![vec![0x51; 55]];
    entry.extend((0..t).map(|_| vec![0x41; 33]));
    entry.extend((0..t).rev().map(|i| openings[i].clone()));
    entry.extend((0..t).map(|_| Vec::new())); // index zero
    entry
}

fn profile(n: usize, t: usize) -> Value {
    assert!(t > 0 && t <= n && n <= 151);
    let hashes: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 20]).collect();
    let signatures: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            vec![
                0x30,
                0x06,
                0x02,
                0x01,
                (i % 127) as u8 + 1,
                0x02,
                0x01,
                (i / 127) as u8 + 1,
                0x01,
            ]
        })
        .collect();
    let secp = Secp256k1::new();
    let puzzle_pubkey =
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap())
            .serialize()
            .to_vec();
    let locking = locking_script(n, t, &hashes, &signatures, puzzle_pubkey);
    let compiled = locking.compile_with_policy();
    let diagnostic_prefix = diagnostic_locking_script(n, t, &signatures, vec![0x60; 33]);
    let diagnostic_prefix_non_push_opcodes = diagnostic_prefix
        .instructions()
        .filter(|instruction| {
            matches!(instruction, Ok(Instruction::Op(opcode)) if opcode.to_u8() > 0x60)
        })
        .count();
    let diagnostic = execute_raw_script_with_inputs_strict(
        diagnostic_script(n, t, &signatures, vec![0x60; 33]),
        diagnostic_witness(n, t),
    );
    assert!(diagnostic.success, "{diagnostic}");
    let mut non_push_opcodes = 0;
    let mut pushbyte_instructions = 0;
    for instruction in compiled.instructions() {
        match instruction.expect("policy-produced Appendix B script must parse") {
            Instruction::Op(opcode) if opcode.to_u8() > 0x60 => non_push_opcodes += 1,
            Instruction::PushBytes(_) => pushbyte_instructions += 1,
            _ => {}
        }
    }
    // Core charges one additional opcode per pubkey when CHECKMULTISIG runs.
    // The actual execution path has not been validated for this static script.
    let core_opcode_count_if_multisig_reached = non_push_opcodes + t + 1;
    let paper_estimate = (t == 8).then_some(244 + 31 * n);
    json!({
        "n": n,
        "t": t,
        "rounds": 1,
        "execution": "unclassified",
        "evidence": "locally-reproduced",
        "static_profile_input_items": 0,
        "static_profile_hint_items": 0,
        "required_legacy_entry_items": 1 + 3 * t,
        "required_legacy_puzzle_signature_items": 1,
        "required_legacy_index_items": t,
        "required_legacy_pubkey_hint_items": t,
        "required_legacy_preimage_hint_items": t,
        "required_legacy_auxiliary_hint_items": 2 * t,
        "strict_diagnostic_entry_items": 1 + 3 * t,
        "strict_diagnostic_auxiliary_hint_items": 2 * t,
        "strict_diagnostic_combined_stack_peak": diagnostic.stats.max_nb_stack_items,
        "strict_diagnostic_policy_compiled_prefix_bytes_including_multisig": diagnostic_prefix.len(),
        "strict_diagnostic_policy_compiled_prefix_non_push_opcodes_including_multisig": diagnostic_prefix_non_push_opcodes,
        "policy_compiled_locking_script_bytes": compiled.len(),
        "non_push_opcodes": non_push_opcodes,
        "core_opcode_count_if_multisig_reached": core_opcode_count_if_multisig_reached,
        "embedded_signature_bytes": n * 10,
        "embedded_hash_bytes": n * 21,
        "remaining_script_bytes_including_puzzle_key_and_optimizer_delta": compiled.len() - 31 * n,
        "serialized_pushbyte_instructions": pushbyte_instructions,
        "under_10000_byte_limit": compiled.len() <= 10_000,
        "under_201_core_opcode_limit_if_multisig_reached": core_opcode_count_if_multisig_reached <= 201,
        "fits_p2sh_redeem_520_bytes": compiled.len() <= 520,
        "paper_estimated_one_round_bytes_without_pinning": paper_estimate,
        "policy_bytes_minus_paper_estimate": paper_estimate.map(|estimate| compiled.len() as i64 - estimate as i64),
    })
}

fn report() -> Value {
    let compiler = provenance::compiler().expect("build-embedded compiler provenance");
    let interpreter = provenance::interpreter().expect("build-embedded interpreter provenance");
    json!({
            "experiment": "binohash-appendix-b-single-round-static",
            "source_pdf": "https://robinlinus.com/binohash.pdf",
            "source_pdf_sha256": "1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a",
            "source_section": "Appendix B.1",
            "core_opcode_source_commit": "49faec4f87f5cd19c88db01a82e5c68b087c8227",
            "compilation": "ScriptCompilation::compile_with_policy; CompileOptions::ALL below 32 KiB",
            "compiler": {"name": compiler.name, "version": compiler.version, "source": compiler.source, "commit": compiler.commit},
            "available_interpreter": {"name": interpreter.name, "version": interpreter.version, "source": interpreter.source, "commit": interpreter.commit},
            "interpreter_executed": true,
            "interpreter_scope": "strict tapscript selection and stack diagnostic; CHECKMULTISIG replaced by clean-stack drops; no legacy spend",
            "diagnostic_opening_template": "UTF-8 deterministic Appendix B opening {i}, i=0..n-1",
            "diagnostic_selector_sequence": "t zero selectors, selecting commitments 0..t-1",
            "configurations": [profile(10, 5), profile(120, 8), profile(147, 8), profile(151, 8)],
    })
}

fn main() {
    println!("{}", report());
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::opcodes::all::OP_MIN;
    use bitcoin_lab::support::execution::execute_raw_script_with_inputs_strict;

    #[test]
    fn review_nonzero_selection() {
        let (n, t) = (3, 2);
        let preimages = [
            b"opening A".to_vec(),
            b"opening B".to_vec(),
            b"opening C".to_vec(),
        ];
        let hashes = preimages
            .iter()
            .map(|preimage| hash160::Hash::hash(preimage).to_byte_array().to_vec())
            .collect::<Vec<_>>();
        let signatures = (0..n).map(|i| vec![0x30 + i as u8]).collect::<Vec<_>>();
        let witness = vec![
            vec![0x51; 55],
            vec![0x42],
            vec![0x40],
            preimages[2].clone(),
            preimages[0].clone(),
            vec![1],
            vec![],
        ];
        let mut bytes = locking_script(n, t, &hashes, &signatures, vec![0x60; 33])
            .compile_with_policy()
            .to_bytes();
        assert_eq!(bytes.pop(), Some(0xae));
        let result = execute_raw_script_with_inputs_strict(bytes, witness);
        assert!(result.remaining_script.is_empty(), "{result}");
        assert_eq!(result.final_stack.len(), 11, "{result}");
        assert_eq!(result.final_stack.get(0), hashes[1]);
        assert_eq!(result.final_stack.get(1), signatures[1]);
        assert_eq!(result.final_stack.get(3), signatures[0]);
        assert_eq!(result.final_stack.get(4), signatures[2]);
        assert_eq!(result.final_stack.get(7), vec![0x40]);
        assert_eq!(result.final_stack.get(8), vec![0x42]);
    }

    #[test]
    fn distinct_pool_selection_matches_all_three_step_selector_paths() {
        let (n, t) = (4, 3);
        let preimages = (0..n)
            .map(|i| format!("opening {i}").into_bytes())
            .collect::<Vec<_>>();
        let hashes = preimages
            .iter()
            .map(|preimage| hash160::Hash::hash(preimage).to_byte_array().to_vec())
            .collect::<Vec<_>>();
        let signatures = (0..n).map(|i| vec![0x30, i as u8]).collect::<Vec<_>>();
        let mut bytes = locking_script(n, t, &hashes, &signatures, vec![0x60; 33])
            .compile_with_policy()
            .to_bytes();
        assert_eq!(bytes.pop(), Some(0xae));

        for first in 0..n {
            for second in 0..(n - 1) {
                for third in 0..(n - 2) {
                    let selectors = [first, second, third];
                    let mut remaining = (0..n).collect::<Vec<_>>();
                    let selected = selectors
                        .iter()
                        .map(|selector| remaining.remove(*selector))
                        .collect::<Vec<_>>();
                    let mut witness = vec![vec![0x51; 55]];
                    witness.extend(selected.iter().rev().map(|index| vec![0x40 + *index as u8]));
                    witness.extend(selected.iter().rev().map(|index| preimages[*index].clone()));
                    witness.extend(selectors.iter().rev().map(|selector| {
                        if *selector == 0 {
                            Vec::new()
                        } else {
                            vec![*selector as u8]
                        }
                    }));
                    let result = execute_raw_script_with_inputs_strict(bytes.clone(), witness);
                    assert!(
                        result.remaining_script.is_empty(),
                        "{selectors:?}: {result}"
                    );
                    assert_eq!(
                        result.final_stack.len(),
                        2 * n + 5,
                        "{selectors:?}: {result}"
                    );
                    let mut remaining_hashes = (0..(n - t))
                        .map(|position| result.final_stack.get(position))
                        .collect::<Vec<_>>();
                    let mut remaining_signatures = ((n - t)..(2 * (n - t)))
                        .map(|position| result.final_stack.get(position))
                        .collect::<Vec<_>>();
                    let mut selected_signatures = ((2 * (n - t) + 1)..(2 * (n - t) + 1 + t))
                        .map(|position| result.final_stack.get(position))
                        .collect::<Vec<_>>();
                    let mut expected_hashes = remaining
                        .iter()
                        .map(|i| hashes[*i].clone())
                        .collect::<Vec<_>>();
                    let mut expected_unselected = remaining
                        .iter()
                        .map(|i| signatures[*i].clone())
                        .collect::<Vec<_>>();
                    let mut expected_selected = selected
                        .iter()
                        .map(|i| signatures[*i].clone())
                        .collect::<Vec<_>>();
                    remaining_hashes.sort();
                    remaining_signatures.sort();
                    selected_signatures.sort();
                    expected_hashes.sort();
                    expected_unselected.sort();
                    expected_selected.sort();
                    assert_eq!(remaining_hashes, expected_hashes, "{selectors:?}");
                    assert_eq!(remaining_signatures, expected_unselected, "{selectors:?}");
                    assert_eq!(selected_signatures, expected_selected, "{selectors:?}");
                    for (position, index) in selected.iter().enumerate() {
                        assert_eq!(
                            result.final_stack.get(2 * (n - t) + 1 + position),
                            signatures[*index],
                            "signature order for {selectors:?}"
                        );
                        assert_eq!(
                            result.final_stack.get(2 * (n - t) + t + 3 + position),
                            vec![0x40 + *index as u8],
                            "key order for {selectors:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn selected_items_reach_multisig_in_expected_stack_order() {
        let (n, t) = (3, 2);
        let preimage = b"deterministic opening".to_vec();
        let hash = hash160::Hash::hash(&preimage).to_byte_array().to_vec();
        let hashes = vec![hash.clone(); n];
        let signatures = (0..n).map(|i| vec![0x30 + i as u8]).collect::<Vec<_>>();
        let puzzle_signature = vec![0x51; 55];
        let puzzle_key = vec![0x60; 33];
        // Appendix B.2 pushes public keys in reverse, followed by openings
        // and the indices consumed first by the selection loop.
        let witness = vec![
            puzzle_signature.clone(),
            vec![0x42],
            vec![0x41],
            preimage.clone(),
            preimage,
            vec![],
            vec![],
        ];
        let mut bytes = locking_script(n, t, &hashes, &signatures, puzzle_key.clone())
            .compile_with_policy()
            .to_bytes();
        // Retain the policy-produced prefix; replace only CHECKMULTISIG with
        // exact operand checks and cleanup in the local tapscript diagnostic.
        assert_eq!(bytes.pop(), Some(0xae));
        let diagnostic = script! {
            { t + 1 } OP_EQUALVERIFY
            { puzzle_key } OP_EQUALVERIFY
            { [0x42u8].to_vec() } OP_EQUALVERIFY
            { [0x41u8].to_vec() } OP_EQUALVERIFY
            { t + 1 } OP_EQUALVERIFY
            { puzzle_signature } OP_EQUALVERIFY
            { signatures[1].clone() } OP_EQUALVERIFY
            { signatures[0].clone() } OP_EQUALVERIFY
            OP_0 OP_EQUALVERIFY
            { signatures[2].clone() } OP_EQUALVERIFY
            { hash } OP_EQUALVERIFY
            OP_TRUE
        }
        .compile_with_policy();
        bytes.extend(diagnostic.to_bytes());
        let result = execute_raw_script_with_inputs_strict(bytes, witness);
        assert!(result.success, "{result}");
        assert_eq!(result.stats.max_nb_stack_items, 16);
    }

    #[test]
    fn printed_preselection_dummy_makes_first_selector_non_numeric() {
        let n = 3;
        let hashes: Vec<Vec<u8>> = vec![vec![0x80; 20]; n];
        let signatures: Vec<Vec<u8>> = vec![vec![0x31]; n];
        let printed_prefix = script! {
            for hash in hashes.iter().rev() { { hash.clone() } }
            for signature in signatures.iter().rev() { { signature.clone() } }
            OP_0
            { 2 * n } OP_ROLL
            { n } OP_MIN
            OP_TRUE
        }
        .compile_with_policy();
        let result = execute_raw_script_with_inputs_strict(
            printed_prefix.to_bytes(),
            vec![
                vec![0x51; 55],
                vec![0x42],
                vec![0x41],
                vec![1],
                vec![1],
                vec![],
                vec![],
            ],
        );
        assert!(!result.success);
        assert_eq!(result.last_opcode, Some(OP_MIN), "{result}");
        assert!(result.remaining_script.contains("OP_PUSHNUM_1"));
    }

    #[test]
    fn diagnostic_boundary_and_malformed_callers() {
        let (n, t) = (10, 5);
        let signatures: Vec<Vec<u8>> = (0..n).map(|i| vec![0x30, i as u8]).collect();
        let script = diagnostic_script(n, t, &signatures, vec![0x60; 33]);
        let good = diagnostic_witness(n, t);
        assert_eq!(good.len(), 1 + 3 * t);
        let valid = execute_raw_script_with_inputs_strict(script.clone(), good.clone());
        assert!(valid.success, "{valid}");
        assert_eq!(valid.stats.max_nb_stack_items, 39);

        let mut bad_opening = good.clone();
        bad_opening[1 + t][0] ^= 1;
        let opening = execute_raw_script_with_inputs_strict(script.clone(), bad_opening);
        assert!(!opening.success, "malformed opening accepted");

        let mut short_puzzle_signature = good.clone();
        short_puzzle_signature[0].pop();
        let puzzle = execute_raw_script_with_inputs_strict(script.clone(), short_puzzle_signature);
        assert!(!puzzle.success, "short puzzle signature accepted");

        let mut missing_pubkey = good;
        missing_pubkey.remove(1);
        let missing = execute_raw_script_with_inputs_strict(script, missing_pubkey);
        assert!(!missing.success, "missing pubkey hint accepted");
    }

    #[test]
    fn shrinking_pool_rejects_negative_and_out_of_range_selectors() {
        let (n, t) = (3, 2);
        let signatures = (0..n).map(|i| vec![0x30, i as u8]).collect::<Vec<_>>();
        let script = diagnostic_script(n, t, &signatures, vec![0x60; 33]);
        let good = diagnostic_witness(n, t);
        assert!(execute_raw_script_with_inputs_strict(script.clone(), good.clone()).success);
        for (position, value) in [
            (1 + 3 * t - 1, vec![n as u8]),
            (1 + 3 * t - 1, vec![0x81]),
            (1 + 3 * t - 2, vec![(n - 1) as u8]),
            (1 + 3 * t - 2, vec![0x81]),
        ] {
            let mut caller = good.clone();
            caller[position] = value;
            let result = execute_raw_script_with_inputs_strict(script.clone(), caller);
            assert!(!result.success, "invalid selector accepted: {result}");
        }
    }

    #[test]
    fn static_profiles_parse_and_preserve_embedding_counts() {
        for (n, t, bytes, charged) in [
            (10, 5, 484, 89),
            (120, 8, 4017, 140),
            (147, 8, 4870, 140),
            (151, 8, 4994, 140),
        ] {
            let row = profile(n, t);
            assert_eq!(row["embedded_signature_bytes"], n * 10);
            assert_eq!(row["embedded_hash_bytes"], n * 21);
            assert_eq!(row["policy_compiled_locking_script_bytes"], bytes);
            assert_eq!(row["non_push_opcodes"], 16 * t + 3);
            assert_eq!(row["core_opcode_count_if_multisig_reached"], charged);
            assert_eq!(
                row["strict_diagnostic_policy_compiled_prefix_bytes_including_multisig"],
                bytes
            );
            assert_eq!(
                row["strict_diagnostic_policy_compiled_prefix_non_push_opcodes_including_multisig"],
                16 * t + 3
            );
            assert_eq!(row["execution"], "unclassified");
            assert_eq!(row["static_profile_input_items"], 0);
            assert_eq!(row["static_profile_hint_items"], 0);
            assert_eq!(row["required_legacy_entry_items"], 1 + 3 * t);
            assert_eq!(row["required_legacy_puzzle_signature_items"], 1);
            assert_eq!(row["required_legacy_index_items"], t);
            assert_eq!(row["required_legacy_pubkey_hint_items"], t);
            assert_eq!(row["required_legacy_preimage_hint_items"], t);
            assert_eq!(row["required_legacy_auxiliary_hint_items"], 2 * t);
        }
    }

    #[test]
    fn checked_report_matches_policy_compiled_scripts() {
        let report: Value = serde_json::from_str(include_str!(
            "../tests/data/binohash-appendix-b-resources.json"
        ))
        .unwrap();
        assert_eq!(report, super::report());
        assert_eq!(report["source_section"], "Appendix B.1");
        assert_eq!(report["interpreter_executed"], true);
    }
}
