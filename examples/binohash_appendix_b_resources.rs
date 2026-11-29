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
    assert!(t > 0 && t <= n && hashes.len() == n && signatures.len() == n);
    script! {
        for hash in hashes.iter().rev() { { hash.clone() } }
        for signature in signatures.iter().rev() { { signature.clone() } }
        for i in 0..t {
            { 2 * n - i } OP_ROLL
            { n - i } OP_MIN
            OP_DUP
            { n + 1 } OP_ADD OP_ROLL
            { 2 * n + t - 2 * i } OP_ROLL
            OP_HASH160 OP_EQUALVERIFY OP_ROLL
        }
        // The printed Appendix places this dummy before the loop, shifting
        // the selector depth. Insert it below the selected signatures only
        // after selection, preserving the subsequent roll offsets.
        for _ in 0..t { OP_TOALTSTACK }
        OP_0
        for _ in 0..t { OP_FROMALTSTACK }
        { 2 * n + 1 } OP_ROLL
        OP_SIZE { 55 } OP_EQUALVERIFY
        { t + 1 }
        for _ in 0..t { { 2 * n + 2 } OP_ROLL }
        { puzzle_pubkey }
        { t + 1 } OP_CHECKMULTISIG
    }
}

// Execute the exact policy-produced locking prefix with the legacy multisig
// terminal replaced by clean-stack drops. The support interpreter runs only
// tapscript; this checks selection/stack resources, not legacy signatures.
fn diagnostic_script(n: usize, t: usize, signatures: &[Vec<u8>], puzzle_key: Vec<u8>) -> Vec<u8> {
    let opening = b"deterministic Appendix B opening";
    let commitment = hash160::Hash::hash(opening).to_byte_array().to_vec();
    let hashes = vec![commitment; n];
    let mut bytes = locking_script(n, t, &hashes, signatures, puzzle_key)
        .compile_with_policy()
        .to_bytes();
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

fn diagnostic_witness(t: usize) -> Vec<Vec<u8>> {
    let opening = b"deterministic Appendix B opening".to_vec();
    let mut entry = vec![vec![0x51; 55]];
    entry.extend((0..t).map(|_| vec![0x41; 33]));
    entry.extend((0..t).map(|_| opening.clone()));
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
    let diagnostic = execute_raw_script_with_inputs_strict(
        diagnostic_script(n, t, &signatures, vec![0x60; 33]),
        diagnostic_witness(t),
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
        assert_eq!(bytes.pop(), Some(0xae)); // replace CHECKMULTISIG only
                                             // Validate every item the legacy terminal would consume, then clear
                                             // the leftover pool. The exact policy-produced locking prefix is
                                             // retained; only the disabled tapscript terminal is replaced.
        let diagnostic = script! {
            { t + 1 } OP_EQUALVERIFY
            { puzzle_key } OP_EQUALVERIFY
            { [0x41u8].to_vec() } OP_EQUALVERIFY
            { [0x42u8].to_vec() } OP_EQUALVERIFY
            { t + 1 } OP_EQUALVERIFY
            { puzzle_signature } OP_EQUALVERIFY
            { signatures[0].clone() } OP_EQUALVERIFY
            { signatures[1].clone() } OP_EQUALVERIFY
            OP_0 OP_EQUALVERIFY
            { signatures[2].clone() } OP_EQUALVERIFY
            { hash } OP_EQUALVERIFY
            OP_TRUE
        }
        .compile_with_policy();
        bytes.extend(diagnostic.to_bytes());
        let result = execute_raw_script_with_inputs_strict(bytes, witness);
        assert!(result.success, "{result}");
        assert_eq!(result.stats.max_nb_stack_items, 15);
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
        let good = diagnostic_witness(t);
        assert_eq!(good.len(), 1 + 3 * t);
        let valid = execute_raw_script_with_inputs_strict(script.clone(), good.clone());
        assert!(valid.success, "{valid}");
        assert_eq!(valid.stats.max_nb_stack_items, 38);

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
    fn static_profiles_parse_and_preserve_embedding_counts() {
        for (n, t, bytes, charged) in [
            (10, 5, 454, 70),
            (120, 8, 3966, 109),
            (147, 8, 4819, 109),
            (151, 8, 4943, 109),
        ] {
            let row = profile(n, t);
            assert_eq!(row["embedded_signature_bytes"], n * 10);
            assert_eq!(row["embedded_hash_bytes"], n * 21);
            assert_eq!(row["policy_compiled_locking_script_bytes"], bytes);
            assert_eq!(row["non_push_opcodes"], 12 * t + 4);
            assert_eq!(row["core_opcode_count_if_multisig_reached"], charged);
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
