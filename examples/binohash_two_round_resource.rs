//! Policy-produced resource boundary for two corrected Appendix B.1 rounds.
//!
//! The stage-1 signatures and compact pool signatures are deterministic
//! DER-shaped placeholders. This composes bytecode and tests selection-stack
//! structure, not legacy ECDSA validity or a Binohash security claim.

#[allow(dead_code)]
#[path = "binohash_appendix_b_resources.rs"]
mod appendix_round;

use bitcoin::{
    hashes::{hash160, Hash},
    script::Instruction,
    secp256k1::{PublicKey, Secp256k1, SecretKey},
    ScriptBuf,
};
use bitcoin_lab::support::{
    execution::execute_raw_script_with_inputs_strict,
    provenance,
    script::{script, Script, ScriptCompilation},
};
use serde_json::{json, Value};

const CORE_COMMIT: &str = "49faec4f87f5cd19c88db01a82e5c68b087c8227";

fn pubkey(tag: u8) -> Vec<u8> {
    let secp = Secp256k1::new();
    PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[tag; 32]).unwrap())
        .serialize()
        .to_vec()
}

fn opening(round: usize, index: usize) -> Vec<u8> {
    format!("two-round Appendix B opening {round}:{index}").into_bytes()
}

fn pool(n: usize, round: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let hashes = (0..n)
        .map(|i| {
            hash160::Hash::hash(&opening(round, i))
                .to_byte_array()
                .to_vec()
        })
        .collect();
    let signatures = (0..n)
        .map(|i| {
            vec![
                0x30,
                0x06,
                0x02,
                0x01,
                (i % 127 + 1) as u8,
                0x02,
                0x01,
                (i / 127 + 1 + 3 * round) as u8,
                0x03,
            ]
        })
        .collect();
    (hashes, signatures)
}

// Appendix A's 13 non-push opcodes: one embedded SINGLE anchor and four
// size-constrained signature checks. This is syntax, not signed pinning.
fn pinning_fragment() -> Script {
    let anchor = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x03];
    script! {
        { anchor } { pubkey(10) } OP_CHECKSIGVERIFY
        for tag in 11..=14 {
            OP_SIZE 55 OP_EQUALVERIFY { pubkey(tag) } OP_CHECKSIGVERIFY
        }
    }
}

fn round(n: usize, t: usize, which: usize) -> Script {
    let (hashes, signatures) = pool(n, which);
    appendix_round::locking_script_with_puzzle_size(
        n,
        t,
        &hashes,
        &signatures,
        pubkey(20 + which as u8),
        55,
    )
}

fn raw_composition(n: usize, t: usize) -> ScriptBuf {
    let first = round(n, t, 0);
    let second = round(n, t, 1);
    script! {
        { pinning_fragment() }
        { first } OP_VERIFY
        { second }
    }
    .compile_with_policy()
}

// CHECKMULTISIG consumes the selected signatures, keys and dummy but leaves
// both unselected embedded pools behind. The first cleanup exposes round 2's
// caller items; the second leaves one terminal boolean and an empty altstack.
fn cleared_composition(n: usize, t: usize) -> ScriptBuf {
    let first = round(n, t, 0);
    let second = round(n, t, 1);
    let leftovers = 2 * (n - t);
    script! {
        { pinning_fragment() }
        { first } OP_VERIFY
        for _ in 0..leftovers { OP_DROP }
        { second } OP_TOALTSTACK
        for _ in 0..leftovers { OP_DROP }
        OP_FROMALTSTACK
    }
    .compile_with_policy()
}

fn static_non_push(script: &ScriptBuf) -> usize {
    script
        .instructions()
        .map(|instruction| instruction.expect("policy-produced script must parse"))
        .filter(
            |instruction| matches!(instruction, Instruction::Op(opcode) if opcode.to_u8() > 0x60),
        )
        .count()
}

fn opcode_count(script: &ScriptBuf, byte: u8) -> usize {
    script
        .instructions()
        .filter(|instruction| {
            matches!(instruction, Ok(Instruction::Op(opcode)) if opcode.to_u8() == byte)
        })
        .count()
}

fn caller(round: usize, t: usize) -> Vec<Vec<u8>> {
    let mut items = vec![vec![0x51; 55]];
    items.extend((0..t).map(|_| vec![0x40 + round as u8; 33]));
    items.extend((0..t).rev().map(|i| opening(round, i)));
    items.extend((0..t).map(|_| Vec::new()));
    items
}

fn diagnostic_entry(t: usize) -> Vec<Vec<u8>> {
    let mut entry = caller(1, t);
    entry.extend(caller(0, t));
    entry.extend((0..4).map(|_| vec![0x55; 55]));
    entry
}

// This diagnostic replaces each legacy signature check with stack-equivalent
// drops and OP_TRUE. It is compiled separately, run in strict tapscript context
// with the stack limit enabled, and is never classified as a legacy spend.
fn diagnostic(n: usize, t: usize, clear: bool) -> Vec<u8> {
    let mut bytes = script! { for _ in 0..4 { OP_DROP } }
        .compile_with_policy()
        .to_bytes();
    for which in 0..2 {
        let mut prefix = round(n, t, which).compile_with_policy().to_bytes();
        assert_eq!(prefix.pop(), Some(0xae));
        bytes.extend(prefix);
        bytes.extend(
            script! {
                for _ in 0..(2 * t + 5) { OP_DROP }
                OP_TRUE
            }
            .compile_with_policy()
            .to_bytes(),
        );
        if which == 0 {
            bytes.push(0x69); // OP_VERIFY
            if clear {
                bytes.extend(vec![0x75; 2 * (n - t)]); // OP_DROP
            }
        }
    }
    if clear {
        bytes.push(0x6b); // OP_TOALTSTACK
        bytes.extend(vec![0x75; 2 * (n - t)]);
        bytes.push(0x6c); // OP_FROMALTSTACK
    }
    bytes
}

fn profile(n: usize, t: usize) -> Value {
    assert!(t > 0 && t <= n && n <= 151);
    let stage1 = pinning_fragment().compile_with_policy();
    let first = round(n, t, 0).compile_with_policy();
    let second = round(n, t, 1).compile_with_policy();
    let raw = raw_composition(n, t);
    let cleared = cleared_composition(n, t);
    let raw_static = static_non_push(&raw);
    let cleared_static = static_non_push(&cleared);
    let cleared_core_charge = cleared_static + 2 * (t + 1);
    let over_opcode_limit = cleared_core_charge > 201;
    let over_script_limit = cleared.len() > 10_000;
    let diagnostic_result =
        execute_raw_script_with_inputs_strict(diagnostic(n, t, true), diagnostic_entry(t));
    assert!(diagnostic_result.success, "{diagnostic_result}");
    assert_eq!(diagnostic_result.final_stack.len(), 1);
    json!({
        "n": n,
        "t": t,
        "rounds": 2,
        "stage1_policy_bytes": stage1.len(),
        "stage1_static_non_push": static_non_push(&stage1),
        "first_round_policy_bytes": first.len(),
        "second_round_policy_bytes": second.len(),
        "raw_policy_bytes": raw.len(),
        "raw_static_non_push": raw_static,
        "raw_core_charge_if_both_multisig_reached": raw_static + 2 * (t + 1),
        "raw_has_unselected_pool_barrier": true,
        "raw_execution": if raw_static > 201 || raw.len() > 10_000 { "consensus-incompatible" } else { "unclassified" },
        "cleared_policy_bytes": cleared.len(),
        "cleared_static_non_push": cleared_static,
        "cleared_op_2drop_count": opcode_count(&cleared, 0x6d),
        "cleared_core_charge_if_both_multisig_reached": cleared_core_charge,
        "cleared_total_stack_peak_diagnostic": diagnostic_result.stats.max_nb_stack_items,
        "cleared_under_10000_byte_limit": cleared.len() <= 10_000,
        "cleared_under_201_opcode_limit": !over_opcode_limit,
        "raw_under_201_opcode_limit": raw_static + 2 * (t + 1) <= 201,
        "execution": if over_opcode_limit || over_script_limit { "consensus-incompatible" } else { "unclassified" },
        "consensus_incompatibility_reason": match (over_opcode_limit, over_script_limit) {
            (true, true) => Some("script size and opcode count"),
            (true, false) => Some("static or conditional opcode count"),
            (false, true) => Some("script size"),
            (false, false) => None,
        },
        "locking_script_input_items": 0,
        "locking_script_hint_items": 0,
        "legacy_entry_items": 4 + 2 * (1 + 3 * t),
        "legacy_stage1_signature_items": 4,
        "legacy_round_puzzle_signature_items": 2,
        "legacy_index_data_items": 2 * t,
        "legacy_auxiliary_pubkey_hint_items": 2 * t,
        "legacy_auxiliary_preimage_hint_items": 2 * t,
        "legacy_auxiliary_hint_items": 4 * t,
        "all_caller_items_coexist_at_entry": true,
        "witness_items": 0,
        "witness_bytes": 0,
        "paper_estimated_two_round_bytes": if t == 8 { Some(100 + 2 * (244 + 31 * n)) } else { None },
        "paper_reported_two_round_stage1_opcode_count": if t == 8 { Some(199) } else { None },
    })
}

fn report() -> Value {
    let compiler = provenance::compiler().expect("build-embedded compiler provenance");
    let interpreter = provenance::interpreter().expect("build-embedded interpreter provenance");
    json!({
        "experiment": "binohash-corrected-two-round-resource",
        "source_pdf": "https://robinlinus.com/binohash.pdf",
        "source_pdf_sha256": "1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a",
        "source_sections": ["Appendix A", "Appendix B.1", "Section 6.1"],
        "core_opcode_source_commit": CORE_COMMIT,
        "compilation": "ScriptCompilation::compile_with_policy on each whole generated script; CompileOptions::ALL below 32 KiB",
        "compiler": {"name": compiler.name, "version": compiler.version, "source": compiler.source, "commit": compiler.commit},
        "available_interpreter": {"name": interpreter.name, "version": interpreter.version, "source": interpreter.source, "commit": interpreter.commit},
        "diagnostic_interpreter_executed": true,
        "diagnostic_scope": "strict tapscript stack-only diagnostic, legacy signature operations replaced; 1000-item combined limit enabled",
        "legacy_interpreter_executed": false,
        "evidence": "locally-reproduced",
        "execution": "unclassified",
        "configurations": [profile(10, 5), profile(120, 8), profile(147, 8), profile(151, 8)]
    })
}

fn main() {
    println!("{}", report());
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::opcodes::all::OP_WITHIN;

    #[test]
    fn checked_report_matches_policy_produced_scripts() {
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/data/binohash-two-round-resource.json"
        ))
        .unwrap();
        assert_eq!(report(), expected);
    }

    #[test]
    fn raw_rounds_cannot_reach_second_caller_without_cleanup() {
        let result =
            execute_raw_script_with_inputs_strict(diagnostic(3, 2, false), diagnostic_entry(2));
        assert!(
            !result.success,
            "raw composition unexpectedly succeeded: {result}"
        );
        assert_eq!(result.last_opcode, Some(OP_WITHIN), "{result}");
    }

    #[test]
    fn corrected_rounds_with_cleanup_are_stack_composable_at_toy_scale() {
        let result =
            execute_raw_script_with_inputs_strict(diagnostic(3, 2, true), diagnostic_entry(2));
        assert!(result.success, "{result}");
        assert_eq!(result.final_stack.len(), 1);
    }

    #[test]
    fn cleared_composition_rejects_bad_opening_short_puzzle_and_missing_key() {
        let (n, t) = (3, 2);
        let script = diagnostic(n, t, true);
        let mut bad_opening = diagnostic_entry(t);
        bad_opening[10] = b"wrong opening".to_vec();
        assert!(!execute_raw_script_with_inputs_strict(script.clone(), bad_opening).success);
        let mut short_puzzle = diagnostic_entry(t);
        short_puzzle[7] = vec![0x51; 54];
        assert!(!execute_raw_script_with_inputs_strict(script.clone(), short_puzzle).success);
        let mut missing_key = diagnostic_entry(t);
        missing_key.remove(9);
        assert!(!execute_raw_script_with_inputs_strict(script, missing_key).success);
    }

    #[test]
    fn full_size_raw_and_cleared_layouts_exceed_the_legacy_opcode_limit() {
        let report = report();
        let rows = report["configurations"].as_array().unwrap();
        assert_eq!(rows[0]["execution"], "consensus-incompatible");
        assert_eq!(rows[0]["cleared_static_non_push"], 192);
        assert_eq!(rows[0]["cleared_core_charge_if_both_multisig_reached"], 204);
        for row in &rows[1..] {
            assert_eq!(row["raw_execution"], "consensus-incompatible");
            assert_eq!(row["execution"], "consensus-incompatible");
            assert!(row["raw_static_non_push"].as_u64().unwrap() > 201);
            assert!(row["cleared_static_non_push"].as_u64().unwrap() > 201);
        }
        assert_eq!(rows[1]["legacy_entry_items"], 54);
        assert_eq!(rows[1]["legacy_auxiliary_hint_items"], 32);
        assert_eq!(rows[1]["cleared_total_stack_peak_diagnostic"], 293);
        assert_eq!(rows[1]["cleared_op_2drop_count"], 224);
    }
}
