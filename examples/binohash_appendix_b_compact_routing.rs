//! Alternate Appendix B.1 stack layout with the multisig dummy in place.
//!
//! This is a one-round resource and strict local stack-selection experiment.
//! The terminal legacy multisig is not executed by the tapscript diagnostic.

#[allow(dead_code)]
#[path = "binohash_appendix_b_resources.rs"]
mod baseline;
#[path = "support/binohash_appendix_b_compact.rs"]
mod compact_generator;

use compact_generator::compact_locking_script;

use bitcoin::{
    hashes::{hash160, Hash},
    script::Instruction,
};
#[cfg(test)]
use bitcoin_lab::support::script::Script;
use bitcoin_lab::support::{
    execution::execute_raw_script_with_inputs_strict,
    provenance,
    script::{script, ScriptCompilation},
};
use serde_json::{json, Value};

fn non_push_opcodes(script: &bitcoin::ScriptBuf) -> usize {
    script
        .instructions()
        .filter(|instruction| matches!(instruction, Ok(Instruction::Op(op)) if op.to_u8() > 0x60))
        .count()
}

fn diagnostic(n: usize, t: usize, signatures: &[Vec<u8>], key: Vec<u8>) -> (usize, usize, usize) {
    let openings = (0..n)
        .map(|i| format!("deterministic Appendix B opening {i}").into_bytes())
        .collect::<Vec<_>>();
    let hashes = openings
        .iter()
        .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
        .collect::<Vec<_>>();
    let mut prefix = compact_locking_script(n, t, &hashes, signatures, key, 55)
        .compile_with_policy()
        .to_bytes();
    assert_eq!(prefix.pop(), Some(0xae));
    let prefix_bytes = prefix.len() + 1;
    let prefix_ops = non_push_opcodes(&bitcoin::ScriptBuf::from_bytes(prefix.clone())) + 1;
    prefix.extend(
        script! {
            for _ in 0..(2 * n + 5) { OP_DROP }
            OP_TRUE
        }
        .compile_with_policy()
        .to_bytes(),
    );
    let mut entry = vec![vec![0x51; 55]];
    entry.extend((0..t).rev().map(|i| vec![0x40 + i as u8; 33]));
    entry.extend((0..t).rev().map(|i| openings[i].clone()));
    entry.extend((0..t).map(|_| Vec::new()));
    let result = execute_raw_script_with_inputs_strict(prefix, entry);
    assert!(result.success, "{result}");
    (prefix_bytes, prefix_ops, result.stats.max_nb_stack_items)
}

fn profile(n: usize, t: usize) -> Value {
    let hashes = (0..n).map(|i| vec![i as u8; 20]).collect::<Vec<_>>();
    let signatures = (0..n)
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
        .collect::<Vec<_>>();
    let key = vec![0x60; 33];
    let compact =
        compact_locking_script(n, t, &hashes, &signatures, key.clone(), 55).compile_with_policy();
    let baseline = baseline::locking_script_with_puzzle_size(n, t, &hashes, &signatures, key, 55)
        .compile_with_policy();
    let (diagnostic_bytes, diagnostic_ops, diagnostic_peak) =
        diagnostic(n, t, &signatures, vec![0x60; 33]);
    assert_eq!(diagnostic_bytes, compact.len());
    assert_eq!(diagnostic_ops, non_push_opcodes(&compact));
    json!({
        "n": n,
        "t": t,
        "baseline_bytes": baseline.len(),
        "compact_bytes": compact.len(),
        "byte_saving": baseline.len() - compact.len(),
        "baseline_non_push_opcodes": non_push_opcodes(&baseline),
        "compact_non_push_opcodes": non_push_opcodes(&compact),
        "baseline_core_charge_if_multisig_executes": non_push_opcodes(&baseline) + t + 1,
        "compact_core_charge_if_multisig_executes": non_push_opcodes(&compact) + t + 1,
        "static_profile_entry_items": 0,
        "static_profile_hint_items": 0,
        "required_legacy_entry_items": 1 + 3 * t,
        "required_legacy_auxiliary_hint_items": 2 * t,
        "strict_diagnostic_entry_items": 1 + 3 * t,
        "strict_diagnostic_auxiliary_hint_items": 2 * t,
        "strict_diagnostic_combined_stack_peak": diagnostic_peak,
    })
}

fn report() -> Value {
    let compiler = provenance::compiler().expect("build-embedded compiler provenance");
    let interpreter = provenance::interpreter().expect("build-embedded interpreter provenance");
    json!({
        "experiment": "binohash-appendix-b-compact-routing",
        "source_pdf": "https://robinlinus.com/binohash.pdf",
        "core_opcode_source_commit": "49faec4f87f5cd19c88db01a82e5c68b087c8227",
        "evidence": "locally-reproduced",
        "execution": "unclassified",
        "compilation": "ScriptCompilation::compile_with_policy",
        "compiler": {"name": compiler.name, "version": compiler.version, "source": compiler.source, "commit": compiler.commit},
        "available_interpreter": {"name": interpreter.name, "version": interpreter.version, "source": interpreter.source, "commit": interpreter.commit},
        "interpreter_scope": "strict tapscript stack diagnostic with CHECKMULTISIG replaced by clean-stack drops; no legacy spend",
        "boundary": "single-round locking script only; zero caller items and zero hints in static byte measurement",
        "configurations": [profile(10, 5), profile(120, 8), profile(147, 8), profile(151, 8)]
    })
}

fn main() {
    println!("{}", report());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(script: Script) -> Vec<u8> {
        let mut bytes = script.compile_with_policy().to_bytes();
        assert_eq!(bytes.pop(), Some(0xae));
        bytes
    }

    #[test]
    fn matches_baseline_on_all_three_step_selector_paths() {
        let (n, t) = (4, 3);
        let openings = (0..n)
            .map(|i| format!("opening {i}").into_bytes())
            .collect::<Vec<_>>();
        let hashes = openings
            .iter()
            .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
            .collect::<Vec<_>>();
        let signatures = (0..n).map(|i| vec![0x30, i as u8]).collect::<Vec<_>>();
        let puzzle_key = vec![0x60; 33];
        let compact = prefix(compact_locking_script(
            n,
            t,
            &hashes,
            &signatures,
            puzzle_key.clone(),
            55,
        ));
        let baseline = prefix(baseline::locking_script_with_puzzle_size(
            n,
            t,
            &hashes,
            &signatures,
            puzzle_key,
            55,
        ));
        for first in 0..n {
            for second in 0..(n - 1) {
                for third in 0..(n - 2) {
                    let selectors = [first, second, third];
                    let mut remaining = (0..n).collect::<Vec<_>>();
                    let selected = selectors
                        .iter()
                        .map(|s| remaining.remove(*s))
                        .collect::<Vec<_>>();
                    let mut entry = vec![vec![0x51; 55]];
                    entry.extend(selected.iter().rev().map(|i| vec![0x40 + *i as u8]));
                    entry.extend(selected.iter().rev().map(|i| openings[*i].clone()));
                    entry.extend(selectors.iter().rev().map(|i| {
                        if *i == 0 {
                            Vec::new()
                        } else {
                            vec![*i as u8]
                        }
                    }));
                    let a = execute_raw_script_with_inputs_strict(compact.clone(), entry.clone());
                    let b = execute_raw_script_with_inputs_strict(baseline.clone(), entry);
                    assert!(a.remaining_script.is_empty(), "{selectors:?}: {a}");
                    assert!(b.remaining_script.is_empty(), "{selectors:?}: {b}");
                    assert_eq!(a.final_stack.len(), b.final_stack.len(), "{selectors:?}");
                    for index in 0..a.final_stack.len() {
                        assert_eq!(
                            a.final_stack.get(index),
                            b.final_stack.get(index),
                            "{selectors:?}, stack item {index}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn compact_profile_saves_opcodes() {
        for (n, t) in [(10, 5), (120, 8), (147, 8), (151, 8)] {
            let row = profile(n, t);
            assert!(
                row["compact_non_push_opcodes"].as_u64().unwrap()
                    < row["baseline_non_push_opcodes"].as_u64().unwrap()
            );
        }
    }

    #[test]
    fn checked_report_matches_policy_compiled_profile() {
        let checked: Value = serde_json::from_str(include_str!(
            "../tests/data/binohash-appendix-b-compact-routing.json"
        ))
        .unwrap();
        assert_eq!(report(), checked);
    }

    #[test]
    fn malformed_opening_and_puzzle_size_fail() {
        let (n, t) = (3, 2);
        let openings = [
            b"opening A".to_vec(),
            b"opening B".to_vec(),
            b"opening C".to_vec(),
        ];
        let hashes = openings
            .iter()
            .map(|opening| hash160::Hash::hash(opening).to_byte_array().to_vec())
            .collect::<Vec<_>>();
        let signatures = (0..n).map(|i| vec![0x30, i as u8]).collect::<Vec<_>>();
        let mut script = prefix(compact_locking_script(
            n,
            t,
            &hashes,
            &signatures,
            vec![0x60; 33],
            55,
        ));
        // A bare pre-multisig prefix fails CLEANSTACK even for valid inputs.
        // Append cleanup without recompiling the prefix so only malformed
        // callers fail the complete diagnostic's success predicate.
        script.extend(
            script! {
                for _ in 0..(2 * n + 5) { OP_DROP }
                OP_TRUE
            }
            .compile_with_policy()
            .to_bytes(),
        );
        let valid = vec![
            vec![0x51; 55],
            vec![0x42; 33],
            vec![0x40; 33],
            openings[2].clone(),
            openings[0].clone(),
            vec![1],
            Vec::new(),
        ];
        assert!(execute_raw_script_with_inputs_strict(script.clone(), valid.clone()).success);
        let mut bad_opening = valid.clone();
        bad_opening[3] = b"wrong C".to_vec();
        assert!(!execute_raw_script_with_inputs_strict(script.clone(), bad_opening).success);
        let mut short_puzzle = valid.clone();
        short_puzzle[0].pop();
        assert!(!execute_raw_script_with_inputs_strict(script.clone(), short_puzzle).success);
        for (position, selector) in [
            (6, vec![n as u8]),
            (6, vec![0x81]),
            (5, vec![(n - 1) as u8]),
            (5, vec![0x81]),
        ] {
            let mut caller = valid.clone();
            caller[position] = selector;
            let result = execute_raw_script_with_inputs_strict(script.clone(), caller);
            assert!(!result.success, "invalid selector accepted: {result}");
        }
    }
}
