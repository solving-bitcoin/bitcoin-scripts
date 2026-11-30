//! Funded legacy distinct-key control for the compact Appendix B.1 layout.

#[allow(dead_code)]
#[path = "binohash_appendix_b_legacy_order.rs"]
mod baseline_fixture;

use bitcoin::{hex::FromHex, ScriptBuf, Txid};
use std::str::FromStr;

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    assert_eq!(
        args.len(),
        3,
        "usage: binohash_appendix_b_compact_order FUNDING_TXID DESTINATION_SCRIPT_HEX"
    );
    let funding = Txid::from_str(&args[1]).unwrap();
    let destination = ScriptBuf::from_bytes(Vec::<u8>::from_hex(&args[2]).unwrap());
    println!(
        "{}",
        baseline_fixture::generate_compact(funding, destination)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    #[test]
    fn compact_fixture_has_distinct_selected_keys() {
        let row = baseline_fixture::generate_compact(
            Txid::all_zeros(),
            ScriptBuf::from_bytes(vec![0x51]),
        );
        assert_eq!(row["routing_layout"], "pre-loop-dummy-adjusted-depths");
        assert_eq!(row["selected_indices"], serde_json::json!([0, 2]));
        assert!(row["redeem_script_bytes"].as_u64().unwrap() <= 520);
    }
}
