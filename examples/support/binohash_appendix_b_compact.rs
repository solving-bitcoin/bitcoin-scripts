//! Appendix B.1 layout with the multisig dummy below selected signatures.

use bitcoin_lab::support::script::{script, Script};

pub(crate) fn compact_locking_script(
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
        OP_0 // already below the selected-signature prefix
        for i in 0..t {
            // The dummy adds one depth to the caller index and hash/preimage
            // rolls; it remains below every signature promoted by the loop.
            { 2 * n - i + 1 } OP_ROLL
            // Reject values that could route outside the shrinking pool.
            OP_DUP OP_0 { n - i } OP_WITHIN OP_VERIFY
            OP_DUP
            { n + 2 } OP_ADD OP_ROLL
            { 2 * n + t - 2 * i + 1 } OP_ROLL
            OP_HASH160 OP_EQUALVERIFY
            // Skip both the selected-signature prefix and the dummy.
            { i + 1 } OP_ADD OP_ROLL
        }
        { 2 * n + 1 } OP_ROLL
        OP_SIZE { puzzle_signature_size } OP_EQUALVERIFY
        { t + 1 }
        // Pull the caller's reverse-pushed keys nearest first, so the last
        // selected key becomes topmost without a second reversal pass.
        for j in 0..t { { 2 * n + 3 - t + j } OP_ROLL }
        { puzzle_pubkey }
        { t + 1 } OP_CHECKMULTISIG
    }
}
