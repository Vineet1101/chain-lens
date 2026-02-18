use sha2::{Digest, Sha256};
use ripemd::Ripemd160;

use crate::types::ParsedTx;

/// Compute double SHA-256
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(&first);
    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

/// SHA-256 followed by RIPEMD-160 (Hash160)
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(&sha);
    let mut result = [0u8; 20];
    result.copy_from_slice(&ripe);
    result
}

/// Compute txid from a parsed transaction (non-witness serialization, double SHA256, reversed).
pub fn compute_txid(tx: &ParsedTx) -> String {
    let hash = double_sha256(&tx.non_witness_bytes);
    let mut reversed = hash;
    reversed.reverse();
    hex::encode(reversed)
}

/// Compute wtxid from a parsed transaction (full serialization, double SHA256, reversed).
/// Returns None for non-SegWit transactions.
pub fn compute_wtxid(tx: &ParsedTx) -> Option<String> {
    if !tx.is_segwit {
        return None;
    }
    let hash = double_sha256(&tx.raw_bytes);
    let mut reversed = hash;
    reversed.reverse();
    hex::encode(reversed).into()
}

/// Compute merkle root from a list of txids (in internal byte order, i.e. NOT reversed).
pub fn compute_merkle_root(txid_bytes: &[Vec<u8>]) -> [u8; 32] {
    if txid_bytes.is_empty() {
        return [0u8; 32];
    }

    let mut current_level: Vec<[u8; 32]> = txid_bytes
        .iter()
        .map(|t| {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(t);
            arr
        })
        .collect();

    while current_level.len() > 1 {
        let mut next_level = Vec::new();
        let len = current_level.len();

        let mut i = 0;
        while i < len {
            let left = &current_level[i];
            // If odd number of elements, duplicate the last one
            let right = if i + 1 < len {
                &current_level[i + 1]
            } else {
                &current_level[i]
            };

            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(left);
            combined.extend_from_slice(right);
            next_level.push(double_sha256(&combined));
            i += 2;
        }
        current_level = next_level;
    }

    current_level[0]
}
