use bitcoin::hashes::{sha256d, hash160, Hash};

use crate::types::ParsedTx;

/// Compute double SHA-256 using bitcoin::hashes
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    sha256d::Hash::hash(data).to_byte_array()
}

/// SHA-256 followed by RIPEMD-160 (Hash160) using bitcoin::hashes
pub fn hash160(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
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
    Some(hex::encode(reversed))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_merkle_root_single() {
        let txid = vec![0x01; 32];
        let root = compute_merkle_root(&[txid.clone()]);
        // For a single tx, the root is the txid itself
        assert_eq!(root.to_vec(), txid);
    }

    #[test]
    fn test_compute_merkle_root_two() {
        let tx1 = vec![0x01; 32];
        let tx2 = vec![0x02; 32];
        let root = compute_merkle_root(&[tx1.clone(), tx2.clone()]);
        
        let mut combined = tx1;
        combined.extend_from_slice(&tx2);
        let expected = double_sha256(&combined);
        
        assert_eq!(root, expected);
    }
}
