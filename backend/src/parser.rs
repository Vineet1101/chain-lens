use bitcoin::consensus::{self, Decodable};
use bitcoin::hashes::Hash;
use std::io::Cursor;

use crate::types::{ParsedInput, ParsedOutput, ParsedTx};

/// Read a Bitcoin CompactSize (varint) from bytes at offset.
/// Returns (value, new_offset).
/// Kept for block-level parsing (undo data, block framing).
pub fn read_varint(data: &[u8], offset: usize) -> Result<(u64, usize), String> {
    if offset >= data.len() {
        return Err("Unexpected end of data reading varint".to_string());
    }
    let first = data[offset];
    match first {
        0..=0xFC => Ok((first as u64, offset + 1)),
        0xFD => {
            if offset + 3 > data.len() {
                return Err("Unexpected end of data reading varint (u16)".to_string());
            }
            let val = u16::from_le_bytes([data[offset + 1], data[offset + 2]]) as u64;
            Ok((val, offset + 3))
        }
        0xFE => {
            if offset + 5 > data.len() {
                return Err("Unexpected end of data reading varint (u32)".to_string());
            }
            let val = u32::from_le_bytes([
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
                data[offset + 4],
            ]) as u64;
            Ok((val, offset + 5))
        }
        0xFF => {
            if offset + 9 > data.len() {
                return Err("Unexpected end of data reading varint (u64)".to_string());
            }
            let val = u64::from_le_bytes([
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
                data[offset + 8],
            ]);
            Ok((val, offset + 9))
        }
    }
}

/// Parse a raw Bitcoin transaction from bytes using rust-bitcoin.
pub fn parse_transaction(raw_bytes: &[u8]) -> Result<ParsedTx, String> {
    let tx: bitcoin::Transaction = consensus::deserialize(raw_bytes)
        .map_err(|e| format!("Failed to parse transaction: {}", e))?;

    btc_tx_to_parsed(&tx, raw_bytes)
}

/// Convert a bitcoin::Transaction into our internal ParsedTx format.
/// `raw_bytes` must be the exact consensus-encoded bytes of the transaction.
pub fn btc_tx_to_parsed(tx: &bitcoin::Transaction, raw_bytes: &[u8]) -> Result<ParsedTx, String> {
    let is_segwit = tx.input.iter().any(|inp| !inp.witness.is_empty());

    let inputs: Vec<ParsedInput> = tx
        .input
        .iter()
        .map(|inp| {
            let txid_bytes = inp.previous_output.txid.to_byte_array();  // Hash trait now in scope
            ParsedInput {
                txid: txid_bytes,
                vout: inp.previous_output.vout,
                script_sig: inp.script_sig.to_bytes(),
                sequence: inp.sequence.0,
                witness: inp.witness.iter().map(|w| w.to_vec()).collect(),
            }
        })
        .collect();

    let outputs: Vec<ParsedOutput> = tx
        .output
        .iter()
        .map(|out| ParsedOutput {
            value: out.value.to_sat(),
            script_pubkey: out.script_pubkey.to_bytes(),
        })
        .collect();

    let version = tx.version.0;
    let locktime = tx.lock_time.to_consensus_u32();

    // Build non-witness serialization (for txid computation)
    let non_witness_bytes = build_non_witness_serialization(version, &inputs, &outputs, locktime);
    let non_witness_byte_count = non_witness_bytes.len();
    let witness_byte_count = if is_segwit {
        raw_bytes.len() - non_witness_byte_count
    } else {
        0
    };

    Ok(ParsedTx {
        version,
        is_segwit,
        inputs,
        outputs,
        locktime,
        raw_bytes: raw_bytes.to_vec(),
        non_witness_bytes,
        witness_byte_count,
        non_witness_byte_count,
    })
}

/// Parse a transaction from a stream (block bytes), advancing the cursor.
/// Returns the ParsedTx and the number of bytes consumed.
pub fn parse_transaction_from_stream(data: &[u8], offset: usize) -> Result<(ParsedTx, usize), String> {
    let mut cursor = Cursor::new(&data[offset..]);
    let tx = bitcoin::Transaction::consensus_decode(&mut cursor)
        .map_err(|e| format!("Failed to decode transaction from stream: {}", e))?;

    let bytes_consumed = cursor.position() as usize;
    let raw_bytes = &data[offset..offset + bytes_consumed];

    let parsed = btc_tx_to_parsed(&tx, raw_bytes)?;
    Ok((parsed, bytes_consumed))
}

/// Build the non-witness serialization (used for txid computation).
fn build_non_witness_serialization(
    version: i32,
    inputs: &[ParsedInput],
    outputs: &[ParsedOutput],
    locktime: u32,
) -> Vec<u8> {
    let mut buf = Vec::new();

    // Version
    buf.extend_from_slice(&version.to_le_bytes());

    // Input count
    encode_varint(&mut buf, inputs.len() as u64);

    // Inputs
    for input in inputs {
        buf.extend_from_slice(&input.txid);
        buf.extend_from_slice(&input.vout.to_le_bytes());
        encode_varint(&mut buf, input.script_sig.len() as u64);
        buf.extend_from_slice(&input.script_sig);
        buf.extend_from_slice(&input.sequence.to_le_bytes());
    }

    // Output count
    encode_varint(&mut buf, outputs.len() as u64);

    // Outputs
    for output in outputs {
        buf.extend_from_slice(&output.value.to_le_bytes());
        encode_varint(&mut buf, output.script_pubkey.len() as u64);
        buf.extend_from_slice(&output.script_pubkey);
    }

    // Locktime
    buf.extend_from_slice(&locktime.to_le_bytes());

    buf
}

/// Encode a u64 as a Bitcoin CompactSize varint.
pub fn encode_varint(buf: &mut Vec<u8>, val: u64) {
    if val < 0xFD {
        buf.push(val as u8);
    } else if val <= 0xFFFF {
        buf.push(0xFD);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xFFFF_FFFF {
        buf.push(0xFE);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xFF);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

/// Parse a transaction from hex string.
pub fn parse_transaction_hex(hex_str: &str) -> Result<ParsedTx, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("Invalid hex: {}", e))?;
    parse_transaction(&bytes)
}
