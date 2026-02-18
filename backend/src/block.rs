use crate::hash;
use crate::parser;
use crate::script;
use crate::address;
use crate::timelock;
use crate::types::*;

use std::collections::HashMap;

/// XOR-decode data using a key (repeated cyclically).
pub fn xor_decode(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() || key.iter().all(|&b| b == 0) {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

/// Parse the first matching block from a blk*.dat file with its corresponding rev*.dat and xor.dat.
/// Scans up to 10 blocks and 50 undo records to find an alignment where
/// block.non_coinbase_tx_count matches rev.undo_tx_count.
pub fn parse_block_file(
    blk_data: &[u8],
    rev_data: &[u8],
    xor_key: &[u8],
) -> Result<Vec<BlockReport>, ErrorReport> {
    let blk_decoded = xor_decode(blk_data, xor_key);
    let rev_decoded = xor_decode(rev_data, xor_key);

    // efficient scanning: look at top 10 blocks and top 50 undo records
    let block_payloads = extract_top_k_framed_records(&blk_decoded, 10)?;
    let undo_payloads = extract_top_k_rev_records(&rev_decoded, 50)?;

    for (i, block_bytes) in block_payloads.iter().enumerate() {
        // Peek at block's tx count (offset 80 is header, then varint tx_count)
        if block_bytes.len() < 81 { continue; }
        let (tx_count, _) = match parser::read_varint(block_bytes, 80) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let non_coinbase_count = if tx_count > 0 { tx_count - 1 } else { 0 };

        // Find matching undo record
        for undo_bytes in &undo_payloads {
             // Peek at undo's tx count (offset 0)
            let (undo_count, _) = match parser::read_varint(undo_bytes, 0) {
                Ok(v) => v,
                Err(_) => continue,
            };

            if undo_count == non_coinbase_count {
                // Found a match! Try parsing.
                if let Ok(report) = parse_single_block(block_bytes, undo_bytes) {
                    return Ok(vec![report]);
                }
            }
        }
    }

    // Fallback: if no match found, try the very first block with first undo (might fail)
    // But error report is better than nothing if we really failed scan.
    Err(ErrorReport::new("INVALID_BLOCK", "No matching block/undo pair found in scan"))
}


/// Extract up to k records from a file with Bitcoin's magic+size framing.
fn extract_top_k_framed_records(data: &[u8], k: usize) -> Result<Vec<Vec<u8>>, ErrorReport> {
    let mut records = Vec::new();
    let mut offset = 0;

    while offset + 8 <= data.len() && records.len() < k {
        let magic = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]);
        offset += 4;
        if magic != 0xD9B4BEF9 { break; }

        let size = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]) as usize;
        offset += 4;

        if offset + size > data.len() { break; }
        records.push(data[offset..offset+size].to_vec());
        offset += size;
    }
    Ok(records)
}

/// Extract up to k undo records from a rev file (magic+size+data+32byte_checksum).
fn extract_top_k_rev_records(data: &[u8], k: usize) -> Result<Vec<Vec<u8>>, ErrorReport> {
    let mut records = Vec::new();
    let mut offset = 0;

    while offset + 8 <= data.len() && records.len() < k {
        let magic = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]);
        offset += 4;
        if magic != 0xD9B4BEF9 { break; }

        let size = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]) as usize;
        offset += 4;

        if offset + size > data.len() { break; }
        records.push(data[offset..offset+size].to_vec());
        offset += size;
        offset += 32; // checksum
    }
    Ok(records)
}

fn parse_single_block(
    block_bytes: &[u8],
    undo_bytes: &[u8],
) -> Result<BlockReport, ErrorReport> {
    if block_bytes.len() < 80 {
        return Err(ErrorReport::new("INVALID_BLOCK", "Block too short for header"));
    }

    // Parse 80-byte header
    let header_bytes = &block_bytes[0..80];
    let block_header = parse_block_header(header_bytes)?;

    // Parse transactions
    let mut offset = 80;
    let (tx_count, new_offset) = parser::read_varint(block_bytes, offset)
        .map_err(|e| ErrorReport::new("INVALID_BLOCK", &e))?;
    offset = new_offset;

    let mut parsed_txs = Vec::with_capacity(tx_count as usize);
    let mut raw_txids: Vec<Vec<u8>> = Vec::new();

    for _ in 0..tx_count {
        let parsed = parse_tx_from_block(block_bytes, &mut offset)?;
        let txid_hash = hash::double_sha256(&parsed.non_witness_bytes);
        raw_txids.push(txid_hash.to_vec());
        parsed_txs.push(parsed);
    }

    // Compute merkle root and verify
    let computed_merkle = hash::compute_merkle_root(&raw_txids);
 let header_merkle_raw = &block_bytes[36..68]; // raw internal-order bytes from header
let merkle_root_valid = computed_merkle.as_slice() == header_merkle_raw;

    // Parse undo data for prevouts
    let undo_prevouts = parse_undo_record(undo_bytes, &parsed_txs)?;

    // Identify coinbase
    let coinbase_script = &parsed_txs[0].inputs[0].script_sig;
    let bip34_height = decode_bip34_height(coinbase_script);
    let coinbase_total_output: u64 = parsed_txs[0].outputs.iter().map(|o| o.value).sum();

    // Analyze all transactions
    let mut transactions = Vec::with_capacity(parsed_txs.len());
    let mut total_fees: u64 = 0;
    let mut total_weight: usize = 0;
    let mut script_type_summary: HashMap<String, usize> = HashMap::new();

    for (tx_idx, parsed) in parsed_txs.iter().enumerate() {
        let txid = hash::compute_txid(parsed);
        let wtxid = hash::compute_wtxid(parsed);
        let is_coinbase = tx_idx == 0;

        let size_bytes = parsed.raw_bytes.len();
        let non_witness = parsed.non_witness_byte_count;
        let witness = parsed.witness_byte_count;
        let weight = non_witness * 4 + witness;
        let vbytes = (weight as f64 / 4.0).ceil();

        total_weight += weight;

        // Build vin
        let mut vin = Vec::new();
        let mut total_input_sats: u64 = 0;

        for (in_idx, input) in parsed.inputs.iter().enumerate() {
            let mut txid_display = input.txid;
            txid_display.reverse();

            let (prevout_info, input_script_type, input_address, witness_script_asm_val) = if is_coinbase {
                (
                    PrevoutInfo {
                        value_sats: 0,
                        script_pubkey_hex: String::new(),
                    },
                    "coinbase".to_string(),
                    None,
                    None,
                )
            } else {
               let tx_undo = undo_prevouts.get(tx_idx - 1).ok_or_else(|| {
    ErrorReport::new("INVALID_UNDO", &format!(
        "No undo entry for tx_idx {}", tx_idx
    ))
})?;
let prevout = tx_undo.get(in_idx).ok_or_else(|| {
    ErrorReport::new("INVALID_UNDO", &format!(
        "No undo prevout for tx_idx={} in_idx={} (undo has {} entries)",
        tx_idx, in_idx, tx_undo.len()
    ))
})?;
                total_input_sats += prevout.0;
                let prevout_script = &prevout.1;
                let ptype = script::classify_input_script(
                    &input.script_sig,
                    &input.witness,
                    prevout_script,
                );
                let paddr = address::derive_input_address(prevout_script, "mainnet");

                let ws_asm = if (ptype == "p2wsh" || ptype == "p2sh-p2wsh")
                    && !input.witness.is_empty()
                {
                    let last = &input.witness[input.witness.len() - 1];
                    Some(script::disassemble_script(last))
                } else {
                    None
                };

                (
                    PrevoutInfo {
                        value_sats: prevout.0,
                        script_pubkey_hex: hex::encode(prevout_script),
                    },
                    ptype.to_string(),
                    paddr,
                    ws_asm,
                )
            };

            let relative_tl = timelock::decode_relative_timelock(input.sequence);

            vin.push(VinEntry {
                txid: hex::encode(txid_display),
                vout: input.vout,
                sequence: input.sequence,
                script_sig_hex: hex::encode(&input.script_sig),
                script_asm: script::disassemble_script(&input.script_sig),
                witness: input.witness.iter().map(|w| hex::encode(w)).collect(),
                script_type: input_script_type,
                address: input_address,
                prevout: prevout_info,
                relative_timelock: relative_tl,
                witness_script_asm: witness_script_asm_val,
            });
        }

        let total_output_sats: u64 = parsed.outputs.iter().map(|o| o.value).sum();
        let fee_sats = if is_coinbase {
            0
        } else {
            total_input_sats.saturating_sub(total_output_sats)
        };
        if !is_coinbase {
            total_fees += fee_sats;
        }

        let fee_rate = if vbytes > 0.0 {
            fee_sats as f64 / vbytes
        } else {
            0.0
        };

        let sequences: Vec<u32> = parsed.inputs.iter().map(|i| i.sequence).collect();
        let rbf_signaling = timelock::detect_rbf(&sequences);
        let (locktime_type, locktime_value) = timelock::classify_locktime(parsed.locktime);

        // Build vout
        let mut vout = Vec::new();
        for (out_idx, output) in parsed.outputs.iter().enumerate() {
            let stype = script::classify_output_script(&output.script_pubkey);
            let addr = address::derive_address(stype, &output.script_pubkey, "mainnet");
            let script_asm = script::disassemble_script(&output.script_pubkey);

            *script_type_summary.entry(stype.to_string()).or_insert(0) += 1;

            let (op_hex, op_utf8, op_proto) = if stype == "op_return" {
                let decoded = script::decode_op_return(&output.script_pubkey);
                (Some(decoded.data_hex), Some(decoded.data_utf8), Some(decoded.protocol))
            } else {
                (None, None, None)
            };

            vout.push(VoutEntry {
                n: out_idx as u32,
                value_sats: output.value,
                script_pubkey_hex: hex::encode(&output.script_pubkey),
                script_asm,
                script_type: stype.to_string(),
                address: addr,
                op_return_data_hex: op_hex,
                op_return_data_utf8: op_utf8,
                op_return_protocol: op_proto,
            });
        }

        // Warnings
        let mut warnings = Vec::new();
        if fee_sats > 1_000_000 || fee_rate > 200.0 {
            warnings.push(Warning { code: "HIGH_FEE".to_string() });
        }
        if vout.iter().any(|v| v.script_type != "op_return" && v.value_sats < 546) {
            warnings.push(Warning { code: "DUST_OUTPUT".to_string() });
        }
        if vout.iter().any(|v| v.script_type == "unknown") {
            warnings.push(Warning { code: "UNKNOWN_OUTPUT_SCRIPT".to_string() });
        }
        if rbf_signaling {
            warnings.push(Warning { code: "RBF_SIGNALING".to_string() });
        }

        let segwit_savings = if parsed.is_segwit {
let weight_if_legacy = (non_witness + witness) * 4;
            let savings_pct = if weight_if_legacy > 0 {
                ((weight_if_legacy as f64 - weight as f64) / weight_if_legacy as f64) * 100.0
            } else {
                0.0
            };
            Some(SegwitSavings {
                witness_bytes: witness,
                non_witness_bytes: non_witness,
                total_bytes: size_bytes,
                weight_actual: weight,
                weight_if_legacy,
                savings_pct,
            })
        } else {
            None
        };

        transactions.push(TxReport {
            ok: true,
            network: "mainnet".to_string(),
            segwit: parsed.is_segwit,
            txid,
            wtxid,
            version: parsed.version,
            locktime: parsed.locktime,
            size_bytes,
            weight,
            vbytes,
            total_input_sats,
            total_output_sats,
            fee_sats,
            fee_rate_sat_vb: fee_rate,
            rbf_signaling,
            locktime_type: locktime_type.to_string(),
            locktime_value,
            segwit_savings,
            vin,
            vout,
            warnings,
        });
    }

    // Block stats
    let total_vbytes: f64 = transactions.iter().skip(1).map(|t| t.vbytes).sum();
    let avg_fee_rate = if total_vbytes > 0.0 {
        total_fees as f64 / total_vbytes
    } else {
        0.0
    };

    let coinbase_script_for_report = &parsed_txs[0].inputs[0].script_sig;

    let report = BlockReport {
        ok: true,
        mode: "block".to_string(),
        block_header: BlockHeader {
            merkle_root_valid,
            ..block_header
        },
        tx_count: parsed_txs.len(),
        coinbase: CoinbaseInfo {
            bip34_height,
            coinbase_script_hex: hex::encode(coinbase_script_for_report),
            total_output_sats: coinbase_total_output,
        },
        transactions,
        block_stats: BlockStats {
            total_fees_sats: total_fees,
            total_weight,
            avg_fee_rate_sat_vb: avg_fee_rate,
            script_type_summary,
        },
    };

    Ok(report)
}

fn parse_block_header(header: &[u8]) -> Result<BlockHeader, ErrorReport> {
    if header.len() < 80 {
        return Err(ErrorReport::new("INVALID_BLOCK", "Header too short"));
    }

    let version = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);

    let mut prev_hash = header[4..36].to_vec();
    prev_hash.reverse();
    let prev_block_hash = hex::encode(&prev_hash);

    let mut merkle = header[36..68].to_vec();
    merkle.reverse();
    let merkle_root = hex::encode(&merkle);

    let timestamp = u32::from_le_bytes([header[68], header[69], header[70], header[71]]);
    let bits_raw = u32::from_le_bytes([header[72], header[73], header[74], header[75]]);
    let bits = format!("{:08x}", bits_raw);
    let nonce = u32::from_le_bytes([header[76], header[77], header[78], header[79]]);

    let block_hash_raw = hash::double_sha256(header);
    let mut block_hash_display = block_hash_raw.to_vec();
    block_hash_display.reverse();
    let block_hash = hex::encode(&block_hash_display);

    Ok(BlockHeader {
        version,
        prev_block_hash,
        merkle_root,
        merkle_root_valid: false,
        timestamp,
        bits,
        nonce,
        block_hash,
    })
}

/// Parse a transaction from within a block's bytes, advancing the offset.
fn parse_tx_from_block(block_bytes: &[u8], offset: &mut usize) -> Result<ParsedTx, ErrorReport> {
    let start = *offset;

    if *offset + 4 > block_bytes.len() {
        return Err(ErrorReport::new("INVALID_TX", "Transaction truncated at version"));
    }

    // Version
    *offset += 4;

    // Check segwit
    let is_segwit = *offset + 2 <= block_bytes.len()
        && block_bytes[*offset] == 0x00
        && block_bytes[*offset + 1] == 0x01;

    if is_segwit {
        *offset += 2;
    }

    // Input count
    let (input_count, new_offset) = parser::read_varint(block_bytes, *offset)
        .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
    *offset = new_offset;

    // Skip inputs
    for _ in 0..input_count {
        if *offset + 36 > block_bytes.len() {
            return Err(ErrorReport::new("INVALID_TX", "Input truncated"));
        }
        *offset += 36; // txid (32) + vout (4)
        let (script_len, new_offset) = parser::read_varint(block_bytes, *offset)
            .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
        *offset = new_offset;
        if *offset + script_len as usize + 4 > block_bytes.len() {
            return Err(ErrorReport::new("INVALID_TX", "Input scriptSig/sequence truncated"));
        }
        *offset += script_len as usize + 4; // script + sequence
    }

    // Output count
    let (output_count, new_offset) = parser::read_varint(block_bytes, *offset)
        .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
    *offset = new_offset;

    // Skip outputs
    for _ in 0..output_count {
        if *offset + 8 > block_bytes.len() {
            return Err(ErrorReport::new("INVALID_TX", "Output truncated"));
        }
        *offset += 8; // value
        let (script_len, new_offset) = parser::read_varint(block_bytes, *offset)
            .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
        *offset = new_offset;
        if *offset + script_len as usize > block_bytes.len() {
            return Err(ErrorReport::new("INVALID_TX", "Output scriptPubKey truncated"));
        }
        *offset += script_len as usize;
    }

    // Skip witness if segwit
    if is_segwit {
        for _ in 0..input_count {
            let (item_count, new_offset) = parser::read_varint(block_bytes, *offset)
                .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
            *offset = new_offset;
            for _ in 0..item_count {
                let (item_len, new_offset) = parser::read_varint(block_bytes, *offset)
                    .map_err(|e| ErrorReport::new("INVALID_TX", &e))?;
                *offset = new_offset;
                if *offset + item_len as usize > block_bytes.len() {
                    return Err(ErrorReport::new("INVALID_TX", "Witness item truncated"));
                }
                *offset += item_len as usize;
            }
        }
    }

    // Locktime
    if *offset + 4 > block_bytes.len() {
        return Err(ErrorReport::new("INVALID_TX", "Locktime truncated"));
    }
    *offset += 4;

    let tx_bytes = &block_bytes[start..*offset];
    parser::parse_transaction(tx_bytes).map_err(|e| ErrorReport::new("INVALID_TX", &e))
}

/// Decode BIP34 block height from coinbase scriptSig.
fn decode_bip34_height(script_sig: &[u8]) -> u64 {
    if script_sig.is_empty() {
        return 0;
    }

    let len_byte = script_sig[0] as usize;
    if len_byte == 0 || len_byte > 8 || script_sig.len() < 1 + len_byte {
        return 0;
    }

    let mut height: u64 = 0;
    for i in 0..len_byte {
        height |= (script_sig[1 + i] as u64) << (8 * i);
    }

    height
}

/// Read a variable-length integer (base-128 encoding used in undo data / chainstate).
fn read_varint_128(data: &[u8], offset: usize) -> Result<(u64, usize), String> {
    let mut n: u64 = 0;
    let mut pos = offset;
    loop {
        if pos >= data.len() {
            return Err("Unexpected end of data reading varint128".to_string());
        }
        let byte = data[pos] as u64;
        pos += 1;
        n = (n << 7) | (byte & 0x7F);
        if byte & 0x80 != 0 {
            n += 1;
        } else {
            break;
        }
    }
    Ok((n, pos))
}

/// Decompress a Bitcoin Core compressed amount.
fn decompress_amount(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    let mut x = x - 1;
    let e = (x % 10) as u32;
    x /= 10;
    let n = if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        x * 10 + d
    } else {
        x + 1
    };
    n * 10u64.pow(e)
}

/// Read a compressed script from undo data.
fn read_compressed_script(data: &[u8], offset: usize) -> Result<(Vec<u8>, usize), String> {
    let (n_size, new_offset) = read_varint_128(data, offset)?;
    let mut pos = new_offset;

    match n_size {
        0 => {
            // P2PKH: reconstruct OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
            if pos + 20 > data.len() {
                return Err("Undo data truncated for P2PKH script".to_string());
            }
            let hash = &data[pos..pos + 20];
            pos += 20;
            let mut script = vec![0x76, 0xa9, 0x14];
            script.extend_from_slice(hash);
            script.push(0x88);
            script.push(0xac);
            Ok((script, pos))
        }
        1 => {
            // P2SH: reconstruct OP_HASH160 <20-byte-hash> OP_EQUAL
            if pos + 20 > data.len() {
                return Err("Undo data truncated for P2SH script".to_string());
            }
            let hash = &data[pos..pos + 20];
            pos += 20;
            let mut script = vec![0xa9, 0x14];
            script.extend_from_slice(hash);
            script.push(0x87);
            Ok((script, pos))
        }
        2 | 3 => {
            // Compressed public key (33 bytes)
            if pos + 32 > data.len() {
                return Err("Undo data truncated for compressed pubkey".to_string());
            }
            let mut pubkey = vec![n_size as u8]; // 0x02 or 0x03
            pubkey.extend_from_slice(&data[pos..pos + 32]);
            pos += 32;
            let mut script = vec![0x21]; // PUSH 33 bytes
            script.extend_from_slice(&pubkey);
            script.push(0xac); // OP_CHECKSIG
            Ok((script, pos))
        }
        4 | 5 => {
            // Uncompressed pubkey stored as x-coordinate
            if pos + 32 > data.len() {
                return Err("Undo data truncated for uncompressed pubkey".to_string());
            }
            let prefix = if n_size == 4 { 0x02u8 } else { 0x03u8 };
            let mut pubkey = vec![prefix];
            pubkey.extend_from_slice(&data[pos..pos + 32]);
            pos += 32;
            let mut script = vec![0x21];
            script.extend_from_slice(&pubkey);
            script.push(0xac);
            Ok((script, pos))
        }
        n if n >= 6 => {
            // Raw script: length = nSize - 6
            let script_len = (n - 6) as usize;
            if pos + script_len > data.len() {
                return Err(format!(
                    "Undo data truncated for raw script: need {} bytes at offset {}, have {}",
                    script_len, pos, data.len()
                ));
            }
            let script = data[pos..pos + script_len].to_vec();
            pos += script_len;
            Ok((script, pos))
        }
        _ => Err(format!("Unknown nSize: {}", n_size)),
    }
}

/// Parse a single undo record (one per block).
/// Format:
///   CompactSize: number of transaction undo entries
///   For each tx undo entry:
///     CompactSize: number of inputs (spent outputs)
///     For each input:
///       varint128: nCode = height * 2 + coinbase_flag
///       if height > 0: varint128: version
///       varint128: compressed amount
///       compressed script (varint128 nSize + raw bytes)
fn parse_undo_record(
    undo_bytes: &[u8],
    parsed_txs: &[ParsedTx],
) -> Result<Vec<Vec<(u64, Vec<u8>)>>, ErrorReport> {
    let mut all_prevouts = Vec::new();
    let mut pos = 0;
    
    // Read number of transaction undo entries (CompactSize)
    let (tx_undo_count, new_pos) = parser::read_varint(undo_bytes, pos)
        .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
    pos = new_pos;

    // Iterate over matching transactions (skip coinbase)
    for (tx_idx, tx) in parsed_txs.iter().skip(1).enumerate() {
        if tx_idx >= tx_undo_count as usize {
             return Err(ErrorReport::new("INVALID_UNDO", &format!("Undo data insufficient: have {}, need {}", tx_undo_count, parsed_txs.len() - 1)));
        }

        // Read number of spent outputs for this tx (CompactSize)
        let (undo_input_count, new_pos) = parser::read_varint(undo_bytes, pos)
            .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
        pos = new_pos;

        if undo_input_count as usize != tx.inputs.len() {
             return Err(ErrorReport::new("INVALID_UNDO", &format!("Input count mismatch at Tx {}: Block has {}, Undo has {}", tx_idx, tx.inputs.len(), undo_input_count)));
        }

        let mut tx_prevouts = Vec::new();
        for _ in 0..undo_input_count {
            // Read nCode: height * 2 + coinbase_flag (varint128)
            let (n_code, new_pos) = read_varint_128(undo_bytes, pos)
                .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
            pos = new_pos;

            let height = n_code >> 1;

            // If height > 0, read version (varint128)
            if height > 0 {
                let (_, new_pos) = read_varint_128(undo_bytes, pos)
                    .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
                pos = new_pos;
            }

            // Read compressed amount (varint128)
            let (compressed_amount, new_pos) = read_varint_128(undo_bytes, pos)
                .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
            pos = new_pos;
            let amount = decompress_amount(compressed_amount);

            // Read compressed script
            let (script, new_pos) = read_compressed_script(undo_bytes, pos)
                .map_err(|e| ErrorReport::new("INVALID_UNDO", &e))?;
            pos = new_pos;

            tx_prevouts.push((amount, script));
        }
        all_prevouts.push(tx_prevouts);
    }

    Ok(all_prevouts)
}
