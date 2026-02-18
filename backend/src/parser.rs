use crate::types::{ParsedInput, ParsedOutput, ParsedTx};

/// Read a Bitcoin CompactSize (varint) from bytes at offset.
/// Returns (value, new_offset).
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

fn read_u32_le(data: &[u8], offset: usize) -> Result<(u32, usize), String> {
    if offset + 4 > data.len() {
        return Err("Unexpected end of data reading u32".to_string());
    }
    let val = u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    Ok((val, offset + 4))
}

fn read_i32_le(data: &[u8], offset: usize) -> Result<(i32, usize), String> {
    if offset + 4 > data.len() {
        return Err("Unexpected end of data reading i32".to_string());
    }
    let val = i32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    Ok((val, offset + 4))
}

fn read_u64_le(data: &[u8], offset: usize) -> Result<(u64, usize), String> {
    if offset + 8 > data.len() {
        return Err("Unexpected end of data reading u64".to_string());
    }
    let val = u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ]);
    Ok((val, offset + 8))
}

fn read_bytes(data: &[u8], offset: usize, len: usize) -> Result<(Vec<u8>, usize), String> {
    if offset + len > data.len() {
        return Err(format!(
            "Unexpected end of data reading {} bytes at offset {}",
            len, offset
        ));
    }
    Ok((data[offset..offset + len].to_vec(), offset + len))
}

/// Parse a raw Bitcoin transaction from bytes.
pub fn parse_transaction(raw_bytes: &[u8]) -> Result<ParsedTx, String> {
    if raw_bytes.len() < 10 {
        return Err("Transaction too short".to_string());
    }

    let mut offset = 0;

    // Version (4 bytes)
    let (version, new_offset) = read_i32_le(raw_bytes, offset)?;
    offset = new_offset;

    // Check for SegWit marker + flag
    let is_segwit = offset + 2 <= raw_bytes.len()
        && raw_bytes[offset] == 0x00
        && raw_bytes[offset + 1] == 0x01;

    if is_segwit {
        offset += 2; // skip marker + flag
    }

    // Input count
    let (input_count, new_offset) = read_varint(raw_bytes, offset)?;
    offset = new_offset;

    // Parse inputs
    let mut inputs = Vec::with_capacity(input_count as usize);
    for _ in 0..input_count {
        let (txid_bytes, new_offset) = read_bytes(raw_bytes, offset, 32)?;
        offset = new_offset;

        let mut txid = [0u8; 32];
        txid.copy_from_slice(&txid_bytes);

        let (vout, new_offset) = read_u32_le(raw_bytes, offset)?;
        offset = new_offset;

        let (script_len, new_offset) = read_varint(raw_bytes, offset)?;
        offset = new_offset;

        let (script_sig, new_offset) = read_bytes(raw_bytes, offset, script_len as usize)?;
        offset = new_offset;

        let (sequence, new_offset) = read_u32_le(raw_bytes, offset)?;
        offset = new_offset;

        inputs.push(ParsedInput {
            txid,
            vout,
            script_sig,
            sequence,
            witness: Vec::new(),
        });
    }

    // Output count
    let (output_count, new_offset) = read_varint(raw_bytes, offset)?;
    offset = new_offset;

    // Parse outputs
    let mut outputs = Vec::with_capacity(output_count as usize);
    for _ in 0..output_count {
        let (value, new_offset) = read_u64_le(raw_bytes, offset)?;
        offset = new_offset;

        let (script_len, new_offset) = read_varint(raw_bytes, offset)?;
        offset = new_offset;

        let (script_pubkey, new_offset) = read_bytes(raw_bytes, offset, script_len as usize)?;
        offset = new_offset;

        outputs.push(ParsedOutput {
            value,
            script_pubkey,
        });
    }

    // Parse witness data if SegWit
    if is_segwit {
        for input in inputs.iter_mut() {
            let (item_count, new_offset) = read_varint(raw_bytes, offset)?;
            offset = new_offset;

            let mut witness_items = Vec::with_capacity(item_count as usize);
            for _ in 0..item_count {
                let (item_len, new_offset) = read_varint(raw_bytes, offset)?;
                offset = new_offset;

                let (item_data, new_offset) =
                    read_bytes(raw_bytes, offset, item_len as usize)?;
                offset = new_offset;

                witness_items.push(item_data);
            }
            input.witness = witness_items;
        }
    }

    // Locktime (4 bytes)
    let (locktime, new_offset) = read_u32_le(raw_bytes, offset)?;
    offset = new_offset;

    if offset != raw_bytes.len() {
        return Err(format!(
            "Unexpected trailing bytes: parsed {} of {} bytes",
            offset,
            raw_bytes.len()
        ));
    }

    // Build non-witness serialization for txid computation
    let non_witness_bytes = build_non_witness_serialization(version, &inputs, &outputs, locktime);
    let non_witness_byte_count = non_witness_bytes.len();

    // Witness byte count = total - non_witness
    // For segwit: marker(1) + flag(1) + all witness stack data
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
