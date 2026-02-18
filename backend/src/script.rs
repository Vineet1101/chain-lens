use crate::types::OpReturnUtf8;

// ---------------------------------------------------------------------------
// Output script type classification
// ---------------------------------------------------------------------------

pub fn classify_output_script(script: &[u8]) -> &'static str {
    let len = script.len();

    // P2PKH: OP_DUP OP_HASH160 OP_PUSHBYTES_20 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    // 76 a9 14 <20> 88 ac  = 25 bytes
    if len == 25 && script[0] == 0x76 && script[1] == 0xa9 && script[2] == 0x14
        && script[23] == 0x88 && script[24] == 0xac
    {
        return "p2pkh";
    }

    // P2SH: OP_HASH160 OP_PUSHBYTES_20 <20 bytes> OP_EQUAL
    // a9 14 <20> 87  = 23 bytes
    if len == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        return "p2sh";
    }

    // P2WPKH: OP_0 OP_PUSHBYTES_20 <20 bytes>
    // 00 14 <20>  = 22 bytes
    if len == 22 && script[0] == 0x00 && script[1] == 0x14 {
        return "p2wpkh";
    }

    // P2WSH: OP_0 OP_PUSHBYTES_32 <32 bytes>
    // 00 20 <32>  = 34 bytes
    if len == 34 && script[0] == 0x00 && script[1] == 0x20 {
        return "p2wsh";
    }

    // P2TR: OP_1 OP_PUSHBYTES_32 <32 bytes>
    // 51 20 <32>  = 34 bytes
    if len == 34 && script[0] == 0x51 && script[1] == 0x20 {
        return "p2tr";
    }

    // OP_RETURN: starts with 0x6a
    if len >= 1 && script[0] == 0x6a {
        return "op_return";
    }

    "unknown"
}

// ---------------------------------------------------------------------------
// Input script type classification
// ---------------------------------------------------------------------------

pub fn classify_input_script(
    script_sig: &[u8],
    witness: &[Vec<u8>],
    prevout_script: &[u8],
) -> &'static str {
    let prevout_type = classify_output_script(prevout_script);

    match prevout_type {
        "p2pkh" => "p2pkh",
        "p2wpkh" => "p2wpkh",
        "p2wsh" => "p2wsh",
        "p2tr" => {
            // Keypath: exactly 1 witness item (64 or 65 bytes — just the signature)
            // Scriptpath: more witness items (script + control block, etc.)
            if witness.len() == 1 && (witness[0].len() == 64 || witness[0].len() == 65) {
                "p2tr_keypath"
            } else {
                "p2tr_scriptpath"
            }
        }
        "p2sh" => {
            // Nested SegWit: check if the redeemScript in scriptSig is a witness program
            // P2SH-P2WPKH: scriptSig is PUSH <00 14 <20-byte-hash>>
            // P2SH-P2WSH: scriptSig is PUSH <00 20 <32-byte-hash>>
            if let Some(redeem_script) = extract_p2sh_redeem_script(script_sig) {
                if redeem_script.len() == 22
                    && redeem_script[0] == 0x00
                    && redeem_script[1] == 0x14
                {
                    return "p2sh-p2wpkh";
                }
                if redeem_script.len() == 34
                    && redeem_script[0] == 0x00
                    && redeem_script[1] == 0x20
                {
                    return "p2sh-p2wsh";
                }
            }
            "unknown"
        }
        _ => "unknown",
    }
}

/// Extract the redeemScript from a P2SH scriptSig.
/// P2SH scriptSig typically ends with a single push of the redeemScript.
/// We extract the last push data item.
fn extract_p2sh_redeem_script(script_sig: &[u8]) -> Option<Vec<u8>> {
    if script_sig.is_empty() {
        return None;
    }

    // Walk through the script to find the last push
    let mut offset = 0;
    let mut last_push: Option<Vec<u8>> = None;

    while offset < script_sig.len() {
        let opcode = script_sig[offset];
        offset += 1;

        if opcode == 0x00 {
            last_push = Some(vec![]);
        } else if opcode >= 0x01 && opcode <= 0x4b {
            let len = opcode as usize;
            if offset + len > script_sig.len() {
                return None;
            }
            last_push = Some(script_sig[offset..offset + len].to_vec());
            offset += len;
        } else if opcode == 0x4c {
            // OP_PUSHDATA1
            if offset >= script_sig.len() {
                return None;
            }
            let len = script_sig[offset] as usize;
            offset += 1;
            if offset + len > script_sig.len() {
                return None;
            }
            last_push = Some(script_sig[offset..offset + len].to_vec());
            offset += len;
        } else if opcode == 0x4d {
            // OP_PUSHDATA2
            if offset + 2 > script_sig.len() {
                return None;
            }
            let len = u16::from_le_bytes([script_sig[offset], script_sig[offset + 1]]) as usize;
            offset += 2;
            if offset + len > script_sig.len() {
                return None;
            }
            last_push = Some(script_sig[offset..offset + len].to_vec());
            offset += len;
        } else if opcode == 0x4e {
            // OP_PUSHDATA4
            if offset + 4 > script_sig.len() {
                return None;
            }
            let len = u32::from_le_bytes([
                script_sig[offset],
                script_sig[offset + 1],
                script_sig[offset + 2],
                script_sig[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + len > script_sig.len() {
                return None;
            }
            last_push = Some(script_sig[offset..offset + len].to_vec());
            offset += len;
        } else {
            // Non-push opcode
            last_push = None;
        }
    }

    last_push
}

// ---------------------------------------------------------------------------
// Script disassembly
// ---------------------------------------------------------------------------

/// Full opcode name lookup table
fn opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0x00 => "OP_0",
        // 0x01..=0x4b are push data (handled separately)
        0x4c => "OP_PUSHDATA1",
        0x4d => "OP_PUSHDATA2",
        0x4e => "OP_PUSHDATA4",
        0x4f => "OP_1NEGATE",
        0x50 => "OP_RESERVED",
        0x51 => "OP_1",
        0x52 => "OP_2",
        0x53 => "OP_3",
        0x54 => "OP_4",
        0x55 => "OP_5",
        0x56 => "OP_6",
        0x57 => "OP_7",
        0x58 => "OP_8",
        0x59 => "OP_9",
        0x5a => "OP_10",
        0x5b => "OP_11",
        0x5c => "OP_12",
        0x5d => "OP_13",
        0x5e => "OP_14",
        0x5f => "OP_15",
        0x60 => "OP_16",
        0x61 => "OP_NOP",
        0x62 => "OP_VER",
        0x63 => "OP_IF",
        0x64 => "OP_NOTIF",
        0x65 => "OP_VERIF",
        0x66 => "OP_VERNOTIF",
        0x67 => "OP_ELSE",
        0x68 => "OP_ENDIF",
        0x69 => "OP_VERIFY",
        0x6a => "OP_RETURN",
        0x6b => "OP_TOALTSTACK",
        0x6c => "OP_FROMALTSTACK",
        0x6d => "OP_2DROP",
        0x6e => "OP_2DUP",
        0x6f => "OP_3DUP",
        0x70 => "OP_2OVER",
        0x71 => "OP_2ROT",
        0x72 => "OP_2SWAP",
        0x73 => "OP_IFDUP",
        0x74 => "OP_DEPTH",
        0x75 => "OP_DROP",
        0x76 => "OP_DUP",
        0x77 => "OP_NIP",
        0x78 => "OP_OVER",
        0x79 => "OP_PICK",
        0x7a => "OP_ROLL",
        0x7b => "OP_ROT",
        0x7c => "OP_SWAP",
        0x7d => "OP_TUCK",
        0x7e => "OP_CAT",
        0x7f => "OP_SUBSTR",
        0x80 => "OP_LEFT",
        0x81 => "OP_RIGHT",
        0x82 => "OP_SIZE",
        0x83 => "OP_INVERT",
        0x84 => "OP_AND",
        0x85 => "OP_OR",
        0x86 => "OP_XOR",
        0x87 => "OP_EQUAL",
        0x88 => "OP_EQUALVERIFY",
        0x89 => "OP_RESERVED1",
        0x8a => "OP_RESERVED2",
        0x8b => "OP_1ADD",
        0x8c => "OP_1SUB",
        0x8d => "OP_2MUL",
        0x8e => "OP_2DIV",
        0x8f => "OP_NEGATE",
        0x90 => "OP_ABS",
        0x91 => "OP_NOT",
        0x92 => "OP_0NOTEQUAL",
        0x93 => "OP_ADD",
        0x94 => "OP_SUB",
        0x95 => "OP_MUL",
        0x96 => "OP_DIV",
        0x97 => "OP_MOD",
        0x98 => "OP_LSHIFT",
        0x99 => "OP_RSHIFT",
        0x9a => "OP_BOOLAND",
        0x9b => "OP_BOOLOR",
        0x9c => "OP_NUMEQUAL",
        0x9d => "OP_NUMEQUALVERIFY",
        0x9e => "OP_NUMNOTEQUAL",
        0x9f => "OP_LESSTHAN",
        0xa0 => "OP_GREATERTHAN",
        0xa1 => "OP_LESSTHANOREQUAL",
        0xa2 => "OP_GREATERTHANOREQUAL",
        0xa3 => "OP_MIN",
        0xa4 => "OP_MAX",
        0xa5 => "OP_WITHIN",
        0xa6 => "OP_RIPEMD160",
        0xa7 => "OP_SHA1",
        0xa8 => "OP_SHA256",
        0xa9 => "OP_HASH160",
        0xaa => "OP_HASH256",
        0xab => "OP_CODESEPARATOR",
        0xac => "OP_CHECKSIG",
        0xad => "OP_CHECKSIGVERIFY",
        0xae => "OP_CHECKMULTISIG",
        0xaf => "OP_CHECKMULTISIGVERIFY",
        0xb0 => "OP_NOP1",
        0xb1 => "OP_CHECKLOCKTIMEVERIFY",
        0xb2 => "OP_CHECKSEQUENCEVERIFY",
        0xb3 => "OP_NOP4",
        0xb4 => "OP_NOP5",
        0xb5 => "OP_NOP6",
        0xb6 => "OP_NOP7",
        0xb7 => "OP_NOP8",
        0xb8 => "OP_NOP9",
        0xb9 => "OP_NOP10",
        0xba => "OP_CHECKSIGADD",
        _ => "",  // Will be handled as OP_UNKNOWN
    }
}

pub fn disassemble_script(script: &[u8]) -> String {
    if script.is_empty() {
        return String::new();
    }

    let mut parts: Vec<String> = Vec::new();
    let mut offset = 0;

    while offset < script.len() {
        let opcode = script[offset];
        offset += 1;

        if opcode == 0x00 {
            parts.push("OP_0".to_string());
        } else if opcode >= 0x01 && opcode <= 0x4b {
            let len = opcode as usize;
            if offset + len > script.len() {
                parts.push(format!("OP_PUSHBYTES_{} <INVALID>", len));
                break;
            }
            let data = hex::encode(&script[offset..offset + len]);
            parts.push(format!("OP_PUSHBYTES_{} {}", len, data));
            offset += len;
        } else if opcode == 0x4c {
            // OP_PUSHDATA1
            if offset >= script.len() {
                parts.push("OP_PUSHDATA1 <INVALID>".to_string());
                break;
            }
            let len = script[offset] as usize;
            offset += 1;
            if offset + len > script.len() {
                parts.push("OP_PUSHDATA1 <INVALID>".to_string());
                break;
            }
            let data = hex::encode(&script[offset..offset + len]);
            parts.push(format!("OP_PUSHDATA1 {}", data));
            offset += len;
        } else if opcode == 0x4d {
            // OP_PUSHDATA2
            if offset + 2 > script.len() {
                parts.push("OP_PUSHDATA2 <INVALID>".to_string());
                break;
            }
            let len = u16::from_le_bytes([script[offset], script[offset + 1]]) as usize;
            offset += 2;
            if offset + len > script.len() {
                parts.push("OP_PUSHDATA2 <INVALID>".to_string());
                break;
            }
            let data = hex::encode(&script[offset..offset + len]);
            parts.push(format!("OP_PUSHDATA2 {}", data));
            offset += len;
        } else if opcode == 0x4e {
            // OP_PUSHDATA4
            if offset + 4 > script.len() {
                parts.push("OP_PUSHDATA4 <INVALID>".to_string());
                break;
            }
            let len = u32::from_le_bytes([
                script[offset],
                script[offset + 1],
                script[offset + 2],
                script[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + len > script.len() {
                parts.push("OP_PUSHDATA4 <INVALID>".to_string());
                break;
            }
            let data = hex::encode(&script[offset..offset + len]);
            parts.push(format!("OP_PUSHDATA4 {}", data));
            offset += len;
        } else {
            let name = opcode_name(opcode);
            if name.is_empty() {
                parts.push(format!("OP_UNKNOWN_0x{:02x}", opcode));
            } else {
                parts.push(name.to_string());
            }
        }
    }

    parts.join(" ")
}

// ---------------------------------------------------------------------------
// OP_RETURN data decoding
// ---------------------------------------------------------------------------

pub struct OpReturnDecoded {
    pub data_hex: String,
    pub data_utf8: OpReturnUtf8,
    pub protocol: String,
}

/// Decode OP_RETURN payload: extract all data pushes after OP_RETURN.
pub fn decode_op_return(script: &[u8]) -> OpReturnDecoded {
    // script[0] should be 0x6a (OP_RETURN).
    // Walk the remaining bytes to extract push data.
    if script.is_empty() || script[0] != 0x6a {
        return OpReturnDecoded {
            data_hex: String::new(),
            data_utf8: OpReturnUtf8::Valid(String::new()),
            protocol: "unknown".to_string(),
        };
    }

    let mut offset = 1; // skip OP_RETURN
    let mut all_data = Vec::new();

    while offset < script.len() {
        let opcode = script[offset];
        offset += 1;

        let push_data = if opcode == 0x00 {
            // OP_0 pushes empty
            vec![]
        } else if opcode >= 0x01 && opcode <= 0x4b {
            let len = opcode as usize;
            if offset + len > script.len() {
                break;
            }
            let data = script[offset..offset + len].to_vec();
            offset += len;
            data
        } else if opcode == 0x4c {
            // OP_PUSHDATA1
            if offset >= script.len() {
                break;
            }
            let len = script[offset] as usize;
            offset += 1;
            if offset + len > script.len() {
                break;
            }
            let data = script[offset..offset + len].to_vec();
            offset += len;
            data
        } else if opcode == 0x4d {
            // OP_PUSHDATA2
            if offset + 2 > script.len() {
                break;
            }
            let len =
                u16::from_le_bytes([script[offset], script[offset + 1]]) as usize;
            offset += 2;
            if offset + len > script.len() {
                break;
            }
            let data = script[offset..offset + len].to_vec();
            offset += len;
            data
        } else if opcode == 0x4e {
            // OP_PUSHDATA4
            if offset + 4 > script.len() {
                break;
            }
            let len = u32::from_le_bytes([
                script[offset],
                script[offset + 1],
                script[offset + 2],
                script[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + len > script.len() {
                break;
            }
            let data = script[offset..offset + len].to_vec();
            offset += len;
            data
        } else {
            // Non-push opcode in OP_RETURN — stop
            break;
        };

        all_data.extend_from_slice(&push_data);
    }

    let data_hex = hex::encode(&all_data);

    let data_utf8 = match std::str::from_utf8(&all_data) {
        Ok(s) => OpReturnUtf8::Valid(s.to_string()),
        Err(_) => OpReturnUtf8::Invalid,
    };

    let protocol = if data_hex.starts_with("6f6d6e69") {
        "omni".to_string()
    } else if data_hex.starts_with("0109f91102") {
        "opentimestamps".to_string()
    } else {
        "unknown".to_string()
    };

    OpReturnDecoded {
        data_hex,
        data_utf8,
        protocol,
    }
}
