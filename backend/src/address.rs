/// Derive a Bitcoin address from scriptPubKey bytes and its classified type.
pub fn derive_address(script_type: &str, script: &[u8], _network: &str) -> Option<String> {
    match script_type {
        "p2pkh" => {
            // Hash is at bytes 3..23
            if script.len() < 23 {
                return None;
            }
            let hash = &script[3..23];
            Some(base58check_encode(0x00, hash))
        }
        "p2sh" => {
            // Hash is at bytes 2..22
            if script.len() < 22 {
                return None;
            }
            let hash = &script[2..22];
            Some(base58check_encode(0x05, hash))
        }
        "p2wpkh" => {
            // Witness program is at bytes 2..22 (20 bytes)
            if script.len() < 22 {
                return None;
            }
            let program = &script[2..22];
            encode_segwit_address("bc", 0, program)
        }
        "p2wsh" => {
            // Witness program is at bytes 2..34 (32 bytes)
            if script.len() < 34 {
                return None;
            }
            let program = &script[2..34];
            encode_segwit_address("bc", 0, program)
        }
        "p2tr" => {
            // Witness program is at bytes 2..34 (32 bytes)
            if script.len() < 34 {
                return None;
            }
            let program = &script[2..34];
            encode_segwit_address("bc", 1, program)
        }
        _ => None,
    }
}

/// Derive address for an input from its prevout scriptPubKey
pub fn derive_input_address(prevout_script: &[u8], network: &str) -> Option<String> {
    let script_type = crate::script::classify_output_script(prevout_script);
    derive_address(script_type, prevout_script, network)
}

/// Base58Check encoding with a version byte.
fn base58check_encode(version: u8, payload: &[u8]) -> String {
    let mut data = Vec::with_capacity(1 + payload.len());
    data.push(version);
    data.extend_from_slice(payload);
    bs58::encode(&data).with_check().into_string()
}

/// Encode a segwit address using bech32 (v0) or bech32m (v1+).
fn encode_segwit_address(hrp: &str, witness_version: u8, program: &[u8]) -> Option<String> {
    use bech32::Hrp;

    let hrp = Hrp::parse(hrp).ok()?;

    // Convert program bytes to 5-bit groups
    let data_5bit = convert_bits_8_to_5(program)?;

    // Prepend the witness version byte (already a 5-bit value)
    let mut witness_data: Vec<u8> = Vec::with_capacity(1 + data_5bit.len());
    witness_data.push(witness_version);
    witness_data.extend_from_slice(&data_5bit);

    if witness_version == 0 {
        // Bech32 for v0
        let encoded = bech32::encode::<bech32::Bech32>(hrp, &witness_data).ok()?;
        Some(encoded)
    } else {
        // Bech32m for v1+
        let encoded = bech32::encode::<bech32::Bech32m>(hrp, &witness_data).ok()?;
        Some(encoded)
    }
}

/// Convert 8-bit bytes to 5-bit groups (for bech32 encoding)
fn convert_bits_8_to_5(data: &[u8]) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;

    for &byte in data {
        acc = (acc << 8) | (byte as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(((acc >> bits) & 0x1f) as u8);
        }
    }

    // Pad remaining bits
    if bits > 0 {
        result.push(((acc << (5 - bits)) & 0x1f) as u8);
    }

    Some(result)
}
