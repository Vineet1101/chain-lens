use bitcoin::address::Address;
use bitcoin::script::ScriptBuf;
use bitcoin::Network;

/// Derive a Bitcoin address from scriptPubKey bytes and its classified type.
/// Uses rust-bitcoin's Address::from_script for robust address derivation.
pub fn derive_address(script_type: &str, script: &[u8], _network: &str) -> Option<String> {
    // Only derive addresses for recognized types
    match script_type {
        "p2pkh" | "p2sh" | "p2wpkh" | "p2wsh" | "p2tr" => {}
        _ => return None,
    }

    let script_buf = ScriptBuf::from(script.to_vec());
    let network = Network::Bitcoin; // mainnet

    Address::from_script(&script_buf, network)
        .ok()
        .map(|addr| addr.to_string())
}

/// Derive address for an input from its prevout scriptPubKey
pub fn derive_input_address(prevout_script: &[u8], network: &str) -> Option<String> {
    let script_type = crate::script::classify_output_script(prevout_script);
    derive_address(script_type, prevout_script, network)
}
