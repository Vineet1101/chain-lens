use serde::{Serialize, Serializer};

// ---------------------------------------------------------------------------
// Top-level transaction report
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct TxReport {
    pub ok: bool,
    pub network: String,
    pub segwit: bool,
    pub txid: String,
    pub wtxid: Option<String>,
    pub version: i32,
    pub locktime: u32,
    pub size_bytes: usize,
    pub weight: usize,
    #[serde(serialize_with = "serialize_vbytes")]
    pub vbytes: f64,
    pub total_input_sats: u64,
    pub total_output_sats: u64,
    pub fee_sats: u64,
    #[serde(serialize_with = "serialize_fee_rate")]
    pub fee_rate_sat_vb: f64,
    pub rbf_signaling: bool,
    pub locktime_type: String,
    pub locktime_value: u32,
    pub segwit_savings: Option<SegwitSavings>,
    pub vin: Vec<VinEntry>,
    pub vout: Vec<VoutEntry>,
    pub warnings: Vec<Warning>,
}

fn serialize_vbytes<S: Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
    // vbytes should be an integer (ceil of weight/4)
    s.serialize_u64(*val as u64)
}

fn serialize_fee_rate<S: Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
    // Round to 2 decimal places
    let rounded = (*val * 100.0).round() / 100.0;
    s.serialize_f64(rounded)
}

// ---------------------------------------------------------------------------
// SegWit savings analysis
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct SegwitSavings {
    pub witness_bytes: usize,
    pub non_witness_bytes: usize,
    pub total_bytes: usize,
    pub weight_actual: usize,
    pub weight_if_legacy: usize,
    #[serde(serialize_with = "serialize_savings_pct")]
    pub savings_pct: f64,
}

fn serialize_savings_pct<S: Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
    let rounded = (*val * 100.0).round() / 100.0;
    s.serialize_f64(rounded)
}

// ---------------------------------------------------------------------------
// Input entry
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct VinEntry {
    pub txid: String,
    pub vout: u32,
    pub sequence: u32,
    pub script_sig_hex: String,
    pub script_asm: String,
    pub witness: Vec<String>,
    pub script_type: String,
    pub address: Option<String>,
    pub prevout: PrevoutInfo,
    pub relative_timelock: RelativeTimelock,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness_script_asm: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PrevoutInfo {
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

// ---------------------------------------------------------------------------
// Output entry
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct VoutEntry {
    pub n: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
    pub script_asm: String,
    pub script_type: String,
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_data_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_data_utf8: Option<OpReturnUtf8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_return_protocol: Option<String>,
}

/// Wrapper to allow serializing as either a string or null
#[derive(Debug)]
pub enum OpReturnUtf8 {
    Valid(String),
    Invalid,
}

impl Serialize for OpReturnUtf8 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            OpReturnUtf8::Valid(s) => serializer.serialize_str(s),
            OpReturnUtf8::Invalid => serializer.serialize_none(),
        }
    }
}

// ---------------------------------------------------------------------------
// Relative timelock
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct RelativeTimelock {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
}

// ---------------------------------------------------------------------------
// Warning
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct Warning {
    pub code: String,
}

// ---------------------------------------------------------------------------
// Error output
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct ErrorReport {
    pub ok: bool,
    pub error: ErrorDetail,
}

#[derive(Debug, Serialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl ErrorReport {
    pub fn new(code: &str, message: &str) -> Self {
        Self {
            ok: false,
            error: ErrorDetail {
                code: code.to_string(),
                message: message.to_string(),
                hint: None,
            },
        }
    }

    pub fn with_hint(code: &str, message: &str, hint: &str) -> Self {
        Self {
            ok: false,
            error: ErrorDetail {
                code: code.to_string(),
                message: message.to_string(),
                hint: Some(hint.to_string()),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Block report
// ---------------------------------------------------------------------------
#[derive(Debug, Serialize)]
pub struct BlockReport {
    pub ok: bool,
    pub mode: String,
    pub block_header: BlockHeader,
    pub tx_count: usize,
    pub coinbase: CoinbaseInfo,
    pub transactions: Vec<TxReport>,
    pub block_stats: BlockStats,
}

#[derive(Debug, Serialize)]
pub struct BlockHeader {
    pub version: i32,
    pub prev_block_hash: String,
    pub merkle_root: String,
    pub merkle_root_valid: bool,
    pub timestamp: u32,
    pub bits: String,
    pub nonce: u32,
    pub block_hash: String,
}

#[derive(Debug, Serialize)]
pub struct CoinbaseInfo {
    pub bip34_height: u64,
    pub coinbase_script_hex: String,
    pub total_output_sats: u64,
}

#[derive(Debug, Serialize)]
pub struct BlockStats {
    pub total_fees_sats: u64,
    pub total_weight: usize,
    #[serde(serialize_with = "serialize_fee_rate")]
    pub avg_fee_rate_sat_vb: f64,
    pub script_type_summary: std::collections::HashMap<String, usize>,
}

// ---------------------------------------------------------------------------
// Fixture input format
// ---------------------------------------------------------------------------
#[derive(Debug, serde::Deserialize)]
pub struct Fixture {
    pub network: String,
    pub raw_tx: String,
    pub prevouts: Vec<FixturePrevout>,
}

#[derive(Debug, serde::Deserialize)]
pub struct FixturePrevout {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

// ---------------------------------------------------------------------------
// Parsed transaction (internal, not serialized directly)
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct ParsedTx {
    pub version: i32,
    pub is_segwit: bool,
    pub inputs: Vec<ParsedInput>,
    pub outputs: Vec<ParsedOutput>,
    pub locktime: u32,
    /// Full raw bytes of the transaction
    pub raw_bytes: Vec<u8>,
    /// Non-witness serialization (for txid)
    pub non_witness_bytes: Vec<u8>,
    /// Number of witness bytes (marker + flag + witness stacks)
    pub witness_byte_count: usize,
    /// Number of non-witness bytes
    pub non_witness_byte_count: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ParsedOutput {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}
