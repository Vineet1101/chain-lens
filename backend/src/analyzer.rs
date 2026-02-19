use crate::address;
use crate::hash;
use crate::parser;
use crate::script;
use crate::timelock;
use crate::types::*;

/// Analyze a single transaction from a fixture JSON string.
pub fn analyze_transaction(fixture_json: &str) -> Result<TxReport, ErrorReport> {
    // Parse fixture
    let fixture: Fixture = serde_json::from_str(fixture_json).map_err(|e| {
        ErrorReport::new("INVALID_FIXTURE", &format!("Failed to parse fixture JSON: {}", e))
    })?;

    // Parse the raw transaction
    let parsed = parser::parse_transaction_hex(&fixture.raw_tx).map_err(|e| {
        ErrorReport::new("INVALID_TX", &format!("Failed to parse transaction: {}", e))
    })?;

    // Match prevouts to inputs by (txid, vout)
    let matched_prevouts = match_prevouts(&parsed, &fixture.prevouts)?;

    // Compute txid and wtxid
    let txid = hash::compute_txid(&parsed);
    let wtxid = hash::compute_wtxid(&parsed);

    // Calculate totals
    let total_input_sats: u64 = matched_prevouts.iter().map(|p| p.value_sats).sum();
    let total_output_sats: u64 = parsed.outputs.iter().map(|o| o.value).sum();

    if total_input_sats < total_output_sats {
        return Err(ErrorReport::new(
            "INVALID_TX",
            "Total input value is less than total output value",
        ));
    }

    let fee_sats = total_input_sats - total_output_sats;

    // Weight and size calculations (BIP141)
    let size_bytes = parsed.raw_bytes.len();
    let non_witness_bytes = parsed.non_witness_byte_count;
    let witness_bytes = parsed.witness_byte_count;
    let weight = non_witness_bytes * 4 + witness_bytes;
    let vbytes = (weight as f64 / 4.0).ceil();
    let fee_rate = if vbytes > 0.0 {
        fee_sats as f64 / vbytes
    } else {
        0.0
    };

    // Timelock & RBF
    let sequences: Vec<u32> = parsed.inputs.iter().map(|i| i.sequence).collect();
    let rbf_signaling = timelock::detect_rbf(&sequences);
    let (locktime_type, locktime_value) = timelock::classify_locktime(parsed.locktime);

    // Build vin entries
    let mut vin = Vec::with_capacity(parsed.inputs.len());
    for (i, input) in parsed.inputs.iter().enumerate() {
        let prevout = &matched_prevouts[i];
        let prevout_script =
            hex::decode(&prevout.script_pubkey_hex).unwrap_or_default();

        let input_script_type =
            script::classify_input_script(&input.script_sig, &input.witness, &prevout_script);

        let input_address = address::derive_input_address(&prevout_script, &fixture.network);

        let script_sig_hex = hex::encode(&input.script_sig);
        let script_asm = script::disassemble_script(&input.script_sig);

        let witness: Vec<String> = input.witness.iter().map(|w| hex::encode(w)).collect();

        let relative_tl = timelock::decode_relative_timelock(input.sequence);

        // Witness script asm for p2wsh and p2sh-p2wsh
        let witness_script_asm = if (input_script_type == "p2wsh" || input_script_type == "p2sh-p2wsh")
            && !input.witness.is_empty()
        {
            let last_witness = &input.witness[input.witness.len() - 1];
            Some(script::disassemble_script(last_witness))
        } else {
            None
        };

        // Display txid: reverse the raw bytes
        let mut txid_display = input.txid;
        txid_display.reverse();

        vin.push(VinEntry {
            txid: hex::encode(txid_display),
            vout: input.vout,
            sequence: input.sequence,
            script_sig_hex,
            script_asm,
            witness,
            script_type: input_script_type.to_string(),
            address: input_address,
            prevout: PrevoutInfo {
                value_sats: prevout.value_sats,
                script_pubkey_hex: prevout.script_pubkey_hex.clone(),
            },
            relative_timelock: relative_tl,
            witness_script_asm,
        });
    }

    // Build vout entries
    let mut vout = Vec::with_capacity(parsed.outputs.len());
    for (i, output) in parsed.outputs.iter().enumerate() {
        let script_pubkey_hex = hex::encode(&output.script_pubkey);
        let output_script_type = script::classify_output_script(&output.script_pubkey);
        let output_address =
            address::derive_address(output_script_type, &output.script_pubkey, &fixture.network);
        let script_asm = script::disassemble_script(&output.script_pubkey);

        let (op_return_data_hex, op_return_data_utf8, op_return_protocol) =
            if output_script_type == "op_return" {
                let decoded = script::decode_op_return(&output.script_pubkey);
                (
                    Some(decoded.data_hex),
                    Some(decoded.data_utf8),
                    Some(decoded.protocol),
                )
            } else {
                (None, None, None)
            };

        vout.push(VoutEntry {
            n: i as u32,
            value_sats: output.value,
            script_pubkey_hex,
            script_asm,
            script_type: output_script_type.to_string(),
            address: output_address,
            op_return_data_hex,
            op_return_data_utf8,
            op_return_protocol,
        });
    }

    // Warnings
    let mut warnings = Vec::new();
    if fee_sats > 1_000_000 || fee_rate > 200.0 {
        warnings.push(Warning {
            code: "HIGH_FEE".to_string(),
        });
    }
    for v in &vout {
        if v.script_type != "op_return" && v.value_sats < 546 {
            warnings.push(Warning {
                code: "DUST_OUTPUT".to_string(),
            });
            break; // Only one warning
        }
    }
    for v in &vout {
        if v.script_type == "unknown" {
            warnings.push(Warning {
                code: "UNKNOWN_OUTPUT_SCRIPT".to_string(),
            });
            break;
        }
    }
    if rbf_signaling {
        warnings.push(Warning {
            code: "RBF_SIGNALING".to_string(),
        });
    }

    // SegWit savings
    let segwit_savings = if parsed.is_segwit {
        let weight_if_legacy = non_witness_bytes * 4;
        let savings_pct = if weight_if_legacy > 0 {
            ((weight_if_legacy as f64 - weight as f64) / weight_if_legacy as f64) * 100.0
        } else {
            0.0
        };
        Some(SegwitSavings {
            witness_bytes,
            non_witness_bytes,
            total_bytes: size_bytes,
            weight_actual: weight,
            weight_if_legacy,
            savings_pct,
        })
    } else {
        None
    };

    Ok(TxReport {
        ok: true,
        network: fixture.network,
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
    })
}

/// Match fixture prevouts to parsed inputs by (txid, vout).
fn match_prevouts(
    parsed: &ParsedTx,
    fixture_prevouts: &[FixturePrevout],
) -> Result<Vec<FixturePrevout>, ErrorReport> {
    if fixture_prevouts.len() != parsed.inputs.len() {
        return Err(ErrorReport::new(
            "INVALID_PREVOUTS",
            &format!(
                "Prevout count ({}) does not match input count ({})",
                fixture_prevouts.len(),
                parsed.inputs.len()
            ),
        ));
    }

    let mut result = Vec::with_capacity(parsed.inputs.len());

    for input in &parsed.inputs {
        // Input txid is stored in internal byte order; fixture txid is in display order (reversed)
        let mut display_txid = input.txid;
        display_txid.reverse();
        let display_txid_hex = hex::encode(display_txid);

        let matching: Vec<&FixturePrevout> = fixture_prevouts
            .iter()
            .filter(|p| p.txid == display_txid_hex && p.vout == input.vout)
            .collect();

        if matching.is_empty() {
            return Err(ErrorReport::new(
                "MISSING_PREVOUT",
                &format!(
                    "No prevout found for input txid={} vout={}",
                    display_txid_hex, input.vout
                ),
            ));
        }

        if matching.len() > 1 {
            return Err(ErrorReport::new(
                "DUPLICATE_PREVOUT",
                &format!(
                    "Multiple prevouts found for input txid={} vout={}",
                    display_txid_hex, input.vout
                ),
            ));
        }

        result.push(FixturePrevout {
            txid: matching[0].txid.clone(),
            vout: matching[0].vout,
            value_sats: matching[0].value_sats,
            script_pubkey_hex: matching[0].script_pubkey_hex.clone(),
        });
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_transaction_simple() {
        // Mock fixture JSON (simplified)
        // Correct raw_tx and prevouts needed
        // For simplicity, we can reuse the integration test strategy or just basic structure if we had valid hexes.
        // Since constructing a valid signed tx containing inputs/outputs is verbose in hex, 
        // we will rely more on integration tests for full end-to-end.
        // However, we can test failure modes easily.
        
        let invalid_json = "{ invalid_json }";
        let result = analyze_transaction(invalid_json);
        assert!(result.is_err());
        // ErrorReport structure might be nested or have different fields.
        // Based on compiler error: result.unwrap_err().error.code
        assert_eq!(result.unwrap_err().error.code, "INVALID_FIXTURE");
    }
}
