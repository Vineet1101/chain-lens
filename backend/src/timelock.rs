use crate::types::RelativeTimelock;

/// Check if any input signals RBF (BIP125).
/// RBF is signaled if any input has sequence < 0xFFFFFFFE.
pub fn detect_rbf(sequences: &[u32]) -> bool {
    sequences.iter().any(|&seq| seq < 0xFFFFFFFE)
}

/// Classify the locktime value.
pub fn classify_locktime(locktime: u32) -> (&'static str, u32) {
    if locktime == 0 {
        ("none", 0)
    } else if locktime < 500_000_000 {
        ("block_height", locktime)
    } else {
        ("unix_timestamp", locktime)
    }
}

/// Decode per-input relative timelock from the sequence number (BIP68).
pub fn decode_relative_timelock(sequence: u32) -> RelativeTimelock {
    // Bit 31 (0x80000000): disable flag
    if sequence & 0x80000000 != 0 {
        return RelativeTimelock {
            enabled: false,
            r#type: None,
            value: None,
        };
    }

    // If sequence is 0xFFFFFFFE or 0xFFFFFFFF, relative timelock is disabled
    if sequence >= 0xFFFFFFFE {
        return RelativeTimelock {
            enabled: false,
            r#type: None,
            value: None,
        };
    }

    // Bit 22 (0x00400000): type flag
    let is_time = sequence & 0x00400000 != 0;
    let masked = (sequence & 0x0000FFFF) as u64;

    if is_time {
        RelativeTimelock {
            enabled: true,
            r#type: Some("time".to_string()),
            value: Some(masked * 512),
        }
    } else {
        RelativeTimelock {
            enabled: true,
            r#type: Some("blocks".to_string()),
            value: Some(masked),
        }
    }
}
