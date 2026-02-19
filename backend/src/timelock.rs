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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_rbf() {
        // One input signals RBF (seq < 0xFFFFFFFE)
        assert!(detect_rbf(&[0xFFFFFFFF, 0xFFFFFFFD]));
        // No input signals RBF
        assert!(!detect_rbf(&[0xFFFFFFFF, 0xFFFFFFFE]));
        // Empty inputs
        assert!(!detect_rbf(&[]));
    }

    #[test]
    fn test_classify_locktime() {
        assert_eq!(classify_locktime(0), ("none", 0));
        assert_eq!(classify_locktime(100), ("block_height", 100));
        assert_eq!(classify_locktime(499_999_999), ("block_height", 499_999_999));
        assert_eq!(classify_locktime(500_000_000), ("unix_timestamp", 500_000_000));
    }

    #[test]
    fn test_decode_relative_timelock() {
        // Disabled (bit 31 set)
        let rt = decode_relative_timelock(0x80000001);
        assert!(!rt.enabled);

        // Disabled (exact 0xFFFFFFFE/F)
        let rt = decode_relative_timelock(0xFFFFFFFE);
        assert!(!rt.enabled);

        // Enabled Blocks (no type flag 22)
        // Value = 5
        let rt = decode_relative_timelock(0x00000005);
        assert!(rt.enabled);
        assert_eq!(rt.r#type.as_deref(), Some("blocks"));
        assert_eq!(rt.value, Some(5));

        // Enabled Time (type flag 22 set)
        // Value = 5 * 512 = 2560
        let rt = decode_relative_timelock(0x00400005);
        assert!(rt.enabled);
        assert_eq!(rt.r#type.as_deref(), Some("time"));
        assert_eq!(rt.value, Some(2560));
    }
}
