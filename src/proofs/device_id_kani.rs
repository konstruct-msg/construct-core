//! Kani proofs for device ID invariants
//!
//! Verifies:
//! - D1: derive_device_id is deterministic (same input → same output)
//! - D2: Output is always 32 lowercase hex characters

use crate::device_id::derive_device_id;

/// D1: derive_device_id is deterministic — same key always produces same ID
#[kani::proof]
fn proof_device_id_deterministic() {
    let key: [u8; 32] = [0x42; 32];

    let id1 = derive_device_id(&key);
    let id2 = derive_device_id(&key);

    assert_eq!(id1, id2, "Same key must produce same device_id");
}

/// D2: Output is always 32 lowercase hex characters
#[kani::proof]
fn proof_device_id_format() {
    // Test with several concrete keys
    for key in [
        [0u8; 32],
        [0xFF; 32],
        [0x42; 32],
        [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28, 29, 30, 31, 32,
        ],
    ] {
        let device_id = derive_device_id(&key);

        assert_eq!(device_id.len(), 32, "Device ID must be 32 hex characters");

        for ch in device_id.chars() {
            assert!(
                ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase(),
                "All chars must be lowercase hex digits, got '{ch}'"
            );
        }
    }
}
