//! The id of a device: a hash of its identity public key (X25519), so nobody has to assign it.

use sha2::{Digest, Sha256};

/// `hex(SHA256(identity_public)[0..16])`: 32 lowercase hex characters.
///
/// ```
/// use construct_core::device_id::derive_device_id;
/// assert_eq!(derive_device_id(&[0u8; 32]).len(), 32);
/// ```
pub fn derive_device_id(identity_public_key: &[u8]) -> String {
    hex::encode(derive_device_id_bytes(identity_public_key))
}

/// The 16 raw bytes behind `derive_device_id`: `SHA256(identity_public)[0..16]`. 128 bits is
/// enough — 2^64 devices for a 50 % collision chance — and it is what the history-transfer
/// frames carry in binary.
pub fn derive_device_id_bytes(identity_public_key: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(identity_public_key);
    let hash = hasher.finalize();
    hash[0..16].try_into().expect("16 of 32 bytes")
}

/// What a device signs to sign in (`AuthenticateDevice`): its id and the Unix time in seconds, as
/// decimal text, one after the other. The server takes a time within five minutes of its own.
pub fn sign_in_message(device_id: &str, timestamp: i64) -> Vec<u8> {
    format!("{device_id}{timestamp}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// construct-server `authenticate_device_core` verifies exactly these bytes.
    #[test]
    fn the_sign_in_message_is_the_id_and_the_time() {
        assert_eq!(
            sign_in_message("00ff", 1_700_000_000),
            b"00ff1700000000".to_vec()
        );
    }

    #[test]
    fn the_hex_id_is_the_raw_bytes_encoded() {
        let pk = [0x5au8; 32];
        assert_eq!(
            derive_device_id(&pk),
            hex::encode(derive_device_id_bytes(&pk))
        );
    }

    #[test]
    fn test_derive_device_id_deterministic() {
        let public_key = [42u8; 32]; // Arbitrary test key

        let device_id1 = derive_device_id(&public_key);
        let device_id2 = derive_device_id(&public_key);

        // Same key should produce same device_id
        assert_eq!(device_id1, device_id2);
    }

    #[test]
    fn test_derive_device_id_format() {
        let public_key = [0u8; 32];
        let device_id = derive_device_id(&public_key);

        // Should be 32 hex characters (16 bytes * 2)
        assert_eq!(device_id.len(), 32);

        // Should only contain hex characters
        assert!(device_id.chars().all(|c| c.is_ascii_hexdigit()));

        // Should be lowercase
        assert_eq!(device_id, device_id.to_lowercase());
    }

    #[test]
    fn test_derive_device_id_different_keys() {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];

        let id1 = derive_device_id(&key1);
        let id2 = derive_device_id(&key2);

        // Different keys should produce different device_ids
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_derive_device_id_known_value() {
        // Test with known SHA256 output for all zeros
        // SHA256(32 zeros) = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        // First 16 bytes: 66687aadf862bd776c8fc18b8e9f8e20

        let public_key = [0u8; 32];
        let device_id = derive_device_id(&public_key);

        assert_eq!(device_id, "66687aadf862bd776c8fc18b8e9f8e20");
    }
}
