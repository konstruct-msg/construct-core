//! The PQXDH root key: X3DH on X25519 with an ML-KEM-1024 secret beside the DH outputs.
//!
//! ```text
//! DH1 = DH(IK_A, SPK_B)    DH3 = DH(EK_A, SPK_B)
//! DH2 = DH(EK_A, IK_B)     DH4 = DH(EK_A, OPK_B), when the bundle had a one-time prekey
//! SS  = the ML-KEM secret encapsulated to a Kyber prekey of B
//! SK  = HKDF(0xFF×32, DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS, info)
//! ```
//!
//! `A` is the initiator, `B` the responder. The KEM runs in the orchestration layer, which chose
//! the prekey and checked its signatures; its outcome arrives here as [`PqxdhInput`].

use super::PqxdhInput;
use super::signing::build_prologue;
use crate::crypto::provider::CryptoProvider;
use crate::crypto::{SecretBytes, SuiteID};
use serde::{Deserialize, Serialize};

/// The X25519 half of the keys the initiator fetches for the peer's device. The ML-KEM half is
/// `orchestration::session_bundle::KyberBundleKeys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X3DHPublicKeyBundle {
    /// Identity key, `IK_B`.
    pub identity_public: Vec<u8>,

    /// Signed prekey, `SPK_B`.
    pub signed_prekey_public: Vec<u8>,

    /// Ed25519 signature over `build_prologue(suite_id) ‖ signed_prekey_public`.
    pub signature: Vec<u8>,

    /// The Ed25519 key it verifies under.
    pub verifying_key: Vec<u8>,

    /// The suite named in the signature's prologue.
    pub suite_id: SuiteID,

    /// One-time prekey, `OPK_B`; absent when the server has none left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_time_prekey_public: Option<Vec<u8>>,

    /// Its id, which the first message carries so that the responder can find the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_time_prekey_id: Option<u32>,

    // ---- SPK freshness fields (populated from server bundle, validated before X3DH) ----
    /// Unix timestamp (seconds) when the SPK was uploaded to the server.
    /// 0 = server did not provide this field (legacy); validation is skipped.
    #[serde(default)]
    pub spk_uploaded_at: u64,

    /// Monotonically increasing counter incremented on every RotateSignedPreKey for this device.
    /// Stored locally per contact to detect SPK replay attacks.
    /// 0 = not provided by server (legacy).
    #[serde(default)]
    pub spk_rotation_epoch: u32,

    /// Unix timestamp (seconds) when the Kyber SPK was uploaded.
    /// 0 = not provided or no Kyber keys.
    #[serde(default)]
    pub kyber_spk_uploaded_at: u64,

    /// Monotonically increasing counter for Kyber SPK rotations.
    /// 0 = not provided.
    #[serde(default)]
    pub kyber_spk_rotation_epoch: u32,
    // `supports_pq_ratchet` was here: the PQ-ratchet suite is mandatory now, and an unsigned flag the server
    // could drop was the downgrade. Serialized bundles that still carry it are read as before.
}

/// The age of the older-than-allowed signed prekey of a bundle, classical first, or `None` when
/// both are within `SPK_MAX_AGE_SECS`. An upload time of 0 is a server that did not report one.
pub fn stale_prekey_age_secs(
    spk_uploaded_at: u64,
    kyber_spk_uploaded_at: u64,
    now_secs: u64,
) -> Option<u64> {
    [spk_uploaded_at, kyber_spk_uploaded_at]
        .into_iter()
        .filter(|&uploaded_at| uploaded_at > 0)
        .map(|uploaded_at| now_secs.saturating_sub(uploaded_at))
        .find(|&age| age > crate::limits::SPK_MAX_AGE_SECS)
}

/// HKDF info prefix of the root key; followed by SHA-256 of the Kyber key, the ciphertext and the
/// initiator's KEM identity key. v2 carried the first two only; v3 added the third, and a v2 first
/// message is refused rather than derived (decisions/responder-authenticates-initiator-by-kem.md).
const ROOT_INFO: &[u8] = b"Construct-PQXDH-RootKey-v3";

/// X25519 public keys and Ed25519 verifying keys.
const PUBLIC_KEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;

/// The root key from the DH outputs `DH1 ‖ DH2 ‖ DH3 [‖ DH4]` and the ML-KEM part. Salt `0xFF×32`
/// as in Signal's X3DH §2.2.
///
/// The Kyber key, the ciphertext and the initiator's KEM identity key are bound through `info`.
/// ML-KEM already hashes the encapsulation key into its secret; binding both explicitly costs
/// nothing and removes any reliance on which properties a particular KEM has.
fn derive_root_key<P: CryptoProvider>(
    dh_outputs: &[SecretBytes],
    pq: &PqxdhInput<'_>,
) -> Result<SecretBytes, String> {
    use sha2::{Digest, Sha256};
    let secrets = dh_outputs.iter().map(SecretBytes::expose);
    let secrets: Vec<&[u8]> = secrets.chain([pq.shared_secret]).collect();
    // `concat` allocates once, at the final size: growing would leave a copy behind.
    let ikm = SecretBytes::new(secrets.concat());
    let mut info = ROOT_INFO.to_vec();
    for bound in [
        pq.kyber_public,
        pq.kem_ciphertext,
        pq.initiator_kem_identity,
    ] {
        info.extend_from_slice(&Sha256::digest(bound));
    }
    P::hkdf_derive_key(&[0xFF_u8; 32], ikm.expose(), &info, 32)
        .map_err(|e| format!("HKDF derivation failed: {e}"))
}

/// `DH1, DH2, DH3 [, DH4]`, from our private and the peer's public key of each.
fn dh_outputs<P: CryptoProvider>(
    pairs: &[(&P::KemPrivateKey, &P::KemPublicKey)],
) -> Result<Vec<SecretBytes>, String> {
    pairs
        .iter()
        .zip(1..)
        .map(|((private, public), n)| {
            P::kem_decapsulate(private, public.as_ref()).map_err(|e| format!("DH{n} failed: {e}"))
        })
        .collect()
}

/// The initiator's side: the root key, and the ephemeral private key made for it.
///
/// The ephemeral key is also the first ratchet key (`new_initiator_session`), not to be generated
/// again: the responder reads its public half from the first message's header, for the handshake
/// and the ratchet both.
///
/// Refuses a bundle whose signed prekey the bundle's identity did not sign.
pub fn initiate<P: CryptoProvider>(
    local_identity: &P::KemPrivateKey,
    bundle: &X3DHPublicKeyBundle,
    pq: &PqxdhInput<'_>,
) -> Result<(SecretBytes, P::KemPrivateKey), String> {
    let one_time_prekey = bundle.one_time_prekey_public.as_ref();
    for (name, bytes, expected) in [
        (
            "identity_public",
            Some(&bundle.identity_public),
            PUBLIC_KEY_LEN,
        ),
        (
            "signed_prekey_public",
            Some(&bundle.signed_prekey_public),
            PUBLIC_KEY_LEN,
        ),
        ("one_time_prekey_public", one_time_prekey, PUBLIC_KEY_LEN),
        ("verifying_key", Some(&bundle.verifying_key), PUBLIC_KEY_LEN),
        ("signature", Some(&bundle.signature), SIGNATURE_LEN),
    ] {
        if let Some(bytes) = bytes
            && bytes.len() != expected
        {
            return Err(format!(
                "Invalid {name} size: expected {expected} bytes, got {} bytes",
                bytes.len()
            ));
        }
    }

    let mut signed = build_prologue(bundle.suite_id);
    signed.extend_from_slice(&bundle.signed_prekey_public);
    P::verify(
        &P::signature_public_key_from_bytes(bundle.verifying_key.clone()),
        &signed,
        &bundle.signature,
    )
    .map_err(|e| {
        format!("Invalid signed prekey signature: {e}. The contact needs to re-register.")
    })?;

    let (ephemeral, _) =
        P::generate_kem_keys().map_err(|e| format!("Failed to generate ephemeral key: {e}"))?;
    let remote_identity = P::kem_public_key_from_bytes(bundle.identity_public.clone());
    let remote_prekey = P::kem_public_key_from_bytes(bundle.signed_prekey_public.clone());
    let remote_one_time = one_time_prekey.map(|key| P::kem_public_key_from_bytes(key.clone()));

    let mut pairs = vec![
        (local_identity, &remote_prekey),
        (&ephemeral, &remote_identity),
        (&ephemeral, &remote_prekey),
    ];
    pairs.extend(remote_one_time.as_ref().map(|key| (&ephemeral, key)));
    let root_key = derive_root_key::<P>(&dh_outputs::<P>(&pairs)?, pq)?;
    Ok((root_key, ephemeral))
}

/// The responder's side: the same root key, from the initiator's ephemeral key.
pub fn respond<P: CryptoProvider>(
    local_identity: &P::KemPrivateKey,
    local_signed_prekey: &P::KemPrivateKey,
    local_one_time_prekey: Option<&P::KemPrivateKey>,
    remote_identity: &P::KemPublicKey,
    remote_ephemeral: &P::KemPublicKey,
    pq: &PqxdhInput<'_>,
) -> Result<SecretBytes, String> {
    let mut pairs = vec![
        (local_signed_prekey, remote_identity),
        (local_identity, remote_ephemeral),
        (local_signed_prekey, remote_ephemeral),
    ];
    pairs.extend(local_one_time_prekey.map(|key| (key, remote_ephemeral)));
    derive_root_key::<P>(&dh_outputs::<P>(&pairs)?, pq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::suites::classic::ClassicSuiteProvider;

    type P = ClassicSuiteProvider;
    type PrivateKey = <P as CryptoProvider>::KemPrivateKey;

    /// The responder's private keys behind a bundle.
    struct Responder {
        identity: PrivateKey,
        signed_prekey: PrivateKey,
        one_time_prekey: PrivateKey,
    }

    /// A bundle with a one-time prekey; `signed` makes the message its signature is over from the
    /// signed prekey.
    fn responder(signed: impl Fn(&[u8]) -> Vec<u8>) -> (X3DHPublicKeyBundle, Responder) {
        let (identity, identity_public) = P::generate_kem_keys().unwrap();
        let (signed_prekey, signed_prekey_public) = P::generate_kem_keys().unwrap();
        let (one_time_prekey, one_time_prekey_public) = P::generate_kem_keys().unwrap();
        let (signing_key, verifying_key) = P::generate_signature_keys().unwrap();
        let bundle = X3DHPublicKeyBundle {
            signature: P::sign(&signing_key, &signed(&signed_prekey_public)).unwrap(),
            identity_public,
            signed_prekey_public,
            verifying_key,
            suite_id: SuiteID::CLASSIC,
            one_time_prekey_public: Some(one_time_prekey_public),
            one_time_prekey_id: Some(1),
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };
        let keys = Responder {
            identity,
            signed_prekey,
            one_time_prekey,
        };
        (bundle, keys)
    }

    fn with_prologue(signed_prekey: &[u8]) -> Vec<u8> {
        [&build_prologue(SuiteID::CLASSIC), signed_prekey].concat()
    }

    /// Mutation: leave DH4 out on one side — the root keys with a one-time prekey differ.
    #[test]
    fn both_sides_derive_one_root_key() {
        let (alice, alice_public) = P::generate_kem_keys().unwrap();
        let (mut bundle, bob) = responder(with_prologue);
        for one_time_prekey in [Some(&bob.one_time_prekey), None] {
            if one_time_prekey.is_none() {
                bundle.one_time_prekey_public = None;
            }
            let (root_key, ephemeral) = initiate::<P>(&alice, &bundle, &PqxdhInput::FIXED).unwrap();
            let answer = |one_time_prekey| {
                respond::<P>(
                    &bob.identity,
                    &bob.signed_prekey,
                    one_time_prekey,
                    &alice_public,
                    &P::from_private_key_to_public_key(&ephemeral).unwrap(),
                    &PqxdhInput::FIXED,
                )
                .unwrap()
            };
            assert_eq!(root_key.len(), 32);
            assert_eq!(root_key, answer(one_time_prekey));
            let other = one_time_prekey.xor(Some(&bob.one_time_prekey));
            assert_ne!(root_key, answer(other), "DH4 is part of the key");
        }
    }

    /// The signature must be the bundle's own and over the prologue too: a bare prekey signed by
    /// the same key could have been signed for something else.
    #[test]
    fn a_signed_prekey_without_a_valid_signature_is_refused() {
        let (alice, _) = P::generate_kem_keys().unwrap();
        let refusal = |bundle: &X3DHPublicKeyBundle| {
            initiate::<P>(&alice, bundle, &PqxdhInput::FIXED).unwrap_err()
        };
        let (mut forged, _) = responder(with_prologue);
        forged.signature = vec![0xFF; SIGNATURE_LEN];
        let (bare, _) = responder(<[u8]>::to_vec);
        for bundle in [forged, bare] {
            let reason = refusal(&bundle);
            assert!(
                reason.starts_with("Invalid signed prekey signature:"),
                "{reason}"
            );
        }
    }

    /// Mutation: drop a row of the size table — its key goes on to the signature check or the DH.
    #[test]
    fn a_key_of_the_wrong_size_is_refused_by_name() {
        let (alice, _) = P::generate_kem_keys().unwrap();
        type Field = fn(&mut X3DHPublicKeyBundle) -> &mut Vec<u8>;
        let fields: [(&str, Field); 5] = [
            ("identity_public", |b| &mut b.identity_public),
            ("signed_prekey_public", |b| &mut b.signed_prekey_public),
            ("one_time_prekey_public", |b| {
                b.one_time_prekey_public.as_mut().unwrap()
            }),
            ("verifying_key", |b| &mut b.verifying_key),
            ("signature", |b| &mut b.signature),
        ];
        for (name, field) in fields {
            let (mut bundle, _) = responder(with_prologue);
            field(&mut bundle).pop();
            let reason = initiate::<P>(&alice, &bundle, &PqxdhInput::FIXED).unwrap_err();
            assert!(
                reason.starts_with(&format!("Invalid {name} size")),
                "{reason}"
            );
        }
    }

    /// A known answer, computed outside this crate (Python `hmac`/`hashlib` HKDF-SHA256) from the
    /// formula in `PQXDH_V2_DESIGN.md` §5.1 with the KEM identity key appended to `info` (v3,
    /// decisions/responder-authenticates-initiator-by-kem.md). Any change to the derivation fails
    /// here, not between two devices.
    #[test]
    fn root_key_known_answer() {
        let key = derive_root_key::<P>(&[SecretBytes::new(vec![1; 128])], &PqxdhInput::FIXED);
        assert_eq!(
            hex::encode(key.unwrap().expose()),
            "6581c411f2c9126076bd82128a0f3b38d38bd6d7086f8aab9094c9c4f47bc05f"
        );
    }

    /// Each PQ input changes the key: the secret, the key and ciphertext it is bound to, and the
    /// initiator's KEM identity key.
    #[test]
    fn every_pq_input_is_bound() {
        let key = |pq| derive_root_key::<P>(&[SecretBytes::new(vec![1; 96])], &pq).unwrap();
        let base = PqxdhInput::FIXED;
        let other: &[u8] = &[9; 1568];
        for changed in [
            PqxdhInput {
                shared_secret: &[9; 32],
                ..base
            },
            PqxdhInput {
                kyber_public: other,
                ..base
            },
            PqxdhInput {
                kem_ciphertext: other,
                ..base
            },
            PqxdhInput {
                initiator_kem_identity: other,
                ..base
            },
        ] {
            assert_ne!(key(base), key(changed));
        }
    }
}
