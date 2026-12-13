use crate::crypto::SuiteID;
use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

use super::super::error::CryptoError;

/// How late messages arrive, for this process — the measurement PQR-4 waits on. See
/// `orchestration::reorder_stats`. Local diagnostics: never sent anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorderStats {
    pub decrypted: u64,
    pub previous_epoch: u64,
    pub older_epoch: u64,
    pub max_epoch_lag: u32,
    pub max_skip_depth: u32,
    pub evicted_epoch_failures: u64,
}

impl From<crate::orchestration::ReorderStats> for ReorderStats {
    fn from(s: crate::orchestration::ReorderStats) -> Self {
        Self {
            decrypted: s.decrypted,
            previous_epoch: s.previous_epoch,
            older_epoch: s.older_epoch,
            max_epoch_lag: s.max_epoch_lag,
            max_skip_depth: s.max_skip_depth,
            evicted_epoch_failures: s.evicted_epoch_failures,
        }
    }
}

/// Read-only health snapshot of a Double Ratchet session.
///
/// Returned by `ClassicCryptoCore::get_session_health` and
/// `OrchestratorCore::get_session_health`. No session state is mutated.
#[derive(Debug, Clone)]
pub struct SessionHealthReport {
    /// Messages sent in the current sending chain.
    pub messages_sent: u32,
    /// Messages received in the current receiving chain.
    pub messages_received: u32,
    /// Number of out-of-order message keys currently buffered.
    pub skipped_keys_count: u32,
    /// `true` once a Kyber contribution has been mixed into the root key.
    pub is_pq_strengthened: bool,
    /// Unix timestamp of the last DH ratchet step (0 = unknown / legacy session).
    pub last_ratchet_at: u64,
    /// Shared session identifier (hex).
    pub session_id: String,
    /// Whose Kyber key the PQ layer came from.
    pub pq_authentication: PqAuthentication,
    /// How the PQ layer started.
    pub pq_handshake: PqHandshake,
}

pub use crate::crypto::kyber_prekey_auth::{PqAuthentication, PqHandshake};

/// Why a bundle yields no session — UDL `enum PqxdhRefusal`.
pub use crate::orchestration::pq_prekey_plan::PqxdhRefusal;

// Result of decrypting a message: plaintext + per-message storage key.
// The caller (Swift) must store `storage_key` in MessageKeyStore keyed by message_id.
// Deleting the key from MessageKeyStore permanently prevents decryption of the local copy.
#[derive(Debug, Clone)]
pub struct DecryptedMessageResult {
    pub plaintext: Vec<u8>,
    pub storage_key: Vec<u8>, // 32-byte random key — caller must store in MessageKeyStore
}

#[derive(Debug, Clone)]
pub struct SessionInitResult {
    pub session_id: String,
    pub decrypted_message: Vec<u8>, // raw plaintext bytes — may be binary or UTF-8
    pub storage_key: Vec<u8>,       // 32-byte random key for the first received message
    /// The Kyber prekeys blob to persist when this init burned a one-time key.
    pub kyber_prekeys: Option<Vec<u8>>,
}

/// Binary key bundle — mirrors the UDL `BinaryKeyBundle` dictionary.
/// Replaces the JSON-encoded `sequence<u8>` that was previously passed to init_session /
/// init_receiving_session. All fields are already `Vec<u8>` / scalar — no encoding step needed.
#[derive(Debug, Clone)]
pub struct BinaryKeyBundle {
    pub identity_public: Vec<u8>,
    pub signed_prekey_public: Vec<u8>,
    pub signature: Vec<u8>,
    pub verifying_key: Vec<u8>,
    pub suite_id: u16,
    pub one_time_prekey_public: Option<Vec<u8>>,
    pub one_time_prekey_id: Option<u32>,
    pub spk_uploaded_at: u64,
    pub spk_rotation_epoch: u32,
    pub kyber_spk_uploaded_at: u64,
    pub kyber_spk_rotation_epoch: u32,
    // PQXDH v2 — see the UDL for what each is and how it is signed.
    pub kyber_pre_key_public: Option<Vec<u8>>,
    pub kyber_pre_key_id: Option<u32>,
    pub kyber_pre_key_created_at: Option<u64>,
    pub kyber_pre_key_signature: Option<Vec<u8>>,
    pub kyber_pre_key_hybrid_signature: Option<Vec<u8>>,
    pub kyber_one_time_prekey_public: Option<Vec<u8>>,
    pub kyber_one_time_prekey_id: Option<u32>,
    pub kyber_one_time_prekey_created_at: Option<u64>,
    pub kyber_one_time_prekey_signature: Option<Vec<u8>>,
    pub kyber_one_time_prekey_hybrid_signature: Option<Vec<u8>>,
    pub hybrid_identity_key: Option<Vec<u8>>,
    pub hybrid_identity_signature: Option<Vec<u8>>,
}

/// Mirror of the UDL `ReceivingInitKind` enum (must match UDL name exactly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivingInitKind {
    Handshake,
    MidRatchet,
}

impl From<crate::orchestration::ReceivingInitKind> for ReceivingInitKind {
    fn from(k: crate::orchestration::ReceivingInitKind) -> Self {
        match k {
            crate::orchestration::ReceivingInitKind::Handshake => ReceivingInitKind::Handshake,
            crate::orchestration::ReceivingInitKind::MidRatchet => ReceivingInitKind::MidRatchet,
        }
    }
}

/// Classify a queued message — the one implementation every client asks.
pub fn receiving_init_kind(carrier: ReceivingInitCarrier) -> ReceivingInitKind {
    crate::orchestration::receiving_init_kind(&(&carrier).into()).into()
}

/// Mirror of the UDL `ReceivingInitCarrier` dictionary — the wire-visible shape of a queued
/// message, with no ciphertext: planning must not require holding the body.
#[derive(Debug, Clone)]
pub struct ReceivingInitCarrier {
    pub message_number: u32,
    pub one_time_prekey_id: u32,
    pub kem_ciphertext_bytes: u32,
    pub pq_message_epoch: u32,
}

impl From<&ReceivingInitCarrier> for crate::orchestration::ReceivingInitCarrier {
    fn from(c: &ReceivingInitCarrier) -> Self {
        crate::orchestration::ReceivingInitCarrier {
            message_number: c.message_number,
            one_time_prekey_id: c.one_time_prekey_id,
            kem_ciphertext_bytes: c.kem_ciphertext_bytes,
            pq_message_epoch: c.pq_message_epoch,
        }
    }
}

/// The UDL `InitiationDecision` / `InitiationContext` types, re-exported rather than mirrored.
///
/// The neighbours above define a second copy of an orchestration type and convert between them.
/// That is two carriers of one meaning, and this crate's own rule against it applies to its own
/// FFI layer: a mirror drifts by an added variant that nobody adds on the other side, and the UDL
/// only needs the names to resolve at the crate root — which a re-export does.
pub use crate::orchestration::initiation_plan::{InitiationContext, InitiationDecision};
pub use crate::orchestration::stale_spk_plan::StaleSpkPlan;

/// Whether to open a session with a device now.
///
/// Delegates; the reasoning and the run it was written from are in
/// `orchestration::initiation_plan`.
pub fn plan_initiation(context: InitiationContext) -> InitiationDecision {
    crate::orchestration::plan_initiation(&context)
}

/// What to do with a bundle refused as stale: refetch after a wait, or open degraded now. See
/// `orchestration::stale_spk_plan`.
pub fn plan_stale_spk(age_secs: u64) -> StaleSpkPlan {
    crate::orchestration::plan_stale_spk(age_secs)
}

/// Convert a `BinaryKeyBundle` (received from Swift via UniFFI) into the internal
/// `X3DHPublicKeyBundle` used by the crypto layer. This is a zero-copy conversion
/// — all fields are moved from the dictionary struct into the internal type.
pub(in crate::uniffi_bindings) fn binary_bundle_to_x3dh(
    b: &BinaryKeyBundle,
) -> Result<X3DHPublicKeyBundle, CryptoError> {
    Ok(X3DHPublicKeyBundle {
        identity_public: b.identity_public.clone(),
        signed_prekey_public: b.signed_prekey_public.clone(),
        signature: b.signature.clone(),
        verifying_key: b.verifying_key.clone(),
        suite_id: SuiteID::new(b.suite_id).map_err(|_| CryptoError::InvalidKeyData)?,
        one_time_prekey_public: b.one_time_prekey_public.clone(),
        one_time_prekey_id: b.one_time_prekey_id,
        spk_uploaded_at: b.spk_uploaded_at,
        spk_rotation_epoch: b.spk_rotation_epoch,
        kyber_spk_uploaded_at: b.kyber_spk_uploaded_at,
        kyber_spk_rotation_epoch: b.kyber_spk_rotation_epoch,
    })
}

/// A bundle as `CfeIncomingEvent::SessionBundleFetched` carries it: split, with its signed
/// prekey's age when past the limit, for the orchestrator to decide (it knows whether a session
/// is held; this boundary does not). Every other refusal of `check_bundle_freshness` still
/// refuses here — a PQ bundle with no Kyber signed prekey is a downgrade, not an age.
pub(in crate::uniffi_bindings) fn parse_fetched_bundle(
    b: &BinaryKeyBundle,
) -> Result<crate::orchestration::orchestrator::SessionBundle, CryptoError> {
    let stale_age_secs = match check_bundle_freshness(b) {
        Ok(()) => None,
        Err(CryptoError::PeerSpkStale { age_secs }) => {
            if b.suite_id == SuiteID::PQ_HYBRID.as_u16() && b.kyber_spk_rotation_epoch == 0 {
                return Err(CryptoError::InvalidKeyData);
            }
            Some(age_secs)
        }
        Err(e) => return Err(e),
    };
    Ok(crate::orchestration::orchestrator::SessionBundle {
        x3dh: binary_bundle_to_x3dh(b)?,
        kyber: kyber_keys_of(b),
        stale_age_secs,
    })
}

pub(in crate::uniffi_bindings) fn kyber_keys_of(
    b: &BinaryKeyBundle,
) -> crate::orchestration::orchestrator::KyberBundleKeys {
    crate::orchestration::orchestrator::KyberBundleKeys {
        pre_key_id: b.kyber_pre_key_id,
        pre_key_public: b.kyber_pre_key_public.clone(),
        pre_key_created_at: b.kyber_pre_key_created_at,
        pre_key_signature: b.kyber_pre_key_signature.clone(),
        pre_key_hybrid_signature: b.kyber_pre_key_hybrid_signature.clone(),
        one_time_prekey_id: b.kyber_one_time_prekey_id,
        one_time_prekey_public: b.kyber_one_time_prekey_public.clone(),
        one_time_prekey_created_at: b.kyber_one_time_prekey_created_at,
        one_time_prekey_signature: b.kyber_one_time_prekey_signature.clone(),
        one_time_prekey_hybrid_signature: b.kyber_one_time_prekey_hybrid_signature.clone(),
        hybrid_identity_key: b.hybrid_identity_key.clone(),
        hybrid_identity_signature: b.hybrid_identity_signature.clone(),
    }
}

/// Check SPK freshness from raw bundle JSON bytes.
///
/// Returns `Err(CryptoError::PeerSpkStale { age_secs })` if the SPK or Kyber SPK is stale
/// (older than `client_api::SPK_MAX_AGE_SECS`, 30 days — the same constant the inner X3DH gate
/// applies, so the two cannot drift). Returns `Ok(())` if fresh, absent (legacy server), or
/// unparseable.
pub(in crate::uniffi_bindings) fn check_bundle_freshness(
    bundle: &BinaryKeyBundle,
) -> Result<(), CryptoError> {
    check_bundle_freshness_at(bundle, crate::utils::time::now())
}

/// [`check_bundle_freshness`] at `now` (unix seconds) — the decision, without the clock.
pub(in crate::uniffi_bindings) fn check_bundle_freshness_at(
    bundle: &BinaryKeyBundle,
    now: u64,
) -> Result<(), CryptoError> {
    use crate::crypto::client_api::SPK_MAX_AGE_SECS;

    if bundle.spk_uploaded_at > 0 {
        let age = now.saturating_sub(bundle.spk_uploaded_at);
        if age > SPK_MAX_AGE_SECS {
            return Err(CryptoError::PeerSpkStale { age_secs: age });
        }
    }

    if bundle.kyber_spk_uploaded_at > 0 {
        let age = now.saturating_sub(bundle.kyber_spk_uploaded_at);
        if age > SPK_MAX_AGE_SECS {
            return Err(CryptoError::PeerSpkStale { age_secs: age });
        }
    }

    // PQ_HYBRID bundles (suite_id == 2) require a non-zero Kyber SPK rotation epoch.
    // epoch == 0 means the Kyber SPK was never uploaded — refuse to use such a bundle
    // rather than silently falling back to classical-only key agreement.
    if bundle.suite_id == SuiteID::PQ_HYBRID.as_u16() && bundle.kyber_spk_rotation_epoch == 0 {
        return Err(CryptoError::InvalidKeyData);
    }

    Ok(())
}
