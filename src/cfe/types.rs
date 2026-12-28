use crate::utils::secret_bytes::SecretBytes;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum CfeMessageType {
    // Key material (Keychain storage)
    PrivateKeys = 0x01,
    SessionState = 0x02,
    OtpkBundle = 0x03,
    // 0x04 was a registration bundle nothing ever wrote. Do not reuse the number.
    OrchestratorState = 0x05,
    /// The account's own key as one of our devices hands it to another (`CfeAccountKeyHandedV1`).
    /// Secret; it travels inside a session between the two.
    AccountKey = 0x06,
    /// What a contact's account is believed by (`CfePeerAccountTrustV1`). Public values only.
    PeerAccountTrust = 0x07,
    /// The account key as a device keeps it, with one the server has not confirmed
    /// (`CfeAccountKeyringV1`).
    AccountKeyring = 0x08,

    // Post-Quantum
    /// The core's ML-KEM-1024 prekeys (`CfeKyberPrekeysV1`). Reserved since the start and
    /// never written before them.
    KyberPrivateKeys = 0x20,

    // OpenMLS
    /// Device-level OpenMLS storage snapshot (all groups + key package
    /// private material). See `group::MlsStore`.
    MlsStore = 0x44,

    // Client rules (`construct-rules`), 0x60–0x67: a rule's state as every client keeps it.
    /// The "messages may not have arrived" notice (`construct_rules::receiving::mailbox_gap::Notice`).
    MailboxGapNotice = 0x60,
    /// Devices still owed their copy of a sent message (`construct_rules::sending::fanout_retry::Queue`).
    FanoutRetryQueue = 0x61,
    /// Read boundaries, newest incoming and unsent markers (`construct_rules::chat::read_sync::State`).
    ReadSyncState = 0x62,
    /// What the last intake publish covered (`construct_rules::sending::intake::Published`).
    IntakePublished = 0x63,
    /// The Privacy Pass wallet: finalized tokens, oldest first (`privacy_pass::wallet::Wallet`).
    PrivacyPassWallet = 0x64,
    /// Delivery receipts not sent yet, or refused (`construct_rules::receiving::owed_receipts::OwedReceipts`).
    OwedReceipts = 0x65,
    /// Whether the account is suspended (`construct_rules::account::suspension::Suspension`).
    AccountSuspension = 0x66,

    // One client's own state, 0x68–0x6F: what a single client keeps and no other reads. Listed
    // here so every persisted format has one registry (rule 6, `rules-from-the-first-year`).
    /// construct-client: the signed-in session (tokens, device id).
    ClientAuthSession = 0x68,
    /// construct-client: blocks and unblocks not yet confirmed by the server.
    ClientBlockWishes = 0x69,
    /// construct-client: installed sticker packs, recents, order.
    ClientStickerState = 0x6A,
    /// construct-client: the VEIL fronts learned and still usable.
    ClientVeilFronts = 0x6B,
    /// A client's incoming OS share, including keys for its local sealed source files.
    ClientShareDraft = 0x6C,
    /// A sealed outgoing photo waiting for the media service's acknowledgement.
    ClientPhotoUpload = 0x6D,

    // Utilities
    Generic = 0x7F,
}

impl CfeMessageType {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0x01 => Self::PrivateKeys,
            0x02 => Self::SessionState,
            0x03 => Self::OtpkBundle,
            0x05 => Self::OrchestratorState,
            0x06 => Self::AccountKey,
            0x07 => Self::PeerAccountTrust,
            0x08 => Self::AccountKeyring,
            0x20 => Self::KyberPrivateKeys,
            0x44 => Self::MlsStore,
            0x60 => Self::MailboxGapNotice,
            0x61 => Self::FanoutRetryQueue,
            0x62 => Self::ReadSyncState,
            0x63 => Self::IntakePublished,
            0x64 => Self::PrivacyPassWallet,
            0x65 => Self::OwedReceipts,
            0x66 => Self::AccountSuspension,
            0x68 => Self::ClientAuthSession,
            0x69 => Self::ClientBlockWishes,
            0x6A => Self::ClientStickerState,
            0x6B => Self::ClientVeilFronts,
            0x6C => Self::ClientShareDraft,
            0x6D => Self::ClientPhotoUpload,
            0x7F => Self::Generic,
            _ => return None,
        })
    }
}

// ============================================================================
// CFE payload schemas (v1)
// ============================================================================

/// A signed prekey the bundle does not serve but a first message may still name: a previous one
/// (`CfePrivateKeysV1.old_spks`) or the next one (`pending_spk`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeStoredSpkV1 {
    #[serde(rename = "priv")]
    pub spk_priv: SecretBytes,
    #[serde(rename = "sig")]
    pub spk_sig: ByteBuf,
    #[serde(rename = "id")]
    pub spk_id: u32,
    /// Unix timestamp (seconds) when this key was originally created.
    #[serde(rename = "ts")]
    pub created_at: i64,
    /// When it was rotated out; retention (14 days) counts from here. Absent in records written
    /// before it existed — read as "retired at import".
    #[serde(rename = "rt", default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePrivateKeysV1 {
    #[serde(rename = "suite_id")]
    pub suite_id: u8,

    #[serde(rename = "ik_priv")]
    pub ik_priv: SecretBytes,
    #[serde(rename = "sk_priv")]
    pub sk_priv: SecretBytes,
    #[serde(rename = "spk_priv")]
    pub spk_priv: SecretBytes,
    #[serde(rename = "spk_sig")]
    pub spk_sig: ByteBuf,

    #[serde(rename = "spk_id")]
    pub spk_id: u32,

    #[serde(rename = "ik_pub")]
    pub ik_pub: ByteBuf,
    #[serde(rename = "vk_pub")]
    pub vk_pub: ByteBuf,
    #[serde(rename = "spk_pub")]
    pub spk_pub: ByteBuf,

    /// Previous signed prekeys retained for cross-restart RESPONDER compatibility.
    /// Entries retired longer than `prekey_cleanup_period_secs` (14 days) ago are pruned.
    #[serde(rename = "old_spks", default, skip_serializing_if = "Vec::is_empty")]
    pub old_spks: Vec<CfeStoredSpkV1>,

    /// The signed prekey offered to the server whose answer has not come. Absent in records
    /// written before 0.120.0, and a core before that reads past it.
    #[serde(rename = "pend_spk", default, skip_serializing_if = "Option::is_none")]
    pub pending_spk: Option<CfeStoredSpkV1>,

    /// Optional independent hybrid PQ signature private key (Ed25519 + ML-DSA-65).
    /// 2016 bytes when present: [ed25519_seed(32) | mldsa65_seed(32) | mldsa65_pk(1952)].
    /// Owned by the core (persisted in CFE) for centralized crypto key management.
    /// Lazily created; absent for legacy pre-hybrid accounts until first ensure.
    #[serde(rename = "hs_priv", default, skip_serializing_if = "Option::is_none")]
    pub hybrid_sig_priv: Option<SecretBytes>,
    // `kyber_spk` (the ML-KEM-768 signed prekey) was here. The core's ML-KEM-1024 prekeys are
    // their own blob (`KyberPrivateKeys`); a record that still carries the key reads without it.
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeSkippedKeyEntryV1 {
    #[serde(rename = "dh_pub")]
    pub dh_pub: ByteBuf,
    #[serde(rename = "n")]
    pub msg_number: u32,
    #[serde(rename = "k")]
    pub key_bytes: SecretBytes,
    #[serde(rename = "ts")]
    pub timestamp: u64,
}

/// A receiving chain the ratchet has left: the sender's ratchet key and the position reached.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeLeftChainV1 {
    #[serde(rename = "dh_pub")]
    pub dh_pub: ByteBuf,
    #[serde(rename = "n")]
    pub reached: u32,
}

/// `PrekeyHeader` in a session record: public values only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePrekeyHeaderV1 {
    #[serde(rename = "otpk")]
    pub one_time_prekey_id: u32,
    #[serde(rename = "kid")]
    pub kyber_prekey_id: u32,
    #[serde(rename = "ct")]
    pub kem_ciphertext: ByteBuf,
    /// The initiator's ML-KEM-1024 identity key the first flight carries.
    #[serde(rename = "ikk", default)]
    pub kem_identity: ByteBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeSessionStateV1 {
    #[serde(rename = "ver")]
    pub ver: u8,

    #[serde(rename = "suite_id")]
    pub suite_id: u8,

    #[serde(rename = "contact_id")]
    pub contact_id: String,

    #[serde(rename = "local_uid")]
    pub local_uid: String,

    /// 16 bytes derived shared session ID (hex → raw bytes)
    #[serde(rename = "session_id")]
    pub session_id: ByteBuf,

    #[serde(rename = "rk")]
    pub rk: SecretBytes,
    #[serde(rename = "sck")]
    pub sck: SecretBytes,
    #[serde(rename = "rck")]
    pub rck: SecretBytes,

    #[serde(rename = "scl")]
    pub scl: u32,
    #[serde(rename = "rcl")]
    pub rcl: u32,
    #[serde(rename = "psl")]
    pub psl: u32,

    #[serde(rename = "dh_priv")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dh_priv: Option<SecretBytes>,

    #[serde(rename = "dh_pub")]
    pub dh_pub: ByteBuf,

    #[serde(rename = "rdh_pub")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdh_pub: Option<ByteBuf>,

    /// v2 skipped keys (remote DH pub + msg_number).
    ///
    /// Spec v2.0 describes `skipped` as a flat map, but the core tracks the
    /// full (dh_pub, msg_number) tuple to avoid cross-chain collisions.
    #[serde(rename = "skipped")]
    #[serde(default)]
    pub skipped: Vec<CfeSkippedKeyEntryV1>,

    /// The receiving chains the ratchet has left, newest last (`LeftReceivingChain`). Absent on
    /// blobs written before 0.77.1: none remembered, so a repeat from a chain left before the
    /// upgrade fails as it did then.
    #[serde(rename = "left", default, skip_serializing_if = "Vec::is_empty")]
    pub left_chains: Vec<CfeLeftChainV1>,

    // `pq_rk1` (the v1 responder's pre-contribution root key) was here; v1 is gone and the
    // named-map codec ignores the key in older blobs.
    /// INITIATOR, until the peer answers: the handshake header the first flight repeats.
    #[serde(rename = "pkh", default, skip_serializing_if = "Option::is_none")]
    pub prekey_header: Option<CfePrekeyHeaderV1>,

    /// `PqHandshake::as_u8`. Absent on blobs written before PQXDH v2.
    #[serde(rename = "pqh", default, skip_serializing_if = "Option::is_none")]
    pub pq_handshake: Option<u8>,

    /// Unix timestamp of the last DH ratchet step (zero = unknown / legacy session).
    #[serde(rename = "lra")]
    #[serde(default)]
    pub last_ratchet_at: u64,

    /// The highest AD version the peer has sent (`double_ratchet::AD_VERSION_*`); 0 on blobs
    /// written before 2026-10-20, read as legacy (3).
    #[serde(rename = "adv", default, skip_serializing_if = "u8_is_zero")]
    pub peer_ad_version: u8,

    /// `PqAuthentication::as_u8` — whose Kyber key the PQ layer came from. Absent (0,
    /// `Unknown`) on blobs written before 2026-09-24.
    #[serde(rename = "pqa")]
    #[serde(default)]
    pub pq_authentication: u8,
    /// A KEM secret has been mixed into the root key. Absent on older blobs: unknown.
    #[serde(rename = "pqap")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_applied: Option<bool>,

    /// INITIATOR: the first receiving ratchet step mixes the answer to our KEM identity key
    /// (`IdentityProof::AwaitingAnswer`).
    #[serde(rename = "ipw", default, skip_serializing_if = "std::ops::Not::not")]
    pub identity_proof_awaiting: bool,

    /// RESPONDER: the answer to the initiator's KEM identity key, carried until it proves itself
    /// (`IdentityProof::Answered`).
    #[serde(rename = "ipc", default, skip_serializing_if = "Option::is_none")]
    pub identity_proof_ciphertext: Option<ByteBuf>,

    // ── Sparse continuous PQ ratchet (suite_id = PQ_RATCHET = 4) ──────────────
    // `pqr` held the suite-3 state (epoch secrets). Suite 3 is retired: its blobs are refused at
    // the suite id, and the key is not reused — the named-map codec ignores it on an old blob.
    /// PQ-ratchet sub-state: epoch chains and skipped PQ keys (PQR-2,
    /// `decisions/pq-ratchet-per-message-chain.md`). Present only for PQ-ratchet sessions.
    /// Atomic: either the whole PQ state is here or the session has none.
    #[serde(rename = "pqr2")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqr: Option<CfePqRatchetStateV2>,

    /// The states this one replaced with the same device, newest first — what a message the peer
    /// sent before it saw the replacement still decrypts on. Set on the current state of a record
    /// only; each previous state's own list is empty. See
    /// `decisions/sessions-renew-by-sending.md`.
    #[serde(rename = "prev", default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<CfePreviousStateV1>,
    /// Set when the record holds no current state: the top-level state is then the newest
    /// previous one, retired as this says. A record retired by the peer's decryption error has
    /// only previous states until the next send opens a new one, and must survive a restart
    /// meanwhile.
    #[serde(rename = "ret", default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<CfeRetiredMarkV1>,
}

/// How the top-level state of a record with no current state was retired.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeRetiredMarkV1 {
    #[serde(rename = "at")]
    pub retired_at: u64,
    #[serde(rename = "hb", default)]
    pub held_back: bool,
}

/// A session state a newer one replaced, and when.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePreviousStateV1 {
    /// Unix seconds when it stopped being the current state.
    #[serde(rename = "at")]
    pub retired_at: u64,
    #[serde(rename = "s")]
    pub state: CfeSessionStateV1,
    /// Retired because the peer could not read it: it still decrypts what arrives on it, but is
    /// never made current again (`SessionLifecycleManager::retire_current`).
    #[serde(rename = "hb", default, skip_serializing_if = "std::ops::Not::not")]
    pub held_back: bool,
}

/// One direction's PQ chain: the index its next key carries, and the 32-byte chain key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqChainV2 {
    #[serde(rename = "i")]
    pub index: u32,
    #[serde(rename = "k")]
    pub key: SecretBytes,
}

/// One epoch's chains. `send` is absent once a newer epoch sends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqEpochChainsV2 {
    #[serde(rename = "e")]
    pub epoch: u32,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub send: Option<CfePqChainV2>,
    #[serde(rename = "r")]
    pub recv: CfePqChainV2,
}

/// A PQ chain key kept for a message not yet received: `(epoch, index)`, the key, and when it
/// was kept (unix seconds — ages out with the classical skipped keys).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqSkippedKeyV2 {
    #[serde(rename = "e")]
    pub epoch: u32,
    #[serde(rename = "i")]
    pub index: u32,
    #[serde(rename = "k")]
    pub key: SecretBytes,
    #[serde(rename = "t")]
    pub at: u64,
}

/// Initiator-side in-flight PQ exchange: fresh ML-KEM-768 keypair proposing
/// `epoch`. The secret key is `SecretBytes`: zeroized on drop, redacted in `Debug`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqPendingExchangeV1 {
    #[serde(rename = "e")]
    pub epoch: u32,
    #[serde(rename = "pk")]
    pub public: ByteBuf,
    #[serde(rename = "sk")]
    pub secret: SecretBytes,
}

/// Responder-side pending PQ ciphertext plus the *provisional* epoch's chains. This may be the
/// only copy of an epoch the initiator already activated — losing it on restore would make that
/// epoch permanently undecryptable, which is why it must be persisted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqPendingCiphertextV2 {
    #[serde(rename = "e")]
    pub epoch: u32,
    /// 8-byte hash of the encapsulation key this ciphertext was built against.
    #[serde(rename = "h")]
    pub ek_hash: ByteBuf,
    #[serde(rename = "c")]
    pub ciphertext: ByteBuf,
    #[serde(rename = "ch")]
    pub chains: CfePqEpochChainsV2,
}

/// Complete PQ-ratchet sub-state — everything a restored session needs to keep deriving keys,
/// completing in-flight exchanges, and driving the cadence exactly as before serialization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePqRatchetStateV2 {
    /// Whether this side drives the exchange cadence (DR initiator).
    #[serde(rename = "ini")]
    pub is_initiator: bool,
    /// Highest completed epoch — the one outgoing messages are keyed on.
    #[serde(rename = "cur")]
    pub current_epoch: u32,
    /// Completed epochs' chains (bounded by `PQ_CHAIN_RETENTION`).
    #[serde(rename = "chs", default)]
    pub chains: Vec<CfePqEpochChainsV2>,
    #[serde(rename = "skp", default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<CfePqSkippedKeyV2>,
    #[serde(rename = "pend")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_exchange: Option<CfePqPendingExchangeV1>,
    #[serde(rename = "ct")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ciphertext: Option<CfePqPendingCiphertextV2>,
    /// Unix timestamp when `pending_exchange` was created (abandonment cutoff).
    #[serde(rename = "ts")]
    #[serde(default)]
    pub pending_since: u64,
    /// DH-ratchet turns since the last exchange started (cadence counter).
    #[serde(rename = "turns")]
    #[serde(default)]
    pub turns_since_mix: u32,
    /// Unix time the current epoch began (PQR-1 age trigger). 0 = unknown, read as old.
    #[serde(rename = "since")]
    #[serde(default)]
    pub epoch_since: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeOtpkRecordV1 {
    #[serde(rename = "id")]
    pub id: u32,
    #[serde(rename = "priv")]
    pub priv_key: SecretBytes,
    #[serde(rename = "pub")]
    pub pub_key: ByteBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeOtpkBundleV1 {
    #[serde(rename = "records")]
    pub records: Vec<CfeOtpkRecordV1>,
    #[serde(rename = "next_id")]
    pub next_id: u32,
}

// ── The account key ───────────────────────────────────────────────────────────

/// `crypto::account_key::held::Keyring::answer`. msg_type = `AccountKey` (0x06).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeAccountKeyHandedV1 {
    #[serde(rename = "gen")]
    pub generation: u32,
    /// Ed25519 seed (32) ‖ ML-DSA-65 seed (32).
    #[serde(rename = "seeds")]
    pub seeds: SecretBytes,
    /// The account's address, when the device that hands the key knows it.
    #[serde(rename = "addr", default, skip_serializing_if = "Option::is_none")]
    pub address: Option<ByteBuf>,
}

/// One `crypto::account_key::AccountKey` of a `CfeAccountKeyringV1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeAccountKeyV1 {
    #[serde(rename = "gen")]
    pub generation: u32,
    /// Ed25519 seed (32) ‖ ML-DSA-65 seed (32).
    #[serde(rename = "seeds")]
    pub seeds: SecretBytes,
}

/// `crypto::account_key::held::Keyring`. msg_type = `AccountKeyring` (0x08).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeAccountKeyringV1 {
    /// The key the server listed as the account's.
    #[serde(rename = "held", default, skip_serializing_if = "Option::is_none")]
    pub held: Option<CfeAccountKeyV1>,
    /// Made here, not listed by the server yet.
    #[serde(rename = "pending", default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<CfeAccountKeyV1>,
}

/// A device an account key signed, and the SHA-256 of its hybrid key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeAccountMemberV1 {
    #[serde(rename = "id")]
    pub device_id: String,
    #[serde(rename = "hs")]
    pub hybrid: ByteBuf,
}

/// `crypto::account_key::trust::PeerTrust`. msg_type = `PeerAccountTrust` (0x07).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfePeerAccountTrustV1 {
    /// 0 with an empty `key`: no key held.
    #[serde(rename = "gen")]
    pub generation: u32,
    /// The account key's fingerprint.
    #[serde(rename = "key")]
    pub key: ByteBuf,
    #[serde(rename = "members")]
    pub members: Vec<CfeAccountMemberV1>,
    /// Nobody is believed but by this key.
    #[serde(rename = "alone", default)]
    pub alone: bool,
    #[serde(rename = "warned")]
    pub warned: Vec<String>,
    /// Empty: none.
    #[serde(rename = "warned_key")]
    pub warned_key: ByteBuf,
}

// ── Kyber prekeys (ML-KEM-1024, PQXDH v2) ─────────────────────────────────────

/// One Kyber prekey the core holds: the FIPS 203 seed is the whole secret, the public key is
/// derived from it, and the signatures are re-made on demand — so a pool entry is ~80 bytes, not
/// the ~5 KB a key, its expanded secret and a hybrid signature would take.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeKyberPrekeyV1 {
    #[serde(rename = "id")]
    pub key_id: u32,
    /// Signed `created_at` (unix seconds).
    #[serde(rename = "ts")]
    pub created_at: u64,
    /// 64-byte ML-KEM seed `d ‖ z`.
    #[serde(rename = "seed")]
    pub seed: SecretBytes,
}

/// A Kyber SPK that has been rotated out, kept for first messages still in flight to it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeRetiredKyberSpkV1 {
    #[serde(rename = "k")]
    pub prekey: CfeKyberPrekeyV1,
    /// When it stopped being current (unix seconds); dropped 14 days later.
    #[serde(rename = "rt")]
    pub retired_at: u64,
}

/// All of the core's Kyber prekeys. msg_type = `KyberPrivateKeys` (0x20).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CfeKyberPrekeysV1 {
    #[serde(rename = "spk", default, skip_serializing_if = "Option::is_none")]
    pub spk: Option<CfeKyberPrekeyV1>,
    /// Generated and handed out for upload, not yet confirmed.
    #[serde(rename = "pend", default, skip_serializing_if = "Option::is_none")]
    pub pending_spk: Option<CfeKyberPrekeyV1>,
    #[serde(rename = "old", default)]
    pub retired_spks: Vec<CfeRetiredKyberSpkV1>,
    #[serde(rename = "otpk", default)]
    pub otpks: Vec<CfeKyberPrekeyV1>,
    #[serde(rename = "nspk")]
    pub next_spk_id: u32,
    #[serde(rename = "notpk")]
    pub next_otpk_id: u32,
}

// ── OpenMLS store CFE types (0x44) ────────────────────────────────────────────

/// One key/value pair of the OpenMLS `MemoryStorage` snapshot.
///
/// Part of `CfeMlsStoreV1`. Keys and values are opaque OpenMLS-internal
/// encodings (versioned by openmls itself) — we persist them verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeMlsStoreEntryV1 {
    #[serde(rename = "k")]
    pub key: ByteBuf,
    #[serde(rename = "v")]
    pub value: SecretBytes,
}

/// Device-level OpenMLS storage snapshot: ALL group states, ratchet secrets
/// and key-package private material in one blob.
///
/// msg_type = `MlsStore` (0x44).
///
/// Exported by `group::MlsStore::export_cfe()` after every mutating MLS
/// operation; the host app persists it in the platform secure store and
/// restores via `MlsStore::import_cfe()` (device Ed25519 signer is passed
/// separately — it is never part of the blob).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeMlsStoreV1 {
    /// Schema version — always 1 for this format.
    #[serde(rename = "ver")]
    pub version: u8,
    /// Storage entries, sorted by key for deterministic encoding.
    #[serde(rename = "entries")]
    pub entries: Vec<CfeMlsStoreEntryV1>,
    /// This device's own commits the server has not answered yet, one a group at most. Absent in
    /// a store written before 0.130.0.
    #[serde(rename = "own", default, skip_serializing_if = "Vec::is_empty")]
    pub own_commits: Vec<CfeMlsOwnCommitV1>,
}

/// Which bytes the pending commit of a group is: OpenMLS keeps the state it leads to, not the
/// message. Part of `CfeMlsStoreV1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeMlsOwnCommitV1 {
    #[serde(rename = "g")]
    pub group_id: ByteBuf,
    /// SHA-256 of the commit as sent.
    #[serde(rename = "h")]
    pub commit_hash: ByteBuf,
}

// ── Orchestrator State CFE types (0x05) ───────────────────────────────────────

/// A single entry in the ACK deduplication cache snapshot.
/// Only the message ID is stored — timestamps are not needed for in-memory
/// recovery (the platform persistent store handles expiry).
///
/// Part of `CfeOrchestratorStateV1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeAckRecordV1 {
    /// The stable message UUID that has been processed.
    #[serde(rename = "id")]
    pub message_id: String,
}

/// Full CFE snapshot of the orchestrator's transient coordination state.
///
/// msg_type = `OrchestratorState` (0x05).
///
/// Holds the identity pins, the prekey epochs and the envelope book (`SessionLifecycleManager`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeOrchestratorStateV1 {
    /// Schema version — always 1 for this format.
    #[serde(rename = "ver")]
    pub ver: u8,
    /// The local user's stable UUID.
    #[serde(rename = "uid")]
    pub my_user_id: String,
    /// Ids of processed messages.
    ///
    /// **Written empty since 2026-07-28 and not read since 0.109**: the record is in the store that
    /// keeps opened messages. The key is still written because older cores require it.
    #[serde(rename = "acks")]
    pub processed_ids: Vec<CfeAckRecordV1>,
    // `heals` (the session-healing queue) was here until 2026-09-27; heals are gone and the
    // named-map codec ignores the key in older blobs. Do not reuse the name.
    /// Devices a session open was in flight for.
    ///
    /// **Written empty and not read since 0.101.2**: an open does not outlive the process that
    /// runs it, and a restored lock held messages behind one nobody ran. The key is still written
    /// because older cores require it.
    #[serde(rename = "locks")]
    pub init_locks: Vec<String>,
    // `arcs` and `arc_ts` (the core's archive of a session an END_SESSION tore down) were here
    // until 2026-09-27; END_SESSION is gone and a record keeps its previous states instead. The
    // named-map codec ignores the keys in older blobs. Do not reuse the names.
    // `ptk` (contactId → last seen OTPK ID, reinstall detection) was here; nothing ever read it.
    // The named-map codec ignores the key in older blobs. Do not reuse the name.
    // `skd` (devices that had signed a v1 Kyber SPK) and `prd` (devices that had advertised the
    // PQ ratchet) were here; PQXDH v2 refuses every unsigned bundle and makes the PQ-ratchet suite mandatory,
    // so neither ledger has anything left to remember. Old keys are ignored on read.
    /// Device → SHA-256 of its pinned hybrid identity key, sorted by device.
    #[serde(rename = "hip", default, skip_serializing_if = "Vec::is_empty")]
    pub hybrid_identity_pins: Vec<CfeHybridPinV1>,
    /// Device → SHA-256 of the KEM identity key its first message named, sorted by device.
    /// Same shape as a hybrid pin.
    #[serde(rename = "kip", default, skip_serializing_if = "Vec::is_empty")]
    pub kem_identity_pins: Vec<CfeHybridPinV1>,
    /// The envelope book: every session envelope key pair, newest first
    /// (`crypto::sealed_sender::book`). Absent in blobs older than construct-core 0.26.
    #[serde(rename = "env", default, skip_serializing_if = "Vec::is_empty")]
    pub envelope_book: Vec<CfeEnvelopeEntryV1>,
    /// Device → the highest SPK rotation epoch a bundle of that device has been admitted with
    /// (`SessionLifecycleManager::spk_epochs`). Absent before construct-core 0.53.
    #[serde(rename = "spke", default, skip_serializing_if = "Vec::is_empty")]
    pub spk_epochs: Vec<CfeSpkEpochV1>,
}

/// One envelope book entry. `keys` = send `env ‖ tag` ‖ recv `env ‖ tag` (128 bytes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeEnvelopeEntryV1 {
    #[serde(rename = "d")]
    pub device_id: String,
    #[serde(rename = "s")]
    pub session_id: String,
    #[serde(rename = "k")]
    pub keys: SecretBytes,
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<u64>,
    /// The handshake's first-flight key while its first flights last: SHA-256 of the ML-KEM
    /// ciphertext ‖ key ‖ BE64(handshake time) (72 bytes). Absent before construct-core 0.27.
    #[serde(rename = "ff", default, skip_serializing_if = "Option::is_none")]
    pub first_flight: Option<SecretBytes>,
}

/// The highest SPK rotation epoch admitted from one device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeSpkEpochV1 {
    #[serde(rename = "d")]
    pub device_id: String,
    #[serde(rename = "e")]
    pub epoch: u32,
}

/// A pinned hybrid identity key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfeHybridPinV1 {
    #[serde(rename = "d")]
    pub device_id: String,
    #[serde(rename = "fp")]
    pub fingerprint: ByteBuf,
}

fn u8_is_zero(v: &u8) -> bool {
    *v == 0
}

#[cfg(test)]
mod tests {
    use super::CfeMessageType::{self, *};

    /// The registry's bytes are a persisted format: a blob on a device names its type by them.
    /// Every byte the reader accepts is listed here, and each reads back as the type that
    /// writes it. Mutation: drop a type's arm, or map a byte to another type.
    #[test]
    fn every_type_byte_reads_back_as_its_type() {
        let registry = [
            (0x01, PrivateKeys),
            (0x02, SessionState),
            (0x03, OtpkBundle),
            (0x05, OrchestratorState),
            (0x06, AccountKey),
            (0x07, PeerAccountTrust),
            (0x08, AccountKeyring),
            (0x20, KyberPrivateKeys),
            (0x44, MlsStore),
            (0x60, MailboxGapNotice),
            (0x61, FanoutRetryQueue),
            (0x62, ReadSyncState),
            (0x63, IntakePublished),
            (0x64, PrivacyPassWallet),
            (0x65, OwedReceipts),
            (0x66, AccountSuspension),
            (0x68, ClientAuthSession),
            (0x69, ClientBlockWishes),
            (0x6A, ClientStickerState),
            (0x6B, ClientVeilFronts),
            (0x6C, ClientShareDraft),
            (0x6D, ClientPhotoUpload),
            (0x7F, Generic),
        ];
        for (byte, ty) in registry {
            assert_eq!(ty as u8, byte);
            assert_eq!(CfeMessageType::from_u8(byte), Some(ty), "{byte:#04x}");
        }
        let accepted = (0..=u8::MAX)
            .filter(|b| CfeMessageType::from_u8(*b).is_some())
            .count();
        assert_eq!(
            accepted,
            registry.len(),
            "a byte the registry above does not list"
        );
    }
}
