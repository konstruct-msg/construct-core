//! This device's long-term keys: identity, signing, signed and one-time prekeys.
//!
//! A [`KeyManager`] always holds the first three: it is generated with them or restored from the
//! record that carries them. What the device does with its own keys is in `device_ops`, and with the
//! account's in `account_ops`; the seeds and private halves stay in here.

mod account_ops;
mod device_ops;

use crate::cfe::{
    self, CfeError, CfeKyberPrekeysV1, CfeMessageType, CfeOtpkBundleV1, CfeOtpkRecordV1,
    CfePrivateKeysV1, CfeStoredSpkV1,
};
use crate::crypto::CryptoProvider;
use crate::crypto::account_key::held::Keyring;
use crate::crypto::handshake::X3DHPublicKeyBundle;
use crate::crypto::handshake::signing::build_x3dh_sign_message;
use crate::crypto::kyber_prekeys::{
    KYBER_OTPK_ID_START, KyberPrekey, KyberPrekeyStore, KyberPrekeyUpload,
};
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::crypto::{Error, Result, SecretBytes, SuiteID};
use serde_bytes::ByteBuf;
use std::collections::HashMap;

pub use crate::crypto::handshake::signing::build_prologue;
pub use crate::limits::{
    MAX_UNANSWERED_HANDSHAKE_AGE_SECS, QUEUE_TTL_SECS, SPK_RETENTION_AFTER_ROTATION_SECS,
};

/// HKDF info of the KEM identity seed (`KeyManager::kem_identity_seed`).
const KEM_IDENTITY_SEED_INFO: &[u8] = b"Construct-KEM-identity-v1";

/// Where the ids of one-time prekeys start: apart from the signed prekeys', which start at 1.
const OTPK_ID_START: u32 = 1_000_000;

/// The key record's `suite_id`: X25519 and Ed25519, the only long-term keys it has carried.
const KEY_RECORD_SUITE: u8 = 1;

type KemKeyPair<P> = (
    <P as CryptoProvider>::KemPrivateKey,
    <P as CryptoProvider>::KemPublicKey,
);

fn restored_kem_pair<P: CryptoProvider>(private: SecretBytes) -> Result<KemKeyPair<P>> {
    let private = P::kem_private_key_from_bytes(private.into_vec());
    let public = P::from_private_key_to_public_key(&private)?;
    Ok((private, public))
}

/// A signed prekey: the one the bundle serves, the next one, or one rotated out.
#[derive(Clone)]
pub struct PrekeyStore<P: CryptoProvider> {
    pub key_pair: (P::KemPrivateKey, P::KemPublicKey),
    pub signature: Vec<u8>,
    pub created_at: i64,
    pub key_id: u32,
    /// When it stopped being the current SPK; `None` while it is current. Retention counts from
    /// here — `created_at` is 0 for an SPK restored from the key record, so counting from creation
    /// deleted the previous SPK the moment a restored device rotated.
    pub retired_at: Option<i64>,
}

impl<P: CryptoProvider> PrekeyStore<P> {
    /// A new one, signed by the identity signing key.
    fn generate(signing_key: &P::SignaturePrivateKey, key_id: u32, now: u64) -> Result<Self> {
        let key_pair = P::generate_kem_keys()?;
        // The prologue names the protocol and the suite, against key substitution.
        let mut message = build_prologue(suite::<P>());
        message.extend_from_slice(key_pair.1.as_ref());
        let signature = P::sign(signing_key, &message)?;
        Ok(Self {
            key_pair,
            signature,
            created_at: now as i64,
            key_id,
            retired_at: None,
        })
    }

    fn from_record(record: CfeStoredSpkV1) -> Result<Self> {
        Ok(Self {
            key_pair: restored_kem_pair::<P>(record.spk_priv)?,
            signature: record.spk_sig.into_vec(),
            created_at: record.created_at,
            key_id: record.spk_id,
            retired_at: record.retired_at,
        })
    }

    fn to_record(&self) -> CfeStoredSpkV1 {
        CfeStoredSpkV1 {
            spk_priv: self.key_pair.0.as_ref().to_vec().into(),
            spk_sig: ByteBuf::from(self.signature.clone()),
            spk_id: self.key_id,
            created_at: self.created_at,
            retired_at: self.retired_at,
        }
    }
}

/// The provider guarantees its id is a known suite.
fn suite<P: CryptoProvider>() -> SuiteID {
    SuiteID::from_u16_unchecked(P::suite_id())
}

/// What to upload for the classic signed prekey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPrekeyUpload {
    pub key_id: u32,
    /// X25519 public key (32 bytes).
    pub public_key: Vec<u8>,
    /// Ed25519 by the identity signing key over the X3DH sign message.
    pub signature: Vec<u8>,
    /// Ed25519 + ML-DSA-65 by the hybrid identity key over the same message.
    pub hybrid_signature: Vec<u8>,
}

/// Both signed prekeys of one rotation; they go to the server in one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpkRotation {
    pub classic: SignedPrekeyUpload,
    pub kyber: KyberPrekeyUpload,
}

/// The keys of this device: X25519 and Ed25519, beside their post-quantum counterparts.
pub type ClassicKeys = KeyManager<ClassicSuiteProvider>;

pub struct KeyManager<P: CryptoProvider> {
    identity_key: KemKeyPair<P>,

    signing_key: (P::SignaturePrivateKey, P::SignaturePublicKey),

    /// The one the registration bundle serves.
    signed_prekey: PrekeyStore<P>,

    /// The next one, offered to the server and not confirmed. It is in the key record before it
    /// leaves the device, and it opens first messages: the server may have it already.
    pending_signed_prekey: Option<PrekeyStore<P>>,

    /// Rotated out, kept for first messages still in flight to them.
    old_prekeys: HashMap<u32, PrekeyStore<P>>,

    next_prekey_id: u32,

    /// Each is burned by the first session opened with it.
    one_time_prekeys: HashMap<u32, KemKeyPair<P>>,

    next_otpk_id: u32,

    /// The hybrid signature key (Ed25519 + ML-DSA-65, 2016 bytes), independent of `signing_key`.
    /// `None` until `ensure_hybrid_signature_key`.
    hybrid_sig_priv: Option<SecretBytes>,

    /// The ML-KEM-1024 prekeys (PQXDH v2): signed prekey with rotation history, one-time pool.
    /// Persisted as its own CFE blob (`KyberPrivateKeys`), like the X25519 one-time pool.
    kyber_prekeys: KyberPrekeyStore,

    /// The account's key, one for all its devices. Its own CFE blob (`AccountKeyring`), empty until
    /// the platform hands it back.
    account_keyring: Keyring,
}

impl<P: CryptoProvider> KeyManager<P> {
    /// A new device: identity, signing key and the first signed prekey.
    pub fn generate(now: u64) -> Result<Self> {
        let signing_key = P::generate_signature_keys()?;
        let signed_prekey = PrekeyStore::generate(&signing_key.0, 1, now)?;
        Ok(Self::holding(
            P::generate_kem_keys()?,
            signing_key,
            signed_prekey,
        ))
    }

    fn holding(
        identity_key: KemKeyPair<P>,
        signing_key: (P::SignaturePrivateKey, P::SignaturePublicKey),
        signed_prekey: PrekeyStore<P>,
    ) -> Self {
        Self {
            identity_key,
            signing_key,
            next_prekey_id: signed_prekey.key_id.saturating_add(1),
            signed_prekey,
            pending_signed_prekey: None,
            old_prekeys: HashMap::new(),
            one_time_prekeys: HashMap::new(),
            next_otpk_id: OTPK_ID_START,
            hybrid_sig_priv: None,
            kyber_prekeys: Default::default(),
            account_keyring: Keyring::default(),
        }
    }

    // ── The key record ────────────────────────────────────────────────────────
    // `CfePrivateKeysV1`, both ways. The one-time prekeys and the Kyber prekeys are records of
    // their own.

    /// The device a record describes. A rotated-out signed prekey past its retention at `now` is
    /// dropped.
    pub fn from_record(record: CfePrivateKeysV1, now: u64) -> Result<Self> {
        let signing_private = P::signature_private_key_from_bytes(record.sk_priv.into_vec());
        let signing_public = P::from_signature_private_to_public(&signing_private)?;
        let signed_prekey = PrekeyStore::from_record(CfeStoredSpkV1 {
            spk_priv: record.spk_priv,
            spk_sig: record.spk_sig,
            spk_id: record.spk_id,
            created_at: 0, // the record does not carry it
            retired_at: None,
        })?;
        let mut keys = Self::holding(
            restored_kem_pair::<P>(record.ik_priv)?,
            (signing_private, signing_public),
            signed_prekey,
        );
        if let Some(private) = record.hybrid_sig_priv {
            keys.set_hybrid_signature_private(private.into_vec())?;
        }
        for old in record.old_spks {
            keys.restore_old_prekey(old, now)?;
        }
        if let Some(pending) = record.pending_spk {
            keys.reserve_prekey_id(pending.spk_id);
            keys.pending_signed_prekey = Some(PrekeyStore::from_record(pending)?);
        }
        Ok(keys)
    }

    /// The record `from_record` restores.
    pub(crate) fn to_record(&self) -> CfePrivateKeysV1 {
        // Sorted: they are held in a HashMap, and one state should write one record, not a
        // different byte string per process.
        let mut old_spks: Vec<_> = self
            .old_prekeys
            .values()
            .map(PrekeyStore::to_record)
            .collect();
        old_spks.sort_by_key(|old| old.spk_id);
        let current = self.signed_prekey.to_record();
        CfePrivateKeysV1 {
            suite_id: KEY_RECORD_SUITE,
            ik_priv: self.identity_key.0.as_ref().to_vec().into(),
            sk_priv: self.signing_key.0.as_ref().to_vec().into(),
            spk_priv: current.spk_priv,
            spk_sig: current.spk_sig,
            spk_id: current.spk_id,
            ik_pub: ByteBuf::from(self.identity_key.1.as_ref()),
            vk_pub: ByteBuf::from(self.signing_key.1.as_ref()),
            spk_pub: ByteBuf::from(self.signed_prekey.key_pair.1.as_ref()),
            old_spks,
            pending_spk: self
                .pending_signed_prekey
                .as_ref()
                .map(PrekeyStore::to_record),
            hybrid_sig_priv: self.hybrid_sig_priv.clone(),
        }
    }

    pub(crate) fn export_private_keys_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        cfe::encode(CfeMessageType::PrivateKeys, &self.to_record())
    }

    /// Keep a rotated-out signed prekey from the record, unless its retention has ended. One
    /// written before `retired_at` existed counts as retired now: it gets a full window rather
    /// than being judged by a creation time that may be 0.
    fn restore_old_prekey(&mut self, mut record: CfeStoredSpkV1, now: u64) -> Result<()> {
        let now = now as i64;
        let retired_at = *record.retired_at.get_or_insert(now);
        if now - retired_at >= SPK_RETENTION_AFTER_ROTATION_SECS as i64 {
            return Ok(());
        }
        self.reserve_prekey_id(record.spk_id);
        self.old_prekeys
            .insert(record.spk_id, PrekeyStore::from_record(record)?);
        Ok(())
    }

    /// No later signed prekey takes an id one already held has.
    fn reserve_prekey_id(&mut self, held: u32) {
        self.next_prekey_id = self.next_prekey_id.max(held.saturating_add(1));
    }

    // ── Identity and signing ──────────────────────────────────────────────────

    pub fn identity_public_key(&self) -> &P::KemPublicKey {
        &self.identity_key.1
    }

    pub(crate) fn identity_secret_key(&self) -> &P::KemPrivateKey {
        &self.identity_key.0
    }

    pub fn verifying_key(&self) -> &P::SignaturePublicKey {
        &self.signing_key.1
    }

    /// Ed25519 over `message` with the identity signing key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        P::sign(&self.signing_key.0, message)
    }

    /// Our public keys, as a peer takes them to open a session with us.
    pub fn registration_bundle(&self) -> X3DHPublicKeyBundle {
        X3DHPublicKeyBundle {
            identity_public: self.identity_key.1.as_ref().to_vec(),
            signed_prekey_public: self.signed_prekey.key_pair.1.as_ref().to_vec(),
            signature: self.signed_prekey.signature.clone(),
            verifying_key: self.signing_key.1.as_ref().to_vec(),
            suite_id: suite::<P>(),
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        }
    }

    // ── Signed prekeys ────────────────────────────────────────────────────────

    pub fn signed_prekey(&self) -> &PrekeyStore<P> {
        &self.signed_prekey
    }

    /// Every signed prekey a first message may have been written to: the current one, the pending
    /// one, then those rotated out, newest first.
    pub(crate) fn signed_prekeys(&self) -> impl Iterator<Item = &PrekeyStore<P>> {
        let mut old: Vec<_> = self.old_prekeys.values().collect();
        old.sort_by_key(|prekey| std::cmp::Reverse(prekey.key_id));
        std::iter::once(&self.signed_prekey)
            .chain(&self.pending_signed_prekey)
            .chain(old)
    }

    /// Start changing both signed prekeys: what to upload, in one request. Until
    /// `commit_spk_rotation` the bundle serves the old ones, and both new ones already open what
    /// is written to them. Called again before that, it returns the same keys: a server that took
    /// them and whose answer was lost is asked to take the same ones.
    ///
    /// The hybrid key must already exist, as for `kyber_prekey_upload`.
    pub(crate) fn begin_spk_rotation(&mut self, now: u64) -> Result<SpkRotation> {
        let kyber = self.begin_kyber_spk_rotation(now)?;
        let classic = self.begin_signed_prekey_rotation(now)?;
        let (key_id, public_key, signature) = (
            classic.key_id,
            classic.key_pair.1.as_ref().to_vec(),
            classic.signature.clone(),
        );
        let message = build_x3dh_sign_message(suite::<P>().as_u16() as u8, &public_key);
        Ok(SpkRotation {
            classic: SignedPrekeyUpload {
                key_id,
                public_key,
                signature,
                hybrid_signature: self.sign_hybrid(&message)?,
            },
            kyber,
        })
    }

    /// The server took the keys of the rotation that `begin_spk_rotation` returned under these
    /// ids: they are current, and the old ones are kept for first messages still in flight.
    /// `false`, and nothing changes, when that classic key is not the pending one. The Kyber key
    /// may have become current before: its first publish sends the same pending key.
    pub(crate) fn commit_spk_rotation(
        &mut self,
        classic_key_id: u32,
        kyber_key_id: u32,
        now: u64,
    ) -> bool {
        if !self.commit_signed_prekey_rotation(classic_key_id, now) {
            return false;
        }
        if self.kyber_prekeys.pending_spk_id() == Some(kyber_key_id) {
            self.commit_kyber_spk_rotation(now);
        }
        true
    }

    fn begin_signed_prekey_rotation(&mut self, now: u64) -> Result<&PrekeyStore<P>> {
        let pending = match self.pending_signed_prekey.take() {
            Some(pending) => pending,
            None => {
                let key_id = self.next_prekey_id;
                let pending = PrekeyStore::generate(&self.signing_key.0, key_id, now)?;
                self.reserve_prekey_id(key_id);
                pending
            }
        };
        Ok(self.pending_signed_prekey.insert(pending))
    }

    fn commit_signed_prekey_rotation(&mut self, key_id: u32, now: u64) -> bool {
        let Some(pending) = self
            .pending_signed_prekey
            .take_if(|pending| pending.key_id == key_id)
        else {
            return false;
        };
        let mut old = std::mem::replace(&mut self.signed_prekey, pending);
        old.retired_at = Some(now as i64);
        self.old_prekeys.insert(old.key_id, old);
        self.cleanup_old_prekeys(SPK_RETENTION_AFTER_ROTATION_SECS as i64, now);
        true
    }

    /// The classic half alone, begun and committed: for tests of what a rotation leaves behind.
    #[cfg(test)]
    pub(crate) fn rotate_signed_prekey(&mut self, now: u64) -> Result<()> {
        let key_id = self.begin_signed_prekey_rotation(now)?.key_id;
        assert!(self.commit_signed_prekey_rotation(key_id, now));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn old_prekeys_count(&self) -> usize {
        self.old_prekeys.len()
    }

    fn cleanup_old_prekeys(&mut self, max_age_seconds: i64, now: u64) {
        let now = now as i64;
        self.old_prekeys.retain(|_, prekey| {
            now - prekey.retired_at.unwrap_or(prekey.created_at) < max_age_seconds
        });
    }

    // ── Hybrid signature key (Ed25519 + ML-DSA-65) ────────────────────────────
    // Independent of the signing key, and in the key record: the platform saves that record after
    // the first `ensure_hybrid_signature_key`.

    /// Our hybrid signature public key (1984 B); the pair is generated on the first call.
    pub fn ensure_hybrid_signature_key(&mut self) -> Result<Vec<u8>> {
        if let Some(private) = &self.hybrid_sig_priv {
            return crate::crypto::hybrid_signature::public_key(private);
        }
        let (private, public) = crate::crypto::hybrid_signature::generate_keypair();
        self.hybrid_sig_priv = Some(private);
        Ok(public)
    }

    /// The hybrid public key, if the pair exists.
    pub fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        self.hybrid_sig_priv
            .as_ref()
            .and_then(|p| crate::crypto::hybrid_signature::public_key(p).ok())
    }

    /// Sign with the hybrid key (3373 B). An error if it was never generated.
    pub fn sign_hybrid(&self, message: &[u8]) -> Result<Vec<u8>> {
        let priv_key = self
            .hybrid_sig_priv
            .as_ref()
            .ok_or_else(|| Error::KeyNotHeld("hybrid signature key".into()))?;
        crate::crypto::hybrid_signature::sign(priv_key, message)
    }

    /// The hybrid signature over the X3DH prekey sign message, generating the key if needed.
    pub fn sign_hybrid_prekey(&mut self, suite_id: u8, public_key: &[u8]) -> Result<Vec<u8>> {
        self.ensure_hybrid_signature_key()?;
        self.sign_hybrid(&build_x3dh_sign_message(suite_id, public_key))
    }

    /// Take over a hybrid private key generated elsewhere (the key record, a platform's own copy).
    pub fn set_hybrid_signature_private(&mut self, priv_bytes: Vec<u8>) -> Result<()> {
        if priv_bytes.len() != crate::crypto::hybrid_signature::PRIVATE_KEY_LEN {
            return Err(Error::InvalidInput(format!(
                "hybrid sig priv size {} != {}",
                priv_bytes.len(),
                crate::crypto::hybrid_signature::PRIVATE_KEY_LEN
            )));
        }
        self.hybrid_sig_priv = Some(priv_bytes.into());
        Ok(())
    }

    /// The seed of this device's ML-KEM-1024 identity key: the key its first flight names and a
    /// responder answers to, which is how the responder learns — post-quantum — that the initiator
    /// is who the first flight claims (decisions/responder-authenticates-initiator-by-kem.md).
    ///
    /// Derived from the ML-DSA-65 seed of the hybrid key, not stored. A stored key generated in
    /// memory and lost before it was persisted would change on the next launch, and every peer
    /// that pinned the old one would refuse this device; the hybrid key is already persisted and
    /// carried by restore. The X25519 identity would not do as the source: a quantum adversary
    /// recovers it from its public half, and this key with it.
    fn kem_identity_seed(&self) -> Result<SecretBytes> {
        let hybrid = self
            .hybrid_sig_priv
            .as_ref()
            .ok_or_else(|| Error::KeyNotHeld("KEM identity: hybrid signature key".into()))?;
        let mldsa_seed = crate::crypto::hybrid_signature::mldsa_seed(hybrid)?;
        P::hkdf_derive_key(
            &[],
            mldsa_seed,
            KEM_IDENTITY_SEED_INFO,
            crate::crypto::pq_x3dh::MLKEM_SEED_SIZE,
        )
    }

    /// This device's ML-KEM-1024 identity public key (1568 bytes); see `kem_identity_seed`.
    pub fn kem_identity_public(&self) -> Result<Vec<u8>> {
        let seed = self.kem_identity_seed()?;
        crate::crypto::pq_x3dh::mlkem1024_public_from_seed(seed.expose()).map_err(Error::Kem)
    }

    /// Decapsulate a responder's answer to this device's KEM identity key. A ciphertext for
    /// another key does not fail here (ML-KEM implicit rejection); it fails as the AEAD after it.
    pub fn kem_identity_decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes> {
        let seed = self.kem_identity_seed()?;
        crate::crypto::pq_x3dh::mlkem1024_decapsulate(seed.expose(), ciphertext).map_err(Error::Kem)
    }

    // ── Kyber prekeys (ML-KEM-1024, PQXDH v2) ─────────────────────────────────

    /// The upload record for one of our Kyber prekeys: its public key and both signatures over
    /// `kyber_prekey_sign_message_v2(created_at, public)` — Ed25519 by the identity signing key,
    /// and hybrid (Ed25519 + ML-DSA-65) by the hybrid identity key.
    ///
    /// The hybrid key must already exist (`ensure_hybrid_signature_key`, then persist the private
    /// keys). Creating it here would be silent: a platform that did not re-save the private keys
    /// afterwards would sign the next batch with a *different* hybrid key after a restart, and a
    /// peer that pinned the first one would refuse the device.
    pub fn kyber_prekey_upload(&self, prekey: &KyberPrekey) -> Result<KyberPrekeyUpload> {
        let public_key = prekey.public_key().map_err(Error::Kem)?;
        let message = crate::crypto::kyber_prekey_auth::kyber_prekey_sign_message_v2(
            prekey.created_at,
            &public_key,
        );
        let signature = self.sign(&message)?;
        let hybrid_signature = self.sign_hybrid(&message)?;
        Ok(KyberPrekeyUpload {
            key_id: prekey.key_id,
            public_key,
            created_at: prekey.created_at,
            signature,
            hybrid_signature,
        })
    }

    /// Generate `count` Kyber one-time prekeys; the records are what to upload.
    pub fn generate_kyber_one_time_prekeys(
        &mut self,
        count: u32,
        now: u64,
    ) -> Result<Vec<KyberPrekeyUpload>> {
        self.require_hybrid_key()?;
        let keys = self
            .kyber_prekeys
            .generate_otpks(count, now)
            .map_err(Error::Kem)?;
        keys.iter().map(|k| self.kyber_prekey_upload(k)).collect()
    }

    pub(crate) fn kyber_one_time_prekey_count(&self) -> usize {
        self.kyber_prekeys.otpk_count()
    }

    pub(crate) fn prune_kyber_one_time_prekeys_below(&mut self, min_keep_id: u32) -> usize {
        self.kyber_prekeys.prune_otpks_below(min_keep_id)
    }

    /// Burn the named Kyber OTPK after successful responder initialization.
    /// Returns whether the pool changed; signed prekeys are never consumed here.
    pub(crate) fn consume_kyber_one_time_prekey(&mut self, key_id: u32) -> bool {
        key_id >= KYBER_OTPK_ID_START && self.kyber_prekeys.remove_otpk(key_id).is_some()
    }

    /// Start a Kyber SPK rotation: the record to upload. Rotate together with the classic SPK.
    pub fn begin_kyber_spk_rotation(&mut self, now: u64) -> Result<KyberPrekeyUpload> {
        self.require_hybrid_key()?;
        let prekey = self
            .kyber_prekeys
            .begin_spk_rotation(now)
            .map_err(Error::Kem)?;
        self.kyber_prekey_upload(&prekey)
    }

    /// The server confirmed the pending Kyber SPK. `false` if nothing was pending.
    pub fn commit_kyber_spk_rotation(&mut self, now: u64) -> bool {
        self.kyber_prekeys.commit_spk_rotation(now)
    }

    pub fn rollback_kyber_spk_rotation(&mut self) {
        self.kyber_prekeys.rollback_spk_rotation();
    }

    /// The current Kyber SPK's upload record again (a re-registration, a server that lost it).
    pub fn current_kyber_spk_upload(&self) -> Result<Option<KyberPrekeyUpload>> {
        match self.kyber_prekeys.current_spk().cloned() {
            Some(prekey) => self.kyber_prekey_upload(&prekey).map(Some),
            None => Ok(None),
        }
    }

    /// Decapsulate `ciphertext` with our Kyber prekey `key_id` (`0` = the current SPK).
    ///
    /// For the one caller outside a handshake that encapsulates to our Kyber SPK — history
    /// transfer. The seed never leaves the core. A ciphertext for another key does not fail here
    /// (implicit rejection); it yields a secret that will not open what it was meant to.
    pub fn decapsulate_with_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        let secret = if key_id == 0 {
            Self::decapsulate_held_kyber_prekey(self.kyber_prekeys.current_spk(), ciphertext)
        } else {
            self.decapsulate_named_kyber_prekey(key_id, ciphertext)
        };
        secret
            .map_err(Error::Kem)?
            .ok_or_else(|| Error::KeyNotHeld(format!("Kyber prekey {key_id}")))
    }

    /// Decapsulate with the exact key named by a handshake. No fallback to the current SPK.
    /// `None` means the key is not held; `Err` means decapsulation could not be performed.
    pub(crate) fn decapsulate_named_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<SecretBytes>, String> {
        Self::decapsulate_held_kyber_prekey(self.kyber_prekeys.find(key_id), ciphertext)
    }

    /// Read the public key and shared secret for the same prekey named by the PQXDH handshake.
    /// Nothing is consumed here; `None` means that exact key is not held.
    pub(crate) fn decapsulate_responder_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<(Vec<u8>, SecretBytes)>, String> {
        let Some(prekey) = self.kyber_prekeys.find(key_id) else {
            return Ok(None);
        };
        let public = prekey.public_key()?;
        let shared = prekey.decapsulate(ciphertext)?;
        Ok(Some((public, shared)))
    }

    fn decapsulate_held_kyber_prekey(
        prekey: Option<&KyberPrekey>,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<SecretBytes>, String> {
        prekey
            .map(|prekey| prekey.decapsulate(ciphertext))
            .transpose()
    }

    pub(crate) fn export_kyber_prekeys_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        let record = self.kyber_prekeys.to_cfe();
        cfe::encode(CfeMessageType::KyberPrivateKeys, &record)
    }

    pub(crate) fn import_kyber_prekeys_cfe(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> std::result::Result<(), CfeError> {
        let record = cfe::decode_as::<CfeKyberPrekeysV1>(data, CfeMessageType::KyberPrivateKeys)?;
        self.import_kyber_prekeys(&record, now);
        Ok(())
    }

    /// Replace the Kyber prekeys from a snapshot (`KyberPrivateKeys` CFE).
    pub fn import_kyber_prekeys(&mut self, record: &CfeKyberPrekeysV1, now: u64) {
        self.kyber_prekeys = KyberPrekeyStore::from_cfe(record, now);
    }

    /// Checked before a key is generated, so a refusal leaves no unsigned key in the store.
    fn require_hybrid_key(&self) -> Result<()> {
        if self.hybrid_signature_public_key().is_none() {
            return Err(Error::KeyNotHeld(
                "hybrid identity key, which signs Kyber prekeys,".into(),
            ));
        }
        Ok(())
    }

    // ── One-time prekeys (X25519) ─────────────────────────────────────────────

    /// Generate `count` new ones: the `(key_id, public_key)` pairs to upload.
    pub fn generate_one_time_prekeys(&mut self, count: u32) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut result = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let pair = P::generate_kem_keys()?;
            let key_id = self.next_otpk_id;
            self.next_otpk_id = self.next_otpk_id.wrapping_add(1);
            result.push((key_id, pair.1.as_ref().to_vec()));
            self.one_time_prekeys.insert(key_id, pair);
        }
        Ok(result)
    }

    /// Burn a one-time prekey: `false` if it is not held.
    ///
    /// Call this **after** a handshake built on the key has succeeded, not before it is tried.
    /// See `peek_one_time_prekey`.
    pub fn consume_one_time_prekey(&mut self, key_id: u32) -> bool {
        self.one_time_prekeys.remove(&key_id).is_some()
    }

    /// Read a one-time prekey without burning it.
    ///
    /// The pair to `consume_one_time_prekey`, and the reason the two are separate: an attempt is
    /// not a use. A responder init can be attempted several times against one carrier — the peer
    /// is a set of devices and only one of their identity keys makes the 4-DH close — and burning
    /// on the first attempt destroys the key for the attempt that would have succeeded. Observed
    /// 2026-09-06 with two devices on one account: OTPK 1000702, attempt one against the wrong
    /// device failed AEAD, attempt two against the right one reported the key missing, and the
    /// message was unreadable from then on.
    ///
    /// Burning only on success is also the weaker capability to hand a stranger. Anyone able to
    /// deliver a malformed handshake naming id N could otherwise destroy that prekey permanently
    /// without proving anything about themselves.
    pub(crate) fn peek_one_time_prekey(&self, key_id: u32) -> Option<&P::KemPrivateKey> {
        self.one_time_prekeys
            .get(&key_id)
            .map(|(private, _)| private)
    }

    /// How many one-time prekeys are held, not yet consumed.
    pub fn one_time_prekey_count(&self) -> usize {
        self.one_time_prekeys.len()
    }

    pub(crate) fn export_one_time_prekeys_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        cfe::encode(CfeMessageType::OtpkBundle, &self.one_time_prekeys_record())
    }

    /// Add the one-time prekeys of a saved record to those held.
    pub(crate) fn import_one_time_prekeys_cfe(
        &mut self,
        data: &[u8],
    ) -> std::result::Result<(), CfeError> {
        let record = cfe::decode_as::<CfeOtpkBundleV1>(data, CfeMessageType::OtpkBundle)?;
        self.restore_one_time_prekeys(record);
        Ok(())
    }

    fn one_time_prekeys_record(&self) -> CfeOtpkBundleV1 {
        CfeOtpkBundleV1 {
            records: self
                .one_time_prekeys
                .iter()
                .map(|(&id, (private, public))| CfeOtpkRecordV1 {
                    id,
                    priv_key: private.as_ref().to_vec().into(),
                    pub_key: ByteBuf::from(public.as_ref()),
                })
                .collect(),
            next_id: self.next_otpk_id,
        }
    }

    /// The id counter only moves forward, or a new key would take the id of one a peer holds. A
    /// key whose public half does not derive from its private half is dropped: a session opened to
    /// it could never be read.
    fn restore_one_time_prekeys(&mut self, saved: CfeOtpkBundleV1) {
        self.next_otpk_id = self.next_otpk_id.max(saved.next_id);
        for record in saved.records {
            let key_id = record.id;
            let mismatch = match restored_kem_pair::<P>(record.priv_key) {
                Ok(pair) if pair.1.as_ref() == record.pub_key.as_slice() => {
                    self.one_time_prekeys.insert(key_id, pair);
                    self.next_otpk_id = self.next_otpk_id.max(key_id.saturating_add(1));
                    continue;
                }
                Ok(_) => "derived public key does not match stored".to_string(),
                Err(e) => format!("cannot derive public key from private: {e}"),
            };
            tracing::error!(
                target: "crypto::keys",
                key_id = %key_id,
                "OTPK integrity check FAILED: {mismatch} — dropping key"
            );
        }
    }

    /// Remove all stored OTPKs with `key_id < min_keep_id`; returns how many were pruned.
    ///
    /// Called after **every** upload — replace-all *and* append. The caller keeps a small
    /// ID window below the newest batch so first messages already in flight against
    /// recently-replaced keys still decrypt; everything older is dead weight that only
    /// grows the persisted blob. Running this on appends too is what keeps the store
    /// bounded on the hot path: a device was observed holding 2294 private keys (~160 KB
    /// re-serialised into the Keychain on every top-up) because appends never pruned.
    /// Never touches `next_otpk_id` — IDs stay monotonic, so pruning can never enable
    /// ID reuse.
    pub fn prune_one_time_prekeys_below(&mut self, min_keep_id: u32) -> usize {
        let before = self.one_time_prekeys.len();
        self.one_time_prekeys.retain(|&id, _| id >= min_keep_id);
        before - self.one_time_prekeys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::suites::classic::ClassicSuiteProvider;
    use crate::utils::time::NOW;

    type Km = KeyManager<ClassicSuiteProvider>;

    fn generated() -> Km {
        Km::generate(NOW).unwrap()
    }

    /// `km`'s current signed prekey as the record of a rotated-out one.
    fn retired_spk(km: &Km, id: u32, created_at: i64, retired_at: Option<i64>) -> CfeStoredSpkV1 {
        CfeStoredSpkV1 {
            spk_id: id,
            created_at,
            retired_at,
            ..km.signed_prekey().to_record()
        }
    }

    fn holds_spk(km: &Km, id: u32) -> bool {
        km.signed_prekeys().any(|prekey| prekey.key_id == id)
    }

    /// The private-key record restores what it recorded — the pre-rotation signed prekeys
    /// included. Two of the three restores built on it used to pass an empty history.
    #[test]
    fn the_key_record_restores_what_it_recorded() {
        let mut keys = generated();
        keys.rotate_signed_prekey(NOW).unwrap();
        keys.rotate_signed_prekey(NOW).unwrap();

        let record = keys.to_record();
        assert_eq!(record.old_spks.len(), 2, "both rotations leave history");
        assert!(
            record.old_spks.iter().all(|e| e.retired_at.is_some()),
            "a rotated-out SPK records when it retired: retention counts from there"
        );
        let again = Km::from_record(record.clone(), NOW).unwrap().to_record();
        assert_eq!(again, record, "restore → export is the identity");
    }

    mod spk_retention {
        use super::*;

        /// Both signed prekeys — the classic one and the Kyber one — rotate on
        /// `limits::SPK_RETENTION_AFTER_ROTATION_SECS`; one constant, read by both.
        ///
        /// Mutation: change the constant — this reddens, and so does every session that a
        /// rotated-out prekey still opens.
        #[test]
        fn signed_prekey_retention_is_fourteen_days() {
            assert_eq!(SPK_RETENTION_AFTER_ROTATION_SECS, 14 * 24 * 3600);
        }

        /// A device restored from its key record has a current SPK with `created_at == 0`. The
        /// first rotation after that used to delete it on the spot (age since creation ≥ window),
        /// so a first message already in flight to it could never be read.
        #[test]
        fn a_restored_spk_survives_its_first_rotation() {
            let mut restored = Km::from_record(generated().to_record(), NOW).unwrap();
            let before = restored.signed_prekey().key_id;
            restored.rotate_signed_prekey(NOW).unwrap();
            assert_ne!(restored.signed_prekey().key_id, before);
            assert!(
                holds_spk(&restored, before),
                "the pre-rotation SPK must be kept for its retention window"
            );
        }

        #[test]
        fn a_restored_old_spk_is_judged_by_its_retirement() {
            let now = NOW as i64;
            let day = 24 * 3600;
            let km = generated();
            let mut record = km.to_record();
            record.old_spks = vec![
                // Created long ago, retired yesterday: kept.
                retired_spk(&km, 50, 0, Some(now - day)),
                // Retired 15 days ago: past the window.
                retired_spk(&km, 51, now, Some(now - 15 * day)),
                // Written before `retired_at` existed: a full window from now.
                retired_spk(&km, 52, 0, None),
            ];
            let restored = Km::from_record(record, NOW).unwrap();
            assert!(holds_spk(&restored, 50));
            assert!(!holds_spk(&restored, 51));
            assert!(holds_spk(&restored, 52));
        }

        /// A first message is tried against the current signed prekey, the pending one, then the
        /// rotated-out ones from the newest: the likeliest first.
        ///
        /// Mutation: drop the sort, or `Reverse` in it — this reddens.
        #[test]
        fn signed_prekeys_are_tried_newest_first() {
            let mut km = generated();
            for _ in 0..5 {
                km.rotate_signed_prekey(NOW).unwrap();
            }
            km.begin_signed_prekey_rotation(NOW).unwrap();
            let ids: Vec<u32> = km.signed_prekeys().map(|prekey| prekey.key_id).collect();
            assert_eq!(ids, [6, 7, 5, 4, 3, 2, 1]);
        }

        /// The rotated-out keys go into the record by id, not in the order a `HashMap` gives: one
        /// state is one record, byte for byte.
        ///
        /// Mutation: drop the sort in `to_record`, or reverse it — this reddens.
        #[test]
        fn the_record_lists_old_signed_prekeys_by_id() {
            let mut km = generated();
            for _ in 0..5 {
                km.rotate_signed_prekey(NOW).unwrap();
            }
            let record = km.to_record();
            let ids: Vec<u32> = record.old_spks.iter().map(|old| old.spk_id).collect();
            assert_eq!(ids, [1, 2, 3, 4, 5]);
        }
    }

    mod restore {
        use super::*;
        use crate::crypto::hybrid_signature;

        /// The values the first-flight bound is written against. `QUEUE_TTL_SECS` is the server's
        /// `MESSAGE_TTL_DAYS`, not ours to choose; the const assertion only checks a sum.
        ///
        /// Mutation: either `*` → `+` in either constant — this reddens.
        #[test]
        fn the_first_flight_bound_is_seven_days_on_seven() {
            assert_eq!(QUEUE_TTL_SECS, 604_800);
            assert_eq!(MAX_UNANSWERED_HANDSHAKE_AGE_SECS, 604_800);
        }

        /// One-time prekeys are kept across a restart by exporting them and importing them back:
        /// the same ids open with the same keys, and the counter moves past them.
        ///
        /// Mutation: `export_one_time_prekeys_cfe` writes an empty record, `==` → `!=` in the
        /// integrity check, or `next_id` left out of the record or of the restore — this reddens.
        #[test]
        fn one_time_prekeys_survive_export_and_import() {
            let mut original = generated();
            let issued = original.generate_one_time_prekeys(3).unwrap();
            // The newest is burned: only the saved counter still knows its id.
            assert!(original.consume_one_time_prekey(issued[2].0));

            let mut restored = generated();
            restored
                .import_one_time_prekeys_cfe(&original.export_one_time_prekeys_cfe().unwrap())
                .unwrap();
            assert_eq!(restored.one_time_prekey_count(), 2);
            assert_eq!(restored.next_otpk_id, original.next_otpk_id);
            for (id, _) in &issued[..2] {
                let private = |km: &Km| km.peek_one_time_prekey(*id).cloned();
                assert!(private(&restored).is_some(), "key {id}");
                assert_eq!(private(&restored), private(&original), "key {id}");
            }
        }

        /// A record whose public half does not derive from its private half is dropped, and only
        /// that one: a session opened to it could never be read.
        ///
        /// Mutation: the integrity guard → `true` — this reddens.
        #[test]
        fn a_one_time_prekey_whose_halves_disagree_is_dropped() {
            let mut original = generated();
            original.generate_one_time_prekeys(2).unwrap();
            let mut saved = original.one_time_prekeys_record();
            let (bad_id, good_id) = (saved.records[0].id, saved.records[1].id);
            saved.records[0].pub_key[0] ^= 1;

            let mut restored = generated();
            restored.restore_one_time_prekeys(saved);
            assert!(restored.peek_one_time_prekey(bad_id).is_none());
            assert!(restored.peek_one_time_prekey(good_id).is_some());
        }

        /// The counter restored from a record never moves back, or a new key would reuse the id
        /// of one a peer already holds; and it passes every key in the record, whatever the
        /// record says it is.
        ///
        /// Mutation: either `max` in `restore_one_time_prekeys` → its argument alone, or left
        /// out — this reddens.
        #[test]
        fn the_one_time_prekey_counter_only_moves_forward() {
            let restore = |km: &mut Km, records, next_id| {
                km.restore_one_time_prekeys(CfeOtpkBundleV1 { records, next_id });
                km.next_otpk_id - OTPK_ID_START
            };
            let mut km = generated();
            assert_eq!(restore(&mut km, vec![], OTPK_ID_START + 10), 10);
            assert_eq!(restore(&mut km, vec![], OTPK_ID_START + 3), 10);
            assert_eq!(restore(&mut km, vec![], OTPK_ID_START + 11), 11);

            let mut other = generated();
            other.generate_one_time_prekeys(20).unwrap();
            let mut records = other.one_time_prekeys_record().records;
            records.sort_by_key(|record| std::cmp::Reverse(record.id));
            assert_eq!(restore(&mut km, records, 0), 20);
        }

        /// A restored signed prekey, old or pending, moves the id counter past itself, so the
        /// next rotation cannot overwrite it while a first message may still be on its way to it.
        ///
        /// Mutation: leave out `reserve_prekey_id` in `restore_old_prekey` or for the pending key
        /// — this reddens; `old_prekeys_count` → 0 or 1 — this reddens.
        #[test]
        fn a_restored_signed_prekey_is_not_reused_by_the_next_rotation() {
            let km = generated();
            let high = km.signed_prekey().key_id + 50;
            let mut record = km.to_record();
            // The higher first: the counter must not follow the last one restored.
            record.old_spks = vec![
                retired_spk(&km, high + 1, 0, None),
                retired_spk(&km, high, 0, None),
            ];
            let mut restored = Km::from_record(record, NOW).unwrap();
            assert_eq!(restored.old_prekeys_count(), 2);
            restored.rotate_signed_prekey(NOW).unwrap();
            assert_eq!(restored.signed_prekey().key_id, high + 2);
            assert_eq!(
                restored.old_prekeys_count(),
                3,
                "both restored keys and the rotated one"
            );

            let mut record = km.to_record();
            record.pending_spk = Some(retired_spk(&km, high, 0, None));
            let mut restored = Km::from_record(record, NOW).unwrap();
            restored.rotate_signed_prekey(NOW).unwrap();
            assert_eq!(restored.signed_prekey().key_id, high, "the pending one");
            restored.rotate_signed_prekey(NOW).unwrap();
            assert_eq!(restored.signed_prekey().key_id, high + 1);
        }

        /// A retired signed prekey is kept for its window from retirement and dropped at its end.
        ///
        /// Mutation: `cleanup_old_prekeys` → `()`, `-` → `/`, or `<` → `<=` — this reddens.
        #[test]
        fn a_retired_signed_prekey_is_dropped_when_its_window_ends() {
            let day = 24 * 3600;
            let now = NOW as i64;
            let km = generated();
            let mut record = km.to_record();
            record.old_spks = vec![
                retired_spk(&km, 60, 0, Some(now - 10 * day)),
                retired_spk(&km, 61, 0, Some(now - day)),
            ];
            let mut km = Km::from_record(record, NOW).unwrap();
            km.cleanup_old_prekeys(11 * day, NOW);
            assert!(holds_spk(&km, 60), "inside the window");
            km.cleanup_old_prekeys(10 * day, NOW);
            assert!(!holds_spk(&km, 60), "the window has ended");
            assert!(holds_spk(&km, 61));
        }

        /// What `sign_hybrid_prekey` returns verifies under this device's hybrid key over the
        /// X3DH sign message — what a peer checks.
        ///
        /// Mutation: `sign_hybrid_prekey` → `Ok(vec![])` or a one-byte vector — this reddens.
        #[test]
        fn a_hybrid_prekey_signature_verifies_under_the_hybrid_key() {
            let mut km = generated();
            let prekey = [0x5a; 32];
            let sig = km.sign_hybrid_prekey(0x01, &prekey).unwrap();
            let public = km.hybrid_signature_public_key().unwrap();
            let message = build_x3dh_sign_message(0x01, &prekey);
            assert!(hybrid_signature::verify(&public, &message, &sig).is_ok());
            assert!(
                hybrid_signature::verify(&public, &build_x3dh_sign_message(0x01, &[0; 32]), &sig)
                    .is_err()
            );
        }

        /// The KEM identity is ML-KEM-1024 from HKDF-SHA256 over the ML-DSA seed alone — bytes
        /// 32..64 of the hybrid private key. A peer pins this key, so a change of derivation is a
        /// new identity for every device.
        ///
        /// Mutation: `+` → `*` in the seed's slice bound — this reddens.
        #[test]
        fn the_kem_identity_is_derived_from_the_ml_dsa_seed() {
            use hkdf::Hkdf;
            use sha2::Sha256;
            let mut km = generated();
            let (private, _) = hybrid_signature::keypair_from_seeds(&[1; 32], &[2; 32]);
            km.set_hybrid_signature_private(private.expose().to_vec())
                .unwrap();
            let mut seed = [0u8; crate::crypto::pq_x3dh::MLKEM_SEED_SIZE];
            Hkdf::<Sha256>::new(Some(&[]), &[2; 32])
                .expand(b"Construct-KEM-identity-v1", &mut seed)
                .unwrap();
            assert_eq!(
                km.kem_identity_public().unwrap(),
                crate::crypto::pq_x3dh::mlkem1024_public_from_seed(&seed).unwrap()
            );
        }

        /// A rolled-back rotation leaves nothing pending and the current key in place.
        ///
        /// Mutation: `rollback_kyber_spk_rotation` → `()` — this reddens.
        #[test]
        fn a_rolled_back_kyber_rotation_leaves_nothing_to_commit() {
            let mut km = generated();
            km.ensure_hybrid_signature_key().unwrap();
            let first = km.begin_kyber_spk_rotation(NOW).unwrap();
            assert!(km.commit_kyber_spk_rotation(NOW));
            km.begin_kyber_spk_rotation(NOW).unwrap();
            km.rollback_kyber_spk_rotation();
            assert!(!km.commit_kyber_spk_rotation(NOW));
            assert_eq!(
                km.current_kyber_spk_upload().unwrap().unwrap().public_key,
                first.public_key
            );
        }
    }

    mod kyber_prekeys {
        use super::*;
        use crate::crypto::kyber_prekey_auth::{
            KyberPrekeySignature, check_kyber_prekey_hybrid_signature,
            check_kyber_prekey_signature_v2,
        };

        fn manager() -> Km {
            let mut km = generated();
            km.ensure_hybrid_signature_key().unwrap();
            km
        }

        /// What the core uploads is what an initiator will check: both signatures verify under
        /// this device's keys, over the key and its time.
        #[test]
        fn upload_records_carry_both_signatures_over_key_and_time() {
            let mut km = manager();
            let vk = km.verifying_key().clone();
            let hybrid = km.hybrid_signature_public_key().unwrap();
            let mut records = km.generate_kyber_one_time_prekeys(2, NOW).unwrap();
            records.push(km.begin_kyber_spk_rotation(NOW).unwrap());
            for r in &records {
                assert_eq!(r.public_key.len(), 1568);
                assert_eq!(
                    check_kyber_prekey_signature_v2(
                        &vk,
                        &r.public_key,
                        r.created_at,
                        Some(&r.signature)
                    ),
                    KyberPrekeySignature::Valid,
                    "Ed25519, key {}",
                    r.key_id
                );
                assert_eq!(
                    check_kyber_prekey_hybrid_signature(
                        &hybrid,
                        &r.public_key,
                        r.created_at,
                        Some(&r.hybrid_signature)
                    ),
                    KyberPrekeySignature::Valid,
                    "hybrid, key {}",
                    r.key_id
                );
            }
        }

        #[test]
        fn without_a_hybrid_key_nothing_is_generated() {
            let mut km = generated();
            assert!(km.generate_kyber_one_time_prekeys(1, NOW).is_err());
            assert!(km.begin_kyber_spk_rotation(NOW).is_err());
            assert_eq!(
                km.kyber_prekeys.otpk_count(),
                0,
                "no unsigned key left behind"
            );
            assert!(km.kyber_prekeys.find(1).is_none());
        }

        #[test]
        fn decapsulation_by_id_and_current_spk() {
            let mut km = manager();
            let otpk = km
                .generate_kyber_one_time_prekeys(1, NOW)
                .unwrap()
                .remove(0);
            let spk = km.begin_kyber_spk_rotation(NOW).unwrap();
            assert!(km.commit_kyber_spk_rotation(NOW));

            for (id, public) in [(otpk.key_id, &otpk.public_key), (0, &spk.public_key)] {
                let enc = crate::crypto::pq_x3dh::mlkem1024_encapsulate(public).unwrap();
                let ss = km
                    .decapsulate_with_kyber_prekey(id, &enc.ciphertext)
                    .unwrap();
                assert_eq!(ss.expose(), enc.shared_secret.expose(), "key id {id}");
            }
            assert!(
                km.decapsulate_with_kyber_prekey(999_999_999, &[0; 1568])
                    .is_err()
            );
            assert_eq!(
                km.current_kyber_spk_upload().unwrap().unwrap().public_key,
                spk.public_key,
                "the re-upload record is the current key"
            );
        }
    }

    #[test]
    fn test_prune_one_time_prekeys_below() {
        let mut km = generated();
        let pairs = km.generate_one_time_prekeys(10).unwrap();
        assert_eq!(km.one_time_prekey_count(), 10);
        let cutoff = pairs[7].0; // keep the last 3

        let pruned = km.prune_one_time_prekeys_below(cutoff);
        assert_eq!(pruned, 7);
        assert_eq!(km.one_time_prekey_count(), 3);
        // Retained keys are exactly the ones at/above the cutoff, still consumable.
        for (id, _) in &pairs[7..] {
            assert!(km.consume_one_time_prekey(*id));
        }
        for (id, _) in &pairs[..7] {
            assert!(!km.consume_one_time_prekey(*id));
        }
        // The ID counter is untouched — pruning must never enable ID reuse.
        let next = km.next_otpk_id;
        assert_eq!(next, pairs[9].0 + 1);

        // Pruning everything (cutoff above all IDs) empties the store.
        km.generate_one_time_prekeys(2).unwrap();
        assert_eq!(km.prune_one_time_prekeys_below(u32::MAX), 2);
        assert_eq!(km.one_time_prekey_count(), 0);
        assert_eq!(km.next_otpk_id, next + 2);
    }

    #[test]
    fn test_append_replenish_treadmill_stays_bounded() {
        // Models the real client loop: a contact's bundle fetches burn server-side keys,
        // the device tops up 20 more, repeat. Pruning used to run only on the replace-all
        // path, so this loop grew the local store without bound — a field device was found
        // holding 2294 private keys (~160 KB rewritten to the Keychain on every top-up).
        // With the prune applied on appends too, the store stays within batch + grace.
        const BATCH: u32 = 20;
        const GRACE: u32 = 200; // mirrors OtpkReplenishmentService.pruneGraceWindow

        let mut km = generated();
        for _ in 0..120 {
            let pairs = km.generate_one_time_prekeys(BATCH).unwrap();
            let min_new_id = pairs.iter().map(|(id, _)| *id).min().unwrap();
            let cutoff = min_new_id.saturating_sub(GRACE);
            km.prune_one_time_prekeys_below(cutoff);
        }

        let count = km.one_time_prekey_count() as u32;
        assert!(
            count <= BATCH + GRACE,
            "append treadmill must stay bounded by batch + grace, got {count}"
        );
        // Without the prune this would be 120 * 20 = 2400 — the observed failure mode.
        assert!(
            count < 2400,
            "unbounded growth regression: {count} keys retained"
        );

        // The grace window is genuinely retained (not pruned to just the last batch), so
        // in-flight first messages against recently-replaced keys still resolve.
        assert!(
            count > BATCH,
            "grace window must be kept, got only {count} keys"
        );
    }
}
