// Управление ключами
// Хранение и ротация криптографических ключей

use crate::cfe::{
    self, CfeError, CfeKyberPrekeysV1, CfeMessageType, CfeOtpkBundleV1, CfeOtpkRecordV1,
};
use crate::crypto::CryptoProvider;
use crate::crypto::SuiteID;
use crate::crypto::handshake::signing;
use crate::utils::error::{ConstructError, Result};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use std::collections::HashMap;
use std::marker::PhantomData;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub use crate::crypto::handshake::signing::build_prologue;
pub use crate::limits::{
    MAX_UNANSWERED_HANDSHAKE_AGE_SECS, QUEUE_TTL_SECS, SPK_RETENTION_AFTER_ROTATION_SECS,
};

/// HKDF info of the KEM identity seed (`KeyManager::kem_identity_seed`).
const KEM_IDENTITY_SEED_INFO: &[u8] = b"Construct-KEM-identity-v1";

/// Пара ключей X25519
#[derive(Clone, Zeroize)]
pub struct X25519KeyPair {
    pub private_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
}

impl X25519KeyPair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let private_key = Zeroizing::new(bytes);
        let arr = *private_key;
        let secret = StaticSecret::from(arr);
        let public_key = PublicKey::from(&secret).to_bytes();
        Self {
            private_key,
            public_key,
        }
    }

    pub fn from_secret(secret: StaticSecret) -> Self {
        let public_key = PublicKey::from(&secret).to_bytes();
        let private_key = Zeroizing::new(secret.to_bytes());
        Self {
            private_key,
            public_key,
        }
    }

    pub fn get_secret(&self) -> StaticSecret {
        let arr = *self.private_key;
        StaticSecret::from(arr)
    }

    pub fn get_public(&self) -> PublicKey {
        PublicKey::from(self.public_key)
    }
}

/// Пара ключей Ed25519 для подписи
#[derive(Clone, Zeroize)]
pub struct Ed25519KeyPair {
    pub private_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
}

impl Ed25519KeyPair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifying_key = signing_key.verifying_key();
        let private_key = Zeroizing::new(signing_key.to_bytes());
        let public_key = verifying_key.to_bytes();
        Self {
            private_key,
            public_key,
        }
    }

    pub fn get_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.private_key)
    }
}

/// Хранилище prekey с метаданными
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
    pub kyber: crate::crypto::kyber_prekeys::KyberPrekeyUpload,
}

/// An X25519 OTPK snapshot prepared before locking the client that will restore it.
pub(crate) struct OtpkImport {
    keys: Vec<(u32, Vec<u8>, Vec<u8>)>,
    next_id: u32,
}

impl OtpkImport {
    pub(crate) fn decode(data: &[u8]) -> std::result::Result<Self, CfeError> {
        let bundle = cfe::decode_as::<CfeOtpkBundleV1>(data, CfeMessageType::OtpkBundle)?;
        let keys = bundle
            .records
            .iter()
            .map(|r| (r.id, r.priv_key.expose().to_vec(), r.pub_key.to_vec()))
            .collect();
        Ok(Self {
            keys,
            next_id: bundle.next_id,
        })
    }

    pub(super) fn apply<P: CryptoProvider>(self, manager: &mut KeyManager<P>) {
        manager.import_one_time_prekeys(self.keys);
        manager.set_next_otpk_id(self.next_id);
    }
}

/// Менеджер криптографических ключей
pub struct KeyManager<P: CryptoProvider> {
    /// Identity ключ (долговременный)
    identity_key: Option<(P::KemPrivateKey, P::KemPublicKey)>,

    /// Signing ключ для подписей
    signing_key: Option<(P::SignaturePrivateKey, P::SignaturePublicKey)>,

    /// Текущий signed prekey
    current_signed_prekey: Option<PrekeyStore<P>>,

    /// The next one, offered to the server and not confirmed. It is in the key record before it
    /// leaves the device, and it opens first messages: the server may have it already.
    pending_signed_prekey: Option<PrekeyStore<P>>,

    /// История старых prekey для обратной совместимости
    old_prekeys: HashMap<u32, PrekeyStore<P>>,

    /// One-time prekeys (OTPKs) — burn-on-use, stored until consumed by incoming X3DH
    one_time_prekeys: HashMap<u32, (P::KemPrivateKey, P::KemPublicKey)>,

    /// Счетчик для key_id signed prekeys
    next_prekey_id: u32,

    /// Счетчик для OTPK key_id (separate range: starts at 1_000_000 to avoid collisions)
    next_otpk_id: u32,

    /// Independent hybrid PQ signature private key (Ed25519+ML-DSA-65, 2016 bytes raw).
    /// Owned here for centralization: all long-term crypto keys live inside the core.
    /// Lazily initialized on first ensure_hybrid; not part of the main suite signing_key.
    hybrid_sig_priv: Option<crate::crypto::SecretBytes>,

    /// The ML-KEM-1024 prekeys (PQXDH v2): signed prekey with rotation history, one-time pool.
    /// Persisted as its own CFE blob (`KyberPrivateKeys`), like the X25519 one-time pool.
    kyber_prekeys: crate::crypto::kyber_prekeys::KyberPrekeyStore,

    _phantom: PhantomData<P>,
}

impl<P: CryptoProvider> KeyManager<P> {
    /// Создать новый KeyManager
    pub fn new() -> Self {
        Self {
            identity_key: None,
            signing_key: None,
            current_signed_prekey: None,
            pending_signed_prekey: None,
            old_prekeys: HashMap::new(),
            one_time_prekeys: HashMap::new(),
            next_prekey_id: 1,
            next_otpk_id: 1_000_000,
            hybrid_sig_priv: None,
            kyber_prekeys: Default::default(),
            _phantom: PhantomData,
        }
    }

    /// Инициализировать с новыми ключами
    pub fn initialize(&mut self, now: u64) -> Result<()> {
        self.identity_key = Some(P::generate_kem_keys().map_err(ConstructError::Crypto)?);
        self.signing_key = Some(P::generate_signature_keys().map_err(ConstructError::Crypto)?);
        self.current_signed_prekey = Some(self.generate_signed_prekey(now)?);
        Ok(())
    }

    /// Инициализировать с существующими ключами (для восстановления из storage)
    pub fn initialize_from_keys(
        &mut self,
        identity_secret_bytes: Vec<u8>,
        signing_secret_bytes: Vec<u8>,
        prekey_secret_bytes: Vec<u8>,
        prekey_signature: Vec<u8>,
    ) -> Result<()> {
        // Создать ключи из байтов
        let identity_secret = P::kem_private_key_from_bytes(identity_secret_bytes);
        let identity_public =
            P::from_private_key_to_public_key(&identity_secret).map_err(ConstructError::Crypto)?;

        let signing_secret = P::signature_private_key_from_bytes(signing_secret_bytes);
        let signing_public =
            P::from_signature_private_to_public(&signing_secret).map_err(ConstructError::Crypto)?;

        let prekey_secret = P::kem_private_key_from_bytes(prekey_secret_bytes);
        let prekey_public =
            P::from_private_key_to_public_key(&prekey_secret).map_err(ConstructError::Crypto)?;

        // Сохранить ключи
        self.identity_key = Some((identity_secret, identity_public));
        self.signing_key = Some((signing_secret, signing_public));
        self.current_signed_prekey = Some(PrekeyStore {
            key_pair: (prekey_secret, prekey_public),
            signature: prekey_signature,
            created_at: 0, // Не важно для восстановленных ключей
            key_id: 1,
            retired_at: None,
        });

        Ok(())
    }

    /// Variant of `initialize_from_keys` that also restores the persisted SPK key id.
    /// Called by `import_private_keys` so that `next_prekey_id` is consistent with
    /// the persisted rotation history.
    pub fn initialize_from_keys_with_id(
        &mut self,
        identity_secret_bytes: Vec<u8>,
        signing_secret_bytes: Vec<u8>,
        prekey_secret_bytes: Vec<u8>,
        prekey_signature: Vec<u8>,
        spk_id: u32,
    ) -> Result<()> {
        self.initialize_from_keys(
            identity_secret_bytes,
            signing_secret_bytes,
            prekey_secret_bytes,
            prekey_signature,
        )?;
        if let Some(ref mut store) = self.current_signed_prekey {
            store.key_id = spk_id;
        }
        // Ensure next_prekey_id is ahead of the current key id.
        if spk_id >= self.next_prekey_id {
            self.next_prekey_id = spk_id.saturating_add(1);
        }
        Ok(())
    }

    /// Extended restore that also imports optional hybrid sig private key.
    pub fn initialize_from_keys_with_id_and_hybrid(
        &mut self,
        identity_secret_bytes: Vec<u8>,
        signing_secret_bytes: Vec<u8>,
        prekey_secret_bytes: Vec<u8>,
        prekey_signature: Vec<u8>,
        spk_id: u32,
        hybrid_sig_priv: Option<Vec<u8>>,
    ) -> Result<()> {
        self.initialize_from_keys_with_id(
            identity_secret_bytes,
            signing_secret_bytes,
            prekey_secret_bytes,
            prekey_signature,
            spk_id,
        )?;
        if let Some(h) = hybrid_sig_priv {
            self.set_hybrid_signature_private(h)?;
        }
        Ok(())
    }

    /// Получить identity public key
    pub fn identity_public_key(&self) -> Result<&P::KemPublicKey> {
        self.identity_key.as_ref().map(|k| &k.1).ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Identity key not initialized".to_string(),
            ))
        })
    }

    /// Получить identity secret key
    pub fn identity_secret_key(&self) -> Result<&P::KemPrivateKey> {
        self.identity_key.as_ref().map(|k| &k.0).ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Identity key not initialized".to_string(),
            ))
        })
    }

    /// Получить verifying key
    pub fn verifying_key(&self) -> Result<&P::SignaturePublicKey> {
        self.signing_key.as_ref().map(|k| &k.1).ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Signing key not initialized".to_string(),
            ))
        })
    }

    /// Получить текущий signed prekey
    pub fn current_signed_prekey(&self) -> Result<&PrekeyStore<P>> {
        self.current_signed_prekey.as_ref().ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "No signed prekey available".to_string(),
            ))
        })
    }

    /// Return the current signed pre-key ID, or None if not initialized.
    pub fn current_signed_prekey_id(&self) -> Option<u32> {
        self.current_signed_prekey.as_ref().map(|s| s.key_id)
    }

    /// A new signed prekey with the next id, signed by the identity signing key.
    fn generate_signed_prekey(&mut self, now: u64) -> Result<PrekeyStore<P>> {
        let (signing_key, _) = self.signing_key.as_ref().ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Signing key not initialized".to_string(),
            ))
        })?;
        let key_pair = P::generate_kem_keys().map_err(ConstructError::Crypto)?;

        // The prologue names the protocol and the suite, against key substitution.
        let suite_id = SuiteID::from_u16_unchecked(P::suite_id()); // the provider guarantees it
        let mut message = build_prologue(suite_id);
        message.extend_from_slice(key_pair.1.as_ref());
        let signature = P::sign(signing_key, &message).map_err(ConstructError::Crypto)?;

        let key_id = self.next_prekey_id;
        self.next_prekey_id = self.next_prekey_id.saturating_add(1);
        Ok(PrekeyStore {
            key_pair,
            signature,
            created_at: now as i64,
            key_id,
            retired_at: None,
        })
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
        let suite = SuiteID::from_u16_unchecked(P::suite_id()).as_u16() as u8;
        let hybrid_signature =
            self.sign_hybrid(&Self::build_x3dh_sign_message(suite, &public_key))?;
        Ok(SpkRotation {
            classic: SignedPrekeyUpload {
                key_id,
                public_key,
                signature,
                hybrid_signature,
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
            None => self.generate_signed_prekey(now)?,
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
        if let Some(mut old) = self.current_signed_prekey.replace(pending) {
            old.retired_at = Some(now as i64);
            self.old_prekeys.insert(old.key_id, old);
        }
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

    /// The pending signed prekey as the key record keeps it.
    pub(crate) fn pending_prekey_record(&self) -> Option<cfe::CfeStoredSpkV1> {
        self.pending_signed_prekey
            .as_ref()
            .map(|pending| cfe::CfeStoredSpkV1 {
                spk_priv: pending.key_pair.0.as_ref().to_vec().into(),
                spk_sig: pending.signature.clone().into(),
                spk_id: pending.key_id,
                created_at: pending.created_at,
                retired_at: None,
            })
    }

    /// Получить prekey по ID
    pub fn get_prekey(&self, key_id: u32) -> Option<&PrekeyStore<P>> {
        if let Some(current) = &self.current_signed_prekey
            && current.key_id == key_id
        {
            return Some(current);
        }
        self.old_prekeys.get(&key_id)
    }

    /// Очистка старых prekeys
    fn cleanup_old_prekeys(&mut self, max_age_seconds: i64, now: u64) {
        let now = now as i64;
        self.old_prekeys.retain(|_, prekey| {
            now - prekey.retired_at.unwrap_or(prekey.created_at) < max_age_seconds
        });
    }

    /// Our public keys, as a peer takes them to open a session with us.
    pub fn export_registration_bundle(
        &self,
    ) -> Result<crate::crypto::handshake::x3dh::X3DHPublicKeyBundle> {
        let identity_public = self.identity_public_key()?.as_ref().to_vec();
        let verifying_key = self.verifying_key()?.as_ref().to_vec();
        let prekey = self.current_signed_prekey()?;

        Ok(crate::crypto::handshake::x3dh::X3DHPublicKeyBundle {
            identity_public,
            signed_prekey_public: prekey.key_pair.1.as_ref().to_vec(),
            signature: prekey.signature.clone(),
            verifying_key,
            suite_id: SuiteID::from_u16_unchecked(P::suite_id()), // Provider гарантирует валидный suite_id
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        })
    }

    /// Подписать данные
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let (signing_key, _) = self.signing_key.as_ref().ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Signing key not initialized".to_string(),
            ))
        })?;

        P::sign(signing_key, data).map_err(ConstructError::Crypto)
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Hybrid PQ signature key (Ed25519 + ML-DSA-65) — centralized ownership
    // The key is independent of the main (classic) signing_key. It is lazily
    // created on first use and persisted as part of CFE private keys.
    // All hybrid signing now goes through the core (no external keychain blobs).
    // ─────────────────────────────────────────────────────────────────────────

    /// Domain separation for X3DH pre-key signatures (both classic Ed25519 and hybrid).
    /// Must stay byte-identical to Swift `x3dhPrologue` and server.
    pub const X3DH_SIGN_PROLOGUE: &'static [u8] = signing::X3DH_SIGN_PROLOGUE;

    /// Domain separation for binding the hybrid identity key to the classic device Ed25519 identity.
    /// Must stay byte-identical to Swift `bindPrologue` / server `HYBRID_ID_BIND_PROLOGUE`.
    pub const HYBRID_ID_BIND_PROLOGUE: &'static [u8] = b"KonstruktHybridId-v1";

    /// Build the canonical message that is signed (classically or with hybrid key)
    /// over a pre-key (SPK or Kyber SPK).
    ///
    /// Format: PROLOGUE || [0x00, suite_id] || public_key_bytes
    pub fn build_x3dh_sign_message(suite_id: u8, public_key: &[u8]) -> Vec<u8> {
        signing::build_x3dh_sign_message(suite_id, public_key)
    }

    /// Build the message for the cross-signature that binds a freshly generated
    /// hybrid identity public key to the device's classic Ed25519 identity.
    ///
    /// Format: PROLOGUE || hybrid_public_key
    pub fn build_hybrid_identity_bind_message(hybrid_public: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(Self::HYBRID_ID_BIND_PROLOGUE.len() + hybrid_public.len());
        msg.extend_from_slice(Self::HYBRID_ID_BIND_PROLOGUE);
        msg.extend_from_slice(hybrid_public);
        msg
    }

    /// Our hybrid signature public key (1984 B); the pair is generated on the first call.
    pub fn ensure_hybrid_signature_key(&mut self) -> Result<Vec<u8>> {
        if self.hybrid_sig_priv.is_none() {
            let (private, public) = crate::crypto::hybrid_signature::generate_keypair();
            self.hybrid_sig_priv = Some(private);
            return Ok(public);
        }
        let private = self.hybrid_sig_priv.as_ref().unwrap();
        crate::crypto::hybrid_signature::public_key(private).map_err(ConstructError::Crypto)
    }

    /// Return the hybrid public key if one has been ensured/generated, else None.
    pub fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        self.hybrid_sig_priv
            .as_ref()
            .and_then(|p| crate::crypto::hybrid_signature::public_key(p).ok())
    }

    /// Sign with the hybrid key (if present). Returns 3373 B hybrid signature.
    /// The caller must have called ensure first (or this returns error).
    pub fn sign_hybrid(&self, message: &[u8]) -> Result<Vec<u8>> {
        let priv_key = self.hybrid_sig_priv.as_ref().ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Hybrid signature key not initialized (call ensure first)".to_string(),
            ))
        })?;
        crate::crypto::hybrid_signature::sign(priv_key, message).map_err(ConstructError::Crypto)
    }

    /// Ensure the hybrid key (if needed) and return a hybrid signature over the
    /// standard X3DH prekey sign-message for the given suite and public key.
    ///
    /// This centralizes both key ownership and message construction.
    pub fn sign_hybrid_prekey(&mut self, suite_id: u8, public_key: &[u8]) -> Result<Vec<u8>> {
        let _ = self.ensure_hybrid_signature_key()?;
        let msg = Self::build_x3dh_sign_message(suite_id, public_key);
        self.sign_hybrid(&msg)
    }

    /// Import a previously generated hybrid sig private key (from CFE restore).
    pub fn set_hybrid_signature_private(&mut self, priv_bytes: Vec<u8>) -> Result<()> {
        // Validate size early.
        if priv_bytes.len() != crate::crypto::hybrid_signature::PRIVATE_KEY_LEN {
            return Err(ConstructError::Crypto(
                crate::error::CryptoError::InvalidInputError(format!(
                    "hybrid sig priv size {} != {}",
                    priv_bytes.len(),
                    crate::crypto::hybrid_signature::PRIVATE_KEY_LEN
                )),
            ));
        }
        self.hybrid_sig_priv = Some(priv_bytes.into());
        Ok(())
    }

    /// Export the hybrid sig private (if any) for CFE persistence.
    pub fn hybrid_signature_private_bytes(&self) -> Option<crate::crypto::SecretBytes> {
        self.hybrid_sig_priv.clone()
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
    fn kem_identity_seed(&self) -> Result<crate::crypto::SecretBytes> {
        let hybrid = self.hybrid_sig_priv.as_ref().ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "KEM identity: no hybrid signature key to derive it from".to_string(),
            ))
        })?;
        let mldsa_seed =
            crate::crypto::hybrid_signature::mldsa_seed(hybrid).map_err(ConstructError::Crypto)?;
        let seed = P::hkdf_derive_key(
            &[],
            mldsa_seed,
            KEM_IDENTITY_SEED_INFO,
            crate::crypto::pq_x3dh::MLKEM_SEED_SIZE,
        )
        .map_err(ConstructError::Crypto)?;
        Ok(crate::crypto::SecretBytes::from(seed))
    }

    /// This device's ML-KEM-1024 identity public key (1568 bytes); see `kem_identity_seed`.
    pub fn kem_identity_public(&self) -> Result<Vec<u8>> {
        let seed = self.kem_identity_seed()?;
        crate::crypto::pq_x3dh::mlkem1024_public_from_seed(seed.expose())
            .map_err(|e| ConstructError::Crypto(crate::error::CryptoError::Other(e)))
    }

    /// Decapsulate a responder's answer to this device's KEM identity key. A ciphertext for
    /// another key does not fail here (ML-KEM implicit rejection); it fails as the AEAD after it.
    pub fn kem_identity_decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<crate::crypto::SecretBytes> {
        let seed = self.kem_identity_seed()?;
        crate::crypto::pq_x3dh::mlkem1024_decapsulate(seed.expose(), ciphertext)
            .map_err(|e| ConstructError::Crypto(crate::error::CryptoError::Other(e)))
    }

    // ── Kyber prekeys (ML-KEM-1024, PQXDH v2) ─────────────────────────────────

    pub fn kyber_prekeys(&self) -> &crate::crypto::kyber_prekeys::KyberPrekeyStore {
        &self.kyber_prekeys
    }

    pub fn kyber_prekeys_mut(&mut self) -> &mut crate::crypto::kyber_prekeys::KyberPrekeyStore {
        &mut self.kyber_prekeys
    }

    /// The upload record for one of our Kyber prekeys: its public key and both signatures over
    /// `kyber_prekey_sign_message_v2(created_at, public)` — Ed25519 by the identity signing key,
    /// and hybrid (Ed25519 + ML-DSA-65) by the hybrid identity key.
    ///
    /// The hybrid key must already exist (`ensure_hybrid_signature_key`, then persist the private
    /// keys). Creating it here would be silent: a platform that did not re-save the private keys
    /// afterwards would sign the next batch with a *different* hybrid key after a restart, and a
    /// peer that pinned the first one would refuse the device.
    pub fn kyber_prekey_upload(
        &self,
        prekey: &crate::crypto::kyber_prekeys::KyberPrekey,
    ) -> Result<crate::crypto::kyber_prekeys::KyberPrekeyUpload> {
        let public_key = prekey.public_key().map_err(Self::crypto_err)?;
        let message = crate::crypto::kyber_prekey_auth::kyber_prekey_sign_message_v2(
            prekey.created_at,
            &public_key,
        );
        let (signing_key, _) = self
            .signing_key
            .as_ref()
            .ok_or_else(|| Self::crypto_err("Signing key not initialized".to_string()))?;
        let signature = P::sign(signing_key, &message).map_err(ConstructError::Crypto)?;
        let hybrid_signature = self.sign_hybrid(&message)?;
        Ok(crate::crypto::kyber_prekeys::KyberPrekeyUpload {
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
    ) -> Result<Vec<crate::crypto::kyber_prekeys::KyberPrekeyUpload>> {
        self.require_hybrid_key()?;
        let keys = self
            .kyber_prekeys
            .generate_otpks(count, now)
            .map_err(Self::crypto_err)?;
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
        key_id >= crate::crypto::kyber_prekeys::KYBER_OTPK_ID_START
            && self.kyber_prekeys.remove_otpk(key_id).is_some()
    }

    /// Start a Kyber SPK rotation: the record to upload. Rotate together with the classic SPK.
    pub fn begin_kyber_spk_rotation(
        &mut self,
        now: u64,
    ) -> Result<crate::crypto::kyber_prekeys::KyberPrekeyUpload> {
        self.require_hybrid_key()?;
        let prekey = self
            .kyber_prekeys
            .begin_spk_rotation(now)
            .map_err(Self::crypto_err)?;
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
    pub fn current_kyber_spk_upload(
        &self,
    ) -> Result<Option<crate::crypto::kyber_prekeys::KyberPrekeyUpload>> {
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
    ) -> Result<crate::crypto::SecretBytes> {
        let secret = if key_id == 0 {
            Self::decapsulate_held_kyber_prekey(self.kyber_prekeys.current_spk(), ciphertext)
        } else {
            self.decapsulate_named_kyber_prekey(key_id, ciphertext)
        };
        secret
            .map_err(Self::crypto_err)?
            .ok_or_else(|| Self::crypto_err(format!("Kyber prekey {key_id} not held")))
    }

    /// Decapsulate with the exact key named by a handshake. No fallback to the current SPK.
    /// `None` means the key is not held; `Err` means decapsulation could not be performed.
    pub(crate) fn decapsulate_named_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<crate::crypto::SecretBytes>, String> {
        Self::decapsulate_held_kyber_prekey(self.kyber_prekeys.find(key_id), ciphertext)
    }

    /// Read the public key and shared secret for the same prekey named by the PQXDH handshake.
    /// Nothing is consumed here; `None` means that exact key is not held.
    pub(crate) fn decapsulate_responder_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<(Vec<u8>, crate::crypto::SecretBytes)>, String> {
        let Some(prekey) = self.kyber_prekeys.find(key_id) else {
            return Ok(None);
        };
        let public = prekey.public_key()?;
        let shared = prekey.decapsulate(ciphertext)?;
        Ok(Some((public, shared)))
    }

    fn decapsulate_held_kyber_prekey(
        prekey: Option<&crate::crypto::kyber_prekeys::KyberPrekey>,
        ciphertext: &[u8],
    ) -> std::result::Result<Option<crate::crypto::SecretBytes>, String> {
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
        self.kyber_prekeys = crate::crypto::kyber_prekeys::KyberPrekeyStore::from_cfe(record, now);
    }

    /// Checked before a key is generated, so a refusal leaves no unsigned key in the store.
    fn require_hybrid_key(&self) -> Result<()> {
        if self.hybrid_signature_public_key().is_none() {
            return Err(Self::crypto_err(
                "hybrid identity key missing: call ensure_hybrid_signature_key and persist the \
                 private keys before generating Kyber prekeys"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn crypto_err(message: String) -> ConstructError {
        ConstructError::Crypto(crate::error::CryptoError::Other(message))
    }

    // Non-pq stubs (no-op / None) so call sites in export/import don't need per-cfg.

    /// Count the initialized device's current X25519 signed prekey and its archived ones.
    #[cfg(test)]
    pub(crate) fn signed_prekey_count(&self) -> usize {
        self.old_prekeys_count() + 1
    }

    /// Количество сохраненных старых prekeys
    pub fn old_prekeys_count(&self) -> usize {
        self.old_prekeys.len()
    }

    /// Iterate over old prekeys for serialization.
    pub fn old_prekeys_iter(&self) -> impl Iterator<Item = &PrekeyStore<P>> {
        self.old_prekeys.values()
    }

    pub(crate) fn restore_pending_prekey(&mut self, record: cfe::CfeStoredSpkV1) -> Result<()> {
        let key_id = record.spk_id;
        let secret = P::kem_private_key_from_bytes(record.spk_priv.into_vec());
        let public = P::from_private_key_to_public_key(&secret).map_err(ConstructError::Crypto)?;
        self.pending_signed_prekey = Some(PrekeyStore {
            key_pair: (secret, public),
            signature: record.spk_sig.into_vec(),
            created_at: record.created_at,
            key_id,
            retired_at: None,
        });
        self.next_prekey_id = self.next_prekey_id.max(key_id.saturating_add(1));
        Ok(())
    }

    /// Restore a previously serialized old prekey (called during `import_private_keys`).
    ///
    /// Skips entries retired longer than the retention window ago, mirroring the in-memory
    /// cleanup. A record written before `retired_at` existed (`None`) counts as retired now: it
    /// gets a full window rather than being judged by a creation time that may be 0.
    pub fn add_old_prekey(
        &mut self,
        spk_priv_bytes: Vec<u8>,
        spk_sig: Vec<u8>,
        key_id: u32,
        created_at: i64,
        retired_at: Option<i64>,
        now: u64,
    ) -> Result<()> {
        let max_age = SPK_RETENTION_AFTER_ROTATION_SECS as i64;
        let now = now as i64;
        let retired_at = retired_at.unwrap_or(now);
        if now - retired_at >= max_age {
            return Ok(());
        }
        let secret = P::kem_private_key_from_bytes(spk_priv_bytes);
        let public = P::from_private_key_to_public_key(&secret).map_err(ConstructError::Crypto)?;
        self.old_prekeys.insert(
            key_id,
            PrekeyStore {
                key_pair: (secret, public),
                signature: spk_sig,
                created_at,
                key_id,
                retired_at: Some(retired_at),
            },
        );
        // Advance next_prekey_id so future rotations don't reuse an old id.
        if key_id >= self.next_prekey_id {
            self.next_prekey_id = key_id.saturating_add(1);
        }
        Ok(())
    }

    // ============================================================================
    // One-Time Prekeys (OTPKs)
    // ============================================================================

    /// Generate `count` new one-time prekeys, store private keys, return (key_id, public_key_bytes) pairs.
    /// Caller uploads the public keys to the server via UploadPreKeys.
    pub fn generate_one_time_prekeys(&mut self, count: u32) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut result = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let (private_key, public_key) =
                P::generate_kem_keys().map_err(ConstructError::Crypto)?;
            let key_id = self.next_otpk_id;
            self.next_otpk_id = self.next_otpk_id.wrapping_add(1);
            let public_bytes = public_key.as_ref().to_vec();
            self.one_time_prekeys
                .insert(key_id, (private_key, public_key));
            result.push((key_id, public_bytes));
        }
        Ok(result)
    }

    /// Consume (burn) a one-time prekey by key_id. Returns the private key if found.
    /// The key is removed from storage — it cannot be reused.
    ///
    /// Call this **after** a handshake built on the key has succeeded, not before it is tried.
    /// See `peek_one_time_prekey`.
    pub fn consume_one_time_prekey(&mut self, key_id: u32) -> Option<P::KemPrivateKey> {
        self.one_time_prekeys
            .remove(&key_id)
            .map(|(private, _)| private)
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
    pub fn peek_one_time_prekey(&self, key_id: u32) -> Option<P::KemPrivateKey> {
        self.one_time_prekeys
            .get(&key_id)
            .map(|(private, _)| private.clone())
    }

    /// How many OTPKs are currently stored locally (not yet consumed).
    pub fn one_time_prekey_count(&self) -> usize {
        self.one_time_prekeys.len()
    }

    pub fn next_otpk_id(&self) -> u32 {
        self.next_otpk_id
    }

    /// Restore/override the OTPK counter from persisted state.
    ///
    /// Never decreases the counter to avoid collisions.
    pub fn set_next_otpk_id(&mut self, next_id: u32) {
        if next_id > self.next_otpk_id {
            self.next_otpk_id = next_id;
        }
    }

    /// Export all stored OTPK (key_id, private_bytes, public_bytes) for persistence.
    pub fn export_one_time_prekeys(&self) -> Vec<(u32, Vec<u8>, Vec<u8>)> {
        self.one_time_prekeys
            .iter()
            .map(|(&id, (priv_key, pub_key))| {
                (id, priv_key.as_ref().to_vec(), pub_key.as_ref().to_vec())
            })
            .collect()
    }

    pub(crate) fn export_one_time_prekeys_cfe(&self) -> std::result::Result<Vec<u8>, CfeError> {
        let records = self
            .export_one_time_prekeys()
            .into_iter()
            .map(|(id, priv_key, pub_key)| CfeOtpkRecordV1 {
                id,
                priv_key: crate::crypto::SecretBytes::from(priv_key),
                pub_key: serde_bytes::ByteBuf::from(pub_key),
            })
            .collect();
        let bundle = CfeOtpkBundleV1 {
            records,
            next_id: self.next_otpk_id,
        };
        cfe::encode(CfeMessageType::OtpkBundle, &bundle)
    }

    /// Import previously exported OTPKs back into the store (used after core restore).
    /// Also restores next_otpk_id to avoid collisions with persisted keys.
    /// Verifies each key pair: re-derives public from private and compares. Keys that
    /// fail the check are silently dropped to prevent permanently broken sessions.
    pub fn import_one_time_prekeys(&mut self, keys: Vec<(u32, Vec<u8>, Vec<u8>)>) {
        for (key_id, priv_bytes, pub_bytes) in keys {
            // Integrity check: re-derive pub from priv and compare.
            let priv_key = P::kem_private_key_from_bytes(priv_bytes.clone());
            match P::from_private_key_to_public_key(&priv_key) {
                Ok(derived_pub) if derived_pub.as_ref() == pub_bytes.as_slice() => {
                    let public_key = P::kem_public_key_from_bytes(pub_bytes);
                    self.one_time_prekeys.insert(key_id, (priv_key, public_key));
                    if key_id >= self.next_otpk_id {
                        self.next_otpk_id = key_id.wrapping_add(1);
                    }
                }
                Ok(_) => {
                    tracing::error!(
                        target: "crypto::keys",
                        key_id = %key_id,
                        "OTPK integrity check FAILED: derived public key does not match stored — dropping key"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        target: "crypto::keys",
                        key_id = %key_id,
                        error = %e,
                        "OTPK integrity check FAILED: cannot derive public key from private — dropping key"
                    );
                }
            }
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

    /// Iterate over all prekey private keys: current first, then old ones.
    ///
    /// Used by `init_receiving_session` to try all available
    /// prekeys when the current one fails (e.g. sender used a prekey from
    /// before a rotation).
    pub fn all_prekey_private_keys(&self) -> Vec<P::KemPrivateKey> {
        let mut keys = Vec::with_capacity(1 + self.old_prekeys.len());
        if let Some(current) = &self.current_signed_prekey {
            keys.push(current.key_pair.0.clone());
        }
        if let Some(pending) = &self.pending_signed_prekey {
            keys.push(pending.key_pair.0.clone());
        }
        // Sort old prekeys newest-first (highest key_id = most recent rotation)
        let mut old: Vec<_> = self.old_prekeys.values().collect();
        old.sort_by_key(|p| std::cmp::Reverse(p.key_id));
        for prekey in old {
            keys.push(prekey.key_pair.0.clone());
        }
        keys
    }

    /// Получить signing key для экспорта
    pub fn signing_secret_key(&self) -> Result<&P::SignaturePrivateKey> {
        self.signing_key.as_ref().map(|k| &k.0).ok_or_else(|| {
            ConstructError::Crypto(crate::error::CryptoError::Other(
                "Signing key not initialized".to_string(),
            ))
        })
    }

    /// Raw bytes of the Ed25519 signing secret key.
    pub fn signing_secret_key_bytes(&self) -> Result<Vec<u8>> {
        let key = self.signing_secret_key()?;
        Ok(<_ as AsRef<[u8]>>::as_ref(key).to_vec())
    }

    /// Raw bytes of the X25519 identity secret key.
    pub fn identity_secret_key_bytes(&self) -> Result<Vec<u8>> {
        let key = self.identity_secret_key()?;
        Ok(<_ as AsRef<[u8]>>::as_ref(key).to_vec())
    }
}

impl<P: CryptoProvider> Default for KeyManager<P> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod spk_retention {
        use crate::crypto::keys::{KeyManager, SPK_RETENTION_AFTER_ROTATION_SECS};
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        use crate::utils::time::NOW;

        type Km = KeyManager<ClassicSuiteProvider>;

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
            let mut original = Km::new();
            original.initialize(NOW).unwrap();
            let identity = original.identity_secret_key_bytes().unwrap();
            let signing = original.signing_secret_key_bytes().unwrap();
            let spk = original.current_signed_prekey().unwrap();
            let (spk_secret, spk_sig) = (spk.key_pair.0.as_ref().to_vec(), spk.signature.clone());

            let spk_id = original.current_signed_prekey_id().unwrap();
            let mut restored = Km::new();
            restored
                .initialize_from_keys_with_id(identity, signing, spk_secret, spk_sig, spk_id)
                .unwrap();
            let before = restored.current_signed_prekey_id().unwrap();
            restored.rotate_signed_prekey(NOW).unwrap();
            assert_ne!(restored.current_signed_prekey_id().unwrap(), before);
            assert!(
                restored.get_prekey(before).is_some(),
                "the pre-rotation SPK must be kept for its retention window"
            );
        }

        #[test]
        fn a_restored_old_spk_is_judged_by_its_retirement() {
            let now = NOW as i64;
            let day = 24 * 3600;
            let mut km = Km::new();
            km.initialize(NOW).unwrap();
            let spk = km.current_signed_prekey().unwrap();
            let (spk_secret, spk_sig) = (spk.key_pair.0.as_ref().to_vec(), spk.signature.clone());

            // Created long ago, retired yesterday: kept.
            km.add_old_prekey(
                spk_secret.clone(),
                spk_sig.clone(),
                50,
                0,
                Some(now - day),
                NOW,
            )
            .unwrap();
            assert!(km.get_prekey(50).is_some());
            // Retired 15 days ago: past the window.
            km.add_old_prekey(
                spk_secret.clone(),
                spk_sig.clone(),
                51,
                now,
                Some(now - 15 * day),
                NOW,
            )
            .unwrap();
            assert!(km.get_prekey(51).is_none());
            // Written before `retired_at` existed: a full window from now.
            km.add_old_prekey(spk_secret, spk_sig, 52, 0, None, NOW)
                .unwrap();
            assert!(km.get_prekey(52).is_some());
        }
    }

    mod restore {
        use crate::crypto::hybrid_signature;
        use crate::crypto::keys::*;
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        use crate::utils::time::NOW;

        type Km = KeyManager<ClassicSuiteProvider>;

        fn initialized() -> Km {
            let mut km = Km::new();
            km.initialize(NOW).unwrap();
            km
        }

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
        /// Mutation: `export_one_time_prekeys` → `vec![]` or a fixed tuple, `import_one_time_prekeys`
        /// → `()`, the integrity guard → `false`, `==` → `!=` in it, or `>=` → `<` on the counter
        /// — this reddens.
        #[test]
        fn one_time_prekeys_survive_export_and_import() {
            let mut original = Km::new();
            let issued = original.generate_one_time_prekeys(3).unwrap();
            let exported = original.export_one_time_prekeys();
            assert_eq!(exported.len(), 3);

            let mut restored = Km::new();
            restored.import_one_time_prekeys(exported);
            assert_eq!(restored.one_time_prekey_count(), 3);
            assert_eq!(restored.next_otpk_id(), original.next_otpk_id());
            for (id, _) in &issued {
                assert_eq!(
                    restored
                        .peek_one_time_prekey(*id)
                        .map(|k| k.as_ref().to_vec()),
                    original
                        .peek_one_time_prekey(*id)
                        .map(|k| k.as_ref().to_vec()),
                    "key {id}"
                );
            }
        }

        /// A record whose public half does not derive from its private half is dropped, and only
        /// that one: a session opened to it could never be read.
        ///
        /// Mutation: the integrity guard → `true` — this reddens.
        #[test]
        fn a_one_time_prekey_whose_halves_disagree_is_dropped() {
            let mut original = Km::new();
            original.generate_one_time_prekeys(2).unwrap();
            let mut exported = original.export_one_time_prekeys();
            exported.sort_by_key(|(id, _, _)| *id);
            let (bad_id, good_id) = (exported[0].0, exported[1].0);
            exported[0].2[0] ^= 1;

            let mut restored = Km::new();
            restored.import_one_time_prekeys(exported);
            assert!(restored.peek_one_time_prekey(bad_id).is_none());
            assert!(restored.peek_one_time_prekey(good_id).is_some());
        }

        /// The counter restored from a record never moves back, or a new key would reuse the id
        /// of one a peer already holds.
        ///
        /// Mutation: `set_next_otpk_id` → `()`, or `>` → `==`, `<` or `>=` — this reddens.
        #[test]
        fn the_one_time_prekey_counter_only_moves_forward() {
            let mut km = Km::new();
            let start = km.next_otpk_id();
            km.set_next_otpk_id(start + 10);
            assert_eq!(km.next_otpk_id(), start + 10);
            km.set_next_otpk_id(start + 3);
            assert_eq!(km.next_otpk_id(), start + 10);
            km.set_next_otpk_id(start + 10);
            assert_eq!(km.next_otpk_id(), start + 10);
            km.set_next_otpk_id(start + 11);
            assert_eq!(km.next_otpk_id(), start + 11);
        }

        /// A restored old signed prekey moves the id counter past itself, so the next rotation
        /// cannot overwrite it while a first message may still be on its way to it.
        ///
        /// Mutation: `>=` → `<` in `add_old_prekey` — this reddens; `old_prekeys_count` → 0 or 1
        /// — this reddens.
        #[test]
        fn a_restored_old_signed_prekey_is_not_reused_by_the_next_rotation() {
            let mut km = initialized();
            let spk = km.current_signed_prekey().unwrap();
            let (secret, sig) = (spk.key_pair.0.as_ref().to_vec(), spk.signature.clone());
            let high = km.current_signed_prekey_id().unwrap() + 50;
            km.add_old_prekey(secret.clone(), sig.clone(), high, 0, None, NOW)
                .unwrap();
            km.add_old_prekey(secret, sig, high + 1, 0, None, NOW)
                .unwrap();
            assert_eq!(km.old_prekeys_count(), 2);
            km.rotate_signed_prekey(NOW).unwrap();
            assert!(km.current_signed_prekey_id().unwrap() > high + 1);
            assert_eq!(
                km.old_prekeys_count(),
                3,
                "both restored keys and the rotated one"
            );
        }

        /// A retired signed prekey is kept for its window from retirement and dropped at its end.
        ///
        /// Mutation: `cleanup_old_prekeys` → `()`, `-` → `/`, or `<` → `<=` — this reddens.
        #[test]
        fn a_retired_signed_prekey_is_dropped_when_its_window_ends() {
            let day = 24 * 3600;
            let now = NOW as i64;
            let mut km = initialized();
            let spk = km.current_signed_prekey().unwrap();
            let (secret, sig) = (spk.key_pair.0.as_ref().to_vec(), spk.signature.clone());
            km.add_old_prekey(
                secret.clone(),
                sig.clone(),
                60,
                0,
                Some(now - 10 * day),
                NOW,
            )
            .unwrap();
            km.add_old_prekey(secret, sig, 61, 0, Some(now - day), NOW)
                .unwrap();
            km.cleanup_old_prekeys(11 * day, NOW);
            assert!(km.get_prekey(60).is_some(), "inside the window");
            km.cleanup_old_prekeys(10 * day, NOW);
            assert!(km.get_prekey(60).is_none(), "the window has ended");
            assert!(km.get_prekey(61).is_some());
        }

        /// What `sign_hybrid_prekey` returns verifies under this device's hybrid key over the
        /// X3DH sign message — what a peer checks.
        ///
        /// Mutation: `sign_hybrid_prekey` → `Ok(vec![])` or a one-byte vector — this reddens.
        #[test]
        fn a_hybrid_prekey_signature_verifies_under_the_hybrid_key() {
            let mut km = initialized();
            let prekey = [0x5a; 32];
            let sig = km.sign_hybrid_prekey(0x01, &prekey).unwrap();
            let public = km.hybrid_signature_public_key().unwrap();
            let message = Km::build_x3dh_sign_message(0x01, &prekey);
            assert!(hybrid_signature::verify(&public, &message, &sig).is_ok());
            assert!(
                hybrid_signature::verify(
                    &public,
                    &Km::build_x3dh_sign_message(0x01, &[0; 32]),
                    &sig
                )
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
            let mut km = initialized();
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
            let mut km = initialized();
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
        use crate::crypto::keys::KeyManager;
        use crate::crypto::kyber_prekey_auth::{
            KyberPrekeySignature, check_kyber_prekey_hybrid_signature,
            check_kyber_prekey_signature_v2,
        };
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        use crate::utils::time::NOW;

        fn manager() -> KeyManager<ClassicSuiteProvider> {
            let mut km = KeyManager::<ClassicSuiteProvider>::new();
            km.initialize(NOW).unwrap();
            km.ensure_hybrid_signature_key().unwrap();
            km
        }

        /// What the core uploads is what an initiator will check: both signatures verify under
        /// this device's keys, over the key and its time.
        #[test]
        fn upload_records_carry_both_signatures_over_key_and_time() {
            let mut km = manager();
            let vk: Vec<u8> = <_ as AsRef<[u8]>>::as_ref(km.verifying_key().unwrap()).to_vec();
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
            let mut km = KeyManager::<ClassicSuiteProvider>::new();
            km.initialize(NOW).unwrap();
            assert!(km.generate_kyber_one_time_prekeys(1, NOW).is_err());
            assert!(km.begin_kyber_spk_rotation(NOW).is_err());
            assert_eq!(
                km.kyber_prekeys().otpk_count(),
                0,
                "no unsigned key left behind"
            );
            assert!(km.kyber_prekeys().find(1).is_none());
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
    fn test_x25519_keypair_zeroize() {
        let mut pair = X25519KeyPair::generate();
        let original_secret = *pair.private_key;
        pair.zeroize();
        let zeroed_secret = *pair.private_key;
        assert_ne!(original_secret, zeroed_secret);
        assert!(zeroed_secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_ed25519_keypair_zeroize() {
        let mut pair = Ed25519KeyPair::generate();
        let original_secret = *pair.private_key;
        pair.zeroize();
        let zeroed_secret = *pair.private_key;
        assert_ne!(original_secret, zeroed_secret);
        assert!(zeroed_secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_prune_one_time_prekeys_below() {
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        let mut km: KeyManager<ClassicSuiteProvider> = KeyManager::new();
        let pairs = km.generate_one_time_prekeys(10).unwrap();
        assert_eq!(km.one_time_prekey_count(), 10);
        let cutoff = pairs[7].0; // keep the last 3

        let pruned = km.prune_one_time_prekeys_below(cutoff);
        assert_eq!(pruned, 7);
        assert_eq!(km.one_time_prekey_count(), 3);
        // Retained keys are exactly the ones at/above the cutoff, still consumable.
        for (id, _) in &pairs[7..] {
            assert!(km.consume_one_time_prekey(*id).is_some());
        }
        for (id, _) in &pairs[..7] {
            assert!(km.consume_one_time_prekey(*id).is_none());
        }
        // The ID counter is untouched — pruning must never enable ID reuse.
        let next = km.next_otpk_id();
        assert_eq!(next, pairs[9].0 + 1);

        // Pruning everything (cutoff above all IDs) empties the store.
        km.generate_one_time_prekeys(2).unwrap();
        assert_eq!(km.prune_one_time_prekeys_below(u32::MAX), 2);
        assert_eq!(km.one_time_prekey_count(), 0);
        assert_eq!(km.next_otpk_id(), next + 2);
    }

    #[test]
    fn test_append_replenish_treadmill_stays_bounded() {
        // Models the real client loop: a contact's bundle fetches burn server-side keys,
        // the device tops up 20 more, repeat. Pruning used to run only on the replace-all
        // path, so this loop grew the local store without bound — a field device was found
        // holding 2294 private keys (~160 KB rewritten to the Keychain on every top-up).
        // With the prune applied on appends too, the store stays within batch + grace.
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        const BATCH: u32 = 20;
        const GRACE: u32 = 200; // mirrors OtpkReplenishmentService.pruneGraceWindow

        let mut km: KeyManager<ClassicSuiteProvider> = KeyManager::new();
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
