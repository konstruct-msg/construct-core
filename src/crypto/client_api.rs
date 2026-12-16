//! Client API - High-level interface for cryptographic client
//!
//! Объединяет управление ключами + множественными сессиями в единый API.
//!
//! ## Архитектура
//!
//! ```text
//! Client
//!   ├── KeyManager         - долгосрочные ключи (identity, signed_prekey, signing)
//!   └── SessionManager     - множественные сессии с контактами
//!         └── Session      - X3DH + Double Ratchet
//! ```
//!
//! ## Типичный сценарий использования
//!
//! ### Регистрация
//! ```text
//! 1. client = Client::new()
//! 2. bundle = client.get_registration_bundle()
//! 3. Send bundle → Server
//! ```
//!
//! ### Инициация разговора (Alice)
//! ```text
//! 1. alice = Client::new()
//! 2. bob_bundle = alice.fetch_from_server("bob")
//! 3. alice.init_session("bob", bob_bundle)
//! 4. encrypted = alice.encrypt_message("bob", "Hello!")
//! 5. Send encrypted → Server → Bob
//! ```
//!
//! ### Получение сообщения (Bob)
//! ```text
//! 1. bob = Client::new()
//! 2. bob.init_receiving_session("alice", alice_identity, first_message)
//! 3. plaintext = bob.decrypt_message("alice", first_message)
//! ```
//!
//! ## Ответственность
//!
//! - Управление долгосрочными ключами
//! - Управление множественными сессиями
//! - Упрощённый API для приложения
//! - Rotation ключей
//!
//! ## Не отвечает за
//!
//! - Сетевой транспорт (это делает transport layer)
//! - Persistence ключей и сессий (это делает storage layer)
//! - UI/UX логика

use crate::crypto::decryption_error::{BoxOpenError, DecryptionError};
use crate::crypto::device_certificate::{self, CertError, DeviceKeys, LinkEvidence};
use crate::crypto::handshake::{KeyAgreement, X3DHProtocol};
use crate::crypto::keys::{KeyManager, OtpkImport};
use crate::crypto::kyber_prekeys::KyberPrekeyUpload;
use crate::crypto::messaging::SecureMessaging;
use crate::crypto::messaging::double_ratchet::{
    DoubleRatchetSession, EncryptedRatchetMessage, PrekeyHeader, verify_record_identity,
};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::session_api::Session;
use std::collections::HashMap;
use std::marker::PhantomData;

pub use crate::limits::SPK_MAX_AGE_SECS;

/// Validate that a received `X3DHPublicKeyBundle` is not stale.
///
/// Checks `spk_uploaded_at` (and the Kyber equivalent) against the current time.
/// When the field is 0 (legacy server that does not yet populate it), validation
/// is skipped so existing deployments remain compatible.
fn validate_bundle_freshness<P, H>(bundle: &H::PublicKeyBundle) -> Result<(), String>
where
    P: crate::crypto::provider::CryptoProvider,
    H: crate::crypto::handshake::KeyAgreement<P>,
{
    // Serialize the bundle to JSON to extract timestamp fields generically.
    // If serialization fails (shouldn't happen), skip validation safely.
    let bundle_json = match serde_json::to_value(bundle) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };

    let spk_uploaded_at = bundle_json
        .get("spk_uploaded_at")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    if spk_uploaded_at == 0 {
        return Ok(()); // legacy server — no timestamp provided
    }

    let now = crate::utils::time::now();

    let age = now.saturating_sub(spk_uploaded_at);
    if age > SPK_MAX_AGE_SECS {
        return Err(format!(
            "SPK bundle is stale: uploaded_at={spk_uploaded_at}, age={age}s > max={SPK_MAX_AGE_SECS}s — \
             peer should rotate their keys"
        ));
    }

    // Same check for Kyber SPK if present.
    let kyber_uploaded_at = bundle_json
        .get("kyber_spk_uploaded_at")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    if kyber_uploaded_at > 0 && now.saturating_sub(kyber_uploaded_at) > SPK_MAX_AGE_SECS {
        let kyber_age = now.saturating_sub(kyber_uploaded_at);
        return Err(format!(
            "Kyber SPK bundle is stale: uploaded_at={kyber_uploaded_at}, age={kyber_age}s > max={SPK_MAX_AGE_SECS}s"
        ));
    }

    Ok(())
}

/// High-level Client для работы с криптографией
///
/// Объединяет KeyManager (долгосрочные ключи) + SessionManager (множественные сессии).
///
/// ## Generics
///
/// - `P`: CryptoProvider - криптографический suite (Classic, Hybrid)
/// - `H`: KeyAgreement - handshake protocol (X3DH, PQ-X3DH)
/// - `M`: SecureMessaging - messaging protocol (Double Ratchet)
pub struct Client<P: CryptoProvider, H: KeyAgreement<P>, M: SecureMessaging<P>> {
    /// Управление долгосрочными ключами
    key_manager: KeyManager<P>,

    /// Активные сессии с контактами
    sessions: HashMap<String, Session<P, H, M>>,

    /// Pending one-time prekey IDs for outbound sessions:
    /// stored at init_session time, consumed on first encrypt (message_number==0)
    pending_otpk_ids: HashMap<String, u32>,

    /// Идентификатор локального пользователя (UUID от сервера)
    local_user_id: String,

    /// Every session envelope key pair, by peer device and session — filed here when a session
    /// is made, the one moment the root that derives them exists
    /// (`crypto::sealed_sender::book`).
    envelopes: crate::crypto::sealed_sender::book::EnvelopeBook,

    /// PhantomData для generic types
    _phantom: PhantomData<(P, H, M)>,
}

impl<P: CryptoProvider, H: KeyAgreement<P>, M: SecureMessaging<P>> Client<P, H, M>
where
    H::SharedSecret: AsRef<[u8]>,
{
    /// Создать нового клиента с новыми ключами
    ///
    /// Генерирует долгосрочные ключи:
    /// - Identity Key
    /// - Signed Prekey
    /// - Signing Key
    ///
    /// # Пример
    ///
    /// ```rust,ignore
    /// use construct_core::crypto::client_api::Client;
    /// use construct_core::crypto::handshake::x3dh::X3DHProtocol;
    /// use construct_core::crypto::messaging::double_ratchet::DoubleRatchetSession;
    /// use construct_core::crypto::suites::classic::ClassicSuiteProvider;
    ///
    /// type MyClient = Client<
    ///     ClassicSuiteProvider,
    ///     X3DHProtocol<ClassicSuiteProvider>,
    ///     DoubleRatchetSession<ClassicSuiteProvider>
    /// >;
    ///
    /// let client = MyClient::new()?;
    /// ```
    pub fn new() -> Result<Self, String> {
        let mut key_manager = KeyManager::<P>::new();
        key_manager
            .initialize()
            .map_err(|e| format!("Failed to initialize key manager: {:?}", e))?;

        Ok(Self {
            key_manager,
            sessions: HashMap::new(),
            pending_otpk_ids: HashMap::new(),
            envelopes: Default::default(),
            local_user_id: String::new(),
            _phantom: PhantomData,
        })
    }

    /// Создать Client с существующими ключами (для восстановления из storage)
    pub fn from_keys(
        identity_secret: Vec<u8>,
        signing_secret: Vec<u8>,
        prekey_secret: Vec<u8>,
        prekey_signature: Vec<u8>,
    ) -> Result<Self, String> {
        Self::from_keys_with_history_and_hybrid(
            identity_secret,
            signing_secret,
            prekey_secret,
            prekey_signature,
            1,
            vec![],
            None,
        )
    }

    /// Extended restore including optional hybrid signature private key (centralized in core).
    pub fn from_keys_with_history_and_hybrid(
        identity_secret: Vec<u8>,
        signing_secret: Vec<u8>,
        prekey_secret: Vec<u8>,
        prekey_signature: Vec<u8>,
        spk_id: u32,
        old_spks: Vec<(Vec<u8>, Vec<u8>, u32, i64)>,
        hybrid_sig_priv: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let mut key_manager = KeyManager::<P>::new();
        key_manager
            .initialize_from_keys_with_id_and_hybrid(
                identity_secret,
                signing_secret,
                prekey_secret,
                prekey_signature,
                spk_id,
                hybrid_sig_priv,
            )
            .map_err(|e| format!("Failed to initialize key manager from keys: {:?}", e))?;

        for (priv_bytes, sig, id, created_at) in old_spks {
            key_manager
                .add_old_prekey(priv_bytes, sig, id, created_at, None)
                .map_err(|e| format!("Failed to restore old prekey {}: {:?}", id, e))?;
        }

        Ok(Self {
            key_manager,
            sessions: HashMap::new(),
            pending_otpk_ids: HashMap::new(),
            envelopes: Default::default(),
            local_user_id: String::new(),
            _phantom: PhantomData,
        })
    }

    /// Получить registration bundle для отправки на сервер (device-based регистрация)
    ///
    /// Возвращает публичные ключи клиента для регистрации:
    /// - Identity Public Key
    /// - Signed Prekey Public Key
    /// - Signature над Signed Prekey
    /// - Verifying Key
    ///
    /// **ВАЖНО для device-based модели:**
    /// - Bundle используется для безопасного обмена ключами между устройствами
    /// - Содержит ТОЛЬКО публичные данные из существующих ключей
    /// - Приватные ключи никогда не покидают устройство
    ///
    /// # Пример
    ///
    /// ```rust,ignore
    /// let bundle = client.get_registration_bundle()?;
    /// send_to_server(bundle); // Для регистрации устройства
    /// ```
    ///
    /// # ✅ ИСПРАВЛЕНО: Теперь использует существующие ключи
    ///
    /// Метод теперь корректно экспортирует ключи из self.key_manager
    /// вместо генерации новых, что было критической уязвимостью.
    pub fn get_registration_bundle(&self) -> Result<H::RegistrationBundle, String> {
        // Экспортируем существующие публичные ключи из key_manager
        let public_bundle = self
            .key_manager
            .export_device_registration_bundle()
            .map_err(|e| format!("Failed to export registration bundle: {:?}", e))?;

        // Преобразуем через сериализацию/десериализацию (безопасно и generic)
        let json = serde_json::to_string(&public_bundle)
            .map_err(|e| format!("Failed to serialize bundle: {}", e))?;
        let registration_bundle: H::RegistrationBundle = serde_json::from_str(&json)
            .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;

        Ok(registration_bundle)
    }

    /// Return the current X3DH public bundle directly, without the device registration wrapper.
    pub(crate) fn export_x3dh_registration_bundle(
        &self,
    ) -> crate::utils::error::Result<crate::crypto::handshake::x3dh::X3DHPublicKeyBundle> {
        self.key_manager.export_registration_bundle()
    }

    // Raw key exports for the existing Rust compatibility API and MLS signer construction.
    pub(crate) fn signing_secret_key_bytes(&self) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.signing_secret_key_bytes()
    }

    pub(crate) fn identity_secret_key_bytes(&self) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.identity_secret_key_bytes()
    }

    pub(crate) fn mls_signer(&self) -> crate::utils::error::Result<(Vec<u8>, Vec<u8>)> {
        let bundle = self.export_x3dh_registration_bundle()?;
        let private = self.signing_secret_key_bytes()?;
        Ok((private, bundle.verifying_key))
    }

    pub(crate) fn sign_with_device_key(
        &self,
        message: &[u8],
    ) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.sign(message)
    }

    pub(crate) fn ensure_hybrid_signature_key(&mut self) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.ensure_hybrid_signature_key()
    }

    pub(crate) fn hybrid_signature_public_key(&self) -> Option<Vec<u8>> {
        self.key_manager.hybrid_signature_public_key()
    }

    pub(crate) fn sign_hybrid(&self, message: &[u8]) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.sign_hybrid(message)
    }

    pub(crate) fn sign_hybrid_prekey(
        &mut self,
        suite_id: u8,
        public_key: &[u8],
    ) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.sign_hybrid_prekey(suite_id, public_key)
    }

    pub(crate) fn import_hybrid_signature_private_key(
        &mut self,
        priv_bytes: Vec<u8>,
    ) -> crate::utils::error::Result<()> {
        self.key_manager.set_hybrid_signature_private(priv_bytes)
    }

    pub(crate) fn kem_identity_public(&self) -> crate::utils::error::Result<Vec<u8>> {
        self.key_manager.kem_identity_public()
    }

    pub(crate) fn kem_identity_decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> crate::utils::error::Result<crate::crypto::SecretBytes> {
        self.key_manager.kem_identity_decapsulate(ciphertext)
    }

    pub(crate) fn kyber_prekey_decapsulate(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> crate::utils::error::Result<crate::crypto::SecretBytes> {
        self.key_manager
            .decapsulate_with_kyber_prekey(key_id, ciphertext)
    }

    pub(crate) fn history_file_channel_key(
        &self,
        sender_eph_pub: &[u8],
        kem_key_id: u32,
        kem_ciphertext: &[u8],
        snapshot_id: &[u8],
    ) -> Result<Vec<u8>, String> {
        use zeroize::Zeroize;
        const HISTORY_FILE_SALT: &[u8] = b"construct_history_file_v1";

        let eph: [u8; 32] = sender_eph_pub
            .try_into()
            .map_err(|_| format!("sender ephemeral key is {} bytes", sender_eph_pub.len()))?;
        let secret = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| e.to_string())?;
        let mut ours: [u8; 32] = secret
            .as_ref()
            .try_into()
            .map_err(|_| "identity key is not 32 bytes".to_string())?;
        let shared = x25519_dalek::StaticSecret::from(ours)
            .diffie_hellman(&x25519_dalek::PublicKey::from(eph));
        ours.zeroize();
        let kem = self
            .kyber_prekey_decapsulate(kem_key_id, kem_ciphertext)
            .map_err(|e| e.to_string())?;

        let mut ikm = Vec::with_capacity(32 + kem.as_ref().len());
        ikm.extend_from_slice(shared.as_bytes());
        ikm.extend_from_slice(kem.as_ref());
        let mut key = vec![0u8; 32];
        let expanded = hkdf::Hkdf::<sha2::Sha256>::new(Some(HISTORY_FILE_SALT), &ikm)
            .expand(snapshot_id, &mut key)
            .map_err(|e| e.to_string());
        ikm.zeroize();
        expanded?;
        Ok(key)
    }

    pub(crate) fn seal_own_recovery_bundle(
        &self,
        vault_key: &[u8; 32],
        created_at: i64,
    ) -> crate::utils::error::Result<Vec<u8>> {
        use crate::crypto::social_recovery::{self, RecoveryBundle};
        use zeroize::Zeroize;

        let identity_public = self.export_x3dh_registration_bundle()?.identity_public;
        let mut bundle = RecoveryBundle {
            device_signing_key: self.key_manager.signing_secret_key_bytes()?,
            device_identity_key: self.key_manager.identity_secret_key_bytes()?,
            device_id: crate::device_id::derive_device_id(&identity_public),
            created_at,
        };
        let sealed = social_recovery::seal_recovery_bundle(vault_key, &bundle);
        bundle.device_signing_key.zeroize();
        bundle.device_identity_key.zeroize();
        sealed
    }

    pub(crate) fn issue_device_certificate(
        &self,
        subject: &DeviceKeys<'_>,
        evidence: &LinkEvidence<'_>,
        now_secs: impl FnOnce() -> u64,
    ) -> Result<Vec<u8>, CertError> {
        let identity = self
            .key_manager
            .identity_public_key()
            .map_err(|_| CertError::SigningFailed)?;
        let hybrid = self
            .hybrid_signature_public_key()
            .ok_or(CertError::SigningFailed)?;
        // Sample the caller's clock only once the signing keys are available.
        device_certificate::issue(
            identity.as_ref(),
            &hybrid,
            subject,
            evidence,
            now_secs(),
            |message| self.sign_hybrid(message).ok(),
        )
    }

    pub(crate) fn device_link_key_proof(&self, secret: &[u8]) -> Result<[u8; 32], CertError> {
        let identity = self
            .key_manager
            .identity_public_key()
            .map_err(|_| CertError::KeysMalformed)?;
        let hybrid = self
            .hybrid_signature_public_key()
            .ok_or(CertError::KeysMalformed)?;
        device_certificate::link_key_proof(secret, identity.as_ref(), &hybrid)
    }

    pub(crate) fn open_sealed_to_device(&self, sealed_box: &[u8]) -> Result<Vec<u8>, String> {
        let secret = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| e.to_string())?;
        crate::crypto::sealed_sender::open_with_x25519_secret(sealed_box, secret.as_ref())
            .map_err(|e| e.to_string())
    }

    pub(crate) fn open_session_envelope(
        &self,
        envelope: &[u8],
    ) -> Option<crate::crypto::sealed_sender::book::OpenedEnvelope> {
        self.envelopes.open(envelope)
    }

    /// Reply on the envelope pair that carried the unread message, even if it is retired.
    pub(crate) fn seal_decryption_error_reply(
        &self,
        session_id: &str,
        error: &DecryptionError,
    ) -> Result<Vec<u8>, String> {
        let plain = error.encode()?;
        self.envelopes
            .seal_reply(session_id, &plain)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn open_decryption_error(
        &self,
        payload: &[u8],
    ) -> Result<DecryptionError, BoxOpenError> {
        let secret = self
            .key_manager
            .identity_secret_key()
            .map_err(BoxOpenError::IdentityUnavailable)?;
        DecryptionError::open(payload, secret.as_ref()).map_err(BoxOpenError::Unreadable)
    }

    pub(crate) fn device_copy_tag(
        &self,
        base_message_id: &str,
        target_device_id: &str,
        peer_identity_public: &[u8],
    ) -> Result<String, String> {
        let secret = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| e.to_string())?;
        crate::crypto::device_copy_tag::device_copy_tag(
            base_message_id,
            target_device_id,
            secret.as_ref(),
            peer_identity_public,
        )
        .map_err(|e| e.to_string())
    }

    pub(crate) fn device_copy_tag_matches(
        &self,
        tag: &str,
        base_message_id: &str,
        peer_identity_public: &[u8],
    ) -> bool {
        let (Ok(secret), Ok(bundle)) = (
            self.key_manager.identity_secret_key(),
            self.export_x3dh_registration_bundle(),
        ) else {
            return false;
        };
        let our_device_id = crate::device_id::derive_device_id(&bundle.identity_public);
        crate::crypto::device_copy_tag::device_copy_tag_matches(
            tag,
            base_message_id,
            &our_device_id,
            secret.as_ref(),
            peer_identity_public,
        )
    }

    /// Инициировать сессию с контактом (Alice)
    ///
    /// Alice вызывает этот метод для начала разговора с Bob.
    ///
    /// # Процесс
    ///
    /// 1. Проверяет что сессии ещё нет
    /// 2. Получает свой identity public key
    /// 3. Создаёт Session::init_as_initiator()
    /// 4. Сохраняет сессию в sessions map
    ///
    /// # Параметры
    ///
    /// - `contact_id`: Идентификатор контакта (Bob)
    /// - `remote_bundle`: Bob's public key bundle (от сервера)
    /// - `remote_identity`: Bob's identity public key (от сервера)
    ///
    /// # Возвращает
    ///
    /// Session ID созданной сессии
    ///
    /// # Ошибки
    ///
    /// - "Session already exists" - сессия уже создана
    /// - Ошибки X3DH handshake
    /// - Ошибки Double Ratchet
    pub fn init_session(
        &mut self,
        contact_id: &str,
        remote_bundle: &H::PublicKeyBundle,
        remote_identity: &P::KemPublicKey,
        one_time_prekey_id: u32,
    ) -> Result<String, String> {
        self.init_session_inner(
            contact_id,
            remote_bundle,
            remote_identity,
            one_time_prekey_id,
            false,
        )
    }

    /// Degraded initiator init: skips ONLY the SPK age-staleness validation. Used to reach a
    /// peer who has been offline too long to rotate their SPK. The bundle signature is still
    /// verified inside the X3DH agreement; only freshness is relaxed. The caller flags the
    /// resulting session at-risk. See the `stale-peer-reachability` decision record.
    pub fn init_session_allowing_stale(
        &mut self,
        contact_id: &str,
        remote_bundle: &H::PublicKeyBundle,
        remote_identity: &P::KemPublicKey,
        one_time_prekey_id: u32,
    ) -> Result<String, String> {
        self.init_session_inner(
            contact_id,
            remote_bundle,
            remote_identity,
            one_time_prekey_id,
            true,
        )
    }

    fn init_session_inner(
        &mut self,
        contact_id: &str,
        remote_bundle: &H::PublicKeyBundle,
        remote_identity: &P::KemPublicKey,
        one_time_prekey_id: u32,
        allow_stale: bool,
    ) -> Result<String, String> {
        self.init_session_with_pq(
            contact_id,
            remote_bundle,
            remote_identity,
            one_time_prekey_id,
            allow_stale,
            None,
        )
    }

    /// Initiator init with the ML-KEM part of a PQXDH v2 handshake already run (`pq`), so the
    /// session's root key depends on it from the first message on. `None` is classical X3DH.
    pub fn init_session_with_pq(
        &mut self,
        contact_id: &str,
        remote_bundle: &H::PublicKeyBundle,
        remote_identity: &P::KemPublicKey,
        one_time_prekey_id: u32,
        allow_stale: bool,
        pq: Option<&crate::crypto::handshake::PqxdhInput<'_>>,
    ) -> Result<String, String> {
        use tracing::info;
        self.ensure_local_user_id_set()?;

        // Check if session already exists
        if self.sessions.contains_key(contact_id) {
            return Err(format!(
                "Session already exists with contact: {}",
                contact_id
            ));
        }

        // Validate SPK bundle freshness before doing any crypto work — unless the caller
        // explicitly opted into a degraded (stale-tolerant) init.
        if !allow_stale {
            validate_bundle_freshness::<P, H>(remote_bundle)?;
        }

        info!(
            target: "crypto::client",
            contact_id = %contact_id,
            "Initializing session as initiator"
        );

        // Get our identity private key
        let local_identity_priv = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| format!("Failed to get identity key: {:?}", e))?;

        // Create session
        let session = Session::<P, H, M>::init_as_initiator(
            local_identity_priv,
            remote_bundle,
            remote_identity,
            contact_id.to_string(),
            self.local_user_id.clone(),
            pq,
        )?;

        let mut session = session;
        let session_id = session.session_id().to_string();
        if let Some(keys) = session.take_envelope_keys() {
            self.envelopes.register(contact_id, &session_id, keys);
        }

        // Store session
        self.sessions.insert(contact_id.to_string(), session);

        // Store pending OTPK id for first encrypt (burn-on-use after message_number==0 send)
        if one_time_prekey_id != 0 {
            self.pending_otpk_ids
                .insert(contact_id.to_string(), one_time_prekey_id);
        }

        info!(
            target: "crypto::client",
            contact_id = %contact_id,
            session_id = %crate::utils::diagnostics::id_prefix(&session_id),
            "Session initialized successfully"
        );

        Ok(session_id)
    }

    /// Инициировать receiving сессию (Bob)
    ///
    /// Bob вызывает этот метод при получении первого сообщения от Alice.
    ///
    /// # Процесс
    ///
    /// 1. Проверяет что сессии ещё нет
    /// 2. Извлекает Alice's ephemeral key из сообщения
    /// 3. Создаёт Session::init_as_responder()
    /// 4. Сохраняет сессию
    ///
    /// # Параметры (device-based модель)
    ///
    /// - `contact_id`: Идентификатор контакта/устройства (Alice)
    /// - `initiator_bundle`: Регистрационный bundle инициатора для верификации подписи
    /// - `first_message`: Первое зашифрованное сообщение от Alice
    ///
    /// # Возвращает
    ///
    /// Кортеж: (session_id, расшифрованное первое сообщение)
    ///
    /// # Безопасность (device-based)
    ///
    /// ✅ **ИСПРАВЛЕНО**: Теперь верифицирует:
    /// - Подпись signed prekey инициатора
    /// - Соответствие identity key из bundle
    /// - Device ID для device-based модели
    ///
    /// # Пример
    ///
    /// ```rust,ignore
    /// // Bob получает первое сообщение от Alice
    /// let (session_id, plaintext) = bob.init_receiving_session(
    ///     "alice",
    ///     &alice_bundle,  // Для верификации подписи
    ///     &first_message,
    /// )?;
    /// ```
    pub fn init_receiving_session(
        &mut self,
        contact_id: &str,
        initiator_bundle: &H::RegistrationBundle,
        first_message: &M::EncryptedMessage,
    ) -> Result<(String, Vec<u8>), String> {
        use tracing::info;
        self.ensure_local_user_id_set()?;

        // Check if session already exists
        if self.sessions.contains_key(contact_id) {
            return Err(format!(
                "Session already exists with contact: {}",
                contact_id
            ));
        }

        info!(
            target: "crypto::client",
            contact_id = %contact_id,
            "Initializing session as responder (device-based)"
        );

        // Извлекаем ephemeral key из первого сообщения
        // Преобразуем через сериализацию, чтобы получить доступ к dh_public_key
        let message_json = serde_json::to_string(first_message)
            .map_err(|e| format!("Failed to serialize message: {}", e))?;
        let ratchet_msg: crate::crypto::messaging::double_ratchet::EncryptedRatchetMessage =
            serde_json::from_str(&message_json)
                .map_err(|e| format!("Failed to deserialize message: {}", e))?;

        let remote_ephemeral = P::kem_public_key_from_bytes(ratchet_msg.dh_public_key.to_vec());

        // Десериализуем bundle для получения данных
        let bundle_json = serde_json::to_string(initiator_bundle)
            .map_err(|e| format!("Failed to serialize bundle: {}", e))?;
        let bundle_data: crate::crypto::handshake::x3dh::X3DHRegistrationBundle =
            serde_json::from_str(&bundle_json)
                .map_err(|e| format!("Failed to deserialize bundle: {}", e))?;

        // ✅ КРИТИЧЕСКАЯ ПРОВЕРКА 1: Верификация подписи signed prekey
        info!(
            target: "crypto::client",
            "Verifying signed prekey signature from initiator"
        );

        let verifying_key = P::signature_public_key_from_bytes(bundle_data.verifying_key.clone());

        // Собираем данные для верификации с prologue (как при создании)
        let prologue = crate::crypto::handshake::signing::build_prologue(bundle_data.suite_id);
        let mut message_to_verify =
            Vec::with_capacity(prologue.len() + bundle_data.signed_prekey_public.len());
        message_to_verify.extend_from_slice(&prologue);
        message_to_verify.extend_from_slice(&bundle_data.signed_prekey_public);

        P::verify(&verifying_key, &message_to_verify, &bundle_data.signature)
            .map_err(|_| "Invalid signed prekey signature from initiator".to_string())?;

        info!(
            target: "crypto::client",
            "Signature verification successful"
        );

        // ✅ КРИТИЧЕСКАЯ ПРОВЕРКА 2: Device ID (для device-based модели)
        // Вычисляем device_id из identity_public и проверяем соответствие contact_id
        let derived_device_id = crate::device_id::derive_device_id(&bundle_data.identity_public);

        // В device-based модели contact_id должен соответствовать device_id
        // Формат может быть: device_id@server или просто device_id
        let expected_device_id = if contact_id.contains('@') {
            contact_id.split('@').next().unwrap_or(contact_id)
        } else {
            contact_id
        };

        if derived_device_id != expected_device_id {
            return Err(format!(
                "Device ID mismatch: expected {}, got {}",
                expected_device_id, derived_device_id
            ));
        }

        info!(
            target: "crypto::client",
            device_id = %derived_device_id,
            "Device ID verification successful"
        );

        // Преобразуем identity key из bundle
        let remote_identity = P::kem_public_key_from_bytes(bundle_data.identity_public);

        // Вызываем рабочую версию с ephemeral key
        self.init_receiving_session_with_ephemeral(
            contact_id,
            &remote_identity,
            &remote_ephemeral,
            first_message,
            0, // OTPK consumed upstream when called via init_receiving_session (test path)
            None,
        )
    }

    /// Инициировать receiving сессию с явным ephemeral key (Bob)
    ///
    /// Версия init_receiving_session где caller сам извлекает ephemeral key.
    ///
    /// # Параметры
    ///
    /// - `contact_id`: Идентификатор контакта (Alice)
    /// - `remote_identity`: Alice's identity public key
    /// - `remote_ephemeral`: Alice's ephemeral public key (из first_message.dh_public_key)
    /// - `first_message`: Первое зашифрованное сообщение
    ///
    /// # Возвращает
    ///
    /// Кортеж: (session_id, расшифрованный plaintext первого сообщения)
    pub fn init_receiving_session_with_ephemeral(
        &mut self,
        contact_id: &str,
        remote_identity: &P::KemPublicKey,
        remote_ephemeral: &P::KemPublicKey,
        first_message: &M::EncryptedMessage,
        one_time_prekey_id: u32,
        pq: Option<&crate::crypto::handshake::PqxdhInput<'_>>,
    ) -> Result<(String, Vec<u8>), String> {
        use tracing::{info, warn};
        self.ensure_local_user_id_set()?;

        // If a session already exists it was created by the INITIATOR path (we sent
        // first).  Remove it so we can establish the canonical RESPONDER session.
        if self.sessions.contains_key(contact_id) {
            warn!(
                target: "crypto::client",
                contact_id = %contact_id,
                "Removing existing session before RESPONDER init"
            );
            self.sessions.remove(contact_id);
        }

        info!(
            target: "crypto::client",
            contact_id = %contact_id,
            has_otpk = (one_time_prekey_id != 0),
            "Initializing session as responder (with ephemeral)"
        );

        // Read the OTPK; burn it only once a handshake has actually been built on it.
        //
        // If the sender specified an OTPK ID but we no longer hold that key
        // (device reset, reinstall, key exhaustion) the 4-DH and 3-DH root keys
        // will diverge — silently falling back would cause every subsequent
        // message to fail AEAD. We return an explicit error so the caller can
        // trigger session healing rather than creating a permanently broken session.
        //
        // This used to consume before the attempt. Until 2026-09-27 the same carrier was tried
        // once per device of the sender's account, and burning up front meant the first wrong
        // candidate destroyed the key the right one needed. The walk is gone — the sender
        // certificate names the key — but a failed attempt must still leave the key: a damaged or
        // mis-filed carrier is not the last one that may use it. See
        // `KeyManager::peek_one_time_prekey`.
        let consumed_otpk = if one_time_prekey_id != 0 {
            let key = self.key_manager.peek_one_time_prekey(one_time_prekey_id);
            if key.is_none() {
                return Err(format!(
                    "OTPK id={} not found — sender used 4-DH but we cannot reproduce it; \
                     session healing required",
                    one_time_prekey_id
                ));
            }
            key
        } else {
            None
        };

        // Cloned rather than borrowed so the immutable borrow of `key_manager` ends here: the
        // success branch below needs it mutably to burn the OTPK.
        let local_identity = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| format!("Failed to get identity key: {:?}", e))?
            .clone();

        // Try current prekey first, then fall back to older prekeys (in case the
        // sender encrypted using a prekey that predates our last rotation).
        let candidate_prekeys = self.key_manager.all_prekey_private_keys();
        if candidate_prekeys.is_empty() {
            return Err("No signed prekeys available".to_string());
        }

        let mut last_err = String::from("No prekeys tried");
        for (idx, prekey) in candidate_prekeys.iter().enumerate() {
            match Session::<P, H, M>::init_as_responder(
                &local_identity,
                prekey,
                remote_identity,
                remote_ephemeral,
                first_message,
                contact_id.to_string(),
                self.local_user_id.clone(),
                consumed_otpk.as_ref(),
                pq,
            ) {
                Ok((mut session, plaintext)) => {
                    let session_id = session.session_id().to_string();
                    if let Some(keys) = session.take_envelope_keys() {
                        self.envelopes.register(contact_id, &session_id, keys);
                    }
                    self.sessions.insert(contact_id.to_string(), session);

                    // Burn it here and nowhere else: the handshake closed, so the key has now
                    // genuinely been used. A replay of this same carrier will report it missing,
                    // which is what one-time means.
                    if one_time_prekey_id != 0 {
                        self.key_manager.consume_one_time_prekey(one_time_prekey_id);
                    }

                    if idx > 0 {
                        info!(
                            target: "crypto::client",
                            contact_id = %contact_id,
                            prekey_index = idx,
                            "Receiving session initialized with old prekey (index {})",
                            idx
                        );
                    }

                    info!(
                        target: "crypto::client",
                        contact_id = %contact_id,
                        session_id = %crate::utils::diagnostics::id_prefix(&session_id),
                        plaintext_len = %plaintext.len(),
                        "Receiving session initialized and first message decrypted"
                    );

                    return Ok((session_id, plaintext));
                }
                Err(e) => {
                    warn!(
                        target: "crypto::client",
                        contact_id = %contact_id,
                        prekey_index = idx,
                        error = %e,
                        "Prekey {} failed, trying next",
                        idx
                    );
                    last_err = e;
                }
            }
        }

        Err(format!(
            "All {} prekey(s) failed. Last error: {}",
            candidate_prekeys.len(),
            last_err
        ))
    }

    /// Зашифровать сообщение для контакта
    ///
    /// # Параметры
    ///
    /// - `contact_id`: Идентификатор получателя
    /// - `plaintext`: Данные для шифрования
    ///
    /// # Возвращает
    ///
    /// Зашифрованное сообщение для отправки
    ///
    /// # Ошибки
    ///
    /// - "No session with contact" - сессия не найдена
    /// - Ошибки шифрования
    pub fn encrypt_message(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
    ) -> Result<M::EncryptedMessage, String> {
        self.session_for_encryption(contact_id, plaintext.len())?
            .encrypt(plaintext)
    }

    fn session_for_encryption(
        &mut self,
        contact_id: &str,
        plaintext_len: usize,
    ) -> Result<&mut Session<P, H, M>, String> {
        self.ensure_local_user_id_set()?;
        let session = self.sessions.get_mut(contact_id).ok_or_else(|| {
            tracing::error!(
                target: "crypto::client",
                contact_id = %contact_id,
                "No session found for contact"
            );
            format!("No session with contact: {}", contact_id)
        })?;

        tracing::debug!(
            target: "crypto::client",
            contact_id = %contact_id,
            plaintext_len,
            "Encrypting message"
        );

        Ok(session)
    }

    /// Расшифровать сообщение от контакта
    ///
    /// # Параметры
    ///
    /// - `contact_id`: Идентификатор отправителя
    /// - `message`: Зашифрованное сообщение
    ///
    /// # Возвращает
    ///
    /// Расшифрованный plaintext
    ///
    /// # Ошибки
    ///
    /// - "No session with contact" - сессия не найдена
    /// - Ошибки расшифровки
    pub fn decrypt_message(
        &mut self,
        contact_id: &str,
        message: &M::EncryptedMessage,
    ) -> Result<Vec<u8>, String> {
        self.ensure_local_user_id_set()?;
        let session = self
            .sessions
            .get_mut(contact_id)
            .ok_or_else(|| format!("No session with contact: {}", contact_id))?;

        session.decrypt(message)
    }

    /// `decrypt_message` with the answer to our KEM identity key, when the message carried one.
    pub fn decrypt_message_with_identity_secret(
        &mut self,
        contact_id: &str,
        message: &M::EncryptedMessage,
        identity_secret: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        self.ensure_local_user_id_set()?;
        let session = self
            .sessions
            .get_mut(contact_id)
            .ok_or_else(|| format!("No session with contact: {}", contact_id))?;

        session.decrypt_with_identity_secret(message, identity_secret)
    }

    /// Проверить наличие сессии с контактом
    pub fn has_session(&self, contact_id: &str) -> bool {
        self.sessions.contains_key(contact_id)
    }

    /// Получить session ID для контакта
    pub fn get_session_id(&self, contact_id: &str) -> Option<String> {
        self.sessions
            .get(contact_id)
            .map(|s| s.session_id().to_string())
    }

    /// File the handshake key on the current session, if one is held.
    pub(crate) fn file_first_flight(
        &mut self,
        contact_id: &str,
        filed: impl FnOnce() -> crate::crypto::sealed_sender::first_flight::FiledFirstFlightKey,
    ) {
        let Some(session) = self.sessions.get(contact_id) else {
            return;
        };
        let filed = filed();
        self.envelopes.set_first_flight(
            session.session_id(),
            filed.ciphertext_hash,
            filed.key,
            filed.handshake_at,
        );
    }

    /// Seal a first flight only on the current session whose handshake it names.
    pub(crate) fn seal_first_flight(
        &self,
        contact_id: &str,
        recipient_identity: &[u8],
        wire_payload: &[u8],
        certificate: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        use crate::crypto::sealed_sender::first_flight;
        if crate::device_id::derive_device_id(recipient_identity) != contact_id {
            return Err(format!(
                "FIRST_FLIGHT_WRONG_KEY: the identity key given does not derive to {}",
                crate::utils::diagnostics::id_prefix(contact_id)
            ));
        }
        let Some(handshake) = first_flight::handshake_of_wire(wire_payload) else {
            return Ok(None);
        };
        let session = self
            .get_session(contact_id)
            .ok_or_else(|| format!("FIRST_FLIGHT_NO_SESSION: {}", contact_id))?;
        let filed = self
            .envelopes
            .first_flight_of_session(session.session_id())
            .ok_or_else(|| {
                "FIRST_FLIGHT_NO_KEY: the session has no first-flight key — answered, or made by \
                 a core older than 0.27"
                    .to_string()
            })?;
        if handshake.ciphertext_hash() != filed.ciphertext_hash {
            return Err(
                "FIRST_FLIGHT_OTHER_HANDSHAKE: the payload was written on another state".into(),
            );
        }
        first_flight::seal(&filed.key, recipient_identity, wire_payload, certificate)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    /// Open a first-flight box with the filed handshake key or its exact Kyber prekey.
    pub(crate) fn open_first_flight(
        &self,
        sealed: &[u8],
    ) -> Result<crate::crypto::sealed_sender::first_flight::OpenedFirstFlight, String> {
        use crate::crypto::sealed_sender::first_flight::{self, FirstFlightKey};
        let handshake = first_flight::handshake_of_box(sealed).map_err(|e| e.to_string())?;
        let key = match self
            .envelopes
            .first_flight_by_handshake(&handshake.ciphertext_hash())
        {
            Some(key) => key.clone(),
            None => {
                let shared = self
                    .key_manager
                    .decapsulate_named_kyber_prekey(
                        handshake.kyber_prekey_id,
                        handshake.kem_ciphertext,
                    )?
                    .ok_or_else(|| {
                        format!(
                            "FIRST_FLIGHT_KEY_UNAVAILABLE: Kyber prekey {} is not held",
                            handshake.kyber_prekey_id
                        )
                    })?;
                FirstFlightKey::from_kem_secret(shared.expose())
            }
        };
        let secret = self
            .key_manager
            .identity_secret_key()
            .map_err(|e| e.to_string())?;
        first_flight::open(&key, secret.as_ref(), sealed).map_err(|e| e.to_string())
    }

    /// Удалить сессию с контактом
    /// The envelope book (`crypto::sealed_sender::book`).
    pub fn envelopes(&self) -> &crate::crypto::sealed_sender::book::EnvelopeBook {
        &self.envelopes
    }

    #[cfg(test)]
    pub(crate) fn envelopes_mut(
        &mut self,
    ) -> &mut crate::crypto::sealed_sender::book::EnvelopeBook {
        &mut self.envelopes
    }

    pub(crate) fn has_session_envelope_pair(&self, session_id: &str) -> bool {
        self.envelopes.has_session(session_id)
    }

    pub(crate) fn snapshot_envelope_book(&self) -> Vec<crate::cfe::CfeEnvelopeEntryV1> {
        self.envelopes.to_cfe()
    }

    /// Replace the book with the saved entries that are still usable at restore time.
    pub(crate) fn restore_envelope_book(
        &mut self,
        entries: &[crate::cfe::CfeEnvelopeEntryV1],
        now_secs: impl FnOnce() -> u64,
    ) {
        let mut book = crate::crypto::sealed_sender::book::EnvelopeBook::from_cfe(entries);
        book.prune(now_secs());
        self.envelopes = book;
    }

    /// Retire the device's envelope pairs not backed by a held ratchet, then prune expired pairs.
    pub(crate) fn retire_unheld_envelopes(&mut self, device: &str, held: &[String], now: u64) {
        self.envelopes.retire_device_except(device, held, now);
        self.envelopes.prune(now);
    }

    /// Remove the current session with `contact_id`. Its envelope pair is retired, not removed:
    /// the peer may still be writing on it, and the pair is how it is named and answered
    /// (`crypto::sealed_sender::book`).
    pub fn remove_session(&mut self, contact_id: &str) -> bool {
        let Some(session) = self.sessions.remove(contact_id) else {
            return false;
        };
        self.envelopes
            .retire_session(session.session_id(), crate::utils::time::now());
        true
    }

    /// Take the session with `contact_id` out of the map without dropping it.
    ///
    /// For a replacement that must not lose the old session if the new one cannot be built:
    /// `put_back_session` returns it unchanged, with no serialisation of its secrets in between.
    pub(crate) fn take_session(&mut self, contact_id: &str) -> Option<Session<P, H, M>> {
        self.sessions.remove(contact_id)
    }

    /// Return a session taken by `take_session`.
    pub(crate) fn put_back_session(&mut self, contact_id: &str, session: Session<P, H, M>) {
        self.sessions.insert(contact_id.to_string(), session);
    }

    ///
    /// Используется для восстановления сессий из persistent storage (Keychain).
    ///
    /// # Параметры
    /// - `contact_id`: ID контакта
    /// - `messaging_session`: Восстановленная messaging session (Double Ratchet)
    ///
    /// # Возвращает
    /// Session ID восстановленной сессии
    pub fn import_session(&mut self, contact_id: &str, messaging_session: M) -> String {
        let session_id = messaging_session.session_id().to_string();

        let session = Session::from_messaging_session(contact_id.to_string(), messaging_session);

        self.sessions.insert(contact_id.to_string(), session);
        session_id
    }

    /// Получить список контактов с активными сессиями
    pub fn active_contacts(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    /// Rotate signed prekey
    ///
    /// Генерирует новый signed prekey и подпись.
    /// Старый prekey остаётся валидным до следующей rotation.
    pub fn rotate_prekey(&mut self) -> Result<(), String> {
        self.key_manager
            .rotate_signed_prekey()
            .map_err(|e| format!("Failed to rotate prekey: {:?}", e))
    }

    /// Return a read-only health report for the session with `contact_id`.
    ///
    /// Returns `None` if no session exists for that contact.
    /// Does not mutate any session state.
    pub fn get_session_health(
        &self,
        contact_id: &str,
    ) -> Option<crate::crypto::messaging::double_ratchet::DrHealthSnapshot> {
        self.sessions.get(contact_id).map(|s| s.health_snapshot())
    }

    /// Получить изменяемую ссылку на KeyManager
    ///
    /// Для advanced использования
    pub fn key_manager_mut(&mut self) -> &mut KeyManager<P> {
        &mut self.key_manager
    }

    /// Установить идентификатор локального пользователя (вызывается после регистрации/логина).
    /// Must be called before `init_session`, `init_receiving_session`, `encrypt_message`,
    /// or `decrypt_message` — those methods return `Err` if `local_user_id` is still empty.
    pub fn set_local_user_id(&mut self, user_id: String) {
        self.local_user_id = user_id;
    }

    /// Guard: returns `Err` with a clear message if `set_local_user_id` was never called.
    /// Called at the top of every crypto operation that binds user identity to AAD.
    fn ensure_local_user_id_set(&self) -> Result<(), String> {
        if self.local_user_id.is_empty() {
            return Err(
                "local_user_id is not set — call set_local_user_id() after login/registration \
                 before invoking init_session, encrypt_message, or decrypt_message"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Получить идентификатор локального пользователя
    pub fn local_user_id(&self) -> &str {
        &self.local_user_id
    }

    /// Получить неизменяемую ссылку на KeyManager
    ///
    /// Для advanced использования
    pub fn key_manager(&self) -> &KeyManager<P> {
        &self.key_manager
    }

    /// Получить изменяемую ссылку на сессию
    ///
    /// Для advanced использования
    pub fn get_session_mut(&mut self, contact_id: &str) -> Option<&mut Session<P, H, M>> {
        self.sessions.get_mut(contact_id)
    }

    /// Получить неизменяемую ссылку на сессию
    ///
    /// Для advanced использования
    pub fn get_session(&self, contact_id: &str) -> Option<&Session<P, H, M>> {
        self.sessions.get(contact_id)
    }

    /// Pop the pending one-time prekey id for a contact (used by first encrypt, message_number==0).
    /// Returns 0 if no pending OTPK (fallback 3-DH mode).
    pub fn take_pending_otpk_id(&mut self, contact_id: &str) -> u32 {
        let id = self.pending_otpk_ids.remove(contact_id).unwrap_or(0);
        tracing::debug!(
            target: "crypto::client",
            contact_id = %contact_id,
            one_time_prekey_id = id,
            pending_count = self.pending_otpk_ids.len(),
            "take_pending_otpk_id"
        );
        id
    }

    pub(crate) fn signed_prekey_count(&self) -> usize {
        self.key_manager.signed_prekey_count()
    }

    pub(crate) fn rotate_signed_prekey_for_upload(
        &mut self,
    ) -> crate::utils::error::Result<(u32, Vec<u8>, Vec<u8>)> {
        self.key_manager.rotate_signed_prekey_for_upload()
    }

    /// Generate new one-time prekeys and return (key_id, public_key_bytes) pairs for upload.
    pub fn generate_one_time_prekeys(&mut self, count: u32) -> Result<Vec<(u32, Vec<u8>)>, String> {
        self.key_manager
            .generate_one_time_prekeys(count)
            .map_err(|e| format!("Failed to generate OTPKs: {:?}", e))
    }

    /// How many one-time prekeys are stored locally (not yet consumed by incoming sessions).
    pub fn one_time_prekey_count(&self) -> usize {
        self.key_manager.one_time_prekey_count()
    }

    /// Export all stored OTPK private/public bytes for Keychain persistence.
    pub fn export_one_time_prekeys(&self) -> Vec<(u32, Vec<u8>, Vec<u8>)> {
        self.key_manager.export_one_time_prekeys()
    }

    pub(crate) fn export_one_time_prekeys_cfe(&self) -> Result<Vec<u8>, crate::cfe::CfeError> {
        self.key_manager.export_one_time_prekeys_cfe()
    }

    /// Import previously persisted OTPKs back into the core after a Keychain restore.
    pub fn import_one_time_prekeys(&mut self, keys: Vec<(u32, Vec<u8>, Vec<u8>)>) {
        self.key_manager.import_one_time_prekeys(keys);
    }

    pub(crate) fn restore_one_time_prekeys(&mut self, snapshot: OtpkImport) {
        snapshot.apply(&mut self.key_manager);
    }

    /// Prune OTPKs below `min_keep_id` after a replace-all upload converged the server set.
    pub fn prune_one_time_prekeys_below(&mut self, min_keep_id: u32) -> usize {
        self.key_manager.prune_one_time_prekeys_below(min_keep_id)
    }

    pub(crate) fn begin_kyber_spk_rotation(
        &mut self,
    ) -> crate::utils::error::Result<KyberPrekeyUpload> {
        self.key_manager.begin_kyber_spk_rotation()
    }

    pub(crate) fn commit_kyber_spk_rotation(&mut self) -> bool {
        self.key_manager.commit_kyber_spk_rotation()
    }

    pub(crate) fn rollback_kyber_spk_rotation(&mut self) {
        self.key_manager.rollback_kyber_spk_rotation();
    }

    pub(crate) fn current_kyber_spk_upload(
        &self,
    ) -> crate::utils::error::Result<Option<KyberPrekeyUpload>> {
        self.key_manager.current_kyber_spk_upload()
    }

    pub(crate) fn generate_kyber_one_time_prekeys(
        &mut self,
        count: u32,
    ) -> crate::utils::error::Result<Vec<KyberPrekeyUpload>> {
        self.key_manager.generate_kyber_one_time_prekeys(count)
    }

    pub(crate) fn kyber_one_time_prekey_count(&self) -> usize {
        self.key_manager.kyber_one_time_prekey_count()
    }

    pub(crate) fn prune_kyber_one_time_prekeys_below(&mut self, min_keep_id: u32) -> usize {
        self.key_manager
            .prune_kyber_one_time_prekeys_below(min_keep_id)
    }

    pub(crate) fn consume_kyber_one_time_prekey(&mut self, key_id: u32) -> bool {
        self.key_manager.consume_kyber_one_time_prekey(key_id)
    }

    pub(crate) fn export_kyber_prekeys_cfe(&self) -> Result<Vec<u8>, crate::cfe::CfeError> {
        self.key_manager.export_kyber_prekeys_cfe()
    }

    pub(crate) fn import_kyber_prekeys_cfe(
        &mut self,
        data: &[u8],
    ) -> Result<(), crate::cfe::CfeError> {
        self.key_manager.import_kyber_prekeys_cfe(data)
    }

    pub(crate) fn decapsulate_responder_kyber_prekey(
        &self,
        key_id: u32,
        ciphertext: &[u8],
    ) -> Result<Option<(Vec<u8>, crate::crypto::SecretBytes)>, String> {
        self.key_manager
            .decapsulate_responder_kyber_prekey(key_id, ciphertext)
    }
}

pub(crate) enum MissingSessionEnvelope {
    Pair,
    FirstFlightKey,
}

/// Convenience type alias для X3DH + Double Ratchet с Classic Suite
pub type ClassicClient<P> = Client<P, X3DHProtocol<P>, DoubleRatchetSession<P>>;

impl ClassicClient<crate::crypto::suites::classic::ClassicSuiteProvider> {
    /// Seal on the current ratchet's pair once the initiator is no longer sending first flights.
    pub(crate) fn seal_session_envelope(
        &self,
        contact_id: &str,
        wire_payload: &[u8],
    ) -> Option<Vec<u8>> {
        let session = self.get_session(contact_id)?;
        if session.messaging_session().is_sending_first_flights() {
            return None;
        }
        self.envelopes
            .seal(
                session.session_id(),
                crate::crypto::sealed_sender::envelope::EnvelopeKind::Ratchet,
                wire_payload,
            )
            .ok()
    }

    /// Forget the first-flight key once the current ratchet no longer needs it.
    pub(crate) fn close_first_flights(&mut self, contact_id: &str) {
        let Some(session) = self.get_session(contact_id) else {
            return;
        };
        if !session.messaging_session().needs_first_flight_key() {
            let session_id = session.session_id().to_string();
            self.envelopes.clear_first_flight(&session_id);
        }
    }

    /// A restored ratchet needs its pair and, if still in first flights, their key.
    pub(crate) fn verify_restored_session_envelope(
        &self,
        ratchet: &DoubleRatchetSession<crate::crypto::suites::classic::ClassicSuiteProvider>,
    ) -> Result<(), MissingSessionEnvelope> {
        let session_id = ratchet.session_id();
        if !self.has_session_envelope_pair(session_id) {
            return Err(MissingSessionEnvelope::Pair);
        }
        if ratchet.needs_first_flight_key()
            && self.envelopes.first_flight_of_session(session_id).is_none()
        {
            return Err(MissingSessionEnvelope::FirstFlightKey);
        }
        Ok(())
    }

    /// Check that the restored state belongs to this client and the named peer.
    pub(crate) fn verify_session_record_identity(
        &self,
        contact_id: &str,
        record: &crate::cfe::CfeSessionStateV1,
    ) -> Result<(), String> {
        verify_record_identity(record, contact_id, &self.local_user_id)
    }

    pub(crate) fn session_suite(&self, contact_id: &str) -> Option<crate::crypto::SuiteID> {
        self.get_session(contact_id)
            .map(|session| session.messaging_session().suite_id())
    }

    /// Encrypt and read the header that the resulting ratchet state still carries.
    pub(crate) fn encrypt_with_prekey_header(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
    ) -> Result<(EncryptedRatchetMessage, Option<PrekeyHeader>), String> {
        self.session_for_encryption(contact_id, plaintext.len())?
            .encrypt_with_prekey_header(plaintext)
    }

    /// Whether the current session still has an unanswered handshake at or past its age limit.
    pub(crate) fn has_stale_unanswered_handshake(&self, contact_id: &str, now_secs: u64) -> bool {
        use crate::limits::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;

        self.get_session(contact_id).is_some_and(|session| {
            session.messaging_session().is_sending_first_flights()
                && self
                    .envelopes
                    .first_flight_of_session(session.session_id())
                    .is_some_and(|filed| {
                        now_secs.saturating_sub(filed.handshake_at)
                            >= MAX_UNANSWERED_HANDSHAKE_AGE_SECS
                    })
        })
    }
}

/// The one mapping between a client's long-term keys and `CfePrivateKeysV1`, both ways.
///
/// It was written out five times — `export_private_keys` on `ClassicCryptoCore` and on the
/// orchestrator, and three restores — and two of the three restores (`create_crypto_core_from_keys`,
/// `create_orchestrator_core_from_keys`) passed an empty list where the record had `old_spks`.
/// The exporters wrote the pre-rotation signed prekeys precisely so that a responder restarted
/// after a rotation can still open a session an initiator started from a cached bundle; those two
/// constructors threw them away. One pair of functions cannot disagree with itself.
impl ClassicClient<crate::crypto::suites::classic::ClassicSuiteProvider> {
    /// The key record `from_private_keys_cfe` restores. Contact sessions are not part of it.
    pub fn to_private_keys_cfe(&self) -> Result<crate::cfe::CfePrivateKeysV1, String> {
        use crate::crypto::suites::classic::ClassicSuiteProvider;
        use serde_bytes::ByteBuf;

        let km = &self.key_manager;
        let identity_secret = km.identity_secret_key().map_err(|e| e.to_string())?;
        let signing_secret = km.signing_secret_key().map_err(|e| e.to_string())?;
        let prekey = km.current_signed_prekey().map_err(|e| e.to_string())?;

        let ik_priv = identity_secret.clone();
        let sk_priv = signing_secret.clone();
        let spk_priv = prekey.key_pair.0.clone();
        let spk_sig: Vec<u8> = prekey.signature.clone();

        let ik_pub = ClassicSuiteProvider::from_private_key_to_public_key(&ik_priv)
            .map_err(|e| e.to_string())?;
        let vk_pub = ClassicSuiteProvider::from_signature_private_to_public(&sk_priv)
            .map_err(|e| e.to_string())?;
        let spk_pub = ClassicSuiteProvider::from_private_key_to_public_key(&spk_priv)
            .map_err(|e| e.to_string())?;

        // Sorted: the key manager keeps them in a HashMap, and one state should write one
        // record, not a different byte string per process.
        let mut old_spks: Vec<crate::cfe::CfeOldSpkV1> = km
            .old_prekeys_iter()
            .map(|store| crate::cfe::CfeOldSpkV1 {
                spk_priv: store.key_pair.0.clone(),
                spk_sig: ByteBuf::from(store.signature.clone()),
                spk_id: store.key_id,
                created_at: store.created_at,
                retired_at: store.retired_at,
            })
            .collect();
        old_spks.sort_by_key(|e| e.spk_id);

        Ok(crate::cfe::CfePrivateKeysV1 {
            suite_id: 1,
            ik_priv,
            sk_priv,
            spk_priv,
            spk_sig: ByteBuf::from(spk_sig),
            spk_id: km.current_signed_prekey_id().unwrap_or(0),
            ik_pub: ByteBuf::from(ik_pub),
            vk_pub: ByteBuf::from(vk_pub),
            spk_pub: ByteBuf::from(spk_pub),
            old_spks,
            hybrid_sig_priv: km.hybrid_signature_private_bytes(),
        })
    }

    /// A client holding exactly the keys `to_private_keys_cfe` recorded: identity, signing,
    /// current and pre-rotation signed prekeys, hybrid signature key, Kyber SPK.
    /// `local_user_id` is not part of the record; the caller sets it.
    pub fn from_private_keys_cfe(keys: crate::cfe::CfePrivateKeysV1) -> Result<Self, String> {
        let mut client = Self::from_keys_with_history_and_hybrid(
            keys.ik_priv.into_vec(),
            keys.sk_priv.into_vec(),
            keys.spk_priv.into_vec(),
            keys.spk_sig.into_vec(),
            keys.spk_id,
            Vec::new(),
            keys.hybrid_sig_priv.map(|b| b.into_vec()),
        )?;
        // Added here rather than through the tuple list so each keeps its `retired_at`.
        for e in keys.old_spks {
            let id = e.spk_id;
            client
                .key_manager_mut()
                .add_old_prekey(
                    e.spk_priv.into_vec(),
                    e.spk_sig.into_vec(),
                    id,
                    e.created_at,
                    e.retired_at,
                )
                .map_err(|err| format!("Failed to restore old prekey {id}: {err:?}"))?;
        }

        Ok(client)
    }

    /// Replace the client with one built from the key record, preserving only its local ID.
    /// A record that cannot initialize a client leaves the existing state untouched.
    #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
    pub(crate) fn replace_from_private_keys_cfe(
        &mut self,
        keys: crate::cfe::CfePrivateKeysV1,
    ) -> Result<(), String> {
        let mut replacement = Self::from_private_keys_cfe(keys)?;
        replacement.local_user_id = std::mem::take(&mut self.local_user_id);
        *self = replacement;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SuiteID;
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;
    use crate::crypto::suites::classic::ClassicSuiteProvider;

    type TestClient = Client<
        ClassicSuiteProvider,
        X3DHProtocol<ClassicSuiteProvider>,
        DoubleRatchetSession<ClassicSuiteProvider>,
    >;

    #[test]
    fn test_client_creation() {
        let client = TestClient::new();
        assert!(client.is_ok());

        let client = client.unwrap();
        assert_eq!(client.active_contacts().len(), 0);
    }

    #[test]
    fn test_client_alice_bob_full_exchange() {
        // Alice and Bob create their clients
        let mut alice = TestClient::new().unwrap();
        let mut bob = TestClient::new().unwrap();
        alice.set_local_user_id("alice".to_string());
        bob.set_local_user_id("bob".to_string());

        // Bob's registration bundle
        let bob_identity_priv = bob.key_manager.identity_secret_key().unwrap();
        let bob_identity_pub =
            ClassicSuiteProvider::from_private_key_to_public_key(bob_identity_priv).unwrap();

        let bob_prekey = bob.key_manager.current_signed_prekey().unwrap();
        let bob_bundle = X3DHPublicKeyBundle {
            identity_public: bob_identity_pub.clone(),
            signed_prekey_public: bob_prekey.key_pair.1.clone(),
            signature: bob_prekey.signature.clone(),
            verifying_key: bob.key_manager.verifying_key().unwrap().to_vec(),
            suite_id: SuiteID::CLASSIC,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        // Alice initiates session with Bob
        let session_id = alice
            .init_session("bob", &bob_bundle, &bob_identity_pub, 0)
            .unwrap();
        assert!(!session_id.is_empty());
        assert!(alice.has_session("bob"));
        assert_eq!(alice.active_contacts().len(), 1);

        // Alice sends first message
        let plaintext1 = b"Hello Bob!";
        let encrypted1 = alice.encrypt_message("bob", plaintext1).unwrap();

        // Bob extracts Alice's ephemeral key and initializes receiving session
        let alice_ephemeral_pub =
            ClassicSuiteProvider::kem_public_key_from_bytes(encrypted1.dh_public_key.to_vec());
        let alice_identity_priv = alice.key_manager.identity_secret_key().unwrap();
        let alice_identity_pub =
            ClassicSuiteProvider::from_private_key_to_public_key(alice_identity_priv).unwrap();

        // NB: init_receiving_session_with_ephemeral теперь возвращает (session_id, plaintext)
        // Первое сообщение уже расшифровано!
        let (_session_id, decrypted1) = bob
            .init_receiving_session_with_ephemeral(
                "alice",
                &alice_identity_pub,
                &alice_ephemeral_pub,
                &encrypted1,
                0,
                None,
            )
            .unwrap();

        assert!(bob.has_session("alice"));

        // Verify first message was decrypted correctly
        assert_eq!(decrypted1, plaintext1);

        // Bob replies
        let plaintext2 = b"Hi Alice!";
        let encrypted2 = bob.encrypt_message("alice", plaintext2).unwrap();

        // Alice decrypts Bob's reply
        let decrypted2 = alice.decrypt_message("bob", &encrypted2).unwrap();
        assert_eq!(decrypted2, plaintext2);

        // Verify both have sessions
        assert_eq!(alice.active_contacts(), vec!["bob"]);
        assert_eq!(bob.active_contacts(), vec!["alice"]);
    }

    /// A failed responder init must not destroy the one-time prekey.
    ///
    /// The field failure this pins (2026-09-06, three devices on two accounts): an account is a
    /// set of devices, and until 2026-09-27 the same carrier went to one attempt per candidate
    /// device. The old code burned the OTPK before the first attempt, so the wrong
    /// candidate consumed the key the right one needed and the message was unreadable from then
    /// on — the sender's device decided whether it arrived.
    ///
    /// The third attempt is not decoration: it pins that success still burns. A fix that simply
    /// stopped consuming would pass the first two assertions and make the prekey reusable.
    #[test]
    fn a_failed_responder_init_leaves_the_one_time_prekey_for_the_next_attempt() {
        let mut alice = TestClient::new().unwrap();
        let mut bob = TestClient::new().unwrap();
        let mut mallory = TestClient::new().unwrap();
        alice.set_local_user_id("alice".to_string());
        bob.set_local_user_id("bob".to_string());
        mallory.set_local_user_id("mallory".to_string());

        let bob_identity_pub = ClassicSuiteProvider::from_private_key_to_public_key(
            bob.key_manager.identity_secret_key().unwrap(),
        )
        .unwrap();
        let otpks = bob.key_manager.generate_one_time_prekeys(1).unwrap();
        let (otpk_id, otpk_public) = otpks[0].clone();
        let bob_prekey = bob.key_manager.current_signed_prekey().unwrap();

        let bob_bundle = X3DHPublicKeyBundle {
            identity_public: bob_identity_pub.clone(),
            signed_prekey_public: bob_prekey.key_pair.1.clone(),
            signature: bob_prekey.signature.clone(),
            verifying_key: bob.key_manager.verifying_key().unwrap().to_vec(),
            suite_id: SuiteID::CLASSIC,
            one_time_prekey_public: Some(ClassicSuiteProvider::kem_public_key_from_bytes(
                otpk_public,
            )),
            one_time_prekey_id: Some(otpk_id),
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session("bob", &bob_bundle, &bob_identity_pub, otpk_id)
            .unwrap();
        let first = alice.encrypt_message("bob", b"Hello Bob!").unwrap();
        assert_eq!(
            bob.key_manager.one_time_prekey_count(),
            1,
            "setup: Bob holds the prekey the carrier was built against"
        );

        let alice_ephemeral_pub =
            ClassicSuiteProvider::kem_public_key_from_bytes(first.dh_public_key.to_vec());
        let alice_identity_pub = ClassicSuiteProvider::from_private_key_to_public_key(
            alice.key_manager.identity_secret_key().unwrap(),
        )
        .unwrap();
        // Stands in for the peer's *other* device: a real identity key that is not the one this
        // carrier was built against, which is exactly what the first candidate usually is.
        let wrong_identity_pub = ClassicSuiteProvider::from_private_key_to_public_key(
            mallory.key_manager.identity_secret_key().unwrap(),
        )
        .unwrap();

        let wrong = bob.init_receiving_session_with_ephemeral(
            "alice",
            &wrong_identity_pub,
            &alice_ephemeral_pub,
            &first,
            otpk_id,
            None,
        );
        assert!(wrong.is_err(), "the wrong device must not open the carrier");
        assert_eq!(
            bob.key_manager.one_time_prekey_count(),
            1,
            "a failed attempt is not a use — the OTPK must survive it"
        );

        let (_session_id, decrypted) = bob
            .init_receiving_session_with_ephemeral(
                "alice",
                &alice_identity_pub,
                &alice_ephemeral_pub,
                &first,
                otpk_id,
                None,
            )
            .expect("the right device must still be able to open the carrier");
        assert_eq!(decrypted, b"Hello Bob!");
        assert_eq!(
            bob.key_manager.one_time_prekey_count(),
            0,
            "success burns it"
        );

        let replay = bob.init_receiving_session_with_ephemeral(
            "alice",
            &alice_identity_pub,
            &alice_ephemeral_pub,
            &first,
            otpk_id,
            None,
        );
        assert!(
            replay.is_err(),
            "one-time means the same carrier cannot open a second session"
        );
    }

    /// The PQ-ratchet suite is mandatory: every session is the PQ-ratchet suite end-to-end (initiator
    /// tags it on the wire, the responder adopts it from the first message and interops).
    /// There is no capability flag to read.
    #[test]
    fn test_client_negotiates_pq_ratchet_from_bundle_capability() {
        let mut alice = TestClient::new().unwrap();
        let mut bob = TestClient::new().unwrap();
        alice.set_local_user_id("aaaaaaaa-0000-4000-8000-0000000000e1".to_string());
        bob.set_local_user_id("bbbbbbbb-0000-4000-8000-0000000000e2".to_string());

        let bob_identity_priv = bob.key_manager.identity_secret_key().unwrap();
        let bob_identity_pub =
            ClassicSuiteProvider::from_private_key_to_public_key(bob_identity_priv).unwrap();
        let bob_prekey = bob.key_manager.current_signed_prekey().unwrap();
        let bob_bundle = X3DHPublicKeyBundle {
            identity_public: bob_identity_pub.clone(),
            signed_prekey_public: bob_prekey.key_pair.1.clone(),
            signature: bob_prekey.signature.clone(),
            verifying_key: bob.key_manager.verifying_key().unwrap().to_vec(),
            suite_id: SuiteID::CLASSIC,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session(
                "bbbbbbbb-0000-4000-8000-0000000000e2",
                &bob_bundle,
                &bob_identity_pub,
                0,
            )
            .unwrap();

        let encrypted1 = alice
            .encrypt_message("bbbbbbbb-0000-4000-8000-0000000000e2", b"pq hello")
            .unwrap();
        assert_eq!(
            encrypted1.suite_id,
            SuiteID::PQ_RATCHET.as_u16(),
            "capable bundle must negotiate the PQ-ratchet suite"
        );
        assert_eq!(encrypted1.pq_message_epoch, 0, "no PQ epoch at bootstrap");

        let alice_ephemeral_pub =
            ClassicSuiteProvider::kem_public_key_from_bytes(encrypted1.dh_public_key.to_vec());
        let alice_identity_priv = alice.key_manager.identity_secret_key().unwrap();
        let alice_identity_pub =
            ClassicSuiteProvider::from_private_key_to_public_key(alice_identity_priv).unwrap();
        let (_sid, decrypted1) = bob
            .init_receiving_session_with_ephemeral(
                "aaaaaaaa-0000-4000-8000-0000000000e1",
                &alice_identity_pub,
                &alice_ephemeral_pub,
                &encrypted1,
                0,
                None,
            )
            .unwrap();
        assert_eq!(decrypted1, b"pq hello");

        // Round trip on the negotiated suite.
        let reply = bob
            .encrypt_message("aaaaaaaa-0000-4000-8000-0000000000e1", b"pq hi back")
            .unwrap();
        assert_eq!(reply.suite_id, SuiteID::PQ_RATCHET.as_u16());
        assert_eq!(
            alice
                .decrypt_message("bbbbbbbb-0000-4000-8000-0000000000e2", &reply)
                .unwrap(),
            b"pq hi back"
        );
    }

    #[test]
    fn test_client_remove_session() {
        let mut alice = TestClient::new().unwrap();
        let bob = TestClient::new().unwrap();
        alice.set_local_user_id("alice".to_string());

        let bob_identity_priv = bob.key_manager.identity_secret_key().unwrap();
        let bob_identity_pub =
            ClassicSuiteProvider::from_private_key_to_public_key(bob_identity_priv).unwrap();

        let bob_prekey = bob.key_manager.current_signed_prekey().unwrap();
        let bob_bundle = X3DHPublicKeyBundle {
            identity_public: bob_identity_pub.clone(),
            signed_prekey_public: bob_prekey.key_pair.1.clone(),
            signature: bob_prekey.signature.clone(),
            verifying_key: bob.key_manager.verifying_key().unwrap().to_vec(),
            suite_id: SuiteID::CLASSIC,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session("bob", &bob_bundle, &bob_identity_pub, 0)
            .unwrap();
        assert!(alice.has_session("bob"));

        // Remove session
        assert!(alice.remove_session("bob"));
        assert!(!alice.has_session("bob"));
        assert_eq!(alice.active_contacts().len(), 0);
    }

    #[test]
    fn test_get_registration_bundle_uses_existing_keys() {
        use crate::crypto::SuiteID;

        // Создаем клиента с новыми ключами
        let client = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();

        // Получаем bundle через key_manager напрямую
        let direct_bundle = client
            .key_manager
            .export_device_registration_bundle()
            .unwrap();

        // Получаем registration bundle через метод Client
        let client_bundle = client.get_registration_bundle().unwrap();

        // Проверяем, что bundles идентичны
        assert_eq!(
            client_bundle.identity_public, direct_bundle.identity_public,
            "Identity public key should match"
        );
        assert_eq!(
            client_bundle.verifying_key, direct_bundle.verifying_key,
            "Verifying key should match"
        );
        assert_eq!(
            client_bundle.signed_prekey_public, direct_bundle.signed_prekey_public,
            "Signed prekey public should match"
        );
        assert_eq!(
            client_bundle.signature, direct_bundle.signature,
            "Signature should match"
        );
        assert_eq!(
            client_bundle.suite_id,
            SuiteID::CLASSIC,
            "Suite ID should be CLASSIC"
        );
    }

    #[test]
    fn test_get_registration_bundle_only_public_data() {
        let client = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();

        // Получаем registration bundle
        let bundle = client.get_registration_bundle().unwrap();

        // Проверяем, что все поля являются публичными данными (Vec<u8>)
        // Приватные ключи не должны быть в bundle
        assert!(
            !bundle.identity_public.is_empty(),
            "Identity public key should not be empty"
        );
        assert!(
            !bundle.signed_prekey_public.is_empty(),
            "Signed prekey public should not be empty"
        );
        assert!(
            !bundle.signature.is_empty(),
            "Signature should not be empty"
        );
        assert!(
            !bundle.verifying_key.is_empty(),
            "Verifying key should not be empty"
        );

        // Проверяем правильность размеров для Classic suite
        assert_eq!(
            bundle.identity_public.len(),
            32,
            "Identity public key should be 32 bytes"
        );
        assert_eq!(
            bundle.signed_prekey_public.len(),
            32,
            "Signed prekey public should be 32 bytes"
        );
        assert_eq!(bundle.signature.len(), 64, "Signature should be 64 bytes");
        assert_eq!(
            bundle.verifying_key.len(),
            32,
            "Verifying key should be 32 bytes"
        );
    }

    #[test]
    fn test_init_receiving_session_with_valid_bundle() {
        use crate::device_id::derive_device_id;

        // Alice и Bob создают клиентов
        let mut alice = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        alice.set_local_user_id("alice-device".to_string());

        let mut bob = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        bob.set_local_user_id("bob-device".to_string());

        // Alice получает bundle Bob-а для инициации сессии
        let bob_bundle = bob.get_registration_bundle().unwrap();
        let bob_identity = bob.key_manager.identity_public_key().unwrap().clone();
        let bob_device_id = derive_device_id(bob_bundle.identity_public.as_ref());

        // Set actual device IDs as local_user_ids so AAD matches during encrypt/decrypt
        let alice_bundle_pre = alice.get_registration_bundle().unwrap();
        let alice_device_id_pre = derive_device_id(alice_bundle_pre.identity_public.as_ref());
        alice.set_local_user_id(alice_device_id_pre);
        bob.set_local_user_id(bob_device_id.clone());

        // Alice инициирует сессию с Bob
        let bob_bundle_for_init = crate::crypto::handshake::x3dh::X3DHPublicKeyBundle {
            identity_public: bob_bundle.identity_public.clone(),
            signed_prekey_public: bob_bundle.signed_prekey_public.clone(),
            signature: bob_bundle.signature.clone(),
            verifying_key: bob_bundle.verifying_key.clone(),
            suite_id: bob_bundle.suite_id,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session(&bob_device_id, &bob_bundle_for_init, &bob_identity, 0)
            .unwrap();

        // Alice отправляет первое сообщение
        let plaintext = b"Hello Bob from Alice!";
        let first_message = alice.encrypt_message(&bob_device_id, plaintext).unwrap();

        // Alice получает bundle для верификации
        let alice_bundle = alice.get_registration_bundle().unwrap();
        let alice_device_id = derive_device_id(alice_bundle.identity_public.as_ref());

        // ✅ Bob инициализирует receiving session с верификацией подписи
        let (session_id, decrypted) = bob
            .init_receiving_session(&alice_device_id, &alice_bundle, &first_message)
            .unwrap();

        // Проверяем результаты
        assert!(bob.has_session(&alice_device_id));
        assert_eq!(decrypted, plaintext);
        assert!(!session_id.is_empty());
    }

    #[test]
    fn test_init_receiving_session_rejects_invalid_signature() {
        use crate::device_id::derive_device_id;

        let mut alice = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        alice.set_local_user_id("alice".to_string());

        let mut bob = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        bob.set_local_user_id("bob".to_string());

        let bob_bundle = bob.get_registration_bundle().unwrap();
        let bob_identity = bob.key_manager.identity_public_key().unwrap().clone();
        let bob_device_id = derive_device_id(bob_bundle.identity_public.as_ref());

        let bob_bundle_for_init = crate::crypto::handshake::x3dh::X3DHPublicKeyBundle {
            identity_public: bob_bundle.identity_public.clone(),
            signed_prekey_public: bob_bundle.signed_prekey_public.clone(),
            signature: bob_bundle.signature.clone(),
            verifying_key: bob_bundle.verifying_key.clone(),
            suite_id: bob_bundle.suite_id,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session(&bob_device_id, &bob_bundle_for_init, &bob_identity, 0)
            .unwrap();

        let plaintext = b"Hello Bob!";
        let first_message = alice.encrypt_message(&bob_device_id, plaintext).unwrap();

        // Создаем bundle с невалидной подписью
        let mut alice_bundle = alice.get_registration_bundle().unwrap();
        alice_bundle.signature[0] ^= 0xFF; // Портим подпись

        let alice_device_id = derive_device_id(alice_bundle.identity_public.as_ref());

        // ❌ Bob должен отклонить bundle с невалидной подписью
        let result = bob.init_receiving_session(&alice_device_id, &alice_bundle, &first_message);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("Invalid signed prekey signature")
        );
    }

    #[test]
    fn test_init_receiving_session_rejects_wrong_device_id() {
        use crate::device_id::derive_device_id;

        let mut alice = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        alice.set_local_user_id("alice".to_string());

        let mut bob = Client::<
            ClassicSuiteProvider,
            X3DHProtocol<ClassicSuiteProvider>,
            DoubleRatchetSession<ClassicSuiteProvider>,
        >::new()
        .unwrap();
        bob.set_local_user_id("bob".to_string());

        let bob_bundle = bob.get_registration_bundle().unwrap();
        let bob_identity = bob.key_manager.identity_public_key().unwrap().clone();
        let bob_device_id = derive_device_id(bob_bundle.identity_public.as_ref());

        let bob_bundle_for_init = crate::crypto::handshake::x3dh::X3DHPublicKeyBundle {
            identity_public: bob_bundle.identity_public.clone(),
            signed_prekey_public: bob_bundle.signed_prekey_public.clone(),
            signature: bob_bundle.signature.clone(),
            verifying_key: bob_bundle.verifying_key.clone(),
            suite_id: bob_bundle.suite_id,
            one_time_prekey_public: None,
            one_time_prekey_id: None,
            spk_uploaded_at: 0,
            spk_rotation_epoch: 0,
            kyber_spk_uploaded_at: 0,
            kyber_spk_rotation_epoch: 0,
        };

        alice
            .init_session(&bob_device_id, &bob_bundle_for_init, &bob_identity, 0)
            .unwrap();

        let plaintext = b"Hello Bob!";
        let first_message = alice.encrypt_message(&bob_device_id, plaintext).unwrap();

        let alice_bundle = alice.get_registration_bundle().unwrap();

        // ❌ Bob использует неправильный device_id
        let wrong_device_id = "wrong_device_id_12345678";

        let result = bob.init_receiving_session(wrong_device_id, &alice_bundle, &first_message);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Device ID mismatch"));
    }

    /// The private-key record restores what it recorded — the pre-rotation signed prekeys
    /// included. Two of the three restores built on it used to pass an empty history.
    #[test]
    fn test_private_keys_cfe_roundtrip_keeps_old_spks() {
        let mut client = TestClient::new().unwrap();
        client.rotate_prekey().unwrap();
        client.rotate_prekey().unwrap();

        let record = client.to_private_keys_cfe().unwrap();
        let old_ids: Vec<u32> = record.old_spks.iter().map(|e| e.spk_id).collect();
        assert!(
            !old_ids.is_empty(),
            "the premise: a rotation leaves history"
        );
        assert!(
            record.old_spks.iter().all(|e| e.retired_at.is_some()),
            "a rotated-out SPK records when it retired: retention counts from there"
        );

        let restored = TestClient::from_private_keys_cfe(record.clone()).unwrap();
        let again = restored.to_private_keys_cfe().unwrap();
        assert_eq!(again, record, "restore → export is the identity");
    }
}
