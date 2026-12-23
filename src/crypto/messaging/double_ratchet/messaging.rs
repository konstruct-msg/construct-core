use super::ad::{AdHeader, associated_data};
use super::*;
use crate::crypto::SuiteID;
use crate::crypto::handshake::InitiatorState;
use crate::crypto::provider::CryptoProvider;
use crate::limits;
use crate::utils::diagnostics::id_prefix;
use std::collections::HashMap;
use zeroize::Zeroize;

impl<P: CryptoProvider> DoubleRatchetSession<P> {
    /// Создать сессию как инициатор (Alice)
    ///
    /// Alice вызывает это после X3DH handshake.
    ///
    /// # Критически важно
    ///
    /// `initiator_state.ephemeral_private` - это тот же ключ, который использовался в X3DH!
    /// Он становится первым DH ratchet key.
    ///
    /// Это обеспечивает, что Bob сможет:
    /// 1. Извлечь ephemeral_public из первого сообщения
    /// 2. Выполнить X3DH с этим ключом
    /// 3. Получить тот же root_key
    pub fn new_initiator_session(
        root_key: &[u8],
        initiator_state: InitiatorState<P>,
        remote_identity: &P::KemPublicKey,
        contact_id: String,
        local_user_id: String,
        suite_id: SuiteID,
        now: u64,
    ) -> Result<Self, String> {
        use tracing::debug;

        debug!(
            target: "crypto::double_ratchet",
            contact_id = %contact_id,
            "Creating initiator session (Alice)"
        );

        // Derive shared session_id from the raw X3DH root key BEFORE the DR HKDF step.
        let shared_session_id =
            derive_shared_session_id::<P>(root_key, &local_user_id, &contact_id)
                .map_err(|e| format!("INITIATOR: session_id derivation failed: {}", e))?;

        tracing::debug!(
            target: "crypto::double_ratchet",
            contact_id = %id_prefix(&contact_id),
            root_key_fp = %crate::crypto::log_fingerprint::secret_fingerprint("root_key", root_key),
            session_id = %id_prefix(&shared_session_id),
            "INITIATOR session_id derived"
        );

        // Convert root_key bytes to P::AeadKey
        // ✅ SECURITY: Use dedicated salt for Double Ratchet (different from X3DH)
        let salt = [0xFE_u8; 32];
        let root_key_vec = P::hkdf_derive_key(&salt, root_key, b"InitialRootKey", 32)
            .map_err(|e| format!("Failed to derive root key: {}", e))?;
        let root_key_val = Self::bytes_to_aead_key(&root_key_vec)?;

        // ✅ Use X3DH ephemeral key as first DH ratchet key
        // NOT generating new one!
        let dh_private = initiator_state.ephemeral_private;
        let dh_public = P::from_private_key_to_public_key(&dh_private)
            .map_err(|e| format!("Failed to derive public key: {}", e))?;

        debug!(
            target: "crypto::double_ratchet",
            "Using X3DH ephemeral key as initial DH ratchet key"
        );

        // Perform DH(alice_ephemeral_priv, bob_identity_pub) → sending_chain
        let dh_output_secret = P::kem_decapsulate(&dh_private, remote_identity.as_ref())
            .map_err(|e| format!("Failed to perform DH: {}", e))?;

        let (root_key, chain_key) = P::kdf_rk(&root_key_val, &dh_output_secret)
            .map_err(|e| format!("KDF_RK failed: {}", e))?;

        Ok(Self {
            suite_id,
            root_key,
            sending_chain_key: chain_key,
            sending_chain_length: 0,
            receiving_chain_key: P::AeadKey::default(),
            receiving_chain_length: 0,
            dh_ratchet_private: Some(dh_private),
            dh_ratchet_public: dh_public,
            remote_dh_public: Some(remote_identity.clone()),
            previous_sending_length: 0,
            skipped_message_keys: HashMap::new(),
            skipped_key_timestamps: HashMap::new(),
            left_receiving_chains: Vec::new(),
            prekey_header: None,
            pq_handshake: PqHandshake::None,
            pq_turns_since_mix: 0,
            // Single-initiator discipline: only the DR initiator starts PQ exchanges.
            is_pq_initiator: suite_id.is_pq_ratchet(),
            current_pq_epoch: 0,
            pq_chains: Vec::new(),
            pq_skipped_keys: HashMap::new(),
            pq_skipped_key_timestamps: HashMap::new(),
            pending_pq_exchange: None,
            pending_pq_ciphertext: None,
            pq_pending_since: 0,
            pq_epoch_since: now,
            session_id: shared_session_id,
            contact_id,
            local_user_id,
            last_ratchet_at: now,
            peer_ad_version: AD_VERSION_LEGACY,
            pq_authentication: PqAuthentication::Classic,
            pq_applied: Some(false),
            identity_proof: IdentityProof::None,
        })
    }

    /// Создать сессию как получатель (Bob)
    ///
    /// Bob вызывает это при получении первого сообщения от Alice.
    ///
    /// # Процесс
    ///
    /// 1. Извлекает Alice's ephemeral_public из first_message.dh_public_key
    /// 2. Выполняет DH(bob_identity_priv, alice_ephemeral_pub) → receiving_chain
    /// 3. Генерирует новую DH пару для отправки
    /// 4. Выполняет второй DH ratchet для sending_chain
    /// 5. **Расшифровывает первое сообщение**
    pub fn new_responder_session(
        root_key: &[u8],
        local_identity: &P::KemPrivateKey,
        first_message: &EncryptedRatchetMessage,
        contact_id: String,
        local_user_id: String,
        now: u64,
    ) -> Result<(Self, Vec<u8>), String> {
        use tracing::debug;

        debug!(
            target: "crypto::double_ratchet",
            contact_id = %contact_id,
            "Creating responder session (Bob)"
        );

        // Extract Alice's ephemeral public key from first message
        let remote_dh_public_bytes = &first_message.dh_public_key;
        let remote_dh_public = Self::bytes_to_kem_public_key(remote_dh_public_bytes)?;

        debug!(
            target: "crypto::double_ratchet",
            "Extracted Alice's ephemeral key from first message"
        );

        // Derive shared session_id from the raw X3DH root key BEFORE the DR HKDF step,
        // so both INITIATOR and RESPONDER compute the same value without a round-trip.
        let shared_session_id =
            derive_shared_session_id::<P>(root_key, &local_user_id, &contact_id)
                .map_err(|e| format!("RESPONDER: session_id derivation failed: {}", e))?;

        tracing::debug!(
            target: "crypto::double_ratchet",
            root_key_fp = %crate::crypto::log_fingerprint::secret_fingerprint("root_key", root_key),
            session_id = %id_prefix(&shared_session_id),
            "RESPONDER session_id derived"
        );

        // Convert root_key bytes to P::AeadKey
        // ✅ SECURITY: Use dedicated salt for Double Ratchet (different from X3DH)
        let salt = [0xFE_u8; 32];
        let root_key_vec = P::hkdf_derive_key(&salt, root_key, b"InitialRootKey", 32)
            .map_err(|e| format!("Failed to derive root key: {}", e))?;
        let mut root_key_val = Self::bytes_to_aead_key(&root_key_vec)?;

        // Perform DH(bob_identity_priv, alice_ephemeral_pub) → receiving_chain
        let dh_output = P::kem_decapsulate(local_identity, remote_dh_public.as_ref())
            .map_err(|e| format!("Failed to perform DH: {}", e))?;
        let (new_root_key, receiving_chain) =
            P::kdf_rk(&root_key_val, &dh_output).map_err(|e| format!("KDF_RK failed: {}", e))?;
        root_key_val = new_root_key;

        // Generate new DH pair for sending
        let (dh_private, dh_public) =
            P::generate_kem_keys().map_err(|e| format!("Failed to generate DH keys: {}", e))?;

        debug!(
            target: "crypto::double_ratchet",
            "Generated new DH pair for sending"
        );

        // Perform second ratchet for sending chain
        let dh_output2 = P::kem_decapsulate(&dh_private, remote_dh_public.as_ref())
            .map_err(|e| format!("Failed to perform DH: {}", e))?;
        let (final_root_key, sending_chain) =
            P::kdf_rk(&root_key_val, &dh_output2).map_err(|e| format!("KDF_RK failed: {}", e))?;

        // Валидация suite_id из первого сообщения
        let suite_id = SuiteID::new(first_message.suite_id)
            .map_err(|e| format!("Invalid suite_id in first message: {}", e))?;

        let mut session = Self {
            suite_id,
            root_key: final_root_key,
            sending_chain_key: sending_chain,
            sending_chain_length: 0,
            receiving_chain_key: receiving_chain,
            receiving_chain_length: 0,
            dh_ratchet_private: Some(dh_private),
            dh_ratchet_public: dh_public,
            remote_dh_public: Some(remote_dh_public),
            previous_sending_length: 0,
            skipped_message_keys: HashMap::new(),
            skipped_key_timestamps: HashMap::new(),
            left_receiving_chains: Vec::new(),
            prekey_header: None,
            pq_handshake: PqHandshake::None,
            pq_turns_since_mix: 0,
            is_pq_initiator: false,
            current_pq_epoch: 0,
            pq_chains: Vec::new(),
            pq_skipped_keys: HashMap::new(),
            pq_skipped_key_timestamps: HashMap::new(),
            pending_pq_exchange: None,
            pending_pq_ciphertext: None,
            pq_pending_since: 0,
            pq_epoch_since: now,
            session_id: shared_session_id,
            contact_id: contact_id.clone(),
            local_user_id,
            last_ratchet_at: now,
            peer_ad_version: AD_VERSION_LEGACY,
            pq_authentication: PqAuthentication::Classic,
            pq_applied: Some(false),
            identity_proof: IdentityProof::None,
        };

        // КРИТИЧЕСКИ ВАЖНО: Расшифровываем первое сообщение!
        // Bob должен прочитать первое сообщение чтобы получить plaintext.
        debug!(
            target: "crypto::double_ratchet",
            "Decrypting first message from Alice"
        );

        let plaintext = session.decrypt(first_message, now)?;

        debug!(
            target: "crypto::double_ratchet",
            plaintext_len = %plaintext.len(),
            "First message decrypted successfully"
        );

        Ok((session, plaintext))
    }

    /// Зашифровать сообщение
    ///
    /// # Процесс
    ///
    /// 1. Derive message key: (chain_key', msg_key) = KDF_CK(chain_key)
    /// 2. Increment sending_chain_length
    /// 3. Encrypt: ciphertext = AEAD(msg_key, nonce, plaintext)
    /// 4. Return EncryptedMessage with current DH public key
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        now: u64,
    ) -> Result<EncryptedRatchetMessage, String> {
        use tracing::trace;

        trace!(
            target: "crypto::double_ratchet",
            plaintext_len = %plaintext.len(),
            chain_length = %self.sending_chain_length,
            "Encrypting message"
        );

        // Apply padding to hide message length (traffic analysis protection)
        use crate::traffic_protection::padding::pad_message_default;
        let padded_plaintext = pad_message_default(plaintext).map_err(|e| {
            tracing::error!(
                target: "crypto::double_ratchet",
                error = %e,
                plaintext_len = plaintext.len(),
                "Padding failed"
            );
            format!("Padding failed: {}", e)
        })?;

        // PQ-ratchet suite: hybridize the DR message key with the next key of the current
        // epoch's send chain, and name both (epoch, index) so the receiver takes the same key
        // (see pq_send_key, mix_pq_message_key).
        // PQR-1 first: an epoch past its age gets a proposal on this very message.
        self.maybe_start_pq_exchange_by_age(now)?;
        let (pq_message_epoch, pq_key_index, mut pq_key) = self.pq_send_key()?;

        let (message_key, next_chain_key) = P::kdf_ck(&self.sending_chain_key).map_err(|e| {
            tracing::error!(
                target: "crypto::double_ratchet",
                error = %e,
                "KDF (CK) failed"
            );
            format!("KDF (CK) failed: {}", e)
        })?;
        let mixed = Self::mix_pq_message_key(&message_key, pq_key.as_deref());
        if let Some(k) = pq_key.as_mut() {
            k.zeroize();
        }
        let message_key = mixed?;
        let next_number = self
            .sending_chain_length
            .checked_add(1)
            .ok_or("sending_chain_length overflow: session has exceeded u32::MAX messages")?;

        // The chain key and the counter move together, and only once nothing before the AEAD can
        // fail any more. Until 2026-10-20 the key moved before the PQ steps and the counter after
        // them, so a failure between left the next message numbered N with the key for N+1 — the
        // peer derives key N and nothing on the chain reads again until the next DH turn
        // (TODO 191). A failure after this point leaves a gap in both, which the peer skips like
        // any lost message.
        self.sending_chain_key = next_chain_key;
        let message_number = self.sending_chain_length;
        self.sending_chain_length = next_number;

        let nonce = P::generate_nonce(limits::CHACHA_NONCE_LENGTH)
            .map_err(|e| format!("Nonce generation failed: {}", e))?;

        // Convert dh_ratchet_public to [u8; 32] first
        let dh_public_key_vec = self.dh_ratchet_public.as_ref().to_vec();
        let dh_public_key: [u8; 32] = dh_public_key_vec
            .try_into()
            .map_err(|_| "Invalid public key length")?;

        // Associated data (`internals::associated_data` has the layout; `AD_VERSION_LEGACY` the
        // history). The session_id is derived from the shared X3DH root key so both sides compute
        // the same value. The header is fixed here, before the AEAD, so the AD and the message
        // carry the same fields.
        let session_id_bytes: Vec<u8> = hex::decode(&self.session_id).map_err(|_| {
            format!(
                "AEAD encrypt: session_id '{}' is not valid hex — session may be corrupt; \
                 re-initialise the session",
                self.session_id
            )
        })?;
        let ad_version = self.ad_send_version();
        let pq_ratchet_field = self.take_outgoing_pq_field();
        let identity_proof_ciphertext = match &self.identity_proof {
            IdentityProof::Answered { ciphertext } => Some(ciphertext.clone()),
            _ => None,
        };
        let associated_data = associated_data(
            ad_version,
            &self.local_user_id,
            &self.contact_id,
            &session_id_bytes,
            self.suite_id.is_pq_ratchet(),
            &AdHeader {
                dh_public_key: &dh_public_key,
                message_number,
                pq_message_epoch,
                pq_key_index,
                previous_chain_length: self.previous_sending_length,
                suite_id: self.suite_id.as_u16(),
                pq_ratchet_field: pq_ratchet_field.as_ref(),
                identity_proof_ciphertext: identity_proof_ciphertext.as_deref(),
            },
        );

        // Prefixes, at debug, as `try_aead_decrypt` logs: the session id is an AD component and
        // the one secret standing between a forged first message and the initiator's empty
        // receiving chain. Until 2026-10-20 all three identifiers were written whole, at info,
        // on every message (TODO 198).
        tracing::debug!(
            target: "crypto::double_ratchet",
            local_user_id = %id_prefix(&self.local_user_id),
            contact_id = %id_prefix(&self.contact_id),
            session_id = %id_prefix(&self.session_id),
            msg_num = %message_number,
            dh_pub_prefix = %crate::crypto::log_fingerprint::public_prefix(&dh_public_key),
            ad_len = %associated_data.len(),
            "ENCRYPT AD built"
        );

        let ciphertext = P::aead_encrypt(
            &message_key,
            &nonce,
            &padded_plaintext,
            Some(&associated_data),
        )
        .map_err(|e| {
            tracing::error!(
                target: "crypto::double_ratchet",
                error = %e,
                padded_plaintext_len = padded_plaintext.len(),
                nonce_len = nonce.len(),
                "AEAD encryption failed"
            );
            format!("Encryption failed: {}", e)
        })?;

        trace!(
            target: "crypto::double_ratchet",
            ciphertext_len = %ciphertext.len(),
            "Encryption successful"
        );

        // Counter invariant: one encrypt consumes exactly one sending-chain slot. If this ever
        // fails, the sending counter and the emitted message_number have diverged → the peer
        // will derive the wrong message key → desync.
        debug_assert_eq!(
            self.sending_chain_length,
            message_number + 1,
            "encrypt must advance the sending chain by exactly one message"
        );

        Ok(EncryptedRatchetMessage {
            dh_public_key,
            message_number,
            ciphertext,
            nonce,
            previous_chain_length: self.previous_sending_length,
            suite_id: self.suite_id.as_u16(),
            pq_message_epoch,
            pq_key_index,
            pq_ratchet_field,
            identity_proof_ciphertext,
            ad_version,
        })
    }

    /// Расшифровать сообщение
    ///
    /// # Процесс
    ///
    /// 1. Check if DH public key changed → perform DH ratchet if needed
    /// 2. Check if message number is ahead → save skipped keys
    /// 3. Derive message key: (chain_key', msg_key) = KDF_CK(chain_key)
    /// 4. Decrypt: plaintext = AEAD_decrypt(msg_key, nonce, ciphertext)
    ///
    /// # DoS Protection
    ///
    /// - A jump past `max_message_jump` is refused (CPU bound).
    /// - At most `max_skipped_messages` skipped keys are kept; a full store drops its oldest keys
    ///   and never refuses a message (memory bound, as libsignal's `MAX_MESSAGE_KEYS`).
    /// - Keys older than `max_skipped_message_age_seconds` are cleaned up.
    pub fn decrypt(
        &mut self,
        encrypted: &EncryptedRatchetMessage,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        self.decrypt_with_identity_secret(encrypted, None, now)
    }

    /// `decrypt`, with the secret the responder encapsulated to our KEM identity key when the
    /// message carried its ciphertext (decisions/responder-authenticates-initiator-by-kem.md).
    /// Decapsulating needs the device's key manager, which the ratchet does not hold.
    pub fn decrypt_with_identity_secret(
        &mut self,
        encrypted: &EncryptedRatchetMessage,
        identity_secret: Option<&[u8]>,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        // The ratchet moves on a copy, which replaces the session only once the message has been
        // read, as in libsignal (`try_decrypt_with_all_sessions`). A refused message — tampered
        // with, forged, meant for another state — therefore changes nothing, whatever the ratchet
        // had done by then.
        let mut next = self.clone();
        let plaintext = next.decrypt_message(encrypted, identity_secret, now)?;
        // The peer answered: the responder has the session, the handshake header is done.
        // (A first-flight message never decrypts at the initiator — it is the initiator's own.)
        next.prekey_header = None;
        *self = next;
        Ok(plaintext)
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Encrypt and return the handshake header the resulting state still carries.
    pub(crate) fn encrypt_with_prekey_header(
        &mut self,
        plaintext: &[u8],
        now: u64,
    ) -> Result<(EncryptedRatchetMessage, Option<PrekeyHeader>), String> {
        let message = self.encrypt(plaintext, now)?;
        Ok((message, self.prekey_header.clone()))
    }

    /// Our DH ratchet public key — the one every message we send now carries in its header, and
    /// the one a peer's decryption error names when it could not read one of them.
    pub fn sending_ratchet_key(&self) -> &[u8] {
        self.dh_ratchet_public.as_ref()
    }

    /// The ratchet's decrypt, on the copy `decrypt` made: after an error `self` is not used again.
    /// `identity_secret`: see `perform_dh_ratchet`.
    fn decrypt_message(
        &mut self,
        encrypted: &EncryptedRatchetMessage,
        identity_secret: Option<&[u8]>,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        // Evicting every 100 received messages is cheap and keeps no expired key for long.
        if self.receiving_chain_length.is_multiple_of(100)
            && !(self.skipped_message_keys.is_empty() && self.pq_skipped_keys.is_empty())
        {
            self.evict_skipped_keys_older_than(limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS, now);
        }

        tracing::debug!(
            target: "crypto::double_ratchet",
            msg_num = %encrypted.message_number,
            current_recv_chain_len = %self.receiving_chain_length,
            skipped_keys_count = %self.skipped_message_keys.len(),
            "Decrypting message"
        );

        // 1. TrySkippedMessageKeys (Signal DR spec §3.5) — before any step. A message from a chain
        // the ratchet has already moved past still names that chain's DH key, so it also reads as
        // "needs a ratchet": stepping on it from the current root would overwrite the live state
        // with keys the peer never derived, and the stored key would then decrypt the message, so
        // the corruption would be committed. Until 2026-10-20 the step came first, and any
        // reordering across a DH turn ended the session (TODO 189).
        if let Some(key) = self.take_skipped_key(&encrypted.dh_public_key, encrypted.message_number)
        {
            let plaintext = self.decrypt_with_key(&key, encrypted, now)?;
            self.commit_pq_post_decrypt(encrypted, now);
            return Ok(plaintext);
        }

        let needs_ratchet = self
            .remote_dh_public
            .as_ref()
            .is_none_or(|current| current.as_ref() != encrypted.dh_public_key);
        self.refuse_consumed_position(encrypted, needs_ratchet)?;
        Self::refuse_long_jump(self.receiving_chain_length, encrypted, needs_ratchet)?;

        // 2. SkipMessageKeys, then the DH step. No bound on what is kept from the old chain: the
        // store is brought back to `max_skipped_messages` below, by dropping its oldest keys
        // (`make_room_for_skipped`), and `refuse_long_jump` bounds what is added meanwhile.
        if needs_ratchet {
            if let Some(old_remote) = &self.remote_dh_public {
                let old_chain = old_remote.as_ref().to_vec();
                self.skip_receiving_keys(&old_chain, encrypted.previous_chain_length, 0, now)?;
                self.remember_left_chain(old_chain);
            }
            let remote_dh_public = Self::bytes_to_kem_public_key(&encrypted.dh_public_key)?;
            self.perform_dh_ratchet(&remote_dh_public, identity_secret, now)?;
        }

        // 3. Up to the message's own key. A full store drops its oldest keys — including any just
        // stored past the bound — and only the newest `max_skipped_messages` of this gap are kept.
        let number = encrypted.message_number;
        self.make_room_for_skipped(number.saturating_sub(self.receiving_chain_length));
        let keep_from = number.saturating_sub(Self::max_skipped());
        self.skip_receiving_keys(&encrypted.dh_public_key, number, keep_from, now)?;
        let key = self.next_receiving_key()?;

        let plaintext = self.decrypt_with_key(&key, encrypted, now)?;
        self.commit_pq_post_decrypt(encrypted, now);
        if needs_ratchet {
            self.complete_identity_proof();
        }
        Ok(plaintext)
    }

    /// A second copy of a message already read, or one whose skipped key expired: its position is
    /// behind the chain and no skipped key was found for it. Named (`MESSAGE_KEY_CONSUMED`), as
    /// libsignal answers `DuplicatedMessage` for the current chain and for the ones it keeps
    /// (`consume_message_key`): stepping on a repeat from a chain already left would fail the AEAD
    /// and read as a sender whose state forked.
    fn refuse_consumed_position(
        &self,
        encrypted: &EncryptedRatchetMessage,
        needs_ratchet: bool,
    ) -> Result<(), String> {
        let reached = if needs_ratchet {
            self.left_receiving_chains
                .iter()
                .find(|c| c.remote_dh_public == encrypted.dh_public_key)
                .map_or(0, |left| left.reached)
        } else {
            self.receiving_chain_length
        };
        if encrypted.message_number >= reached {
            return Ok(());
        }
        Err(format!(
            "{}: message {} on {} receiving chain (at {reached}) has no key left",
            super::MESSAGE_KEY_CONSUMED,
            encrypted.message_number,
            if needs_ratchet {
                "a left"
            } else {
                "the current"
            },
        ))
    }

    /// CPU bound: no message makes the chains take more than `MAX_MESSAGE_JUMP` HKDF steps each.
    /// Without it one forged number asks for a million of them.
    fn refuse_long_jump(
        chain_length: u32,
        encrypted: &EncryptedRatchetMessage,
        needs_ratchet: bool,
    ) -> Result<(), String> {
        let max_jump = limits::MAX_MESSAGE_JUMP;
        let refuse = |what: &str, from: u32, to: u32| {
            if to > from.saturating_add(max_jump) {
                return Err(format!(
                    "{what} jump too large: {from} -> {to} (limit +{max_jump})"
                ));
            }
            Ok(())
        };
        if !needs_ratchet {
            return refuse("Message number", chain_length, encrypted.message_number);
        }
        // After the step the receiving chain restarts at 0: the jump is the number itself. The old
        // chain is walked from where it stands up to PN, and PN is checked here only: it is
        // constant for the sender's whole chain, so checked on every message against a chain that
        // had restarted at 0 it refused everything after a chain longer than the limit (TODO 190,
        // 2026-10-20).
        refuse(
            "Message number after a DH step",
            0,
            encrypted.message_number,
        )?;
        refuse(
            "Previous chain length",
            chain_length,
            encrypted.previous_chain_length,
        )
    }
}
