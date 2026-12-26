use super::ad::{AdHeader, associated_data};
use super::*;
use crate::crypto::SuiteID;
use crate::crypto::aead_box;
use crate::crypto::provider::CryptoProvider;
use crate::limits;

impl<P: CryptoProvider> DoubleRatchetSession<P> {
    /// The initiator's session, from the root key and the ephemeral private key the handshake made
    /// (`x3dh::initiate`). That key is the first ratchet key: the responder reads its public half
    /// from the first message and derives the root key from it.
    pub fn new_initiator_session(
        root_key: &SecretBytes,
        ephemeral: P::KemPrivateKey,
        remote_identity: &P::KemPublicKey,
        contact_id: String,
        local_user_id: String,
        suite_id: SuiteID,
        now: u64,
    ) -> Result<Self, String> {
        let pq = suite_id.is_pq_ratchet().then(|| PqRatchet::proposing(now));
        let mut session = Self::before_first_step(
            root_key,
            ephemeral,
            contact_id,
            local_user_id,
            suite_id,
            pq,
            now,
        )?;
        session.sending_chain_key = session.next_chain_with(remote_identity)?;
        session.remote_dh_public = Some(remote_identity.clone());
        Ok(session)
    }

    /// The responder's session, from the root key the handshake made (`x3dh::respond`) and the
    /// first message. Reading that message is all that opens it: the peer's ratchet key is new, so
    /// the ordinary DH step runs, from our identity key and the ephemeral key the message carries.
    pub fn new_responder_session(
        root_key: &SecretBytes,
        local_identity: &P::KemPrivateKey,
        first_message: &EncryptedRatchetMessage,
        contact_id: String,
        local_user_id: String,
        now: u64,
    ) -> Result<(Self, Vec<u8>), String> {
        let suite_id = SuiteID::new(first_message.suite_id)
            .map_err(|e| format!("Invalid suite_id in first message: {e}"))?;
        let pq = suite_id.is_pq_ratchet().then(|| PqRatchet::answering(now));
        let mut session = Self::before_first_step(
            root_key,
            local_identity.clone(),
            contact_id,
            local_user_id,
            suite_id,
            pq,
            now,
        )?;
        let plaintext = session.decrypt(first_message, now)?;
        Ok((session, plaintext))
    }

    /// What both sides start from: the handshake's root key, no chains, and `private` as the first
    /// ratchet key.
    fn before_first_step(
        root_key: &SecretBytes,
        private: P::KemPrivateKey,
        contact_id: String,
        local_user_id: String,
        suite_id: SuiteID,
        pq: Option<PqRatchet>,
        now: u64,
    ) -> Result<Self, String> {
        let session_id =
            derive_shared_session_id::<P>(root_key.expose(), &local_user_id, &contact_id)?;
        // A salt of its own, not the handshake's.
        let ratchet_root =
            P::hkdf_derive_key(&[0xFE; 32], root_key.expose(), b"InitialRootKey", 32)
                .map_err(|e| format!("Failed to derive root key: {e}"))?;
        let public = P::from_private_key_to_public_key(&private)
            .map_err(|e| format!("Failed to derive public key: {e}"))?;

        Ok(Self {
            suite_id,
            root_key: P::aead_key_from_bytes(ratchet_root),
            sending_chain_key: P::AeadKey::default(),
            sending_chain_length: 0,
            receiving_chain_key: P::AeadKey::default(),
            receiving_chain_length: 0,
            dh_ratchet_private: Some(private),
            dh_ratchet_public: public,
            remote_dh_public: None,
            previous_sending_length: 0,
            skipped_keys: SkippedKeys::new(),
            left_receiving_chains: Vec::new(),
            prekey_header: None,
            pq_handshake: PqHandshake::None,
            pq,
            session_id,
            contact_id,
            local_user_id,
            last_ratchet_at: now,
            peer_ad_version: AD_VERSION_LEGACY,
            pq_authentication: PqAuthentication::Classic,
            pq_applied: Some(false),
            identity_proof: IdentityProof::None,
        })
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
        // Apply padding to hide message length (traffic analysis protection)
        use crate::traffic_protection::padding::pad_message_default;
        let padded_plaintext =
            pad_message_default(plaintext).map_err(|e| format!("Padding failed: {}", e))?;

        let (pq_message_epoch, pq_key_index, pq_key) = match &mut self.pq {
            Some(pq) => {
                pq.before_send(now)?;
                pq.send_key()?
            }
            None => (0, 0, None),
        };

        let (message_key, next_chain_key) =
            P::kdf_ck(&self.sending_chain_key).map_err(|e| format!("KDF (CK) failed: {}", e))?;
        let message_key = Self::mix_pq_message_key(&message_key, pq_key.as_ref())?;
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

        let nonce = aead_box::random_nonce();

        // Convert dh_ratchet_public to [u8; 32] first
        let dh_public_key_vec = self.dh_ratchet_public.as_ref().to_vec();
        let dh_public_key: [u8; 32] = dh_public_key_vec
            .try_into()
            .map_err(|_| "Invalid public key length")?;

        // Associated data (`internals::associated_data` has the layout; `AD_VERSION_LEGACY` the
        // history). The session_id is derived from the shared X3DH root key so both sides compute
        // the same value. The header is fixed here, before the AEAD, so the AD and the message
        // carry the same fields.
        let session_id_bytes: Vec<u8> = hex::decode(&self.session_id)
            .map_err(|_| "AEAD encrypt: the session id is not hex — the session is corrupt")?;
        let ad_version = self.ad_send_version();
        let pq_ratchet_field = self.pq.as_ref().and_then(PqRatchet::outgoing_field);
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

        let ciphertext = P::aead_encrypt(&message_key, &nonce, &padded_plaintext, &associated_data)
            .map_err(|e| format!("Encryption failed: {}", e))?;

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
    /// - At most `MAX_SKIPPED_MESSAGES` skipped keys are kept; a full store drops its oldest keys
    ///   and never refuses a message (memory bound, as libsignal's `MAX_MESSAGE_KEYS`).
    /// - Keys older than `MAX_SKIPPED_MESSAGE_AGE_SECONDS` are cleaned up.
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
        if self.receiving_chain_length.is_multiple_of(100) {
            self.drop_expired_skipped_keys(now);
        }

        // 1. TrySkippedMessageKeys (Signal DR spec §3.5) — before any step. A message from a chain
        // the ratchet has already moved past still names that chain's DH key, so it also reads as
        // "needs a ratchet": stepping on it from the current root would overwrite the live state
        // with keys the peer never derived, and the stored key would then decrypt the message, so
        // the corruption would be committed. Until 2026-10-20 the step came first, and any
        // reordering across a DH turn ended the session (TODO 189).
        let position = ChainPosition {
            number: encrypted.message_number,
            chain: encrypted.dh_public_key,
        };
        if let Some(key) = self.skipped_keys.take(position) {
            return self.decrypt_with_key(&key, encrypted, now);
        }

        let needs_ratchet = self
            .remote_dh_public
            .as_ref()
            .is_none_or(|current| current.as_ref() != encrypted.dh_public_key);
        self.refuse_consumed_position(encrypted, needs_ratchet)?;
        Self::refuse_long_jump(self.receiving_chain_length, encrypted, needs_ratchet)?;

        // 2. SkipMessageKeys, then the DH step. No bound on what is kept from the old chain: the
        // store is brought back to `MAX_SKIPPED_MESSAGES` below, by dropping its oldest keys
        // (`SkippedKeys::make_room`), and `refuse_long_jump` bounds what is added meanwhile.
        if needs_ratchet {
            if let Some(old_remote) = &self.remote_dh_public {
                let old_chain: [u8; 32] = old_remote
                    .as_ref()
                    .try_into()
                    .map_err(|_| "The peer's ratchet key is not 32 bytes")?;
                self.skip_receiving_keys(old_chain, encrypted.previous_chain_length, 0, now)?;
                self.remember_left_chain(old_chain.to_vec());
            }
            let remote_dh_public = P::kem_public_key_from_bytes(encrypted.dh_public_key.to_vec());
            self.perform_dh_ratchet(remote_dh_public, identity_secret, now)?;
        }

        // 3. Up to the message's own key. A full store drops its oldest keys — including any just
        // stored past the bound — and only the newest `MAX_SKIPPED_MESSAGES` of this gap are kept.
        let number = encrypted.message_number;
        let gap = number.saturating_sub(self.receiving_chain_length);
        self.skipped_keys.make_room(gap as usize);
        let keep_from = number.saturating_sub(limits::MAX_SKIPPED_MESSAGES);
        self.skip_receiving_keys(encrypted.dh_public_key, number, keep_from, now)?;
        let key = self.next_receiving_key()?;

        let plaintext = self.decrypt_with_key(&key, encrypted, now)?;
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
