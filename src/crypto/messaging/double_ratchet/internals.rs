use super::ad::{AdHeader, associated_data};
use super::*;
use crate::crypto::provider::CryptoProvider;

impl<P: CryptoProvider> DoubleRatchetSession<P> {
    /// Drop the skipped keys that are too old at `now`. The classical and PQ halves age out on the
    /// same clock: a message too old for its classical key cannot be read with its PQ key alone.
    pub(super) fn drop_expired_skipped_keys(&mut self, now: u64) {
        self.skipped_keys.drop_expired(now);
        if let Some(pq) = &mut self.pq {
            pq.skipped.drop_expired(now);
        }
    }

    pub(crate) fn suite_id(&self) -> SuiteID {
        self.suite_id
    }

    /// Return a read-only health snapshot of this session. Does not mutate state.
    pub fn health_snapshot(&self) -> DrHealthSnapshot {
        let pq = self.pq.as_ref();
        DrHealthSnapshot {
            messages_sent: self.sending_chain_length,
            messages_received: self.receiving_chain_length,
            skipped_keys_count: self.skipped_keys.len(),
            is_pq_strengthened: self.pq_applied.unwrap_or(false),
            pq_authentication: self.pq_authentication,
            pq_handshake: self.pq_handshake,
            last_ratchet_at: self.last_ratchet_at,
            session_id: self.session_id.clone(),
            pq_epoch: pq.map_or(0, |pq| pq.current_epoch),
            pq_oldest_chain_epoch: pq.and_then(|pq| pq.chains.first()).map(|c| c.epoch),
            pq_skipped_keys_count: pq.map_or(0, |pq| pq.skipped.len()),
        }
    }

    /// Deterministic 16-hex-char fingerprint of the salient ratchet state.
    ///
    /// What a test compares two states by — two peers, or one session before and after a persist
    /// round-trip: equal means the same ratchet position. Timestamps and the *contents* of the
    /// skipped-key map (only its count) are left out, so it holds across export/import.
    #[cfg(test)]
    pub(crate) fn state_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"ConstructDR-fingerprint-v1");
        h.update(self.suite_id.as_u16().to_be_bytes());
        h.update(self.sending_chain_length.to_be_bytes());
        h.update(self.receiving_chain_length.to_be_bytes());
        h.update(self.previous_sending_length.to_be_bytes());
        let pq = self.pq.as_ref().map(PqRatchet::to_record);
        h.update(pq.as_ref().map_or(0, |pq| pq.current_epoch).to_be_bytes());
        h.update(pq.map_or(0, |pq| pq.turns_since_mix).to_be_bytes());
        h.update(self.root_key.as_ref());
        h.update(self.sending_chain_key.as_ref());
        h.update(self.receiving_chain_key.as_ref());
        h.update(self.dh_ratchet_public.as_ref());
        match &self.remote_dh_public {
            Some(k) => h.update(k.as_ref()),
            None => h.update([0u8]),
        }
        h.update((self.skipped_keys.len() as u32).to_be_bytes());
        hex::encode(&h.finalize()[..8])
    }

    /// This session was built by PQXDH v2: the ML-KEM secret is in its initial key. Records how
    /// (and, for the initiator, whose key it was — `authentication`).
    pub fn mark_pqxdh_v2(&mut self, authentication: PqAuthentication) {
        self.pq_handshake = PqHandshake::InitialV2;
        self.pq_applied = Some(true);
        self.pq_authentication = authentication;
    }

    /// Begin the initiator's first flight after the peer's bundle has been verified.
    pub(crate) fn start_initiator_first_flight(&mut self, header: PrekeyHeader) {
        self.mark_pqxdh_v2(PqAuthentication::Authenticated);
        self.expect_identity_answer();
        self.set_prekey_header(header);
    }

    /// INITIATOR: the header the first flight carries (see `PrekeyHeader`).
    pub fn set_prekey_header(&mut self, header: PrekeyHeader) {
        self.prekey_header = Some(header);
    }

    /// The header to attach to an outgoing message, while the peer has not answered yet.
    pub fn prekey_header(&self) -> Option<&PrekeyHeader> {
        self.prekey_header.as_ref()
    }

    /// The initiator still attaches the handshake header until the responder answers.
    pub(crate) fn is_sending_first_flights(&self) -> bool {
        self.prekey_header.is_some()
    }

    /// Keep the key while sealing first flights as initiator or opening them as responder.
    /// A responder can send a ratchet envelope before the initiator proves its identity.
    pub(crate) fn needs_first_flight_key(&self) -> bool {
        self.is_sending_first_flights() || self.pq_authentication == PqAuthentication::Received
    }

    pub fn pq_authentication(&self) -> PqAuthentication {
        self.pq_authentication
    }

    /// Move the receiving chain, named by the peer's ratchet key `chain`, up to `until`, keeping
    /// the keys it passes from `keep_from` on.
    pub(super) fn skip_receiving_keys(
        &mut self,
        chain: [u8; 32],
        until: u32,
        keep_from: u32,
        now: u64,
    ) -> Result<(), String> {
        while self.receiving_chain_length < until {
            let number = self.receiving_chain_length;
            let key = self.next_receiving_key()?;
            if number >= keep_from {
                self.skipped_keys
                    .keep(ChainPosition { number, chain }, key, now);
            }
        }
        Ok(())
    }

    /// The key at the receiving chain's position; the chain moves one past it.
    pub(super) fn next_receiving_key(&mut self) -> Result<P::AeadKey, String> {
        let (key, next_chain) =
            P::kdf_ck(&self.receiving_chain_key).map_err(|e| format!("KDF_CK failed: {}", e))?;
        self.receiving_chain_length = self
            .receiving_chain_length
            .checked_add(1)
            .ok_or("receiving_chain_length overflow")?;
        self.receiving_chain_key = next_chain;
        Ok(key)
    }

    /// Record the receiving chain a DH step is about to leave, at the position it reached, and
    /// forget the oldest past `MAX_LEFT_RECEIVING_CHAINS`.
    pub(super) fn remember_left_chain(&mut self, remote_dh_public: Vec<u8>) {
        self.left_receiving_chains.push(LeftReceivingChain {
            remote_dh_public,
            reached: self.receiving_chain_length,
        });
        let excess = self
            .left_receiving_chains
            .len()
            .saturating_sub(MAX_LEFT_RECEIVING_CHAINS);
        self.left_receiving_chains.drain(..excess);
    }

    /// INITIATOR: this session's first receiving ratchet step will mix the answer to our KEM
    /// identity key (`IdentityProof::AwaitingAnswer`). Set when the first flight names the key.
    pub fn expect_identity_answer(&mut self) {
        self.identity_proof = IdentityProof::AwaitingAnswer;
    }

    /// RESPONDER, right after the session is built and before anything is sent on it: mix the
    /// secret encapsulated to the initiator's KEM identity key into the root and the first
    /// sending chain, and carry `ciphertext` on every message until the initiator proves itself.
    ///
    /// Mixing into the *first* sending chain is the point: a peer without the key cannot read even
    /// the first reply. The initiator mixes the same secret on the same step from its side
    /// (`perform_dh_ratchet`), so both derive from the same root afterwards.
    pub fn answer_initiator_identity(
        &mut self,
        secret: &[u8],
        ciphertext: Vec<u8>,
    ) -> Result<(), String> {
        if self.sending_chain_length != 0 || self.identity_proof != IdentityProof::None {
            return Err(
                "KEM identity answer: the session has already sent or already answered".into(),
            );
        }
        let (root, chain) =
            Self::mix_identity_secret(&self.root_key, &self.sending_chain_key, secret)?;
        self.root_key = root;
        self.sending_chain_key = chain;
        self.identity_proof = IdentityProof::Answered { ciphertext };
        Ok(())
    }

    /// `HKDF(salt = secret, ikm = key)` for the root and for the chain the step derived, under
    /// separate labels — the Triple Ratchet's shape (PQ key as the salt), as in
    /// `mix_pq_message_key`.
    fn mix_identity_secret(
        root: &P::AeadKey,
        chain: &P::AeadKey,
        secret: &[u8],
    ) -> Result<(P::AeadKey, P::AeadKey), String> {
        let root = P::hkdf_derive_key(secret, root.as_ref(), b"Construct-KEM-identity-root-v1", 32)
            .map_err(|e| format!("KEM identity root mix failed: {e:?}"))?;
        let chain = P::hkdf_derive_key(
            secret,
            chain.as_ref(),
            b"Construct-KEM-identity-chain-v1",
            32,
        )
        .map_err(|e| format!("KEM identity chain mix failed: {e:?}"))?;
        Ok((P::aead_key_from_bytes(root), P::aead_key_from_bytes(chain)))
    }

    /// RESPONDER: a message on a chain the initiator derived after mixing our answer decrypted —
    /// only the holder of the KEM identity key could derive it. Stop carrying the ciphertext.
    pub(super) fn complete_identity_proof(&mut self) {
        if matches!(self.identity_proof, IdentityProof::Answered { .. }) {
            self.identity_proof = IdentityProof::None;
            self.pq_authentication = PqAuthentication::ReceivedProven;
        }
    }

    /// The DH step a message with a new ratchet key asks for: the receiving chain from our current
    /// key and theirs, then a new key of our own and the sending chain from that one. The replaced
    /// private key wipes itself (forward secrecy).
    ///
    /// `identity_secret` — INITIATOR, first step only (`IdentityProof::AwaitingAnswer`): the
    /// secret the responder encapsulated to our KEM identity key, mixed into the root and the
    /// receiving chain exactly as the responder mixed it into its sending chain.
    pub(super) fn perform_dh_ratchet(
        &mut self,
        new_remote_dh: P::KemPublicKey,
        identity_secret: Option<&[u8]>,
        now: u64,
    ) -> Result<(), String> {
        self.receiving_chain_key = self.next_chain_with(&new_remote_dh)?;
        self.receiving_chain_length = 0;

        if self.identity_proof == IdentityProof::AwaitingAnswer {
            let secret = identity_secret.ok_or(
                "KEM identity answer missing: the responder's first reply carries no ciphertext",
            )?;
            let (root, chain) =
                Self::mix_identity_secret(&self.root_key, &self.receiving_chain_key, secret)?;
            self.root_key = root;
            self.receiving_chain_key = chain;
            self.identity_proof = IdentityProof::None;
        }

        let (private, public) =
            P::generate_kem_keys().map_err(|e| format!("Failed to generate DH keys: {e}"))?;
        self.dh_ratchet_private = Some(private);
        self.dh_ratchet_public = public;
        self.sending_chain_key = self.next_chain_with(&new_remote_dh)?;
        self.previous_sending_length = self.sending_chain_length;
        self.sending_chain_length = 0;

        self.remote_dh_public = Some(new_remote_dh);
        self.last_ratchet_at = now;

        if let Some(pq) = &mut self.pq {
            pq.dh_turn(now)?;
        }
        Ok(())
    }

    /// Move the root key by the DH of our current ratchet key and `remote`; returns the chain key
    /// that comes with it.
    pub(super) fn next_chain_with(
        &mut self,
        remote: &P::KemPublicKey,
    ) -> Result<P::AeadKey, String> {
        let private = self
            .dh_ratchet_private
            .as_ref()
            .ok_or("No DH private key")?;
        let shared =
            P::kem_decapsulate(private, remote.as_ref()).map_err(|e| format!("DH failed: {e}"))?;
        let (root, chain) = P::kdf_rk(&self.root_key, shared.expose())
            .map_err(|e| format!("KDF_RK failed: {e}"))?;
        self.root_key = root;
        Ok(chain)
    }

    /// Hybridize a Double Ratchet message key with the message's PQ chain key:
    /// `HKDF(salt = pq_key, ikm = dr_message_key, "construct-pqr-msg-v2")` — the same shape as
    /// libsignal's Triple Ratchet, where the PQ key is the HKDF salt. `None` (no epoch yet, or not
    /// the PQ suite) returns the DR key unchanged.
    pub(super) fn mix_pq_message_key(
        dr_key: &P::AeadKey,
        pq_key: Option<&SecretBytes>,
    ) -> Result<P::AeadKey, String> {
        let Some(pq_key) = pq_key else {
            return Ok(dr_key.clone());
        };
        let mixed = P::hkdf_derive_key(
            pq_key.expose(),
            dr_key.as_ref(),
            b"construct-pqr-msg-v2",
            32,
        )
        .map_err(|e| format!("PQ message-key mix failed: {e:?}"))?;
        Ok(P::aead_key_from_bytes(mixed))
    }

    /// Open a message with its Double Ratchet key, mixed first with the PQ key the message names.
    /// Skipped keys are stored before the mix, so they come here too.
    ///
    /// One AEAD attempt, with `AD_VERSION`. Until 0.24.2 a failure was retried with AD v2 for
    /// writers older than 2026-05-18 (SEC-006); every session this build can open was made by
    /// PQXDH v2 (2026-09-25), whose writers all use v3, so the retry could no longer succeed —
    /// it only doubled the work of every failure.
    pub(super) fn decrypt_with_key(
        &mut self,
        message_key: &P::AeadKey,
        encrypted: &EncryptedRatchetMessage,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        let pq_key = match &mut self.pq {
            Some(pq) => pq.receive_key(encrypted.pq_message_epoch, encrypted.pq_key_index, now)?,
            None => None,
        };
        let message_key = Self::mix_pq_message_key(message_key, pq_key.as_ref())?;

        let plaintext = self.try_aead_decrypt(&message_key, encrypted)?;
        // Verified under this version: the peer writes it, so from now on we do too, and a lower
        // one from it is a downgrade.
        self.peer_ad_version = self.peer_ad_version.max(encrypted.ad_version);
        if let Some(pq) = &mut self.pq {
            let field = encrypted.pq_ratchet_field.as_ref();
            if let Err(e) = pq.message_opened(encrypted.pq_message_epoch, field, now) {
                tracing::warn!(
                    target: "crypto::double_ratchet",
                    "PQ ratchet field ignored, the message was read: {e}"
                );
            }
        }
        Ok(plaintext)
    }

    /// The AD version to seal the next message with: v4 once the peer has sent v4, otherwise
    /// `AD_SEND_DEFAULT` (see `AD_VERSION_LEGACY` for the rollout).
    pub(super) fn ad_send_version(&self) -> u8 {
        if self.peer_ad_version >= AD_VERSION_HEADER {
            AD_VERSION_HEADER
        } else {
            AD_SEND_DEFAULT
        }
    }

    /// AEAD decryption with the associated data rebuilt from the session and the header.
    pub(super) fn try_aead_decrypt(
        &self,
        message_key: &P::AeadKey,
        encrypted: &EncryptedRatchetMessage,
    ) -> Result<Vec<u8>, String> {
        let ad_version = encrypted.ad_version;
        match ad_version {
            AD_VERSION_HEADER => {}
            AD_VERSION_LEGACY if self.peer_ad_version < AD_VERSION_HEADER => {}
            AD_VERSION_LEGACY => {
                return Err(format!(
                    "AD v{} after the peer sent v{}: a downgrade, refused",
                    AD_VERSION_LEGACY, self.peer_ad_version
                ));
            }
            other => return Err(format!("unknown AD version {other}")),
        }

        // Reconstruct Associated Data: must mirror encrypt() exactly.
        // Decrypt uses contact_id as sender (= local_user_id on encrypt side) and vice versa.
        let session_id_bytes: Vec<u8> = hex::decode(&self.session_id)
            .map_err(|_| "AEAD decrypt: the session id is not hex — the session is corrupt")?;
        let associated_data = associated_data(
            ad_version,
            &self.contact_id,
            &self.local_user_id,
            &session_id_bytes,
            self.suite_id.is_pq_ratchet(),
            &AdHeader::from(encrypted),
        );

        let padded_plaintext = P::aead_decrypt(
            message_key,
            &encrypted.nonce,
            &encrypted.ciphertext,
            &associated_data,
        )
        .map_err(|e| format!("Decryption failed: {e}"))?;

        // Remove padding to recover original plaintext (traffic analysis protection)
        use crate::traffic_protection::padding::unpad_message;
        let plaintext =
            unpad_message(&padded_plaintext).map_err(|e| format!("Unpadding failed: {}", e))?;

        Ok(plaintext)
    }
}
