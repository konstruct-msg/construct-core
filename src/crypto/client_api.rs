//! The device's long-term keys and its current session with each peer device.
//!
//! Previous states of a session, storage and the network are not here: the first is
//! `orchestration::session_lifecycle`, the rest is the platform's.

use crate::cfe::CfePrivateKeysV1;
use crate::crypto::decryption_error::DecryptionError;
use crate::crypto::handshake::x3dh::stale_prekey_age_secs;
use crate::crypto::handshake::{PqxdhInput, X3DHPublicKeyBundle};
use crate::crypto::keys::KeyManager;
use crate::crypto::messaging::double_ratchet::{
    DoubleRatchetSession, EncryptedRatchetMessage, PrekeyHeader, verify_record_identity,
};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::session_api::{OpenedSession, open_as_initiator, open_as_responder};
use crate::crypto::suites::classic::ClassicSuiteProvider;
use std::collections::HashMap;

pub use crate::limits::SPK_MAX_AGE_SECS;

/// The keys of this device and one current session per peer device.
pub struct Client<P: CryptoProvider> {
    keys: KeyManager<P>,

    /// The current session with each peer device.
    sessions: HashMap<String, DoubleRatchetSession<P>>,

    /// Pending one-time prekey IDs for outbound sessions:
    /// stored at init_session time, consumed on first encrypt (message_number==0)
    pending_otpk_ids: HashMap<String, u32>,

    /// This device's id, which every session binds into its associated data.
    local_user_id: String,

    /// Every session envelope key pair, by peer device and session — filed here when a session
    /// is made, the one moment the root that derives them exists
    /// (`crypto::sealed_sender::book`).
    envelopes: crate::crypto::sealed_sender::book::EnvelopeBook,
}

impl<P: CryptoProvider> Client<P> {
    /// A client with newly generated keys.
    pub fn new(now: u64) -> Result<Self, String> {
        KeyManager::generate(now)
            .map(Self::with_keys)
            .map_err(|e| format!("Failed to generate device keys: {e}"))
    }

    /// A client holding the keys of a record (`KeyManager::to_record`). `local_user_id` is not in
    /// it; the caller sets it.
    pub fn from_private_keys_cfe(record: CfePrivateKeysV1, now: u64) -> Result<Self, String> {
        KeyManager::from_record(record, now)
            .map(Self::with_keys)
            .map_err(|e| format!("Failed to restore device keys: {e}"))
    }

    fn with_keys(keys: KeyManager<P>) -> Self {
        Self {
            keys,
            sessions: HashMap::new(),
            pending_otpk_ids: HashMap::new(),
            envelopes: Default::default(),
            local_user_id: String::new(),
        }
    }

    /// The device's long-term keys, and what it does with them.
    pub fn keys(&self) -> &KeyManager<P> {
        &self.keys
    }

    pub fn keys_mut(&mut self) -> &mut KeyManager<P> {
        &mut self.keys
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

    /// Open a classical session from `remote_bundle`, refusing a stale signed prekey.
    pub fn init_session(
        &mut self,
        contact_id: &str,
        remote_bundle: &X3DHPublicKeyBundle,
        one_time_prekey_id: u32,
        now: u64,
    ) -> Result<String, String> {
        self.init_session_with_pq(
            contact_id,
            remote_bundle,
            one_time_prekey_id,
            false,
            None,
            now,
        )
    }

    /// Initiator init with the ML-KEM part of a PQXDH v2 handshake already run (`pq`), so the
    /// session's root key depends on it from the first message on. `None` is classical X3DH.
    ///
    /// `allow_stale` relaxes the signed prekey's age and nothing else, to reach a peer offline
    /// too long to rotate it (`stale-peer-reachability`): the handshake still checks the
    /// signature.
    pub fn init_session_with_pq(
        &mut self,
        contact_id: &str,
        remote_bundle: &X3DHPublicKeyBundle,
        one_time_prekey_id: u32,
        allow_stale: bool,
        pq: Option<&PqxdhInput<'_>>,
        now: u64,
    ) -> Result<String, String> {
        self.ensure_local_user_id_set()?;

        if self.sessions.contains_key(contact_id) {
            return Err(format!(
                "Session already exists with contact: {}",
                contact_id
            ));
        }

        if !allow_stale
            && let Some(age) = stale_prekey_age_secs(
                remote_bundle.spk_uploaded_at,
                remote_bundle.kyber_spk_uploaded_at,
                now,
            )
        {
            return Err(format!(
                "SPK bundle is stale: age={age}s > max={SPK_MAX_AGE_SECS}s — peer should rotate \
                 their keys"
            ));
        }

        let opened = open_as_initiator::<P>(
            self.keys.identity_secret_key(),
            remote_bundle,
            contact_id.to_string(),
            self.local_user_id.clone(),
            pq,
            now,
        )?;
        let session_id = self.install_opened(contact_id, opened);

        // Store pending OTPK id for first encrypt (burn-on-use after message_number==0 send)
        if one_time_prekey_id != 0 {
            self.pending_otpk_ids
                .insert(contact_id.to_string(), one_time_prekey_id);
        }

        Ok(session_id)
    }

    /// File a new session's envelope keys and make it the current one.
    fn install_opened(&mut self, contact_id: &str, opened: OpenedSession<P>) -> String {
        let session_id = opened.ratchet.session_id().to_string();
        self.envelopes
            .register(contact_id, &session_id, opened.envelope_keys);
        self.sessions.insert(contact_id.to_string(), opened.ratchet);
        session_id
    }

    /// Open a session from the peer's first message. Returns the session id and that message's
    /// plaintext: it is decrypted here and cannot be decrypted again.
    pub fn init_receiving_session(
        &mut self,
        contact_id: &str,
        remote_identity: &P::KemPublicKey,
        first_message: &EncryptedRatchetMessage,
        one_time_prekey_id: u32,
        pq: Option<&PqxdhInput<'_>>,
        now: u64,
    ) -> Result<(String, Vec<u8>), String> {
        self.ensure_local_user_id_set()?;

        if self.sessions.contains_key(contact_id) {
            return Err(format!(
                "Session already exists with contact: {}",
                contact_id
            ));
        }

        // A one-time prekey we no longer hold (a reset, a reinstall, a key already used) cannot be
        // left out: the 4-DH and 3-DH root keys differ, and every message after would fail.
        let one_time_prekey = if one_time_prekey_id == 0 {
            None
        } else {
            let held = self.keys.peek_one_time_prekey(one_time_prekey_id);
            Some(held.ok_or_else(|| {
                format!(
                    "OTPK id={one_time_prekey_id} not found — sender used 4-DH but we cannot \
                     reproduce it; session healing required"
                )
            })?)
        };

        // The sender may have written to a signed prekey that has been rotated since.
        let mut tried = 0;
        let mut last_err = String::new();
        let opened = self.keys.signed_prekeys().find_map(|prekey| {
            tried += 1;
            open_as_responder::<P>(
                self.keys.identity_secret_key(),
                &prekey.key_pair.0,
                one_time_prekey,
                remote_identity,
                first_message,
                contact_id.to_string(),
                self.local_user_id.clone(),
                pq,
                now,
            )
            .map_err(|e| last_err = e)
            .ok()
        });
        let Some((opened, plaintext)) = opened else {
            return Err(format!(
                "All {tried} prekey(s) failed. Last error: {last_err}"
            ));
        };

        // Burned here and nowhere else, once the handshake has closed: a damaged or mis-filed
        // carrier must leave the key to the right one (`KeyManager::peek_one_time_prekey`).
        if one_time_prekey_id != 0 {
            self.keys.consume_one_time_prekey(one_time_prekey_id);
        }
        Ok((self.install_opened(contact_id, opened), plaintext))
    }

    /// Encrypt on the current session with `contact_id`.
    pub fn encrypt_message(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
        now: u64,
    ) -> Result<EncryptedRatchetMessage, String> {
        self.usable_session(contact_id)?.encrypt(plaintext, now)
    }

    fn usable_session(&mut self, contact_id: &str) -> Result<&mut DoubleRatchetSession<P>, String> {
        self.ensure_local_user_id_set()?;
        self.sessions
            .get_mut(contact_id)
            .ok_or_else(|| format!("No session with contact: {contact_id}"))
    }

    /// Decrypt on the current session with `contact_id`.
    pub fn decrypt_message(
        &mut self,
        contact_id: &str,
        message: &EncryptedRatchetMessage,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        self.decrypt_message_with_identity_secret(contact_id, message, None, now)
    }

    /// `decrypt_message` with the answer to our KEM identity key, when the message carried one.
    pub fn decrypt_message_with_identity_secret(
        &mut self,
        contact_id: &str,
        message: &EncryptedRatchetMessage,
        identity_secret: Option<&[u8]>,
        now: u64,
    ) -> Result<Vec<u8>, String> {
        self.usable_session(contact_id)?
            .decrypt_with_identity_secret(message, identity_secret, now)
    }

    pub fn has_session(&self, contact_id: &str) -> bool {
        self.sessions.contains_key(contact_id)
    }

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
                    .keys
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
        first_flight::open(&key, self.keys.identity_secret_key().as_ref(), sealed)
            .map_err(|e| e.to_string())
    }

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
        now: u64,
    ) {
        let mut book = crate::crypto::sealed_sender::book::EnvelopeBook::from_cfe(entries);
        book.prune(now);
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
    pub fn remove_session(&mut self, contact_id: &str, now: u64) -> bool {
        let Some(session) = self.sessions.remove(contact_id) else {
            return false;
        };
        self.envelopes.retire_session(session.session_id(), now);
        true
    }

    /// Take the session with `contact_id` out of the map without dropping it.
    ///
    /// For a replacement that must not lose the old session if the new one cannot be built:
    /// `put_back_session` returns it unchanged, with no serialisation of its secrets in between.
    pub(crate) fn take_session(&mut self, contact_id: &str) -> Option<DoubleRatchetSession<P>> {
        self.sessions.remove(contact_id)
    }

    /// Return a session taken by `take_session`.
    pub(crate) fn put_back_session(&mut self, contact_id: &str, session: DoubleRatchetSession<P>) {
        self.sessions.insert(contact_id.to_string(), session);
    }

    /// Make a restored ratchet the current session. Returns its session id.
    pub fn import_session(&mut self, contact_id: &str, ratchet: DoubleRatchetSession<P>) -> String {
        let session_id = ratchet.session_id().to_string();
        self.sessions.insert(contact_id.to_string(), ratchet);
        session_id
    }

    /// The peer devices a current session is held with.
    pub fn active_contacts(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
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

    /// Set this device's id (after registration or login).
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

    pub fn local_user_id(&self) -> &str {
        &self.local_user_id
    }

    pub fn get_session_mut(&mut self, contact_id: &str) -> Option<&mut DoubleRatchetSession<P>> {
        self.sessions.get_mut(contact_id)
    }

    pub fn get_session(&self, contact_id: &str) -> Option<&DoubleRatchetSession<P>> {
        self.sessions.get(contact_id)
    }

    /// Pop the pending one-time prekey id for a contact (used by first encrypt, message_number==0).
    /// Returns 0 if no pending OTPK (fallback 3-DH mode).
    pub fn take_pending_otpk_id(&mut self, contact_id: &str) -> u32 {
        self.pending_otpk_ids.remove(contact_id).unwrap_or(0)
    }
}

pub(crate) enum MissingSessionEnvelope {
    Pair,
    FirstFlightKey,
}

/// The client every session runs on: X25519, Ed25519, ChaCha20-Poly1305.
pub type ClassicClient = Client<ClassicSuiteProvider>;

impl ClassicClient {
    /// Seal on the current ratchet's pair once the initiator is no longer sending first flights.
    pub(crate) fn seal_session_envelope(
        &self,
        contact_id: &str,
        wire_payload: &[u8],
    ) -> Option<Vec<u8>> {
        let session = self.get_session(contact_id)?;
        if session.is_sending_first_flights() {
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
        if !session.needs_first_flight_key() {
            let session_id = session.session_id().to_string();
            self.envelopes.clear_first_flight(&session_id);
        }
    }

    /// A restored ratchet needs its pair and, if still in first flights, their key.
    pub(crate) fn verify_restored_session_envelope(
        &self,
        ratchet: &DoubleRatchetSession<ClassicSuiteProvider>,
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
            .map(|session| session.suite_id())
    }

    /// Encrypt and read the header that the resulting ratchet state still carries.
    pub(crate) fn encrypt_with_prekey_header(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
        now: u64,
    ) -> Result<(EncryptedRatchetMessage, Option<PrekeyHeader>), String> {
        self.usable_session(contact_id)?
            .encrypt_with_prekey_header(plaintext, now)
    }

    /// Whether the current session still has an unanswered handshake at or past its age limit.
    pub(crate) fn has_stale_unanswered_handshake(&self, contact_id: &str, now_secs: u64) -> bool {
        use crate::limits::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;

        self.get_session(contact_id).is_some_and(|session| {
            session.is_sending_first_flights()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SuiteID;
    use crate::utils::time::NOW;

    type TestClient = ClassicClient;

    #[test]
    fn test_client_creation() {
        let client = TestClient::new(NOW);
        assert!(client.is_ok());

        let client = client.unwrap();
        assert_eq!(client.active_contacts().len(), 0);
    }

    #[test]
    fn test_client_alice_bob_full_exchange() {
        // Alice and Bob create their clients
        let mut alice = TestClient::new(NOW).unwrap();
        let mut bob = TestClient::new(NOW).unwrap();
        alice.set_local_user_id("alice".to_string());
        bob.set_local_user_id("bob".to_string());

        let bob_bundle = bob.keys.registration_bundle();

        // Alice initiates session with Bob
        let session_id = alice.init_session("bob", &bob_bundle, 0, NOW).unwrap();
        assert!(!session_id.is_empty());
        assert!(alice.has_session("bob"));
        assert_eq!(alice.active_contacts().len(), 1);

        // Alice sends first message
        let plaintext1 = b"Hello Bob!";
        let encrypted1 = alice.encrypt_message("bob", plaintext1, NOW).unwrap();

        let alice_identity_pub = alice.keys.identity_public_key().clone();

        let (bob_session_id, decrypted1) = bob
            .init_receiving_session("alice", &alice_identity_pub, &encrypted1, 0, None, NOW)
            .unwrap();

        assert!(bob.has_session("alice"));
        assert_eq!(
            session_id, bob_session_id,
            "both sides name one session alike"
        );

        // Verify first message was decrypted correctly
        assert_eq!(decrypted1, plaintext1);

        // Bob replies
        let plaintext2 = b"Hi Alice!";
        let encrypted2 = bob.encrypt_message("alice", plaintext2, NOW).unwrap();

        // Alice decrypts Bob's reply
        let decrypted2 = alice.decrypt_message("bob", &encrypted2, NOW).unwrap();
        assert_eq!(decrypted2, plaintext2);

        // Verify both have sessions
        assert_eq!(alice.active_contacts(), vec!["bob"]);
        assert_eq!(bob.active_contacts(), vec!["alice"]);
    }

    /// The client itself refuses a bundle whose classical or Kyber signed prekey is past its age,
    /// whatever the caller checked before, and `allow_stale` is what lets it through. A Kyber
    /// prekey is judged even when the server gave no time for the classical one.
    ///
    /// Mutations that redden it: drop the age check in `init_session_with_pq`; skip the Kyber
    /// time in `stale_prekey_age_secs`; ignore `allow_stale`.
    #[test]
    fn a_stale_bundle_opens_only_when_the_caller_allows_it() {
        let bob = TestClient::new(NOW).unwrap();
        let old = NOW - SPK_MAX_AGE_SECS - 100;
        for (spk, kyber) in [(old, 0), (0, old)] {
            let mut bundle = bob.keys().registration_bundle();
            bundle.spk_uploaded_at = spk;
            bundle.kyber_spk_uploaded_at = kyber;

            let mut alice = TestClient::new(NOW).unwrap();
            alice.set_local_user_id("alice".to_string());
            let refused = alice.init_session("bob", &bundle, 0, NOW).unwrap_err();
            assert!(refused.contains("stale"), "{refused}");
            assert!(!alice.has_session("bob"));

            alice
                .init_session_with_pq("bob", &bundle, 0, true, None, NOW)
                .unwrap();
            assert!(alice.has_session("bob"));
        }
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
        let mut alice = TestClient::new(NOW).unwrap();
        let mut bob = TestClient::new(NOW).unwrap();
        let mut mallory = TestClient::new(NOW).unwrap();
        alice.set_local_user_id("alice".to_string());
        bob.set_local_user_id("bob".to_string());
        mallory.set_local_user_id("mallory".to_string());

        let (otpk_id, otpk_public) = bob.keys.generate_one_time_prekeys(1).unwrap().remove(0);
        let bob_bundle = X3DHPublicKeyBundle {
            one_time_prekey_public: Some(otpk_public),
            one_time_prekey_id: Some(otpk_id),
            ..bob.keys.registration_bundle()
        };

        alice
            .init_session("bob", &bob_bundle, otpk_id, NOW)
            .unwrap();
        let first = alice.encrypt_message("bob", b"Hello Bob!", NOW).unwrap();
        assert_eq!(
            bob.keys.one_time_prekey_count(),
            1,
            "setup: Bob holds the prekey the carrier was built against"
        );

        let alice_identity_pub = alice.keys.identity_public_key().clone();
        // Stands in for the peer's *other* device: a real identity key that is not the one this
        // carrier was built against, which is exactly what the first candidate usually is.
        let wrong_identity_pub = mallory.keys.identity_public_key().clone();

        let wrong =
            bob.init_receiving_session("alice", &wrong_identity_pub, &first, otpk_id, None, NOW);
        assert!(wrong.is_err(), "the wrong device must not open the carrier");
        assert_eq!(
            bob.keys.one_time_prekey_count(),
            1,
            "a failed attempt is not a use — the OTPK must survive it"
        );

        let (_session_id, decrypted) = bob
            .init_receiving_session("alice", &alice_identity_pub, &first, otpk_id, None, NOW)
            .expect("the right device must still be able to open the carrier");
        assert_eq!(decrypted, b"Hello Bob!");
        assert_eq!(bob.keys.one_time_prekey_count(), 0, "success burns it");

        // The session goes first: a held one would refuse the replay whatever became of the key.
        assert!(bob.remove_session("alice", NOW));
        let replay =
            bob.init_receiving_session("alice", &alice_identity_pub, &first, otpk_id, None, NOW);
        let refused = replay.expect_err("the same carrier cannot open a second session");
        assert!(refused.starts_with("OTPK id="), "{refused}");
    }

    /// A held session is not replaced by a responder open: whoever opens a new one sets the held
    /// one aside first (`SessionLifecycleManager::reopen_with`), and keeps it if this fails.
    ///
    /// Mutation: drop the check in `init_receiving_session` — this reddens.
    #[test]
    fn a_responder_init_does_not_replace_a_held_session() {
        let mut alice = TestClient::new(NOW).unwrap();
        let mut bob = TestClient::new(NOW).unwrap();
        alice.set_local_user_id("alice".to_string());
        bob.set_local_user_id("bob".to_string());
        let held = bob
            .init_session("alice", &alice.keys.registration_bundle(), 0, NOW)
            .unwrap();
        alice
            .init_session("bob", &bob.keys.registration_bundle(), 0, NOW)
            .unwrap();
        let first = alice.encrypt_message("bob", b"hi", NOW).unwrap();

        let alice_identity = alice.keys.identity_public_key().clone();
        let refused = bob
            .init_receiving_session("alice", &alice_identity, &first, 0, None, NOW)
            .unwrap_err();
        assert!(refused.contains("already exists"), "{refused}");
        assert_eq!(bob.get_session_id("alice"), Some(held));
    }

    /// The PQ-ratchet suite is mandatory: every session is the PQ-ratchet suite end-to-end (initiator
    /// tags it on the wire, the responder adopts it from the first message and interops).
    /// There is no capability flag to read.
    #[test]
    fn test_client_negotiates_pq_ratchet_from_bundle_capability() {
        let mut alice = TestClient::new(NOW).unwrap();
        let mut bob = TestClient::new(NOW).unwrap();
        alice.set_local_user_id("aaaaaaaa-0000-4000-8000-0000000000e1".to_string());
        bob.set_local_user_id("bbbbbbbb-0000-4000-8000-0000000000e2".to_string());

        let bob_bundle = bob.keys.registration_bundle();

        alice
            .init_session("bbbbbbbb-0000-4000-8000-0000000000e2", &bob_bundle, 0, NOW)
            .unwrap();

        let encrypted1 = alice
            .encrypt_message("bbbbbbbb-0000-4000-8000-0000000000e2", b"pq hello", NOW)
            .unwrap();
        assert_eq!(
            encrypted1.suite_id,
            SuiteID::PQ_RATCHET.as_u16(),
            "capable bundle must negotiate the PQ-ratchet suite"
        );
        assert_eq!(encrypted1.pq_message_epoch, 0, "no PQ epoch at bootstrap");

        let alice_identity_pub = alice.keys.identity_public_key().clone();
        let (_sid, decrypted1) = bob
            .init_receiving_session(
                "aaaaaaaa-0000-4000-8000-0000000000e1",
                &alice_identity_pub,
                &encrypted1,
                0,
                None,
                NOW,
            )
            .unwrap();
        assert_eq!(decrypted1, b"pq hello");

        // Round trip on the negotiated suite.
        let reply = bob
            .encrypt_message("aaaaaaaa-0000-4000-8000-0000000000e1", b"pq hi back", NOW)
            .unwrap();
        assert_eq!(reply.suite_id, SuiteID::PQ_RATCHET.as_u16());
        assert_eq!(
            alice
                .decrypt_message("bbbbbbbb-0000-4000-8000-0000000000e2", &reply, NOW)
                .unwrap(),
            b"pq hi back"
        );
    }

    #[test]
    fn test_client_remove_session() {
        let mut alice = TestClient::new(NOW).unwrap();
        let bob = TestClient::new(NOW).unwrap();
        alice.set_local_user_id("alice".to_string());

        let bob_bundle = bob.keys.registration_bundle();

        alice.init_session("bob", &bob_bundle, 0, NOW).unwrap();
        assert!(alice.has_session("bob"));

        // Remove session
        assert!(alice.remove_session("bob", NOW));
        assert!(!alice.has_session("bob"));
        assert_eq!(alice.active_contacts().len(), 0);
    }

    /// The private-key record restores what it recorded — the pre-rotation signed prekeys
    /// included. Two of the three restores built on it used to pass an empty history.
    #[test]
    fn test_private_keys_cfe_roundtrip_keeps_old_spks() {
        let mut client = TestClient::new(NOW).unwrap();
        client.keys.rotate_signed_prekey(NOW).unwrap();
        client.keys.rotate_signed_prekey(NOW).unwrap();

        let record = client.keys().to_record();
        let old_ids: Vec<u32> = record.old_spks.iter().map(|e| e.spk_id).collect();
        assert!(
            !old_ids.is_empty(),
            "the premise: a rotation leaves history"
        );
        assert!(
            record.old_spks.iter().all(|e| e.retired_at.is_some()),
            "a rotated-out SPK records when it retired: retention counts from there"
        );

        let restored = TestClient::from_private_keys_cfe(record.clone(), NOW).unwrap();
        let again = restored.keys().to_record();
        assert_eq!(again, record, "restore → export is the identity");
    }
}
