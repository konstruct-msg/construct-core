//! The sessions this device holds with each peer device: the current state, the previous ones, and
//! the envelope keys of both — together with the long-term keys that open new ones.
//!
//! It does no I/O: what must be saved is exported, or returned as an [`Action`].
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::crypto::keys::ClassicKeys;
use crate::crypto::messaging::double_ratchet::{
    DoubleRatchetSession, DrHealthSnapshot, EncryptedRatchetMessage, PrekeyHeader,
};
use crate::crypto::sealed_sender::book::EnvelopeBook;
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::limits::MAX_UNANSWERED_HANDSHAKE_AGE_SECS;
use crate::orchestration::actions::{Action, SecureStoreSlot};
use crate::orchestration::clock::{Clock, system_clock};
use crate::utils::diagnostics::id_prefix;
use crate::wire_payload::WireMessage;

mod envelopes;
mod opening;
mod record;

pub use opening::{OpenRefusal, SPK_EPOCH_REGRESSED, SpkEpochRegressed};
pub use record::SESSION_PREDATES_ENVELOPE;

// ── Constants ─────────────────────────────────────────────────────────────────

/// How many states a device's record keeps besides the current one.
///
/// A previous state exists for the messages the peer sent before it saw the state that replaced
/// it: both sides opening at once, or a reopen crossing the peer's traffic. That is one or two
/// states in practice; three leaves room for a reopen during a crossing. libsignal keeps three too
/// (`MAX_ARCHIVED_SESSIONS`, `consts.rs`, main 0abcfd40).
/// Each one kept is chain keys kept — see `PREVIOUS_STATE_TTL_SECONDS`.
pub const MAX_PREVIOUS_STATES: usize = 3;

/// How long a replaced state is kept, from the moment it was replaced.
///
/// Long enough for what the peer sent on it before it learned of the replacement to reach us —
/// including a peer that was offline when we reopened and comes back with an outbox — and no
/// longer: until it is dropped, a compromise of this device also exposes whatever is still in
/// flight on it. A week; Signal has no bound but the count.
pub const PREVIOUS_STATE_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;

/// One Double Ratchet state with one device.
type HeldSession = DoubleRatchetSession<ClassicSuiteProvider>;

/// A state a newer one replaced with the same device, kept to decrypt what is still in flight on
/// it (`decisions/sessions-renew-by-sending.md`).
struct PreviousState {
    session: HeldSession,
    /// Unix seconds when it stopped being current.
    retired_at: u64,
    /// Retired because the peer could not read it (`retire_current`). It still decrypts what
    /// arrives on it, and is never made current again: our next message on it would fail the
    /// same way, so the next send opens a new state instead.
    held_back: bool,
}

/// Which state held with a device a ratchet key belongs to, as a sending key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatchetKeyOwner {
    /// The current state sends with it: what the peer could not read is what we send now.
    Current,
    /// A state already replaced — whatever the peer could not read, we no longer send on it.
    Previous,
    /// No state held. Nothing of ours to retire.
    Unknown,
}

// ── Result types ──────────────────────────────────────────────────────────────

/// Returned by `decrypt_message`.
#[derive(Debug, Clone)]
pub struct DecryptResult {
    pub plaintext: Vec<u8>,
    /// Actions the platform must execute after successful decryption.
    pub actions: Vec<Action>,
}

// ── SessionLifecycleManager ───────────────────────────────────────────────────

pub struct SessionLifecycleManager {
    keys: ClassicKeys,
    /// This device's id, which every session binds into its associated data. Empty until the
    /// platform knows it (`set_my_user_id`).
    my_user_id: String,
    /// Device → the state messages to it are written on.
    current: HashMap<String, HeldSession>,
    /// Device → the states its current one replaced, newest first. Part of the device's session
    /// record: saved and loaded with the current state (`export_session_bytes_for`).
    previous: HashMap<String, Vec<PreviousState>>,
    /// The envelope keys of every state held, and for a while of those that are gone
    /// (`crypto::sealed_sender::book`).
    envelopes: EnvelopeBook,
    /// Device → SHA-256 of the hybrid identity key it presented the first time a session to it
    /// was opened. The bundle binds that key to the device only by an Ed25519 cross-signature, so
    /// the pin is what a quantum adversary cannot get past — see `pq_prekey_plan`.
    hybrid_identity_pins: BTreeMap<String, [u8; 32]>,
    /// Device → SHA-256 of the KEM identity key its first message named the first time it opened
    /// a session to us (decisions/responder-authenticates-initiator-by-kem.md). The responder's
    /// counterpart of `hybrid_identity_pins`: what a quantum adversary holding the device's X25519
    /// key and a forged server certificate still cannot present.
    kem_identity_pins: BTreeMap<String, [u8; 32]>,
    /// Device → the highest SPK rotation epoch a bundle of that device has been admitted with.
    /// A bundle below it is a replay — an old bundle served again, its one-time prekey possibly
    /// already spent — and is refused (`spk_epoch_regression`). Per device, since the bundle
    /// names one: keyed by account, as iOS kept it until 2026-10-20, a peer's second device
    /// compared against the first's counter — a false refusal one way, a weakened check the
    /// other (TODO 176). Epoch 0 is a server that has not migrated, and claims nothing.
    spk_epochs: BTreeMap<String, u32>,
    clock: Arc<dyn Clock>,
    /// How late messages arrive, for this process (PQR-4). Diagnostics only.
    reorder_stats: super::ReorderStats,
}

impl SessionLifecycleManager {
    /// A device with `keys` and no sessions. `my_user_id` is its device id.
    pub fn new(keys: ClassicKeys, my_user_id: String) -> Self {
        Self::new_with_clock(keys, my_user_id, system_clock())
    }

    pub fn new_with_clock(keys: ClassicKeys, my_user_id: String, clock: Arc<dyn Clock>) -> Self {
        Self {
            keys,
            my_user_id,
            current: HashMap::new(),
            previous: HashMap::new(),
            envelopes: EnvelopeBook::new(),
            hybrid_identity_pins: BTreeMap::new(),
            kem_identity_pins: BTreeMap::new(),
            spk_epochs: BTreeMap::new(),
            reorder_stats: super::ReorderStats::default(),
            clock,
        }
    }

    // ── Session queries ───────────────────────────────────────────────────────

    pub fn has_active_session(&self, contact_id: &str) -> bool {
        self.current.contains_key(contact_id)
    }

    /// Which session is active for `contact_id` — `None` when there is none. Two answers that
    /// differ name two different ratchets, which `has_active_session` cannot tell apart.
    pub fn active_session_id(&self, contact_id: &str) -> Option<String> {
        self.current
            .get(contact_id)
            .map(|session| session.session_id().to_string())
    }

    pub(super) fn active_session_suite(&self, contact_id: &str) -> Option<crate::crypto::SuiteID> {
        self.current.get(contact_id).map(HeldSession::suite_id)
    }

    pub(super) fn active_session_health(&self, contact_id: &str) -> Option<DrHealthSnapshot> {
        self.current
            .get(contact_id)
            .map(HeldSession::health_snapshot)
    }

    pub(super) fn active_contacts(&self) -> Vec<String> {
        self.current.keys().cloned().collect()
    }

    pub fn my_user_id(&self) -> &str {
        &self.my_user_id
    }

    /// Remove all local session lifecycle state for a contact that the
    /// platform deliberately forgot.
    ///
    /// This is a local deletion boundary, not a protocol reset. It must not
    /// archive or send END_SESSION; it only prevents stale local state from
    /// steering the next add.
    pub fn forget_contact_state(&mut self, contact_id: &str) {
        let now = self.now_secs();
        self.current.remove(contact_id);
        self.previous.remove(contact_id);
        // The pairs stay, retired: the peer may still be writing on what we just forgot, and they
        // are how it is named and answered (`crypto::sealed_sender::book`).
        self.envelopes.retire_device(contact_id, now);
        self.envelopes.prune(now);
        // Forgetting a contact is the person's decision to start over with it, and this is
        // local state about that contact like the rest.
        self.hybrid_identity_pins.remove(contact_id);
        self.kem_identity_pins.remove(contact_id);
        self.spk_epochs.remove(contact_id);
    }

    /// Now, by the injected clock (unix seconds).
    pub fn now_secs(&self) -> u64 {
        self.clock.now_secs()
    }

    /// The hybrid identity key pinned for `device_id`, if a session to it was ever opened.
    pub fn pinned_hybrid_identity(&self, device_id: &str) -> Option<&[u8; 32]> {
        self.hybrid_identity_pins.get(device_id)
    }

    /// The KEM identity key pinned for `device_id`, if it ever opened a session to us.
    pub fn pinned_kem_identity(&self, device_id: &str) -> Option<&[u8; 32]> {
        self.kem_identity_pins.get(device_id)
    }

    /// Set this device's id, after registration or login. Until then nothing is opened, and a
    /// restored current state is neither written nor read on.
    pub fn set_my_user_id(&mut self, user_id: String) {
        self.my_user_id = user_id;
    }

    /// The device's long-term keys, and what it does with them.
    pub(super) fn keys(&self) -> &ClassicKeys {
        &self.keys
    }

    pub(super) fn keys_mut(&mut self) -> &mut ClassicKeys {
        &mut self.keys
    }

    fn ensure_my_user_id_set(&self) -> Result<(), String> {
        if self.my_user_id.is_empty() {
            return Err(
                "this device's id is not set — call set_my_user_id() after login or registration"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The current state with `contact_id`, to write or read on.
    fn usable_session(&mut self, contact_id: &str) -> Result<&mut HeldSession, String> {
        self.ensure_my_user_id_set()?;
        self.current
            .get_mut(contact_id)
            .ok_or_else(|| format!("No session with contact: {contact_id}"))
    }

    // ── Decrypt ───────────────────────────────────────────────────────────────

    /// Decrypt a received message on the session with `contact_id`.
    pub(super) fn open_message(
        &mut self,
        contact_id: &str,
        wire: &WireMessage,
    ) -> Result<Vec<u8>, String> {
        let message = EncryptedRatchetMessage::from_wire(wire)?;
        self.decrypt_ratchet_message(contact_id, &message)
    }

    /// `open_message`, and the save of the advanced session the platform executes.
    pub fn decrypt_message(
        &mut self,
        contact_id: &str,
        wire: &WireMessage,
    ) -> Result<DecryptResult, String> {
        let plaintext = self.open_message(contact_id, wire)?;

        let session_bytes = self.export_session_bytes_for(contact_id)?;
        let actions = vec![Action::SaveToSecureStore {
            slot: SecureStoreSlot::Session {
                contact_id: contact_id.to_string(),
            },
            data: session_bytes.into(),
        }];

        Ok(DecryptResult { plaintext, actions })
    }

    // ── Encrypt ───────────────────────────────────────────────────────────────

    /// Encrypt on the current state; with it, the handshake header that state still sends.
    pub(super) fn encrypt_with_prekey_header(
        &mut self,
        contact_id: &str,
        plaintext: &[u8],
    ) -> Result<(EncryptedRatchetMessage, Option<PrekeyHeader>), String> {
        let now = self.now_secs();
        self.usable_session(contact_id)?
            .encrypt_with_prekey_header(plaintext, now)
    }

    /// Retire an unanswered current state at or past the handshake age limit.
    pub(super) fn retire_stale_handshake(&mut self, contact_id: &str) -> bool {
        let now = self.now_secs();
        let stale = self.current.get(contact_id).is_some_and(|session| {
            session.is_sending_first_flights()
                && self
                    .envelopes
                    .first_flight_of_session(session.session_id())
                    .is_some_and(|filed| {
                        now.saturating_sub(filed.handshake_at) >= MAX_UNANSWERED_HANDSHAKE_AGE_SECS
                    })
        });
        stale && self.retire_current(contact_id)
    }

    // ── Previous states ───────────────────────────────────────────────────────

    /// Decrypt `msg` on any state held with `contact_id`: the current one, then each previous
    /// one, newest first. A previous state that decrypts becomes current and the current one
    /// takes its place among the previous — the peer is talking on it, so it is the one to answer
    /// on. This is what makes two sides that opened at once converge: each holds both states, and
    /// the first message either reads picks one for both.
    ///
    /// A failed attempt changes nothing (`DoubleRatchetSession::decrypt` works on a copy and keeps it
    /// only on success). A key already consumed in any state is a duplicate, reported as that
    /// state's `MESSAGE_KEY_CONSUMED` without trying further, and never promotes a state.
    ///
    /// The error, when nothing decrypts, is the current state's — the one a platform log is
    /// about — or "no active session" when there is none.
    pub fn decrypt_ratchet_message(
        &mut self,
        contact_id: &str,
        msg: &EncryptedRatchetMessage,
    ) -> Result<Vec<u8>, String> {
        use crate::crypto::messaging::double_ratchet::MESSAGE_KEY_CONSUMED;

        // The answer to our KEM identity key, when the message carries one: a responder's reply
        // until we have proved ourselves. The state it applies to — current or previous — decides
        // whether it is used (`IdentityProof::AwaitingAnswer`); decapsulating is cheap and never
        // fails on a foreign ciphertext, so it is done once, up front.
        let identity_secret = self.identity_answer_secret(msg)?;
        let identity_secret = identity_secret.as_ref().map(|s| s.expose());
        let now = self.now_secs();

        let mut current_error = None;
        let current_before = self.active_session_health(contact_id);
        if let Some(before) = &current_before {
            let read = self.usable_session(contact_id).and_then(|session| {
                let plaintext = session.decrypt_with_identity_secret(msg, identity_secret, now)?;
                Ok((plaintext, session.health_snapshot()))
            });
            match read {
                Ok((plaintext, after)) => {
                    self.reorder_stats
                        .record_decrypted(before, &after, msg.pq_message_epoch);
                    self.close_first_flights(contact_id);
                    return Ok(plaintext);
                }
                Err(e) if e.starts_with(MESSAGE_KEY_CONSUMED) => return Err(e),
                Err(e) => current_error = Some(e),
            }
        }

        self.prune_previous(contact_id);
        let states = self.previous.get_mut(contact_id);
        let mut decrypted = None;
        if let Some(states) = states {
            for (index, state) in states.iter_mut().enumerate() {
                let before = state.session.health_snapshot();
                match state
                    .session
                    .decrypt_with_identity_secret(msg, identity_secret, now)
                {
                    Ok(plaintext) => {
                        self.reorder_stats.record_decrypted(
                            &before,
                            &state.session.health_snapshot(),
                            msg.pq_message_epoch,
                        );
                        decrypted = Some((index, plaintext));
                        break;
                    }
                    Err(e) if e.starts_with(MESSAGE_KEY_CONSUMED) => return Err(e),
                    Err(_) => {}
                }
            }
        }

        let Some((index, plaintext)) = decrypted else {
            self.reorder_stats
                .record_failed(current_before.as_ref(), msg.pq_message_epoch);
            return Err(
                current_error.unwrap_or_else(|| format!("No active session for {}", contact_id))
            );
        };
        if self.previous[contact_id][index].held_back {
            // Read, and left where it is: the peer said it cannot read this state.
            return Ok(plaintext);
        }
        let promoted = self
            .previous
            .get_mut(contact_id)
            .expect("the state that decrypted is held")
            .remove(index);
        tracing::warn!(
            target: "crypto::lifecycle",
            contact_id = %contact_id,
            session_id = %id_prefix(promoted.session.session_id()),
            "a previous state decrypted — promoted to current"
        );
        self.install_current(contact_id, promoted.session);
        self.close_first_flights(contact_id);
        Ok(plaintext)
    }

    /// How late messages have arrived since the process started (PQR-4).
    pub fn reorder_stats(&self) -> super::ReorderStats {
        self.reorder_stats
    }

    fn identity_answer_secret(
        &self,
        msg: &EncryptedRatchetMessage,
    ) -> Result<Option<crate::crypto::SecretBytes>, String> {
        msg.identity_proof_ciphertext
            .as_deref()
            .map(|ct| {
                self.keys()
                    .kem_identity_decapsulate(ct)
                    .map_err(|e| e.to_string())
            })
            .transpose()
    }

    /// Make `session` the current state with `contact_id`; the state it replaces, if any, becomes
    /// the newest previous one.
    fn install_current(&mut self, contact_id: &str, session: HeldSession) {
        // Current first: `retire` keeps the envelope pairs of the states held at that moment.
        if let Some(replaced) = self.current.insert(contact_id.to_string(), session) {
            self.retire(contact_id, replaced);
        }
    }

    /// Keep `session`, no longer current, as the newest previous state.
    fn retire(&mut self, contact_id: &str, session: HeldSession) {
        let retired_at = self.clock.now_secs();
        self.previous
            .entry(contact_id.to_string())
            .or_default()
            .insert(
                0,
                PreviousState {
                    session,
                    retired_at,
                    held_back: false,
                },
            );
        self.prune_previous(contact_id);
    }

    /// Drop only the current ratchet, without archiving it. Its retired envelope pair and
    /// all other contact state stay in place.
    pub(super) fn remove_current(&mut self, contact_id: &str) -> bool {
        let Some(session) = self.current.remove(contact_id) else {
            return false;
        };
        let now = self.now_secs();
        self.envelopes.retire_session(session.session_id(), now);
        true
    }

    /// Retire the current state because the peer could not read it: it becomes the newest
    /// previous state, held back from promotion, and the device has no current state until the
    /// next send opens one. True when there was a current state to retire.
    ///
    /// Signal's `archiveCurrentState`, with the hold added: there a late message on the archived
    /// state promotes it back, and the next reply goes out on the state the peer just said it
    /// cannot read.
    pub fn retire_current(&mut self, contact_id: &str) -> bool {
        let Some(session) = self.current.remove(contact_id) else {
            return false;
        };
        self.retire(contact_id, session);
        if let Some(newest) = self
            .previous
            .get_mut(contact_id)
            .and_then(|s| s.first_mut())
        {
            newest.held_back = true;
        }
        true
    }

    /// Whose sending key `key` is among the states held with `contact_id`.
    pub fn ratchet_key_owner(&self, contact_id: &str, key: &[u8]) -> RatchetKeyOwner {
        if let Some(current) = self.current.get(contact_id)
            && current.sending_ratchet_key() == key
        {
            return RatchetKeyOwner::Current;
        }
        let previous = self.previous.get(contact_id).is_some_and(|states| {
            states
                .iter()
                .any(|s| s.session.sending_ratchet_key() == key)
        });
        if previous {
            RatchetKeyOwner::Previous
        } else {
            RatchetKeyOwner::Unknown
        }
    }

    /// Drop the previous states past `PREVIOUS_STATE_TTL_SECONDS` or beyond `MAX_PREVIOUS_STATES`.
    fn prune_previous(&mut self, contact_id: &str) {
        let now = self.clock.now_secs();
        let Some(states) = self.previous.get_mut(contact_id) else {
            return;
        };
        states.retain(|s| now.saturating_sub(s.retired_at) < PREVIOUS_STATE_TTL_SECONDS);
        states.truncate(MAX_PREVIOUS_STATES);
        let mut held: Vec<String> = states
            .iter()
            .map(|s| s.session.session_id().to_string())
            .collect();
        if states.is_empty() {
            self.previous.remove(contact_id);
        }
        // A state pruned here takes its ratchet; its envelope pair is retired, not removed.
        if let Some(current) = self.current.get(contact_id) {
            held.push(current.session_id().to_string());
        }
        self.envelopes.retire_device_except(contact_id, &held, now);
        self.envelopes.prune(now);
    }

    /// How many previous states the record with `contact_id` holds.
    pub fn previous_state_count(&self, contact_id: &str) -> usize {
        self.previous.get(contact_id).map_or(0, Vec::len)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// What the orchestrator's tests look at and set up directly.
#[cfg(test)]
impl SessionLifecycleManager {
    pub(super) fn current_session(&self, contact_id: &str) -> &HeldSession {
        &self.current[contact_id]
    }

    pub(super) fn set_current_session(&mut self, contact_id: &str, session: HeldSession) {
        self.current.insert(contact_id.to_string(), session);
    }

    /// The highest SPK rotation epoch admitted from `device_id`, if any.
    pub(super) fn known_spk_epoch(&self, device_id: &str) -> Option<u32> {
        self.spk_epochs.get(device_id).copied()
    }

    pub(super) fn envelopes(&self) -> &EnvelopeBook {
        &self.envelopes
    }

    pub(super) fn envelopes_mut(&mut self) -> &mut EnvelopeBook {
        &mut self.envelopes
    }
}

#[cfg(test)]
mod tests;
