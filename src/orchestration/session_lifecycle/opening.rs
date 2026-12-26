//! Opening a session: from the peer's fetched bundle, or from its first message.
//!
//! The new state is built whole — the handshake header it sends, or the answer to the initiator's
//! KEM identity key — before anything here changes. Only then is it made current; the state it
//! replaces becomes a previous one. A refused open leaves the record, the pins and the prekeys as
//! they were.

use super::SessionLifecycleManager;
use crate::crypto::handshake::PqxdhInput;
use crate::crypto::handshake::x3dh::{X3DHPublicKeyBundle, stale_prekey_age_secs};
use crate::crypto::kyber_prekey_auth::PqAuthentication;
use crate::crypto::messaging::double_ratchet::{EncryptedRatchetMessage, PrekeyHeader};
use crate::crypto::pq_x3dh::{MLKEMEncapsulation, mlkem1024_encapsulate};
use crate::crypto::sealed_sender::first_flight::{self, FirstFlightKey};
use crate::crypto::session_api::{OpenedSession, open_as_initiator, open_as_responder};
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::crypto::{SecretBytes, SuiteID};
use crate::limits::SPK_MAX_AGE_SECS;
use crate::orchestration::pq_prekey_plan::{
    KyberPrekeyOffer, PqxdhContext, PqxdhOffer, PqxdhRefusal, kem_identity_fingerprint, plan_pqxdh,
};
use crate::orchestration::session_bundle::KyberBundleKeys;
use crate::wire_payload::WireMessage;

/// Why a bundle opened no session. `Display` is the text `OPEN_SESSION_REFUSED` carries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenRefusal {
    /// PQXDH v2 is mandatory and this bundle yields no Kyber prekey this device can trust.
    #[error("PQ_REQUIRED: {reason:?} — no session opened to device {contact_id}")]
    PqRequired {
        reason: PqxdhRefusal,
        contact_id: String,
    },
    #[error("{0}")]
    Other(String),
}

impl From<String> for OpenRefusal {
    fn from(message: String) -> Self {
        OpenRefusal::Other(message)
    }
}

/// The error prefix a refused bundle's reason starts with on the event path
/// (`OPEN_SESSION_REFUSED`), beside `PQ_REQUIRED`.
pub const SPK_EPOCH_REGRESSED: &str = "SPK_EPOCH_REGRESSED";

/// A bundle whose SPK rotation epoch is below the one already admitted from the same device —
/// an old bundle served again (TODO 176).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpkEpochRegressed {
    pub received: u32,
    pub known: u32,
}

impl std::fmt::Display for SpkEpochRegressed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{SPK_EPOCH_REGRESSED}: the bundle's SPK rotation epoch {} is below the {} already \
             admitted from this device",
            self.received, self.known
        )
    }
}

/// What a session opened from the peer's first message gave.
pub(in crate::orchestration) struct OpenedByPeer {
    /// The first message, decrypted; it cannot be decrypted again.
    pub(in crate::orchestration) plaintext: Vec<u8>,
    /// A Kyber one-time prekey was spent: the Kyber prekeys must be saved.
    pub(in crate::orchestration) kyber_prekey_burned: bool,
}

impl SessionLifecycleManager {
    /// Open a session to `contact_id` from its bundle — PQXDH v2.
    ///
    /// `allow_stale` relaxes the signed prekeys' age and nothing else, to reach a peer offline too
    /// long to rotate them (`stale-peer-reachability`): the handshake still checks the signature.
    pub(in crate::orchestration) fn open_from_bundle(
        &mut self,
        contact_id: &str,
        bundle: &X3DHPublicKeyBundle,
        kyber: &KyberBundleKeys,
        allow_stale: bool,
    ) -> Result<(), OpenRefusal> {
        // Before anything is spent on it: a bundle that goes back behind what this device has
        // admitted from the peer is a replay, whoever asked for the open (TODO 176).
        let spk_epoch = bundle.spk_rotation_epoch;
        if let Some(regressed) = self.spk_epoch_regression(contact_id, spk_epoch) {
            return Err(regressed.to_string().into());
        }

        let now = self.now_secs();
        let choice = plan_pqxdh(
            &pqxdh_offer(&bundle.verifying_key, kyber),
            &PqxdhContext {
                now,
                pinned_hybrid_identity: self.pinned_hybrid_identity(contact_id),
            },
        )
        .map_err(|reason| OpenRefusal::PqRequired {
            reason,
            contact_id: contact_id.to_string(),
        })?;
        // Any other reason — none offered, too old — is an ordinary bundle.
        if let Some(PqxdhRefusal::KyberSignatureInvalid | PqxdhRefusal::HybridSignatureInvalid) =
            choice.one_time_prekey_rejected
        {
            tracing::error!(
                target: "crypto::security",
                contact_id = %contact_id,
                "Kyber one-time prekey signature does not verify — using the signed prekey"
            );
        }

        let enc = mlkem1024_encapsulate(&choice.kyber_public)
            .map_err(|e| format!("PQXDH_ENCAPSULATION_FAILED: {e}"))?;
        let kem_identity = self
            .keys
            .kem_identity_public()
            .map_err(|e| format!("KEM_IDENTITY_UNAVAILABLE: {e}"))?;
        self.ensure_my_user_id_set()?;
        if !allow_stale
            && let Some(age) =
                stale_prekey_age_secs(bundle.spk_uploaded_at, bundle.kyber_spk_uploaded_at, now)
        {
            return Err(format!(
                "SPK bundle is stale: age={age}s > max={SPK_MAX_AGE_SECS}s — peer should rotate \
                 their keys"
            )
            .into());
        }

        let mut opened = open_as_initiator(
            self.keys.identity_secret_key(),
            bundle,
            contact_id.to_string(),
            self.my_user_id.clone(),
            &PqxdhInput {
                shared_secret: enc.shared_secret.expose(),
                kyber_public: &choice.kyber_public,
                kem_ciphertext: &enc.ciphertext,
                initiator_kem_identity: &kem_identity,
            },
            now,
        )?;
        opened.ratchet.start_initiator_first_flight(PrekeyHeader {
            one_time_prekey_id: bundle.one_time_prekey_id.unwrap_or(0),
            kyber_prekey_id: choice.kyber_prekey_id,
            kem_ciphertext: enc.ciphertext.clone(),
            kem_identity,
        });

        self.pin_hybrid_identity(contact_id, choice.hybrid_identity_fingerprint);
        self.note_spk_epoch(contact_id, spk_epoch);
        self.install_opened(
            contact_id,
            opened,
            &enc.ciphertext,
            enc.shared_secret.expose(),
            now,
        );
        Ok(())
    }

    /// Open a session from the peer's first message, against `remote_identity` — the key a checked
    /// sender certificate named. It is the one thing the responder side of X3DH takes from the
    /// peer.
    pub(in crate::orchestration) fn open_from_first_message(
        &mut self,
        contact_id: &str,
        remote_identity: &[u8],
        first: &WireMessage,
    ) -> Result<OpenedByPeer, String> {
        let message = EncryptedRatchetMessage::from_wire(first)?;
        let kyber_prekey_id = first.kyber_otpk_id;
        let kem_ciphertext = first.kem_ciphertext.as_deref().unwrap_or_default();
        let (kyber_public, shared) =
            self.responder_kem(message.suite_id, kyber_prekey_id, kem_ciphertext)?;
        let (kem_identity, answer) =
            self.admit_kem_identity(contact_id, first.kem_identity.as_deref())?;
        self.ensure_my_user_id_set()?;

        let now = self.now_secs();
        let (mut opened, plaintext) = self.ratchet_from_first_message(
            contact_id,
            remote_identity,
            &message,
            first.one_time_prekey_id,
            &PqxdhInput {
                shared_secret: shared.expose(),
                kyber_public: &kyber_public,
                kem_ciphertext,
                initiator_kem_identity: kem_identity,
            },
            now,
        )?;
        opened
            .ratchet
            .answer_initiator_identity(answer.shared_secret.expose(), answer.ciphertext)
            .map_err(|e| format!("KEM_IDENTITY_ANSWER_FAILED: {e}"))?;
        opened.ratchet.mark_pqxdh_v2(PqAuthentication::Received);

        // Nothing below fails. The one-time prekeys are burned only here: a damaged or mis-filed
        // carrier must leave them to the right one (`KeyManager::peek_one_time_prekey`).
        self.keys.consume_one_time_prekey(first.one_time_prekey_id);
        let kyber_prekey_burned = self.keys.consume_kyber_one_time_prekey(kyber_prekey_id);
        // The first message decrypted under a root key bound to this key: only now is it worth
        // pinning — as the initiator pins a hybrid key only after X3DH verified it.
        self.pin_kem_identity(contact_id, kem_identity_fingerprint(kem_identity));
        // Later first flights open with the handshake's key, even if they name the prekey just
        // burned.
        self.install_opened(contact_id, opened, kem_ciphertext, shared.expose(), now);
        Ok(OpenedByPeer {
            plaintext,
            kyber_prekey_burned,
        })
    }

    /// Run the responder's handshake with each signed prekey the sender may have written to, and
    /// decrypt the first message. Changes nothing.
    fn ratchet_from_first_message(
        &self,
        contact_id: &str,
        remote_identity: &[u8],
        message: &EncryptedRatchetMessage,
        one_time_prekey_id: u32,
        pq: &PqxdhInput<'_>,
        now: u64,
    ) -> Result<(OpenedSession<ClassicSuiteProvider>, Vec<u8>), String> {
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
        let remote_identity = remote_identity.to_vec();
        let mut tried = 0;
        let mut last_err = String::new();
        self.keys
            .signed_prekeys()
            .find_map(|prekey| {
                tried += 1;
                open_as_responder(
                    self.keys.identity_secret_key(),
                    &prekey.key_pair.0,
                    one_time_prekey,
                    &remote_identity,
                    message,
                    contact_id.to_string(),
                    self.my_user_id.clone(),
                    pq,
                    now,
                )
                .map_err(|e| last_err = e)
                .ok()
            })
            .ok_or_else(|| format!("All {tried} prekey(s) failed. Last error: {last_err}"))
    }

    /// File the envelope keys and the first-flight key of a session just opened, and make it
    /// current. Every first flight of its handshake is sealed and opened with that key until each
    /// side has answered.
    fn install_opened(
        &mut self,
        contact_id: &str,
        opened: OpenedSession<ClassicSuiteProvider>,
        kem_ciphertext: &[u8],
        kem_secret: &[u8],
        now: u64,
    ) {
        let session_id = opened.ratchet.session_id();
        self.envelopes
            .register(contact_id, session_id, opened.envelope_keys);
        self.envelopes.set_first_flight(
            session_id,
            first_flight::ciphertext_hash(kem_ciphertext),
            FirstFlightKey::from_kem_secret(kem_secret),
            now,
        );
        self.install_current(contact_id, opened.ratchet);
    }

    /// PQXDH v2 responder: the ML-KEM part of a first message, decapsulated with our own Kyber
    /// prekey. Returns the Kyber public key and the shared secret for `PqxdhInput`.
    ///
    /// A first message without a ciphertext comes from a build this one does not talk to
    /// (`PQXDH_REQUIRED`). A prekey this device no longer
    /// holds — a one-time key already burned, a signed prekey past its 14 days — means the
    /// session cannot be derived at all (`PQXDH_KEY_UNAVAILABLE`).
    fn responder_kem(
        &self,
        ratchet_suite_id: u16,
        kyber_prekey_id: u32,
        kem_ciphertext: &[u8],
    ) -> Result<(Vec<u8>, SecretBytes), String> {
        if kem_ciphertext.is_empty() {
            return Err(
                "PQXDH_REQUIRED: first message without a PQXDH v2 handshake — the sender's \
                 build predates the cutover"
                    .to_string(),
            );
        }
        if ratchet_suite_id != SuiteID::PQ_RATCHET.as_u16() {
            return Err(format!(
                "PQXDH_REQUIRED: first message on suite {ratchet_suite_id}; the PQ-ratchet suite is mandatory"
            ));
        }
        self.keys
            .decapsulate_responder_kyber_prekey(kyber_prekey_id, kem_ciphertext)?
            .ok_or_else(|| {
                format!("PQXDH_KEY_UNAVAILABLE: Kyber prekey {kyber_prekey_id} is not held")
            })
    }

    /// RESPONDER: the initiator's KEM identity key, checked against the one pinned for its device,
    /// and the answer to it (`IdentityProof`). Mandatory — a first flight that names no key is
    /// refused, as one without an ML-KEM ciphertext is (decisions/responder-authenticates-initiator-by-kem.md).
    fn admit_kem_identity<'a>(
        &self,
        contact_id: &str,
        kem_identity: Option<&'a [u8]>,
    ) -> Result<(&'a [u8], MLKEMEncapsulation), String> {
        let key = kem_identity.ok_or_else(|| {
            format!(
                "KEM_IDENTITY_REQUIRED: the first message from device {contact_id} names no KEM \
                 identity key — sent by a core older than the responder's proof of the initiator"
            )
        })?;
        if let Some(pinned) = self.pinned_kem_identity(contact_id)
            && *pinned != kem_identity_fingerprint(key)
        {
            return Err(format!(
                "KEM_IDENTITY_CHANGED: device {contact_id} presented a KEM identity key other than \
                 the pinned one"
            ));
        }
        let answer =
            mlkem1024_encapsulate(key).map_err(|e| format!("KEM_IDENTITY_INVALID: {e}"))?;
        Ok((key, answer))
    }

    /// Whether a bundle of `device_id` with SPK rotation epoch `epoch` goes back behind what this
    /// device has already admitted from it. `None` admits; epoch 0 always does (a server that
    /// has not migrated). A session reset keeps the epoch: that is exactly when a replayed bundle
    /// would be offered. Only `forget_contact_state` lets it go.
    pub fn spk_epoch_regression(&self, device_id: &str, epoch: u32) -> Option<SpkEpochRegressed> {
        if epoch == 0 {
            return None;
        }
        match self.spk_epochs.get(device_id) {
            Some(&known) if epoch < known => Some(SpkEpochRegressed {
                received: epoch,
                known,
            }),
            _ => None,
        }
    }

    /// Record `epoch` as admitted from `device_id`, if it is higher than what is known.
    pub(super) fn note_spk_epoch(&mut self, device_id: &str, epoch: u32) {
        if epoch == 0 {
            return;
        }
        let known = self.spk_epochs.entry(device_id.to_string()).or_insert(0);
        *known = (*known).max(epoch);
    }

    /// Pin on first sight; an existing pin is never replaced here (a change is refused upstream).
    pub(super) fn pin_hybrid_identity(&mut self, device_id: &str, fingerprint: [u8; 32]) {
        self.hybrid_identity_pins
            .entry(device_id.to_string())
            .or_insert(fingerprint);
    }

    /// Pin on first sight; an existing pin is never replaced here (a change is refused upstream).
    fn pin_kem_identity(&mut self, device_id: &str, fingerprint: [u8; 32]) {
        self.kem_identity_pins
            .entry(device_id.to_string())
            .or_insert(fingerprint);
    }
}

/// The Kyber half of a bundle, as `plan_pqxdh` judges it.
fn pqxdh_offer<'a>(verifying_key: &'a [u8], kyber: &'a KyberBundleKeys) -> PqxdhOffer<'a> {
    fn prekey<'a>(
        id: Option<u32>,
        public: &'a Option<Vec<u8>>,
        created_at: Option<u64>,
        signature: &'a Option<Vec<u8>>,
        hybrid_signature: &'a Option<Vec<u8>>,
    ) -> Option<KyberPrekeyOffer<'a>> {
        Some(KyberPrekeyOffer {
            key_id: id.unwrap_or(0),
            public: public.as_deref().filter(|p| !p.is_empty())?,
            created_at,
            signature: signature.as_deref(),
            hybrid_signature: hybrid_signature.as_deref(),
        })
    }
    PqxdhOffer {
        verifying_key,
        hybrid_identity_key: kyber.hybrid_identity_key.as_deref(),
        hybrid_identity_signature: kyber.hybrid_identity_signature.as_deref(),
        signed_prekey: prekey(
            kyber.pre_key_id,
            &kyber.pre_key_public,
            kyber.pre_key_created_at,
            &kyber.pre_key_signature,
            &kyber.pre_key_hybrid_signature,
        ),
        one_time_prekey: prekey(
            kyber.one_time_prekey_id,
            &kyber.one_time_prekey_public,
            kyber.one_time_prekey_created_at,
            &kyber.one_time_prekey_signature,
            &kyber.one_time_prekey_hybrid_signature,
        ),
    }
}

/// Sessions as cores before PQXDH v2 left them: no handshake header, no first-flight key, no mark
/// of a KEM (`PqHandshake::None`). Records of such sessions are still on devices, so tests make
/// them. The root key is PQXDH's like any other: how it was derived is not in a record.
#[cfg(test)]
impl SessionLifecycleManager {
    pub(in crate::orchestration) fn open_classical(
        &mut self,
        contact_id: &str,
        bundle: &X3DHPublicKeyBundle,
    ) {
        let opened = open_as_initiator(
            self.keys.identity_secret_key(),
            bundle,
            contact_id.to_string(),
            self.my_user_id.clone(),
            &PqxdhInput::FIXED,
            self.now_secs(),
        )
        .unwrap();
        self.install_classical(contact_id, opened);
    }

    pub(in crate::orchestration) fn open_classical_from_first_message(
        &mut self,
        contact_id: &str,
        remote_identity: &[u8],
        first: &EncryptedRatchetMessage,
    ) -> Vec<u8> {
        let now = self.now_secs();
        let (opened, plaintext) = self
            .ratchet_from_first_message(
                contact_id,
                remote_identity,
                first,
                0,
                &PqxdhInput::FIXED,
                now,
            )
            .unwrap();
        self.install_classical(contact_id, opened);
        plaintext
    }

    fn install_classical(&mut self, contact_id: &str, opened: OpenedSession<ClassicSuiteProvider>) {
        self.envelopes.register(
            contact_id,
            opened.ratchet.session_id(),
            opened.envelope_keys,
        );
        self.install_current(contact_id, opened.ratchet);
    }
}
