//! A session as it is stored: the ratchet to `CfeSessionStateV1` and back.

use super::*;
use crate::cfe::{
    CfeLeftChainV1, CfePqChainV2, CfePqEpochChainsV2, CfePqPendingCiphertextV2,
    CfePqPendingExchangeV1, CfePqRatchetStateV2, CfePqSkippedKeyV2, CfePrekeyHeaderV1,
    CfeSessionStateV1, CfeSkippedKeyEntryV1,
};
use crate::crypto::SuiteID;
use crate::crypto::provider::CryptoProvider;
use crate::utils::diagnostics::id_prefix;
use serde_bytes::ByteBuf;
use std::collections::HashMap;

impl<P: CryptoProvider> DoubleRatchetSession<P> {
    /// The session as it is stored. The record holds every secret of the session, each wiped on
    /// drop; the platform keeps it in its secure store (Keychain, Keystore).
    pub fn to_record(&self) -> Result<CfeSessionStateV1, String> {
        let suite_id = self.suite_id.as_u16();
        let suite_id =
            u8::try_from(suite_id).map_err(|_| format!("suite_id out of range: {suite_id}"))?;
        let session_id =
            hex::decode(&self.session_id).map_err(|e| format!("invalid session_id hex: {e}"))?;
        if session_id.len() != 16 {
            return Err(format!(
                "invalid session_id length: expected 16, got {}",
                session_id.len()
            ));
        }

        Ok(CfeSessionStateV1 {
            ver: RECORD_VERSION,
            suite_id,
            contact_id: self.contact_id.clone(),
            local_uid: self.local_user_id.clone(),
            session_id: ByteBuf::from(session_id),
            rk: SecretBytes::from_slice(self.root_key.as_ref()),
            sck: SecretBytes::from_slice(self.sending_chain_key.as_ref()),
            rck: SecretBytes::from_slice(self.receiving_chain_key.as_ref()),
            scl: self.sending_chain_length,
            rcl: self.receiving_chain_length,
            psl: self.previous_sending_length,
            dh_priv: self
                .dh_ratchet_private
                .as_ref()
                .map(|k| SecretBytes::from_slice(k.as_ref())),
            dh_pub: ByteBuf::from(self.dh_ratchet_public.as_ref()),
            rdh_pub: self
                .remote_dh_public
                .as_ref()
                .map(|k| ByteBuf::from(k.as_ref())),
            skipped: self
                .skipped_message_keys
                .iter()
                .map(|(at, key)| CfeSkippedKeyEntryV1 {
                    dh_pub: ByteBuf::from(at.0.as_slice()),
                    msg_number: at.1,
                    key_bytes: SecretBytes::from_slice(key.as_ref()),
                    timestamp: self.skipped_key_timestamps.get(at).copied().unwrap_or(0),
                })
                .collect(),
            left_chains: self
                .left_receiving_chains
                .iter()
                .map(|c| CfeLeftChainV1 {
                    dh_pub: ByteBuf::from(c.remote_dh_public.as_slice()),
                    reached: c.reached,
                })
                .collect(),
            prekey_header: self.prekey_header.as_ref().map(|h| CfePrekeyHeaderV1 {
                one_time_prekey_id: h.one_time_prekey_id,
                kyber_prekey_id: h.kyber_prekey_id,
                kem_ciphertext: ByteBuf::from(h.kem_ciphertext.as_slice()),
                kem_identity: ByteBuf::from(h.kem_identity.as_slice()),
            }),
            pq_handshake: Some(self.pq_handshake.as_u8()),
            last_ratchet_at: self.last_ratchet_at,
            peer_ad_version: self.peer_ad_version,
            pq_authentication: self.pq_authentication.as_u8(),
            pq_applied: self.pq_applied,
            identity_proof_awaiting: self.identity_proof == IdentityProof::AwaitingAnswer,
            identity_proof_ciphertext: match &self.identity_proof {
                IdentityProof::Answered { ciphertext } => {
                    Some(ByteBuf::from(ciphertext.as_slice()))
                }
                _ => None,
            },
            pqr: self.suite_id.is_pq_ratchet().then(|| self.pq_record()),
            // The ratchet knows only itself; the record's previous states are the lifecycle
            // manager's, which attaches them (`SessionLifecycleManager::export_session_bytes_for`).
            previous: Vec::new(),
            retired: None,
        })
    }

    fn pq_record(&self) -> CfePqRatchetStateV2 {
        let mut skipped: Vec<_> = self
            .pq_skipped_keys
            .iter()
            .map(|(at, key)| CfePqSkippedKeyV2 {
                epoch: at.0,
                index: at.1,
                key: key.clone(),
                at: self.pq_skipped_key_timestamps.get(at).copied().unwrap_or(0),
            })
            .collect();
        skipped.sort_by_key(|s| (s.epoch, s.index));
        CfePqRatchetStateV2 {
            is_initiator: self.is_pq_initiator,
            current_epoch: self.current_pq_epoch,
            chains: self
                .pq_chains
                .iter()
                .map(PqEpochChains::to_record)
                .collect(),
            skipped,
            pending_exchange: self
                .pending_pq_exchange
                .as_ref()
                .map(|ex| CfePqPendingExchangeV1 {
                    epoch: ex.epoch,
                    public: ByteBuf::from(ex.keypair.public.as_slice()),
                    secret: SecretBytes::from_slice(&ex.keypair.secret),
                }),
            pending_ciphertext: self.pending_pq_ciphertext.as_ref().map(|p| {
                CfePqPendingCiphertextV2 {
                    epoch: p.epoch,
                    ek_hash: ByteBuf::from(p.ek_hash),
                    ciphertext: ByteBuf::from(p.ciphertext.as_slice()),
                    chains: p.chains.to_record(),
                }
            }),
            pending_since: self.pq_pending_since,
            epoch_since: self.pq_epoch_since,
            turns_since_mix: self.pq_turns_since_mix,
        }
    }

    /// The session a record holds. `previous` and `retired` are the lifecycle manager's and are
    /// not read here. Skipped keys that are too old at `now` are dropped.
    pub fn from_record(record: CfeSessionStateV1, now: u64) -> Result<Self, String> {
        if record.ver != RECORD_VERSION {
            return Err(format!(
                "session state version {} is not supported (this core reads {RECORD_VERSION})",
                record.ver
            ));
        }
        let suite_id = SuiteID::new(u16::from(record.suite_id))
            .map_err(|e| format!("Invalid suite_id in the session record: {e}"))?;

        let mut skipped_message_keys = HashMap::with_capacity(record.skipped.len());
        let mut skipped_key_timestamps = HashMap::with_capacity(record.skipped.len());
        for entry in record.skipped {
            let at = (entry.dh_pub.into_vec(), entry.msg_number);
            skipped_key_timestamps.insert(at.clone(), entry.timestamp);
            skipped_message_keys.insert(at, P::aead_key_from_bytes(entry.key_bytes.into_vec()));
        }

        let mut session = Self {
            suite_id,
            root_key: P::aead_key_from_bytes(record.rk.into_vec()),
            sending_chain_key: P::aead_key_from_bytes(record.sck.into_vec()),
            sending_chain_length: record.scl,
            receiving_chain_key: P::aead_key_from_bytes(record.rck.into_vec()),
            receiving_chain_length: record.rcl,
            dh_ratchet_private: record
                .dh_priv
                .map(|k| P::kem_private_key_from_bytes(k.into_vec())),
            dh_ratchet_public: P::kem_public_key_from_bytes(record.dh_pub.into_vec()),
            remote_dh_public: record
                .rdh_pub
                .map(|k| P::kem_public_key_from_bytes(k.into_vec())),
            previous_sending_length: record.psl,
            skipped_message_keys,
            skipped_key_timestamps,
            left_receiving_chains: record
                .left_chains
                .into_iter()
                .map(|c| LeftReceivingChain {
                    remote_dh_public: c.dh_pub.into_vec(),
                    reached: c.reached,
                })
                .collect(),
            prekey_header: record.prekey_header.map(|h| PrekeyHeader {
                one_time_prekey_id: h.one_time_prekey_id,
                kyber_prekey_id: h.kyber_prekey_id,
                kem_ciphertext: h.kem_ciphertext.into_vec(),
                kem_identity: h.kem_identity.into_vec(),
            }),
            pq_handshake: record
                .pq_handshake
                .map(PqHandshake::from_u8)
                .unwrap_or_else(|| PqHandshake::legacy(record.pq_applied)),
            // The PQ ratchet state is restored below, after validation; these defaults stand for
            // sessions without one and for a record whose PQ state is refused.
            pq_turns_since_mix: 0,
            is_pq_initiator: false,
            current_pq_epoch: 0,
            pq_chains: Vec::new(),
            pq_skipped_keys: HashMap::new(),
            pq_skipped_key_timestamps: HashMap::new(),
            pending_pq_exchange: None,
            pending_pq_ciphertext: None,
            pq_pending_since: 0,
            // A record without the field reads as an epoch of unknown age: old, so the initiator
            // proposes a new one on its next send rather than trusting an age it cannot know.
            pq_epoch_since: 0,
            session_id: hex::encode(&record.session_id),
            contact_id: record.contact_id,
            local_user_id: record.local_uid,
            last_ratchet_at: record.last_ratchet_at,
            peer_ad_version: record.peer_ad_version.max(AD_VERSION_LEGACY),
            pq_authentication: PqAuthentication::from_u8(record.pq_authentication),
            pq_applied: record.pq_applied,
            // Both set is not a state the ratchet produces; the answer wins, since dropping it
            // would leave the initiator unable to read the reply.
            identity_proof: match record.identity_proof_ciphertext {
                Some(ciphertext) => IdentityProof::Answered {
                    ciphertext: ciphertext.into_vec(),
                },
                None if record.identity_proof_awaiting => IdentityProof::AwaitingAnswer,
                None => IdentityProof::None,
            },
        };

        session.restore_pq_record(record.pqr);

        // A session dormant for weeks would otherwise carry expired keys in memory until the
        // next 100-message boundary.
        session.evict_skipped_keys_older_than(crate::limits::MAX_SKIPPED_MESSAGE_AGE_SECONDS, now);

        Ok(session)
    }

    /// Restore the sparse-PQ-ratchet sub-state from a record.
    ///
    /// Degrade-not-fail: a structurally invalid PQ state (corrupted blob) is
    /// dropped with a warning instead of failing the whole session restore —
    /// losing one feature's state beats losing the session. The degraded
    /// session still decrypts epoch-0 traffic; peer messages tagged with a PQ
    /// epoch then fail loudly at decrypt ("epoch secret unavailable") rather
    /// than silently skipping the mix.
    fn restore_pq_record(&mut self, pq: Option<CfePqRatchetStateV2>) {
        if !self.suite_id.is_pq_ratchet() {
            if pq.is_some() {
                tracing::warn!(
                    target: "crypto::double_ratchet",
                    "ignoring PQ ratchet state on a non-PQ-ratchet session blob"
                );
            }
            return;
        }
        let Some(pq) = pq else {
            tracing::warn!(
                target: "crypto::double_ratchet",
                "PQ-ratchet session blob without PQ ratchet state (pre-persistence \
                 build?) — PQ state reset; peer messages tagged with an epoch \
                 will not decrypt"
            );
            return;
        };
        if let Err(e) = validate_pq_ratchet_state(&pq) {
            tracing::warn!(
                target: "crypto::double_ratchet",
                "dropping invalid persisted PQ ratchet state: {e}"
            );
            return;
        }

        self.is_pq_initiator = pq.is_initiator;
        self.current_pq_epoch = pq.current_epoch;
        self.pq_chains = pq
            .chains
            .into_iter()
            .map(PqEpochChains::from_record)
            .collect();
        for s in pq.skipped {
            self.pq_skipped_key_timestamps
                .insert((s.epoch, s.index), s.at);
            self.pq_skipped_keys.insert((s.epoch, s.index), s.key);
        }
        self.pending_pq_exchange = pq.pending_exchange.map(|ex| PendingPqExchange {
            epoch: ex.epoch,
            keypair: PqRatchetKeyPair {
                public: ex.public.into_vec(),
                secret: ex.secret.into_vec(),
            },
        });
        self.pending_pq_ciphertext = pq.pending_ciphertext.map(|p| {
            let mut ek_hash = [0u8; 8];
            ek_hash.copy_from_slice(&p.ek_hash); // length validated above
            PendingPqCiphertext {
                epoch: p.epoch,
                ek_hash,
                ciphertext: p.ciphertext.into_vec(),
                chains: PqEpochChains::from_record(p.chains),
            }
        });
        self.pq_pending_since = pq.pending_since;
        self.pq_epoch_since = pq.epoch_since;
        self.pq_turns_since_mix = pq.turns_since_mix;
    }
}

impl PqEpochChains {
    fn to_record(&self) -> CfePqEpochChainsV2 {
        let chain = |c: &PqChain| CfePqChainV2 {
            index: c.index,
            key: SecretBytes::from_slice(&c.key),
        };
        CfePqEpochChainsV2 {
            epoch: self.epoch,
            send: self.send.as_ref().map(chain),
            recv: chain(&self.recv),
        }
    }

    fn from_record(record: CfePqEpochChainsV2) -> Self {
        let chain = |c: CfePqChainV2| PqChain {
            index: c.index,
            key: c.key.into_vec(),
        };
        PqEpochChains {
            epoch: record.epoch,
            send: record.send.map(chain),
            recv: chain(record.recv),
        }
    }
}

/// Check that a record is the session the caller believes it is loading.
///
/// The record names its contact and the local user it was made by. Until 2026-08-26 the name the
/// caller passed silently won over the one inside; the wrong name then went into the AD, and the
/// session failed much later, as a permanent AEAD error. Here it is refused at import.
///
/// An empty local id on either side is not a mismatch: the session was made, or is being loaded,
/// before `set_local_user_id` ran. It is let through with a warning, because refusing would
/// discard live ratchet state over a comparison that proves nothing.
///
/// Diagnostics carry an 8-character prefix and a length, never the whole identifier: a mismatch
/// is precisely the case where both ids would otherwise be written to a log.
pub(crate) fn verify_record_identity(
    record: &CfeSessionStateV1,
    expected_contact_id: &str,
    expected_local_user_id: &str,
) -> Result<(), String> {
    if record.contact_id != expected_contact_id {
        return Err(format!(
            "session identity mismatch: record is for contact {}… ({} chars), loaded as {}… ({} chars)",
            id_prefix(&record.contact_id),
            record.contact_id.len(),
            id_prefix(expected_contact_id),
            expected_contact_id.len(),
        ));
    }

    if record.local_uid.is_empty() || expected_local_user_id.is_empty() {
        tracing::warn!(
            target: "crypto::double_ratchet",
            record_local_uid_len = %record.local_uid.len(),
            expected_local_uid_len = %expected_local_user_id.len(),
            "session identity: local_user_id unverifiable (empty on one side) — importing anyway"
        );
        return Ok(());
    }

    if record.local_uid != expected_local_user_id {
        return Err(format!(
            "session identity mismatch: record was made by {}… ({} chars), importing as {}… ({} chars)",
            id_prefix(&record.local_uid),
            record.local_uid.len(),
            id_prefix(expected_local_user_id),
            expected_local_user_id.len(),
        ));
    }

    Ok(())
}

/// `CfeSessionStateV1::ver`: the one record layout this core writes and reads.
const RECORD_VERSION: u8 = 1;

/// ML-KEM-768 material sizes (bytes) — used to validate restored PQ state.
pub(super) const MLKEM768_PUBLIC_LEN: usize = 1184;
pub(super) const MLKEM768_SECRET_LEN: usize = 2400;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// A PQ chain key and a key it yields are 32 bytes (`pq_chain_step`).
const PQ_CHAIN_KEY_LEN: usize = 32;

/// Structural validation of a persisted PQ ratchet state. These are invariants
/// the runtime state machine maintains by construction; a blob violating them
/// is corrupted (or from an incompatible future format) and must not be
/// applied, since bad epoch secrets produce undecryptable messages anyway.
fn validate_pq_ratchet_state(pq: &CfePqRatchetStateV2) -> Result<(), String> {
    if pq.chains.len() > PQ_CHAIN_RETENTION {
        return Err(format!(
            "{} epochs' chains exceed retention bound {PQ_CHAIN_RETENTION}",
            pq.chains.len()
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for chains in &pq.chains {
        let epoch = chains.epoch;
        if epoch == 0 || epoch > pq.current_epoch {
            return Err(format!(
                "epoch chains id {epoch} outside (0, current={}]",
                pq.current_epoch
            ));
        }
        validate_pq_epoch_chains(chains)?;
        // Only the current epoch still sends.
        if chains.send.is_some() && epoch != pq.current_epoch {
            return Err(format!(
                "epoch {epoch} keeps a send chain behind current {}",
                pq.current_epoch
            ));
        }
        if !seen.insert(epoch) {
            return Err(format!("duplicate epoch chains id {epoch}"));
        }
    }
    if pq.current_epoch > 0
        && !pq
            .chains
            .iter()
            .any(|c| c.epoch == pq.current_epoch && c.send.is_some())
    {
        return Err(format!(
            "current epoch {} has no send chain",
            pq.current_epoch
        ));
    }
    if pq.skipped.len() > crate::limits::MAX_SKIPPED_MESSAGES as usize {
        return Err(format!(
            "{} skipped PQ keys exceed the skipped-key bound",
            pq.skipped.len()
        ));
    }
    if let Some(bad) = pq.skipped.iter().find(|s| s.key.len() != PQ_CHAIN_KEY_LEN) {
        return Err(format!(
            "skipped PQ key {}/{} is {} bytes",
            bad.epoch,
            bad.index,
            bad.key.len()
        ));
    }
    if let Some(ex) = &pq.pending_exchange {
        // The initiator only ever proposes current + 1 (single exchange in flight).
        if ex.epoch != pq.current_epoch.saturating_add(1) {
            return Err(format!(
                "pending exchange epoch {} != current {} + 1",
                ex.epoch, pq.current_epoch
            ));
        }
        if ex.public.len() != MLKEM768_PUBLIC_LEN || ex.secret.len() != MLKEM768_SECRET_LEN {
            return Err(format!(
                "pending exchange key sizes {}/{} invalid",
                ex.public.len(),
                ex.secret.len()
            ));
        }
    }
    if let Some(ct) = &pq.pending_ciphertext {
        // Provisional epochs are strictly ahead of the promoted one.
        if ct.epoch <= pq.current_epoch {
            return Err(format!(
                "pending ciphertext epoch {} not ahead of current {}",
                ct.epoch, pq.current_epoch
            ));
        }
        if ct.ek_hash.len() != 8 {
            return Err(format!("ek_hash is {} bytes, expected 8", ct.ek_hash.len()));
        }
        if ct.ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
            return Err(format!(
                "pending ciphertext is {} bytes",
                ct.ciphertext.len()
            ));
        }
        if ct.chains.epoch != ct.epoch {
            return Err(format!(
                "pending ciphertext epoch {} carries chains of epoch {}",
                ct.epoch, ct.chains.epoch
            ));
        }
        validate_pq_epoch_chains(&ct.chains)?;
    }
    // A pending exchange and a pending ciphertext are mutually exclusive by
    // the single-initiator discipline (initiator holds only exchanges,
    // responder only ciphertexts).
    if pq.pending_exchange.is_some() && pq.pending_ciphertext.is_some() {
        return Err("both pending exchange and pending ciphertext present".to_string());
    }
    Ok(())
}

fn validate_pq_epoch_chains(chains: &CfePqEpochChainsV2) -> Result<(), String> {
    let lengths = std::iter::once(&chains.recv).chain(chains.send.as_ref());
    for chain in lengths {
        if chain.key.len() != PQ_CHAIN_KEY_LEN {
            return Err(format!(
                "epoch {} chain key is {} bytes",
                chains.epoch,
                chain.key.len()
            ));
        }
    }
    Ok(())
}
