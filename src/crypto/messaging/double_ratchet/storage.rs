//! A session as it is stored: the ratchet to `CfeSessionStateV1` and back.

use super::*;
use crate::cfe::{
    CfeLeftChainV1, CfePqRatchetStateV2, CfePrekeyHeaderV1, CfeSessionStateV1, CfeSkippedKeyEntryV1,
};
use crate::crypto::SuiteID;
use crate::crypto::provider::CryptoProvider;
use crate::utils::diagnostics::id_prefix;
use serde_bytes::ByteBuf;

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
                .skipped_keys
                .iter()
                .map(|(at, key, since)| CfeSkippedKeyEntryV1 {
                    dh_pub: ByteBuf::from(at.chain),
                    msg_number: at.number,
                    key_bytes: SecretBytes::from_slice(key.as_ref()),
                    timestamp: since,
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
            pqr: self.pq.as_ref().map(PqRatchet::to_record),
            // The ratchet knows only itself; the record's previous states are the lifecycle
            // manager's, which attaches them (`SessionLifecycleManager::export_session_bytes_for`).
            previous: Vec::new(),
            retired: None,
        })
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

        let skipped_keys = record
            .skipped
            .into_iter()
            .filter_map(|entry| {
                // No message names a chain by a key of another length: such an entry opens nothing.
                let at = ChainPosition {
                    number: entry.msg_number,
                    chain: entry.dh_pub.as_slice().try_into().ok()?,
                };
                let key = P::aead_key_from_bytes(entry.key_bytes);
                Some((at, key, entry.timestamp))
            })
            .collect();

        let mut session = Self {
            suite_id,
            root_key: P::aead_key_from_bytes(record.rk),
            sending_chain_key: P::aead_key_from_bytes(record.sck),
            sending_chain_length: record.scl,
            receiving_chain_key: P::aead_key_from_bytes(record.rck),
            receiving_chain_length: record.rcl,
            dh_ratchet_private: record
                .dh_priv
                .map(|k| P::kem_private_key_from_bytes(k.into_vec())),
            dh_ratchet_public: P::kem_public_key_from_bytes(record.dh_pub.into_vec()),
            remote_dh_public: record
                .rdh_pub
                .map(|k| P::kem_public_key_from_bytes(k.into_vec())),
            previous_sending_length: record.psl,
            skipped_keys,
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
            pq: load_pq_ratchet(suite_id, record.pqr),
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

        // A session dormant for weeks would otherwise carry expired keys in memory until the
        // next 100-message boundary.
        session.drop_expired_skipped_keys(now);

        Ok(session)
    }
}

/// The PQ half of a record. One that is missing or refused costs only itself, with a warning: the
/// session loads at epoch 0 and still reads what the DH ratchet alone keyed. A message that names
/// an epoch then fails ("has no chain") rather than skipping the mix.
fn load_pq_ratchet(suite_id: SuiteID, record: Option<CfePqRatchetStateV2>) -> Option<PqRatchet> {
    let refused = match (suite_id.is_pq_ratchet(), record.map(PqRatchet::from_record)) {
        (true, Some(Ok(pq))) => return Some(pq),
        (false, None) => return None,
        (true, Some(Err(e))) => e,
        (true, None) => "missing".into(),
        (false, Some(_)) => format!("not for suite {suite_id}"),
    };
    tracing::warn!(
        target: "crypto::double_ratchet",
        "stored PQ ratchet state dropped: {refused}"
    );
    suite_id.is_pq_ratchet().then(|| PqRatchet::answering(0))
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
