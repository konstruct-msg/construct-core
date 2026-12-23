//! Opening a session: the handshake and the ratchet's first step, as one operation.
//!
//! The root key exists only here. The session envelope keys are derived from it before it is
//! dropped, and handed back beside the ratchet for the client's envelope book
//! (`crypto::sealed_sender::book`).

use crate::crypto::SuiteID;
use crate::crypto::handshake::{PqxdhInput, X3DHProtocol, X3DHPublicKeyBundle};
use crate::crypto::messaging::double_ratchet::{DoubleRatchetSession, EncryptedRatchetMessage};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::sealed_sender::envelope::EnvelopePair;

/// The suite a session this core initiates runs: the sparse continuous PQ ratchet, always. It is
/// mandatory (construct-docs `decisions/pqxdh-v2-mandatory-pq-cutover.md`): there is no
/// capability flag to read or to strip — the unsigned `supports_pq_ratchet` bundle flag and its
/// downgrade ledger are gone — and since 0.56.0 no build without ML-KEM either (TODO 203).
const INITIATOR_SUITE: SuiteID = SuiteID::PQ_RATCHET;

/// A new ratchet state and the envelope keys that go with it.
pub(crate) struct OpenedSession<P: CryptoProvider> {
    pub(crate) ratchet: DoubleRatchetSession<P>,
    pub(crate) envelope_keys: EnvelopePair,
}

/// Open a session from the peer's bundle. The handshake checks the bundle's signature.
pub(crate) fn open_as_initiator<P: CryptoProvider>(
    local_identity: &P::KemPrivateKey,
    remote_bundle: &X3DHPublicKeyBundle,
    contact_id: String,
    local_user_id: String,
    pq: Option<&PqxdhInput<'_>>,
    now: u64,
) -> Result<OpenedSession<P>, String> {
    let (root_key, initiator_state) =
        X3DHProtocol::<P>::perform_as_initiator(local_identity, remote_bundle, pq)?;
    let envelope_keys = EnvelopePair::derive(&root_key, &local_user_id, &contact_id);
    let ratchet = DoubleRatchetSession::new_initiator_session(
        &root_key,
        initiator_state,
        &P::kem_public_key_from_bytes(remote_bundle.identity_public.clone()),
        contact_id,
        local_user_id,
        INITIATOR_SUITE,
        now,
    )?;
    Ok(OpenedSession {
        ratchet,
        envelope_keys,
    })
}

/// Open a session from the peer's first message, and that message's plaintext: it is decrypted
/// here and cannot be decrypted again.
pub(crate) fn open_as_responder<P: CryptoProvider>(
    local_identity: &P::KemPrivateKey,
    local_signed_prekey: &P::KemPrivateKey,
    local_one_time_prekey: Option<&P::KemPrivateKey>,
    remote_identity: &P::KemPublicKey,
    first_message: &EncryptedRatchetMessage,
    contact_id: String,
    local_user_id: String,
    pq: Option<&PqxdhInput<'_>>,
    now: u64,
) -> Result<(OpenedSession<P>, Vec<u8>), String> {
    let root_key = X3DHProtocol::<P>::perform_as_responder(
        local_identity,
        local_signed_prekey,
        remote_identity,
        // The initiator's ephemeral key is its first ratchet key, so the message names it.
        &P::kem_public_key_from_bytes(first_message.dh_public_key.to_vec()),
        local_one_time_prekey,
        pq,
    )?;
    let envelope_keys = EnvelopePair::derive(&root_key, &local_user_id, &contact_id);
    let (ratchet, plaintext) = DoubleRatchetSession::new_responder_session(
        &root_key,
        local_identity,
        first_message,
        contact_id,
        local_user_id,
        now,
    )?;
    Ok((
        OpenedSession {
            ratchet,
            envelope_keys,
        },
        plaintext,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::client_api::ClassicClient;
    use crate::crypto::sealed_sender::envelope::DirectionKeys;
    use crate::crypto::suites::classic::ClassicSuiteProvider;
    use crate::utils::time::NOW;

    /// Each side seals under the keys named "us, then the peer". Two cores that both turned the
    /// names round would still agree with each other and with no released build, so the keys are
    /// compared with the root's own, not with the other side's.
    ///
    /// Mutation: swap the names in both `EnvelopePair::derive` calls.
    #[test]
    fn each_side_seals_under_its_own_name_first() {
        type P = ClassicSuiteProvider;
        let (alice, bob) = (
            ClassicClient::new(NOW).unwrap(),
            ClassicClient::new(NOW).unwrap(),
        );
        let alice_secret = alice.key_manager().identity_secret_key().unwrap();
        let alice_public = P::from_private_key_to_public_key(alice_secret).unwrap();
        let bob_secret = bob.key_manager().identity_secret_key().unwrap();
        let bob_prekey = &bob
            .key_manager()
            .current_signed_prekey()
            .unwrap()
            .key_pair
            .0;
        let bundle = bob.export_x3dh_registration_bundle().unwrap();

        let mut a = open_as_initiator::<P>(
            alice_secret,
            &bundle,
            "bob".into(),
            "alice".into(),
            None,
            NOW,
        )
        .unwrap();
        let first = a.ratchet.encrypt(b"hi", NOW).unwrap();
        let (b, _) = open_as_responder::<P>(
            bob_secret,
            bob_prekey,
            None,
            &alice_public,
            &first,
            "alice".into(),
            "bob".into(),
            None,
            NOW,
        )
        .unwrap();

        let root = X3DHProtocol::<P>::perform_as_responder(
            bob_secret,
            bob_prekey,
            &alice_public,
            &P::kem_public_key_from_bytes(first.dh_public_key.to_vec()),
            None,
            None,
        )
        .unwrap();
        let to_bob = DirectionKeys::derive(&root, "alice", "bob");
        let to_alice = DirectionKeys::derive(&root, "bob", "alice");
        assert!(a.envelope_keys.send == to_bob && a.envelope_keys.recv == to_alice);
        assert!(b.envelope_keys.send == to_alice && b.envelope_keys.recv == to_bob);
    }
}
