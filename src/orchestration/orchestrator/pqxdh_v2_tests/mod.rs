//! PQXDH v2 as the orchestrator carries it out, end to end: two orchestrators, the wire format in
//! between, the responder's Kyber keys held by its own core.

use super::*;
use crate::crypto::keys::KeyManager;
use crate::crypto::kyber_prekey_auth::{PqAuthentication, PqHandshake};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::sealed_sender::SenderCertificate;
use crate::crypto::sealed_sender::test_support::TestServer;
use crate::crypto::suites::classic::ClassicSuiteProvider;
use crate::orchestration::clock::MockClock;
use crate::utils::time::now;

/// A device with core-owned Kyber keys: hybrid identity, a committed SPK, one-time keys.
fn device(name: &str) -> Orchestrator {
    let mut o = Orchestrator::new(ClassicClient::new(now()).unwrap(), name.to_string());
    o.lifecycle
        .client
        .key_manager_mut()
        .ensure_hybrid_signature_key()
        .unwrap();
    o.begin_kyber_spk_rotation().unwrap();
    assert!(o.commit_kyber_spk_rotation());
    o
}

/// What the key service serves for `peer`: its X3DH bundle and the PQ half, one-time key
/// included when asked for.
fn bundle_of(
    peer: &mut Orchestrator,
    with_otpk: bool,
) -> (
    crate::crypto::handshake::x3dh::X3DHPublicKeyBundle,
    KyberBundleKeys,
) {
    let x3dh = peer.get_registration_bundle_fields().unwrap();
    let km = peer.lifecycle.client.key_manager();
    let hybrid = km.hybrid_signature_public_key().unwrap();
    let bind = KeyManager::<ClassicSuiteProvider>::build_hybrid_identity_bind_message(&hybrid);
    let binding = ClassicSuiteProvider::sign(km.signing_secret_key().unwrap(), &bind).unwrap();
    let spk = peer.current_kyber_spk_upload().unwrap().unwrap();
    let otpk = with_otpk.then(|| peer.generate_kyber_one_time_prekeys(1).unwrap().remove(0));
    let kyber = KyberBundleKeys {
        pre_key_id: Some(spk.key_id),
        pre_key_public: Some(spk.public_key),
        pre_key_created_at: Some(spk.created_at),
        pre_key_signature: Some(spk.signature),
        pre_key_hybrid_signature: Some(spk.hybrid_signature),
        one_time_prekey_id: otpk.as_ref().map(|k| k.key_id),
        one_time_prekey_public: otpk.as_ref().map(|k| k.public_key.clone()),
        one_time_prekey_created_at: otpk.as_ref().map(|k| k.created_at),
        one_time_prekey_signature: otpk.as_ref().map(|k| k.signature.clone()),
        one_time_prekey_hybrid_signature: otpk.as_ref().map(|k| k.hybrid_signature.clone()),
        hybrid_identity_key: Some(hybrid),
        hybrid_identity_signature: Some(binding),
    };
    (x3dh, kyber)
}

/// The responder's init against the initiator's identity key, filed under `as_id`. These tests
/// are about the handshake, not the certificate that names the key — that is
/// `open_receiving_tests` — so they hand the key over directly and keep their readable ids.
fn respond(
    responder: &mut Orchestrator,
    initiator: &Orchestrator,
    as_id: &str,
    wire: &[u8],
) -> Result<Vec<u8>, String> {
    let identity = initiator
        .get_registration_bundle_fields()
        .unwrap()
        .identity_public;
    let first = crate::wire_payload::unpack(wire).map_err(|e| e.to_string())?;
    responder
        .reopen_responder_session(as_id, &identity, &first)
        .map(|plaintext| text_of(&plaintext))
}

fn open(alice: &mut Orchestrator, bob: &mut Orchestrator, with_otpk: bool) {
    let (x3dh, kyber) = bundle_of(bob, with_otpk);
    alice
        .init_session_with_bundle("bob", x3dh, kyber, false)
        .unwrap();
}

/// A hybrid key other than the one `device` holds — and with it another KEM identity key.
fn another_hybrid_key() -> Vec<u8> {
    use crate::crypto::hybrid_signature;
    hybrid_signature::generate_keypair().0.as_ref().to_vec()
}

fn saves_the_record(actions: &[Action], contact_id: &str) -> bool {
    actions.iter().any(|a| {
        matches!(a, Action::SaveToSecureStore { slot: SecureStoreSlot::Session { contact_id: c }, .. }
            if c == contact_id)
    })
}

/// A device named the way the seam names it: by the id its identity key derives to. The AD
/// binds a pair of device ids, so a session opened under the derived id only reads messages
/// encrypted between derived ids.
fn named_device() -> (Orchestrator, String) {
    let mut o = device("pending");
    let id = crate::device_id::derive_device_id(
        &o.get_registration_bundle_fields().unwrap().identity_public,
    );
    o.set_my_user_id(id.clone());
    (o, id)
}

/// A device on a clock the test moves, named by its key.
fn clocked_device(clock: Arc<MockClock>) -> (Orchestrator, String) {
    let mut o = Orchestrator::new_with_clock(
        ClassicClient::new(clock.now_secs()).unwrap(),
        "pending".to_string(),
        clock,
    );
    o.lifecycle
        .client
        .key_manager_mut()
        .ensure_hybrid_signature_key()
        .unwrap();
    o.begin_kyber_spk_rotation().unwrap();
    assert!(o.commit_kyber_spk_rotation());
    let id = crate::device_id::derive_device_id(
        &o.get_registration_bundle_fields().unwrap().identity_public,
    );
    o.set_my_user_id(id.clone());
    (o, id)
}

/// Alice and Bob, each named by the device id its identity key derives to. Until 2026-09-27
/// this fixed Bob as the lower id, the RESPONDER of any heal; nothing is ranked any more.
fn named_pair() -> ((Orchestrator, String), (Orchestrator, String)) {
    (named_device(), named_device())
}

/// Whether `actions` record `id` as processed.
fn records(actions: &[Action], id: &str) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::MarkProcessed { message_id } if message_id == id))
}

fn deliver(bob: &mut Orchestrator, from: &str, id: &str, wire: Vec<u8>) -> Vec<Action> {
    bob.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: id.to_string(),
        from: from.to_string(),
        data: wire,
        envelope_session: None,
        envelope: Default::default(),
    })
}

impl Orchestrator {
    /// `text` in one frame, encrypted — as every sender writes it. `decrypted` gives it back.
    fn encrypt_text_for(&mut self, contact_id: &str, text: &[u8]) -> Result<Vec<u8>, String> {
        let frame = crate::knst::frame_whole(text, 1, &[0x5a; 16]).unwrap();
        self.encrypt_bytes_for(contact_id, &frame)
    }

    /// The text `encrypt_text_for` wrote, decrypted past the event path.
    fn decrypt_text_for(&mut self, contact_id: &str, wire: &[u8]) -> Result<Vec<u8>, String> {
        self.decrypt_bytes_for(contact_id, wire)
            .map(|plaintext| text_of(&plaintext))
    }
}

/// The text in a decrypted frame.
fn text_of(plaintext: &[u8]) -> Vec<u8> {
    crate::knst::Frame::parse(plaintext).unwrap().body.to_vec()
}

fn decrypted(actions: &[Action]) -> Vec<(String, Vec<u8>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::MessageDecrypted {
                message_id, part, ..
            } => Some((message_id.clone(), part.body.clone())),
            _ => None,
        })
        .collect()
}

/// The server that signs sender certificates in these tests, trusted by `bob`.
fn trusting_server(bob: &mut Orchestrator) -> TestServer {
    let server = TestServer::new();
    bob.set_trusted_server_keys(vec![server.verifying_key()]);
    server
}

fn now_secs() -> i64 {
    now() as i64
}

/// `sender`'s certificate as `server` would issue it now.
fn certificate(server: &TestServer, sender: &Orchestrator) -> SenderCertificate {
    let identity = sender
        .get_registration_bundle_fields()
        .unwrap()
        .identity_public;
    server.certify(&identity, now_secs())
}

/// A message as a sealed delivery reaches the core: filed under `from`, with its certificate.
fn deliver_sealed(
    bob: &mut Orchestrator,
    from: &str,
    certificate: SenderCertificate,
    id: &str,
    wire: Vec<u8>,
) -> Vec<Action> {
    bob.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: Some(Box::new(certificate)),
        message_id: id.to_string(),
        from: from.to_string(),
        data: wire,
        envelope_session: None,
        envelope: Default::default(),
    })
}

/// Deliver `wire` sealed and, when the core asks for it, run the receiving open — what the
/// platform does with `OpenReceiving`. Everything decrypted on the way, in order.
fn receive(
    to: &mut Orchestrator,
    from: &Orchestrator,
    from_id: &str,
    server: &TestServer,
    id: &str,
    wire: Vec<u8>,
) -> Vec<Action> {
    let mut actions = deliver_sealed(to, from_id, certificate(server, from), id, wire);
    if actions
        .iter()
        .any(|a| matches!(a, Action::OpenReceiving { .. }))
    {
        actions.extend(to.open_receiving(from_id).actions);
    }
    actions
}

/// Whether the answer tells the peer a message could not be read — what a converging exchange
/// never needs.
fn reports_unreadable(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, Action::SendDecryptionError { .. }))
}

/// Alice and Bob hold one state, both directions used (Alice's header is gone).
fn converged(
    alice: &mut Orchestrator,
    alice_id: &str,
    bob: &mut Orchestrator,
    bob_id: &str,
    server: &TestServer,
) {
    let (x3dh, kyber) = bundle_of(bob, true);
    alice
        .init_session_with_bundle(bob_id, x3dh, kyber, false)
        .unwrap();
    let m0 = alice.encrypt_text_for(bob_id, b"hello").unwrap();
    receive(bob, alice, alice_id, server, "m0", m0);
    let reply = bob.encrypt_text_for(alice_id, b"hi").unwrap();
    alice.decrypt_text_for(bob_id, &reply).unwrap();
}

fn error_payload(actions: &[Action], about: &str) -> Vec<u8> {
    actions
        .iter()
        .find_map(|a| match a {
            Action::SendDecryptionError {
                message_id,
                payload,
                ..
            } if message_id == about => Some(payload.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no decryption error about {about}: {actions:?}"))
}

fn deliver_envelope(
    reader: &mut Orchestrator,
    message_id: &str,
    envelope: &[u8],
) -> (
    crate::crypto::sealed_sender::book::OpenedEnvelope,
    Vec<Action>,
) {
    let opened = reader
        .open_envelope(envelope)
        .expect("the reader finds the writer by the envelope's tag");
    let actions = reader.handle_event(IncomingEvent::MessageReceived {
        message_id: message_id.to_string(),
        from: opened.device.clone(),
        data: opened.body.clone(),
        sender_certificate: None,
        envelope_session: Some(opened.session_id.clone()),
        envelope: Default::default(),
    });
    (opened, actions)
}

mod ageing;
mod core_log;
mod delivery;
mod loss_window;
mod opening;
mod platform_api;
mod renewal_and_errors;
mod spk_rotation;
