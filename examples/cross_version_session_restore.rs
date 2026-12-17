//! Synthetic device snapshots for scripts/check-cross-version-session-restore.sh.
//!
//! `write` generates keys and uses the public core API to write CFE and peer ciphertext.
//! `read` starts fresh cores, imports that state in platform order, and checks plaintext and
//! refusal decisions. The process never gets the other process's live objects.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use construct_core::cfe::{self, CfeMessageType, CfeOrchestratorStateV1, CfePrivateKeysV1};
use construct_core::crypto::client_api::ClassicClient;
use construct_core::crypto::kyber_prekey_auth::PqAuthentication;
use construct_core::crypto::sealed_sender::{SenderCertificate, build_cert_sign_payload};
use construct_core::crypto::suites::classic::ClassicSuiteProvider;
use construct_core::device_id::derive_device_id;
use construct_core::orchestration::clock::{Clock, SystemClock};
use construct_core::orchestration::orchestrator::{KyberBundleKeys, Orchestrator};
use construct_core::orchestration::{Action, IncomingEvent, SecureStoreSlot};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use zeroize::Zeroizing;

#[path = "support/session_events.rs"]
mod session_events;

const DEVICE_PROBE: &[u8] = b"cross-version device-key check";
const FLIGHT_MARKER: &[u8] = b"opaque certificate bytes for the first-flight key check";
const FIRST: &[u8] = b"opens the responder state";
const LATER_FLIGHT: &[u8] = b"later first flight after OTPK burn";
const REPLY: &[u8] = b"answer to the initiator identity challenge";
const PROOF: &[u8] = b"the restored initiator proves its identity";
const CURRENT: &[u8] = b"written on the current PQ state";
const LATE: &[u8] = b"written on the previous PQ state";
const MAILBOX: [(&str, &[u8]); 2] = [
    ("queued-first", b"first pending message"),
    ("queued-second", b"second pending message"),
];

// Capture the writer's wall clock once (prekey generation stamps real time). Both revisions then
// use the same instant for certificate validity, queue freshness and archive retention.
struct FixtureClock(u64);

impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn write(dir: &Path, name: &str, bytes: impl AsRef<[u8]>) {
    fs::write(dir.join(name), bytes).unwrap_or_else(|e| panic!("write fixture {name}: {e}"));
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
}

fn save_device(dir: &Path, core: &Orchestrator, peer: &str) {
    fs::create_dir(dir).expect("create device fixture");
    write(dir, "device-id", core.my_user_id());
    write(
        dir,
        "verifying-key",
        core.get_registration_bundle_fields().unwrap().verifying_key,
    );
    write(
        dir,
        "hybrid-public",
        core.hybrid_signature_public_key().unwrap(),
    );
    write(
        dir,
        "private.cfe",
        Zeroizing::new(core.export_private_keys_cfe().unwrap()).as_slice(),
    );
    write(
        dir,
        "kyber.cfe",
        Zeroizing::new(core.export_kyber_prekeys_cfe().unwrap()).as_slice(),
    );
    write(
        dir,
        "otpks.cfe",
        Zeroizing::new(core.export_otpks_cfe().unwrap()).as_slice(),
    );
    write(
        dir,
        "coordination.cfe",
        Zeroizing::new(core.export_orchestrator_state_cfe().unwrap()).as_slice(),
    );
    if core.has_active_session(peer) {
        write(
            dir,
            "session.cfe",
            Zeroizing::new(core.export_session_cfe(peer).unwrap()).as_slice(),
        );
    }
}

fn load_local_keys(dir: &Path, clock: &Arc<FixtureClock>) -> Orchestrator {
    let keys = Zeroizing::new(read(dir, "private.cfe"));
    let record: CfePrivateKeysV1 = cfe::decode_as(&keys, CfeMessageType::PrivateKeys).unwrap();
    let client = ClassicClient::<ClassicSuiteProvider>::from_private_keys_cfe(record).unwrap();
    let id = String::from_utf8(read(dir, "device-id")).expect("device id is UTF-8");
    let mut core = Orchestrator::new_with_clock(client, id.clone(), clock.clone());
    assert_eq!(
        derive_device_id(&identity(&core)),
        id,
        "restored identity key"
    );
    let verifying =
        VerifyingKey::from_bytes(&read(dir, "verifying-key").try_into().unwrap()).unwrap();
    let signature = core.sign_with_device_key(DEVICE_PROBE).unwrap();
    verifying
        .verify_strict(DEVICE_PROBE, &Signature::from_slice(&signature).unwrap())
        .expect("restored device signs with its original key");
    assert_eq!(
        core.hybrid_signature_public_key().unwrap(),
        read(dir, "hybrid-public")
    );
    core.import_kyber_prekeys_cfe(&Zeroizing::new(read(dir, "kyber.cfe")))
        .expect("restore Kyber prekeys");
    core.import_otpks_cfe(&Zeroizing::new(read(dir, "otpks.cfe")))
        .expect("restore X25519 prekeys");
    core
}

fn load_device(dir: &Path, peer: &str, clock: &Arc<FixtureClock>) -> Orchestrator {
    let mut core = load_local_keys(dir, clock);
    core.import_orchestrator_state_cfe(&Zeroizing::new(read(dir, "coordination.cfe")))
        .expect("restore coordination and envelope book");
    if dir.join("session.cfe").exists() {
        let session = Zeroizing::new(read(dir, "session.cfe"));
        assert!(
            !core
                .import_session_cfe(peer, &session)
                .expect("restore active session")
                .is_empty()
        );
    }
    core
}

fn identity(core: &Orchestrator) -> Vec<u8> {
    core.get_registration_bundle_fields()
        .unwrap()
        .identity_public
}

fn new_device(clock: &Arc<FixtureClock>) -> Orchestrator {
    let client = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
    let mut core = Orchestrator::new_with_clock(client, String::new(), clock.clone());
    core.set_my_user_id(derive_device_id(&identity(&core)));
    core.ensure_hybrid_signature_key().unwrap();
    core.begin_kyber_spk_rotation().unwrap();
    assert!(core.commit_kyber_spk_rotation());
    core
}

#[derive(Clone, Copy)]
enum Prekeys {
    Signed,
    OneTime,
}

struct Pair {
    alice: Orchestrator,
    bob: Orchestrator,
}

impl Pair {
    fn new(clock: &Arc<FixtureClock>) -> Self {
        Self {
            alice: new_device(clock),
            bob: new_device(clock),
        }
    }

    fn save(&self, dir: &Path) {
        save_device(&dir.join("alice"), &self.alice, self.bob.my_user_id());
        save_device(&dir.join("bob"), &self.bob, self.alice.my_user_id());
    }

    fn load(dir: &Path, clock: &Arc<FixtureClock>) -> Self {
        let alice_id = fs::read_to_string(dir.join("alice/device-id")).unwrap();
        let bob_id = fs::read_to_string(dir.join("bob/device-id")).unwrap();
        Self {
            alice: load_device(&dir.join("alice"), &bob_id, clock),
            bob: load_device(&dir.join("bob"), &alice_id, clock),
        }
    }

    fn begin(&mut self, prekeys: Prekeys) {
        let mut x3dh = self.bob.get_registration_bundle_fields().unwrap();
        let hybrid = self.bob.hybrid_signature_public_key().unwrap();
        let binding = self
            .bob
            .sign_with_device_key(&Orchestrator::build_hybrid_identity_bind_message(&hybrid))
            .unwrap();
        let spk = self.bob.current_kyber_spk_upload().unwrap().unwrap();
        let mut pq = KyberBundleKeys {
            pre_key_id: Some(spk.key_id),
            pre_key_public: Some(spk.public_key),
            pre_key_created_at: Some(spk.created_at),
            pre_key_signature: Some(spk.signature),
            pre_key_hybrid_signature: Some(spk.hybrid_signature),
            hybrid_identity_key: Some(hybrid),
            hybrid_identity_signature: Some(binding),
            ..Default::default()
        };
        if let Prekeys::OneTime = prekeys {
            let (id, public) = self.bob.generate_otpks(1).unwrap().remove(0);
            x3dh.one_time_prekey_id = Some(id);
            x3dh.one_time_prekey_public = Some(public);
            let key = self
                .bob
                .generate_kyber_one_time_prekeys(1)
                .unwrap()
                .remove(0);
            pq.one_time_prekey_id = Some(key.key_id);
            pq.one_time_prekey_public = Some(key.public_key);
            pq.one_time_prekey_created_at = Some(key.created_at);
            pq.one_time_prekey_signature = Some(key.signature);
            pq.one_time_prekey_hybrid_signature = Some(key.hybrid_signature);
        }
        self.alice
            .reopen_session_with_bundle(self.bob.my_user_id(), x3dh, pq, false)
            .expect("open initiator");
    }

    fn first_flight(&mut self, text: &[u8]) -> Vec<u8> {
        let peer = self.bob.my_user_id();
        let wire = self.alice.encrypt_bytes_for(peer, text).unwrap();
        self.alice
            .seal_first_flight(peer, &identity(&self.bob), &wire, FLIGHT_MARKER)
            .unwrap()
            .expect("initiator can still seal a first flight")
    }

    fn enqueue(&mut self, id: &str, wire: Vec<u8>, clock: &FixtureClock) -> Vec<Action> {
        let server = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
        self.bob
            .set_trusted_server_keys(vec![server.verifying_key().to_bytes().to_vec()]);
        let identity_key = identity(&self.alice);
        let device_id = self.alice.my_user_id().to_owned();
        let issued_at = i64::try_from(clock.now_secs()).unwrap() - 1;
        let expires_at = issued_at + 60;
        let user_id = "fixture";
        let domain = "restore.invalid";
        let signed = build_cert_sign_payload(
            user_id,
            domain,
            &identity_key,
            &device_id,
            issued_at,
            expires_at,
        );
        let certificate = SenderCertificate {
            user_id: user_id.into(),
            domain: domain.into(),
            identity_key,
            device_id: device_id.clone(),
            issued_at,
            expires_at,
            signature: server.sign(&signed).to_bytes().to_vec(),
            server_kid: Vec::new(),
            server_signature_hybrid: Vec::new(),
        };
        let actions = self.bob.handle_event(session_events::message_received(
            id.into(),
            device_id,
            wire,
            certificate,
        ));
        resolve_acks(&mut self.bob, actions)
    }

    fn open_queued(&mut self, expected: &[(&str, &[u8])]) {
        let sender = self.alice.my_user_id();
        let opened = self.bob.open_receiving(sender);
        assert_eq!(
            opened.opened_device.as_deref(),
            Some(sender),
            "receiver open: {:?}",
            opened.last_error
        );
        let actions = resolve_acks(&mut self.bob, opened.actions);
        let decrypted: Vec<_> = actions
            .iter()
            .filter_map(session_events::decrypted)
            .collect();
        assert_eq!(
            decrypted, expected,
            "opening drains the queued messages in order"
        );
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::SaveToSecureStore {
            slot: SecureStoreSlot::Session { contact_id }, ..
        } if contact_id == sender))
        );
        assert_eq!(self.bob.pending_message_count(sender), 0);
    }

    fn open_bob(&mut self, clock: &FixtureClock) {
        let sealed = self.first_flight(&framed(FIRST));
        let wire = unseal_first(&self.bob, &sealed);
        let session = self
            .alice
            .get_session_health(self.bob.my_user_id())
            .unwrap();
        let message_id = format!("opening-{}", session.session_id);
        self.enqueue(&message_id, wire, clock);
        self.open_queued(&[(&message_id, FIRST)]);
    }

    fn drive_pq(&mut self) {
        // Complete the identity proof and cross the sparse PQ-ratchet turn interval.
        for _ in 0..20 {
            let reply = envelope(&mut self.bob, self.alice.my_user_id(), b"reply");
            read_envelope(&mut self.alice, self.bob.my_user_id(), &reply, b"reply");
            let proof = envelope(&mut self.alice, self.bob.my_user_id(), b"proof");
            read_envelope(&mut self.bob, self.alice.my_user_id(), &proof, b"proof");
        }
        self.check_pq();
    }

    fn check_pq(&self) {
        let health = self
            .bob
            .get_session_health(self.alice.my_user_id())
            .unwrap();
        assert!(
            health.pq_epoch > 0,
            "must restore a ratchet after a real PQ turn"
        );
        assert_eq!(health.pq_authentication, PqAuthentication::ReceivedProven);
    }
}

// These messages are still unread in the platform ACK database. The restored core also asks
// while draining, so feed the response to every CheckAckInDb rather than bypassing the router.
fn resolve_acks(core: &mut Orchestrator, actions: Vec<Action>) -> Vec<Action> {
    let mut resolved = Vec::new();
    for action in actions {
        if let Action::CheckAckInDb { message_id } = action {
            let next = core.handle_event(IncomingEvent::AckDbResult {
                message_id,
                is_processed: false,
            });
            resolved.extend(resolve_acks(core, next));
        } else {
            resolved.push(action);
        }
    }
    resolved
}

fn unseal_first(core: &Orchestrator, sealed: &[u8]) -> Vec<u8> {
    let opened = core
        .open_first_flight(sealed)
        .expect("open sealed first flight");
    assert_eq!(opened.certificate, FLIGHT_MARKER);
    opened.wire_payload
}

/// `text` as a sender writes it: one KNST frame.
fn framed(text: &[u8]) -> Vec<u8> {
    construct_core::knst::frame_whole(text, 1, &[0x5a; 16]).unwrap()
}

fn envelope(core: &mut Orchestrator, peer: &str, text: &[u8]) -> Vec<u8> {
    let wire = core.encrypt_bytes_for(peer, text).unwrap();
    core.seal_envelope(peer, &wire)
        .expect("seal the ratchet envelope")
}

fn read_envelope(core: &mut Orchestrator, peer: &str, sealed: &[u8], expected: &[u8]) -> String {
    let opened = core
        .open_envelope(sealed)
        .expect("envelope pair opens writer ciphertext");
    assert_eq!(opened.device, peer);
    assert_eq!(
        core.decrypt_bytes_for(peer, &opened.body)
            .expect("read writer ratchet message"),
        expected
    );
    opened.session_id
}

fn write_active(dir: &Path, clock: &Arc<FixtureClock>) {
    fs::create_dir(dir).unwrap();
    let mut pair = Pair::new(clock);
    pair.begin(Prekeys::Signed);
    pair.open_bob(clock);
    pair.drive_pq();
    write(
        dir,
        "late",
        envelope(&mut pair.alice, pair.bob.my_user_id(), LATE),
    );
    pair.begin(Prekeys::Signed);
    pair.open_bob(clock);
    pair.drive_pq();
    write(
        dir,
        "current",
        envelope(&mut pair.alice, pair.bob.my_user_id(), CURRENT),
    );
    pair.save(dir);
}

fn read_active(dir: &Path, clock: &Arc<FixtureClock>) {
    let mut pair = Pair::load(dir, clock);
    pair.check_pq();
    let sender = pair.alice.my_user_id();
    let current = read_envelope(&mut pair.bob, sender, &read(dir, "current"), CURRENT);
    let late = read_envelope(&mut pair.bob, sender, &read(dir, "late"), LATE);
    assert!(
        current != late,
        "late message must read on a different state"
    );
    assert!(
        pair.bob.get_session_health(sender).unwrap().session_id == late,
        "the previous state decrypted and was promoted"
    );
}

fn write_first_flight(dir: &Path, clock: &Arc<FixtureClock>) {
    fs::create_dir(dir).unwrap();
    let mut pair = Pair::new(clock);
    pair.begin(Prekeys::OneTime);
    pair.open_bob(clock);
    assert_eq!(
        pair.bob.kyber_one_time_prekey_count(),
        0,
        "first flight burned the named Kyber OTPK"
    );
    write(dir, "later-flight", pair.first_flight(LATER_FLIGHT));
    write(
        dir,
        "identity-answer",
        envelope(&mut pair.bob, pair.alice.my_user_id(), REPLY),
    );
    pair.save(dir);
    for side in ["alice", "bob"] {
        write_refusals(&dir.join(side));
    }
}

fn read_first_flight(dir: &Path, clock: &Arc<FixtureClock>) {
    let mut pair = Pair::load(dir, clock);
    assert_eq!(pair.bob.kyber_one_time_prekey_count(), 0);
    let wire = unseal_first(&pair.bob, &read(dir, "later-flight"));
    assert_eq!(
        pair.bob
            .decrypt_bytes_for(pair.alice.my_user_id(), &wire)
            .unwrap(),
        LATER_FLIGHT
    );
    let later = pair.first_flight(b"sealed after initiator restore");
    let wire = unseal_first(&pair.bob, &later);
    assert_eq!(
        pair.bob
            .decrypt_bytes_for(pair.alice.my_user_id(), &wire)
            .unwrap(),
        b"sealed after initiator restore"
    );
    read_envelope(
        &mut pair.alice,
        pair.bob.my_user_id(),
        &read(dir, "identity-answer"),
        REPLY,
    );
    let proof = envelope(&mut pair.alice, pair.bob.my_user_id(), PROOF);
    read_envelope(&mut pair.bob, pair.alice.my_user_id(), &proof, PROOF);
    assert_eq!(
        pair.bob
            .get_session_health(pair.alice.my_user_id())
            .unwrap()
            .pq_authentication,
        PqAuthentication::ReceivedProven
    );
}

fn write_queue(dir: &Path, clock: &Arc<FixtureClock>) {
    fs::create_dir(dir).unwrap();
    let mut pair = Pair::new(clock);
    pair.begin(Prekeys::OneTime);
    for (index, (name, text)) in MAILBOX.into_iter().enumerate() {
        let wire = pair
            .alice
            .encrypt_bytes_for(pair.bob.my_user_id(), &framed(text))
            .unwrap();
        // The platform keeps unacknowledged ciphertext, not the volatile core queue.
        write(dir, name, &wire);
        let actions = pair.enqueue(name, wire, clock);
        if index == 0 {
            assert!(
                actions.iter().any(|a| matches!(
                    a, Action::OpenReceiving { contact_id } if contact_id == pair.alice.my_user_id()
                )),
                "writer must schedule an open and exit before running it"
            );
        }
    }
    assert_eq!(
        pair.bob.pending_message_count(pair.alice.my_user_id()),
        MAILBOX.len()
    );
    assert!(!pair.bob.has_active_session(pair.alice.my_user_id()));
    pair.save(dir);
}

fn read_queue(dir: &Path, clock: &Arc<FixtureClock>) {
    let mut pair = Pair::load(dir, clock);
    assert_eq!(
        pair.bob.pending_message_count(pair.alice.my_user_id()),
        0,
        "core queues are volatile"
    );
    assert_eq!(pair.bob.kyber_one_time_prekey_count(), 1);
    assert_eq!(pair.bob.otpk_count(), 1);
    for (index, (name, _)) in MAILBOX.into_iter().enumerate() {
        let actions = pair.enqueue(name, read(dir, name), clock);
        let sender = pair.alice.my_user_id();
        if index == 0 {
            assert!(
                actions.iter().any(|a| matches!(
                    a, Action::OpenReceiving { contact_id } if contact_id == sender
                )),
                "the open the writer left is dead: the first replayed message asks for a new one"
            );
        } else {
            assert!(
                actions.iter().any(|a| matches!(
                    a, Action::MessageQueuedPendingInit { contact_id, .. } if contact_id == sender
                )),
                "the next replayed message waits for the open this run asked for"
            );
        }
    }
    pair.open_queued(&MAILBOX);
    assert_eq!(
        pair.bob.kyber_one_time_prekey_count(),
        0,
        "restored Kyber OTPK was used"
    );
    assert_eq!(pair.bob.otpk_count(), 0, "restored X25519 OTPK was used");
}

#[derive(Clone, Copy)]
enum Missing {
    Pair,
    FirstFlightKey,
}

impl Missing {
    const CASES: [Self; 2] = [Self::Pair, Self::FirstFlightKey];

    fn file(self) -> &'static str {
        match self {
            Self::Pair => "missing-pair.cfe",
            Self::FirstFlightKey => "missing-first-flight-key.cfe",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Pair => "has no envelope keys",
            Self::FirstFlightKey => "is in its first flights and has no first-flight key",
        }
    }
}

fn write_refusals(dir: &Path) {
    let coordination = Zeroizing::new(read(dir, "coordination.cfe"));
    for missing in Missing::CASES {
        let mut record: CfeOrchestratorStateV1 =
            cfe::decode_as(&coordination, CfeMessageType::OrchestratorState).unwrap();
        assert_eq!(record.envelope_book.len(), 1);
        assert!(record.envelope_book[0].first_flight.is_some());
        match missing {
            Missing::Pair => record.envelope_book.clear(),
            Missing::FirstFlightKey => record.envelope_book[0].first_flight = None,
        }
        let bad = Zeroizing::new(cfe::encode(CfeMessageType::OrchestratorState, &record).unwrap());
        write(dir, missing.file(), bad.as_slice());
    }
}

fn check_refusals(dir: &Path, clock: &Arc<FixtureClock>) {
    for (side, other_side) in [("alice", "bob"), ("bob", "alice")] {
        let side_dir = dir.join(side);
        let peer = fs::read_to_string(dir.join(other_side).join("device-id")).unwrap();
        let session = Zeroizing::new(read(&side_dir, "session.cfe"));
        for missing in Missing::CASES {
            let bad = Zeroizing::new(read(&side_dir, missing.file()));
            let mut core = load_local_keys(&side_dir, clock);
            core.import_orchestrator_state_cfe(&bad).unwrap();
            let reason = missing.reason();
            let Err(error) = core.import_session_cfe(&peer, &session) else {
                panic!("{side}: accepted a session that {reason}");
            };
            assert!(
                error.starts_with("SESSION_PREDATES_ENVELOPE:") && error.ends_with(reason),
                "{side}: wrong refusal for {reason}: {error}"
            );
            assert!(!core.has_active_session(&peer));
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let version = construct_core::CONSTRUCT_CORE_VERSION.trim_end_matches('\0');
    if matches!(args.as_slice(), [mode] if mode == "version") {
        println!("{version}");
        return;
    }
    let [mode, dir] = args.as_slice() else {
        panic!("usage: cross_version_session_restore [version | (write|read) DIRECTORY]");
    };
    let dir = Path::new(dir);
    println!("{version}: {}", mode.to_string_lossy());
    if mode == "write" {
        let clock = Arc::new(FixtureClock(SystemClock.now_ms()));
        write(dir, "clock", clock.0.to_be_bytes());
        write_active(&dir.join("active"), &clock);
        write_first_flight(&dir.join("first-flight"), &clock);
        write_queue(&dir.join("mailbox"), &clock);
    } else if mode == "read" {
        let clock = Arc::new(FixtureClock(u64::from_be_bytes(
            read(dir, "clock").try_into().unwrap(),
        )));
        read_active(&dir.join("active"), &clock);
        println!("  current PQ, late previous-state envelope, and device keys: OK");
        read_first_flight(&dir.join("first-flight"), &clock);
        println!("  initiator first flight, responder receive key, identity answer/proof: OK");
        read_queue(&dir.join("mailbox"), &clock);
        println!("  mailbox replay + receiving open with restored X25519 and Kyber OTPKs: OK");
        check_refusals(&dir.join("first-flight"), &clock);
        println!("  missing envelope pair and missing first-flight key (both roles): refused");
    } else {
        panic!("expected write or read");
    }
}
