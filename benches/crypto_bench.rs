//! Performance benchmarks for Construct Core crypto primitives.
//!
//! Run with:
//!   cargo bench
//!   cargo bench -- encrypt   # run only encrypt benchmarks
//!
//! Results are printed to stdout and saved as HTML reports in target/criterion/.

use construct_core::crypto::CryptoProvider;
use construct_core::crypto::SuiteID;
use construct_core::crypto::handshake::PqxdhInput;
use construct_core::crypto::handshake::x3dh::{self, X3DHPublicKeyBundle};
use construct_core::crypto::keys::build_prologue;
use construct_core::crypto::messaging::double_ratchet::DoubleRatchetSession;
use construct_core::crypto::suites::classic::ClassicSuiteProvider;
use construct_core::wire_payload;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

type Provider = ClassicSuiteProvider;

const NOW: u64 = 1_800_000_000;

/// The KEM's outcome, as both sides would hold it: nothing here is about the handshake.
const KEM: PqxdhInput<'static> = PqxdhInput {
    shared_secret: &[2; 32],
    kyber_public: &[3; 1568],
    kem_ciphertext: &[4; 1568],
    initiator_kem_identity: &[5; 1568],
};

// ── Shared setup ──────────────────────────────────────────────────────────────

/// Perform a full X3DH handshake and return two initialised DR sessions.
fn setup_sessions() -> (
    DoubleRatchetSession<Provider>,
    DoubleRatchetSession<Provider>,
) {
    let (alice_identity_priv, alice_identity_pub) = Provider::generate_kem_keys().unwrap();
    let (bob_identity_priv, bob_identity_pub) = Provider::generate_kem_keys().unwrap();
    let (bob_signed_prekey_priv, bob_signed_prekey_pub) = Provider::generate_kem_keys().unwrap();
    let (bob_signing_key, bob_verifying_key) = Provider::generate_signature_keys().unwrap();

    let bob_signature = {
        let prologue = build_prologue(SuiteID::CLASSIC);
        let mut msg = prologue;
        msg.extend_from_slice(bob_signed_prekey_pub.as_ref());
        Provider::sign(&bob_signing_key, &msg).unwrap()
    };

    let bob_bundle = X3DHPublicKeyBundle {
        identity_public: bob_identity_pub.clone(),
        signed_prekey_public: bob_signed_prekey_pub.clone(),
        signature: bob_signature,
        verifying_key: bob_verifying_key,
        suite_id: SuiteID::CLASSIC,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };

    let (root_key_alice, ephemeral) =
        x3dh::initiate::<Provider>(&alice_identity_priv, &bob_bundle, &KEM).unwrap();

    let mut alice_session = DoubleRatchetSession::<Provider>::new_initiator_session(
        &root_key_alice,
        ephemeral,
        &bob_identity_pub,
        "bob".to_string(),
        "alice".to_string(),
        SuiteID::CLASSIC,
        NOW,
    )
    .unwrap();

    let init_msg = alice_session.encrypt(b"__init__", NOW).unwrap();

    let alice_ephemeral_pub = Provider::kem_public_key_from_bytes(init_msg.dh_public_key.to_vec());
    let root_key_bob = x3dh::respond::<Provider>(
        &bob_identity_priv,
        &bob_signed_prekey_priv,
        None,
        &alice_identity_pub,
        &alice_ephemeral_pub,
        &KEM,
    )
    .unwrap();

    let (bob_session, _) = DoubleRatchetSession::<Provider>::new_responder_session(
        &root_key_bob,
        &bob_identity_priv,
        &init_msg,
        "alice".to_string(),
        "bob".to_string(),
        NOW,
    )
    .unwrap();

    (alice_session, bob_session)
}

// ── Benchmarks ────────────────────────────────────────────────────────────────

/// encrypt: measures one `encrypt()` call on an established session.
fn bench_encrypt(c: &mut Criterion) {
    let plaintexts: &[(&str, &[u8])] = &[
        ("50B", &[0x41u8; 50]),
        ("512B", &[0x41u8; 512]),
        ("4KB", &[0x41u8; 4096]),
    ];

    let mut group = c.benchmark_group("encrypt");
    for (label, plaintext) in plaintexts {
        group.bench_with_input(BenchmarkId::from_parameter(label), plaintext, |b, pt| {
            // Set up a fresh session for each benchmark *group*, then iterate.
            // We re-create once per benchmark group because encrypt mutates state.
            let (mut alice, _) = setup_sessions();
            b.iter(|| alice.encrypt(pt, NOW).expect("encrypt failed"));
        });
    }
    group.finish();
}

/// decrypt: measures one `decrypt()` call on an established session.
fn bench_decrypt(c: &mut Criterion) {
    let plaintexts: &[(&str, &[u8])] = &[
        ("50B", &[0x41u8; 50]),
        ("512B", &[0x41u8; 512]),
        ("4KB", &[0x41u8; 4096]),
    ];

    let mut group = c.benchmark_group("decrypt");
    for (label, plaintext) in plaintexts {
        group.bench_with_input(BenchmarkId::from_parameter(label), plaintext, |b, pt| {
            // Pre-encrypt a batch of messages so Bob can decrypt them in the loop.
            // Each iteration pops one pre-computed ciphertext from the queue.
            let (mut alice, mut bob) = setup_sessions();
            const BATCH: usize = 1000;
            let mut ciphertexts: std::collections::VecDeque<_> = (0..BATCH)
                .map(|_| alice.encrypt(pt, NOW).expect("pre-encrypt failed"))
                .collect();
            b.iter(|| {
                if ciphertexts.is_empty() {
                    // Refill when exhausted (rare in short bench runs).
                    ciphertexts.extend((0..BATCH).map(|_| alice.encrypt(pt, NOW).unwrap()));
                }
                let msg = ciphertexts.pop_front().unwrap();
                bob.decrypt(&msg, NOW).expect("decrypt failed")
            });
        });
    }
    group.finish();
}

/// roundtrip: end-to-end encrypt + decrypt latency.
fn bench_roundtrip(c: &mut Criterion) {
    let mut group = c.benchmark_group("roundtrip");
    group.bench_function("128B", |b| {
        let (mut alice, mut bob) = setup_sessions();
        let pt = vec![0x42u8; 128];
        b.iter(|| {
            let ct = alice.encrypt(&pt, NOW).expect("encrypt");
            bob.decrypt(&ct, NOW).expect("decrypt")
        });
    });
    group.finish();
}

/// wire_payload: pack + unpack (binary framing, no crypto).
fn bench_wire_payload(c: &mut Criterion) {
    let message = wire_payload::WireMessage {
        dh_public_key: [0x01; 32],
        message_number: 42,
        suite_id: 1,
        sealed_box: vec![0xAB; 60], // 12-byte nonce + 32-byte ct + 16-byte tag
        ..Default::default()
    };

    let mut group = c.benchmark_group("wire_payload");

    group.bench_function("pack", |b| {
        b.iter(|| wire_payload::pack(&message).expect("pack failed"));
    });

    let packed = wire_payload::pack(&message).unwrap();
    group.bench_function("unpack", |b| {
        b.iter(|| wire_payload::unpack(&packed).expect("unpack failed"));
    });

    group.finish();
}

/// session_serialize: DR session to its stored record and back.
fn bench_session_serialize(c: &mut Criterion) {
    let mut group = c.benchmark_group("session_serialize");
    let (alice, _) = setup_sessions();

    group.bench_function("to_record", |b| {
        b.iter(|| alice.to_record().expect("to_record failed"));
    });

    group.bench_function("from_record", |b| {
        let record = alice.to_record().expect("to_record failed");
        b.iter(|| {
            DoubleRatchetSession::<Provider>::from_record(record.clone(), NOW)
                .expect("from_record failed")
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_encrypt,
    bench_decrypt,
    bench_roundtrip,
    bench_wire_payload,
    bench_session_serialize,
);
criterion_main!(benches);
