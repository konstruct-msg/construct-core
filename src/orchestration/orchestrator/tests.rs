use super::*;

/// An unframed payload whose envelope names a silent control type is not announced — every
/// type of the silent table, not only 13 and 14, which were the two the rule used to name.
#[test]
fn an_unframed_payload_of_any_silent_type_is_not_announced() {
    for content_type in crate::knst::SILENT_CONTROL_TYPES {
        if content_type == crate::knst::CONTENT_TYPE_CALL_SIGNAL {
            continue; // has its own kind
        }
        assert_eq!(
            decrypted_kind(b"body", content_type),
            DecryptedKind::Message { announced: false },
            "{content_type}"
        );
    }
    for content_type in [0u8, 1, 2, 11, 15, 24, 28, 31] {
        assert_eq!(
            decrypted_kind(b"body", content_type),
            DecryptedKind::Message { announced: true },
            "{content_type}"
        );
    }
}
use crate::crypto::client_api::ClassicClient;
use crate::crypto::suites::classic::ClassicSuiteProvider;

// ── What a decrypted message becomes (TODO 94) ─────────────────────────────

/// A KNST control frame, as `knst::frame_whole` writes it.
fn control_frame(content_type: u8, body: &[u8]) -> Vec<u8> {
    crate::knst::frame_whole(body, content_type, &[0x5a; 16]).unwrap()
}

const SIGNAL: &[u8] = b"\x0a\x06call-1";
/// The content type a sealed envelope carries: absent, the generic baseline.
const SEALED: u8 = 0;

// ── Decrypted text is wiped, not merely freed ─────────────────────────────

/// Only the body leaves a control frame; the frame it came from is zeroed. `zeroize` on a
/// `Vec` writes zeros over its whole capacity and then empties it, so an emptied buffer is
/// the observable trace of the wipe.
///
/// Mutation: drop `plaintext.zeroize()` in `take_frame_body` — this reddens.
#[test]
fn a_frame_body_is_copied_out_and_the_frame_wiped() {
    let mut frame = control_frame(14, b"receipt");
    let body = take_frame_body(&mut frame);
    assert_eq!(body, b"receipt");
    assert!(
        frame.is_empty(),
        "the decrypted frame is wiped once its body is out"
    );
}

/// The extension's peek classifies, then wipes: the text has no reader there.
///
/// Mutation: drop `plaintext.zeroize()` in `peek_verdict` — this reddens.
#[test]
fn a_peek_wipes_what_it_decrypted() {
    for (mut plaintext, content_type, expected) in [
        (b"hello".to_vec(), SEALED, PeekVerdict::Visible),
        (control_frame(14, b"receipt"), SEALED, PeekVerdict::Control),
        (control_frame(12, SIGNAL), SEALED, PeekVerdict::Control),
        (b"heartbeat".to_vec(), 13, PeekVerdict::Control),
    ] {
        assert_eq!(peek_verdict(&mut plaintext, content_type), expected);
        assert!(
            plaintext.is_empty(),
            "wiped after classification ({expected:?})"
        );
    }
}

/// One classification for both paths: what `decrypted_actions` announces is exactly what the
/// peek calls visible.
#[test]
fn the_peek_and_the_receive_path_agree() {
    for (plaintext, content_type) in [
        (b"hello".to_vec(), SEALED),
        (b"typing".to_vec(), 30),
        (control_frame(14, b"receipt"), SEALED),
        (control_frame(12, SIGNAL), SEALED),
        (b"heartbeat".to_vec(), 13),
        (SIGNAL.to_vec(), 12),
    ] {
        let announced = decrypted_actions("d".into(), "m".into(), plaintext.clone(), content_type)
            .iter()
            .any(|a| matches!(a, Action::NotifyNewMessage { .. }));
        let mut copy = plaintext.clone();
        assert_eq!(
            peek_verdict(&mut copy, content_type) == PeekVerdict::Visible,
            announced,
            "{plaintext:?} / {content_type}"
        );
    }
}

/// The defect: a sealed call signal (every one iOS sends) said GENERIC on the envelope and
/// left as `MessageDecrypted`, with a notification. Mutation: read only `content_type` again
/// — this reddens.
#[test]
fn a_sealed_call_signal_is_named_by_its_frame() {
    let actions = decrypted_actions("dev".into(), "m".into(), control_frame(12, SIGNAL), SEALED);
    assert_eq!(
        actions,
        vec![Action::CallSignalDecrypted {
            contact_id: "dev".into(),
            message_id: "m".into(),
            proto_bytes: SIGNAL.to_vec(),
        }],
        "the frame's body alone, and nothing that would notify or reach the transcript"
    );
}

/// An identified envelope of type 12 whose body is the signal itself still reads as one.
#[test]
fn an_identified_unframed_call_signal_is_still_one() {
    let actions = decrypted_actions("dev".into(), "m".into(), SIGNAL.to_vec(), 12);
    assert_eq!(
        actions,
        vec![Action::CallSignalDecrypted {
            contact_id: "dev".into(),
            message_id: "m".into(),
            proto_bytes: SIGNAL.to_vec(),
        }]
    );
}

/// Anything else framed is a message as before — the frame is handed over whole.
#[test]
fn a_framed_message_is_still_a_message() {
    let frame = control_frame(1, b"hello");
    let actions = decrypted_actions("dev".into(), "m".into(), frame.clone(), SEALED);
    assert!(matches!(
        actions.first(),
        Some(Action::NotifyNewMessage { .. })
    ));
    assert_eq!(
        actions.last(),
        Some(&Action::MessageDecrypted {
            contact_id: "dev".into(),
            message_id: "m".into(),
            plaintext: frame
        })
    );
}

/// Every other silent control frame is named too — a receipt, a card, a profile — with its
/// body and type, and nothing that notifies or reaches the transcript. Before 0.30 each left
/// sealed as MessageDecrypted with a NotifyNewMessage. Mutation: drop the branch — this reddens.
#[test]
fn a_sealed_control_frame_is_named_by_its_frame() {
    for content_type in [13u8, 14, 25, 26, 27, 29] {
        let actions = decrypted_actions(
            "dev".into(),
            "m".into(),
            control_frame(content_type, b"body"),
            SEALED,
        );
        assert_eq!(
            actions,
            vec![Action::ControlFrameDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                content_type,
                body: b"body".to_vec(),
            }],
            "type {content_type}"
        );
    }
}

/// A type the table does not call silent stays a message, framed whole: the transcript
/// pipeline reassembles it.
#[test]
fn sender_sync_stays_a_message() {
    let frame = control_frame(23, b"copy");
    let actions = decrypted_actions("dev".into(), "m".into(), frame.clone(), SEALED);
    assert_eq!(
        actions.last(),
        Some(&Action::MessageDecrypted {
            contact_id: "dev".into(),
            message_id: "m".into(),
            plaintext: frame
        })
    );
}

/// A chunk of a split message is not a control frame, whatever its byte 5 says.
#[test]
fn a_chunk_naming_call_signal_is_not_taken_for_one() {
    let mut frame = control_frame(12, SIGNAL);
    frame[24..26].copy_from_slice(&2u16.to_be_bytes());
    let actions = decrypted_actions("dev".into(), "m".into(), frame, SEALED);
    assert!(
        actions
            .iter()
            .all(|a| !matches!(a, Action::CallSignalDecrypted { .. }))
    );
}

fn make_orchestrator(user_id: &str) -> Orchestrator {
    let client = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
    Orchestrator::new(client, user_id.to_string())
}

#[test]
fn test_new_orchestrator() {
    let o = make_orchestrator("alice");
    assert_eq!(o.my_user_id(), "alice");
    assert!(!o.has_active_session("bob"));
    assert_eq!(o.pending_message_count("bob"), 0);
}

/// A minimal valid packed wire payload (suite 1) for router tests — the
/// orchestrator derives msg_num/kem_ct from `data` via the canonical parser.
fn packed_wire(msg_num: u32, kem_ct: Option<&[u8]>) -> Vec<u8> {
    crate::wire_payload::pack(
        &[7u8; 32], msg_num, 0, 0, 0, 1, kem_ct, None, None,
        &[0u8; 32], // sealed box (never decrypted in these tests)
        0, 0, None,
    )
    .unwrap()
}

#[test]
fn test_message_received_no_session_fetches_bundle() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "msg-001".to_string(),
        from: "bob".to_string(),
        data: packed_wire(0, Some(&[5; 1568])),
        content_type: 0,
        envelope_session: None,
    });
    // A handshake with no session: open from it (no active session → NeedSessionInit).
    let fetches: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a, Action::OpenReceiving { .. }))
        .collect();
    assert!(!fetches.is_empty(), "expected OpenReceiving action");
}

/// The message number is read from the payload, so a payload that does not parse is refused
/// before routing: decrypt uses the same parser, and a routed message that can never open
/// would start a receiving open or answer with a DECRYPTION_ERROR. Until 2026-09-29 the event
/// also carried the platform's parse, and a non-zero `msg_num` there routed such a payload.
///
/// Mutation: route on a default message number when the parse fails — both events here
/// produce routing actions and this reddens.
#[test]
fn an_unparseable_payload_is_refused_not_routed() {
    let mut o = make_orchestrator("alice");
    let garbage = vec![0xFFu8; 7];
    for actions in [
        o.handle_event(IncomingEvent::MessageReceived {
            sender_certificate: None,
            message_id: "m-garbage".to_string(),
            from: "bob".to_string(),
            data: garbage.clone(),
            content_type: 0,
            envelope_session: None,
        }),
        o.handle_event(IncomingEvent::HeartbeatReceived {
            contact_id: "bob".to_string(),
            message_id: "hb-garbage".to_string(),
            data: garbage.clone(),
        }),
    ] {
        assert!(
            matches!(
                actions.as_slice(),
                [Action::MalformedDropped { .. }, Action::NotifyError { code, .. }]
                    if code == "MALFORMED_WIRE_PAYLOAD"
            ),
            "the drop verdict and its reason, nothing routed: {actions:?}"
        );
    }
}

/// A message in a suite this build no longer reads can never open either. The verdict drops
/// it and names it, so the platform records it and moves past it instead of logging that the
/// core decided nothing (2026-10-01, a suite-3 message from a device on an old build).
///
/// Mutation: `malformed` returns only the `NotifyError` — this reddens.
#[test]
fn a_message_in_a_retired_suite_is_dropped_by_name() {
    let mut o = make_orchestrator("alice");
    let mut suite_3 = crate::wire_payload::pack(
        &[0x11; 32],
        3,
        0,
        0,
        1,
        1,
        None,
        None,
        None,
        &[0x44; 60],
        0,
        0,
        None,
    )
    .unwrap();
    let at = crate::wire_payload::HEADER_SIZE;
    suite_3[at - 2..at].copy_from_slice(&3u16.to_le_bytes());

    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "m-suite-3".to_string(),
        from: "bob".to_string(),
        data: suite_3,
        content_type: 0,
        envelope_session: None,
    });
    assert!(
        actions.iter().any(
            |a| matches!(a, Action::MalformedDropped { message_id } if message_id == "m-suite-3")
        ),
        "{actions:?}"
    );
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::OpenReceiving { .. } | Action::SendDecryptionError { .. }
        )),
        "nothing is opened and nothing is sent: {actions:?}"
    );
}

#[test]
fn forget_contact_state_clears_pending_router_state_before_re_add() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "old-backlog".to_string(),
        from: "bob".to_string(),
        data: packed_wire(0, Some(&[5; 1568])),
        content_type: 0,
        envelope_session: None,
    });
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::OpenReceiving { contact_id } if contact_id == "bob"))
    );
    assert_eq!(o.pending_message_count("bob"), 1);

    o.forget_contact_state("bob");

    assert_eq!(
        o.pending_message_count("bob"),
        0,
        "local delete must remove stale queued msgNum=0 carriers before re-add"
    );
}

/// A KEM ciphertext on the wire is the handshake header the core decapsulates itself when
/// the message opens a session. Nothing hands it to the platform any more — the v1 action
/// did, and Android fed the ciphertext back in as the shared secret.
#[test]
fn a_kem_ciphertext_on_the_wire_is_not_handed_to_the_platform() {
    let mut o = make_orchestrator("alice");
    let kem = [1_u8, 2, 3];
    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "msg-002".to_string(),
        from: "bob".to_string(),
        data: packed_wire(0, Some(&kem)),
        content_type: 0,
        envelope_session: None,
    });
    let printed = format!("{actions:?}");
    assert!(
        !printed.contains("[1, 2, 3]"),
        "no action may carry the ciphertext: {printed}"
    );
}

#[test]
fn test_message_received_malformed_payload_notifies_without_heal() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "msg-003".to_string(),
        from: "bob".to_string(),
        data: vec![0u8; 4], // not a wire payload
        content_type: 0,
        envelope_session: None,
    });
    assert!(
        matches!(
            actions.as_slice(),
            [Action::MalformedDropped { message_id }, Action::NotifyError { code, .. }]
                if message_id == "msg-003" && code == "MALFORMED_WIRE_PAYLOAD"
        ),
        "expected the drop verdict and its reason, got {actions:?}"
    );
}

#[test]
fn test_app_launched_schedules_timers() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::AppLaunched);
    let timers: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a, Action::ScheduleTimer { .. }))
        .collect();
    // GC, plus the PQXDH v2 upgrade sweep.
    assert_eq!(timers.len(), 2);
}

#[test]
fn test_network_reconnected_schedules_gc() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::NetworkReconnected);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::ScheduleTimer { timer_id, .. } if timer_id == "gc_sweep"))
    );
}

#[test]
fn test_timer_gc_sweep_returns_actions() {
    let mut o = make_orchestrator("alice");
    // gc_sweep on empty state should return empty (no expired records).
    let actions = o.handle_event(IncomingEvent::TimerFired {
        timer_id: "gc_sweep".to_string(),
    });
    // May return prune actions even on empty store; just check no panic.
    let _ = actions;
}

#[test]
fn test_ack_received_produces_mark_delivered() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::AckReceived {
        message_id: "msg-xyz".to_string(),
    });
    assert_eq!(actions.len(), 1);
    assert!(
        matches!(&actions[0], Action::MarkMessageDelivered { message_id } if message_id == "msg-xyz")
    );
}

/// The init-in-flight lock is released by the completion — for a responder outright, and for
/// an initiator into the wait for the peer's acknowledgement, which is the confirm gate the
/// platform used to hold separately.
#[test]
fn test_session_init_completed_clears_lock() {
    let mut o = make_orchestrator("alice");
    o.sessions.handle("bob", SessionEvent::WantToOpen);
    let actions = o.handle_event(IncomingEvent::SessionInitCompleted {
        contact_id: "bob".to_string(),
        session_data: vec![], // empty → only releases the Opening phase
    });
    assert_eq!(o.sessions.phase("bob"), crate::orchestration::Phase::Absent);
    // Should include NotifySessionCreated.
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::NotifySessionCreated { .. }))
    );
}

fn decryption_error_needed(cid: &str) -> RoutingDecision {
    RoutingDecision::DecryptionErrorNeeded {
        contact_id: cid.to_string(),
        message_id: "unread".to_string(),
        ratchet_key: None,
        writer_certificate: None,
        reason: "AEAD decryption failed".to_string(),
        envelope_session: None,
    }
}

/// An unread message with no certificate names no writer to seal an error to, so none is
/// sent — and the message is not recorded, because the platform may still try it against the
/// sessions of the sender's other devices, where a recorded message would read as a duplicate.
///
/// Mutation: record it whether or not an error was built — this reddens.
#[test]
fn an_unread_message_with_no_error_to_send_is_not_recorded() {
    let mut o = make_orchestrator("alice");
    let actions = o.decision_to_actions(decryption_error_needed("bob"), "");
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::SendDecryptionError { .. } | Action::PersistAck { .. }
        )),
        "{actions:?}"
    );
    assert!(matches!(
        o.ack_is_processed("unread"),
        crate::orchestration::AckCheckResult::NotProcessed
            | crate::orchestration::AckCheckResult::NeedDbCheck
    ));
}

/// The platforms restore a session through `import_session_cfe`: it must keep the record's
/// previous states and a retired top, or a restart undoes both.
///
/// Mutation: import only the top state as current in `import_session_cfe` — this reddens.
#[test]
fn the_platform_restore_keeps_previous_states_and_the_retire() {
    use crate::crypto::handshake::x3dh::X3DHPublicKeyBundle;

    let mut o = make_orchestrator("alice");
    let peer = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
    let bundle = peer.get_registration_bundle().unwrap();
    let identity = peer.key_manager().identity_public_key().unwrap().clone();
    let device = crate::device_id::derive_device_id(&bundle.identity_public);
    let x3dh = X3DHPublicKeyBundle {
        identity_public: bundle.identity_public.clone(),
        signed_prekey_public: bundle.signed_prekey_public.clone(),
        signature: bundle.signature.clone(),
        verifying_key: bundle.verifying_key.clone(),
        suite_id: bundle.suite_id,
        one_time_prekey_public: None,
        one_time_prekey_id: None,
        spk_uploaded_at: 0,
        spk_rotation_epoch: 0,
        kyber_spk_uploaded_at: 0,
        kyber_spk_rotation_epoch: 0,
    };
    o.lifecycle
        .client
        .init_session(&device, &x3dh, &identity, 0)
        .unwrap();
    assert!(o.lifecycle.retire_current(&device));
    let saved = o.export_session_cfe(&device).unwrap();

    // A fresh core under the same local user stands in for the restart; the orchestrator
    // state (with the envelope book) loads first, as on the platform.
    let mut restored = make_orchestrator("alice");
    restored
        .import_orchestrator_state_cfe(&o.export_orchestrator_state_cfe().unwrap())
        .unwrap();
    let id = restored.import_session_cfe(&device, &saved).unwrap();

    assert!(id.is_empty(), "a retired top is not a current state");
    assert!(!restored.lifecycle.has_active_session(&device));
    assert_eq!(restored.lifecycle.previous_state_count(&device), 1);
}

/// A refused decrypt says why, beside the decryption error it produced.
#[test]
fn a_refused_decrypt_reports_its_cause() {
    let mut o = make_orchestrator("alice");
    let actions = o.decision_to_actions(decryption_error_needed("bob"), "");
    assert!(
        actions.iter().any(|a| matches!(
            a,
            Action::NotifyError { code, message }
                if code == DECRYPT_FAILED && message == "AEAD decryption failed"
        )),
        "the error lost the ratchet's reason: {actions:?}"
    );
}

// ── The init lock says what it did ────────────────────────────────────────

#[test]
fn test_message_arriving_during_init_is_reported_queued_not_dropped() {
    // Also formerly `vec![]`. The message is in `pending_queues` and drained by
    // SessionInitCompleted — iOS logged "holding the cursor for redelivery" over a message
    // the core was holding perfectly well.
    let mut o = make_orchestrator("alice");
    o.sessions.handle("bob", SessionEvent::WantToOpen);

    let actions = o.decision_to_actions(
        RoutingDecision::NeedSessionInit {
            contact_id: "bob".to_string(),
            queued_count: 2,
        },
        "",
    );

    assert!(matches!(
        actions.as_slice(),
        [Action::MessageQueuedPendingInit { contact_id, queued_count }]
            if contact_id == "bob" && *queued_count == 2
    ));
}
