use super::*;

use crate::crypto::keys::ClassicKeys;
use crate::utils::time::now;

// ── What a decrypted message becomes (TODO 94) ─────────────────────────────

/// A KNST control frame, as `knst::frame_whole` writes it.
fn control_frame(content_type: u8, body: &[u8]) -> Vec<u8> {
    crate::knst::frame_whole(body, content_type, &[0x5a; 16]).unwrap()
}

/// The second of two frames a body of `content_type` is split into.
fn part_of(content_type: u8) -> Vec<u8> {
    let body = vec![7u8; crate::knst::CHUNK_PAYLOAD_SIZE + 1];
    crate::knst::encode_chunks(&body, content_type, &[0x5a; 16]).unwrap()[1].clone()
}

const SIGNAL: &[u8] = b"\x0a\x06call-1";

/// The extension's peek classifies, then wipes: the text has no reader there. `zeroize` on a `Vec`
/// writes zeros over its whole capacity and then empties it, so an emptied buffer is the
/// observable trace of the wipe.
///
/// Mutation: drop `plaintext.zeroize()` in `peek_verdict` — this reddens.
#[test]
fn a_peek_wipes_what_it_decrypted() {
    for (mut plaintext, expected) in [
        (control_frame(1, b"hello"), PeekVerdict::Visible),
        (control_frame(14, b"receipt"), PeekVerdict::Control),
        (control_frame(12, SIGNAL), PeekVerdict::Control),
        (control_frame(31, b"newer"), PeekVerdict::Visible),
        (control_frame(200, b"newer"), PeekVerdict::Control),
        (b"hello".to_vec(), PeekVerdict::Unreadable),
    ] {
        assert_eq!(peek_verdict(&mut plaintext), expected);
        assert!(
            plaintext.is_empty(),
            "wiped after classification ({expected:?})"
        );
    }
}

/// One classification for both paths: what `decrypted_actions` puts before the person — a message,
/// or the placeholder for one this version cannot show — is exactly what the peek calls visible.
/// Mutation: call an unsupported message `Control` in the peek — this reddens.
#[test]
fn the_peek_and_the_receive_path_agree() {
    for plaintext in [
        b"hello".to_vec(),
        control_frame(1, b"hello"),
        control_frame(23, b"copy"),
        control_frame(14, b"receipt"),
        control_frame(12, SIGNAL),
        control_frame(31, b"newer"),
        control_frame(200, b"newer"),
        part_of(30),
        part_of(1),
    ] {
        let announced = decrypted_actions(
            "d".into(),
            "m".into(),
            plaintext.clone(),
            Default::default(),
        )
        .iter()
        .any(|a| {
            matches!(
                a,
                Action::NotifyNewMessage { .. } | Action::UnsupportedMessage { .. }
            )
        });
        let visible = peek_verdict(&mut plaintext.clone()) == PeekVerdict::Visible;
        assert_eq!(visible, announced, "{plaintext:?}");
    }
}

/// What is no frame is dropped by name, with the reason for the log: never announced, never
/// handed over as a message. Until 0.98 it was both, as text of a build from before the frame.
///
/// Mutation: answer a refusal with an empty list — this reddens.
#[test]
fn a_plaintext_that_is_no_frame_is_dropped_by_name() {
    let mut damaged = control_frame(1, b"hello");
    damaged[29] = 200;
    for plaintext in [b"hello".to_vec(), SIGNAL.to_vec(), damaged] {
        let actions = decrypted_actions("dev".into(), "m".into(), plaintext, Default::default());
        assert!(
            matches!(
                actions.as_slice(),
                [Action::MalformedDropped { message_id }, Action::NotifyError { code, .. }]
                    if message_id == "m" && code == "MALFORMED_WIRE_PAYLOAD"
            ),
            "{actions:?}"
        );
    }
}

/// What an envelope said, none of it the default: each reading hands it back as it came.
fn facts() -> crate::orchestration::EnvelopeFacts {
    crate::orchestration::EnvelopeFacts {
        account_id: "account".into(),
        sent_at: 1_700_000_000,
        order_key: "k".into(),
        own_copy: true,
    }
}

/// The defect: a sealed call signal (every one iOS sends) said GENERIC on the envelope and
/// left as `MessageDecrypted`, with a notification. Mutation: drop the call-signal arm — this
/// reddens.
#[test]
fn a_sealed_call_signal_is_named_by_its_frame() {
    let actions = decrypted_actions("dev".into(), "m".into(), control_frame(12, SIGNAL), facts());
    assert_eq!(
        actions,
        vec![Action::CallSignalDecrypted {
            contact_id: "dev".into(),
            message_id: "m".into(),
            proto_bytes: SIGNAL.to_vec(),
            envelope: facts(),
        }],
        "the frame's body alone, and nothing that would notify or reach the transcript"
    );
}

/// Anything else framed is a message, announced and handed over read: no header is left in it.
/// SENDER_SYNC among them — the table does not call it silent, the transcript pipeline reads it.
#[test]
fn a_framed_message_is_handed_over_read() {
    for content_type in [1u8, 23] {
        let mut frame = control_frame(content_type, b"hello");
        frame.extend_from_slice(&[0; 7]);
        let actions = decrypted_actions("dev".into(), "m".into(), frame, facts());
        assert_eq!(
            actions,
            vec![
                Action::NotifyNewMessage {
                    chat_id: "dev".into(),
                    preview: "hello".into(),
                },
                Action::MessageDecrypted {
                    contact_id: "dev".into(),
                    message_id: "m".into(),
                    part: MessagePart {
                        content_type,
                        e2e_message_id: "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a".into(),
                        index: 0,
                        total: 1,
                        length: 5,
                        body: b"hello".to_vec(),
                    },
                    envelope: facts(),
                },
            ]
        );
    }
}

/// Every other silent control frame is named too — a receipt, a card, a profile — with its
/// body and type, and nothing that notifies or reaches the transcript. Before 0.30 each left
/// sealed as MessageDecrypted with a NotifyNewMessage. Mutation: drop the branch — this reddens.
#[test]
fn a_sealed_control_frame_is_named_by_its_frame() {
    use crate::knst::ControlType;
    // 200: a silent type this build does not know — handed over for the platform to drop.
    for (content_type, control) in [
        (13u8, ControlType::Heartbeat),
        (14, ControlType::DeliveryReceipt),
        (25, ControlType::SessionPing),
        (26, ControlType::SessionReady),
        (27, ControlType::ContactCard),
        (29, ControlType::Profile),
        (30, ControlType::ReadSync),
        (128, ControlType::AccountKey),
        (129, ControlType::AccountKeyRequest),
        (130, ControlType::ChatJoins),
        (131, ControlType::Unknown { number: 131 }),
        (200, ControlType::Unknown { number: 200 }),
    ] {
        let actions = decrypted_actions(
            "dev".into(),
            "m".into(),
            control_frame(content_type, b"body"),
            facts(),
        );
        assert_eq!(
            actions,
            vec![Action::ControlFrameDecrypted {
                contact_id: "dev".into(),
                message_id: "m".into(),
                control,
                body: b"body".to_vec(),
                envelope: facts(),
            }],
            "type {content_type}"
        );
    }
}

/// A type this build does not know below the silent range is never text: no notification, no
/// body, only the placeholder's verdict with the message's own id — the same from every part of
/// it. Until 0.106 it was a `MessageDecrypted`, a bubble of its bytes. Mutation: hand it over as
/// a message, or name the envelope's id instead of the frame's — this reddens.
#[test]
fn a_message_this_version_cannot_show_is_not_text() {
    let id = [0x5a; 16];
    let split = vec![b'x'; crate::knst::CHUNK_PAYLOAD_SIZE + 1];
    let mut frames = vec![
        control_frame(31, b"from a newer version"),
        control_frame(0, b"zero"),
    ];
    frames.extend(crate::knst::encode_chunks(&split, 31, &id).unwrap());
    for frame in frames {
        let content_type = frame[5];
        assert_eq!(
            decrypted_actions("dev".into(), "m".into(), frame, facts()),
            vec![Action::UnsupportedMessage {
                contact_id: "dev".into(),
                message_id: "m".into(),
                e2e_message_id: "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a".into(),
                content_type,
                envelope: facts(),
            }],
        );
    }
}

/// A part of a silent frame — a call signal, read markers, a type from the silent range — is
/// dropped and recorded, never handed over as a message part: its other parts are never put
/// together, and a client that took it for a message would show it. Before 0.107 it came as a
/// part and each client kept a list of numbers to drop it by. A part of a message is still a part.
/// Mutation: read a silent part as a message, or drop a message part — a case reddens.
#[test]
fn a_part_of_a_silent_frame_is_dropped_not_handed_over() {
    for content_type in [12u8, 14, 30, 200] {
        let actions = decrypted_actions(
            "dev".into(),
            "m".into(),
            part_of(content_type),
            Default::default(),
        );
        assert!(
            matches!(&actions[..], [Action::MalformedDropped { message_id }, Action::NotifyError { .. }] if message_id == "m"),
            "type {content_type}: {actions:?}"
        );
    }
    let actions = decrypted_actions("dev".into(), "m".into(), part_of(1), Default::default());
    let Some(Action::MessageDecrypted { part, .. }) = actions.last() else {
        panic!("{actions:?}");
    };
    assert_eq!((part.index, part.total, part.length), (1, 2, 3771));
    assert_eq!(part.body, [7]);
}

fn make_orchestrator(user_id: &str) -> Orchestrator {
    let keys = ClassicKeys::generate(now()).unwrap();
    Orchestrator::new(keys, user_id.to_string())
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
    crate::wire_payload::pack(&crate::wire_payload::WireMessage {
        dh_public_key: [7u8; 32],
        message_number: msg_num,
        suite_id: 1,
        kem_ciphertext: kem_ct.map(<[u8]>::to_vec),
        sealed_box: vec![0u8; 32],
        ..Default::default()
    })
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
        envelope_session: None,
        envelope: Default::default(),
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
/// Mutation: route on a default message number when the parse fails — the event
/// produces routing actions and this reddens.
#[test]
fn an_unparseable_payload_is_refused_not_routed() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "m-garbage".to_string(),
        from: "bob".to_string(),
        data: vec![0xFFu8; 7],
        envelope_session: None,
        envelope: Default::default(),
    });
    assert!(
        matches!(
            actions.as_slice(),
            [Action::MalformedDropped { .. }, Action::NotifyError { code, .. }]
                if code == "MALFORMED_WIRE_PAYLOAD"
        ),
        "the drop verdict and its reason, nothing routed: {actions:?}"
    );
}

/// A message in a suite this build no longer reads can never open either. The verdict drops
/// it and names it, so the platform records it and moves past it instead of logging that the
/// core decided nothing (2026-10-01, a suite-3 message from a device on an old build).
///
/// Mutation: `malformed` returns only the `NotifyError` — this reddens.
#[test]
fn a_message_in_a_retired_suite_is_dropped_by_name() {
    let mut o = make_orchestrator("alice");
    let mut suite_3 = crate::wire_payload::pack(&crate::wire_payload::WireMessage {
        dh_public_key: [0x11; 32],
        message_number: 3,
        previous_chain_length: 1,
        suite_id: 1,
        sealed_box: vec![0x44; 60],
        ..Default::default()
    })
    .unwrap();
    let at = crate::wire_payload::HEADER_SIZE;
    suite_3[at - 2..at].copy_from_slice(&3u16.to_le_bytes());

    let actions = o.handle_event(IncomingEvent::MessageReceived {
        sender_certificate: None,
        message_id: "m-suite-3".to_string(),
        from: "bob".to_string(),
        data: suite_3,
        envelope_session: None,
        envelope: Default::default(),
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
        envelope_session: None,
        envelope: Default::default(),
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
        envelope_session: None,
        envelope: Default::default(),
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
        envelope_session: None,
        envelope: Default::default(),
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

/// The completion ends the open in flight and announces the session.
#[test]
fn test_session_init_completed_clears_lock() {
    let mut o = make_orchestrator("alice");
    assert!(o.opens.begin("bob"));
    let actions = o.handle_event(IncomingEvent::SessionInitCompleted {
        contact_id: "bob".to_string(),
        session_data: vec![], // empty → only ends the open
    });
    assert!(!o.opens.contains("bob"));
    // Should include NotifySessionCreated.
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::NotifySessionCreated { .. }))
    );
}

/// A record that does not restore opened nothing: said so, and no session is announced.
///
/// Mutation: go on after a failed import — this reddens.
#[test]
fn a_session_that_does_not_import_is_not_announced() {
    let mut o = make_orchestrator("alice");
    let actions = o.handle_event(IncomingEvent::SessionInitCompleted {
        contact_id: "bob".to_string(),
        session_data: vec![1, 2, 3],
    });
    assert!(
        matches!(&actions[..], [Action::NotifyError { code, .. }] if code == "session_import_failed"),
        "{actions:?}"
    );
}

/// A send with no session to write on is refused by name: the calls screen reads the code of a
/// refused call signal.
///
/// Mutation: change either code — this reddens.
#[test]
fn a_send_that_cannot_be_encrypted_says_which() {
    let mut o = make_orchestrator("alice");
    let message = o.handle_event(IncomingEvent::OutgoingMessage {
        contact_id: "bob".to_string(),
        message_id: "m1".to_string(),
        plaintext: vec![1],
        content_type: 0,
    });
    let call = o.handle_event(IncomingEvent::OutgoingCallSignal {
        contact_id: "bob".to_string(),
        message_id: "c1".to_string(),
        proto_bytes: vec![1],
    });
    for (actions, expected) in [
        (message, "OUTGOING_MESSAGE_ENCRYPT_FAILED"),
        (call, "CALL_SIGNAL_ENCRYPT_FAILED"),
    ] {
        assert!(
            matches!(&actions[..], [Action::NotifyError { code, .. }] if code == expected),
            "{actions:?}"
        );
    }
}

fn decryption_error_needed(cid: &str) -> RoutingDecision {
    RoutingDecision::DecryptionErrorNeeded {
        contact_id: cid.to_string(),
        message_id: "unread".to_string(),
        ratchet_key: [4; 32],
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
    let actions = o.decision_to_actions(decryption_error_needed("bob"));
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::SendDecryptionError { .. } | Action::MarkProcessed { .. }
        )),
        "{actions:?}"
    );
}

/// The platforms restore a session through `import_session_cfe`: it must keep the record's
/// previous states and a retired top, or a restart undoes both.
///
/// Mutation: import only the top state as current in `import_session_cfe` — this reddens.
#[test]
fn the_platform_restore_keeps_previous_states_and_the_retire() {
    let mut o = make_orchestrator("alice");
    let peer = ClassicKeys::generate(now()).unwrap();
    let bundle = peer.registration_bundle();
    let device = crate::device_id::derive_device_id(&bundle.identity_public);
    o.lifecycle.open_classical(&device, &bundle);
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
    let actions = o.decision_to_actions(decryption_error_needed("bob"));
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
    assert!(o.opens.begin("bob"));

    let actions = o.decision_to_actions(RoutingDecision::NeedSessionInit {
        contact_id: "bob".to_string(),
        queued_count: 2,
    });

    assert!(matches!(
        actions.as_slice(),
        [Action::MessageQueuedPendingInit { contact_id, queued_count }]
            if contact_id == "bob" && *queued_count == 2
    ));
}
