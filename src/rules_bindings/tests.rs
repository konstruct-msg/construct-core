use crate::rule_state::network::transport_route;

use super::*;

/// The access-renewal exports carry every field and arm through. Mutations that redden it:
/// swap two arms of a conversion; drop a field of the failure; route `landed` nowhere.
#[test]
fn access_renewal_crosses_the_bridge() {
    let refused = AccessCallFailure {
        status: Some(16),
        carried_token: true,
        is_sign_in: false,
        retried: false,
    };
    assert_eq!(
        access_after_call_failure(refused),
        AccessAfterCallFailure::RenewThenRetry
    );
    for failure in [
        AccessCallFailure {
            status: Some(14),
            ..refused
        },
        AccessCallFailure {
            carried_token: false,
            ..refused
        },
        AccessCallFailure {
            is_sign_in: true,
            ..refused
        },
        AccessCallFailure {
            retried: true,
            ..refused
        },
    ] {
        assert_eq!(
            access_after_call_failure(failure),
            AccessAfterCallFailure::Return
        );
    }

    let renewal = AccessRenewal::new();
    assert_eq!(renewal.ask(false, 0, 1), AccessRenewalAsk::AlreadyReplaced);
    assert_eq!(renewal.ask(true, 0, 1), AccessRenewalAsk::Start);
    assert!(renewal.is_running());
    assert_eq!(renewal.ask(true, 1, 1), AccessRenewalAsk::Join);
    renewal.landed();
    assert!(!renewal.is_running());
    assert_eq!(renewal.ask(true, 2, 1), AccessRenewalAsk::Hold);

    assert_eq!(access_renew_in_secs(Some(1_000), 0), 700);
    assert_eq!(access_renew_in_secs(None, 0), 0);
    assert!(access_timer_is_for_held_token(5, Some(5)));
    assert!(!access_timer_is_for_held_token(5, Some(6)));
    assert_eq!(access_retry_secs(), 60);
    let next = |o| access_next_renewal_in_secs(o, 0);
    assert_eq!(
        next(AccessSignInOutcome::Renewed { expires_at: 1_000 }),
        Some(700)
    );
    assert_eq!(next(AccessSignInOutcome::Failed), Some(60));
    assert_eq!(next(AccessSignInOutcome::Erased), None);
}

/// The link exports carry every field through. Mutations that redden it: swap two fields or
/// two arms of a conversion; accept a short key.
#[test]
fn linking_crosses_the_bridge() {
    let (identity, print, secret) = (vec![5u8; 32], vec![6u8; 32], vec![7u8; 32]);
    let offer = device_link_offer_qr(s("t"), Some(print.clone()), secret.clone()).unwrap();
    assert!(
        read_device_link_qr(offer)
            == Some(DeviceLinkQr::Offer {
                token: s("t"),
                fingerprint: Some(print.clone()),
                secret: Some(secret.clone()),
            })
    );
    let hybrid = vec![8u8; 64];
    let request = device_join_request_qr(
        identity.clone(),
        hybrid.clone(),
        secret.clone(),
        s("n"),
        s("p"),
    )
    .unwrap();
    assert!(
        read_device_link_qr(request)
            == Some(DeviceLinkQr::JoinRequest {
                device_id: crate::device_id::derive_device_id(&identity),
                identity_public: identity.clone(),
                fingerprint: Some(
                    crate::history::discovery::qr_fingerprint(&identity, &hybrid).into()
                ),
                secret: Some(secret.clone()),
                name: s("n"),
                platform: s("p"),
            })
    );
    assert!(read_device_link_qr(s("konstruct://add?invite=x")).is_none());
    for short in [31, 33] {
        let short = vec![1u8; short];
        assert!(device_link_offer_qr(s("t"), None, short.clone()).is_err());
        assert!(device_link_offer_qr(s("t"), Some(short.clone()), secret.clone()).is_err());
        for (identity, secret) in [(&short, &secret), (&identity, &short)] {
            let (identity, secret) = (identity.clone(), secret.clone());
            assert!(
                device_join_request_qr(identity, hybrid.clone(), secret, s("n"), s("p")).is_err()
            );
        }
    }
    assert_eq!(device_sign_in_message(s("id"), 12), b"id12".to_vec());

    // nonce (32) ‖ claims ‖ signature (64), as `session_token` reads it.
    let payload = [&[1u8; 32][..], br#"{"sub":"u","iat":3}"#, &[2u8; 64]].concat();
    let token = format!(
        "v4.public.{}",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
    );
    assert_eq!(
        session_token_claims(token.clone()),
        Some(SessionTokenClaims {
            user_id: Some(s("u")),
            issued_at: Some(3)
        })
    );
    assert_eq!(device_link_start_cursor(token), Some(s("3000-0")));
    assert_eq!(session_token_claims(s("t")), None);
    assert_eq!(device_link_start_cursor(s("t")), None);
}

/// Every step and end crosses. Mutations that redden it: swap two arms; a report dropped.
#[test]
fn a_join_crosses_the_bridge() {
    use DeviceJoinEnd as E;
    use DeviceJoinStep as S;
    let due = 3_000;
    let wait = || DeviceJoinWait::new(0);

    let join = wait();
    assert_eq!(join.next(1_000), S::Wait { ms: 2_000 });
    assert_eq!(join.next(due), S::Ask);
    join.on_status_failed(due);
    assert_eq!(join.next(due), S::Wait { ms: 3_000 });
    let due = 2 * due;
    assert_eq!(join.next(due), S::Ask);
    join.on_status(1, due);
    assert_eq!(join.next(due), S::SignIn);
    join.on_sign_in_failed(SendFailureKind::NoAnswer, due);
    assert_eq!(join.next(due), S::Wait { ms: 3_000 });
    join.on_sign_in_failed(SendFailureKind::Status { code: 16 }, due);
    assert_eq!(
        join.next(due),
        S::Ended {
            end: E::SignInRefused
        }
    );

    let join = wait();
    join.on_status(2, due);
    assert_eq!(join.next(due), S::Ended { end: E::Rejected });

    let join = wait();
    join.on_status(3, due);
    join.on_sign_in_failed(SendFailureKind::Status { code: 16 }, due);
    assert_eq!(join.next(due), S::Ended { end: E::Expired });

    let join = wait();
    join.on_status(1, due);
    join.on_sign_in_failed(SendFailureKind::NoAnswer, due + 600_000);
    assert_eq!(
        join.next(due),
        S::Ended {
            end: E::LetInUnreachable
        }
    );
}

fn s(v: &str) -> String {
    v.to_owned()
}

/// Mutations that redden it: `None`; `Some(vec![])`; the arguments ignored.
#[test]
fn the_relay_urls_cross_the_bridge() {
    let urls = vec![
        "turn:t.example:3478".to_owned(),
        "turns:t.example:5349".to_owned(),
    ];
    assert_eq!(call_relay_urls(Vec::new(), false), None);
    assert_eq!(call_relay_urls(urls.clone(), false), Some(urls.clone()));
    assert_eq!(
        call_relay_urls(urls, true),
        Some(vec!["turns:t.example:5349".to_owned()])
    );
}

/// The call machine's exports carry its state and every step through. Mutations that redden
/// it: swap two arms of any `machine` conversion, a snapshot field, an `Ended` field, a
/// timing.
#[test]
fn the_call_machine_crosses_the_bridge_whole() {
    let t = call_timings();
    assert_eq!(
        (
            t.unanswered_ms,
            t.offer_wait_ms,
            t.ice_restart_grace_ms,
            t.ended_memory_ms
        ),
        (90_000, 45_000, 2_000, 120_000)
    );
    assert_eq!(
        (
            t.max_ice_restarts,
            t.max_stream_retries,
            t.max_post_media_reconnects
        ),
        (3, 3, 5)
    );

    // Ours: dial, offer, ring, answer, media, ICE, stream, hang up.
    let m = CallMachine::new();
    assert_eq!(m.dial(s("c1"), s("b"), 1_000), CallDialAction::Start);
    assert_eq!(m.dial(s("c2"), s("x"), 1_000), CallDialAction::Busy);
    m.offer_sent(vec![s("d1"), s("d2")]);
    let snap = m.active().unwrap();
    assert_eq!(
        (snap.call_id.as_str(), snap.peer_user_id.as_str()),
        ("c1", "b")
    );
    assert_eq!(snap.direction, CallDirection::Outgoing);
    assert_eq!(snap.phase, CallMachinePhase::Dialing);
    assert_eq!(snap.offered, vec![s("d1"), s("d2")]);
    assert_eq!(snap.targets, vec![s("d1"), s("d2")]);
    assert_eq!(snap.started_at_ms, 1_000);
    assert!(m.ringing());
    assert_eq!(m.active().unwrap().phase, CallMachinePhase::Ringing);
    assert_eq!(
        m.answer_from(s("c1"), s("d2")),
        Some(CallAnswerDisposition::Accept {
            device: s("d2"),
            release: vec![s("d1")]
        })
    );
    assert_eq!(
        m.answer_from(s("c1"), s("d1")),
        Some(CallAnswerDisposition::ReleaseLate { device: s("d1") })
    );
    m.answered(2_000);
    m.media_connected();
    let snap = m.active().unwrap();
    assert_eq!(snap.phase, CallMachinePhase::Active);
    assert_eq!(snap.chosen, Some(s("d2")));
    assert_eq!(snap.answered_at_ms, Some(2_000));
    assert!(snap.media_connected && !snap.holds_offer && !snap.awaiting_offer_after_answer);
    assert_eq!(m.media_quality(true, 3_000), CallIceStep::Schedule);
    assert!(m.active().unwrap().reconnecting);
    assert_eq!(m.media_quality(true, 3_000), CallIceStep::Skip);
    assert_eq!(m.next_deadline(), Some(5_000));
    assert_eq!(m.tick(5_000), Some(CallDue::RestartIce));
    assert_eq!(m.media_quality(true, 5_000), CallIceStep::Skip);
    m.ice_restart_sent();
    assert_eq!(m.media_quality(true, 5_000), CallIceStep::Schedule);
    assert_eq!(m.stream_closed(5_000), Some(CallStreamStep::Reconnect));
    assert_eq!(m.server_error(CallSignalError::RateLimited, 5_000), None);
    let hangup = m.hang_up(9_000).unwrap();
    assert_eq!(hangup.reason, CallHangupReason::Normal);
    assert_eq!(hangup.targets, vec![s("d2")]);
    assert_eq!(
        hangup.route,
        CallHangupRoute {
            e2ee: true,
            stream: true
        }
    );
    let ended = hangup.ended;
    assert_eq!(
        (ended.call_id.as_str(), ended.peer_user_id.as_str()),
        ("c1", "b")
    );
    assert_eq!(ended.direction, CallDirection::Outgoing);
    assert_eq!(
        ended.cause,
        CallEndCause::Hangup {
            reason: CallHangupReason::Normal
        }
    );
    assert_eq!(
        ended.outcome,
        CallEndOutcome::Ended {
            connected_seconds: Some(7)
        }
    );
    assert_eq!(ended.history, Some(CallHistoryStatus::Completed));
    assert_eq!((ended.started_at_ms, ended.duration_seconds), (1_000, 7));
    assert!(m.recently_ended(s("c1"), 9_000));
    assert!(!m.recently_ended(s("c9"), 9_000));
    assert!(m.active().is_none());

    // Theirs, by push: wait for the offer, then it resumes the answer.
    let m = CallMachine::new();
    assert_eq!(m.push(s("c1"), s("a"), 0), CallPushAction::Begin);
    assert_eq!(m.push(s("c1"), s("a"), 0), CallPushAction::AlreadyTracking);
    assert_eq!(m.push(s("c2"), s("x"), 0), CallPushAction::DeclineBusy);
    assert_eq!(m.dial(s("c3"), s("a"), 0), CallDialAction::AnswerInstead);
    assert_eq!(m.accept(0), CallAcceptStep::WaitForOffer);
    assert!(m.active().unwrap().awaiting_offer_after_answer);
    assert_eq!(m.accept(0), CallAcceptStep::Ignore);
    assert_eq!(
        m.offer(s("c1"), s("a"), s("d1"), true, s("b"), 1),
        CallOfferStep::ResumeAnswer
    );
    assert!(m.active().unwrap().holds_offer);
    m.answered(2);
    assert_eq!(
        m.offer(s("c1"), s("a"), s("d1"), true, s("b"), 3),
        CallOfferStep::Renegotiate
    );
    assert_eq!(
        m.offer(s("c4"), s("x"), s("x1"), true, s("b"), 3),
        CallOfferStep::Busy
    );
    assert_eq!(m.media_quality(true, 3), CallIceStep::Skip);
    m.media_connected();
    assert_eq!(m.media_quality(true, 3), CallIceStep::CalleeWaits);
    let CallOfferStep::Fail { failure } = m.offer(s("c1"), s("a"), s("d1"), false, s("b"), 4)
    else {
        panic!("an unusable offer for the call in progress ends it");
    };
    assert_eq!(failure.ended.cause, CallEndCause::Local);
    assert_eq!(failure.ended.direction, CallDirection::Incoming);
    let hangup = failure.hangup.expect("answered: the caller is told");
    assert_eq!(hangup.reason, CallHangupReason::ConnectionFailed);
    assert_eq!(hangup.targets, vec![s("d1")]);

    // Theirs, by offer: held, then glare and the ways it ends.
    let m = CallMachine::new();
    assert_eq!(
        m.offer(s("c1"), s("a"), s("d1"), false, s("b"), 0),
        CallOfferStep::Ignore
    );
    assert_eq!(
        m.offer(s("c1"), s("a"), s("d1"), true, s("b"), 0),
        CallOfferStep::Ring
    );
    assert_eq!(m.active().unwrap().phase, CallMachinePhase::Incoming);
    assert_eq!(
        m.hangup_from(s("c1"), s("d9"), CallHangupReason::Normal, 0),
        CallRemoteHangupStep::Ignore
    );
    assert_eq!(m.accept(0), CallAcceptStep::ApplyOffer);
    assert_eq!(m.active().unwrap().phase, CallMachinePhase::Connecting);
    let CallRemoteHangupStep::End {
        release,
        reason,
        route,
        ended,
    } = m.hangup_from(s("c1"), s("d1"), CallHangupReason::Declined, 5)
    else {
        panic!("their decline ends the call");
    };
    assert!(release.is_empty());
    assert_eq!(reason, CallHangupReason::Declined);
    assert_eq!(
        route,
        CallHangupRoute {
            e2ee: false,
            stream: true
        }
    );
    assert_eq!(ended.history, Some(CallHistoryStatus::Declined));

    let m = CallMachine::new();
    m.dial(s("mine"), s("a"), 0);
    assert_eq!(
        m.offer(s("theirs"), s("a"), s("d1"), true, s("b"), 0),
        CallOfferStep::KeepOurs
    );
    let m = CallMachine::new();
    m.dial(s("mine"), s("b"), 0);
    m.offer_sent(vec![s("d1"), s("d2")]);
    assert_eq!(
        m.hangup_from(s("mine"), s("d1"), CallHangupReason::Busy, 0),
        CallRemoteHangupStep::DropDevice {
            remaining: vec![s("d2")]
        }
    );
    assert_eq!(
        m.offer(s("theirs"), s("b"), s("d1"), true, s("a"), 0),
        CallOfferStep::ReplaceOutgoing {
            replaced: s("mine")
        }
    );
    let CallDue::Unanswered { hangup } = m.tick(90_000).unwrap() else {
        panic!("nobody answered");
    };
    assert_eq!(hangup.reason, CallHangupReason::Timeout);
    assert_eq!(hangup.ended.outcome, CallEndOutcome::NoAnswer);
    assert_eq!(hangup.ended.history, Some(CallHistoryStatus::Missed));

    let m = CallMachine::new();
    m.push(s("c1"), s("a"), 0);
    m.accept(0);
    let CallDue::NoOffer { failure } = m.tick(45_000).unwrap() else {
        panic!("the offer never came");
    };
    assert_eq!(failure.ended.history, Some(CallHistoryStatus::Failed));

    let m = CallMachine::new();
    m.dial(s("c1"), s("b"), 0);
    let ended = m.server_error(CallSignalError::CallExpired, 0).unwrap();
    assert_eq!(
        ended.cause,
        CallEndCause::ServerError {
            error: CallSignalError::CallExpired
        }
    );
    assert_eq!(ended.outcome, CallEndOutcome::NoAnswer);
    m.dial(s("c2"), s("b"), 0);
    let ended = m.ended_by_server(CallHangupReason::Busy, 0).unwrap();
    assert_eq!(ended.outcome, CallEndOutcome::Busy);
    m.dial(s("c3"), s("b"), 0);
    for _ in 0..3 {
        m.stream_closed(0);
    }
    let Some(CallStreamStep::End { failure }) = m.stream_closed(0) else {
        panic!("nothing bounds the call");
    };
    assert_eq!(failure.ended.outcome, CallEndOutcome::Failed);
    m.dial(s("c4"), s("b"), 0);
    m.answer_from(s("c4"), s("d1"));
    m.answered(0);
    m.media_connected();
    for _ in 0..5 {
        m.stream_closed(0);
    }
    assert_eq!(m.stream_closed(0), Some(CallStreamStep::KeepOnMessagePath));
    assert_eq!(
        m.fail(0).unwrap().ended.history,
        Some(CallHistoryStatus::Completed)
    );
    assert_eq!(m.fail(0), None);
    assert_eq!(m.next_deadline(), None);
}

/// The call exports carry every variant through, both ways. Mutation that reddens it: swap two
/// arms of any call `From`.
#[test]
fn the_call_exports_carry_every_variant() {
    use CallHangupReason as R;
    let reasons = [
        R::Unspecified,
        R::Normal,
        R::Busy,
        R::Declined,
        R::Timeout,
        R::ConnectionFailed,
        R::AcceptedElsewhere,
    ];
    for (wire, reason) in reasons.into_iter().enumerate() {
        assert_eq!(call_hangup_reason_from_wire(wire as i32), reason);
        assert_eq!(call_hangup_reason_wire(reason), wire as i32);
    }
    use CallSignalError as E;
    let errors = [
        E::Unspecified,
        E::CalleeOffline,
        E::CalleeBusy,
        E::RateLimited,
        E::Unauthorized,
        E::CallExpired,
    ];
    for (wire, error) in errors.into_iter().enumerate() {
        assert_eq!(call_signal_error_from_wire(wire as i32), error);
    }
    // Each error reaches the rule as itself: busy and expired read apart from the rest.
    let outcomes: Vec<CallEndOutcome> = errors
        .into_iter()
        .map(|error| call_end_outcome(CallEndCause::ServerError { error }, None))
        .collect();
    use CallEndOutcome as O;
    assert_eq!(
        outcomes,
        vec![
            O::Failed,
            O::Failed,
            O::Busy,
            O::Failed,
            O::Failed,
            O::NoAnswer
        ]
    );
    let hangups: Vec<CallEndOutcome> = reasons
        .into_iter()
        .map(|reason| call_end_outcome(CallEndCause::Hangup { reason }, Some(4)))
        .collect();
    let ended = O::Ended {
        connected_seconds: Some(4),
    };
    assert_eq!(
        hangups,
        vec![
            ended,
            ended,
            O::Busy,
            O::Declined,
            O::NoAnswer,
            O::Failed,
            ended
        ]
    );
    assert_eq!(call_end_outcome(CallEndCause::Local, None), O::Failed);
    assert!(!call_outcome_wants_attention(ended));
    for o in [O::Declined, O::Busy, O::NoAnswer, O::Failed] {
        assert!(call_outcome_wants_attention(o), "{o:?}");
    }

    use crate::rule_state::calls::decisions::HistoryStatus;
    use CallHistoryStatus as H;
    for (status, crossed) in [
        (HistoryStatus::Completed, H::Completed),
        (HistoryStatus::Missed, H::Missed),
        (HistoryStatus::Declined, H::Declined),
        (HistoryStatus::Failed, H::Failed),
    ] {
        assert_eq!(H::from(status), crossed);
    }

    let offered = vec!["d1".to_string(), "d2".to_string()];
    assert_eq!(
        call_signal_targets(None, offered.clone(), None),
        offered.clone()
    );
    assert_eq!(
        call_offer_devices(offered.clone(), vec!["d2".into()], None),
        vec!["d2".to_string()]
    );
    assert!(!call_admits("d2".into(), Some("d1".into())));
    assert!(call_admits("d1".into(), Some("d1".into())));
}

/// A set is a set across the boundary: an answer in another order is the same set, and the
/// named one comes back sorted. Mutation that reddens it: compare the lists as they came.
#[test]
fn a_device_set_is_compared_as_a_set() {
    let ba = vec!["b".to_string(), "a".to_string()];
    assert_eq!(
        device_set_named(vec![vec![], ba.clone(), vec![]]),
        vec!["a".to_string(), "b".to_string()]
    );
    assert!(!device_set_should_ask(
        vec!["a".into(), "b".into()],
        Some(ba.clone())
    ));
    assert!(device_set_should_ask(ba, None));
}

/// The wrappers carry each variant through, both ways. Mutation that reddens it: swap two
/// arms of a `From` or of `after_send_failure`.
#[test]
fn the_exports_carry_every_variant() {
    assert_eq!(
        device_refusal_of(16, Some("1".into())),
        DeviceRefusalKind::Removed
    );
    assert_eq!(
        device_refusal_of(16, Some("2".into())),
        DeviceRefusalKind::NotFound
    );
    assert_eq!(device_refusal_of(16, None), DeviceRefusalKind::Unspecified);
    assert!(refusal_erases_device(DeviceRefusalKind::Removed, true));
    assert!(!refusal_erases_device(DeviceRefusalKind::NotFound, true));
    assert!(!refusal_erases_device(DeviceRefusalKind::Unspecified, true));
    assert_eq!(
        after_send_failure(SendFailureKind::NoAnswer),
        MessageAfterSendFailure::Queued
    );
    assert_eq!(
        after_send_failure(SendFailureKind::Status { code: 7 }),
        MessageAfterSendFailure::Failed
    );
    assert_eq!(generated_name("test".into()), "ancient sphinx");
    assert_eq!(
        shown_name(None, "Анна".into(), "anna_k".into(), "test".into()),
        "Анна"
    );
}

/// The batch-4 objects and functions carry their values through. Mutation that reddens it:
/// swap two arms of `intake_own_key` or `ReadMarkerOutcome`, or drop `restore`'s fields.
#[test]
fn the_batch_4_exports_carry_their_values() {
    let q = FanoutRetryState::new();
    q.enqueue(
        "m1".into(),
        "bob".into(),
        "me".into(),
        vec!["d2".into(), "d1".into()],
        1_000,
    );
    // An attempt first, so `restore` has more than defaults to carry.
    assert!(q.record_attempt("m1|bob".into(), 1_500).is_some());
    let all = q.all();
    assert_eq!(all[0].key, "m1|bob");
    assert_eq!(all[0].attempts, 1);
    assert_eq!(
        all[0].owed_device_ids,
        vec!["d1".to_string(), "d2".to_string()]
    );
    let restored = FanoutRetryState::restore(all.clone());
    assert_eq!(restored.all(), all);
    let back = FanoutRetryState::from_bytes(q.to_bytes().unwrap());
    assert_eq!(back.all(), all);
    assert_eq!(
        q.record_attempt("m1|bob".into(), 2_000).unwrap().attempts,
        2
    );
    assert_eq!(q.next_due(2_000), Some(122_000));

    let r = ReadMarkerState::new();
    let at = |ms, id: &str| ReadBoundary {
        sent_at_ms: ms,
        message_id: id.into(),
    };
    assert!(r.note_read("Bob".into(), at(10, "M")));
    assert_eq!(r.boundary("bob".into()), Some(at(10, "m")));
    assert_eq!(
        r.apply_marker("bob".into(), at(20, "n"), false, "me".into()),
        ReadMarkerOutcome::Drop
    );
    assert_eq!(
        r.apply_marker("bob".into(), at(20, "n"), true, "me".into()),
        ReadMarkerOutcome::Apply
    );
    assert_eq!(
        r.apply_marker("bob".into(), at(5, "n"), true, "me".into()),
        ReadMarkerOutcome::Ignore
    );
    let pending = r.take_pending();
    assert_eq!(pending.len(), 1);
    assert!(!r.has_pending());
    r.return_pending(pending);
    assert!(r.has_pending());
    let back = ReadMarkerState::from_bytes(r.to_bytes().unwrap());
    assert_eq!(back.boundary("bob".into()), Some(at(20, "n")));
    assert_eq!(
        read_unread_left(
            2,
            vec![
                ReadIncoming {
                    message_id: "a".into(),
                    at_ms: 1
                },
                ReadIncoming {
                    message_id: "b".into(),
                    at_ms: 2
                }
            ],
            at(9, "a")
        ),
        1
    );

    assert_eq!(intake_own_key(Some(2), 3, true), IntakeOwnKeyNext::Use);
    assert_eq!(intake_own_key(Some(0), 0, false), IntakeOwnKeyNext::Promote);
    assert_eq!(
        intake_own_key(None, 4, false),
        IntakeOwnKeyNext::Mint { above: 4 }
    );
    assert_eq!(intake_own_key(None, 4, true), IntakeOwnKeyNext::Wait);
    let published = IntakePublished {
        account_id: "me".into(),
        epoch: 10,
        key_id: "k".into(),
    };
    let kept = intake_published_to_bytes(published.clone()).unwrap();
    assert_eq!(intake_published_from_bytes(kept), Some(published.clone()));
    assert!(intake_server_holds(
        Some(published.clone()),
        "me".into(),
        "k".into(),
        12
    ));
    assert!(!intake_should_publish(Some(published.clone()), published));
    let state = crate::intake::IntakeKeyState {
        generation: 9,
        key: vec![1; 32],
    };
    assert_eq!(
        intake_key_record_decode(intake_key_record_encode(state.clone())),
        Some(state)
    );
    assert_eq!(
        intake_card_schedule(
            vec!["a".into(), "b".into()],
            "b".into(),
            vec![],
            "me".into(),
            vec![1]
        )
        .len(),
        1
    );
}

/// The cursor object carries each outcome and hold through. Mutation that reddens it: map
/// `Deferred` to `Durable` in `report`, or swap the two holds.
#[test]
fn the_stream_cursor_carries_outcomes_and_holds() {
    let cursor = StreamCursorState::new();
    cursor.track("a".into(), "1-0".into(), 10);
    cursor.track("b".into(), "2-0".into(), 11);
    assert_eq!(
        cursor.report("a".into(), StreamCursorOutcome::Deferred),
        None
    );
    assert_eq!(
        cursor.report("b".into(), StreamCursorOutcome::Durable),
        None
    );
    assert_eq!(
        cursor.head_blocker(),
        Some(StreamCursorBlocker {
            message_id: "a".into(),
            hold: StreamCursorHold::Deferred,
            tracked_at_ms: 10,
        })
    );
    assert_eq!(cursor.report("a".into(), StreamCursorOutcome::Skip), None);
    assert_eq!(cursor.resolve("a".into()).as_deref(), Some("2-0"));
    cursor.track("c".into(), "3-0".into(), 12);
    assert_eq!(
        cursor.head_blocker().map(|b| b.hold),
        Some(StreamCursorHold::Pending)
    );
    let skipped = cursor.skip_held_backlog().unwrap();
    assert_eq!((skipped.cursor.as_str(), skipped.held), ("3-0", 1));
    assert_eq!(
        cursor.track_resolved("4-0".into(), 13).as_deref(),
        Some("4-0")
    );
    assert_eq!(cursor.in_flight(), 0);
}

/// The hangup-route export carries every case through. Mutations that redden it: swap two arms of
/// `CallHangupSide`; swap `e2ee` and `stream`.
#[test]
fn the_hangup_route_export_carries_every_case() {
    let route = |side, reason| call_hangup_route(side, reason);
    assert_eq!(
        route(CallHangupSide::Local, CallHangupReason::Normal),
        CallHangupRoute {
            e2ee: true,
            stream: true
        }
    );
    assert_eq!(
        route(CallHangupSide::Remote, CallHangupReason::Normal),
        CallHangupRoute {
            e2ee: false,
            stream: true
        }
    );
    assert_eq!(
        route(CallHangupSide::Local, CallHangupReason::AcceptedElsewhere),
        CallHangupRoute {
            e2ee: true,
            stream: false
        }
    );
}

/// Every case crosses to the same case with the same fields: the two print alike, and a state
/// goes there and back. Mutation: swap two arms or two fields of a conversion.
#[test]
fn every_route_case_crosses_as_itself() {
    let r = || "front:443".to_string();
    let states = [
        RouteState::Offline,
        RouteState::Direct {
            fails: 4,
            stream_fails: 2,
        },
        RouteState::VeilProbing,
        RouteState::VeilActive {
            relay: r(),
            port: 7,
            since_ms: 8,
            soft_fails: RouteSoftFails { auth: 1, sealed: 2 },
            front_fails: 3,
            recovering_silent_stream: false,
        },
        RouteState::VeilCooldown { until_ms: 9 },
    ];
    for state in states {
        let there = transport_route::State::from(state.clone());
        assert_eq!(format!("{there:?}"), format!("{state:?}"));
        assert_eq!(RouteState::from(there), state);
    }
    let (via, lane) = (RouteVia::Veil, RouteLane::Sealed);
    let events = [
        RouteEvent::RpcSucceeded { via, lane },
        RouteEvent::RpcFailed {
            failure: RouteRpcFailure::ServerNotReady,
            via,
            foreground: true,
            lane,
        },
        RouteEvent::StreamOpened { via },
        RouteEvent::StreamFailed {
            failure: RouteStreamFailure::WriteFailed,
            via,
        },
        RouteEvent::NetworkPathChanged { reachable: true },
        RouteEvent::VeilModeChanged,
        RouteEvent::VeilConfigChanged,
        RouteEvent::BackgroundWake,
        RouteEvent::ProxyStarted {
            relay: r(),
            port: 7,
            restarted: true,
        },
        RouteEvent::ProxyStartFailed,
        RouteEvent::FrontDialed {
            relay: r(),
            port: 49_262,
        },
        RouteEvent::FrontDialFailed {
            relay: r(),
            port: 49_262,
        },
        RouteEvent::CooldownElapsed,
        RouteEvent::ManualReset,
    ];
    for event in events {
        let there = transport_route::Event::from(event.clone());
        assert_eq!(format!("{there:?}"), format!("{event:?}"));
        assert_eq!(RouteEvent::from(there), event);
    }
    use transport_route::Effect as E;
    let effects = [
        E::InvalidateGrpcClient,
        E::SetVeilPort { port: Some(7) },
        E::RequestProxyStart,
        E::RequestProxyStop,
        E::DemoteRelay { relay: r() },
        E::ScheduleCooldownEnd { at_ms: 9 },
    ];
    for effect in effects {
        let here = RouteEffect::from(effect.clone());
        assert_eq!(format!("{here:?}"), format!("{effect:?}"));
    }
}

/// The route and the pin rule answer across the bridge: an event moves the state given, under
/// the mode, config and time given, and every argument reaches the rule.
#[test]
fn the_route_crosses_the_bridge() {
    let front = "front:443".to_string();
    let up = route_step(
        route_initial(RouteMode::On, true),
        RouteEvent::ProxyStarted {
            relay: front.clone(),
            port: 7,
            restarted: false,
        },
        RouteMode::On,
        route_default_config(),
        42,
    );
    assert_eq!(
        up.state,
        RouteState::VeilActive {
            relay: front.clone(),
            port: 7,
            since_ms: 42,
            soft_fails: RouteSoftFails::default(),
            front_fails: 0,
            recovering_silent_stream: false,
        }
    );
    let failed = RouteEvent::FrontDialFailed {
        relay: front,
        port: 7,
    };
    let once = RouteConfig {
        front_dial_fail_threshold: 1,
        ..route_default_config()
    };
    let left = route_step(up.state, failed, RouteMode::On, once, 43);
    assert_eq!(left.state, RouteState::VeilProbing);
    assert_eq!(
        left.effects[0],
        RouteEffect::DemoteRelay {
            relay: "front:443".into()
        }
    );
    assert_eq!(left.effects.len(), 5);
    let cooled = |mode| {
        route_step(
            RouteState::VeilCooldown { until_ms: 1 },
            RouteEvent::CooldownElapsed,
            mode,
            route_default_config(),
            2,
        )
        .state
    };
    assert_eq!(cooled(RouteMode::On), RouteState::VeilProbing);
    assert_eq!(
        cooled(RouteMode::Auto),
        RouteState::Direct {
            fails: 0,
            stream_fails: 0
        }
    );
    assert_eq!(route_initial(RouteMode::On, false), RouteState::Offline);
    assert_eq!(
        route_initial(RouteMode::Auto, true),
        RouteState::Direct {
            fails: 0,
            stream_fails: 0
        }
    );
}

#[test]
fn a_front_pin_crosses_the_bridge() {
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let held = |disputed| {
        Some(FrontHeldPin {
            spki: a.clone(),
            disputed,
        })
    };
    use FrontPinVerdict as V;
    let judge = |anchor, held, signed| judge_front_pin(anchor, held, b.clone(), signed);
    assert_eq!(judge(None, held(true), true), V::Repin);
    assert_eq!(judge_front_pin(None, held(true), a.clone(), true), V::Same);
    assert_eq!(judge(None, held(true), false), V::Unsigned);
    assert_eq!(judge(None, held(false), true), V::DiffersFromHeld);
    assert_eq!(
        judge(Some(a.clone()), held(true), true),
        V::DiffersFromAnchor
    );
}

/// The race of the fronts answers across the bridge, and every argument reaches it.
#[test]
fn the_race_of_the_fronts_crosses_the_bridge() {
    let candidate = |address: &str, silent| FrontCandidate {
        address: address.into(),
        spki: "one".into(),
        failures: 0,
        silent,
        disputed: false,
    };
    let order = front_dial_order(vec![candidate("a:443", true), candidate("b:443", false)]);
    assert_eq!(order, ["b:443", "a:443"]);
    let other = FrontCandidate {
        spki: "other".into(),
        ..candidate("c:443", true)
    };
    let machines = vec![candidate("a:443", false), candidate("b:443", false), other];
    assert_eq!(front_dial_order(machines), ["a:443", "c:443", "b:443"]);

    let dial = |address: &str, way, ended| FrontDial {
        address: address.into(),
        way,
        started_ms: 5_000,
        ended,
    };
    let next = |dials, now_ms| next_front_dial(order.clone(), dials, now_ms);
    use FrontDialWay::{Fallback, Native};
    let first = dial("b:443", Native, None);
    assert_eq!(
        next(vec![first.clone()], 5_100),
        NextFrontDial::Wait {
            until_ms: Some(6_000)
        }
    );
    assert_eq!(
        next(vec![first.clone()], 6_000),
        NextFrontDial::Native {
            address: "a:443".into(),
            timeout_ms: 8_000
        }
    );
    let failed = |address, way| dial(address, way, Some(FrontDialEnd::Failed));
    let other_key = dial("b:443", Native, Some(FrontDialEnd::AnotherKey));
    let native_over = vec![other_key, failed("a:443", Native)];
    assert_eq!(
        next(native_over.clone(), 6_000),
        NextFrontDial::Fallback {
            address: "a:443".into()
        }
    );
    let all = [native_over, vec![failed("a:443", Fallback)]].concat();
    assert_eq!(next(all, 6_000), NextFrontDial::AllFailed);

    let results = front_dial_results(
        vec![first, dial("a:443", Native, None)],
        Some("a:443".into()),
        6_000,
    );
    let said: Vec<_> = results
        .iter()
        .map(|r| (r.address.as_str(), r.standing))
        .collect();
    assert_eq!(
        said,
        [
            ("b:443", FrontStanding::Silent),
            ("a:443", FrontStanding::CameUp)
        ]
    );
}

/// The ticket rule and the stream's wait answer across the bridge, and every argument reaches them.
#[test]
fn tickets_and_the_stream_wait_cross_the_bridge() {
    const DAY: i64 = 24 * 3_600;
    let front = HeldFront {
        address: "front:443".into(),
        bearer_until_s: Some(60 * DAY),
        key_bound_until_s: None,
        in_use: false,
        failing: false,
        disputed: false,
        unknown: false,
        asked_in_vain: 0,
    };
    let by = |ticket| FrontAsk::By {
        address: "front:443".into(),
        ticket,
    };
    let ask = |now_s| next_front_ask(vec![front.clone()], now_s);
    assert_eq!(ask(0), by(FrontTicket::KeyBound));
    assert_eq!(ask(60 * DAY), by(FrontTicket::Bearer));
    assert_eq!(next_front_ask(vec![], 0), FrontAsk::Unnamed);
    let spare = HeldFront {
        address: "spare:443".into(),
        key_bound_until_s: Some(60 * DAY),
        ..front.clone()
    };
    let both = vec![
        spare.clone(),
        HeldFront {
            address: "other:443".into(),
            ..spare
        },
    ];
    assert_eq!(next_front_ask(both, 0), FrontAsk::NoneDue);
}

/// The reaction exports carry every field and arm through. Mutations that redden it: drop the
/// emoji or the clock of `Set`; map `Remove` to `Add`; lose the plan's lower-case target.
#[test]
fn reactions_cross_the_bridge() {
    let held = ReactionRow {
        emoji: "😂".into(),
        timestamp_ms: 100,
    };
    let id = "0F8FAD5B-D9CB-469F-A165-70867728950E".to_owned();
    assert_eq!(
        reaction_apply(
            Some(held.clone()),
            reaction_incoming(1, "🔥".into()),
            101,
            id.clone()
        ),
        ReactionDecision::Set {
            emoji: "🔥".into(),
            timestamp_ms: 101
        }
    );
    assert_eq!(
        reaction_apply(
            Some(held.clone()),
            Some(ReactionIncoming::Remove),
            101,
            id.clone()
        ),
        ReactionDecision::Clear
    );
    assert_eq!(
        reaction_apply(Some(held), Some(ReactionIncoming::Remove), 100, id.clone()),
        ReactionDecision::KeepExisting
    );
    assert_eq!(
        reaction_apply(None, None, 1, id.clone()),
        ReactionDecision::DropInvalid
    );
    assert_eq!(
        reaction_incoming(2, String::new()),
        Some(ReactionIncoming::Remove)
    );
    assert_eq!(
        reaction_local_toggle(Some("🔥".into()), "🔥".into()),
        Some(ReactionIncoming::Remove)
    );
    let plan = reaction_send_plan(id.clone(), None, reaction_like(), 7).expect("a plan");
    assert_eq!(plan.target_message_id, id.to_lowercase());
    assert_eq!(
        plan.incoming,
        ReactionIncoming::Add {
            emoji: reaction_like()
        }
    );
    assert_eq!(plan.timestamp_ms, 7);
    assert_eq!(reaction_target_id(id.clone()), Some(id.to_lowercase()));
    assert!(reaction_is_valid_emoji("❤️".into()) && !reaction_is_valid_emoji("H".into()));
    assert_eq!(reaction_normalize_timestamp(0, 9), 9);
    assert_eq!(reaction_orphan_cutoff(7 * 24 * 3600 * 1000 + 5), 5);
}

/// As `every_route_case_crosses_as_itself`. Mutation: swap two arms of a conversion.
#[test]
fn every_stream_link_case_crosses_as_itself() {
    use crate::rule_state::network::{stream_link, stream_open::OpenPath};
    let (attempt, page) = (3, 4);
    let events = [
        StreamLinkEvent::Start { fast_udp: true },
        StreamLinkEvent::Stop,
        StreamLinkEvent::Route {
            network: 5,
            channel: 6,
            state: RouteState::VeilProbing,
        },
        StreamLinkEvent::Ended {
            attempt,
            failure: Some(RouteRpcFailure::WentSilent),
        },
        StreamLinkEvent::Migrated {
            attempt,
            kept: true,
        },
        StreamLinkEvent::PageEnded { page },
        StreamLinkEvent::Token { renewed: true },
        StreamLinkEvent::Check,
        StreamLinkEvent::Wake,
    ];
    for event in events {
        let there = stream_link::Event::from(event.clone());
        assert_eq!(format!("{there:?}"), format!("{event:?}"));
    }
    use stream_link::Command as C;
    let over = OpenPath::FastUdp;
    let why = StreamCloseReason::Silent;
    let commands = [
        C::Open { attempt, over },
        C::Close { attempt, why },
        C::Probe { attempt },
        C::Migrate { attempt },
        C::FetchPage { page },
        C::RenewToken,
        C::Report {
            event: transport_route::Event::StreamOpened {
                via: RouteVia::Veil,
            },
        },
    ];
    for command in commands {
        let here = StreamLinkCommand::from(command.clone());
        assert_eq!(format!("{here:?}"), format!("{command:?}"));
    }
}

/// The stream's machine keeps its state across the bridge, and what is so now reaches the rule: a
/// front to go to shortens the direct attempt, unless its ticket is over.
#[test]
fn the_stream_link_crosses_the_bridge() {
    let now = |ms, unix_s| StreamLinkNow {
        ms,
        unix_s,
        mode: RouteMode::Auto,
        may_escalate: true,
        fronts: vec![HeldFront {
            address: "front:443".into(),
            bearer_until_s: Some(1_000),
            key_bound_until_s: None,
            in_use: false,
            failing: false,
            disputed: false,
            unknown: false,
            asked_in_vain: 0,
        }],
    };
    let direct = || StreamLinkEvent::Route {
        network: 1,
        channel: 1,
        state: route_initial(RouteMode::Auto, true),
    };
    let wait = |unix_s, may_escalate| {
        let link = StreamLink::new();
        let now = StreamLinkNow {
            may_escalate,
            ..now(0, unix_s)
        };
        link.step(StreamLinkEvent::Start { fast_udp: false }, now.clone());
        link.step(direct(), now.clone());
        // Past the page, which every attempt asks for at two seconds.
        let late = StreamLinkNow { ms: 2_000, ..now };
        link.step(StreamLinkEvent::Wake, late).commands.len()
    };
    assert_eq!(wait(10, true), 2, "closed and reported");
    assert_eq!(wait(2_000, true), 1, "the ticket is over: the page alone");
    assert_eq!(wait(10, false), 1, "a VPN");

    let link = StreamLink::new();
    link.step(StreamLinkEvent::Start { fast_udp: false }, now(0, 10));
    let step = link.step(direct(), now(0, 10));
    assert_eq!(
        step.commands,
        [StreamLinkCommand::Open {
            attempt: 1,
            over: StreamOpenPath::Direct
        }]
    );
    assert_eq!(step.standing, StreamStanding::Opening);
    let step = link.frame(1, 90);
    assert_eq!(
        step.commands,
        [StreamLinkCommand::Report {
            event: RouteEvent::StreamOpened {
                via: RouteVia::Direct
            }
        }]
    );
    assert_eq!(step.wake_at_ms, Some(45_090));
    assert_eq!(step.standing, StreamStanding::Open);
}

/// Pauses drawn by one phone differ: phones cut off together do not come back together.
#[test]
fn the_pauses_of_the_stream_link_are_drawn() {
    let pause = || {
        let now = StreamLinkNow {
            ms: 0,
            unix_s: 0,
            mode: RouteMode::Off,
            may_escalate: false,
            fronts: vec![],
        };
        let link = StreamLink::new();
        link.step(StreamLinkEvent::Start { fast_udp: false }, now.clone());
        let route = StreamLinkEvent::Route {
            network: 1,
            channel: 1,
            state: route_initial(RouteMode::Off, true),
        };
        link.step(route, now.clone());
        let over = StreamLinkEvent::Ended {
            attempt: 1,
            failure: None,
        };
        link.step(over, now).wake_at_ms.expect("a pause")
    };
    let drawn: std::collections::BTreeSet<i64> = (0..20).map(|_| pause()).collect();
    assert!(drawn.len() > 10, "{drawn:?}");
    assert!(drawn.iter().all(|ms| (700..1_300).contains(ms)));
}

/// The suspension crosses the bridge and is kept: every argument reaches the rule, every kind
/// stays its own, and the bytes are a CFE envelope of its type. Mutations that redden it: swap two
/// arms of `OutgoingKind`; drop the trailer; write another type; start from a new state.
#[test]
fn account_suspension_crosses_the_bridge_and_is_kept() {
    use OutgoingKind::*;
    let allowed = |s: &AccountSuspension| {
        [Words, Call, TakeBack, Upkeep, OwnDevices].map(|kind| s.allows(kind))
    };

    let state = AccountSuspension::new();
    assert!(!state.refused(9, None));
    assert_eq!(allowed(&state), [true; 5]);
    assert!(state.refused(9, Some("1".into())));
    assert_eq!(allowed(&state), [false, false, true, true, true]);

    let kept = state.to_bytes().unwrap();
    assert_eq!(
        crate::cfe::decode(&kept).unwrap().msg_type,
        crate::cfe::CfeMessageType::AccountSuspension
    );
    let again = AccountSuspension::from_bytes(kept);
    assert!(!again.allows(Words), "a restart lifts nothing");
    assert!(again.trust_level(3));
    assert!(again.allows(Words));
    assert!(again.trust_level(6));
    assert!(!again.allows(Words));

    assert!(AccountSuspension::from_bytes(b"not an envelope".to_vec()).allows(Words));
}

/// An hour after an answer that lacked the key: the routine waits, the missing key does not.
#[test]
fn a_missing_server_key_is_asked_for_ahead_of_the_routine() {
    use crate::rules_bindings::{ServerTrustNeed, server_trust_ask_due};
    let ask = |need| server_trust_ask_due(need, Some(1_000), 1_000 + 3_600);
    assert!(!ask(ServerTrustNeed::Routine));
    assert!(ask(ServerTrustNeed::KeyMissing));
}
