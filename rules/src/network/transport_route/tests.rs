use super::*;
use serde_json::Value;

/// The cases iOS, Android and construct-client passed while each had its own machine.
fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).expect("json")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}

fn via(v: &Value) -> Via {
    match s(v, "via") {
        "direct" => Via::Direct,
        "veil" => Via::Veil,
        other => panic!("via {other}"),
    }
}

fn mode(v: &str) -> Mode {
    match v {
        "off" => Mode::Off,
        "auto" => Mode::Auto,
        "on" => Mode::On,
        other => panic!("mode {other}"),
    }
}

fn lane(v: &Value) -> Lane {
    match v.as_str().unwrap_or("auth") {
        "auth" => Lane::Auth,
        "sealed" => Lane::Sealed,
        other => panic!("lane {other}"),
    }
}

fn rpc_failure(v: &str) -> RpcFailure {
    match v {
        "transient_cancellation" => RpcFailure::TransientCancellation,
        "auth_rejected" => RpcFailure::AuthRejected,
        "application_error" => RpcFailure::ApplicationError,
        "tls_fingerprint_blocked" => RpcFailure::TlsFingerprintBlocked,
        "tls_cert_expired" => RpcFailure::TlsCertExpired,
        "web_tunnel_blocked" => RpcFailure::WebTunnelBlocked,
        "stale_local_proxy" => RpcFailure::StaleLocalProxy,
        "stream_timeout" => RpcFailure::StreamTimeout,
        "transport_unknown" => RpcFailure::TransportUnknown,
        other => panic!("rpc failure {other}"),
    }
}

fn stream_failure(v: &str) -> StreamFailure {
    match v {
        "open_timeout" => StreamFailure::OpenTimeout,
        "mid_session_timeout" => StreamFailure::MidSessionTimeout,
        "write_failed" => StreamFailure::WriteFailed,
        "closed" => StreamFailure::Closed,
        "transport_unknown" => StreamFailure::TransportUnknown,
        "mid_session_closed" => StreamFailure::MidSessionClosed,
        "mid_session_unknown" => StreamFailure::MidSessionUnknown,
        other => panic!("stream failure {other}"),
    }
}

fn state(v: &Value) -> State {
    match s(v, "kind") {
        "offline" => State::Offline,
        "direct" => State::Direct {
            fails: v["fails"].as_u64().unwrap() as u32,
            stream_fails: v["stream_fails"].as_u64().unwrap_or(0) as u32,
        },
        "veil_probing" => State::VeilProbing,
        "veil_active" => State::VeilActive {
            relay: s(v, "relay").to_owned(),
            port: v["port"].as_u64().unwrap() as u16,
            since_ms: v["since_ms"].as_i64().unwrap(),
            soft_fails: SoftFails {
                auth: v["soft_fails"]["auth"].as_u64().unwrap() as u32,
                sealed: v["soft_fails"]["sealed"].as_u64().unwrap() as u32,
            },
            front_fails: 0,
            recovering_silent_stream: v["recovering_silent_stream"].as_bool().unwrap_or(false),
        },
        "veil_cooldown" => State::VeilCooldown {
            until_ms: v["until_ms"].as_i64().unwrap(),
        },
        other => panic!("state {other}"),
    }
}

fn event(v: &Value) -> Event {
    match s(v, "kind") {
        "rpc_succeeded" => Event::RpcSucceeded {
            via: via(v),
            lane: lane(&v["lane"]),
        },
        "rpc_failed" => Event::RpcFailed {
            failure: rpc_failure(s(v, "failure")),
            via: via(v),
            foreground: v["foreground"].as_bool().unwrap(),
            lane: lane(&v["lane"]),
        },
        "stream_opened" => Event::StreamOpened { via: via(v) },
        "stream_failed" => Event::StreamFailed {
            failure: stream_failure(s(v, "failure")),
            via: via(v),
        },
        "network_path_changed" => Event::NetworkPathChanged {
            reachable: v["reachable"].as_bool().unwrap(),
        },
        "veil_mode_changed" => Event::VeilModeChanged,
        "veil_config_changed" => Event::VeilConfigChanged,
        "background_wake" => Event::BackgroundWake,
        "proxy_started" => Event::ProxyStarted {
            relay: s(v, "relay").to_owned(),
            port: v["port"].as_u64().unwrap() as u16,
            restarted: v["restarted"].as_bool().unwrap(),
        },
        "proxy_start_failed" => Event::ProxyStartFailed,
        "cooldown_elapsed" => Event::CooldownElapsed,
        "manual_reset" => Event::ManualReset,
        other => panic!("event {other}"),
    }
}

fn effect(v: &Value) -> Effect {
    match s(v, "kind") {
        "invalidate_grpc_client" => Effect::InvalidateGrpcClient,
        "set_veil_port" => Effect::SetVeilPort {
            port: v["port"].as_u64().map(|p| p as u16),
        },
        "request_proxy_start" => Effect::RequestProxyStart,
        "request_proxy_stop" => Effect::RequestProxyStop,
        "demote_relay" => Effect::DemoteRelay {
            relay: s(v, "relay").to_owned(),
        },
        "schedule_cooldown_end" => Effect::ScheduleCooldownEnd {
            at_ms: v["at_ms"].as_i64().unwrap(),
        },
        other => panic!("effect {other}"),
    }
}

fn config(defaults: &Value, over: &Value) -> Config {
    let get = |k: &str| over.get(k).unwrap_or(&defaults[k]).clone();
    Config {
        direct_fail_threshold: get("direct_fail_threshold").as_u64().unwrap() as u32,
        mid_session_death_weight: get("mid_session_death_weight").as_u64().unwrap() as u32,
        allow_direct_to_veil_escalation: get("allow_direct_to_veil_escalation").as_bool().unwrap(),
        veil_cooldown_ms: get("veil_cooldown_ms").as_i64().unwrap(),
        veil_soft_fail_threshold: get("veil_soft_fail_threshold").as_u64().unwrap() as u32,
        ..Config::default()
    }
}

/// Every shared case: the starting state, or the final state and the effects of the last event, in
/// order. `auto_keeps_veil_when_direct_answers` expected the opposite until 2026-12-20.
#[test]
fn the_route_follows_the_shared_vectors() {
    let v = vectors();
    let now = v["now_ms"].as_i64().unwrap();
    let defaults = &v["default_config"];
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 50, "the vector file has its cases");
    let mut failed = Vec::new();
    for case in cases {
        let name = s(case, "name");
        if let Some(init) = case.get("initial") {
            let got = initial(mode(s(init, "mode")), init["reachable"].as_bool().unwrap());
            if got != state(&case["expect_state"]) {
                failed.push(format!("{name}: {got:?}"));
            }
            continue;
        }
        let cfg = config(defaults, case.get("config").unwrap_or(&Value::Null));
        let m = mode(s(case, "mode"));
        let mut current = state(&case["state"]);
        let mut effects = Vec::new();
        for e in case["events"].as_array().unwrap() {
            let out = reduce(&current, &event(e), m, cfg, now);
            current = out.state;
            effects = out.effects;
        }
        if current != state(&case["expect_state"]) {
            failed.push(format!("{name}: state {current:?}"));
        }
        if let Some(expected) = case.get("expect_effects") {
            let expected: Vec<Effect> = expected.as_array().unwrap().iter().map(effect).collect();
            if effects != expected {
                failed.push(format!("{name}: effects {effects:?}, want {expected:?}"));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} cases:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

const RELAY: &str = "relay.example:443";

fn active(soft_fails: SoftFails, front_fails: u32) -> State {
    State::VeilActive {
        relay: RELAY.into(),
        port: 49262,
        since_ms: 1,
        soft_fails,
        front_fails,
        recovering_silent_stream: false,
    }
}

fn dial_failed(relay: &str) -> Event {
    Event::FrontDialFailed {
        relay: relay.into(),
        port: 49_262,
    }
}

fn dialed(relay: &str) -> Event {
    Event::FrontDialed {
        relay: relay.into(),
        port: 49_262,
    }
}

fn run(mut state: State, events: &[Event], mode: Mode) -> Outcome {
    let mut effects = Vec::new();
    for event in events {
        let out = reduce(&state, event, mode, Config::default(), 1_000_000);
        state = out.state;
        effects = out.effects;
    }
    Outcome { state, effects }
}

fn up(front_fails: u32) -> State {
    active(SoftFails::default(), front_fails)
}

#[test]
fn the_first_failed_dial_after_a_silent_stream_restarts_the_front_race() {
    let silent = Event::StreamFailed {
        failure: StreamFailure::MidSessionTimeout,
        via: Via::Veil,
    };
    let failed = dial_failed(RELAY);
    let waiting = run(
        up(0),
        &[
            silent.clone(),
            dial_failed("other.example:443"),
            Event::FrontDialFailed {
                relay: RELAY.into(),
                port: 49_263,
            },
        ],
        Mode::Auto,
    );
    assert!(matches!(waiting.state, State::VeilActive { .. }));
    assert!(
        waiting.effects.is_empty(),
        "a failure on another front has no effect"
    );

    let out = run(waiting.state, std::slice::from_ref(&failed), Mode::Auto);
    assert_eq!(out.state, State::VeilProbing);
    assert_eq!(
        out.effects,
        [
            Effect::DemoteRelay {
                relay: RELAY.into()
            },
            Effect::RequestProxyStop,
            Effect::SetVeilPort { port: None },
            Effect::RequestProxyStart,
            Effect::InvalidateGrpcClient,
        ]
    );

    for recovered in [dialed(RELAY), Event::StreamOpened { via: Via::Veil }] {
        let out = run(
            up(0),
            &[silent.clone(), recovered, failed.clone()],
            Mode::Auto,
        );
        assert_eq!(out.state, up(1));
    }

    let closed = Event::StreamFailed {
        failure: StreamFailure::MidSessionUnknown,
        via: Via::Veil,
    };
    assert_eq!(run(up(0), &[closed, failed], Mode::Auto).state, up(1));
}

/// The third dial in a row that fails leaves the front, for its fault, in either mode that has
/// one; the two before it only count (2026-11-24: 34 in a row moved nothing for 12.8 minutes).
#[test]
fn the_third_failed_dial_in_a_row_leaves_the_front() {
    for mode in [Mode::Auto, Mode::On] {
        let two = run(up(0), &[dial_failed(RELAY), dial_failed(RELAY)], mode);
        assert_eq!(two.state, up(2));
        assert_eq!(two.effects, vec![]);
        let three = run(up(0), &vec![dial_failed(RELAY); 3], mode);
        assert_eq!(three.state, State::VeilProbing);
        assert_eq!(
            three.effects,
            vec![
                Effect::DemoteRelay {
                    relay: RELAY.into()
                },
                Effect::RequestProxyStop,
                Effect::SetVeilPort { port: None },
                Effect::RequestProxyStart,
                Effect::InvalidateGrpcClient,
            ]
        );
    }
}

#[test]
fn a_dial_that_comes_up_starts_the_count_over() {
    let out = run(
        up(2),
        &[dialed(RELAY), dial_failed(RELAY), dial_failed(RELAY)],
        Mode::On,
    );
    assert_eq!(out.state, up(2));
}

/// A call answered over the connection that already stands is not a dial.
#[test]
fn a_call_that_answers_does_not_clear_failed_dials() {
    for lane in [Lane::Auth, Lane::Sealed] {
        let ok = Event::RpcSucceeded {
            via: Via::Veil,
            lane,
        };
        assert_eq!(run(up(2), &[ok], Mode::On).state, up(2));
    }
}

/// The other way too: a dial says nothing about calls, and soft failures keep the dials' count.
#[test]
fn dials_and_calls_are_counted_apart() {
    let soft = SoftFails { auth: 2, sealed: 1 };
    let out = run(
        active(soft, 1),
        &[dialed(RELAY), dial_failed(RELAY)],
        Mode::On,
    );
    assert_eq!(out.state, active(soft, 1));
    let failed = Event::RpcFailed {
        failure: RpcFailure::StreamTimeout,
        via: Via::Veil,
        foreground: true,
        lane: Lane::Sealed,
    };
    assert_eq!(
        run(up(2), &[failed], Mode::On).state,
        active(SoftFails { auth: 0, sealed: 1 }, 2)
    );
}

/// The address is the front, not the time: a late dial to the front before says nothing.
#[test]
fn another_fronts_dials_do_not_count() {
    let other = "other.example:443";
    let out = run(up(2), &[dial_failed(other), dialed(other)], Mode::On);
    assert_eq!(out.state, up(2));
    assert_eq!(out.effects, vec![]);
}

/// With no front up there is nothing to leave.
#[test]
fn dials_move_nothing_outside_an_active_front() {
    for state in [
        State::Offline,
        State::Direct {
            fails: 1,
            stream_fails: 0,
        },
        State::VeilProbing,
        State::VeilCooldown {
            until_ms: 2_000_000,
        },
    ] {
        let out = run(state.clone(), &vec![dial_failed(RELAY); 4], Mode::Auto);
        assert_eq!(out.state, state);
        assert_eq!(out.effects, vec![]);
    }
}

#[test]
fn a_new_front_starts_at_zero() {
    let started = Event::ProxyStarted {
        relay: RELAY.into(),
        port: 1,
        restarted: true,
    };
    let out = run(State::VeilProbing, &[started], Mode::On);
    assert!(matches!(
        out.state,
        State::VeilActive {
            front_fails: 0,
            recovering_silent_stream: false,
            since_ms: 1_000_000,
            ..
        }
    ));
}

/// The server's edge with a service restarting behind it: the path works.
#[test]
fn a_server_that_is_not_ready_moves_nothing() {
    let failed = |via| Event::RpcFailed {
        failure: RpcFailure::ServerNotReady,
        via,
        foreground: true,
        lane: Lane::Auth,
    };
    let veil = run(up(0), &vec![failed(Via::Veil); 4], Mode::On);
    assert_eq!((veil.state, veil.effects), (up(0), vec![]));
    let direct = run(
        State::Direct {
            fails: 1,
            stream_fails: 0,
        },
        &[failed(Via::Direct)],
        Mode::Auto,
    );
    assert_eq!(
        direct.state,
        State::Direct {
            fails: 1,
            stream_fails: 0
        }
    );
}

/// On a filtered Wi-Fi every new direct connection answered five or six calls and froze
/// (2026-12-19, todo 434): the answers cleared the count and Auto never left the direct path.
/// Mutation: weight 1 for `WentSilent`.
#[test]
fn a_direct_connection_that_answered_and_went_silent_is_left_at_once() {
    for lane in [Lane::Auth, Lane::Sealed] {
        let answered = Event::RpcSucceeded {
            via: Via::Direct,
            lane,
        };
        let out = run(
            State::Direct {
                fails: 1,
                stream_fails: 0,
            },
            &[answered, silent(Via::Direct, true, lane)],
            Mode::Auto,
        );
        assert_eq!(out.state, State::VeilProbing);
        assert_eq!(out.effects, [Effect::RequestProxyStart]);
    }
}

/// With nowhere to go — VEIL off, or Auto under a VPN — it stays, and a call nobody waits for
/// does not move the path. Mutation: skip the `foreground` or the escalation check.
#[test]
fn a_silent_connection_moves_nothing_without_a_way_out_or_a_person_waiting() {
    let direct = State::DIRECT;
    let person_waits = silent(Via::Direct, true, Lane::Sealed);
    let off = run(
        direct.clone(),
        std::slice::from_ref(&person_waits),
        Mode::Off,
    );
    let under_vpn = reduce(
        &direct,
        &person_waits,
        Mode::Auto,
        Config {
            allow_direct_to_veil_escalation: false,
            ..Config::default()
        },
        0,
    );
    for out in [off, under_vpn] {
        assert_eq!(
            out.state,
            State::Direct {
                fails: 2,
                stream_fails: 0
            }
        );
        assert_eq!(out.effects, vec![]);
    }
    let background = silent(Via::Direct, false, Lane::Sealed);
    assert_eq!(run(direct.clone(), &[background], Mode::Auto).state, direct);
}

/// Through VEIL it is the soft failure it was as `StreamTimeout`: one does not rotate the front.
/// Mutation: count `WentSilent` among the hard relay failures.
#[test]
fn a_silent_connection_through_veil_is_a_soft_failure() {
    let out = run(
        active(SoftFails::default(), 0),
        &[silent(Via::Veil, true, Lane::Sealed)],
        Mode::Auto,
    );
    assert_eq!(out.state, active(SoftFails { auth: 0, sealed: 1 }, 0));
    assert_eq!(out.effects, vec![Effect::InvalidateGrpcClient]);
}

/// iPhone, 2026-12-20: a call sent before VEIL came up was answered 60 ms after, and stopped it;
/// the stream, which never opened directly, waited 11 s more. Where a filter freezes connections
/// the first calls on each are answered, so no answer says that the path carries a session.
#[test]
fn in_auto_only_a_change_of_network_goes_back_to_the_direct_path() {
    let busy = active(SoftFails { auth: 1, sealed: 2 }, 1);
    for lane in [Lane::Auth, Lane::Sealed] {
        let answered = Event::RpcSucceeded {
            via: Via::Direct,
            lane,
        };
        let out = run(busy.clone(), &vec![answered; 5], Mode::Auto);
        assert_eq!((out.state, out.effects), (busy.clone(), vec![]));
    }
    let opened = Event::StreamOpened { via: Via::Direct };
    assert_eq!(run(busy.clone(), &[opened], Mode::Auto).state, busy);

    let changed = Event::NetworkPathChanged { reachable: true };
    let out = run(busy, &[changed], Mode::Auto);
    assert_eq!(out.state, State::DIRECT);
    assert!(out.effects.contains(&Effect::RequestProxyStop));
}

/// Redmi, 2026-12-20: the stream did not open in 2 s, a small answer came 0.2 s later and the count
/// started over, so it took a third failure to leave a path that carried no stream.
#[test]
fn an_answered_call_does_not_forgive_a_stream_that_did_not_open() {
    let not_opened = Event::StreamFailed {
        failure: StreamFailure::OpenTimeout,
        via: Via::Direct,
    };
    let answered = Event::RpcSucceeded {
        via: Via::Direct,
        lane: Lane::Auth,
    };
    let opened = Event::StreamOpened { via: Via::Direct };
    let call_failed = Event::RpcFailed {
        failure: RpcFailure::StreamTimeout,
        via: Via::Direct,
        foreground: true,
        lane: Lane::Auth,
    };
    let after = |events: &[&Event], mode| {
        let events: Vec<Event> = events.iter().map(|e| (*e).clone()).collect();
        run(State::DIRECT, &events, mode).state
    };
    let held = |fails, stream_fails| State::Direct {
        fails,
        stream_fails,
    };
    let auto = Mode::Auto;

    assert_eq!(after(&[&not_opened, &answered], auto), held(1, 1));
    let twice = [&not_opened, &answered, &answered, &not_opened];
    assert_eq!(after(&twice, auto), State::VeilProbing);
    let with_a_call = [&not_opened, &answered, &call_failed];
    assert_eq!(after(&with_a_call, auto), State::VeilProbing);

    // What was held against calls goes with an answer, as before.
    assert_eq!(after(&[&call_failed, &answered], auto), State::DIRECT);
    assert_eq!(after(&[&not_opened, &opened], auto), State::DIRECT);
    assert_eq!(
        after(&[&not_opened, &opened, &not_opened], auto),
        held(1, 1)
    );
    // With nowhere to go it only counts.
    assert_eq!(after(&twice, Mode::Off), held(2, 2));
}

fn silent(via: Via, foreground: bool, lane: Lane) -> Event {
    Event::RpcFailed {
        failure: RpcFailure::WentSilent,
        via,
        foreground,
        lane,
    }
}
