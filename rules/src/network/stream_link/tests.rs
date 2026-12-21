use super::*;
use crate::network::transport_route::{Config, Effect, reduce};

/// The middle of the spread: pauses are even.
const EVEN: u16 = 32_768;

fn at(ms: i64) -> Now {
    Now {
        ms,
        chance: EVEN,
        mode: Mode::Auto,
        may_escalate: true,
        front_ready: true,
    }
}

/// VEIL is off: the direct path is the only one.
fn alone(ms: i64) -> Now {
    Now {
        mode: Mode::Off,
        ..at(ms)
    }
}

fn route(network: u64, channel: u64, state: State) -> Event {
    Event::Route {
        network,
        channel,
        state,
    }
}

fn direct() -> Event {
    route(1, 1, State::DIRECT)
}

fn veil(port: u16) -> State {
    State::VeilActive {
        relay: "front".into(),
        port,
        since_ms: 0,
        soft_fails: Default::default(),
        front_fails: 0,
        recovering_silent_stream: false,
    }
}

fn opens(attempt: u64, over: OpenPath) -> Command {
    Command::Open { attempt, over }
}

fn closes(attempt: u64, why: CloseReason) -> Command {
    Command::Close { attempt, why }
}

fn stream_failed(failure: StreamFailure, via: Via) -> Command {
    Command::Report {
        event: transport_route::Event::StreamFailed { failure, via },
    }
}

fn broke(attempt: u64) -> Event {
    Event::Ended {
        attempt,
        failure: Some(RpcFailure::TransportUnknown),
    }
}

fn refused(attempt: u64) -> Event {
    Event::Ended {
        attempt,
        failure: Some(RpcFailure::AuthRejected),
    }
}

/// Started on the direct path at 0: attempt 1 is under way.
fn opening(now: Now) -> Link {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: false }, now);
    let step = link.step(direct(), now);
    assert_eq!(step.commands, [opens(1, OpenPath::Direct)]);
    link
}

/// Attempt 1 open since 0.
fn open(now: Now) -> Link {
    let mut link = opening(now);
    let step = link.step(Event::Frame { attempt: 1 }, now);
    assert_eq!(step.standing, Standing::Open);
    link
}

/// The stream of attempt 1 was open and failed; the route said nothing changed.
fn after_a_break(link: &mut Link, now: Now) -> Step {
    let step = link.step(broke(1), now);
    assert!(matches!(step.commands[..], [Command::Report { .. }]));
    link.step(direct(), now)
}

#[test]
fn the_stream_is_opened_first_and_the_page_is_asked_for_only_when_it_does_not_open() {
    let mut link = opening(alone(0));
    let step = link.step(Event::Wake, alone(1_999));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(2_000)));
    let step = link.step(Event::Wake, alone(2_000));
    assert_eq!(step.commands, [Command::FetchPage { page: 1 }]);
    // Once for an attempt, and the attempt goes on.
    assert_eq!(step.wake_at_ms, Some(20_000));
    link.step(Event::PageEnded { page: 1 }, alone(2_300));
    let step = link.step(Event::Wake, alone(20_000));
    assert_eq!(
        step.commands,
        [
            closes(1, CloseReason::OpenTimeout),
            stream_failed(StreamFailure::OpenTimeout, Via::Direct)
        ]
    );
    let step = link.step(direct(), alone(20_010));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(21_010)));

    let mut link = open(at(0));
    assert_eq!(link.step(Event::Wake, at(2_000)).commands, []);
}

#[test]
fn an_attempt_that_failed_sooner_is_followed_by_the_page_once_the_route_has_answered() {
    let mut link = opening(at(0));
    let step = link.step(broke(1), at(100));
    assert_eq!(
        step.commands,
        [stream_failed(StreamFailure::TransportUnknown, Via::Direct)]
    );
    let step = link.step(direct(), at(101));
    assert_eq!(
        step.commands,
        [Command::FetchPage { page: 1 }, opens(2, OpenPath::Direct)]
    );
    // One page at a time: the first has not ended.
    link.step(broke(2), at(200));
    assert_eq!(link.step(direct(), at(201)).commands, []);
    // The page of another number is not the one under way.
    link.step(Event::PageEnded { page: 7 }, at(300));
    link.step(Event::Wake, at(1_201));
    link.step(broke(3), at(1_300));
    assert_eq!(link.step(direct(), at(1_301)).commands, []);
    link.step(Event::PageEnded { page: 1 }, at(1_400));
    link.step(Event::Wake, at(3_301));
    link.step(broke(4), at(3_400));
    let step = link.step(direct(), at(3_401));
    assert_eq!(step.commands, [Command::FetchPage { page: 2 }]);
}

#[test]
fn with_somewhere_to_go_the_direct_path_is_tried_twice_without_a_pause() {
    let mut link = opening(at(0));
    let step = link.step(Event::Wake, at(2_000));
    assert_eq!(step.commands[0], closes(1, CloseReason::OpenTimeout));
    let step = link.step(direct(), at(2_000));
    assert_eq!(step.commands[1], opens(2, OpenPath::Direct));
    assert_eq!(step.wake_at_ms, Some(2_800));
    link.step(Event::Wake, at(2_800));
    let step = link.step(route(1, 2, State::VeilProbing), at(2_800));
    // No page: what it would travel on is being left.
    assert_eq!((step.commands, step.wake_at_ms), (vec![], None));
    assert_eq!(step.standing, Standing::ComingUp);
    let step = link.step(route(1, 3, veil(5_000)), at(3_200));
    assert_eq!(step.commands, [opens(3, OpenPath::Veil)]);
    assert_eq!(link.step(Event::Wake, at(5_200)).commands.len(), 1);
}

#[test]
fn with_nowhere_to_go_the_second_attempt_waits() {
    let under_vpn = |ms| Now {
        may_escalate: false,
        ..at(ms)
    };
    let no_front = |ms| Now {
        front_ready: false,
        ..at(ms)
    };
    for now in [&alone as &dyn Fn(i64) -> Now, &under_vpn, &no_front] {
        let mut link = opening(now(0));
        link.step(broke(1), now(100));
        let step = link.step(direct(), now(100));
        assert_eq!(step.commands, [Command::FetchPage { page: 1 }]);
        assert_eq!(step.wake_at_ms, Some(1_100));
    }
}

#[test]
fn after_veil_failed_to_come_up_the_direct_path_gets_its_whole_time() {
    let mut link = opening(at(0));
    link.step(broke(1), at(0));
    link.step(route(1, 2, State::VeilProbing), at(0));
    let step = link.step(route(1, 2, State::VeilCooldown { until_ms: 9 }), at(5_000));
    assert_eq!(step.commands, [opens(2, OpenPath::Direct)]);
    link.step(Event::Wake, at(7_000));
    assert_eq!(link.step(Event::Wake, at(24_999)).commands, []);
    // The end of the rest after the failure says nothing new of VEIL.
    link.step(broke(2), at(24_999));
    let step = link.step(direct(), at(25_000));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(26_000)));
}

#[test]
fn pauses_double_up_to_thirty_seconds_and_spread_by_a_third() {
    let mut link = opening(alone(0));
    let mut ms = 0;
    let mut pauses = Vec::new();
    for attempt in 1..=8 {
        link.step(broke(attempt), alone(ms));
        let until = link.step(direct(), alone(ms)).wake_at_ms.unwrap();
        pauses.push(until - ms);
        ms = until;
        assert_eq!(
            link.step(Event::Wake, alone(ms)).commands,
            [opens(attempt + 1, OpenPath::Direct)]
        );
    }
    assert_eq!(
        pauses,
        [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000]
    );

    for (chance, pause) in [(0, 700), (u16::MAX, 1_299)] {
        let now = Now { chance, ..alone(0) };
        let mut link = opening(now);
        link.step(broke(1), now);
        assert_eq!(link.step(direct(), now).wake_at_ms, Some(pause));
    }
}

#[test]
fn a_stream_that_worked_is_opened_again_at_once_and_forgives_what_was_before() {
    let mut link = opening(alone(0));
    for attempt in 1..=3 {
        link.step(broke(attempt), alone(0));
        link.step(direct(), alone(0));
        link.step(Event::Check, alone(0));
    }
    link.step(Event::Frame { attempt: 4 }, alone(0));
    let step = link.step(broke(4), alone(10_000));
    assert_eq!(
        step.commands,
        [stream_failed(StreamFailure::MidSessionUnknown, Via::Direct)]
    );
    let step = link.step(direct(), alone(10_000));
    assert_eq!(step.commands, [opens(5, OpenPath::Direct)], "and no page");
    link.step(broke(5), alone(10_000));
    let step = link.step(direct(), alone(10_000));
    assert_eq!(step.wake_at_ms, Some(11_000), "the first pause again");
}

/// Opened again without a pause it would be so for ever, several times a second.
#[test]
fn a_stream_that_opens_and_dies_is_paused_longer_each_time() {
    let mut link = open(alone(0));
    let step = after_a_break(&mut link, alone(9_999));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(10_999)));
    link.step(Event::Wake, alone(10_999));
    link.step(Event::Frame { attempt: 2 }, alone(11_000));
    link.step(broke(2), alone(11_100));
    assert_eq!(link.step(direct(), alone(11_100)).wake_at_ms, Some(13_100));
}

#[test]
fn an_answer_of_the_server_is_not_the_paths_failure_and_is_always_paused_after() {
    let answers = [
        None,
        Some(RpcFailure::ServerNotReady),
        Some(RpcFailure::ApplicationError),
        Some(RpcFailure::TransientCancellation),
    ];
    for failure in answers {
        let ended = Event::Ended {
            attempt: 1,
            failure,
        };
        for (mut link, when) in [(opening(at(0)), 50), (open(at(0)), 60_000)] {
            let step = link.step(ended.clone(), at(when));
            assert_eq!(step.commands, [], "{failure:?}");
            assert_eq!(step.wake_at_ms, Some(when + 1_000));
            assert_eq!(step.standing, Standing::Paused);
        }
    }
}

#[test]
fn an_open_stream_is_left_only_after_an_unanswered_probe() {
    let mut link = open(at(0));
    link.step(Event::Frame { attempt: 1 }, at(31_000));
    // Woken for the frame before.
    let step = link.step(Event::Wake, at(45_000));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(76_000)));
    let step = link.step(Event::Wake, at(76_000));
    assert_eq!(step.commands, [Command::Probe { attempt: 1 }]);
    assert_eq!(step.wake_at_ms, Some(84_000));
    assert!(link.step(Event::Wake, at(83_999)).commands.is_empty());
    let step = link.step(Event::Wake, at(84_000));
    assert_eq!(
        step.commands,
        [
            closes(1, CloseReason::Silent),
            stream_failed(StreamFailure::MidSessionTimeout, Via::Direct)
        ]
    );
}

#[test]
fn a_check_gives_an_open_stream_eight_seconds() {
    let mut link = open(at(0));
    let step = link.step(Event::Check, at(5_000));
    assert_eq!(step.commands, [Command::Probe { attempt: 1 }]);
    assert_eq!(step.wake_at_ms, Some(13_000));
    // A second one does not put the end off.
    let step = link.step(Event::Check, at(9_000));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(13_000)));
    let step = link.step(Event::Frame { attempt: 7 }, at(9_100));
    assert_eq!(step.wake_at_ms, Some(13_000), "of a stream that is over");
    let step = link.step(Event::Frame { attempt: 1 }, at(9_100));
    assert_eq!(step.wake_at_ms, Some(54_100));
    link.step(Event::Check, at(10_000));
    let step = link.step(Event::Wake, at(18_000));
    assert_eq!(step.commands[0], closes(1, CloseReason::Silent));
    // A wake after sleep still gives the check a full eight seconds.
    let mut link = open(at(0));
    let step = link.step(Event::Wake, at(90_000));
    assert_eq!(step.commands, [Command::Probe { attempt: 1 }]);
    assert_eq!(step.wake_at_ms, Some(98_000));
    let step = link.step(Event::Frame { attempt: 1 }, at(97_000));
    assert_eq!(step.wake_at_ms, Some(142_000));
}

#[test]
fn a_check_ends_a_pause() {
    let mut link = opening(alone(0));
    link.step(broke(1), alone(0));
    link.step(direct(), alone(0));
    assert_eq!(
        link.step(Event::Check, alone(10)).commands,
        [opens(2, OpenPath::Direct)]
    );
    assert_eq!(link.step(Event::Check, alone(20)).commands, []);
}

#[test]
fn without_a_network_nothing_is_tried_and_with_one_at_once() {
    let mut link = open(at(0));
    let step = link.step(route(2, 2, State::Offline), at(1_000));
    assert_eq!(step.commands, [closes(1, CloseReason::RouteChanged)]);
    assert_eq!((step.wake_at_ms, step.standing), (None, Standing::NoWay));
    for event in [Event::Wake, Event::Check, broke(1)] {
        assert_eq!(link.step(event, at(90_000)).commands, []);
    }
    let step = link.step(route(3, 3, State::DIRECT), at(600_000));
    assert_eq!(step.commands, [opens(2, OpenPath::Direct)]);
    assert_eq!(step.wake_at_ms, Some(602_000), "the count starts over");
}

#[test]
fn a_stream_is_moved_only_off_a_way_calls_no_longer_take() {
    let opened_again = [
        closes(1, CloseReason::RouteChanged),
        opens(2, OpenPath::Direct),
    ];
    for mut link in [opening(at(0)), open(at(0))] {
        assert_eq!(link.step(direct(), at(100)).commands, []);
        let fails = State::Direct {
            fails: 1,
            stream_fails: 0,
        };
        assert_eq!(link.step(route(1, 1, fails), at(100)).commands, []);
        let mut replaced = link.clone();
        let step = replaced.step(route(1, 2, State::DIRECT), at(100));
        assert_eq!(step.commands, opened_again, "other connections");
        let step = link.step(route(2, 1, State::DIRECT), at(100));
        assert_eq!(step.commands, opened_again, "another network");
    }
}

#[test]
fn a_new_way_ends_a_pause_and_other_connections_on_the_same_do_not() {
    let mut link = opening(alone(0));
    link.step(broke(1), alone(0));
    link.step(direct(), alone(0));
    let step = link.step(route(1, 2, State::DIRECT), alone(100));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(1_000)));
    let step = link.step(route(2, 3, State::DIRECT), alone(200));
    assert_eq!(step.commands, [opens(2, OpenPath::Direct)]);
}

/// The word of the route that answers a failure may be that there is another way.
#[test]
fn on_a_new_way_nothing_is_owed_for_the_one_before() {
    let mut link = opening(alone(0));
    link.step(broke(1), alone(0));
    link.step(direct(), alone(0));
    link.step(Event::Wake, alone(1_000));
    link.step(broke(2), alone(1_000));
    let step = link.step(route(2, 2, State::DIRECT), alone(1_000));
    assert_eq!(step.commands, [opens(3, OpenPath::Direct)], "nor a page");
    link.step(broke(3), alone(1_000));
    let step = link.step(route(2, 2, State::DIRECT), alone(1_000));
    assert_eq!(
        step.commands,
        [Command::FetchPage { page: 2 }],
        "the page of the way before is not waited for"
    );
    assert_eq!(step.wake_at_ms, Some(2_000), "the first pause");

    // The second direct attempt is owed on each, and the first has its two seconds again.
    let mut link = opening(at(0));
    link.step(broke(1), at(0));
    link.step(direct(), at(0));
    link.step(route(2, 2, State::DIRECT), at(0));
    assert_eq!(link.step(Event::Wake, at(1_999)).commands, []);
    link.step(broke(3), at(1_999));
    let step = link.step(route(2, 2, State::DIRECT), at(1_999));
    assert_eq!(step.commands[1], opens(4, OpenPath::Direct));

    // And the renewal of the token.
    let renewed = Event::Token { renewed: true };
    let mut link = opening(at(0));
    link.step(refused(1), at(0));
    link.step(renewed.clone(), at(0));
    link.step(route(1, 2, veil(1)), at(0));
    link.step(refused(3), at(0));
    assert_eq!(
        link.step(renewed, at(0)).commands,
        [opens(4, OpenPath::Veil)]
    );
}

/// What the tunnel did says nothing of the direct path, and a front that came up is one to go to.
#[test]
fn each_way_is_remembered_for_itself() {
    let first_wait = |before: &[State]| {
        let mut link = Link::new();
        link.step(Event::Start { fast_udp: false }, at(0));
        for state in before {
            link.step(route(1, 1, state.clone()), at(0));
        }
        let attempt = link.attempts;
        link.step(broke(attempt), at(0));
        link.step(direct(), at(0));
        link.step(Event::Wake, at(2_000)).commands.len()
    };
    let cooldown = State::VeilCooldown { until_ms: 1 };
    assert_eq!(first_wait(&[veil(1)]), 2, "closed at two seconds");
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: false }, at(0));
    link.step(route(1, 1, veil(1)), at(0));
    link.step(broke(1), at(0));
    assert_eq!(link.step(Event::Check, at(0)).commands, []);
    link.step(direct(), at(0));
    assert_eq!(link.step(Event::Wake, at(1_999)).commands, []);
    assert_eq!(first_wait(&[cooldown.clone(), veil(1)]), 2);
    assert_eq!(first_wait(&[cooldown]), 1, "the page alone");
}

#[test]
fn quic_still_opening_does_not_mind_other_connections_replaced() {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: true }, at(0));
    link.step(direct(), at(0));
    assert_eq!(link.step(route(1, 2, State::DIRECT), at(10)).commands, []);
    let step = link.step(route(1, 2, veil(1)), at(20));
    assert_eq!(step.commands[1], opens(2, OpenPath::Veil));
}

/// iPhone, 18:22:46–49 UTC: H2 failed while the direct QUIC stream was open.
#[test]
fn an_open_direct_stream_is_held_until_veil_is_ready() {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: true }, at(0));
    link.step(direct(), at(0));
    link.step(Event::Frame { attempt: 1 }, at(0));
    let step = link.step(route(1, 1, State::VeilProbing), at(15_000));
    assert!(step.commands.is_empty());
    assert_eq!(step.standing, Standing::Open);
    let step = link.step(Event::Frame { attempt: 1 }, at(17_000));
    assert_eq!(step.wake_at_ms, Some(62_000));
    let step = link.step(route(1, 2, veil(5_000)), at(18_400));
    assert_eq!(
        step.commands,
        [
            closes(1, CloseReason::RouteChanged),
            opens(2, OpenPath::Veil)
        ]
    );
}

#[test]
fn a_failed_veil_start_leaves_the_open_direct_stream_in_place() {
    let mut link = open(at(0));
    let out = reduce(
        &State::Direct {
            fails: 1,
            stream_fails: 0,
        },
        &transport_route::Event::RpcFailed {
            failure: RpcFailure::StreamTimeout,
            via: Via::Direct,
            foreground: true,
            lane: Lane::Auth,
        },
        Mode::Auto,
        Config::default(),
        15_000,
    );
    assert_eq!(out.state, State::VeilProbing);
    assert_eq!(out.effects, [Effect::RequestProxyStart]);
    assert!(
        link.step(route(1, 1, out.state), at(15_000))
            .commands
            .is_empty()
    );
    let step = link.step(
        route(1, 1, State::VeilCooldown { until_ms: 48_400 }),
        at(18_400),
    );
    assert!(step.commands.is_empty());
    assert_eq!(step.standing, Standing::Open);
    let cooldown = reduce(
        &State::VeilCooldown { until_ms: 48_400 },
        &transport_route::Event::CooldownElapsed,
        Mode::Auto,
        Config::default(),
        48_400,
    );
    assert!(cooldown.effects.is_empty());
    assert!(
        link.step(route(1, 1, cooldown.state), at(48_400))
            .commands
            .is_empty()
    );
}

#[test]
fn a_kept_direct_stream_still_closes_on_network_loss_or_veil_on() {
    let mut link = open(at(0));
    let probing = route(1, 1, State::VeilProbing);
    link.step(probing.clone(), at(15_000));
    let out = reduce(
        &State::VeilProbing,
        &transport_route::Event::VeilModeChanged,
        Mode::On,
        Config::default(),
        15_010,
    );
    assert_eq!(out.effects, [Effect::InvalidateGrpcClient]);

    let mut no_network = link.clone();
    assert_eq!(
        no_network
            .step(route(2, 2, State::Offline), at(15_010))
            .commands,
        [closes(1, CloseReason::RouteChanged)]
    );
    let mut another_network = link.clone();
    assert_eq!(
        another_network
            .step(route(2, 1, State::VeilProbing), at(15_010))
            .commands,
        [closes(1, CloseReason::RouteChanged)]
    );
    let on = Now {
        mode: Mode::On,
        ..at(15_010)
    };
    assert_eq!(
        link.step(probing, on).commands,
        [closes(1, CloseReason::RouteChanged)]
    );
}

#[test]
fn another_front_is_another_way() {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: false }, at(0));
    link.step(route(1, 1, veil(5_000)), at(0));
    let step = link.step(route(1, 1, veil(5_001)), at(10));
    assert_eq!(
        step.commands,
        [
            closes(1, CloseReason::RouteChanged),
            opens(2, OpenPath::Veil)
        ]
    );
}

#[test]
fn on_never_goes_direct() {
    let on = |ms| Now {
        mode: Mode::On,
        ..at(ms)
    };
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: true }, on(0));
    for state in [
        State::VeilProbing,
        State::VeilCooldown { until_ms: 30_000 },
        State::DIRECT,
    ] {
        let step = link.step(route(1, 1, state), on(0));
        assert_eq!((step.commands, step.wake_at_ms), (vec![], None));
    }
    let step = link.step(route(1, 1, veil(5_000)), on(0));
    assert_eq!(step.commands, [opens(1, OpenPath::Veil)]);
}

#[test]
fn a_dead_local_proxy_is_the_proxys_failure() {
    let gone = |attempt| Event::Ended {
        attempt,
        failure: Some(RpcFailure::StaleLocalProxy),
    };
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: false }, at(0));
    link.step(route(1, 1, veil(5_000)), at(0));
    let step = link.step(gone(1), at(10));
    assert_eq!(
        step.commands,
        [Command::Report {
            event: transport_route::Event::RpcFailed {
                failure: RpcFailure::StaleLocalProxy,
                via: Via::Veil,
                foreground: true,
                lane: Lane::Auth,
            }
        }]
    );
    let mut link = opening(at(0));
    assert_eq!(
        link.step(gone(1), at(10)).commands,
        [stream_failed(StreamFailure::TransportUnknown, Via::Direct)]
    );
}

#[test]
fn quic_gives_way_to_h2_at_once_and_is_tried_again_on_another_network() {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: true }, alone(0));
    let step = link.step(direct(), alone(0));
    assert_eq!(step.commands, [opens(1, OpenPath::FastUdp)]);
    assert_eq!(step.wake_at_ms, Some(1_500));
    link.step(Event::Wake, alone(1_500));
    let step = link.step(direct(), alone(1_500));
    assert_eq!(step.commands[1], opens(2, OpenPath::Direct));
    link.step(Event::Frame { attempt: 2 }, alone(1_600));
    link.step(broke(2), alone(60_000));
    let step = link.step(direct(), alone(60_000));
    assert_eq!(step.commands, [opens(3, OpenPath::Direct)]);
    let step = link.step(route(2, 2, State::DIRECT), alone(61_000));
    assert_eq!(step.commands[1], opens(4, OpenPath::FastUdp));
}

/// Where VEIL is ready: the retry of H2 is still owed after QUIC gave way.
#[test]
fn quic_giving_way_does_not_spend_the_second_direct_attempt() {
    let mut link = Link::new();
    link.step(Event::Start { fast_udp: true }, at(0));
    link.step(direct(), at(0));
    link.step(broke(1), at(10));
    link.step(direct(), at(10));
    link.step(broke(2), at(20));
    let step = link.step(direct(), at(20));
    assert_eq!(step.commands, [opens(3, OpenPath::Direct)]);
}

#[test]
fn quic_is_asked_to_move_with_the_phone_before_it_is_left() {
    let open_quic = || {
        let mut link = Link::new();
        link.step(Event::Start { fast_udp: true }, at(0));
        link.step(direct(), at(0));
        link.step(Event::Frame { attempt: 1 }, at(0));
        // Its connection is not among those replaced.
        assert_eq!(link.step(route(1, 2, State::DIRECT), at(10)).commands, []);
        let step = link.step(route(2, 3, State::DIRECT), at(100));
        assert_eq!(step.commands, [Command::Migrate { attempt: 1 }]);
        link
    };
    let moved = |kept| Event::Migrated { attempt: 1, kept };

    let mut link = open_quic();
    assert_eq!(link.step(moved(true), at(200)).commands, []);
    assert_eq!(link.step(moved(false), at(300)).commands, [], "asked once");

    let mut link = open_quic();
    let of_another = Event::Migrated {
        attempt: 0,
        kept: false,
    };
    assert_eq!(link.step(of_another, at(150)).commands, []);
    let step = link.step(moved(false), at(200));
    assert_eq!(
        step.commands,
        [
            closes(1, CloseReason::RouteChanged),
            opens(2, OpenPath::FastUdp)
        ]
    );
    // It broke of the network it was on: nothing against QUIC on this one, nor against the path.
    let mut link = open_quic();
    let step = link.step(broke(1), at(200));
    assert_eq!(step.commands, [opens(2, OpenPath::FastUdp)]);
}

#[test]
fn a_refused_token_is_renewed_and_the_stream_opened_at_once() {
    let mut link = opening(at(0));
    let step = link.step(refused(1), at(100));
    assert_eq!(step.commands, [Command::RenewToken]);
    assert_eq!(step.standing, Standing::RenewingToken);
    let renewed = Event::Token { renewed: true };
    let step = link.step(renewed.clone(), at(400));
    assert_eq!(step.commands, [opens(2, OpenPath::Direct)]);
    // Refused with the new one: no tight circle.
    link.step(refused(2), at(500));
    let step = link.step(renewed.clone(), at(600));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(1_600)));
    link.step(Event::Wake, at(1_600));
    link.step(Event::Frame { attempt: 3 }, at(1_700));
    link.step(refused(3), at(3_600_000));
    let step = link.step(renewed, at(3_600_100));
    assert_eq!(step.commands, [opens(4, OpenPath::Direct)], "it expired");
}

#[test]
fn a_token_not_renewed_waits_unless_the_way_is_new() {
    let not_renewed = Event::Token { renewed: false };
    let mut link = opening(at(0));
    link.step(refused(1), at(0));
    let step = link.step(not_renewed.clone(), at(100));
    assert_eq!((step.commands, step.wake_at_ms), (vec![], Some(1_100)));

    let mut link = opening(at(0));
    link.step(refused(1), at(0));
    assert_eq!(link.step(route(1, 2, veil(1)), at(50)).commands, []);
    let step = link.step(not_renewed, at(100));
    assert_eq!(step.commands, [opens(2, OpenPath::Veil)]);

    // No answer at all.
    let mut link = opening(at(0));
    assert_eq!(link.step(refused(1), at(0)).wake_at_ms, Some(30_000));
    assert_eq!(link.step(Event::Wake, at(30_000)).wake_at_ms, Some(31_000));
}

#[test]
fn a_route_that_does_not_answer_holds_nothing_up() {
    let mut link = opening(at(0));
    assert_eq!(link.step(broke(1), at(0)).wake_at_ms, Some(1_000));
    let step = link.step(Event::Wake, at(1_000));
    assert_eq!(step.commands[1], opens(2, OpenPath::Direct));
}

#[test]
fn what_is_over_is_not_heard() {
    let mut link = open(at(0));
    link.step(route(1, 2, State::DIRECT), at(10));
    let before = link.clone();
    for event in [
        Event::Frame { attempt: 1 },
        broke(1),
        refused(1),
        Event::Migrated {
            attempt: 1,
            kept: false,
        },
        Event::Token { renewed: true },
    ] {
        assert_eq!(link.step(event, at(20)).commands, []);
        assert_eq!(link, before);
    }
}

#[test]
fn start_and_stop() {
    let mut link = open(at(0));
    let start = |fast_udp| Event::Start { fast_udp };
    assert_eq!(link.step(start(false), at(10)).commands, []);
    let step = link.step(start(true), at(10));
    assert_eq!(
        step.commands,
        [closes(1, CloseReason::Stopped), opens(2, OpenPath::FastUdp)]
    );
    let step = link.step(Event::Stop, at(20));
    assert_eq!(step.commands, [closes(2, CloseReason::Stopped)]);
    assert_eq!((step.wake_at_ms, step.standing), (None, Standing::Stopped));
    // The route goes on without it; the way it has now is the one the next start takes.
    assert_eq!(link.step(route(1, 2, veil(1)), at(30)).commands, []);
    assert_eq!(link.step(Event::Check, at(30)).commands, []);
    let step = link.step(start(true), at(40));
    assert_eq!(step.commands, [opens(3, OpenPath::Veil)]);

    // A start owes nothing for what failed before it, and QUIC chosen anew is tried anew.
    let mut link = Link::new();
    link.step(start(true), alone(0));
    link.step(direct(), alone(0));
    link.step(broke(1), alone(0));
    link.step(direct(), alone(0));
    link.step(broke(2), alone(0));
    assert_eq!(link.step(direct(), alone(0)).wake_at_ms, Some(1_000));
    link.step(Event::Stop, alone(0));
    let step = link.step(start(true), alone(0));
    assert_eq!(step.commands, [opens(3, OpenPath::Direct)], "still H2");
    link.step(broke(3), alone(0));
    assert_eq!(link.step(direct(), alone(0)).wake_at_ms, Some(1_000));
    link.step(start(false), alone(0));
    let step = link.step(start(true), alone(0));
    assert_eq!(step.commands[1], opens(5, OpenPath::FastUdp));
}

// ── The link and the route together ─────────────────────────────────────────────────────────

/// What the network does to a stream opened over this path at this time.
enum Fate {
    /// Nothing comes back.
    Silent,
    /// Opens after `after` ms; then a frame every 30 s for `lives` ms, and then this.
    Opens {
        after: i64,
        lives: i64,
        then: Option<Event>,
    },
}

/// A phone: this machine, the route's, and a network that decides the fate of every stream.
/// Channels are replaced as on Android.
struct Phone<'a> {
    link: Link,
    state: State,
    network: u64,
    channel: u64,
    mode: Mode,
    ms: i64,
    wake: Option<i64>,
    /// Frames, ends and VEIL's outcome, due at their time.
    due: Vec<(i64, Due)>,
    fate: &'a dyn Fn(i64, OpenPath) -> Fate,
    veil_after: i64,
    log: Vec<(i64, String)>,
}

enum Due {
    Link(Event),
    Route(transport_route::Event),
}

impl<'a> Phone<'a> {
    fn new(mode: Mode, fate: &'a dyn Fn(i64, OpenPath) -> Fate) -> Self {
        let mut phone = Phone {
            link: Link::new(),
            state: State::DIRECT,
            network: 1,
            channel: 1,
            mode,
            ms: 0,
            wake: None,
            due: Vec::new(),
            fate,
            veil_after: 400,
            log: Vec::new(),
        };
        phone.link(Event::Start { fast_udp: false });
        phone.tell_route();
        phone
    }

    fn link(&mut self, event: Event) {
        let now = Now {
            mode: self.mode,
            ..at(self.ms)
        };
        let step = self.link.step(event, now);
        self.wake = step.wake_at_ms;
        for command in step.commands {
            match command {
                Command::Open { attempt, over } => {
                    self.log.push((self.ms, format!("open {over:?}")));
                    if let Fate::Opens { after, lives, then } = (self.fate)(self.ms, over) {
                        let opened = self.ms + after;
                        for frame in (0..=lives).step_by(30_000) {
                            self.later(opened + frame, Event::Frame { attempt });
                        }
                        if let Some(Event::Ended { failure, .. }) = then {
                            let ended = Event::Ended { attempt, failure };
                            self.later(opened + lives, ended);
                        }
                    }
                }
                Command::FetchPage { page } => {
                    self.log.push((self.ms, "page".into()));
                    self.later(self.ms + 300, Event::PageEnded { page });
                }
                Command::Report { event } => {
                    if matches!(event, transport_route::Event::StreamOpened { .. }) {
                        self.log.push((self.ms, "opened".into()));
                    }
                    self.route(&event);
                    self.tell_route();
                }
                Command::Close { why, .. } => self.log.push((self.ms, format!("close {why:?}"))),
                Command::Probe { .. } => self.log.push((self.ms, "probe".into())),
                other => panic!("{other:?}"),
            }
        }
    }

    fn later(&mut self, ms: i64, event: Event) {
        self.due.push((ms, Due::Link(event)));
    }

    fn tell_route(&mut self) {
        self.link(route(self.network, self.channel, self.state.clone()));
    }

    fn route(&mut self, event: &transport_route::Event) {
        if let transport_route::Event::NetworkPathChanged { .. } = event {
            self.network += 1;
        }
        let out = reduce(&self.state, event, self.mode, Config::default(), self.ms);
        self.state = out.state;
        for effect in out.effects {
            match effect {
                Effect::InvalidateGrpcClient | Effect::SetVeilPort { .. } => self.channel += 1,
                Effect::RequestProxyStart => {
                    let up = transport_route::Event::ProxyStarted {
                        relay: "front".into(),
                        port: 5_000,
                        restarted: true,
                    };
                    self.due.push((self.ms + self.veil_after, Due::Route(up)));
                }
                Effect::RequestProxyStop => {
                    self.due.retain(|(_, due)| {
                        !matches!(due, Due::Route(transport_route::Event::ProxyStarted { .. }))
                    });
                }
                _ => {}
            }
        }
    }

    fn network_changes(&mut self, reachable: bool) {
        self.route(&transport_route::Event::NetworkPathChanged { reachable });
        self.tell_route();
    }

    fn run_until(&mut self, end: i64) -> &mut Self {
        let first = |due: &[(i64, Due)]| due.iter().map(|(ms, _)| *ms).min();
        while let Some(next) = [first(&self.due), self.wake].into_iter().flatten().min() {
            if next > end {
                break;
            }
            self.ms = next;
            match self.due.iter().position(|(ms, _)| *ms == next) {
                Some(i) => match self.due.remove(i).1 {
                    Due::Link(event) => self.link(event),
                    Due::Route(event) => {
                        self.route(&event);
                        self.tell_route();
                    }
                },
                None => self.link(Event::Wake),
            }
        }
        self.ms = end;
        self
    }

    fn log(&self) -> Vec<(i64, &str)> {
        self.log.iter().map(|(ms, what)| (*ms, &what[..])).collect()
    }
}

const FOR_EVER: i64 = 3_600_000;

/// Both phones behind the filter, 2026-12-20: the direct stream opens nothing. The iPhone came to
/// VEIL 6.7 s after its first attempt and the Redmi after 6 s, of which 4.6 s were pauses and the
/// page.
#[test]
fn where_a_filter_holds_the_direct_path_veil_carries_the_stream_in_about_three_seconds() {
    let fate = |_, over| match over {
        OpenPath::Veil => Fate::Opens {
            after: 200,
            lives: FOR_EVER,
            then: None,
        },
        _ => Fate::Silent,
    };
    let mut phone = Phone::new(Mode::Auto, &fate);
    phone.run_until(600_000);
    assert_eq!(
        phone.log(),
        [
            (0, "open Direct"),
            (2_000, "close OpenTimeout"),
            (2_000, "page"),
            (2_000, "open Direct"),
            (2_800, "close OpenTimeout"),
            (3_200, "open Veil"),
            (3_400, "opened"),
        ]
    );
}

/// The other habit of that filter: the handshake and the first frames pass, then nothing does.
#[test]
fn a_stream_frozen_once_it_opened_is_left_for_veil_after_a_probe() {
    let fate = |_, over| Fate::Opens {
        after: 100,
        lives: if over == OpenPath::Veil { FOR_EVER } else { 0 },
        then: None,
    };
    let mut phone = Phone::new(Mode::Auto, &fate);
    phone.run_until(600_000);
    assert_eq!(
        phone.log(),
        [
            (0, "open Direct"),
            (100, "opened"),
            (45_100, "probe"),
            (53_100, "close Silent"),
            (53_500, "open Veil"),
            (53_600, "opened"),
        ]
    );
}

/// With VEIL off there is no other way: the page is all that comes, and it comes early.
#[test]
fn with_veil_off_behind_the_filter_the_page_is_asked_for_with_every_attempt() {
    let fate = |_, _| Fate::Silent;
    let mut phone = Phone::new(Mode::Off, &fate);
    phone.run_until(50_000);
    assert_eq!(
        phone.log(),
        [
            (0, "open Direct"),
            (2_000, "page"),
            (20_000, "close OpenTimeout"),
            (21_000, "open Direct"),
            (23_000, "page"),
            (41_000, "close OpenTimeout"),
            (43_000, "open Direct"),
            (45_000, "page"),
        ]
    );
}

/// A deploy: the stream is reset, then the edge answers 502 for ten seconds. Twice it sent phones
/// to VEIL until their network changed.
#[test]
fn a_deploy_of_the_server_does_not_send_the_phone_to_veil() {
    let not_ready = |after| Fate::Opens {
        after: 100,
        lives: after,
        then: Some(Event::Ended {
            attempt: 0,
            failure: Some(RpcFailure::ServerNotReady),
        }),
    };
    let fate = |ms, _| match ms {
        0 => not_ready(100_000),
        ms if ms < 110_000 => not_ready(0),
        _ => Fate::Opens {
            after: 100,
            lives: FOR_EVER,
            then: None,
        },
    };
    let mut phone = Phone::new(Mode::Auto, &fate);
    phone.run_until(600_000);
    let opened_at: Vec<i64> = phone
        .log()
        .iter()
        .filter(|(_, what)| *what == "open Direct")
        .map(|(ms, _)| *ms)
        .collect();
    assert_eq!(opened_at, [0, 101_100, 103_200, 107_300, 115_400]);
    assert_eq!(phone.state, State::DIRECT);
    assert!(phone.log().iter().all(|(_, what)| *what != "page"));
}

/// Wi-Fi goes, nothing for ten minutes, then mobile. iOS slept out ten minutes of its own here.
#[test]
fn a_lost_network_costs_nothing_while_it_is_gone_nor_when_it_is_back() {
    let fate = |_, _| Fate::Opens {
        after: 100,
        lives: FOR_EVER,
        then: None,
    };
    let mut phone = Phone::new(Mode::Auto, &fate);
    phone.run_until(5_000);
    phone.network_changes(false);
    phone.run_until(605_000);
    phone.network_changes(true);
    phone.run_until(700_000);
    assert_eq!(
        phone.log(),
        [
            (0, "open Direct"),
            (100, "opened"),
            (5_000, "close RouteChanged"),
            (605_000, "open Direct"),
            (605_100, "opened"),
        ]
    );
}

#[test]
fn from_wifi_to_mobile_the_stream_follows_at_once() {
    let fate = |_, _| Fate::Opens {
        after: 100,
        lives: FOR_EVER,
        then: None,
    };
    let mut phone = Phone::new(Mode::Auto, &fate);
    phone.run_until(5_000);
    phone.network_changes(true);
    phone.run_until(5_100);
    assert_eq!(
        phone.log()[2..],
        [
            (5_000, "close RouteChanged"),
            (5_000, "open Direct"),
            (5_100, "opened"),
        ]
    );
}

/// A filter that cuts a working stream, with no front to go to: the stream is back at once.
#[test]
fn a_stream_cut_again_and_again_is_opened_again_at_once_while_it_works() {
    let fate = |_, _| Fate::Opens {
        after: 100,
        lives: 20_000,
        then: Some(broke(0)),
    };
    let mut phone = Phone::new(Mode::Off, &fate);
    phone.run_until(100_000);
    let attempts = phone
        .log()
        .iter()
        .filter(|(_, what)| *what == "open Direct")
        .count();
    assert_eq!(attempts, 5);
}
