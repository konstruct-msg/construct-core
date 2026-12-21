//! Opens the message stream and keeps it open: when to try, over what, how long to wait, what an
//! end means and what comes next.
//!
//! iOS and Android each had this loop, written to be the same; by 2026-12-20 they differed in nine
//! places, and two of the three defects found that day lived in them (construct-docs
//! `decisions/one-connection-loop-in-the-core.md`). The platform keeps the sockets, the token and
//! the words of an error. It reports what happened and does what [`Step`] says, one event at a
//! time.
//!
//! Attempts, pages, networks and channels are numbered, and an event about a number that is no
//! longer current changes nothing. That is why no timer here guards against opening twice.
//!
//! Which way the traffic goes is `transport_route`'s to say. This tells it how a stream ended
//! ([`Command::Report`]) and waits for the [`Event::Route`] that answers.

use super::stream_open::{self, OpenEvent, OpenMemory, OpenPath};
use super::transport_route::{self, Lane, Mode, RpcFailure, State, StreamFailure, Via};

/// Ask an idle stream to answer after the server's 20–40 s heartbeat interval and some room
/// for delivery. See construct-docs task 444 for measured gaps.
const PROBE_AFTER_MS: i64 = 45_000;
/// What a stream asked to prove itself gets.
pub const PROBE_MS: i64 = 8_000;
/// A stream still opening after this gets the page of missed messages beside it: where a stream
/// does not pass at all, a short call does, and with nowhere to go an attempt lasts 20 s.
pub const PAGE_AFTER_MS: i64 = 2_000;
/// A stream that lived this long worked: what failed before it is forgiven and the next attempt
/// does not wait. A filter that cuts streams did so at 16–64 s (2026-12-20). One that opens and
/// dies sooner would otherwise be opened again without a pause, for ever.
pub const WORKED_MS: i64 = 10_000;
/// The route answers a report at once. Past this the attempt goes on as if nothing had changed.
pub const ROUTE_ANSWER_MS: i64 = 1_000;
/// The same for the token, which takes a call or two.
pub const RENEWAL_MS: i64 = 30_000;

const FIRST_PAUSE_MS: i64 = 1_000;
const LONGEST_PAUSE_MS: i64 = 30_000;
/// Every pause is this much shorter or longer, so that phones cut off together do not come back
/// together.
const SPREAD_PERCENT: i64 = 30;

/// What is so when the event is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// A clock that does not go back and runs while the phone sleeps.
    pub ms: i64,
    /// Any of the 65 536, drawn anew for each event.
    pub chance: u16,
    pub mode: Mode,
    /// The client lets a failing direct path go to VEIL here (not under a VPN).
    pub may_escalate: bool,
    /// A front is held that could be dialled now (`veil_tickets::ready_to_dial`).
    pub front_ready: bool,
}

impl Now {
    fn elsewhere(&self, memory: OpenMemory) -> bool {
        stream_open::elsewhere(self.mode, self.may_escalate, self.front_ready, memory)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Messages are wanted. `fast_udp`: QUIC may be tried; another value starts over.
    Start {
        fast_udp: bool,
    },
    /// The app went to the background or signed out.
    Stop,
    /// Where calls go now: after every change of it, and after every [`Command::Report`].
    /// `network` moves with the network the phone is on, `channel` when the connections calls
    /// travel on are replaced.
    Route {
        network: u64,
        channel: u64,
        state: State,
    },
    Frame {
        attempt: u64,
    },
    /// The stream is over, or was not begun because the token is known to have expired
    /// (`AuthRejected`). `None`: the server ended it without an error.
    Ended {
        attempt: u64,
        failure: Option<RpcFailure>,
    },
    /// Whether the QUIC connection moved to the new network.
    Migrated {
        attempt: u64,
        kept: bool,
    },
    PageEnded {
        page: u64,
    },
    Token {
        renewed: bool,
    },
    /// Something hangs on the stream now: a call whose media dropped, a person who came back.
    Check,
    /// The time of [`Step::wake_at_ms`] has come.
    Wake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// No frame came in the time it had.
    OpenTimeout,
    /// It was open and went silent.
    Silent,
    /// It runs on a way calls no longer take.
    RouteChanged,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Open {
        attempt: u64,
        over: OpenPath,
    },
    /// Nothing more is heard of this attempt.
    Close {
        attempt: u64,
        why: CloseReason,
    },
    /// Send a heartbeat: the server answers it at once.
    Probe {
        attempt: u64,
    },
    /// Carry the QUIC connection over to the new network; answer [`Event::Migrated`].
    Migrate {
        attempt: u64,
    },
    /// Ask once for the messages missed, from the kept cursor; answer [`Event::PageEnded`].
    FetchPage {
        page: u64,
    },
    /// Answer [`Event::Token`].
    RenewToken,
    /// Give this to the route, then answer [`Event::Route`], changed or not.
    Report {
        event: transport_route::Event,
    },
}

/// For the screen and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Stopped,
    /// No network, or VEIL is On and not up.
    NoWay,
    /// VEIL is coming up.
    ComingUp,
    Opening,
    Open,
    RenewingToken,
    Paused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// In this order.
    pub commands: Vec<Command>,
    /// Report [`Event::Wake`] then. It replaces the time given before.
    pub wake_at_ms: Option<i64>,
    pub standing: Standing,
}

/// The way new calls take.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Way {
    /// No network, or VEIL is On and not up.
    Closed,
    /// VEIL is coming up. No new direct attempt starts while waiting for its outcome.
    Coming,
    Direct,
    Veil {
        relay: String,
        port: u16,
    },
}

impl Way {
    fn of(state: &State, mode: Mode) -> Self {
        match state {
            State::Offline => Self::Closed,
            State::VeilProbing => Self::Coming,
            State::VeilActive { relay, port, .. } => Self::Veil {
                relay: relay.clone(),
                port: *port,
            },
            // On never goes direct (decisions/veil-on-never-goes-direct.md).
            State::VeilCooldown { .. } | State::Direct { .. } if mode == Mode::On => Self::Closed,
            State::VeilCooldown { .. } | State::Direct { .. } => Self::Direct,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    network: u64,
    channel: u64,
    way: Way,
}

/// A stream asked for and not over yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Attempt {
    number: u64,
    over: OpenPath,
    channel: u64,
}

/// What follows a path failure unless the route says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Next {
    at_once: bool,
    page: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Stopped,
    NoWay,
    Opening {
        attempt: Attempt,
        /// `None`: asked for already.
        page_at_ms: Option<i64>,
        until_ms: i64,
    },
    Open {
        attempt: Attempt,
        since_ms: i64,
        last_frame_ms: i64,
        probed_ms: Option<i64>,
        migrating: bool,
    },
    /// A failure went to the route, which has not answered yet.
    Asked {
        next: Next,
        until_ms: i64,
    },
    Renewing {
        way: Option<Way>,
        until_ms: i64,
    },
    Paused {
        until_ms: i64,
    },
}

/// What the end of a stream says.
enum Cause {
    /// The server ended it or refused: the path works.
    Answer,
    TokenRefused,
    ProxyGone,
    Path(StreamFailure),
}

/// The stream of one device. Of this process: nothing is written down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    phase: Phase,
    /// `None` until the platform has said.
    route: Option<Route>,
    memory: OpenMemory,
    fast_udp: bool,
    /// QUIC failed on this network.
    fast_udp_failed: bool,
    attempts: u64,
    pages: u64,
    /// The page under way.
    page: Option<u64>,
    /// Pauses in a row on this way, with no stream that worked between.
    pauses: u32,
    /// The direct path was not yet tried a second time without a pause on this way.
    second_direct: bool,
    /// The token was renewed for this way, and no stream has worked since.
    renewed: bool,
}

impl Default for Link {
    fn default() -> Self {
        Self::new()
    }
}

impl Link {
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: Phase::Stopped,
            route: None,
            memory: OpenMemory::default(),
            fast_udp: false,
            fast_udp_failed: false,
            attempts: 0,
            pages: 0,
            page: None,
            pauses: 0,
            second_direct: true,
            renewed: false,
        }
    }

    pub fn step(&mut self, event: Event, now: Now) -> Step {
        let mut commands = Vec::new();
        let out = &mut commands;
        match event {
            Event::Start { fast_udp } => self.start(fast_udp, now, out),
            Event::Stop => {
                self.close(CloseReason::Stopped, out);
                self.phase = Phase::Stopped;
            }
            Event::Route {
                network,
                channel,
                state,
            } => self.route(network, channel, &state, now, out),
            Event::Frame { attempt } => self.frame(attempt, now, out),
            Event::Ended { attempt, failure } => self.ended(attempt, failure, now, out),
            Event::Migrated { attempt, kept } => self.migrated(attempt, kept, now, out),
            Event::PageEnded { page } => {
                if self.page == Some(page) {
                    self.page = None;
                }
            }
            Event::Token { renewed } => self.token(renewed, now, out),
            Event::Check => self.check(now, out),
            Event::Wake => self.wake(now, out),
        }
        Step {
            commands,
            wake_at_ms: self.wake_at(),
            standing: self.standing(),
        }
    }

    fn start(&mut self, fast_udp: bool, now: Now, out: &mut Vec<Command>) {
        if self.phase != Phase::Stopped && self.fast_udp == fast_udp {
            return;
        }
        self.close(CloseReason::Stopped, out);
        if self.fast_udp != fast_udp {
            self.fast_udp = fast_udp;
            self.fast_udp_failed = false;
        }
        self.begin_way();
        self.open(now, out);
    }

    /// Nothing that failed before says anything of what comes now.
    fn begin_way(&mut self) {
        self.pauses = 0;
        self.second_direct = true;
        self.renewed = false;
        // One under way was asked for on the way before; its end is not waited for.
        self.page = None;
    }

    fn route(
        &mut self,
        network: u64,
        channel: u64,
        state: &State,
        now: Now,
        out: &mut Vec<Command>,
    ) {
        let route = Route {
            network,
            channel,
            way: Way::of(state, now.mode),
        };
        let before = self.route.as_ref();
        let another_network = before.is_none_or(|b| b.network != network);
        let another_way = before.is_none_or(|b| b.way != route.way);
        let direct = route.way == Way::Direct;
        let coming = route.way == Way::Coming;
        let was_coming = before.is_some_and(|b| b.way == Way::Coming);
        self.route = Some(route);
        if another_network {
            self.memory = self.memory.after(OpenEvent::NetworkChanged);
            self.fast_udp_failed = false;
        }
        match state {
            State::VeilActive { .. } => {
                self.memory = self.memory.after(OpenEvent::VeilStarted);
            }
            State::VeilCooldown { .. } => {
                self.memory = self.memory.after(OpenEvent::VeilStartFailed);
            }
            _ => {}
        }
        let anew = another_network || another_way;
        if anew {
            self.begin_way();
        }
        match &mut self.phase {
            // While Auto prepares VEIL, an established direct stream can still deliver on
            // this network. If the start fails, the same stream can keep serving.
            Phase::Open { attempt, .. }
                if now.mode == Mode::Auto
                    && !another_network
                    && attempt.over != OpenPath::Veil
                    && (coming || (was_coming && direct))
                    && (attempt.over == OpenPath::FastUdp || attempt.channel == channel) => {}
            // It may still be held: QUIC knows a connection by its number, not by its address.
            Phase::Open {
                attempt, migrating, ..
            } if attempt.over == OpenPath::FastUdp && direct && !another_way => {
                if another_network {
                    *migrating = true;
                    out.push(Command::Migrate {
                        attempt: attempt.number,
                    });
                }
            }
            Phase::Opening { attempt, .. } | Phase::Open { attempt, .. } => {
                let replaced = attempt.over != OpenPath::FastUdp && attempt.channel != channel;
                let forbidden = now.mode == Mode::On && attempt.over != OpenPath::Veil;
                if anew || replaced || forbidden {
                    self.close(CloseReason::RouteChanged, out);
                    self.open(now, out);
                }
            }
            Phase::NoWay => self.open(now, out),
            Phase::Paused { .. } => {
                if anew {
                    self.open(now, out);
                }
            }
            Phase::Asked { next, .. } => {
                let next = *next;
                if anew {
                    self.open(now, out);
                } else {
                    self.go_on(next, now, out);
                }
            }
            // `token` looks at the way when the answer comes.
            Phase::Renewing { .. } | Phase::Stopped => {}
        }
    }

    fn frame(&mut self, number: u64, now: Now, out: &mut Vec<Command>) {
        match &mut self.phase {
            Phase::Open {
                attempt,
                last_frame_ms,
                probed_ms,
                ..
            } if attempt.number == number => {
                *last_frame_ms = now.ms;
                *probed_ms = None;
            }
            Phase::Opening { attempt, .. } if attempt.number == number => {
                let event = transport_route::Event::StreamOpened {
                    via: via(attempt.over),
                };
                out.push(Command::Report { event });
                self.phase = Phase::Open {
                    attempt: attempt.clone(),
                    since_ms: now.ms,
                    last_frame_ms: now.ms,
                    probed_ms: None,
                    migrating: false,
                };
            }
            _ => {}
        }
    }

    fn ended(
        &mut self,
        number: u64,
        failure: Option<RpcFailure>,
        now: Now,
        out: &mut Vec<Command>,
    ) {
        let (over, opened) = match &self.phase {
            // The network it ran on is gone, and that is all this says.
            Phase::Open {
                attempt,
                migrating: true,
                ..
            } if attempt.number == number => return self.open(now, out),
            Phase::Opening { attempt, .. } if attempt.number == number => (attempt.over, false),
            Phase::Open { attempt, .. } if attempt.number == number => (attempt.over, true),
            _ => return,
        };
        let cause = match failure {
            None => Cause::Answer,
            Some(RpcFailure::AuthRejected) => Cause::TokenRefused,
            Some(RpcFailure::StaleLocalProxy) if over == OpenPath::Veil => Cause::ProxyGone,
            Some(failure) if !failure.is_transport() => Cause::Answer,
            Some(_) if opened => Cause::Path(StreamFailure::MidSessionUnknown),
            Some(_) => Cause::Path(StreamFailure::TransportUnknown),
        };
        self.after(cause, now, out);
    }

    /// The stream of this phase is over.
    fn after(&mut self, cause: Cause, now: Now, out: &mut Vec<Command>) {
        let (over, page, worked) = match &self.phase {
            Phase::Opening {
                attempt,
                page_at_ms,
                ..
            } => (attempt.over, page_at_ms.is_some(), false),
            Phase::Open {
                attempt, since_ms, ..
            } => (attempt.over, false, now.ms - since_ms >= WORKED_MS),
            _ => return,
        };
        if worked {
            self.pauses = 0;
            self.renewed = false;
        }
        let event = match cause {
            // Always a pause: a server that restarts cuts off everyone at once.
            Cause::Answer => return self.pause(now),
            Cause::TokenRefused => {
                out.push(Command::RenewToken);
                self.phase = Phase::Renewing {
                    way: self.way().cloned(),
                    until_ms: now.ms + RENEWAL_MS,
                };
                return;
            }
            Cause::ProxyGone => transport_route::Event::RpcFailed {
                failure: RpcFailure::StaleLocalProxy,
                via: Via::Veil,
                foreground: true,
                lane: Lane::Auth,
            },
            Cause::Path(failure) => transport_route::Event::StreamFailed {
                failure,
                via: via(over),
            },
        };
        if over != OpenPath::Veil {
            self.memory = self.memory.after(OpenEvent::DirectStreamFailed);
        }
        let at_once = match over {
            // H2 is another way.
            OpenPath::FastUdp => {
                self.fast_udp_failed = true;
                true
            }
            _ if worked => true,
            OpenPath::Direct if now.elsewhere(self.memory) => {
                std::mem::take(&mut self.second_direct)
            }
            OpenPath::Direct | OpenPath::Veil => false,
        };
        out.push(Command::Report { event });
        self.phase = Phase::Asked {
            next: Next { at_once, page },
            until_ms: now.ms + ROUTE_ANSWER_MS,
        };
    }

    /// The route has heard of the failure and the way is the same.
    fn go_on(&mut self, next: Next, now: Now, out: &mut Vec<Command>) {
        if next.page {
            self.fetch_page(out);
        }
        if next.at_once {
            self.open(now, out);
        } else {
            self.pause(now);
        }
    }

    fn migrated(&mut self, number: u64, kept: bool, now: Now, out: &mut Vec<Command>) {
        let Phase::Open {
            attempt, migrating, ..
        } = &mut self.phase
        else {
            return;
        };
        if attempt.number != number || !*migrating {
            return;
        }
        *migrating = false;
        if !kept {
            self.close(CloseReason::RouteChanged, out);
            self.open(now, out);
        }
    }

    fn token(&mut self, renewed: bool, now: Now, out: &mut Vec<Command>) {
        let Phase::Renewing { way, .. } = &self.phase else {
            return;
        };
        let another_way = way.as_ref() != self.way();
        // Refused, renewed and refused again: the next renewal will not help sooner.
        let helps = renewed && !self.renewed;
        self.renewed |= renewed;
        if helps || another_way {
            self.open(now, out);
        } else {
            self.pause(now);
        }
    }

    fn check(&mut self, now: Now, out: &mut Vec<Command>) {
        match &mut self.phase {
            Phase::Open {
                attempt, probed_ms, ..
            } if probed_ms.is_none() => {
                *probed_ms = Some(now.ms);
                out.push(Command::Probe {
                    attempt: attempt.number,
                });
            }
            Phase::Paused { .. } => self.open(now, out),
            _ => {}
        }
    }

    /// May come early, or late by however long the phone slept.
    fn wake(&mut self, now: Now, out: &mut Vec<Command>) {
        if self.wake_at().is_none_or(|at| now.ms < at) {
            return;
        }
        match &mut self.phase {
            Phase::Opening {
                page_at_ms,
                until_ms,
                ..
            } => {
                if now.ms >= *until_ms {
                    self.give_up(
                        CloseReason::OpenTimeout,
                        StreamFailure::OpenTimeout,
                        now,
                        out,
                    );
                } else {
                    *page_at_ms = None;
                    self.fetch_page(out);
                }
            }
            Phase::Open {
                probed_ms: None, ..
            } => self.check(now, out),
            Phase::Open {
                probed_ms: Some(_), ..
            } => {
                self.give_up(
                    CloseReason::Silent,
                    StreamFailure::MidSessionTimeout,
                    now,
                    out,
                );
            }
            Phase::Asked { next, .. } => {
                let next = *next;
                self.go_on(next, now, out);
            }
            Phase::Renewing { .. } => self.token(false, now, out),
            Phase::Paused { .. } => self.open(now, out),
            Phase::Stopped | Phase::NoWay => {}
        }
    }

    fn give_up(
        &mut self,
        why: CloseReason,
        failure: StreamFailure,
        now: Now,
        out: &mut Vec<Command>,
    ) {
        self.close(why, out);
        self.after(Cause::Path(failure), now, out);
    }

    /// Tells the platform to end what is under way, if anything is. The phase is the caller's.
    fn close(&self, why: CloseReason, out: &mut Vec<Command>) {
        if let Phase::Opening { attempt, .. } | Phase::Open { attempt, .. } = &self.phase {
            out.push(Command::Close {
                attempt: attempt.number,
                why,
            });
        }
    }

    fn open(&mut self, now: Now, out: &mut Vec<Command>) {
        let over = match self.way() {
            Some(Way::Direct) if self.fast_udp && !self.fast_udp_failed => OpenPath::FastUdp,
            Some(Way::Direct) => OpenPath::Direct,
            Some(Way::Veil { .. }) => OpenPath::Veil,
            Some(Way::Closed | Way::Coming) | None => {
                self.phase = Phase::NoWay;
                return;
            }
        };
        self.attempts += 1;
        let attempt = Attempt {
            number: self.attempts,
            over,
            channel: self.route.as_ref().map_or(0, |r| r.channel),
        };
        out.push(Command::Open {
            attempt: attempt.number,
            over,
        });
        let wait = stream_open::wait_ms(over, now.elsewhere(self.memory), self.memory);
        self.phase = Phase::Opening {
            attempt,
            page_at_ms: Some(now.ms + PAGE_AFTER_MS),
            until_ms: now.ms + i64::from(wait),
        };
    }

    fn pause(&mut self, now: Now) {
        // 1, 2, 4, 8, 16 s, then the longest.
        let even = (FIRST_PAUSE_MS << self.pauses.min(5)).min(LONGEST_PAUSE_MS);
        self.pauses = self.pauses.saturating_add(1);
        let spread = even * SPREAD_PERCENT / 100;
        let drawn = 2 * spread * i64::from(now.chance) / 65_536;
        self.phase = Phase::Paused {
            until_ms: now.ms + even - spread + drawn,
        };
    }

    fn fetch_page(&mut self, out: &mut Vec<Command>) {
        if self.page.is_some() {
            return;
        }
        self.pages += 1;
        self.page = Some(self.pages);
        out.push(Command::FetchPage { page: self.pages });
    }

    fn way(&self) -> Option<&Way> {
        self.route.as_ref().map(|r| &r.way)
    }

    fn wake_at(&self) -> Option<i64> {
        match &self.phase {
            Phase::Stopped | Phase::NoWay => None,
            Phase::Opening {
                page_at_ms,
                until_ms,
                ..
            } => Some(page_at_ms.map_or(*until_ms, |page| page.min(*until_ms))),
            Phase::Open {
                last_frame_ms,
                probed_ms,
                ..
            } => Some(probed_ms.map_or(*last_frame_ms + PROBE_AFTER_MS, |at| at + PROBE_MS)),
            Phase::Asked { until_ms, .. }
            | Phase::Renewing { until_ms, .. }
            | Phase::Paused { until_ms } => Some(*until_ms),
        }
    }

    fn standing(&self) -> Standing {
        match &self.phase {
            Phase::Stopped => Standing::Stopped,
            Phase::NoWay if self.way() == Some(&Way::Coming) => Standing::ComingUp,
            Phase::NoWay => Standing::NoWay,
            Phase::Opening { .. } => Standing::Opening,
            Phase::Open { .. } => Standing::Open,
            Phase::Renewing { .. } => Standing::RenewingToken,
            Phase::Asked { .. } | Phase::Paused { .. } => Standing::Paused,
        }
    }
}

fn via(over: OpenPath) -> Via {
    match over {
        OpenPath::FastUdp | OpenPath::Direct => Via::Direct,
        OpenPath::Veil => Via::Veil,
    }
}

#[cfg(test)]
mod tests;
