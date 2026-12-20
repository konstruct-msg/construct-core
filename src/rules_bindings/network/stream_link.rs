use std::sync::Mutex;

use super::{HeldFront, RouteEvent, RouteMode, RouteRpcFailure, RouteState, StreamOpenPath};
use crate::rule_state::network::{stream_link, veil_tickets};

pub use crate::rule_state::network::stream_link::{
    CloseReason as StreamCloseReason, Standing as StreamStanding,
};

/// What is so when an event is reported. `fronts` decide only in Auto with `may_escalate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLinkNow {
    pub ms: i64,
    pub unix_s: i64,
    pub mode: RouteMode,
    pub may_escalate: bool,
    pub fronts: Vec<HeldFront>,
}

/// Mirrored, as is `StreamLinkCommand`: UniFFI 0.30 takes no remote enum with fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamLinkEvent {
    Start {
        fast_udp: bool,
    },
    Stop,
    Route {
        network: u64,
        channel: u64,
        state: RouteState,
    },
    Ended {
        attempt: u64,
        failure: Option<RouteRpcFailure>,
    },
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
    Check,
    Wake,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamLinkCommand {
    Open {
        attempt: u64,
        over: StreamOpenPath,
    },
    Close {
        attempt: u64,
        why: StreamCloseReason,
    },
    Probe {
        attempt: u64,
    },
    Migrate {
        attempt: u64,
    },
    FetchPage {
        page: u64,
    },
    RenewToken,
    Report {
        event: RouteEvent,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLinkStep {
    pub commands: Vec<StreamLinkCommand>,
    pub wake_at_ms: Option<i64>,
    pub standing: StreamStanding,
}

impl From<StreamLinkEvent> for stream_link::Event {
    fn from(event: StreamLinkEvent) -> Self {
        use StreamLinkEvent as E;
        match event {
            E::Start { fast_udp } => Self::Start { fast_udp },
            E::Stop => Self::Stop,
            E::Route {
                network,
                channel,
                state,
            } => Self::Route {
                network,
                channel,
                state: state.into(),
            },
            E::Ended { attempt, failure } => Self::Ended { attempt, failure },
            E::Migrated { attempt, kept } => Self::Migrated { attempt, kept },
            E::PageEnded { page } => Self::PageEnded { page },
            E::Token { renewed } => Self::Token { renewed },
            E::Check => Self::Check,
            E::Wake => Self::Wake,
        }
    }
}

impl From<stream_link::Command> for StreamLinkCommand {
    fn from(command: stream_link::Command) -> Self {
        use stream_link::Command as C;
        match command {
            C::Open { attempt, over } => Self::Open { attempt, over },
            C::Close { attempt, why } => Self::Close { attempt, why },
            C::Probe { attempt } => Self::Probe { attempt },
            C::Migrate { attempt } => Self::Migrate { attempt },
            C::FetchPage { page } => Self::FetchPage { page },
            C::RenewToken => Self::RenewToken,
            C::Report { event } => Self::Report {
                event: event.into(),
            },
        }
    }
}

impl From<stream_link::Step> for StreamLinkStep {
    fn from(step: stream_link::Step) -> Self {
        Self {
            commands: step.commands.into_iter().map(Into::into).collect(),
            wake_at_ms: step.wake_at_ms,
            standing: step.standing,
        }
    }
}

/// The message stream of this device (`construct_rules::network::stream_link`).
#[derive(Default)]
pub struct StreamLink {
    link: Mutex<stream_link::Link>,
}

impl StreamLink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn step(&self, event: StreamLinkEvent, now: StreamLinkNow) -> StreamLinkStep {
        let front_ready = veil_tickets::ready_to_dial(&now.fronts, now.unix_s);
        let now = stream_link::Now {
            ms: now.ms,
            chance: rand::random(),
            mode: now.mode,
            may_escalate: now.may_escalate,
            front_ready,
        };
        self.take(event.into(), now)
    }

    pub fn frame(&self, attempt: u64, now_ms: i64) -> StreamLinkStep {
        // A frame decides nothing that these say.
        let now = stream_link::Now {
            ms: now_ms,
            chance: 0,
            mode: RouteMode::Off,
            may_escalate: false,
            front_ready: false,
        };
        self.take(stream_link::Event::Frame { attempt }, now)
    }

    fn take(&self, event: stream_link::Event, now: stream_link::Now) -> StreamLinkStep {
        let mut link = self.link.lock().unwrap_or_else(|e| e.into_inner());
        link.step(event, now).into()
    }
}
