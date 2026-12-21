use crate::rule_state::network::transport_route;

// The rule's plain enums and records cross as they are. UniFFI 0.30 takes no remote enum with
// fields, so those three are mirrored.
pub use crate::rule_state::network::transport_route::{
    Config as RouteConfig, Lane as RouteLane, Mode as RouteMode, RpcFailure as RouteRpcFailure,
    SoftFails as RouteSoftFails, StreamFailure as RouteStreamFailure, Via as RouteVia,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteState {
    Offline,
    Direct {
        fails: u32,
        stream_fails: u32,
    },
    VeilProbing,
    VeilActive {
        relay: String,
        port: u16,
        since_ms: i64,
        soft_fails: RouteSoftFails,
        front_fails: u32,
        recovering_silent_stream: bool,
    },
    VeilCooldown {
        until_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEvent {
    RpcSucceeded {
        via: RouteVia,
        lane: RouteLane,
    },
    RpcFailed {
        failure: RouteRpcFailure,
        via: RouteVia,
        foreground: bool,
        lane: RouteLane,
    },
    StreamOpened {
        via: RouteVia,
    },
    StreamFailed {
        failure: RouteStreamFailure,
        via: RouteVia,
    },
    NetworkPathChanged {
        reachable: bool,
    },
    VeilModeChanged,
    VeilConfigChanged,
    BackgroundWake,
    ProxyStarted {
        relay: String,
        port: u16,
        restarted: bool,
    },
    ProxyStartFailed,
    FrontDialed {
        relay: String,
        port: u16,
    },
    FrontDialFailed {
        relay: String,
        port: u16,
    },
    CooldownElapsed,
    ManualReset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEffect {
    InvalidateGrpcClient,
    SetVeilPort { port: Option<u16> },
    RequestProxyStart,
    RequestProxyStop,
    DemoteRelay { relay: String },
    ScheduleCooldownEnd { at_ms: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteOutcome {
    pub state: RouteState,
    pub effects: Vec<RouteEffect>,
}

impl From<transport_route::State> for RouteState {
    fn from(state: transport_route::State) -> Self {
        use transport_route::State as S;
        match state {
            S::Offline => Self::Offline,
            S::Direct {
                fails,
                stream_fails,
            } => Self::Direct {
                fails,
                stream_fails,
            },
            S::VeilProbing => Self::VeilProbing,
            S::VeilActive {
                relay,
                port,
                since_ms,
                soft_fails,
                front_fails,
                recovering_silent_stream,
            } => Self::VeilActive {
                relay,
                port,
                since_ms,
                soft_fails,
                front_fails,
                recovering_silent_stream,
            },
            S::VeilCooldown { until_ms } => Self::VeilCooldown { until_ms },
        }
    }
}

impl From<RouteState> for transport_route::State {
    fn from(state: RouteState) -> Self {
        use RouteState as S;
        match state {
            S::Offline => Self::Offline,
            S::Direct {
                fails,
                stream_fails,
            } => Self::Direct {
                fails,
                stream_fails,
            },
            S::VeilProbing => Self::VeilProbing,
            S::VeilActive {
                relay,
                port,
                since_ms,
                soft_fails,
                front_fails,
                recovering_silent_stream,
            } => Self::VeilActive {
                relay,
                port,
                since_ms,
                soft_fails,
                front_fails,
                recovering_silent_stream,
            },
            S::VeilCooldown { until_ms } => Self::VeilCooldown { until_ms },
        }
    }
}

impl From<RouteEvent> for transport_route::Event {
    fn from(event: RouteEvent) -> Self {
        use RouteEvent as E;
        match event {
            E::RpcSucceeded { via, lane } => Self::RpcSucceeded { via, lane },
            E::RpcFailed {
                failure,
                via,
                foreground,
                lane,
            } => Self::RpcFailed {
                failure,
                via,
                foreground,
                lane,
            },
            E::StreamOpened { via } => Self::StreamOpened { via },
            E::StreamFailed { failure, via } => Self::StreamFailed { failure, via },
            E::NetworkPathChanged { reachable } => Self::NetworkPathChanged { reachable },
            E::VeilModeChanged => Self::VeilModeChanged,
            E::VeilConfigChanged => Self::VeilConfigChanged,
            E::BackgroundWake => Self::BackgroundWake,
            E::ProxyStarted {
                relay,
                port,
                restarted,
            } => Self::ProxyStarted {
                relay,
                port,
                restarted,
            },
            E::ProxyStartFailed => Self::ProxyStartFailed,
            E::FrontDialed { relay, port } => Self::FrontDialed { relay, port },
            E::FrontDialFailed { relay, port } => Self::FrontDialFailed { relay, port },
            E::CooldownElapsed => Self::CooldownElapsed,
            E::ManualReset => Self::ManualReset,
        }
    }
}

impl From<transport_route::Event> for RouteEvent {
    fn from(event: transport_route::Event) -> Self {
        use transport_route::Event as E;
        match event {
            E::RpcSucceeded { via, lane } => Self::RpcSucceeded { via, lane },
            E::RpcFailed {
                failure,
                via,
                foreground,
                lane,
            } => Self::RpcFailed {
                failure,
                via,
                foreground,
                lane,
            },
            E::StreamOpened { via } => Self::StreamOpened { via },
            E::StreamFailed { failure, via } => Self::StreamFailed { failure, via },
            E::NetworkPathChanged { reachable } => Self::NetworkPathChanged { reachable },
            E::VeilModeChanged => Self::VeilModeChanged,
            E::VeilConfigChanged => Self::VeilConfigChanged,
            E::BackgroundWake => Self::BackgroundWake,
            E::ProxyStarted {
                relay,
                port,
                restarted,
            } => Self::ProxyStarted {
                relay,
                port,
                restarted,
            },
            E::ProxyStartFailed => Self::ProxyStartFailed,
            E::FrontDialed { relay, port } => Self::FrontDialed { relay, port },
            E::FrontDialFailed { relay, port } => Self::FrontDialFailed { relay, port },
            E::CooldownElapsed => Self::CooldownElapsed,
            E::ManualReset => Self::ManualReset,
        }
    }
}

impl From<transport_route::Effect> for RouteEffect {
    fn from(effect: transport_route::Effect) -> Self {
        use transport_route::Effect as E;
        match effect {
            E::InvalidateGrpcClient => Self::InvalidateGrpcClient,
            E::SetVeilPort { port } => Self::SetVeilPort { port },
            E::RequestProxyStart => Self::RequestProxyStart,
            E::RequestProxyStop => Self::RequestProxyStop,
            E::DemoteRelay { relay } => Self::DemoteRelay { relay },
            E::ScheduleCooldownEnd { at_ms } => Self::ScheduleCooldownEnd { at_ms },
        }
    }
}

pub fn route_default_config() -> RouteConfig {
    RouteConfig::default()
}

pub fn route_initial(mode: RouteMode, reachable: bool) -> RouteState {
    transport_route::initial(mode, reachable).into()
}

pub fn route_step(
    state: RouteState,
    event: RouteEvent,
    mode: RouteMode,
    config: RouteConfig,
    now_ms: i64,
) -> RouteOutcome {
    let out = transport_route::reduce(&state.into(), &event.into(), mode, config, now_ms);
    RouteOutcome {
        state: out.state.into(),
        effects: out.effects.into_iter().map(RouteEffect::from).collect(),
    }
}
