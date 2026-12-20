//! How long a message stream may take to open before the attempt is given up.
//!
//! An attempt is cut short only when the next one takes another way. iOS gave 0.8 s to every
//! direct attempt after the first failure, counting on VEIL beside it, and did not ask whether
//! there was one: with VEIL off a stream on a slow network was torn down before it could open,
//! each time with the calls that shared its connection (2026-12-19). With nowhere to go the
//! attempt gets 20 s, gRPC's own least for a connection (`MIN_CONNECT_TIMEOUT`) and what Android
//! gave all along (construct-docs `decisions/short-wait-only-with-somewhere-to-go.md`).
//!
//! What is remembered is of this process and this network, and is not written down
//! (`no-client-side-network-learning.md`).

use super::transport_route::Mode;

/// Over QUIC; H2 on the same path is next.
pub const FAST_UDP_MS: u32 = 1_500;
/// The first direct attempt, with a front to go to.
pub const DIRECT_FIRST_MS: u32 = 2_000;
/// A direct attempt after one that failed, with a front to go to.
pub const DIRECT_AGAIN_MS: u32 = 800;
/// No other way: the direct path with no front to go to, and the tunnel itself.
pub const NO_OTHER_WAY_MS: u32 = 20_000;

/// What the stream is about to open over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenPath {
    /// The server directly, over QUIC.
    FastUdp,
    /// The server directly, over H2.
    Direct,
    Veil,
}

/// What this process has seen on this network. A fresh process starts from the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenMemory {
    pub direct_failed: bool,
    /// The last start of VEIL tried every front and none came up.
    pub veil_failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenEvent {
    /// A stream failed on the direct path, over QUIC or H2.
    DirectStreamFailed,
    VeilStarted,
    /// Every front was tried. A start the client stopped itself is not one.
    VeilStartFailed,
    /// Another network. What was seen on the one before says nothing about it.
    NetworkChanged,
}

impl OpenMemory {
    #[must_use]
    pub fn after(self, event: OpenEvent) -> Self {
        match event {
            OpenEvent::DirectStreamFailed => Self {
                direct_failed: true,
                ..self
            },
            OpenEvent::VeilStarted => Self {
                veil_failed: false,
                ..self
            },
            OpenEvent::VeilStartFailed => Self {
                veil_failed: true,
                ..self
            },
            OpenEvent::NetworkChanged => Self::default(),
        }
    }
}

/// Whether a direct attempt that fails has VEIL to go to.
///
/// `may_escalate`: the client lets a failing direct path go to VEIL here (not under a VPN).
/// `front_ready`: a front is held that could be dialled now (`veil_tickets::ready_to_dial`).
pub fn elsewhere(mode: Mode, may_escalate: bool, front_ready: bool, memory: OpenMemory) -> bool {
    mode == Mode::Auto && may_escalate && front_ready && !memory.veil_failed
}

/// The arguments are those of [`elsewhere`].
pub fn deadline_ms(
    path: OpenPath,
    mode: Mode,
    may_escalate: bool,
    front_ready: bool,
    memory: OpenMemory,
) -> u32 {
    let elsewhere = elsewhere(mode, may_escalate, front_ready, memory);
    wait_ms(path, elsewhere, memory)
}

pub(super) fn wait_ms(path: OpenPath, elsewhere: bool, memory: OpenMemory) -> u32 {
    match path {
        OpenPath::FastUdp => FAST_UDP_MS,
        OpenPath::Veil => NO_OTHER_WAY_MS,
        OpenPath::Direct => match (elsewhere, memory.direct_failed) {
            (false, _) => NO_OTHER_WAY_MS,
            (true, false) => DIRECT_FIRST_MS,
            (true, true) => DIRECT_AGAIN_MS,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILED: OpenMemory = OpenMemory {
        direct_failed: true,
        veil_failed: false,
    };

    fn direct(mode: Mode, may_escalate: bool, front_ready: bool, memory: OpenMemory) -> u32 {
        deadline_ms(OpenPath::Direct, mode, may_escalate, front_ready, memory)
    }

    #[test]
    fn with_a_front_to_go_to_the_direct_path_is_left_quickly() {
        assert_eq!(direct(Mode::Auto, true, true, OpenMemory::default()), 2_000);
        assert_eq!(direct(Mode::Auto, true, true, FAILED), 800);
    }

    /// The owner's phone, 2026-12-19: VEIL off, and every attempt after the first got 0.8 s.
    #[test]
    fn with_nowhere_to_go_the_direct_path_gets_the_whole_wait() {
        let veil_failed = OpenMemory {
            veil_failed: true,
            ..FAILED
        };
        for memory in [OpenMemory::default(), FAILED] {
            assert_eq!(direct(Mode::Off, true, true, memory), 20_000, "VEIL is off");
            assert_eq!(direct(Mode::Auto, false, true, memory), 20_000, "a VPN");
            assert_eq!(direct(Mode::Auto, true, false, memory), 20_000, "no front");
        }
        assert_eq!(
            direct(Mode::Auto, true, true, veil_failed),
            20_000,
            "no front came up"
        );
    }

    #[test]
    fn what_was_seen_does_not_change_the_other_paths() {
        let seen = OpenMemory {
            direct_failed: true,
            veil_failed: true,
        };
        for memory in [OpenMemory::default(), seen] {
            for mode in [Mode::Off, Mode::Auto, Mode::On] {
                let over = |path| deadline_ms(path, mode, true, true, memory);
                assert_eq!(over(OpenPath::FastUdp), 1_500);
                assert_eq!(over(OpenPath::Veil), 20_000);
            }
        }
    }

    #[test]
    fn each_event_moves_its_own_fact() {
        let none = OpenMemory::default();
        assert_eq!(none.after(OpenEvent::DirectStreamFailed), FAILED);
        let both = FAILED.after(OpenEvent::VeilStartFailed);
        assert_eq!(
            both,
            OpenMemory {
                direct_failed: true,
                veil_failed: true
            }
        );
        assert_eq!(both.after(OpenEvent::DirectStreamFailed), both);
        assert_eq!(both.after(OpenEvent::VeilStarted), FAILED);
        assert_eq!(both.after(OpenEvent::NetworkChanged), none);
    }
}
