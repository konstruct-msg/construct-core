//! What a suspended account still sends.
//!
//! The operator bans an account, and the server then refuses it whatever reaches another person
//! (construct-docs `decisions/a-ban-closes-every-door-that-knows-the-account.md`). One door it
//! cannot close: a sealed send names no account, so a chat already begun goes on until this client
//! stops it. That is this rule. Matrix draws the same line for a suspended account (MSC3823): it
//! reads, takes back its own messages and leaves, and says nothing new.
//!
//! The client is told in two ways, and both are needed. A refused call carries the number 1 in the
//! trailing metadata key `construct-account-refusal` of a `FAILED_PRECONDITION` status
//! (construct-protos `AccountRefusal`). An account that only writes in chats already begun is never
//! refused, so the client also asks `SentinelService.GetTrustStatus` each time its message stream
//! opens; that answer is the only one that lifts a suspension. The state is kept: a client started
//! without a network must not send what it could not send before.
//!
//! Nothing is erased and nothing is renewed over it: the token is good and the keys stay. So the
//! answer is taken from any path. A VEIL relay that forges it closes sending, which a relay can do
//! by dropping the sends, and the next stream over an honest path opens it again.

use serde::{Deserialize, Serialize};

use crate::network::grpc::FAILED_PRECONDITION;

/// The metadata key the number travels in.
pub const METADATA_KEY: &str = "construct-account-refusal";

/// `AccountRefusal.ACCOUNT_REFUSAL_SUSPENDED`.
const SUSPENDED: u32 = 1;
/// `TrustLevel.TRUST_LEVEL_UNSPECIFIED`: the server named no level.
const TRUST_UNSPECIFIED: i32 = 0;
/// `TrustLevel.TRUST_LEVEL_BANNED`.
const TRUST_BANNED: i32 = 6;

/// What a send is for. Every send names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outgoing {
    /// What a person says or shows to another: a message with anything in it, a forward, an edit,
    /// a reaction, a profile, a request to connect, and a copy of a message still owed to a device.
    Words,
    /// Beginning a call or answering one. Asked before an incoming call rings: the server refuses
    /// a suspended account the relay and the signalling, so the call could not be taken.
    Call,
    /// Deleting one's own message for the other side.
    TakeBack,
    /// What the app says so that the account goes on receiving, or to end what was begun: receipts,
    /// an answer to a message that did not open and the message sent again for one, the contact
    /// card, a heartbeat, hanging up or declining.
    Upkeep,
    /// To the account's own devices.
    OwnDevices,
}

/// Whether the account is suspended, as a client keeps it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspension {
    #[serde(default)]
    suspended: bool,
}

impl Suspension {
    /// A call was refused: its gRPC code and the first value of `construct-account-refusal`, if
    /// any; surrounding whitespace in the value is ignored. Whether the refusal says the account is
    /// suspended, each time it does and not only the first: the client shows that instead of the
    /// call's own failure.
    pub fn refused(&mut self, status_code: u32, trailer: Option<&str>) -> bool {
        let number = trailer.and_then(|v| v.trim().parse::<u32>().ok());
        let suspends = status_code == FAILED_PRECONDITION && number == Some(SUSPENDED);
        self.suspended |= suspends;
        suspends
    }

    /// `GetTrustStatus` answered with this `trust_level`. Whether the state changed. A level this
    /// build does not know is not a ban; no level at all changes nothing. A call that failed is not
    /// an answer.
    pub fn trust_level(&mut self, level: i32) -> bool {
        if level == TRUST_UNSPECIFIED {
            return false;
        }
        let suspended = level == TRUST_BANNED;
        std::mem::replace(&mut self.suspended, suspended) != suspended
    }

    /// Whether this may be sent now. What may not is failed, not queued: a message must not leave by
    /// itself weeks later, when the suspension is lifted.
    pub fn allows(&self, outgoing: Outgoing) -> bool {
        match outgoing {
            Outgoing::Words | Outgoing::Call => !self.suspended,
            Outgoing::TakeBack | Outgoing::Upkeep | Outgoing::OwnDevices => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suspended() -> Suspension {
        Suspension { suspended: true }
    }

    /// Mutations that redden it: drop the status check; drop the number check; take any number.
    #[test]
    fn only_the_number_on_its_status_suspends() {
        for (code, trailer) in [
            (9, None),
            (9, Some("0")),
            (9, Some("2")),
            (9, Some("Account is suspended")),
            (7, Some("1")),
            (16, Some("1")),
        ] {
            let mut state = Suspension::default();
            assert!(!state.refused(code, trailer), "{code} {trailer:?}");
            assert_eq!(state, Suspension::default(), "{code} {trailer:?}");
        }
        for trailer in ["1", " 1 "] {
            let mut state = Suspension::default();
            assert!(state.refused(9, Some(trailer)));
            assert_eq!(state, suspended());
        }
    }

    /// The second refused call says why too, and one refused for another reason lifts nothing.
    /// Mutations: answer only on a change; assign the state instead of adding to it.
    #[test]
    fn every_such_refusal_says_so_and_no_other_lifts_it() {
        let mut state = suspended();
        assert!(state.refused(9, Some("1")));
        assert!(!state.refused(14, None));
        assert_eq!(state, suspended());
    }

    /// Mutations: ban on FLAGGED (5); keep the state on a level not known; let 0 lift.
    #[test]
    fn the_trust_level_suspends_and_lifts() {
        let mut state = Suspension::default();
        for level in [1, 2, 3, 4, 5, 7] {
            assert!(!state.trust_level(level), "level {level} changes nothing");
            assert_eq!(state, Suspension::default());
        }
        assert!(state.trust_level(6));
        assert!(!state.trust_level(6), "the same answer again");
        assert!(!state.trust_level(0), "no level named");
        assert_eq!(state, suspended());
        for level in [1, 5, 7] {
            let mut state = suspended();
            assert!(state.trust_level(level), "level {level} lifts");
            assert_eq!(state, Suspension::default());
        }
    }

    /// Mutations: move any kind to the other arm; drop the `!`.
    #[test]
    fn a_suspended_account_says_nothing_new_and_goes_on_receiving() {
        use Outgoing::*;
        for (outgoing, while_suspended) in [
            (Words, false),
            (Call, false),
            (TakeBack, true),
            (Upkeep, true),
            (OwnDevices, true),
        ] {
            assert!(Suspension::default().allows(outgoing), "{outgoing:?}");
            assert_eq!(
                suspended().allows(outgoing),
                while_suspended,
                "{outgoing:?}"
            );
        }
    }
}
