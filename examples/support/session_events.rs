//! The event API as of core 0.109: the core reads the frame and hands over the part, and asks the
//! platform nothing about what was processed.
//! `check-cross-version-session-restore.sh` puts `session_events_before_0_98.rs` in this file's
//! place when it builds the pinned older cores; the two must offer the same functions.

use construct_core::cfe::CfePrivateKeysV1;
use construct_core::crypto::keys::ClassicKeys;
use construct_core::crypto::sealed_sender::SenderCertificate;
use construct_core::orchestration::{Action, IncomingEvent, Orchestrator};
use construct_core::utils::time::now;

pub fn message_received(
    message_id: String,
    from: String,
    data: Vec<u8>,
    certificate: SenderCertificate,
) -> IncomingEvent {
    IncomingEvent::MessageReceived {
        message_id,
        from,
        data,
        sender_certificate: Some(Box::new(certificate)),
        envelope_session: None,
        envelope: Default::default(),
    }
}

/// The message id and text of a decrypted message.
pub fn decrypted(action: &Action) -> Option<(&str, &[u8])> {
    match action {
        Action::MessageDecrypted {
            message_id, part, ..
        } => Some((message_id, &part.body)),
        _ => None,
    }
}

/// `actions` with the core's questions answered: it has none.
pub fn answered(_core: &mut Orchestrator, actions: Vec<Action>) -> Vec<Action> {
    actions
}

/// New device keys, as `Orchestrator::new` takes them.
pub fn new_device() -> ClassicKeys {
    ClassicKeys::generate(now()).unwrap()
}

/// The keys of a key record.
pub fn device_from_record(record: CfePrivateKeysV1) -> ClassicKeys {
    ClassicKeys::from_record(record, now()).unwrap()
}
