//! Which message can open a receiving session.
//!
//! A classification over the header only. `MessageRouter::route_message` asks it of every message,
//! and only a handshake waits for a session.
//!
//! Until 2026-09-27 the answer was "message number 0, unless a PQ epoch says it is a re-key", and
//! it was the one line that kept a session from opening from any message but the first. The
//! initiator repeats the handshake header on every message until the peer answers, and the
//! ratchet skips to message N on its own, so the first message was never needed — only its
//! header. PQXDH is mandatory: every handshake carries a KEM ciphertext, and nothing else does
//! (`construct-docs/decisions/sessions-renew-by-sending.md`).

use crate::wire_payload::WireMessage;

/// What a message is, for the purpose of opening a receiving session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceivingInitKind {
    /// Carries the initiator's handshake header: this message can open a session.
    Handshake,
    /// Carries none. It decrypts on a state we hold or not at all.
    MidRatchet,
}

/// Classify one message by the KEM ciphertext of its header: the ciphertext is the handshake, at
/// any message number.
pub fn receiving_init_kind(message: &WireMessage) -> ReceivingInitKind {
    if message.kem_ciphertext.is_some() {
        ReceivingInitKind::Handshake
    } else {
        ReceivingInitKind::MidRatchet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kem_ciphertext_is_the_handshake() {
        let mut message = WireMessage {
            message_number: 5,
            kem_ciphertext: Some(vec![5; 1568]),
            ..Default::default()
        };
        assert_eq!(receiving_init_kind(&message), ReceivingInitKind::Handshake);
        message.kem_ciphertext = None;
        assert_eq!(receiving_init_kind(&message), ReceivingInitKind::MidRatchet);
    }
}
