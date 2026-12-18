/// Message Router — Rust port of Swift `MessageRouter`.
///
/// The Decision Engine: receives a raw incoming message, runs it through
/// deduplication, session lookup, and decryption, and returns a
/// `RoutingDecision` describing what happened plus `Vec<Action>` for the
/// platform to execute.
///
/// No I/O is performed here. All side-effects are expressed as `Action` values
/// returned to the caller (Swift / Kotlin).
///
/// ## State machine per message
///
/// ```text
/// message arrives
///   │
///   ├─ is_duplicate? → Duplicate
///   │
///   ├─ no session, carries the handshake header?
///   │     └─ enqueue → NeedSessionInit (open from it)
///   │
///   └─ decrypt on the current state, then on each previous one
///         ├─ ok → Decrypted
///         ├─ key already used → Duplicate
///         └─ fail
///               ├─ carries the header → NeedSessionInit (a new state opens from it)
///               └─ carries none      → DecryptionErrorNeeded (tell the writer, by its key)
/// ```
use std::collections::{HashMap, VecDeque};

use crate::crypto::messaging::double_ratchet::MESSAGE_KEY_CONSUMED;
use crate::orchestration::actions::{Action, EnvelopeFacts};
use crate::orchestration::session_lifecycle::SessionLifecycleManager;

// ── Constants ─────────────────────────────────────────────────────────────────

const MAX_PENDING_PER_USER: usize = 100;
/// The longest a message waits in a pending queue before it is dropped (see `enqueue_or_reject`).
/// A queued message was never acknowledged, so the server still holds it.
const MAX_PENDING_AGE_MS: u64 = 24 * 60 * 60 * 1000;

/// Outcome of routing one message.
#[derive(Debug, Clone)]
pub enum RoutingDecision {
    /// Message decrypted successfully.
    Decrypted {
        contact_id: String,
        message_id: String,
        plaintext: Vec<u8>,
        envelope: EnvelopeFacts,
        actions: Vec<Action>,
    },
    /// No active session; message queued — caller must fetch bundle and init session.
    NeedSessionInit {
        contact_id: String,
        queued_count: usize,
    },
    /// Nothing held decrypts it and it carries no handshake header: tell the device that wrote it
    /// (`decryption_error`). `ratchet_key` is the key in the message's header — what the error is
    /// addressed by. `writer_certificate` is the certificate the message carried, **unchecked**:
    /// the router holds no server key, so whether it may be answered, and with which key, is the
    /// orchestrator's question (`Orchestrator::vouched_writer`). Either is `None` when the message
    /// does not carry it, and then no error can be built.
    DecryptionErrorNeeded {
        contact_id: String,
        message_id: String,
        ratchet_key: Option<Vec<u8>>,
        writer_certificate: Option<Box<crate::crypto::sealed_sender::SenderCertificate>>,
        /// The session envelope the message came in — the pair to answer along, when set.
        envelope_session: Option<String>,
        reason: String,
    },
    /// Message already processed — discard. `actions` is what recording it as processed asked
    /// for, when this copy was the first the ACK store saw (a consumed key, not a cache hit).
    /// `recorded`: see `Action::DuplicateDropped`.
    Duplicate {
        message_id: String,
        recorded: bool,
        actions: Vec<Action>,
    },
    /// ACK status unknown — buffered pending a DB check (platform feeds back `AckDbResult`).
    PendingAckCheck { message_id: String },
    /// Pending queue for this contact is full — apply backpressure.
    QueueFull { contact_id: String },
    /// Unrecoverable routing error.
    Error { message: String },
}

/// Whether `msg`'s header is a session opener — the classifier `open_receiving` uses, over
/// the header the core parses itself. An unparseable payload opens nothing.
pub(crate) fn opens_session(msg: &IncomingMessage) -> bool {
    use crate::orchestration::receiving_init_plan::{ReceivingInitKind, receiving_init_kind};
    let Ok(header) = crate::wire_payload::unpack(&msg.wire_payload) else {
        return false;
    };
    receiving_init_kind(header.kem_ciphertext.as_deref().unwrap_or_default())
        == ReceivingInitKind::Handshake
}

/// A raw incoming message before decryption.
#[derive(Debug, Clone)]
pub struct IncomingMessage {
    pub contact_id: String,
    /// Binary WirePayload blob.
    pub wire_payload: Vec<u8>,
    pub message_id: String,
    pub msg_number: u32,
    /// The sender certificate this message was sealed with, unchecked. What lets it open a
    /// session: the key the session is opened with is the one it names. Checked where it is used,
    /// in `Orchestrator::open_receiving`, against the server keys held then — a message that
    /// arrived before the platform had a key is not spoiled by the order of events.
    pub sender_certificate: Option<crate::crypto::sealed_sender::SenderCertificate>,
    /// The session whose envelope this arrived in, when it came in one (see
    /// `IncomingEvent::MessageReceived::envelope_session`).
    pub envelope_session: Option<String>,
    /// Kept with the message while it waits, and handed back with what it became.
    pub envelope: EnvelopeFacts,
}

/// One message waiting for a session and the instant it got here. The time is a property of the
/// wait, not a parallel index: removing, draining or forgetting the message takes its arrival with
/// it, and nothing has to be pruned or rebuilt.
#[derive(Clone, Debug)]
struct QueuedMessage {
    message: IncomingMessage,
    arrived_at_ms: u64,
}

// ── MessageRouter ─────────────────────────────────────────────────────────────

pub struct MessageRouter {
    /// Per-contact queues for messages that arrived before session init.
    pending_queues: HashMap<String, VecDeque<QueuedMessage>>,
    max_pending_per_user: usize,
    /// Messages awaiting a platform DB ACK-check response.
    /// Key = message_id, Value = the buffered IncomingMessage.
    pending_ack_checks: HashMap<String, IncomingMessage>,
    clock: std::sync::Arc<dyn crate::orchestration::clock::Clock>,
}

/// How recently a queued handshake must have arrived to count as the peer opening a session *now*.
///
/// A queued handshake waits until a session opens, the queue is dropped or `MAX_PENDING_AGE_MS`
/// passes, so "we hold a handshake" and "their init is in flight" are different statements. Once a bundle
/// is in hand a receiving init completes in hundredths of a second and the fetch in front of it
/// takes about one; twenty seconds bounds the case where the handshake cannot be opened at all.
/// That case deadlocked 2026-09-04 18:08, when an unopenable handshake answered "in flight"
/// forever and the initiation plan yielded to a peer that was not opening anything.
pub const PEER_INIT_FRESH_MS: u64 = 20_000;

impl MessageRouter {
    pub fn new() -> Self {
        Self::with_clock(crate::orchestration::clock::system_clock())
    }

    pub fn with_clock(clock: std::sync::Arc<dyn crate::orchestration::clock::Clock>) -> Self {
        Self {
            pending_queues: HashMap::new(),
            max_pending_per_user: MAX_PENDING_PER_USER,
            pending_ack_checks: HashMap::new(),
            clock,
        }
    }

    /// Whether any of `devices` has a session-opening message queued that arrived within
    /// `window_ms` — the peer's own init reaching us right now. Asked by the initiation plan, which
    /// yields to it rather than crossing it with ours.
    pub fn handshake_arrived_within(&self, devices: &[String], window_ms: u64) -> bool {
        let now = self.clock.now_ms();
        devices.iter().any(|device| {
            self.pending_queues.get(device).is_some_and(|queue| {
                queue.iter().any(|q| {
                    opens_session(&q.message) && now.saturating_sub(q.arrived_at_ms) <= window_ms
                })
            })
        })
    }

    // ── Primary entry point ───────────────────────────────────────────────────

    /// Route one incoming message through the full decision pipeline.
    ///
    /// Returns a `RoutingDecision` plus any `Action`s that need executing.
    pub fn route_message(
        &mut self,
        lifecycle: &mut SessionLifecycleManager,
        msg: &IncomingMessage,
    ) -> RoutingDecision {
        // ── 1. ACK deduplication ──────────────────────────────────────────────
        use crate::orchestration::ack_store::AckCheckResult;
        match lifecycle.ack_is_processed(&msg.message_id) {
            AckCheckResult::InCache => {
                return RoutingDecision::Duplicate {
                    message_id: msg.message_id.clone(),
                    recorded: true,
                    actions: Vec::new(),
                };
            }
            AckCheckResult::NeedDbCheck => {
                // L1 cache miss after restart — buffer and ask platform to check L2 (DB).
                self.pending_ack_checks
                    .insert(msg.message_id.clone(), msg.clone());
                return RoutingDecision::PendingAckCheck {
                    message_id: msg.message_id.clone(),
                };
            }
            AckCheckResult::NotProcessed => {}
        }

        // Steps 2-4 shared with `resume_after_ack_check`.
        self.route_after_ack_check(lifecycle, msg)
    }

    // ── Drain pending queue after session init ────────────────────────────────

    /// Process all queued messages for `contact_id` now that a session exists.
    ///
    /// Returns one `RoutingDecision` per queued message.
    /// Returns one `RoutingDecision` per queued message, stopping early on the first message
    /// nothing held reads (`DecryptionErrorNeeded`); the rest stay queued for the next open.
    pub fn drain_pending(
        &mut self,
        contact_id: &str,
        lifecycle: &mut SessionLifecycleManager,
    ) -> Vec<RoutingDecision> {
        let queued: Vec<QueuedMessage> = self
            .pending_queues
            .remove(contact_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default();

        let mut results = Vec::with_capacity(queued.len());
        let mut remaining_start = queued.len(); // index after which messages should be re-queued
        for (i, queued) in queued.iter().enumerate() {
            let decision = self.route_message(lifecycle, &queued.message);
            let is_error = matches!(&decision, RoutingDecision::DecryptionErrorNeeded { .. });
            results.push(decision);
            if is_error {
                remaining_start = i + 1;
                break;
            }
        }
        // Re-queue any messages that were not processed due to early exit.
        if remaining_start < queued.len() {
            self.requeue_tail(
                contact_id,
                queued.into_iter().skip(remaining_start).collect(),
            );
        }
        results
    }

    /// Put `tail` back at the head of `contact_id`'s queue, in its own order, ahead of whatever
    /// arrived during the drain. Until 2026-10-20 it was pushed to the front one by one, which
    /// reversed it (TODO 195). Each message keeps the arrival it had: the wait did not restart.
    fn requeue_tail(&mut self, contact_id: &str, tail: Vec<QueuedMessage>) {
        let queue = self
            .pending_queues
            .entry(contact_id.to_string())
            .or_default();
        for msg in tail.into_iter().rev() {
            queue.push_front(msg);
        }
    }

    /// Number of queued messages for `contact_id`.
    pub fn pending_count(&self, contact_id: &str) -> usize {
        self.pending_queues.get(contact_id).map_or(0, |q| q.len())
    }

    /// The messages waiting for a session with `contact_id`, oldest first.
    pub fn pending_messages(&self, contact_id: &str) -> Vec<IncomingMessage> {
        self.pending_queues
            .get(contact_id)
            .map(|q| q.iter().map(|q| q.message.clone()).collect())
            .unwrap_or_default()
    }

    /// Take one message out of `contact_id`'s queue by id.
    pub fn remove_pending(&mut self, contact_id: &str, message_id: &str) {
        if let Some(queue) = self.pending_queues.get_mut(contact_id) {
            queue.retain(|q| q.message.message_id != message_id);
            if queue.is_empty() {
                self.pending_queues.remove(contact_id);
            }
        }
    }

    /// Take `contact_id`'s whole queue.
    pub fn take_pending(&mut self, contact_id: &str) -> Vec<IncomingMessage> {
        self.pending_queues
            .remove(contact_id)
            .map(|q| q.into_iter().map(|q| q.message).collect())
            .unwrap_or_default()
    }

    /// All contact IDs that currently have at least one queued message.
    pub fn contacts_with_pending(&self) -> Vec<String> {
        self.pending_queues
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Remove all volatile routing state for a locally forgotten contact.
    ///
    /// This is not a protocol END_SESSION. It is the local "delete/re-add"
    /// boundary: old queued deliveries for the contact must not force the next
    /// add to take the RESPONDER path.
    pub fn forget_contact(&mut self, contact_id: &str) {
        self.pending_queues.remove(contact_id);
        self.pending_ack_checks
            .retain(|_, msg| msg.contact_id != contact_id);
    }

    /// Handle the platform's response to `Action::CheckAckInDb`.
    ///
    /// - `is_processed = true`  → duplicate; returns `RoutingDecision::Duplicate`.
    /// - `is_processed = false` → re-routes the buffered message, skipping the ACK check.
    pub fn resume_after_ack_check(
        &mut self,
        message_id: &str,
        is_processed: bool,
        lifecycle: &mut SessionLifecycleManager,
    ) -> RoutingDecision {
        let Some(buffered_msg) = self.pending_ack_checks.remove(message_id) else {
            return RoutingDecision::Error {
                message: format!(
                    "No buffered message for AckDbResult message_id={}",
                    message_id
                ),
            };
        };

        if is_processed {
            return RoutingDecision::Duplicate {
                message_id: message_id.to_string(),
                recorded: true,
                actions: Vec::new(),
            };
        }

        // DB confirmed not a duplicate — route from step 2 (skip ACK check).
        self.route_after_ack_check(lifecycle, &buffered_msg)
    }

    /// Route steps 2-4 (post-ACK-check). Called by both `route_message` (for
    /// `NotProcessed` fast path) and `resume_after_ack_check` (after DB confirms absent).
    pub(crate) fn route_after_ack_check(
        &mut self,
        lifecycle: &mut SessionLifecycleManager,
        msg: &IncomingMessage,
    ) -> RoutingDecision {
        // ── 3. A handshake with nothing to open it on ────────────────────────
        let opener = opens_session(msg);
        if opener && !lifecycle.has_active_session(&msg.contact_id) {
            return self.enqueue_or_reject(lifecycle, msg);
        }
        // ── 4. Decrypt on any state held ──────────────────────────────────────
        match lifecycle.decrypt_wire_payload(&msg.contact_id, &msg.wire_payload) {
            Ok(result) => {
                let mut actions = lifecycle.ack_mark_processed(&msg.message_id);
                actions.extend(result.actions);
                RoutingDecision::Decrypted {
                    contact_id: msg.contact_id.clone(),
                    message_id: msg.message_id.clone(),
                    plaintext: result.plaintext,
                    envelope: msg.envelope.clone(),
                    actions,
                }
            }
            Err(e) if e.starts_with(MESSAGE_KEY_CONSUMED) => {
                // Already decrypted — by this path, or as the carrier a receiving open opened the
                // session from, which never passes the ACK store. A duplicate, not a desync.
                // Recorded in the in-memory ACK cache so the next copy stops at step 1.
                tracing::info!(
                    target: "crypto::router",
                    contact_id = %msg.contact_id,
                    message_id = %msg.message_id,
                    msg_number = msg.msg_number,
                    "decrypt found the key already consumed — duplicate, session kept"
                );
                // Recorded in both ACK stores: the platform's too, or after a restart the same
                // copy would take the DB round trip again (TODO 195).
                let actions = lifecycle.ack_mark_processed(&msg.message_id);
                RoutingDecision::Duplicate {
                    message_id: msg.message_id.clone(),
                    recorded: false,
                    actions,
                }
            }
            // No state we hold is the one it was written on, and it says how to build that one:
            // the peer opened a new session. It waits for the open like any first message, and
            // the state it opens becomes current, the old one previous.
            Err(_) if opener => self.enqueue_or_reject(lifecycle, msg),
            Err(e) => RoutingDecision::DecryptionErrorNeeded {
                contact_id: msg.contact_id.clone(),
                message_id: msg.message_id.clone(),
                ratchet_key: crate::wire_payload::unpack(&msg.wire_payload)
                    .ok()
                    .map(|header| header.dh_public_key.to_vec()),
                writer_certificate: msg.sender_certificate.clone().map(Box::new),
                envelope_session: msg.envelope_session.clone(),
                reason: e,
            },
        }
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    fn enqueue_or_reject(
        &mut self,
        _lifecycle: &mut SessionLifecycleManager,
        msg: &IncomingMessage,
    ) -> RoutingDecision {
        let queue = self
            .pending_queues
            .entry(msg.contact_id.clone())
            .or_default();

        // A queued message is not acknowledged, so the server redelivers it while it waits; each
        // copy must not become another carrier to try, and must not restart its wait.
        if queue.iter().any(|q| q.message.message_id == msg.message_id) {
            return RoutingDecision::NeedSessionInit {
                contact_id: msg.contact_id.clone(),
                queued_count: queue.len(),
            };
        }

        // What has waited past `MAX_PENDING_AGE_MS` is dropped before the bound is applied: the
        // server redelivers what was never acknowledged, so nothing is lost, and a queue of stale
        // openers no longer locks a contact out with `QueueFull` for good (TODO 195).
        let now = self.clock.now_ms();
        queue.retain(|q| now.saturating_sub(q.arrived_at_ms) <= MAX_PENDING_AGE_MS);

        if queue.len() >= self.max_pending_per_user {
            return RoutingDecision::QueueFull {
                contact_id: msg.contact_id.clone(),
            };
        }

        queue.push_back(QueuedMessage {
            message: msg.clone(),
            arrived_at_ms: now,
        });
        let queued_count = queue.len();

        RoutingDecision::NeedSessionInit {
            contact_id: msg.contact_id.clone(),
            queued_count,
        }
    }
}

impl Default for MessageRouter {
    fn default() -> Self {
        Self::new()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::client_api::ClassicClient;
    use crate::crypto::suites::classic::ClassicSuiteProvider;
    use crate::orchestration::clock::Clock;
    use crate::orchestration::session_lifecycle::SessionLifecycleManager;

    fn make_lifecycle(user_id: &str) -> SessionLifecycleManager {
        let client = ClassicClient::<ClassicSuiteProvider>::new().unwrap();
        SessionLifecycleManager::new(client, user_id.to_string())
    }

    /// A message whose header carries the initiator's handshake (a KEM ciphertext) — one that can
    /// open a session. The body is noise: routing decides on the header alone.
    fn msg(contact_id: &str, msg_id: &str, msg_num: u32) -> IncomingMessage {
        let wire_payload = crate::wire_payload::pack(&crate::wire_payload::WireMessage {
            dh_public_key: [3; 32],
            message_number: msg_num,
            suite_id: 1,
            kem_ciphertext: Some(vec![7; 1568]),
            sealed_box: vec![9; 40],
            ..Default::default()
        })
        .unwrap();
        IncomingMessage {
            sender_certificate: None,
            contact_id: contact_id.to_string(),
            wire_payload,
            message_id: msg_id.to_string(),
            msg_number: msg_num,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        }
    }

    #[test]
    fn test_no_session_queues_message() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        let m = msg("bob", "m1", 0);
        let decision = router.route_message(&mut lifecycle, &m);
        assert!(matches!(
            decision,
            RoutingDecision::NeedSessionInit {
                queued_count: 1,
                ..
            }
        ));
        assert_eq!(router.pending_count("bob"), 1);
    }

    #[test]
    fn forget_contact_clears_pending_queue_for_that_contact_only() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");

        router.route_message(&mut lifecycle, &msg("bob", "bob-1", 0));
        router.route_message(&mut lifecycle, &msg("carol", "carol-1", 0));

        router.forget_contact("bob");

        assert_eq!(router.pending_count("bob"), 0);
        assert_eq!(router.pending_count("carol"), 1);
    }

    #[test]
    fn forget_contact_clears_pending_ack_checks_for_that_contact_only() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        lifecycle.ack_store.restore_cache(vec![]);

        router.route_message(&mut lifecycle, &msg("bob", "bob-ack", 0));
        router.route_message(&mut lifecycle, &msg("carol", "carol-ack", 0));

        router.forget_contact("bob");

        assert!(
            !router.pending_ack_checks.contains_key("bob-ack"),
            "forgotten contact must not leave a buffered DB-ack retry"
        );
        assert!(
            router.pending_ack_checks.contains_key("carol-ack"),
            "forgetting one contact must not drop another contact's buffered message"
        );
    }

    #[test]
    fn test_queue_full_backpressure() {
        let mut router = MessageRouter::new();
        router.max_pending_per_user = 2;
        let mut lifecycle = make_lifecycle("alice");

        router.route_message(&mut lifecycle, &msg("bob", "m1", 0));
        router.route_message(&mut lifecycle, &msg("bob", "m2", 1));
        let decision = router.route_message(&mut lifecycle, &msg("bob", "m3", 2));
        assert!(matches!(decision, RoutingDecision::QueueFull { .. }));
        assert_eq!(router.pending_count("bob"), 2); // still 2
    }

    #[test]
    fn test_duplicate_detection_via_cache() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");

        // Mark a message as already processed.
        lifecycle.ack_store.mark_processed("dup-msg");

        let m = IncomingMessage {
            sender_certificate: None,
            contact_id: "bob".to_string(),
            wire_payload: vec![],
            message_id: "dup-msg".to_string(),
            msg_number: 1,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        };
        let decision = router.route_message(&mut lifecycle, &m);
        assert!(matches!(decision, RoutingDecision::Duplicate { .. }));
    }

    #[test]
    fn test_duplicate_detection_survives_restart_via_durable_store() {
        // The orchestrator blob no longer snapshots the ACK cache, so after a
        // restart L1 is empty and `post_restart_mode` is on. A re-delivered
        // message must then be caught by the platform's durable ACK store rather
        // than silently re-processed. This is the path that makes dropping the
        // snapshot safe — assert the full round-trip, not just the store.
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");

        // Simulate a launch that restored a blob carrying no processed IDs.
        lifecycle.ack_store.restore_cache(vec![]);

        let m = IncomingMessage {
            sender_certificate: None,
            contact_id: "bob".to_string(),
            wire_payload: vec![],
            message_id: "dup-across-restart".to_string(),
            msg_number: 1,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        };

        // L1 misses → the platform is asked instead of assuming "new".
        let decision = router.route_message(&mut lifecycle, &m);
        assert!(
            matches!(decision, RoutingDecision::PendingAckCheck { .. }),
            "must defer to the durable ACK store, not treat the message as new"
        );

        // Platform reports it as already processed → duplicate, message dropped.
        let resumed = router.resume_after_ack_check("dup-across-restart", true, &mut lifecycle);
        assert!(matches!(resumed, RoutingDecision::Duplicate { .. }));
    }

    #[test]
    fn test_unseen_message_after_restart_is_routed_normally() {
        // Same path, negative case: the durable store says "not seen", so the
        // message must proceed to routing instead of being dropped.
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        lifecycle.ack_store.restore_cache(vec![]);

        let m = IncomingMessage {
            sender_certificate: None,
            contact_id: "bob".to_string(),
            wire_payload: vec![],
            message_id: "fresh-after-restart".to_string(),
            msg_number: 1,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        };
        router.route_message(&mut lifecycle, &m);

        let resumed = router.resume_after_ack_check("fresh-after-restart", false, &mut lifecycle);
        assert!(
            !matches!(resumed, RoutingDecision::Duplicate { .. }),
            "a message the durable store has never seen must not be dropped"
        );
    }

    #[test]
    fn test_drain_pending_no_session_returns_decisions() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");

        // Queue a message without a session.
        router.route_message(&mut lifecycle, &msg("bob", "m1", 0));
        assert_eq!(router.pending_count("bob"), 1);

        // Drain without a session: route_message is called for each queued message.
        // Since there is still no session, the message is re-queued by route_message.
        let decisions = router.drain_pending("bob", &mut lifecycle);
        assert_eq!(decisions.len(), 1);
        // Message is re-enqueued because there is still no session.
        assert_eq!(router.pending_count("bob"), 1);
    }

    /// Nothing held and no header to open from: the message was written on a state we do not
    /// have, and only the writer can start a new one — which it does when told, by its key.
    ///
    /// Mutation: enqueue on "no session" regardless of the header — this reddens.
    #[test]
    fn a_message_without_a_header_and_no_state_asks_for_a_decryption_error() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        let m = IncomingMessage {
            sender_certificate: None,
            contact_id: "bob".to_string(),
            wire_payload: vec![],
            message_id: "bad-msg".to_string(),
            msg_number: 5,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        };
        let decision = router.route_message(&mut lifecycle, &m);
        assert!(matches!(
            decision,
            RoutingDecision::DecryptionErrorNeeded { .. }
        ));
        assert_eq!(router.pending_count("bob"), 0);
    }

    /// The error is addressed by the key in the unread message's header and sealed to the key in
    /// its certificate; both come from the message, not from anything we hold.
    ///
    /// Mutation: take the ratchet key from anywhere but the header — this reddens.
    #[test]
    fn the_error_names_the_headers_key_and_the_certificates_identity() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        let wire_payload = crate::wire_payload::pack(&crate::wire_payload::WireMessage {
            dh_public_key: [4; 32],
            message_number: 5,
            suite_id: 1,
            sealed_box: vec![9; 40],
            ..Default::default()
        })
        .unwrap();
        let certificate = crate::crypto::sealed_sender::SenderCertificate {
            user_id: "bob-account".to_string(),
            domain: "konstruct.cc".to_string(),
            identity_key: vec![6; 32],
            device_id: "bob".to_string(),
            issued_at: 0,
            expires_at: 0,
            signature: vec![],
            server_kid: vec![],
            server_signature_hybrid: vec![],
        };
        let m = IncomingMessage {
            sender_certificate: Some(certificate),
            contact_id: "bob".to_string(),
            wire_payload,
            message_id: "unread".to_string(),
            msg_number: 5,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        };
        match router.route_message(&mut lifecycle, &m) {
            RoutingDecision::DecryptionErrorNeeded {
                message_id,
                ratchet_key,
                writer_certificate,
                ..
            } => {
                assert_eq!(message_id, "unread");
                assert_eq!(ratchet_key, Some(vec![4; 32]));
                assert_eq!(
                    writer_certificate.map(|c| c.identity_key),
                    Some(vec![6; 32])
                );
            }
            other => panic!("expected a decryption error, got {other:?}"),
        }
    }

    /// A header on message 5 opens, like one on message 0 — the first flight repeats it, and a
    /// lost first message must not cost the session.
    #[test]
    fn a_header_past_message_zero_waits_for_the_open() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        let decision = router.route_message(&mut lifecycle, &msg("bob", "m5", 5));
        assert!(matches!(decision, RoutingDecision::NeedSessionInit { .. }));
        assert_eq!(router.pending_count("bob"), 1);
    }

    // ── Audit 2026-10-20 (TODO 195) ──────────────────────────────────────────────

    /// What a drain could not process goes back in its own order, ahead of what arrived during
    /// the drain.
    ///
    /// Mutation: push the tail to the front in forward order — `t3, t2, t1` reddens this.
    #[test]
    fn a_requeued_tail_keeps_its_order_ahead_of_new_arrivals() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        router.route_message(&mut lifecycle, &msg("bob", "new", 0));
        let arrived = clock.now_ms();
        router.requeue_tail(
            "bob",
            vec![
                QueuedMessage {
                    message: msg("bob", "t1", 1),
                    arrived_at_ms: arrived,
                },
                QueuedMessage {
                    message: msg("bob", "t2", 2),
                    arrived_at_ms: arrived,
                },
                QueuedMessage {
                    message: msg("bob", "t3", 3),
                    arrived_at_ms: arrived,
                },
            ],
        );
        let ids: Vec<&str> = router.pending_queues["bob"]
            .iter()
            .map(|q| q.message.message_id.as_str())
            .collect();
        assert_eq!(ids, ["t1", "t2", "t3", "new"]);
    }

    /// A queue of openers past their age no longer locks the contact out: they are dropped when
    /// the next one arrives, and it is queued.
    ///
    /// Mutation: drop the `retain` in `enqueue_or_reject` — the fresh opener gets `QueueFull`.
    #[test]
    fn a_queued_message_past_its_age_is_dropped_and_the_queue_takes_new_ones() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        for i in 0..MAX_PENDING_PER_USER {
            router.route_message(&mut lifecycle, &msg("bob", &format!("m{i}"), i as u32));
        }
        assert!(matches!(
            router.route_message(&mut lifecycle, &msg("bob", "over", 999)),
            RoutingDecision::QueueFull { .. }
        ));

        clock.advance_ms(MAX_PENDING_AGE_MS + 1);
        let fresh = router.route_message(&mut lifecycle, &msg("bob", "fresh", 1000));
        assert!(
            matches!(
                fresh,
                RoutingDecision::NeedSessionInit {
                    queued_count: 1,
                    ..
                }
            ),
            "{fresh:?}"
        );
        assert_eq!(router.pending_count("bob"), 1);
        assert!(router.handshake_arrived_within(&["bob".to_string()], 1000));
    }

    // ── Pinned by the core test audit (TODO 302) ─────────────────────────────────────────────

    fn headerless(contact_id: &str, msg_id: &str) -> IncomingMessage {
        IncomingMessage {
            sender_certificate: None,
            contact_id: contact_id.to_string(),
            wire_payload: vec![],
            message_id: msg_id.to_string(),
            msg_number: 5,
            envelope_session: None,
            envelope: EnvelopeFacts::default(),
        }
    }

    /// A drain stops at the first message that needs a DECRYPTION_ERROR; what follows it goes
    /// back to the queue, and the one answered with the error does not. Losing the tail would be
    /// silent: the messages were never acknowledged, but nothing asks the server for them again
    /// until the next reconnect.
    ///
    /// Mutation: never re-queue the tail (`<` → `>` or `==`), or move the cut (`i + 1` → `i - 1`
    /// / `i * 1`) — this reddens. `<` → `<=` is equivalent (the tail past the end is empty).
    #[test]
    fn a_drain_stopped_by_a_decryption_error_requeues_only_what_follows_it() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        router.route_message(&mut lifecycle, &msg("bob", "first", 0));
        // A message that asks for an error when routed; it cannot get into a queue by routing.
        let arrived = clock.now_ms();
        router
            .pending_queues
            .get_mut("bob")
            .unwrap()
            .push_back(QueuedMessage {
                message: headerless("bob", "unreadable"),
                arrived_at_ms: arrived,
            });
        router
            .pending_queues
            .get_mut("bob")
            .unwrap()
            .push_back(QueuedMessage {
                message: msg("bob", "after", 1),
                arrived_at_ms: arrived,
            });

        let decisions = router.drain_pending("bob", &mut lifecycle);
        assert!(matches!(
            decisions.last(),
            Some(RoutingDecision::DecryptionErrorNeeded { .. })
        ));
        let mut left: Vec<_> = router
            .pending_messages("bob")
            .into_iter()
            .map(|m| m.message_id)
            .collect();
        left.sort();
        assert_eq!(left, ["after", "first"]);
    }

    /// A queued message waits a day and no longer: at exactly 24 h it is kept, a millisecond
    /// past it it is dropped on the next arrival (the server still holds it, unacknowledged).
    ///
    /// Mutation: change any factor of `MAX_PENDING_AGE_MS` — this reddens.
    #[test]
    fn a_queued_message_is_kept_for_exactly_a_day() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        router.route_message(&mut lifecycle, &msg("bob", "old", 0));

        clock.advance_ms(86_400_000);
        router.route_message(&mut lifecycle, &msg("bob", "at-a-day", 1));
        assert_eq!(router.pending_count("bob"), 2, "kept at exactly a day");

        clock.advance_ms(1);
        router.route_message(&mut lifecycle, &msg("bob", "past-a-day", 2));
        let ids: Vec<_> = router
            .pending_messages("bob")
            .into_iter()
            .map(|m| m.message_id)
            .collect();
        assert_eq!(ids, ["at-a-day", "past-a-day"]);
    }

    /// `handle_network_reconnected` drains every contact this lists: a contact missing from it
    /// keeps its queue until the next session event.
    ///
    /// Mutation: return nothing, a made-up id, or the empty queues (`!` deleted) — this reddens.
    #[test]
    fn contacts_with_pending_lists_exactly_the_contacts_with_a_queue() {
        let mut router = MessageRouter::new();
        let mut lifecycle = make_lifecycle("alice");
        router.route_message(&mut lifecycle, &msg("bob", "b1", 0));
        router.route_message(&mut lifecycle, &msg("carol", "c1", 0));
        router
            .pending_queues
            .insert("dave".to_string(), Default::default());

        let mut ids = router.contacts_with_pending();
        ids.sort();
        assert_eq!(ids, ["bob", "carol"]);
    }

    /// The server redelivers an unacknowledged message while it waits; the repeat is not a new
    /// arrival, so it does not restart the wait that decides when the peer is "opening now".
    ///
    /// Mutation: stamp the arrival again on a duplicate (move the `now` write before the early
    /// return) — the message reads as fresh at `+500 ms` and this reddens.
    #[test]
    fn a_duplicate_does_not_restart_its_wait() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        router.route_message(&mut lifecycle, &msg("bob", "h1", 0));

        clock.advance_ms(500);
        router.route_message(&mut lifecycle, &msg("bob", "h1", 0));

        let bob = ["bob".to_string()];
        assert!(
            !router.handshake_arrived_within(&bob, 499),
            "the wait is measured from the first copy, not the repeat"
        );
        assert!(router.handshake_arrived_within(&bob, 500), "boundary kept");
    }

    /// A drain cut short puts the tail back with the arrival it had: the messages did not arrive
    /// twice, and a handshake held across the drain does not become fresh.
    ///
    /// Mutation: stamp the tail with the time of the requeue — the tail reads as fresh at
    /// `+300 ms` with a 250 ms window and this reddens.
    #[test]
    fn a_requeued_tail_keeps_the_arrival_it_had() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        let arrived = clock.now_ms();
        for message in [headerless("bob", "unreadable"), msg("bob", "h1", 0)] {
            router
                .pending_queues
                .entry("bob".to_string())
                .or_default()
                .push_back(QueuedMessage {
                    message,
                    arrived_at_ms: arrived,
                });
        }

        clock.advance_ms(300);
        let decisions = router.drain_pending("bob", &mut lifecycle);
        assert!(matches!(
            decisions.last(),
            Some(RoutingDecision::DecryptionErrorNeeded { .. })
        ));

        let bob = ["bob".to_string()];
        assert!(
            !router.handshake_arrived_within(&bob, 250),
            "the tail keeps the instant it arrived"
        );
        assert!(router.handshake_arrived_within(&bob, 300), "boundary kept");
    }

    /// A message taken out of the queue leaves no arrival behind: the id can be queued again from
    /// scratch, and a taken queue no longer answers "the peer is opening now".
    ///
    /// Mutation: keep `remove_pending`/`take_pending` from dropping the record (an early return, a
    /// leaked entry) — the removed handshake still counts and this reddens.
    #[test]
    fn a_message_leaves_its_arrival_behind_when_it_leaves_the_queue() {
        let clock = std::sync::Arc::new(crate::orchestration::clock::MockClock::new(1_000));
        let mut router = MessageRouter::with_clock(clock.clone());
        let mut lifecycle = make_lifecycle("alice");
        let bob = ["bob".to_string()];

        router.route_message(&mut lifecycle, &msg("bob", "h1", 0));
        router.remove_pending("bob", "h1");
        assert!(!router.handshake_arrived_within(&bob, 1_000), "removed");

        router.route_message(&mut lifecycle, &msg("bob", "h2", 0));
        router.take_pending("bob");
        assert!(!router.handshake_arrived_within(&bob, 1_000), "taken");
    }
}
