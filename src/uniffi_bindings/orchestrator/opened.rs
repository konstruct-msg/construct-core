//! An opened message is stored before its key is spent (todo 428,
//! `decisions/opened-message-is-stored-before-its-key-is-spent.md`).
//!
//! The orchestrator does no I/O: it says what must be written first (`Action::KeepOpened`,
//! `PersistAck`) and what may leave after. This layer, under the orchestrator's own lock, does the
//! writing in `construct-store`, and only then hands out the rest — the session with the key spent
//! among it. What could not be written stays here and is tried again before anything else is done;
//! until it is written nothing that carries the spent key leaves: no event, no send, no export.

use std::collections::HashMap;
use std::sync::{Arc, MutexGuard};

use construct_store::{OpenedAgain, OpenedMessage};

use super::super::error::CryptoError;
use super::OrchestratorCore;
use crate::local_store_bindings::{LocalStore, LocalStoreError};
use crate::orchestration::orchestrator::decrypted_actions;
use crate::orchestration::{Action, EnvelopeFacts, IncomingEvent, Orchestrator};

impl From<LocalStoreError> for CryptoError {
    fn from(e: LocalStoreError) -> Self {
        Self::StoreUnavailable {
            detail: e.to_string(),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// A store that takes no write, for the tests of this thread.
    pub(in crate::uniffi_bindings) static DISK_IS_FULL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// One answer of the orchestrator: what is written first, and what leaves after.
#[derive(Default)]
struct Answer {
    opened: Vec<OpenedMessage>,
    processed: Vec<String>,
    forget_before: Option<i64>,
    then: Vec<Action>,
}

impl Answer {
    fn of(actions: Vec<Action>) -> Self {
        let mut answer = Self::default();
        for action in actions {
            match action {
                Action::KeepOpened {
                    contact_id,
                    message_id,
                    frame,
                    envelope,
                } => answer.opened.push(OpenedMessage {
                    message_id,
                    contact_id,
                    frame: frame.into_vec(),
                    account_id: envelope.account_id,
                    sent_at: envelope.sent_at,
                    order_key: envelope.order_key,
                    own_copy: envelope.own_copy,
                }),
                Action::PersistAck { message_id, .. } => answer.processed.push(message_id),
                Action::PruneAckStore { cutoff_ts } => {
                    answer.forget_before = Some((cutoff_ts as i64).saturating_mul(1000));
                }
                Action::MalformedDropped { ref message_id } => {
                    answer.processed.push(message_id.clone());
                    answer.then.push(action);
                }
                other => answer.then.push(other),
            }
        }
        answer
    }

    fn write(&self, store: &LocalStore) -> Result<(), LocalStoreError> {
        #[cfg(test)]
        if DISK_IS_FULL.get() {
            return Err(LocalStoreError::Storage("full".to_string()));
        }
        if !self.opened.is_empty() || !self.processed.is_empty() {
            let now = crate::orchestration::system_clock().now_ms() as i64;
            store.with(|s| s.keep_opened(&self.opened, &self.processed, now))?;
        }
        if let Some(cutoff) = self.forget_before {
            store.with(|s| s.forget_processed_before(cutoff))?;
        }
        Ok(())
    }
}

/// The store and what waits for it. Never locked before the orchestrator when both are.
#[derive(Default)]
pub(super) struct Opened {
    /// `None`: the platform keeps its own marks, as before 0.108.
    store: Option<Arc<LocalStore>>,
    unwritten: Option<Answer>,
    /// Written, not handed out yet: an answer the platform got an error for.
    written: Vec<Action>,
}

impl Opened {
    fn kept_in(store: Arc<LocalStore>) -> Self {
        Self {
            store: Some(store),
            ..Self::default()
        }
    }

    fn handled(&self, message_id: &str) -> Result<(), CryptoError> {
        if let Some(store) = &self.store {
            store.with(|s| s.opened_handled(message_id))?;
        }
        Ok(())
    }

    /// Write what an earlier answer could not. Called before anything that would spend another key
    /// or give out the session.
    fn settle(&mut self) -> Result<(), CryptoError> {
        if let (Some(store), Some(answer)) = (&self.store, self.unwritten.take()) {
            if let Err(e) = answer.write(store) {
                self.unwritten = Some(answer);
                return Err(e.into());
            }
            self.written.extend(answer.then);
        }
        Ok(())
    }

    /// `actions`, with what they need written. An error hands out nothing: the platform leaves the
    /// message to its redelivery, and the answer comes with the next event.
    fn answer(
        &mut self,
        orch: &mut Orchestrator,
        actions: Vec<Action>,
    ) -> Result<Vec<Action>, CryptoError> {
        let Some(store) = self.store.clone() else {
            return Ok(actions);
        };
        let (actions, unanswered) = answer_checks(&store, orch, actions);
        self.unwritten = Some(Answer::of(actions));
        self.settle()?;
        if let Some(e) = unanswered {
            return Err(e.into());
        }
        // Opened before and not handled: handed out again, not dropped. Asked while `written` still
        // holds the answer, so an error here loses none of it.
        let mut unhandled = HashMap::new();
        for action in &self.written {
            if let Action::DuplicateDropped { message_id, .. } = action
                && let Some(message) = store.with(|s| s.opened_message(message_id))?
            {
                unhandled.insert(message_id.clone(), message);
            }
        }
        let mut out: Vec<Action> = Vec::with_capacity(self.written.len());
        for action in std::mem::take(&mut self.written) {
            let again = match &action {
                Action::DuplicateDropped { message_id, .. } => unhandled.remove(message_id),
                _ => None,
            };
            match again {
                Some(message) if hands_out(&out, &message.message_id) => {}
                Some(message) => out.extend(read_again(&store, message)),
                None => out.push(action),
            }
        }
        Ok(out)
    }

    /// What an earlier launch opened and nobody handled, for the event that says the app launched.
    fn unhandled_at(&self, event: &IncomingEvent) -> Result<OpenedAgain, CryptoError> {
        match (event, &self.store) {
            (IncomingEvent::AppLaunched, Some(store)) => Ok(store.with(|s| s.opened_again())?),
            _ => Ok(OpenedAgain::default()),
        }
    }

    /// `again` beside the answer to the `launch` that asked: a message that answer hands out
    /// already is not handed out twice.
    fn hand_out_again(&self, again: OpenedAgain, launch: &mut Vec<Action>) {
        let Some(store) = &self.store else { return };
        for message in again.messages {
            if !hands_out(launch, &message.message_id) {
                launch.extend(read_again(store, message));
            }
        }
        launch.extend(again.given_up.into_iter().map(|id| Action::NotifyError {
            code: "OPENED_NOT_HANDLED".to_string(),
            message: format!("message {id} was handed out on every launch allowed and not handled"),
        }));
    }
}

/// Answer the orchestrator's questions about what was processed (`CheckAckInDb`) from the store,
/// each where it stood. A question the store cannot answer leaves its message undecided — a
/// "no" would open it, a "yes" would drop it — and is returned as the error.
fn answer_checks(
    store: &LocalStore,
    orch: &mut Orchestrator,
    actions: Vec<Action>,
) -> (Vec<Action>, Option<LocalStoreError>) {
    let mut unanswered = None;
    let mut out = Vec::with_capacity(actions.len());
    for action in actions {
        let Action::CheckAckInDb { message_id } = action else {
            out.push(action);
            continue;
        };
        match store.with(|s| s.is_processed(&message_id)) {
            Ok(is_processed) => out.extend(orch.handle_event(IncomingEvent::AckDbResult {
                message_id,
                is_processed,
            })),
            Err(e) => unanswered = Some(e),
        }
    }
    (out, unanswered)
}

/// A kept message as the live path reads it. One this build finds no frame in is let go: no later
/// launch would read it either.
fn read_again(store: &LocalStore, message: OpenedMessage) -> Vec<Action> {
    let id = message.message_id.clone();
    let actions = decrypted_actions(
        message.contact_id,
        message.message_id,
        message.frame,
        EnvelopeFacts {
            account_id: message.account_id,
            sent_at: message.sent_at,
            order_key: message.order_key,
            own_copy: message.own_copy,
        },
    );
    if !hands_out(&actions, &id) {
        let _ = store.with(|s| s.opened_handled(&id));
    }
    actions
}

/// Whether `actions` hand out what the kept message `id` says.
fn hands_out(actions: &[Action], id: &str) -> bool {
    actions.iter().any(|action| match action {
        Action::MessageDecrypted { message_id, .. }
        | Action::ControlFrameDecrypted { message_id, .. }
        | Action::UnsupportedMessage { message_id, .. } => message_id == id,
        _ => false,
    })
}

impl OrchestratorCore {
    /// Keep opened messages and the record of processed ones in `store` from now on. Called once,
    /// before the first event.
    pub fn keep_opened_in(&self, store: Arc<LocalStore>) {
        let mut orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        orch.ask_about_every_message();
        *self.opened() = Opened::kept_in(store);
    }

    /// The platform handled `message_id`: what it had to write is written.
    pub fn opened_handled(&self, message_id: String) -> Result<(), CryptoError> {
        self.opened().handled(&message_id)
    }

    fn opened(&self) -> MutexGuard<'_, Opened> {
        self.opened.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The orchestrator, once nothing it opened waits to be written. What gives out a session or
    /// prekeys, or spends a sending key, takes it from here.
    pub(super) fn settled(&self) -> Result<MutexGuard<'_, Orchestrator>, CryptoError> {
        let orch = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.opened().settle()?;
        Ok(orch)
    }

    /// `event`, and everything its answer needs written.
    pub(super) fn carry_out(&self, event: IncomingEvent) -> Result<Vec<Action>, CryptoError> {
        let mut orch = self.settled()?;
        let mut opened = self.opened();
        // Read first: an error leaves the event undone rather than its answer lost.
        let again = opened.unhandled_at(&event)?;
        let actions = orch.handle_event(event);
        let mut actions = opened.answer(&mut orch, actions)?;
        opened.hand_out_again(again, &mut actions);
        Ok(actions)
    }

    /// `actions` the orchestrator answered outside an event. `orch` comes from `settled`.
    pub(super) fn answer(
        &self,
        orch: &mut Orchestrator,
        actions: Vec<Action>,
    ) -> Result<Vec<Action>, CryptoError> {
        self.opened().answer(orch, actions)
    }
}
