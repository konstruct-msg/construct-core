//! Privacy Pass over UniFFI: the wallet (`crypto::privacy_pass::wallet`) and the issuance and
//! payment rule (`construct_rules::privacy_pass`), in this library's one component. Conversions
//! only; the wallet and the rule decide (construct-docs todo 378, B2).

use std::sync::{Arc, Mutex};

use crate::crypto::privacy_pass::wallet::{self, Answer, Batch, Wallet};
use crate::rule_state::privacy_pass as rule;
use crate::uniffi_bindings::CryptoError;

pub fn pp_blind_token(nonce: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_blind_token(nonce).map_err(|e| CryptoError::EncryptionFailed {
        detail: e.to_string(),
    })
}

pub fn pp_finalize_token(
    evaluated_bytes: Vec<u8>,
    blind_factor_bytes: Vec<u8>,
    nonce: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_finalize_token(evaluated_bytes, blind_factor_bytes, nonce)
        .map_err(|e| CryptoError::EncryptionFailed {
            detail: e.to_string(),
        })
}

pub fn pp_verify_client(
    evaluated_bytes: Vec<u8>,
    nonce: Vec<u8>,
    server_pubkey_bytes: Vec<u8>,
) -> bool {
    crate::crypto::privacy_pass::pp_verify_client(evaluated_bytes, nonce, server_pubkey_bytes)
}

/// Verify a batched DLEQ proof (`IssueTokensResponse.dleq_proof`) against the client-pinned
/// issuer public key `K`. Returns true iff the same `k` links `K = k·G` and every
/// `evaluated[i] = k·blinded[i]`. See `crate::crypto::privacy_pass::pp_verify_dleq`.
pub fn pp_verify_dleq(
    blinded: Vec<Vec<u8>>,
    evaluated: Vec<Vec<u8>>,
    proof: Vec<u8>,
    issuer_public: Vec<u8>,
) -> bool {
    crate::crypto::privacy_pass::pp_verify_dleq(blinded, evaluated, proof, issuer_public)
}

pub fn pp_seal_token_bytes(
    token: Vec<u8>,
    server_encryption_key: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crate::crypto::privacy_pass::pp_seal_token_bytes(token, server_encryption_key).map_err(|e| {
        CryptoError::EncryptionFailed {
            detail: e.to_string(),
        }
    })
}

// ── Wallet ────────────────────────────────────────────────────────────────────

/// A batch `TokenWallet.deposit_batch` does not finalize.
#[derive(Debug, thiserror::Error)]
pub enum TokenBatchError {
    #[error("token batch refused: {reason}")]
    Refused { reason: String },
}

/// A token spent: the nonce as it is, the token sealed to the server's key.
pub struct SpentToken {
    pub nonce: Vec<u8>,
    pub sealed_token: Vec<u8>,
}

/// The blinded half of one `IssueTokens` call. Single use: `deposit_batch` takes it.
pub struct TokenBatch {
    batch: Mutex<Option<Batch>>,
}

impl TokenBatch {
    pub fn new(count: u32) -> Self {
        Self {
            batch: Mutex::new(Some(Batch::new(count))),
        }
    }

    pub fn blinded_points(&self) -> Vec<Vec<u8>> {
        self.batch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(Batch::blinded_points)
            .unwrap_or_default()
    }
}

/// The tokens held. Kept by the client as `to_bytes` (CFE `PrivacyPassWallet`).
pub struct TokenWallet {
    wallet: Mutex<Wallet>,
}

impl Default for TokenWallet {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenWallet {
    pub fn new() -> Self {
        Self {
            wallet: Mutex::new(Wallet::new()),
        }
    }

    pub fn from_bytes(kept: Vec<u8>) -> Self {
        Self {
            wallet: Mutex::new(Wallet::from_kept(&kept)),
        }
    }

    fn wallet(&self) -> std::sync::MutexGuard<'_, Wallet> {
        self.wallet.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.wallet()
            .to_kept()
            .map_err(|e| CryptoError::SerializationFailed {
                detail: format!("token wallet: {e:?}"),
            })
    }

    pub fn balance(&self) -> u32 {
        self.wallet().balance()
    }

    pub fn import_earlier(&self, packed: Vec<u8>) -> u32 {
        self.wallet().import_earlier(&packed)
    }

    pub fn forget(&self) {
        self.wallet().forget();
    }

    pub fn deposit_batch(
        &self,
        batch: Arc<TokenBatch>,
        evaluated: Vec<Vec<u8>>,
        server_pubkey: Vec<u8>,
        dleq_proof: Vec<u8>,
        key_version: u32,
    ) -> Result<u32, TokenBatchError> {
        let Some(batch) = batch.batch.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return Err(TokenBatchError::Refused {
                reason: "batch already used".to_string(),
            });
        };
        let answer = Answer {
            evaluated,
            server_pubkey,
            dleq_proof,
            key_version,
        };
        self.wallet()
            .deposit_batch(&batch, &answer)
            .map_err(|wallet::BatchRefused(reason)| TokenBatchError::Refused { reason })
    }

    pub fn spend(&self, server_token_key: Vec<u8>) -> Result<Option<SpentToken>, CryptoError> {
        let spent =
            self.wallet()
                .spend(&server_token_key)
                .map_err(|e| CryptoError::EncryptionFailed {
                    detail: format!("token seal: {e}"),
                })?;
        Ok(spent.map(|s| SpentToken {
            nonce: s.nonce,
            sealed_token: s.sealed_token,
        }))
    }
}

// ── Rule ──────────────────────────────────────────────────────────────────────

/// How an issuance ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassOutcome {
    Issued { count: u32 },
    RateLimited,
    Disabled,
    Unauthenticated,
    Rejected,
    Transport,
}

impl From<PrivacyPassOutcome> for rule::Outcome {
    fn from(o: PrivacyPassOutcome) -> Self {
        match o {
            PrivacyPassOutcome::Issued { count } => Self::Issued(count),
            PrivacyPassOutcome::RateLimited => Self::RateLimited,
            PrivacyPassOutcome::Disabled => Self::Disabled,
            PrivacyPassOutcome::Unauthenticated => Self::Unauthenticated,
            PrivacyPassOutcome::Rejected => Self::Rejected,
            PrivacyPassOutcome::Transport => Self::Transport,
        }
    }
}

impl From<rule::Outcome> for PrivacyPassOutcome {
    fn from(o: rule::Outcome) -> Self {
        match o {
            rule::Outcome::Issued(count) => Self::Issued { count },
            rule::Outcome::RateLimited => Self::RateLimited,
            rule::Outcome::Disabled => Self::Disabled,
            rule::Outcome::Unauthenticated => Self::Unauthenticated,
            rule::Outcome::Rejected => Self::Rejected,
            rule::Outcome::Transport => Self::Transport,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassGate {
    Start,
    WaitForInFlight,
    BlockedByBackoff,
    BlockedByPacing,
    Banked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassBootstrap {
    Skip,
    ColdStart { batches: u32 },
    Bank,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyPassPayment {
    Credential,
    Token,
    Covered,
}

pub fn privacy_pass_outcome_of_status(status: Option<u32>, message: String) -> PrivacyPassOutcome {
    rule::outcome_of_status(status, &message).into()
}

pub fn privacy_pass_refusal_label(status: Option<u32>, message: String) -> Option<String> {
    rule::refusal_label(status, &message).map(str::to_owned)
}

pub fn privacy_pass_payment(
    has_credential: bool,
    unit_paid: bool,
    after_refusal: bool,
) -> PrivacyPassPayment {
    match rule::payment(has_credential, unit_paid, after_refusal) {
        rule::Payment::Credential => PrivacyPassPayment::Credential,
        rule::Payment::Token => PrivacyPassPayment::Token,
        rule::Payment::Covered => PrivacyPassPayment::Covered,
    }
}

pub fn privacy_pass_unit_covers(paid_at_ms: i64, now_ms: i64) -> bool {
    rule::unit_covers(paid_at_ms, now_ms)
}

pub fn privacy_pass_cold_fill_continues(before: u32, after: u32) -> bool {
    rule::cold_fill_continues(before, after)
}

pub fn privacy_pass_batch_size(balance: u32) -> u32 {
    rule::Issuance::batch_size(balance)
}

pub fn privacy_pass_token_wait_ms() -> i64 {
    rule::TOKEN_WAIT_MS
}

pub fn privacy_pass_bank() -> u32 {
    rule::BANK
}

/// The issuer as this device last heard from it. In memory only.
pub struct TokenIssuance {
    issuance: Mutex<rule::Issuance>,
}

impl Default for TokenIssuance {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenIssuance {
    pub fn new() -> Self {
        Self {
            issuance: Mutex::new(rule::Issuance::default()),
        }
    }

    fn issuance(&self) -> std::sync::MutexGuard<'_, rule::Issuance> {
        self.issuance.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn gate(&self, balance: u32, now_ms: i64) -> PrivacyPassGate {
        match self.issuance().gate(balance, now_ms) {
            rule::Gate::Start => PrivacyPassGate::Start,
            rule::Gate::WaitForInFlight => PrivacyPassGate::WaitForInFlight,
            rule::Gate::BlockedByBackoff => PrivacyPassGate::BlockedByBackoff,
            rule::Gate::BlockedByPacing => PrivacyPassGate::BlockedByPacing,
            rule::Gate::Banked => PrivacyPassGate::Banked,
        }
    }

    /// `gate`, and when it says `Start`, the batch marked started in the same step: two callers
    /// cannot both start one.
    pub fn claim(&self, balance: u32, now_ms: i64) -> PrivacyPassGate {
        let mut issuance = self.issuance();
        let gate = issuance.gate(balance, now_ms);
        if gate == rule::Gate::Start {
            issuance.started();
        }
        drop(issuance);
        match gate {
            rule::Gate::Start => PrivacyPassGate::Start,
            rule::Gate::WaitForInFlight => PrivacyPassGate::WaitForInFlight,
            rule::Gate::BlockedByBackoff => PrivacyPassGate::BlockedByBackoff,
            rule::Gate::BlockedByPacing => PrivacyPassGate::BlockedByPacing,
            rule::Gate::Banked => PrivacyPassGate::Banked,
        }
    }

    pub fn bootstrap(&self, balance: u32, now_ms: i64) -> PrivacyPassBootstrap {
        match self.issuance().bootstrap(balance, now_ms) {
            rule::Bootstrap::Skip => PrivacyPassBootstrap::Skip,
            rule::Bootstrap::ColdStart { batches } => PrivacyPassBootstrap::ColdStart { batches },
            rule::Bootstrap::Bank => PrivacyPassBootstrap::Bank,
        }
    }

    pub fn cold_batch(&self) {
        self.issuance().cold_batch();
    }

    pub fn ended(&self, outcome: PrivacyPassOutcome, now_ms: i64) {
        self.issuance().ended(outcome.into(), now_ms);
    }

    pub fn force(&self) {
        self.issuance().force();
    }

    pub fn is_in_flight(&self) -> bool {
        self.issuance().is_in_flight()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutations that redden it: `claim` does not mark the batch started; an arm of a conversion
    /// swapped.
    #[test]
    fn issuance_crosses_the_bridge_and_a_claim_starts_one_batch() {
        let issuance = TokenIssuance::new();
        assert_eq!(issuance.claim(0, 0), PrivacyPassGate::Start);
        assert_eq!(issuance.claim(0, 0), PrivacyPassGate::WaitForInFlight);
        assert!(issuance.is_in_flight());
        issuance.ended(PrivacyPassOutcome::RateLimited, 0);
        assert_eq!(issuance.gate(0, 1), PrivacyPassGate::BlockedByBackoff);
        assert_eq!(issuance.bootstrap(0, 1), PrivacyPassBootstrap::Skip);
        issuance.force();
        assert_eq!(
            issuance.bootstrap(0, 1),
            PrivacyPassBootstrap::ColdStart { batches: 6 }
        );
        issuance.cold_batch();
        issuance.ended(PrivacyPassOutcome::Issued { count: 20 }, 1);
        assert_eq!(issuance.gate(20, 2), PrivacyPassGate::BlockedByPacing);
        assert_eq!(issuance.gate(rule::BANK, 2), PrivacyPassGate::Banked);
        for o in [
            PrivacyPassOutcome::Issued { count: 3 },
            PrivacyPassOutcome::RateLimited,
            PrivacyPassOutcome::Disabled,
            PrivacyPassOutcome::Unauthenticated,
            PrivacyPassOutcome::Rejected,
            PrivacyPassOutcome::Transport,
        ] {
            assert_eq!(PrivacyPassOutcome::from(rule::Outcome::from(o)), o);
        }
        assert_eq!(
            privacy_pass_outcome_of_status(Some(8), String::new()),
            PrivacyPassOutcome::RateLimited
        );
        assert_eq!(
            privacy_pass_refusal_label(Some(9), "privacy_pass:double_spent".into()).as_deref(),
            Some("double_spent")
        );
        assert_eq!(
            privacy_pass_payment(false, true, false),
            PrivacyPassPayment::Covered
        );
        assert_eq!(
            privacy_pass_payment(true, false, false),
            PrivacyPassPayment::Credential
        );
        assert_eq!(
            privacy_pass_payment(true, false, true),
            PrivacyPassPayment::Token
        );
    }

    /// Mutations that redden it: a batch used twice; spend errors swallowed into `None`.
    #[test]
    fn a_batch_is_used_once_and_a_failed_seal_is_an_error() {
        let wallet = TokenWallet::new();
        let batch = Arc::new(TokenBatch::new(2));
        assert_eq!(batch.blinded_points().len(), 2);
        let refused = wallet.deposit_batch(batch.clone(), vec![], vec![], vec![], 1);
        assert!(refused.is_err());
        assert!(
            batch.blinded_points().is_empty(),
            "taken by the first deposit"
        );
        let again = wallet.deposit_batch(batch, vec![vec![0; 32]], vec![], vec![], 9);
        assert!(
            matches!(again, Err(TokenBatchError::Refused { reason }) if reason.contains("already"))
        );

        assert_eq!(wallet.import_earlier(vec![1; 64]), 1);
        assert!(wallet.spend(vec![0; 3]).is_err());
        assert_eq!(wallet.balance(), 1);
        let kept = TokenWallet::from_bytes(wallet.to_bytes().unwrap());
        assert_eq!(kept.balance(), 1);
        kept.forget();
        assert_eq!(kept.balance(), 0);
    }
}
