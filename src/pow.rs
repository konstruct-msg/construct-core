// Proof of Work (PoW) implementation using Argon2id
// Memory-hard, ASIC-resistant PoW for anti-bot registration

use argon2::{Algorithm, Argon2, Params, Version, password_hash::SaltString};
use serde::{Deserialize, Serialize};

const POW_SALT_PREFIX: &str = "kpow2:";
const POW_HASH_LENGTH: usize = 32;

/// The most leading zero bits a challenge may ask for. A 32-byte hash has 256, so anything
/// past that can never be met and the search never ended; and a search of 2^32 attempts at
/// ~1.5 s each is a denial of service, not a challenge. The server's challenges are far below
/// this (TODO 193, 2026-10-20).
pub const MAX_POW_DIFFICULTY: u32 = 32;

/// Why a proof of work was not computed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PowError {
    #[error("PoW difficulty {difficulty} is past the limit {max}")]
    DifficultyTooHigh { difficulty: u32, max: u32 },
    #[error("Argon2id failed: {0}")]
    Hash(String),
}

struct PreparedPow<'a> {
    challenge: &'a str,
    argon2: Argon2<'static>,
    salt: String,
}

impl<'a> PreparedPow<'a> {
    fn new(challenge: &'a str) -> Result<Self, PowError> {
        let params = Params::new(32 * 1024, 2, 1, Some(POW_HASH_LENGTH))
            .map_err(|error| PowError::Hash(error.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let challenge_prefix: String = challenge.chars().take(16).collect();
        let salt = format!("{POW_SALT_PREFIX}{challenge_prefix}");
        // Preserve the salt length accepted by hash_password's PHC interface.
        SaltString::encode_b64(salt.as_bytes())
            .map_err(|error| PowError::Hash(error.to_string()))?;
        Ok(Self {
            challenge,
            argon2,
            salt,
        })
    }

    fn hash(&self, nonce: u64) -> Result<[u8; POW_HASH_LENGTH], PowError> {
        let input = format!("{}{nonce}", self.challenge);
        let mut hash = [0; POW_HASH_LENGTH];
        self.argon2
            .hash_password_into(input.as_bytes(), self.salt.as_bytes(), &mut hash)
            .map_err(|error| PowError::Hash(error.to_string()))?;
        Ok(hash)
    }
}

/// PoW challenge from server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowChallenge {
    pub challenge: String,
    pub difficulty: u32,
    pub expires_at: i64,
}

/// PoW solution computed by client
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowSolution {
    pub nonce: u64,
    pub hash: String,
}

/// Callback for PoW progress updates (UniFFI callback interface)
pub trait PowProgressCallback: Send + Sync {
    /// Called periodically during PoW computation
    fn on_progress(&self, current_nonce: u64, attempts: u64, estimated_progress: f32);
}

/// Compute Argon2id-based Proof of Work
///
/// # Arguments
/// * `challenge` - Random string from server
/// * `difficulty` - Required number of leading zero bits in hash
///
/// # Returns
/// * `PowSolution` containing the nonce and resulting hash
///
/// # Performance
/// - difficulty=4: ~16 attempts, <30 seconds on iPhone
/// - difficulty=8: ~256 attempts, 3-5 minutes on iPhone
/// - difficulty=12: ~4096 attempts, 1-2 hours on iPhone
///
/// # Errors
/// `PowError::DifficultyTooHigh` for a difficulty past `MAX_POW_DIFFICULTY`, before any work.
///
/// # Example
/// ```
/// use construct_core::pow::compute_pow;
/// let solution = compute_pow("server_challenge_xyz", 2).unwrap();
/// println!("Found solution after {} attempts", solution.nonce);
/// ```
pub fn compute_pow(challenge: &str, difficulty: u32) -> Result<PowSolution, PowError> {
    compute_pow_with_progress(challenge, difficulty, None)
}

/// Compute PoW with progress callback
pub fn compute_pow_with_progress(
    challenge: &str,
    difficulty: u32,
    progress_callback: Option<Box<dyn PowProgressCallback>>,
) -> Result<PowSolution, PowError> {
    if difficulty > MAX_POW_DIFFICULTY {
        return Err(PowError::DifficultyTooHigh {
            difficulty,
            max: MAX_POW_DIFFICULTY,
        });
    }
    let proof = PreparedPow::new(challenge)?;

    const PROGRESS_INTERVAL_ATTEMPTS: u64 = 10;
    let estimated_max_attempts = estimate_max_attempts(difficulty);

    let mut nonce: u64 = 0;

    loop {
        let hash = proof.hash(nonce)?;
        let leading_zeros = count_leading_zero_bits(&hash);

        let attempts = nonce + 1;

        // Periodic progress update
        if attempts.is_multiple_of(PROGRESS_INTERVAL_ATTEMPTS)
            && let Some(ref callback) = progress_callback
        {
            let progress = estimate_progress(attempts, estimated_max_attempts);
            callback.on_progress(nonce, attempts, progress);
        }

        // Check if solution meets difficulty requirement
        if leading_zeros >= difficulty {
            if let Some(ref callback) = progress_callback {
                callback.on_progress(nonce, attempts, 1.0);
            }
            return Ok(PowSolution {
                nonce,
                hash: hex::encode(hash),
            });
        }

        nonce += 1;

        // Yield to prevent UI freeze every 100 attempts (~2.5 minutes)
        if nonce.is_multiple_of(100) {
            std::thread::yield_now();
        }
    }
}

fn estimate_max_attempts(difficulty: u32) -> u64 {
    if difficulty >= 63 {
        u64::MAX
    } else {
        1u64 << difficulty
    }
}

fn estimate_progress(attempts: u64, estimated_max_attempts: u64) -> f32 {
    if estimated_max_attempts == 0 {
        return 0.0;
    }
    let progress = (attempts as f32 / estimated_max_attempts as f32).min(0.95);
    if progress.is_finite() {
        progress.max(0.0)
    } else {
        0.0
    }
}

/// Verify a PoW solution (server-side validation)
///
/// # Arguments
/// * `challenge` - Original challenge string
/// * `solution` - Client-provided solution
/// * `required_difficulty` - Minimum difficulty to accept
///
/// # Returns
/// * `true` if solution is valid and meets difficulty
/// * `false` if solution is invalid or insufficient
pub fn verify_pow(challenge: &str, solution: &PowSolution, required_difficulty: u32) -> bool {
    let Ok(hash) = PreparedPow::new(challenge).and_then(|proof| proof.hash(solution.nonce)) else {
        return false;
    };
    count_leading_zero_bits(&hash) >= required_difficulty && hex::encode(hash) == solution.hash
}

/// Count leading zero bits in a byte array
///
/// # Example
/// ```text
/// count_leading_zero_bits(&[0x00, 0xFF]) == 8   (1 zero byte)
/// count_leading_zero_bits(&[0x00, 0x00, 0x80]) == 16  (2 zero bytes)
/// count_leading_zero_bits(&[0x0F, 0xFF]) == 4   (half zero byte)
/// ```
fn count_leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut count = 0;

    for byte in bytes {
        if *byte == 0 {
            // Entire byte is zero
            count += 8;
        } else {
            // Partial byte - count leading zeros in this byte
            count += byte.leading_zeros();
            break;
        }
    }

    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leading_zero_bits() {
        // All zeros
        assert_eq!(count_leading_zero_bits(&[0x00, 0x00, 0x00]), 24);

        // One zero byte
        assert_eq!(count_leading_zero_bits(&[0x00, 0xFF]), 8);

        // Two zero bytes
        assert_eq!(count_leading_zero_bits(&[0x00, 0x00, 0x80]), 16);

        // Partial zero byte (4 bits)
        assert_eq!(count_leading_zero_bits(&[0x0F, 0xFF]), 4);

        // No leading zeros
        assert_eq!(count_leading_zero_bits(&[0xFF, 0x00]), 0);

        // Single bit set
        assert_eq!(count_leading_zero_bits(&[0x01]), 7);
    }

    #[test]
    fn test_compute_pow_difficulty_4() {
        let challenge = "test_challenge_12345";
        let difficulty = 4; // ~16 attempts, should be fast

        let solution = compute_pow(challenge, difficulty).unwrap();

        // Verify solution is valid
        assert!(verify_pow(challenge, &solution, difficulty));

        // Verify hash has required leading zeros
        let hash_bytes = hex::decode(&solution.hash).unwrap();
        assert!(count_leading_zero_bits(&hash_bytes) >= difficulty);
    }

    #[test]
    fn test_verify_pow_rejects_wrong_nonce() {
        let challenge = "test_challenge_xyz";
        let difficulty = 4;

        let valid_solution = compute_pow(challenge, difficulty).unwrap();

        // Create fake solution with wrong nonce
        let fake_solution = PowSolution {
            nonce: valid_solution.nonce + 1,
            hash: valid_solution.hash.clone(),
        };

        // Should reject - hash won't match for different nonce
        assert!(!verify_pow(challenge, &fake_solution, difficulty));
    }

    #[test]
    fn registration_proof_matches_the_fixed_difficulty_boundary() {
        let challenge = "0123456789abcdef0123456789abcdef";
        let mut solution = PowSolution {
            nonce: 27,
            hash: "06f9a6c975aab0a2c4962cfa6f6e3fe5d286236383d13ba8661e63f5acf37d20".into(),
        };
        assert!(verify_pow(challenge, &solution, 5));
        assert!(!verify_pow(challenge, &solution, 6));
        solution.hash.replace_range(..2, "00");
        assert!(!verify_pow(challenge, &solution, 5));
    }

    #[test]
    fn test_compute_pow_with_progress_callback() {
        use std::sync::{Arc, Mutex};

        struct TestProgressCallback {
            updates: Arc<Mutex<Vec<(u64, u64, f32)>>>,
        }

        impl PowProgressCallback for TestProgressCallback {
            fn on_progress(&self, nonce: u64, attempts: u64, progress: f32) {
                self.updates
                    .lock()
                    .unwrap()
                    .push((nonce, attempts, progress));
            }
        }

        let updates = Arc::new(Mutex::new(Vec::new()));
        let callback = TestProgressCallback {
            updates: updates.clone(),
        };

        let solution =
            compute_pow_with_progress("test_challenge_progress", 4, Some(Box::new(callback)))
                .unwrap();

        assert!(!solution.hash.is_empty());

        // Mutation: `attempts = nonce + 1` → `nonce * 1` — every report is one attempt short.
        let updates = updates.lock().unwrap();
        let (last, periodic) = updates.split_last().expect("Expected progress updates");
        assert_eq!(*last, (solution.nonce, solution.nonce + 1, 1.0));
        for &(nonce, attempts, progress) in periodic {
            assert_eq!(attempts, nonce + 1);
            assert_eq!(attempts % 10, 0, "every tenth attempt");
            assert_eq!(progress, estimate_progress(attempts, 16));
        }
    }

    /// The progress a client shows: attempts over 2^difficulty, held below 0.95 until the answer
    /// is found. Mutation: any of `estimate_max_attempts` / `estimate_progress` replaced or its
    /// operators flipped.
    #[test]
    fn progress_is_attempts_over_the_expected_count() {
        assert_eq!(estimate_max_attempts(0), 1);
        assert_eq!(estimate_max_attempts(4), 16);
        assert_eq!(estimate_max_attempts(62), 1 << 62);
        assert_eq!(estimate_max_attempts(63), u64::MAX);
        assert_eq!(estimate_max_attempts(64), u64::MAX);

        assert_eq!(estimate_progress(4, 16), 0.25);
        assert_eq!(estimate_progress(8, 16), 0.5);
        assert_eq!(estimate_progress(16, 16), 0.95);
        assert_eq!(estimate_progress(100, 16), 0.95);
        assert_eq!(estimate_progress(0, 16), 0.0);
        assert_eq!(estimate_progress(5, 0), 0.0);
    }

    #[test]
    fn solver_matches_the_original_hash_with_a_unicode_challenge() {
        let solution = compute_pow("é漢字-challenge-0123-and-tail", 0).unwrap();
        assert_eq!(solution.nonce, 0);
        assert_eq!(
            solution.hash,
            "f9e44096d45b3aece10fb041a11233a3d628e6cc5d3742165605c4614e530951"
        );
        let long_salt = "🦀".repeat(16);
        assert!(matches!(compute_pow(&long_salt, 0), Err(PowError::Hash(_))));
    }

    /// A difficulty no hash can meet, or one past the limit, is refused before any work.
    ///
    /// Mutation: drop the `difficulty > MAX_POW_DIFFICULTY` check — the first call never
    /// returns.
    #[test]
    fn a_difficulty_past_the_limit_is_refused_at_once() {
        let started = std::time::Instant::now();
        for difficulty in [MAX_POW_DIFFICULTY + 1, 256, 257, u32::MAX] {
            assert_eq!(
                compute_pow("c", difficulty).unwrap_err(),
                PowError::DifficultyTooHigh {
                    difficulty,
                    max: MAX_POW_DIFFICULTY
                }
            );
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
