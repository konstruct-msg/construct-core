# construct-core

**The cryptographic core of [Konstruct](https://github.com/konstruct-msg) — a privacy-first,
end-to-end encrypted messenger.**

[![Rust](https://img.shields.io/badge/Rust-1.100-orange.svg)](https://www.rust-lang.org/)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## About

`construct-core` is the Rust crypto engine shared verbatim by every Konstruct client. iOS,
macOS, and Android run the *same* code via UniFFI rather than reimplementing crypto
per platform. It provides:

- **PQXDH v2** asynchronous key agreement: X3DH with an **ML-KEM-1024** secret in the session's
  initial key, so every message, the first included, depends on both (see
  [Cryptography](#cryptography)). Post-quantum is mandatory for new sessions.
- **Double Ratchet** for forward secrecy & post-compromise security, with a sparse continuous
  **ML-KEM-768 ratchet** that gives every message its own post-quantum key (suite 4, mandatory)
- **Hybrid signatures** — Ed25519 + ML-DSA-65 (FIPS 204) primitives
- **MLS (RFC 9420)** group primitives via `openmls` (`ios` / `mac` / `android` features)
- **Account recovery** — BIP39 mnemonic, and social recovery by Shamir secret sharing over
  GF(2⁸) encoded with the SLIP-39 *word list* (not the SLIP-39 share format — see below)
- **Key transparency** — client-side verification of an RFC 6962-style Merkle log
  (leaf/node hashing, inclusion and consistency proofs)
- **Privacy Pass** — blind-token OPRF over Ristretto255 with batched DLEQ proof verification
  (Construct-specific token derivation; not wire-compatible with RFC 9497)
- **Session orchestration** — a pure state machine (`OrchestratorCore`) that turns incoming events
  into actions for the platform; the core does no I/O itself
- **Binary persistence** — CFE envelopes (16-byte header with length and CRC32, MessagePack payload)

**What is not post-quantum.** The above protects the *content* of one-to-one messages. The
sealed-sender box (who sent a message) and the other sealed boxes are X25519 only; sender
certificates, Key Transparency tree heads, device and recovery signatures are Ed25519 only, those of
MLS groups too (their key exchange is hybrid: suite `0x0010`, ML-KEM-768 with X25519, from
[a draft](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)); Privacy Pass is Ristretto255. Calls (DTLS-SRTP) live outside the
core and are classical too. The full table, with the open items `PQC-1`…`PQC-6`, is in the
protocol book: [Threat Model — Post-quantum coverage](https://konstruct-msg.github.io/construct-protocol/01-threat-model.html#post-quantum-coverage).

Platforms: **iOS / macOS** (UniFFI Swift) and **Android** (UniFFI Kotlin). No WASM/Web
target — a cryptographically secure messenger can't be done as a PWA, so that path was
dropped long ago.

## Architecture

```
construct-core/
├── src/
│   ├── crypto/                    # cryptographic primitives
│   │   ├── handshake/             # X3DH key agreement
│   │   ├── messaging/             # Double Ratchet (+ sparse PQ ratchet, suite 4)
│   │   ├── suites/                # the CryptoProvider implementation (X25519/Ed25519)
│   │   ├── hybrid_signature.rs    # Ed25519 + ML-DSA-65, both must verify
│   │   ├── provider.rs            # CryptoProvider trait
│   │   ├── suite_id.rs            # suite ids 1 / 2 / 4 (3 retired)
│   │   ├── pq_x3dh.rs             # ML-KEM-768 and ML-KEM-1024 keygen / encapsulate / decapsulate
│   │   ├── kyber_prekeys.rs       # the core's ML-KEM-1024 prekeys: SPK rotation, one-time pool
│   │   ├── kyber_prekey_auth.rs   # Kyber prekey signature check + PQ-authentication label
│   │   ├── sealed_sender/         # sealed-sender box + sender certificates
│   │   ├── device_copy_tag.rs     # per-message tag naming the device a copy is for
│   │   ├── recovery.rs            # BIP39 account recovery
│   │   ├── social_recovery.rs     # Shamir social recovery (SLIP-39 word list)
│   │   ├── key_transparency.rs    # RFC 6962-style Merkle proof verification
│   │   ├── privacy_pass/          # OPRF blind tokens (Ristretto255)
│   │   └── secret_bytes.rs        # SecretBytes: zeroed on drop, redacted in Debug
│   ├── orchestration/             # OrchestratorCore: session state machine, plans, actions
│   ├── group/                     # MLS (RFC 9420) group state store
│   ├── cfe/                       # CFE binary envelopes + record types
│   ├── wire_payload.rs, intake.rs # message wire format and intake
│   ├── traffic_protection/        # padding
│   ├── uniffi_bindings.rs         # UniFFI FFI surface (iOS/macOS/Android)
│   ├── construct_core.udl         # UniFFI interface definition
│   ├── pow.rs                     # Argon2id proof-of-work
│   ├── device_id.rs               # device-id derivation
│   └── proofs/                    # Kani proofs (compiled only under `cargo kani`)
└── Cargo.toml
```

## Quick Start

### iOS / macOS

```toml
[dependencies]
construct-core = { git = "https://github.com/konstruct-msg/construct-core", features = ["ios"] }
```

Swift bindings are generated with UniFFI. In the `construct-messenger` app repo,
`./generate_swift_bindings.sh` builds the library and regenerates `construct_core.swift`.

### Android — download a pre-built artifact

You don't need Rust, the NDK, or `uniffi-bindgen` locally. CI builds the
artifact for every new version on `main` and republishes a rolling pre-release tagged
`latest`. **Stable URL** (never changes):

```
https://github.com/konstruct-msg/construct-core/releases/download/latest/construct-core-android.tar.gz
```

One-liner to grab + extract:

```bash
curl -L -o construct-core-android.tar.gz \
  https://github.com/konstruct-msg/construct-core/releases/download/latest/construct-core-android.tar.gz
tar -xzf construct-core-android.tar.gz
```

`latest` moves with every version, so it is for trying the newest core, not for a
build that must be reproducible. Each version is also published once, never moved —
a push to `main` that leaves the version alone publishes nothing — under the tag `v` + the library's own stamp —
the value in construct-android's `construct-core.lock`. Encode the `+` as `%2B`:

```bash
curl -L -o construct-core-android.tar.gz \
  https://github.com/konstruct-msg/construct-core/releases/download/v0.28.0%2B<12-char commit>/construct-core-android.tar.gz
```

What's inside:

```
jniLibs/
├── arm64-v8a/libconstruct_core.so       # 64-bit modern phones
├── armeabi-v7a/libconstruct_core.so     # 32-bit legacy devices
└── x86_64/libconstruct_core.so          # emulator
kotlin/
└── uniffi/construct_core/...             # auto-generated Kotlin bindings
README.md                                 # drop-in instructions
```

How to wire it into an Android Studio project — see `README.md` inside the
archive. (Short version: drop `jniLibs/` into `app/src/main/`, copy the
Kotlin files into your crypto package, build.)

For a **versioned** build (e.g. for a production release pin), find it on
the [Releases page](https://github.com/konstruct-msg/construct-core/releases)
under the relevant `vX.Y.Z` tag. The `latest` tag is rolling and always
points at the newest published version.

### When GitHub has no Mac for the release

A release waits for one macOS job, and a job no machine picks up in 15 minutes is cancelled. Re-run it
first; if that goes on, finish the release on a Mac:

```bash
scripts/release_from_mac.py check     # may the tip of main be released from here?
scripts/release_from_mac.py publish   # build the Apple half, add CI's Android build, publish v<stamp>
```

It needs CI's tests and Android build of that commit to be green, builds from a fresh checkout of it, and
says in the release notes what was not built by CI. `rehearse` builds the current commit and publishes
nothing. The rolling `latest` is left to CI.

## Cryptography

Names follow NIST FIPS; informal names in parens.

### Classic suite (`suite_id = 1`) — production

| Component     | Algorithm             |
|---------------|-----------------------|
| Key agreement | **X25519** (ECDH)     |
| Signatures    | **Ed25519**           |
| AEAD          | **ChaCha20-Poly1305** |
| KDF           | **HKDF-SHA256**       |

### Suite ids

| `suite_id` | Name | What a session with it is |
|---|---|---|
| 1 | `CLASSIC` | The table above. |
| 2 | `PQ_HYBRID` | **Reserved.** No session negotiates it; the hybrid-signature primitives below live under this name. |
| 3 | — | **Retired** in 0.24.0: the epoch-granular PQ ratchet, one ML-KEM-768 epoch secret mixed into every message of its epoch. Refused on the wire and on restore; the next send opens a suite-4 session. |
| 4 | `PQ_RATCHET` | Classic Double Ratchet + a sparse continuous **ML-KEM-768** ratchet: a fresh KEM exchange rides on ordinary messages, and each completed epoch's secret seeds one symmetric chain per direction, stepped **per message** — the post-quantum half has per-message forward secrecy like the classical one. New epochs every `pq_ratchet_interval` DH turns or 7 days. **Every session this core opens** — there is no capability flag to read or strip (the unsigned `supports_pq_ratchet` was the downgrade). A responder refuses a first message on another suite. |

### PQXDH v2 — ML-KEM-1024 in the initial key

Design and decisions: construct-docs `cryptocore/PQXDH_V2_DESIGN.md`,
`decisions/pqxdh-v2-mandatory-pq-cutover.md`.

```text
SK = HKDF(salt = 0xFF×32, ikm = DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS,
          info = "Construct-PQXDH-RootKey-v3" ‖ SHA-256(kyber_pk) ‖ SHA-256(kem_ct)
                 ‖ SHA-256(kem_identity_A))
```

`SS` is the ML-KEM-1024 secret the initiator encapsulated to the responder's Kyber prekey. Every
key of the session — its id, the first sending chain, everything after — derives from `SK`, so
the first message is as post-quantum as the rest. (Before v2 the secret was mixed in after the
first ratchet step and the initiator's first flight was X25519-only; such sessions report
`pq_handshake = DeferredV1`.)

**The initiator refuses before anything is created** (`PQ_REQUIRED: <reason>`) unless the bundle
yields a Kyber prekey it can trust (`orchestration::pq_prekey_plan`):

- the device's **hybrid identity key** (Ed25519 + ML-DSA-65, field 20) is present, bound to its
  Ed25519 identity by the cross-signature (field 21), and is the key **pinned** for this device the
  first time a session to it was opened (`HybridIdentityChanged` otherwise — the binding is
  Ed25519, which a quantum adversary could forge; the pin is what it cannot);
- the Kyber prekey (ML-KEM-1024) carries both signatures over
  `"KonstruktX3DH-v1" ‖ 0x00 0x11 ‖ created_at (u64 BE) ‖ public` — Ed25519 by the identity key,
  hybrid by the pinned hybrid key — and a signed prekey is at most 30 days old **by its signed
  time** (`allow_stale` does not relax this: skipping it is the replay);
- a one-time Kyber prekey is preferred (its secret is burned after use); anything wrong with it
  falls back to the signed prekey, since a server could always have omitted it.

The ciphertext and the prekey ids ride on every message of the initiator's first flight
(`PrekeyHeader`, persisted with the session) until the peer answers. The wire marks those
messages with bit `0x0100` in `suite_id` (`PQXDH_V2_FLAG`) — an older core rejects the suite id
outright instead of misreading the message. The responder **decapsulates inside the core**
(`crypto::kyber_prekeys`: the Kyber secrets are 64-byte seeds that never leave it), refuses a first
message without the v2 handshake (`PQXDH_REQUIRED`), reports a prekey it no longer holds
(`PQXDH_KEY_UNAVAILABLE` → heal), and burns a used one-time key. Rotated-out signed prekeys are
kept 14 days (one constant for classic and Kyber).

`SessionHealthReport`: `pq_handshake` (`None` / `DeferredV1` / `InitialV2`) says how PQ started,
`pq_authentication` whose key it was (`Authenticated` for the initiator, `Received` for the
responder of a v2 session). Anything a person is told about "PQ" is built from those two.

Every build has Kyber keys and opens PQXDH v2 sessions; there is no classical-only core.

### Hybrid signatures

**Ed25519 + ML-DSA-65** (FIPS 204) — both must verify. RustCrypto `ml-dsa`, seed-based, the same
implementation as the Konstruct server (cross-verification pinned by an interop test). The core
exposes them as primitives, signs its own Kyber prekeys with them, and requires the hybrid
signature on every Kyber prekey it encapsulates to (above). Older docs claiming "Dilithium
deployed" for identities in general are wrong: the hybrid key authenticates Kyber prekeys, and
its own authenticity rests on the per-device pin.

### Social recovery

A 32-byte vault key is split with Shamir secret sharing over GF(2⁸) (threshold and share count
2–10). Each share is `index || 32 bytes || 2-byte SHA-256 checksum`, written as **28 words from the
SLIP-39 word list**. That is the word list only: no RS1024 checksum, identifier, groups or
passphrase encryption — shares are **not** interchangeable with SLIP-39 wallets. The share does
not record the threshold; too few shares reconstruct a wrong key, which the AEAD over the recovery
bundle then rejects.

### Traffic protection

PKCS#7-style padding to fixed blocks is applied inside the ratchet: an observer sees the size
class of a message, not its length. There is no cover traffic (retired in 0.55.0) and no random
delay before a send (removed in 0.99.0).

## Features

| Feature         | Purpose                                                        |
|-----------------|----------------------------------------------------------------|
| `ios`           | iOS/macOS bindings via UniFFI (+ VEIL transport, MLS)          |
| `mac`           | Native macOS build (same surface as `ios`)                     |
| `android`       | Android JNI/Kotlin bindings via UniFFI                         |
| `post-quantum`  | Empty alias, kept one release: ML-KEM-1024 (PQXDH v2), ML-KEM-768 (suite-4 ratchet) and ML-DSA-65 are unconditional since 0.56.0 |

`default = []` — the core itself, with every cryptographic primitive; a platform feature adds the
bindings, `construct-veil` and `openmls`. There is no classical-only build: until 0.56.0 a build
without `post-quantum` negotiated `CLASSIC` with everyone and nothing said so (TODO 203).
`construct-veil` is a git dependency pinned by commit (`rev` in `Cargo.toml`) — no sibling
checkout is needed for any build.

## Testing

```bash
# Core crypto, including the PQ suites
cargo test

# The exported UniFFI surface (compiled only with a platform feature)
cargo test --features mac

# Security audit (advisory policy in .cargo/audit.toml)
cargo audit
```

### Cross-version 1:1 restore

```bash
.github/scripts/check-cross-version-session-restore.sh
# Or reproduce the run against the published 0.96.0 build:
.github/scripts/check-cross-version-session-restore.sh cd4fe61d675d9516ba3d67b13687ae229b459b1b
```

The Linux CI job builds the same public Rust API scenario against the pinned iOS and
Android cores and the checked-out candidate. It uses temporary Git worktrees, so the
repository must contain the historical commits. Each version writes its own temporary
CFE snapshots and real peer ciphertext; a separate process of each receiving version
reads it. Both upgrade and rollback check a PQ session, a late previous-state message,
both first-flight roles, device keys, and refusals for missing envelope or first-flight
keys. The process only uses synthetic keys; it does not load a user's store.

The mailbox scenario replays persisted ciphertext and calls the receiving-open entry
point explicitly. It does not claim a phone automatically resumes a pending open or
that this replaces an on-device upgrade, rollback, or mixed-version delivery test.

### Working on construct-veil at the same time

`Cargo.toml` pins `construct-veil` by commit. To build against a local checkout instead, patch it
from outside the repository — for one command:

```bash
cargo --config 'patch."https://github.com/konstruct-msg/construct-veil".construct-veil.path="../construct-veil"' \
  test --features mac
```

or persistently in your own `~/.cargo/config.toml`:

```toml
[patch."https://github.com/konstruct-msg/construct-veil"]
construct-veil = { path = "/path/to/construct-veil" }
```

While patched, cargo rewrites `Cargo.lock` to the local path — **do not commit that lock**; CI's
`cargo metadata --locked` step rejects it. To take a veil change for real: push it to
construct-veil, set `rev` in `Cargo.toml` to that commit, run `cargo update -p construct-veil`,
and commit both files.

### Pre-push

After clone, point git at the tracked hooks (local config, not copied by clone):

```bash
git config core.hooksPath .githooks
```

`pre-push` runs the same first steps as the Linux `Lint + Tests` job: `cargo fmt --all -- --check`, then clippy default `-D warnings`. Bypass with `git push --no-verify` or skip clippy with `SKIP_CLIPPY=1`.

## License

Apache-2.0 — see [LICENSE](LICENSE). NOTICE file carries attribution.

## Trademark

**Konstruct™** / **Конструкт™** and the logo are trademarks of Maxim Eliseyev. The open-source
license on this code does **not** grant trademark rights — see [TRADEMARK.md](TRADEMARK.md).
Forks that distribute a modified version must rebrand.
