//! SHA-256 runs on the ARM crypto instructions only while something asks `sha2` 0.10 for its `asm`
//! feature (todo 432). Losing it breaks nothing: hashes stay right and every file is hashed about nine times
//! slower. `Cargo.lock` lists `sha2-asm` under `sha2` exactly while the feature is on.
//!
//! Mutation: drop `features = ["asm"]` from the aarch64 `sha2` in `Cargo.toml`.

#[test]
fn sha256_uses_the_arm_instructions() {
    let lock = include_str!("../Cargo.lock");
    let sha2 = lock
        .split("[[package]]")
        .find(|p| p.contains("\nname = \"sha2\"\nversion = \"0.10."))
        .expect("sha2 0.10 is in Cargo.lock; from 0.11 on it needs no feature, drop this test");
    assert!(sha2.contains("\n \"sha2-asm\","), "{sha2}");
}
