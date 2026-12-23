//! `crypto` takes the time as an argument and never reads the clock.
//!
//! The orchestrator counts every age on an injected clock. Until 2026-12-23 the ratchet and the
//! key manager read the system one themselves, so a test could not move their time, and two halves
//! of one device could disagree about what "now" is. A read is easy to add back: it compiles and
//! behaves the same in production. This test refuses it.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

/// Ways to reach the wall clock. `Instant` is not one: it measures a duration.
const READS: [&str; 5] = [
    "SystemTime",
    "Utc::now",
    "time::now",
    "system_clock",
    "SystemClock",
];

#[test]
fn crypto_reads_no_clock() {
    let mut files = Vec::new();
    rust_files(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/crypto")),
        &mut files,
    );
    assert!(files.len() > 20, "found only {} files", files.len());

    let mut hits = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("read a source file");
        // Tests stand at the end of a file; one of them checks a real date on purpose.
        let code = source
            .split("#[cfg(test)]\nmod ")
            .next()
            .expect("split gives at least one part");
        for (number, line) in code.lines().enumerate() {
            let line = line.trim();
            if !line.starts_with("//") && READS.iter().any(|read| line.contains(read)) {
                hits.push(format!("{}:{}: {line}", file.display(), number + 1));
            }
        }
    }
    assert!(hits.is_empty(), "take `now` as an argument: {hits:#?}");
}
