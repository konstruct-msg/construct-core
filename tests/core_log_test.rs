//! The core's log through the call the apps make. A process of its own: the subscriber is global.
#![cfg(feature = "uniffi")]

use std::sync::{Arc, Mutex};

use construct_core::{
    CoreLog, CoreLogError, CoreLogLevel, create_orchestrator_core_from_keys, generate_private_keys,
    set_core_log,
};

#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<(CoreLogLevel, String, String)>>>);

impl CoreLog for Kept {
    fn write(&self, level: CoreLogLevel, area: String, line: String) -> Result<(), CoreLogError> {
        self.0.lock().unwrap().push((level, area, line));
        Ok(())
    }
}

/// A disk that is full, a logger that throws.
struct Failing(Kept);

impl CoreLog for Failing {
    fn write(&self, level: CoreLogLevel, area: String, line: String) -> Result<(), CoreLogError> {
        self.0.write(level, area, line)?;
        Err(CoreLogError::Failed)
    }
}

#[test]
fn the_apps_log_gets_the_cores_lines_and_its_failure_fails_nothing() {
    let core =
        create_orchestrator_core_from_keys(generate_private_keys().unwrap(), "a".into()).unwrap();
    // A delegation no pinned root signed: refused, and only the log says so.
    let refused = || core.admit_server_delegations(vec![vec![0; 3]]);
    refused();

    let first = Kept::default();
    set_core_log(Box::new(first.clone()));
    assert!(first.0.lock().unwrap().is_empty(), "nothing is replayed");
    assert_eq!(refused(), 0);
    let lines = first.0.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let (level, area, line) = &lines[0];
    assert_eq!(*level, CoreLogLevel::Warning);
    assert_eq!(area, "crypto::security");
    assert!(
        line.starts_with("server delegation not admitted error="),
        "{line}"
    );

    let second = Kept::default();
    set_core_log(Box::new(Failing(second.clone())));
    assert_eq!(refused(), 0);
    assert_eq!(refused(), 0);
    assert_eq!(first.0.lock().unwrap().len(), 1, "the first is replaced");
    assert_eq!(second.0.lock().unwrap().len(), 2, "a failure stops nothing");
}
