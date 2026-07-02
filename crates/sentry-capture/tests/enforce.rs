#![cfg(target_os = "linux")]

use sentry_capture::{CaptureBackend, ProcBackend};
use sentry_core::{Enforcer, Event, Kind, Verdict};
use std::sync::mpsc::channel;
use std::sync::Arc;

struct DenyPathSuffix(&'static str);

impl Enforcer for DenyPathSuffix {
    fn decide(&self, ev: &Event) -> Verdict {
        match &ev.kind {
            Kind::FileRead { path, .. } if path.ends_with(self.0) => Verdict::Deny,
            _ => Verdict::Allow,
        }
    }

    fn decide_with_rule(&self, ev: &Event) -> (Verdict, Option<String>) {
        (self.decide(ev), Some("deny-trap".into()))
    }
}

/// A real process holding a denied file open must be terminated, and the
/// enforcement action must name the rule and target.
#[test]
fn kills_process_tree_on_deny_verdict() {
    let dir = std::env::temp_dir().join(format!("sentry-enforce-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let trap = dir.join("trap.txt");
    std::fs::write(&trap, "decoy").unwrap();

    let mut backend = ProcBackend::new(vec![
        "tail".into(),
        "-f".into(),
        trap.to_string_lossy().into_owned(),
    ]);
    backend.set_enforcer(Arc::new(DenyPathSuffix("trap.txt"))).unwrap();

    let (tx, rx) = channel();
    backend.start(0, tx).unwrap();

    let actions = backend.enforcement();
    assert_eq!(actions.len(), 1, "expected exactly one enforcement action");
    assert_eq!(actions[0].rule.as_deref(), Some("deny-trap"));
    assert!(actions[0].target.ends_with("trap.txt"));
    assert!(!std::path::Path::new(&format!("/proc/{}", actions[0].pid)).exists()
        || std::fs::read_to_string(format!("/proc/{}/stat", actions[0].pid))
            .map(|s| s.contains(" Z "))
            .unwrap_or(true));

    let events: Vec<Event> = rx.try_iter().collect();
    assert!(events.iter().any(|e| matches!(&e.kind, Kind::FileRead { path, .. } if path.ends_with("trap.txt"))));

    std::fs::remove_dir_all(&dir).ok();
}

/// Without an enforcer the same process is only observed, never killed.
#[test]
fn observes_without_enforcer() {
    let mut backend = ProcBackend::new(vec!["true".into()]);
    let (tx, rx) = channel();
    backend.start(0, tx).unwrap();
    assert!(backend.enforcement().is_empty());
    let events: Vec<Event> = rx.try_iter().collect();
    assert!(events.iter().any(|e| matches!(&e.kind, Kind::Exec { .. })));
}
