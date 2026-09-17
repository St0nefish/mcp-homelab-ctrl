//! Event-sink seam for the filesystem backends.
//!
//! The relocated ZFS and btrfs backends narrate what they are doing —
//! "Creating dataset...", "Rolling back to snapshot ...", "Failed to destroy
//! ...". In `hlctrl-deploy` that narration went straight to
//! `output::log_{info,step,warn}`, and `log_info`/`log_step` print
//! **unconditionally to stdout**. Now that the backends live in
//! `hlctrl-core`, `hlctrl-cli` and `hlctrl-mcp` can reach them too, and both
//! write machine-readable results to stdout — a stray `println!` from a
//! library corrupts `hlctrl -o json`.
//!
//! So the backends no longer name a printer. They emit through
//! [`FsObserver`], which the caller supplies:
//!
//! - `hlctrl-deploy` installs an adapter that forwards to `output::log_*`, so
//!   its human-facing CLI narration is byte-for-byte what it always was (see
//!   `crates/hlctrl-deploy/src/storage/mod.rs`).
//! - Everyone else attaches nothing. With no observer the messages go to
//!   `tracing`, which routes to whatever subscriber the binary installed —
//!   stderr, a file, or nowhere at all. Never stdout.
//!
//! See `docs/operation-safety-architecture.md`.

use std::sync::Arc;

/// Sink for the backends' human-facing progress narration.
///
/// Object-safe by construction: no associated types, no generic methods, no
/// `self`-by-value. Backends hold `Option<Arc<dyn FsObserver>>`, which
/// defaults to `None` — the no-op.
///
/// The three levels mirror the `output::log_*` calls they replace:
/// [`info`](FsObserver::info) for per-item detail, [`step`](FsObserver::step)
/// for phase boundaries, [`warn`](FsObserver::warn) for a non-fatal problem
/// the operation recovered from.
pub trait FsObserver: Send + Sync {
    /// Per-item detail ("  Dataset: tank/app -> /srv/app").
    fn info(&self, message: &str);

    /// A phase boundary ("Creating ZFS snapshots (deploy-20240101)...").
    fn step(&self, message: &str);

    /// A non-fatal problem the operation continued past.
    fn warn(&self, message: &str);
}

/// Emit an [`FsObserver::info`] message, falling back to `tracing`.
pub(crate) fn emit_info(observer: Option<&Arc<dyn FsObserver>>, message: &str) {
    match observer {
        Some(observer) => observer.info(message),
        None => tracing::info!(target: "hlctrl::fs", "{message}"),
    }
}

/// Emit an [`FsObserver::step`] message, falling back to `tracing`.
pub(crate) fn emit_step(observer: Option<&Arc<dyn FsObserver>>, message: &str) {
    match observer {
        Some(observer) => observer.step(message),
        None => tracing::info!(target: "hlctrl::fs", "{message}"),
    }
}

/// Emit an [`FsObserver::warn`] message, falling back to `tracing`.
pub(crate) fn emit_warn(observer: Option<&Arc<dyn FsObserver>>, message: &str) {
    match observer {
        Some(observer) => observer.warn(message),
        None => tracing::warn!(target: "hlctrl::fs", "{message}"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records every message it is handed, tagged with its level.
    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<(&'static str, String)>>,
    }

    impl RecordingObserver {
        fn events(&self) -> Vec<(&'static str, String)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl FsObserver for RecordingObserver {
        fn info(&self, message: &str) {
            self.events.lock().unwrap().push(("info", message.into()));
        }
        fn step(&self, message: &str) {
            self.events.lock().unwrap().push(("step", message.into()));
        }
        fn warn(&self, message: &str) {
            self.events.lock().unwrap().push(("warn", message.into()));
        }
    }

    #[test]
    fn fs_observer_is_object_safe_and_send_sync() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn FsObserver>();
        assert_send_sync::<Arc<dyn FsObserver>>();
    }

    #[test]
    fn emit_routes_each_level_to_the_matching_method() {
        let recorder = Arc::new(RecordingObserver::default());
        let observer: Arc<dyn FsObserver> = recorder.clone();

        emit_info(Some(&observer), "detail");
        emit_step(Some(&observer), "phase");
        emit_warn(Some(&observer), "problem");

        assert_eq!(
            recorder.events(),
            vec![
                ("info", "detail".to_string()),
                ("step", "phase".to_string()),
                ("warn", "problem".to_string()),
            ]
        );
    }

    /// With no observer the emitters must still be callable — they route to
    /// `tracing`, which with no subscriber installed drops the message. The
    /// point is that nothing reaches stdout; see the `no_stdout` tests in
    /// `fs::zfs` and `fs::btrfs` for the end-to-end proof.
    #[test]
    fn emit_without_observer_does_not_panic() {
        emit_info(None, "detail");
        emit_step(None, "phase");
        emit_warn(None, "problem");
    }
}
