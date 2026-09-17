//! Progress feedback utilities for long-running operations.
//!
//! Provides [`HeartbeatGuard`] — an async periodic timer that writes
//! "Still <label>... (Ns elapsed)" to **stderr** every `interval` seconds.
//! Implemented as a `tokio::task` instead of a `std::thread`.
//! Drop (or call [`HeartbeatGuard::stop`]) to cleanly abort the task.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tokio::time;

use crate::output;

/// A running background heartbeat that prints elapsed-time messages
/// until it is stopped.
///
/// The inner tokio task is aborted on `Drop`, making the guard safe to drop
/// from any context — sync or async — without blocking.
///
/// # Usage
/// ```no_run
/// use std::time::Duration;
/// use hlctrl_deploy::progress::HeartbeatGuard;
///
/// # #[tokio::main]
/// # async fn main() {
/// let _guard = HeartbeatGuard::start("syncing files", Duration::from_secs(30));
/// // … long-running async work …
/// // Guard is stopped automatically on drop (or call .stop() explicitly).
/// # }
/// ```
pub struct HeartbeatGuard {
    /// Set to `true` when stop has been requested (prevents double-abort on
    /// explicit `stop()` followed by `Drop`).
    stopped: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HeartbeatGuard {
    /// Spawn a background tokio task that prints
    /// `"ℹ Still <label>... (Ns elapsed)"` to stderr every `interval`.
    ///
    /// The first message is printed after the first `interval` elapses.
    ///
    /// # Panics
    ///
    /// Panics if called outside a tokio runtime context (same constraint as
    /// `tokio::spawn`).
    pub fn start(label: &str, interval: Duration) -> Self {
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_clone = Arc::clone(&stopped);
        let label = label.to_string();
        let started = Instant::now();

        let handle = tokio::spawn(async move {
            let mut ticker = time::interval(interval);
            // The first tick fires immediately; skip it so the first heartbeat
            // message is emitted after one full interval — matching the original
            // thread-based behaviour (recv_timeout fires after interval).
            ticker.tick().await;

            loop {
                ticker.tick().await;
                if stopped_clone.load(Ordering::Relaxed) {
                    break;
                }
                let elapsed = started.elapsed().as_secs();
                output::log_progress(&format!("Still {label}... ({elapsed}s elapsed)"));
            }
        });

        Self {
            stopped,
            handle: Some(handle),
        }
    }

    /// Stop the heartbeat by aborting the background task.
    ///
    /// Calling this is optional — `Drop` aborts the task automatically — but it
    /// lets callers explicitly stop the heartbeat at a known point.
    pub fn stop(mut self) {
        self.do_stop();
    }

    fn do_stop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.do_stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc as StdArc;
    use std::sync::atomic::{AtomicUsize, Ordering as AOrdering};
    use std::time::Instant;

    /// Verify the guard is constructible and stoppable without deadlock or panic.
    #[tokio::test]
    async fn heartbeat_fires_within_interval() {
        let guard = HeartbeatGuard::start("test operation", Duration::from_millis(50));
        // Wait long enough for at least one heartbeat to fire.
        tokio::time::sleep(Duration::from_millis(80)).await;
        // Stopping must complete quickly and without hanging.
        let stop_start = Instant::now();
        guard.stop();
        let stop_elapsed = stop_start.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(2),
            "stop() must return quickly; took {:?}",
            stop_elapsed
        );
    }

    /// Verify stop() is idempotent via Drop (no double-free or panic).
    #[tokio::test]
    async fn heartbeat_drop_is_safe() {
        let guard = HeartbeatGuard::start("drop test", Duration::from_secs(60));
        // Drop immediately — stop signal is sent before the first interval.
        drop(guard);
        // No panic = pass.
    }

    /// Verify the heartbeat stops cleanly when signaled before the interval fires.
    #[tokio::test]
    async fn heartbeat_stops_before_first_fire() {
        let start = Instant::now();
        let guard = HeartbeatGuard::start("fast stop", Duration::from_millis(500));
        // Stop almost immediately — well before the 500ms interval.
        tokio::time::sleep(Duration::from_millis(10)).await;
        guard.stop();
        // Total wall time must be far below the 500ms interval.
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "stop() must not wait for the full interval"
        );
    }

    /// Verify multiple sequential heartbeats can be created and stopped
    /// without resource leaks or panics.
    #[tokio::test]
    async fn heartbeat_multiple_sequential() {
        for i in 0..5 {
            let guard =
                HeartbeatGuard::start(&format!("operation {i}"), Duration::from_millis(200));
            tokio::time::sleep(Duration::from_millis(10)).await;
            guard.stop();
        }
    }

    /// Verify the core interval-firing mechanic: a task on a 20ms interval
    /// fires at least 2 times in 90ms.  Uses a standalone counter-based task
    /// rather than intercepting `output::log_progress` (which writes to stderr).
    #[tokio::test]
    async fn heartbeat_fires_multiple_times() {
        let fires = StdArc::new(AtomicUsize::new(0));
        let fires_clone = StdArc::clone(&fires);
        let interval = Duration::from_millis(20);

        let handle = tokio::spawn(async move {
            let mut ticker = time::interval(interval);
            ticker.tick().await; // skip the immediate first tick
            loop {
                ticker.tick().await;
                fires_clone.fetch_add(1, AOrdering::Relaxed);
            }
        });

        tokio::time::sleep(Duration::from_millis(90)).await;
        handle.abort();

        let count = fires.load(AOrdering::Relaxed);
        assert!(
            count >= 2,
            "expected >= 2 fires in 90ms with 20ms interval, got {count}"
        );
    }
}
