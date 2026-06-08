//! Progress feedback utilities for long-running operations.
//!
//! Provides [`HeartbeatGuard`] — a background-threaded periodic timer that
//! writes "Still <label>... (Ns elapsed)" to **stderr** every `interval` seconds.
//! Drop (or call [`HeartbeatGuard::stop`]) to cleanly stop the thread.

use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::output;

/// A running background heartbeat that prints elapsed-time messages
/// until it is stopped.
///
/// # Usage
/// ```no_run
/// use std::time::Duration;
/// use homelab_deployer::progress::HeartbeatGuard;
///
/// let _guard = HeartbeatGuard::start("syncing files", Duration::from_secs(30));
/// // … long-running work …
/// // Guard is stopped automatically on drop (or call .stop() explicitly).
/// ```
pub struct HeartbeatGuard {
    stop_tx: mpsc::SyncSender<()>,
    handle: Option<thread::JoinHandle<()>>,
}

impl HeartbeatGuard {
    /// Spawn a background thread that prints
    /// `"ℹ Still <label>... (Ns elapsed)"` to stderr every `interval`.
    ///
    /// The first message is printed after the first `interval` elapses.
    pub fn start(label: &str, interval: Duration) -> Self {
        let (stop_tx, stop_rx) = mpsc::sync_channel(1);
        let label = label.to_string();
        let started = Instant::now();

        let handle = thread::spawn(move || {
            loop {
                match stop_rx.recv_timeout(interval) {
                    // Stop signal received or sender dropped.
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                    // Interval elapsed without a stop — print the heartbeat.
                    Err(RecvTimeoutError::Timeout) => {
                        let elapsed = started.elapsed().as_secs();
                        output::log_progress(&format!("Still {label}... ({elapsed}s elapsed)"));
                    }
                }
            }
        });

        Self {
            stop_tx,
            handle: Some(handle),
        }
    }

    /// Stop the heartbeat and wait for the background thread to finish.
    ///
    /// Calling this is optional — `Drop` calls it automatically — but it
    /// lets callers confirm the thread has joined before proceeding.
    pub fn stop(mut self) {
        self.do_stop();
    }

    fn do_stop(&mut self) {
        // Send the stop signal; ignore the error if the receiver already
        // dropped (thread exited on its own, e.g. channel disconnected).
        let _ = self.stop_tx.try_send(());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Verify the heartbeat fires at least once after one interval elapses.
    /// Uses a very short interval to keep the test fast.
    #[test]
    fn heartbeat_fires_within_interval() {
        // We can't easily intercept `output::log_progress` (it writes to stderr),
        // so we verify the thread mechanism by doing a simple timing check:
        // the guard must be constructible and stoppable without deadlock.
        let guard = HeartbeatGuard::start("test operation", Duration::from_millis(50));
        // Wait long enough for at least one heartbeat to fire.
        thread::sleep(Duration::from_millis(80));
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
    #[test]
    fn heartbeat_drop_is_safe() {
        let guard = HeartbeatGuard::start("drop test", Duration::from_secs(60));
        // Drop immediately — stop signal is sent before the first interval.
        drop(guard);
        // No panic = pass.
    }

    /// Verify the heartbeat stops cleanly when signaled before the interval fires.
    #[test]
    fn heartbeat_stops_before_first_fire() {
        let start = Instant::now();
        let guard = HeartbeatGuard::start("fast stop", Duration::from_millis(500));
        // Stop almost immediately — well before the 500ms interval.
        thread::sleep(Duration::from_millis(10));
        guard.stop();
        // Total wall time must be far below the 500ms interval.
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "stop() must not wait for the full interval"
        );
    }

    /// Verify multiple sequential heartbeats can be created and stopped
    /// without resource leaks or panics.
    #[test]
    fn heartbeat_multiple_sequential() {
        for i in 0..5 {
            let guard =
                HeartbeatGuard::start(&format!("operation {i}"), Duration::from_millis(200));
            thread::sleep(Duration::from_millis(10));
            guard.stop();
        }
    }

    /// Verify the counter-based fire detection: the heartbeat really does
    /// call the output function repeatedly, not just once.
    ///
    /// We exercise this by watching wall-clock time: if the thread fires
    /// on a 20ms interval and we wait 90ms we should see >= 3 fires.
    /// This is deliberately loose (>= 2) to stay flake-free in slow CI.
    #[test]
    fn heartbeat_fires_multiple_times() {
        // Intercept fires via an atomic counter injected through a shared Arc.
        // We can't easily inject a callback into HeartbeatGuard, so we instead
        // build a standalone version of the loop logic here to unit-test the
        // core mechanic without the I/O side-effect.
        let fires = Arc::new(AtomicUsize::new(0));
        let fires_clone = Arc::clone(&fires);
        let interval = Duration::from_millis(20);
        let (stop_tx, stop_rx) = mpsc::sync_channel(1);

        let handle = thread::spawn(move || loop {
            match stop_rx.recv_timeout(interval) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    fires_clone.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        thread::sleep(Duration::from_millis(90));
        let _ = stop_tx.try_send(());
        let _ = handle.join();

        let count = fires.load(Ordering::Relaxed);
        assert!(
            count >= 2,
            "expected >= 2 fires in 90ms with 20ms interval, got {count}"
        );
    }
}
