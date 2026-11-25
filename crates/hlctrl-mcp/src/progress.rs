//! MCP progress for long tool calls: a compose `up` or `pull` can run for
//! minutes with nothing to say, and a client that sees no traffic for its idle
//! timeout gives up on the call although the operation carries on.
//!
//! When the client sent a progress token (`_meta.progressToken`),
//! [`HomelabServer::call_tool`](crate::HomelabServer) runs the whole tool call
//! under [`heartbeat_scope`], for the operator route and the grant route alike.
//! It puts a [`Sink`] for the token in scope ([`scope`]) and starts a ticker
//! that sends `<tool>: still running (<N>s)` whenever nothing was sent for
//! [`Timing::heartbeat`], so every tool (a held call run by `homelab_approve`,
//! `homelab_docker_exec`, `homelab_job_*`, `homelab_helper_update`, ...) keeps
//! the client's idle timer reset. Every send through that sink, the ticker's
//! and a tool's, takes its `progress` from one counter ([`Heartbeat`]), so the
//! values strictly increase whoever sends. The ticker stops when the handler
//! returns or the call is dropped (cancelled); without a token there is no
//! ticker and nothing is sent.
//!
//! A tool that runs a long operation can also take the sink with [`current`]
//! and feed its `RunEvent`s to [`forward`], which sends:
//!
//! - one notification when the run starts;
//! - one per compose progress record, at most every
//!   [`Timing::min_interval`];
//! - a heartbeat when nothing was sent for [`Timing::heartbeat`], so a silent
//!   pull still keeps the call alive.
//!
//! The forwarder never holds up the run it reports on: the run's events are
//! read as fast as they come, whatever the client does, and notifications go
//! through a one-slot queue to a separate sender, each send bounded by
//! [`Timing::send_timeout`]. A notification that finds the queue full is not
//! waited for: it stays pending and is offered again [`Timing::min_interval`]
//! after the refusal, a progress record as the latest state then (a slow
//! client sees fewer, never a stale last one), the `started` message or a
//! heartbeat as itself; the progress values it does see still increase. When
//! the run ends, what is still pending gets one last offer, never waited for.
//! [`finish`] stops a forwarder within a bounded time.
//!
//! A message carries only closed values: the op key, a [`Phase`], a percent,
//! a count of progress records and the seconds elapsed. Compose's own words
//! (output lines, progress text, image names) are never sent (MC-10).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hlctrl_compose::event::RunEvent;
use rmcp::model::{ProgressNotificationParam, ProgressToken};
use rmcp::service::{Peer, RequestContext, RoleServer};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// Where progress for the call being served goes.
pub trait Sink: Send + Sync {
    /// Send one notification. `progress` increases with every call (the sink
    /// [`heartbeat_scope`] installs ignores it and counts itself).
    fn send(&self, progress: f64, message: String)
    -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// The client that sent the progress token.
struct PeerSink {
    peer: Peer<RoleServer>,
    token: ProgressToken,
    tool: String,
    begun: Instant,
}

impl Sink for PeerSink {
    fn send(
        &self,
        progress: f64,
        message: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut p = ProgressNotificationParam::new(self.token.clone(), progress);
            p.message = Some(message);
            // A client that went away cannot be told; the operation goes on.
            // A failed send means the client's stream is gone mid-call, which
            // is what a "transport dropped" report looks like from here.
            if let Err(e) = self.peer.notify_progress(p).await {
                tracing::info!(
                    tool = %self.tool,
                    elapsed_ms = self.begun.elapsed().as_millis() as u64,
                    error = %e,
                    "progress notification not delivered; the client went away mid-call"
                );
            }
        })
    }
}

/// The sink for a request that carries a progress token; `None` without one.
pub fn from_context(ctx: &RequestContext<RoleServer>, tool: &str) -> Option<Arc<dyn Sink>> {
    let token = ctx.meta.get_progress_token()?;
    Some(Arc::new(PeerSink {
        peer: ctx.peer.clone(),
        token,
        tool: tool.to_owned(),
        begun: Instant::now(),
    }))
}

tokio::task_local! {
    static CURRENT: Arc<dyn Sink>;
}

/// Run `fut` with `sink` as [`current`]'s answer (none: `current` is `None`).
pub async fn scope<F: Future>(sink: Option<Arc<dyn Sink>>, fut: F) -> F::Output {
    match sink {
        Some(s) => CURRENT.scope(s, fut).await,
        None => fut.await,
    }
}

/// The progress sink of the tool call being served, if its client asked for
/// progress.
pub fn current() -> Option<Arc<dyn Sink>> {
    CURRENT.try_with(Arc::clone).ok()
}

/// How often [`forward`] speaks.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// The least time between two progress-record notifications.
    pub min_interval: Duration,
    /// The longest silence: a heartbeat is sent when nothing was for this long.
    pub heartbeat: Duration,
    /// The longest one notification may take to send; a send that takes
    /// longer is abandoned.
    pub send_timeout: Duration,
}

impl Timing {
    pub const DEFAULT: Timing = Timing {
        min_interval: Duration::from_secs(2),
        heartbeat: Duration::from_secs(15),
        send_timeout: Duration::from_secs(5),
    };
}

/// How long [`finish`] waits for a stopped forwarder before aborting it.
pub const FINISH_WAIT: Duration = Duration::from_secs(1);

/// Stop a forwarder started with [`forward`] and wait for it at most
/// [`FINISH_WAIT`]; one still running then is aborted. The run is over, so
/// nothing it would still have said matters.
pub async fn finish(stop: oneshot::Sender<()>, mut task: tokio::task::JoinHandle<()>) {
    let _ = stop.send(());
    if tokio::time::timeout(FINISH_WAIT, &mut task).await.is_err() {
        task.abort();
    }
}

/// The sink a tool call's progress goes through: one counter for every sender
/// (the ticker and a tool's [`forward`]), so `progress` strictly increases
/// whatever the caller passes, and the time of the last send, which decides
/// when the ticker speaks.
struct Heartbeat {
    inner: Arc<dyn Sink>,
    /// The count of notifications handed to `inner`; held across the send so
    /// two senders deliver in the order they were numbered.
    sent: tokio::sync::Mutex<u64>,
    last_sent: std::sync::Mutex<Instant>,
}

impl Heartbeat {
    fn new(inner: Arc<dyn Sink>) -> Self {
        Heartbeat {
            inner,
            sent: tokio::sync::Mutex::new(0),
            last_sent: std::sync::Mutex::new(Instant::now()),
        }
    }

    fn quiet_for(&self) -> Duration {
        self.last_sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }
}

impl Sink for Heartbeat {
    fn send(&self, _: f64, message: String) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut sent = self.sent.lock().await;
            *self.last_sent.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            *sent += 1;
            self.inner.send(*sent as f64, message).await;
        })
    }
}

/// How often the ticker looks at the clock.
const TICK: Duration = Duration::from_secs(1);

/// Stops the ticker when the call ends or is dropped (cancelled).
struct Ticker(Option<(oneshot::Sender<()>, tokio::task::JoinHandle<()>)>);

impl Drop for Ticker {
    fn drop(&mut self) {
        if let Some((_, task)) = self.0.take() {
            task.abort();
        }
    }
}

/// Run a tool call `fut` for `tool` with `sink` (from [`from_context`]) as
/// [`current`]'s answer and, when there is one, a ticker that sends
/// `<tool>: still running (<N>s)` after every [`Timing::heartbeat`] of
/// silence, each send bounded by [`Timing::send_timeout`] and never holding
/// `fut` up. The ticker ends with `fut` (see [`finish`]) or when this future
/// is dropped. No sink: `fut` alone, nothing sent.
pub async fn heartbeat_scope<F: Future>(
    sink: Option<Arc<dyn Sink>>,
    tool: &str,
    timing: Timing,
    fut: F,
) -> F::Output {
    let Some(inner) = sink else {
        return fut.await;
    };
    let beat = Arc::new(Heartbeat::new(inner));
    let (stop_tx, stop_rx) = oneshot::channel();
    let task = tokio::spawn(tick(beat.clone(), tool.to_owned(), timing, stop_rx));
    let mut ticker = Ticker(Some((stop_tx, task)));
    let out = scope(Some(beat), fut).await;
    if let Some((stop, task)) = ticker.0.take() {
        finish(stop, task).await;
    }
    out
}

async fn tick(beat: Arc<Heartbeat>, tool: String, timing: Timing, mut stop: oneshot::Receiver<()>) {
    let begun = Instant::now();
    let tick = TICK.min(timing.heartbeat);
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return,
            _ = tokio::time::sleep(tick) => {}
        }
        if beat.quiet_for() < timing.heartbeat {
            continue;
        }
        let message = format!("{tool}: still running ({}s)", begun.elapsed().as_secs());
        if tokio::time::timeout(timing.send_timeout, beat.send(0.0, message))
            .await
            .is_err()
        {
            tracing::debug!("progress heartbeat timed out");
        }
    }
}

/// What compose is doing, as far as a closed word can say: derived from a
/// progress record, never a copy of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Pulling,
    Downloading,
    Extracting,
    Building,
    Creating,
    Recreating,
    Starting,
    Restarting,
    Stopping,
    Removing,
    Waiting,
    Working,
}

impl Phase {
    /// The phase a progress record's status and text name.
    pub fn of(status: &str, text: &str) -> Phase {
        let s = format!("{status} {text}").to_ascii_lowercase();
        // Most specific first: `recreat` before `creat`, `restart` before `start`.
        const WORDS: &[(&str, Phase)] = &[
            ("download", Phase::Downloading),
            ("extract", Phase::Extracting),
            ("pull", Phase::Pulling),
            ("build", Phase::Building),
            ("recreat", Phase::Recreating),
            ("creat", Phase::Creating),
            ("restart", Phase::Restarting),
            ("start", Phase::Starting),
            ("stop", Phase::Stopping),
            ("remov", Phase::Removing),
            ("wait", Phase::Waiting),
            ("health", Phase::Waiting),
        ];
        WORDS
            .iter()
            .find(|(w, _)| s.contains(w))
            .map_or(Phase::Working, |(_, p)| *p)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Pulling => "pulling",
            Phase::Downloading => "downloading",
            Phase::Extracting => "extracting",
            Phase::Building => "building",
            Phase::Creating => "creating",
            Phase::Recreating => "recreating",
            Phase::Starting => "starting",
            Phase::Restarting => "restarting",
            Phase::Stopping => "stopping",
            Phase::Removing => "removing",
            Phase::Waiting => "waiting",
            Phase::Working => "working",
        }
    }
}

/// Forward a run's events to `sink` as progress until `rx` closes or `stop`
/// fires, whichever is first. Only `Started` and `Progress` events speak;
/// `Output` lines are never forwarded. `rx` is read without ever waiting on
/// the sink (see the module doc), so the run's sender never blocks on a
/// slow client.
pub async fn forward(
    mut rx: mpsc::Receiver<RunEvent>,
    op: &'static str,
    sink: Arc<dyn Sink>,
    timing: Timing,
    mut stop: oneshot::Receiver<()>,
) {
    let (out, mut queued) = mpsc::channel::<(f64, String)>(1);
    // Dropping `out` (this function returning, or being aborted) ends the
    // sender after at most the one queued notification and the one in
    // flight, each bounded by `send_timeout`.
    tokio::spawn(async move {
        while let Some((progress, message)) = queued.recv().await {
            if tokio::time::timeout(timing.send_timeout, sink.send(progress, message))
                .await
                .is_err()
            {
                tracing::debug!("progress notification timed out");
            }
        }
    });
    let begun = Instant::now();
    let mut s = State {
        op,
        begun,
        sent: 0,
        last_sent: begun,
        records: 0,
        phase: None,
        percent: None,
        record_pending: false,
        held: None,
        retry_at: None,
    };
    loop {
        let wake = match s.retry_at {
            Some(at) => at,
            None if s.record_pending => s.last_sent + timing.min_interval,
            None => s.last_sent + timing.heartbeat,
        };
        let attempt = tokio::select! {
            biased;
            _ = &mut stop => break,
            ev = rx.recv() => match ev {
                None => break,
                Some(RunEvent::Started { .. }) => {
                    s.hold(format!("{op}: started"));
                    s.retry_at.is_none()
                }
                Some(RunEvent::Progress { status, text, percent: p, .. }) => {
                    s.records += 1;
                    s.phase = Some(Phase::of(&status, &text));
                    // The latest record's own percent, or none: a percent
                    // never carries over into a record (or phase) without one.
                    s.percent = p;
                    s.record_pending = true;
                    // While a refusal stands, the retry's wake sends it.
                    s.retry_at.is_none()
                        && (s.last_sent.elapsed() >= timing.min_interval || s.sent == 0)
                }
                Some(_) => false,
            },
            _ = tokio::time::sleep_until(wake) => {
                if s.held.is_none() && !s.record_pending {
                    s.hold(format!(
                        "{op}: still running ({}s, {} progress records)",
                        begun.elapsed().as_secs(),
                        s.records
                    ));
                }
                true
            }
        };
        if attempt {
            match s.try_send(&out) {
                Sent::Ok => s.retry_at = None,
                // Full: the sender is still on an earlier one; this one is
                // not waited for but kept, and retried one `min_interval`
                // after the refusal (a later refusal moves it on from that
                // retry, never from each new record).
                Sent::Full => {
                    s.retry_at =
                        Some(s.retry_at.unwrap_or_else(Instant::now) + timing.min_interval);
                }
                Sent::Closed => return,
            }
        }
    }
    // The run is over: what is still pending gets one last offer, never
    // waited for.
    while s.has_pending() {
        if !matches!(s.try_send(&out), Sent::Ok) {
            break;
        }
    }
}

/// [`forward`]'s bookkeeping.
struct State {
    op: &'static str,
    begun: Instant,
    sent: u64,
    last_sent: Instant,
    records: u64,
    phase: Option<Phase>,
    percent: Option<u8>,
    /// A record not yet described in a notification: the latest state is
    /// sent when the interval is up.
    record_pending: bool,
    /// A fixed message (`started`, a heartbeat) not yet sent: it goes out as
    /// it was, ahead of any record.
    held: Option<String>,
    /// Set while a refusal by the full queue stands: when to try again.
    retry_at: Option<Instant>,
}

enum Sent {
    Ok,
    Full,
    Closed,
}

impl State {
    /// Keep `m` to send; one already held (the same `started`, or a
    /// heartbeat that is still the news) is kept instead.
    fn hold(&mut self, m: String) {
        self.held.get_or_insert(m);
    }

    fn has_pending(&self) -> bool {
        self.held.is_some() || self.record_pending
    }

    /// Offer the next pending notification: the held message, else the
    /// latest record's state.
    fn try_send(&mut self, out: &mpsc::Sender<(f64, String)>) -> Sent {
        let m = match &self.held {
            Some(m) => m.clone(),
            None => describe(self.op, self.phase, self.percent, self.records, self.begun),
        };
        match out.try_send(((self.sent + 1) as f64, m)) {
            Ok(()) => {
                self.sent += 1;
                self.last_sent = Instant::now();
                if self.held.take().is_none() {
                    self.record_pending = false;
                }
                Sent::Ok
            }
            Err(mpsc::error::TrySendError::Full(_)) => Sent::Full,
            Err(mpsc::error::TrySendError::Closed(_)) => Sent::Closed,
        }
    }
}

fn describe(
    op: &str,
    phase: Option<Phase>,
    percent: Option<u8>,
    records: u64,
    begun: Instant,
) -> String {
    let phase = phase.unwrap_or(Phase::Working).as_str();
    let pct = percent.map(|p| format!(" {p}%")).unwrap_or_default();
    format!(
        "{op}: {phase}{pct} ({records} progress records, {}s)",
        begun.elapsed().as_secs()
    )
}

/// What a test sink received.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    pub(crate) struct Recorder(pub Mutex<Vec<(f64, String)>>);

    impl Sink for Recorder {
        fn send(
            &self,
            progress: f64,
            message: String,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.0.lock().unwrap().push((progress, message));
            Box::pin(async {})
        }
    }

    impl Recorder {
        pub(crate) fn messages(&self) -> Vec<String> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|(_, m)| m.clone())
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Recorder;
    use super::*;

    fn progress(text: &str, percent: Option<u8>) -> RunEvent {
        RunEvent::Progress {
            key: "k".into(),
            id: "registry.example/secret-image:tag".into(),
            parent_id: None,
            status: "Working".into(),
            text: text.into(),
            current: None,
            total: None,
            percent,
        }
    }

    fn fast() -> Timing {
        Timing {
            min_interval: Duration::from_millis(1000),
            heartbeat: Duration::from_millis(5000),
            send_timeout: Duration::from_millis(500),
        }
    }

    /// A sink whose sends never complete: a client that stopped reading.
    struct Stalled;

    impl Sink for Stalled {
        fn send(&self, _: f64, _: String) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(std::future::pending())
        }
    }

    /// A stalled client never holds up the run: every event is taken off
    /// the channel at once, and `finish` returns within its bound.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_sink_never_blocks_the_run() {
        let (tx, rx) = mpsc::channel(4);
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(forward(
            rx,
            "compose.pull",
            Arc::new(Stalled),
            fast(),
            stop_rx,
        ));
        let sent = async {
            for i in 0..1000u32 {
                tx.send(progress("Downloading", Some((i % 100) as u8)))
                    .await
                    .unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(1), sent)
            .await
            .expect("the run's sends never wait on the sink");
        let begun = Instant::now();
        finish(stop_tx, task).await;
        assert!(begun.elapsed() <= FINISH_WAIT, "{:?}", begun.elapsed());
    }

    #[test]
    fn phases_are_closed_words() {
        assert_eq!(Phase::of("Working", "Pulling fs layer"), Phase::Pulling);
        assert_eq!(Phase::of("Working", "Downloading"), Phase::Downloading);
        assert_eq!(Phase::of("Done", "Recreated"), Phase::Recreating);
        assert_eq!(Phase::of("Working", "Restarting"), Phase::Restarting);
        assert_eq!(Phase::of("Working", "Starting"), Phase::Starting);
        assert_eq!(Phase::of("Working", "anything else"), Phase::Working);
    }

    /// Progress is throttled, never carries compose's words, increases, and
    /// a silent stretch gets a heartbeat; the forwarder stops with the run.
    #[tokio::test(start_paused = true)]
    async fn throttled_progress_and_heartbeats_without_compose_words() {
        let (tx, rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = oneshot::channel();
        let rec = Arc::new(Recorder::default());
        let task = tokio::spawn(forward(rx, "compose.up", rec.clone(), fast(), stop_rx));

        tx.send(RunEvent::Started {
            key: "k".into(),
            node: "n".into(),
            project: "p".into(),
            slot: 0,
        })
        .await
        .unwrap();
        tx.send(RunEvent::Output {
            key: "k".into(),
            line: "hunter2 secret output".into(),
            is_stderr: true,
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // Three records inside one interval: one notification now, the
        // latest state when the interval is up.
        tx.send(progress("Downloading", Some(10))).await.unwrap();
        tx.send(progress("Downloading", Some(20))).await.unwrap();
        tx.send(progress("Extracting", Some(30))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let got = rec.messages();
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(got[0], "compose.up: started");
        assert!(
            got[1].starts_with("compose.up: downloading 10% (1 progress records"),
            "{got:?}"
        );
        assert!(
            got[2].starts_with("compose.up: extracting 30% (3 progress records"),
            "{got:?}"
        );

        // Silence: a heartbeat after `heartbeat`.
        tokio::time::sleep(Duration::from_millis(5100)).await;
        let got = rec.messages();
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(got[3].starts_with("compose.up: still running ("), "{got:?}");

        for m in &got {
            assert!(!m.contains("hunter2") && !m.contains("secret"), "{m}");
        }
        let values: Vec<f64> = rec.0.lock().unwrap().iter().map(|(p, _)| *p).collect();
        assert!(values.windows(2).all(|w| w[0] < w[1]), "{values:?}");

        // A record without a percent shows none, not the last one seen.
        tx.send(progress("Started", None)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let got = rec.messages();
        assert_eq!(got.len(), 5, "{got:?}");
        assert!(
            got[4].starts_with("compose.up: starting (4 progress records"),
            "{got:?}"
        );

        // The run ends: nothing more, even with the sender still alive.
        stop_tx.send(()).unwrap();
        task.await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(rec.messages().len(), 5);
        drop(tx);
    }

    /// A sink whose sends wait until `gate` has a permit, then record.
    struct Gated {
        gate: tokio::sync::Semaphore,
        rec: Recorder,
    }

    impl Sink for Gated {
        fn send(
            &self,
            progress: f64,
            message: String,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                let _permit = self.gate.acquire().await.unwrap();
                self.rec.0.lock().unwrap().push((progress, message));
            })
        }
    }

    /// A notification the full queue refuses is not lost: it stays pending
    /// and the latest state goes out once the queue has room, not only at
    /// the next heartbeat.
    #[tokio::test(start_paused = true)]
    async fn a_notification_refused_by_a_full_queue_is_retried() {
        let (tx, rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = oneshot::channel();
        let sink = Arc::new(Gated {
            gate: tokio::sync::Semaphore::new(0),
            rec: Recorder::default(),
        });
        let timing = Timing {
            min_interval: Duration::from_millis(1000),
            heartbeat: Duration::from_secs(600),
            send_timeout: Duration::from_secs(600),
        };
        let task = tokio::spawn(forward(rx, "compose.up", sink.clone(), timing, stop_rx));
        tx.send(RunEvent::Started {
            key: "k".into(),
            node: "n".into(),
            project: "p".into(),
            slot: 0,
        })
        .await
        .unwrap();
        // `started` is in flight (the sink is stalled), this one queued ...
        tokio::time::sleep(Duration::from_millis(1100)).await;
        tx.send(progress("Downloading", Some(10))).await.unwrap();
        // ... and this one finds the queue full.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        tx.send(progress("Extracting", Some(30))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        sink.gate.add_permits(1);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let got = sink.rec.messages();
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(
            got[2].starts_with("compose.up: extracting 30% (2 progress records"),
            "{got:?}"
        );
        let values: Vec<f64> = sink.rec.0.lock().unwrap().iter().map(|(p, _)| *p).collect();
        assert_eq!(values, vec![1.0, 2.0, 3.0]);
        stop_tx.send(()).unwrap();
        task.await.unwrap();
    }

    fn gated() -> Arc<Gated> {
        Arc::new(Gated {
            gate: tokio::sync::Semaphore::new(0),
            rec: Recorder::default(),
        })
    }

    /// A refused heartbeat is retried as itself, not as the latest record's
    /// state, one `min_interval` after the refusal however many records
    /// arrive meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_refused_heartbeat_is_retried_as_itself_on_time() {
        let (tx, rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = oneshot::channel();
        let sink = gated();
        let timing = Timing {
            min_interval: Duration::from_millis(1000),
            heartbeat: Duration::from_millis(5000),
            send_timeout: Duration::from_secs(600),
        };
        let task = tokio::spawn(forward(rx, "compose.up", sink.clone(), timing, stop_rx));
        // 5s: in flight (stalled); 10s: queued; 15s: refused, retried at 16s
        // (refused again) and 17s.
        tokio::time::sleep(Duration::from_millis(15_500)).await;
        tx.send(progress("Downloading", Some(10))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        tx.send(progress("Downloading", Some(20))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        tx.send(progress("Extracting", Some(30))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.gate.add_permits(10);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(sink.rec.messages().len(), 2, "the retry is not due yet");
        // 16.7s: the queue is empty again; the retry is due at 17s, not one
        // `min_interval` after the last record (17.6s).
        tokio::time::sleep(Duration::from_millis(350)).await;
        let got = sink.rec.messages();
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(
            got[2],
            "compose.up: still running (15s, 0 progress records)"
        );
        // The records' state follows one `min_interval` later.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let got = sink.rec.messages();
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(
            got[3].starts_with("compose.up: extracting 30% (3 progress records"),
            "{got:?}"
        );
        stop_tx.send(()).unwrap();
        task.await.unwrap();
    }

    /// A notification still refused when the run ends gets one last offer.
    #[tokio::test(start_paused = true)]
    async fn a_refused_notification_is_offered_once_more_at_the_end() {
        let (tx, rx) = mpsc::channel(16);
        let (stop_tx, stop_rx) = oneshot::channel();
        let sink = gated();
        let timing = Timing {
            min_interval: Duration::from_millis(1000),
            heartbeat: Duration::from_secs(600),
            send_timeout: Duration::from_secs(600),
        };
        let task = tokio::spawn(forward(rx, "compose.up", sink.clone(), timing, stop_rx));
        tx.send(RunEvent::Started {
            key: "k".into(),
            node: "n".into(),
            project: "p".into(),
            slot: 0,
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        tx.send(progress("Downloading", Some(10))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        // Refused: the retry would be at 3.2s.
        tx.send(progress("Extracting", Some(30))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.gate.add_permits(3);
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop_tx.send(()).unwrap();
        task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got = sink.rec.messages();
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(
            got[2].starts_with("compose.up: extracting 30% (2 progress records"),
            "{got:?}"
        );
    }

    /// A closed channel also ends the forwarder.
    #[tokio::test(start_paused = true)]
    async fn a_closed_channel_ends_the_forwarder() {
        let (tx, rx) = mpsc::channel(1);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let rec = Arc::new(Recorder::default());
        drop(tx);
        forward(rx, "compose.pull", rec.clone(), fast(), stop_rx).await;
        assert!(rec.messages().is_empty());
    }

    fn beat_timing() -> Timing {
        Timing {
            min_interval: Duration::from_secs(2),
            heartbeat: Duration::from_secs(15),
            send_timeout: Duration::from_secs(5),
        }
    }

    fn values(rec: &Recorder) -> Vec<f64> {
        rec.0.lock().unwrap().iter().map(|(p, _)| *p).collect()
    }

    /// A call that outlasts the heartbeat gets closed-form messages with
    /// increasing progress.
    #[tokio::test(start_paused = true)]
    async fn a_long_call_gets_heartbeats() {
        let rec = Arc::new(Recorder::default());
        let out = heartbeat_scope(
            Some(rec.clone()),
            "homelab_docker_exec",
            beat_timing(),
            async {
                tokio::time::sleep(Duration::from_secs(40)).await;
                7
            },
        )
        .await;
        assert_eq!(out, 7);
        let got = rec.messages();
        assert!(got.len() >= 2, "{got:?}");
        for (i, m) in got.iter().enumerate() {
            let secs = m
                .strip_prefix("homelab_docker_exec: still running (")
                .and_then(|r| r.strip_suffix("s)"))
                .unwrap_or_else(|| panic!("not the closed form: {m}"));
            assert!(secs.parse::<u64>().is_ok(), "{m}");
            assert_eq!(values(&rec)[i], (i + 1) as f64);
        }
    }

    /// Nothing is sent once the handler is done, and the ticker is gone.
    #[tokio::test(start_paused = true)]
    async fn the_ticker_stops_with_the_handler() {
        let rec = Arc::new(Recorder::default());
        heartbeat_scope(Some(rec.clone()), "t", beat_timing(), async {
            tokio::time::sleep(Duration::from_secs(20)).await;
        })
        .await;
        let n = rec.messages().len();
        assert_eq!(n, 1);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(rec.messages().len(), n);
        // The only holders left are the test's: the ticker dropped its sink.
        assert_eq!(Arc::strong_count(&rec), 1);
    }

    /// A dropped (cancelled) call stops its ticker too.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_call_stops_the_ticker() {
        let rec = Arc::new(Recorder::default());
        let call = heartbeat_scope(
            Some(rec.clone()),
            "t",
            beat_timing(),
            std::future::pending::<()>(),
        );
        let _ = tokio::time::timeout(Duration::from_secs(20), call).await;
        let n = rec.messages().len();
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(rec.messages().len(), n);
        assert_eq!(Arc::strong_count(&rec), 1);
    }

    /// No token, no sink: no ticker and nothing sent.
    #[tokio::test(start_paused = true)]
    async fn without_a_sink_nothing_is_sent() {
        let out = heartbeat_scope(None, "t", beat_timing(), async {
            assert!(current().is_none());
            tokio::time::sleep(Duration::from_secs(60)).await;
            1
        })
        .await;
        assert_eq!(out, 1);
    }

    /// A tool's `forward` and the ticker share one counter: progress strictly
    /// increases, whatever value either passes.
    #[tokio::test(start_paused = true)]
    async fn forward_and_the_ticker_share_one_counter() {
        let rec = Arc::new(Recorder::default());
        heartbeat_scope(Some(rec.clone()), "compose_run", beat_timing(), async {
            let sink = current().expect("the call's sink");
            let (tx, rx) = mpsc::channel(8);
            let (stop_tx, stop_rx) = oneshot::channel();
            let task = tokio::spawn(forward(
                rx,
                "compose.up",
                sink.clone(),
                beat_timing(),
                stop_rx,
            ));
            tx.send(RunEvent::Started {
                key: "k".into(),
                node: "n".into(),
                project: "p".into(),
                slot: 0,
            })
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(50)).await;
            sink.send(1.0, "late".into()).await;
            finish(stop_tx, task).await;
        })
        .await;
        let v = values(&rec);
        assert!(v.len() >= 4, "{:?}", rec.messages());
        assert!(v.windows(2).all(|w| w[0] < w[1]), "{v:?}");
        let got = rec.messages();
        assert!(got.iter().any(|m| m == "compose.up: started"), "{got:?}");
        assert!(
            got.iter()
                .any(|m| m.starts_with("compose_run: still running (")),
            "{got:?}"
        );
    }

    #[tokio::test]
    async fn scope_sets_and_clears_the_current_sink() {
        assert!(current().is_none());
        let rec: Arc<dyn Sink> = Arc::new(Recorder::default());
        assert!(scope(Some(rec), async { current().is_some() }).await);
        assert!(!scope(None, async { current().is_some() }).await);
    }
}
