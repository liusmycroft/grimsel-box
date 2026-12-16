//! An owned timer that persists the existing policy engine's history.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{PolicyEngine, PolicyError};

const STOP_WAIT: Duration = Duration::from_secs(1);

/// Completed flush calls, including the final call after an explicit shutdown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryFlushSnapshot {
    /// Completed calls, including failures.
    pub attempts: u64,
    /// Calls that persisted accepted events. A periodic success may retain a clock-delayed outcome.
    pub successes: u64,
    /// Calls that returned an error or panicked.
    pub failures: u64,
    /// The most recent error, retained after a later successful retry.
    pub last_error: Option<String>,
    /// Total elapsed microseconds, including lock waits.
    pub total_micros: u64,
    /// Longest completed call, including lock waits.
    pub max_micros: u64,
}

/// RAII lease ensuring `history_flusher_active` clears once both the handle and worker thread exit.
struct FlusherLease {
    engine: Arc<PolicyEngine>,
}

impl Drop for FlusherLease {
    fn drop(&mut self) {
        self.engine.release_history_flusher();
    }
}

/// Owns one flush worker and keeps the policy engine alive until shutdown completes.
#[must_use = "keep the guard alive while events can arrive"]
pub struct HistoryFlusher {
    worker: Worker,
    lease: Option<Arc<FlusherLease>>,
    closed: bool,
}

impl HistoryFlusher {
    pub(crate) fn start(
        engine: Arc<PolicyEngine>,
        interval: Duration,
    ) -> Result<Self, PolicyError> {
        let lease = Arc::new(FlusherLease { engine });
        let weak = Arc::downgrade(&lease.engine);
        let flush: Arc<Flush> = Arc::new(move |final_flush| {
            let engine = weak
                .upgrade()
                .ok_or_else(|| "policy engine was dropped".to_string())?;
            if final_flush {
                engine.flush_history()
            } else {
                engine.flush_history_for_timer()
            }
            .map_err(|error| error.to_string())
        });
        let worker = Worker::start(interval, flush, Some(Arc::clone(&lease)))
            .map_err(PolicyError::Evaluation)?;
        Ok(Self {
            worker,
            lease: Some(lease),
            closed: false,
        })
    }

    /// Read completed-call counters without taking the policy engine lock.
    pub fn snapshot(&self) -> HistoryFlushSnapshot {
        snapshot(&self.worker.stats)
    }

    /// Stop and join the worker, then flush once; callers must stop event producers first.
    pub fn shutdown(mut self) -> Result<HistoryFlushSnapshot, PolicyError> {
        self.finish(true)
    }

    /// Stop and join the worker without a final flush when event producers cannot be stopped.
    pub fn stop(mut self) -> Result<HistoryFlushSnapshot, PolicyError> {
        self.finish(false)
    }

    fn finish(&mut self, final_flush: bool) -> Result<HistoryFlushSnapshot, PolicyError> {
        if self.closed {
            return Ok(self.snapshot());
        }
        let _joined = self.worker.finish(final_flush);
        self.closed = true;
        // Release this handle's lease clone. If the worker joined, this drops the final clone and
        // immediately clears `history_flusher_active`. If `stop()` timed out while the worker was
        // still executing, the worker's clone retains ownership until the thread exits and drops it.
        self.lease.take();
        let state = self.snapshot();
        match &state.last_error {
            Some(error) => Err(PolicyError::Evaluation(format!(
                "history flush failed {} time(s): {error}",
                state.failures
            ))),
            None => Ok(state),
        }
    }
}

impl Drop for HistoryFlusher {
    fn drop(&mut self) {
        if let Err(error) = self.finish(!thread::panicking()) {
            diagnostics::diag!(P0302, "history flush shutdown failed: {error}");
        }
    }
}

type Flush = dyn Fn(bool) -> Result<(), String> + Send + Sync + 'static;

struct Worker {
    stop: Option<mpsc::Sender<()>>,
    join: Option<JoinHandle<()>>,
    flush: Arc<Flush>,
    stats: Arc<Mutex<HistoryFlushSnapshot>>,
}

impl Worker {
    fn start(
        interval: Duration,
        flush: Arc<Flush>,
        lease: Option<Arc<FlusherLease>>,
    ) -> Result<Self, String> {
        if interval.is_zero() {
            return Err("history flush interval must be positive".to_string());
        }
        let (stop, receive) = mpsc::channel();
        let stats = Arc::new(Mutex::new(HistoryFlushSnapshot::default()));
        let worker_flush = Arc::clone(&flush);
        let worker_stats = Arc::clone(&stats);
        let join = thread::Builder::new()
            .name("box-history-flush".to_string())
            .spawn(move || {
                let _lease = lease;
                while let Err(mpsc::RecvTimeoutError::Timeout) = receive.recv_timeout(interval) {
                    if !perform(&worker_flush, &worker_stats, false) {
                        break;
                    }
                }
            })
            .map_err(|error| format!("start history flush worker: {error}"))?;
        Ok(Self {
            stop: Some(stop),
            join: Some(join),
            flush,
            stats,
        })
    }

    fn finish(&mut self, final_flush: bool) -> bool {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(join) = self.join.take() else {
            return true;
        };
        if !final_flush {
            let deadline = Instant::now() + STOP_WAIT;
            while !join.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if !join.is_finished() {
                record(
                    &self.stats,
                    STOP_WAIT,
                    Err("history flush worker did not stop within the shutdown bound".to_string()),
                );
                return false;
            }
        }
        if join.join().is_err() {
            record(
                &self.stats,
                Duration::ZERO,
                Err("history flush worker panicked outside its callback".to_string()),
            );
        }
        if final_flush {
            perform(&self.flush, &self.stats, true);
        }
        true
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.finish(false);
    }
}

fn snapshot(stats: &Mutex<HistoryFlushSnapshot>) -> HistoryFlushSnapshot {
    match stats.lock() {
        Ok(stats) => stats.clone(),
        Err(_) => HistoryFlushSnapshot {
            failures: 1,
            last_error: Some("history flush counters lock poisoned".to_string()),
            ..HistoryFlushSnapshot::default()
        },
    }
}

fn perform(flush: &Arc<Flush>, stats: &Mutex<HistoryFlushSnapshot>, final_flush: bool) -> bool {
    let started = Instant::now();
    let outcome = catch_unwind(AssertUnwindSafe(|| flush(final_flush)));
    let panicked = outcome.is_err();
    let outcome = outcome.unwrap_or_else(|_| Err("history flush callback panicked".to_string()));
    record(stats, started.elapsed(), outcome);
    !panicked
}

fn record(stats: &Mutex<HistoryFlushSnapshot>, elapsed: Duration, outcome: Result<(), String>) {
    let Ok(mut stats) = stats.lock() else {
        diagnostics::diag!(P0302, "history flush counters lock poisoned");
        return;
    };
    stats.attempts = stats.attempts.saturating_add(1);
    let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    stats.total_micros = stats.total_micros.saturating_add(micros);
    stats.max_micros = stats.max_micros.max(micros);
    match outcome {
        Ok(()) => stats.successes = stats.successes.saturating_add(1),
        Err(error) => {
            stats.failures = stats.failures.saturating_add(1);
            diagnostics::diag!(P0302, "periodic history flush failed: {error}");
            stats.last_error = Some(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn a_timer_calls_flush_without_event_submissions() {
        let (sent, received) = mpsc::channel();
        let flush: Arc<Flush> = Arc::new(move |_| {
            sent.send(()).expect("receiver remains alive");
            Ok(())
        });
        let mut worker = Worker::start(Duration::from_millis(10), flush, None).expect("starts");
        received
            .recv_timeout(Duration::from_secs(2))
            .expect("timer runs while idle");
        worker.finish(true);
        let state = snapshot(&worker.stats);
        assert!(state.successes >= 2, "timer and final flush both completed");
        assert_eq!(state.failures, 0);
        assert!(worker.join.is_none());
    }

    #[test]
    fn shutdown_wakes_a_long_sleep_and_flushes_once() {
        let calls = Arc::new(AtomicU64::new(0));
        let worker_calls = Arc::clone(&calls);
        let mut worker = Worker::start(
            Duration::from_secs(3600),
            Arc::new(move |_| {
                worker_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            None,
        )
        .expect("starts");
        let started = Instant::now();
        worker.finish(true);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown does not wait for the timer interval"
        );
        worker.finish(true);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "shutdown is idempotent");
    }

    #[test]
    fn a_failed_flush_is_reported_and_retried() {
        let calls = Arc::new(AtomicU64::new(0));
        let worker_calls = Arc::clone(&calls);
        let (sent, received) = mpsc::channel();
        let mut worker = Worker::start(
            Duration::from_millis(10),
            Arc::new(move |_| {
                let call = worker_calls.fetch_add(1, Ordering::SeqCst);
                sent.send(call).expect("receiver remains alive");
                if call == 0 {
                    Err("injected storage error".to_string())
                } else {
                    Ok(())
                }
            }),
            None,
        )
        .expect("starts");
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("first attempt"),
            0
        );
        assert_eq!(
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("retry"),
            1
        );
        worker.finish(true);
        let state = snapshot(&worker.stats);
        assert_eq!(state.failures, 1);
        assert!(state.successes >= 2);
        assert_eq!(state.last_error.as_deref(), Some("injected storage error"));
    }

    #[test]
    fn a_panicking_flush_stops_the_timer_and_remains_observable() {
        let (sent, received) = mpsc::channel();
        let mut worker = Worker::start(
            Duration::from_millis(10),
            Arc::new(move |_| {
                sent.send(()).expect("receiver remains alive");
                panic!("injected flush panic");
            }),
            None,
        )
        .expect("starts");
        received
            .recv_timeout(Duration::from_secs(2))
            .expect("callback starts");
        worker.finish(false);
        let state = snapshot(&worker.stats);
        assert_eq!(state.attempts, 1);
        assert_eq!(state.failures, 1);
        assert_eq!(
            state.last_error.as_deref(),
            Some("history flush callback panicked")
        );
    }

    #[test]
    fn shutdown_returns_a_final_flush_error_and_releases_worker_ownership() {
        let directory = tempfile::tempdir().expect("temporary history directory");
        let engine = Arc::new(
            PolicyEngine::open(Vec::new(), &directory.path().join("history.redb"))
                .expect("history opens"),
        );
        let mut flusher = engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("worker starts");
        flusher.worker.flush = Arc::new(|_| Err("injected final flush error".to_string()));
        let error = flusher
            .shutdown()
            .expect_err("final error reaches the caller");
        assert!(error.to_string().contains("injected final flush error"));
        engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("failed shutdown released ownership")
            .shutdown()
            .expect("replacement worker shuts down");
    }

    #[test]
    fn stopping_without_a_final_flush_releases_the_worker_without_flushing() {
        let directory = tempfile::tempdir().expect("temporary history directory");
        let engine = Arc::new(
            PolicyEngine::open(Vec::new(), &directory.path().join("history.redb"))
                .expect("history opens"),
        );
        let calls = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&calls);
        let mut flusher = engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("worker starts");
        flusher.worker.flush = Arc::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let stopped = flusher.stop().expect("worker stops without a final flush");
        assert_eq!(stopped.attempts, 0);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "neither stop nor Drop may flush"
        );
        engine
            .start_history_flusher(Duration::from_secs(3600))
            .expect("stop released worker ownership")
            .stop()
            .expect("replacement stops");
    }

    #[test]
    fn a_zero_timer_interval_is_rejected() {
        assert!(Worker::start(Duration::ZERO, Arc::new(|_| Ok(())), None).is_err());
    }

    #[test]
    fn stop_does_not_deadlock_when_flush_callback_stalls() {
        let (started, began) = mpsc::channel();
        let (release, unblock) = mpsc::channel();
        let unblock = Mutex::new(unblock);
        let mut worker = Worker::start(
            Duration::from_millis(10),
            Arc::new(move |_| {
                let _ = started.send(());
                let _ = unblock
                    .lock()
                    .expect("release lock")
                    .recv_timeout(Duration::from_secs(10));
                Ok(())
            }),
            None,
        )
        .expect("starts");
        began
            .recv_timeout(Duration::from_secs(2))
            .expect("flush callback entered");
        let begin = Instant::now();
        assert!(!worker.finish(false), "stalled worker must not join");
        assert!(
            begin.elapsed() < Duration::from_secs(4),
            "stop must return within the shutdown bound"
        );
        let state = snapshot(&worker.stats);
        assert_eq!(state.failures, 1);
        assert!(
            state
                .last_error
                .as_deref()
                .is_some_and(|message| message.contains("did not stop within the shutdown bound")),
            "{state:?}"
        );
        let _ = release.send(());
    }

    #[test]
    fn stop_timeout_releases_flusher_ownership_once_stalled_worker_exits() {
        use crate::{GovernedBox, Policy, Principal, Request};
        use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};
        use std::path::PathBuf;

        struct ReleaseFaultOnDrop(Arc<FaultInjector>);
        impl Drop for ReleaseFaultOnDrop {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        let directory = tempfile::tempdir().expect("temporary history directory");
        let faults = Arc::new(FaultInjector::new());
        let _release = ReleaseFaultOnDrop(Arc::clone(&faults));
        let engine = Arc::new(
            PolicyEngine::open_with_faults(
                vec![Policy {
                    origin: PathBuf::from("allow.dw"),
                    text: "permit(principal, action, resource);".to_string(),
                }],
                &directory.path().join("history.redb"),
                Arc::clone(&faults),
            )
            .expect("faulted engine opens"),
        );

        // Hold the PolicyEngine's durable authority lock by pausing a real decide() at commit.
        faults.arm(FaultPoint::AppendBeforeCommit);
        let holder_engine = Arc::clone(&engine);
        let holder = thread::spawn(move || {
            let (decision, _) = holder_engine.decide(
                &GovernedBox::assigned("flusher-lease-test"),
                &Principal::agent(),
                &Request::Connect {
                    host: "example.com",
                    ip: None,
                    port: 443,
                },
            );
            assert!(decision.is_allow());
        });
        assert!(
            faults.wait_until_reached(Duration::from_secs(5)),
            "holder thread must acquire the authority lock and pause at commit"
        );

        // Start the history flusher; its 10ms tick will enter flush_history_for_timer() and block
        // on the held authority lock.
        let flusher = engine
            .start_history_flusher(Duration::from_millis(10))
            .expect("initial flusher starts");
        thread::sleep(Duration::from_millis(60));

        let error = flusher
            .stop()
            .expect_err("stop must time out after 1s while flush waits on the held engine lock");
        assert!(
            error
                .to_string()
                .contains("did not stop within the shutdown bound"),
            "{error}"
        );

        // While the stalled background worker is still blocked on the engine, ownership stays held.
        let busy = engine
            .start_history_flusher(Duration::from_secs(60))
            .err()
            .expect("stalled worker must still hold ownership");
        assert!(
            busy.to_string()
                .contains("a history flush worker already owns this engine"),
            "{busy}"
        );

        // Unlock the engine; the holder finishes and the old flusher exits, dropping FlusherLease.
        faults.release();
        holder.join().expect("holder thread exits cleanly");

        let deadline = Instant::now() + Duration::from_secs(3);
        let replacement = loop {
            match engine.start_history_flusher(Duration::from_secs(60)) {
                Ok(worker) => break worker,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(error) => {
                    panic!("ownership was not released after stalled worker exited: {error}")
                }
            }
        };
        replacement
            .shutdown()
            .expect("replacement flusher shuts down cleanly");
    }
}
