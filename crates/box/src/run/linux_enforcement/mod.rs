//! Linux filesystem monitoring for selected workloads.
mod broker;
mod fault;
mod guard;
pub(crate) use guard::Guard as EntryGuard;
mod notify;
mod probe;

static PATH_HANDLES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::error::{BoxError, SuperviseError};
use crate::run::telemetry::DecisionRecorder;
use policy::{GovernedBox, PathResolver, PolicyEngine};

const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const STOP_WAIT: Duration = REQUEST_DEADLINE.saturating_add(Duration::from_secs(1));
const FATAL_STOP_WAIT: Duration = Duration::from_secs(1);
const WATCH_INTERVAL: Duration = Duration::from_millis(25);

fn failure(reason: impl ToString) -> BoxError {
    SuperviseError::Native {
        reason: reason.to_string(),
    }
    .into()
}

/// A failure of native enforcement after the workload started.
fn run_failure(reason: impl ToString) -> BoxError {
    SuperviseError::NativeDuringRun {
        reason: reason.to_string(),
    }
    .into()
}
struct Worker {
    task: JoinHandle<()>,
    busy: Arc<Mutex<Option<Instant>>>,
}
struct State {
    guard: Arc<guard::Guard>,
    engine: Arc<PolicyEngine>,
    recorder: Arc<DecisionRecorder>,
    resolver: PathResolver,
    governed: GovernedBox,
    stopped: AtomicBool,
    fatal_reason: OnceLock<String>,
    workers: Mutex<Vec<Worker>>,
    fatal: tokio::sync::mpsc::UnboundedSender<BoxError>,
}
impl State {
    fn fail(&self, reason: impl ToString) {
        // Workload exit can win the supervisor's select before it reads this channel.
        // Keep the first error until stop has joined the worker that reported it.
        let reason = self.fatal_reason.get_or_init(|| reason.to_string());
        self.stopped.store(true, Ordering::Release);
        let _ = self.fatal.send(run_failure(reason));
    }
}
#[derive(Clone)]
pub(crate) struct Registration(Arc<State>);
pub(crate) struct FileMonitor {
    registration: Registration,
    watchdog: Option<JoinHandle<()>>,
}
struct ActiveRequest(Arc<Mutex<Option<Instant>>>);
impl ActiveRequest {
    fn begin(busy: Arc<Mutex<Option<Instant>>>) -> io::Result<Self> {
        *busy
            .lock()
            .map_err(|error| io::Error::other(error.to_string()))? = Some(Instant::now());
        Ok(Self(busy))
    }
}
impl Drop for ActiveRequest {
    fn drop(&mut self) {
        if let Ok(mut busy) = self.0.lock() {
            *busy = None;
        }
    }
}
impl FileMonitor {
    pub(crate) fn start(
        engine: Arc<PolicyEngine>,
        recorder: Arc<DecisionRecorder>,
        name: &str,
        home: &Path,
        fatal: tokio::sync::mpsc::UnboundedSender<BoxError>,
        guard: Option<Arc<EntryGuard>>,
    ) -> Result<Self, BoxError> {
        let guard = guard.ok_or_else(|| {
            failure("native entry guard was not loaded; start Box with CAP_BPF and CAP_PERFMON")
        })?;
        let state = Arc::new(State {
            guard,
            engine,
            recorder,
            resolver: PathResolver::over([PathBuf::from("/")])
                .map_err(failure)?
                .reporting_under(home),
            governed: GovernedBox::assigned(name),
            stopped: AtomicBool::new(false),
            fatal_reason: OnceLock::new(),
            workers: Mutex::new(Vec::new()),
            fatal,
        });
        let weak = Arc::downgrade(&state);
        let watchdog = std::thread::Builder::new()
            .name("linux-native-deadline".into())
            .spawn(move || {
                while let Some(state) = weak.upgrade() {
                    if state.stopped.load(Ordering::Acquire) {
                        break;
                    }
                    let expired = state
                        .workers
                        .lock()
                        .map(|workers| {
                            workers.iter().any(|worker| {
                                worker
                                    .busy
                                    .lock()
                                    .map(|busy| {
                                        busy.is_some_and(|started| {
                                            started.elapsed() >= REQUEST_DEADLINE
                                        })
                                    })
                                    .unwrap_or(true)
                            })
                        })
                        .unwrap_or(true);
                    if expired {
                        state.fail("native request deadline exceeded");
                        break;
                    }
                    drop(state);
                    std::thread::sleep(WATCH_INTERVAL);
                }
            })
            .map_err(failure)?;
        Ok(Self {
            registration: Registration(state),
            watchdog: Some(watchdog),
        })
    }
    pub(crate) fn registration(&self) -> Registration {
        self.registration.clone()
    }
    pub(crate) fn stop(&mut self) -> Result<(), BoxError> {
        self.registration.0.stopped.store(true, Ordering::Release);
        let workers =
            std::mem::take(&mut *self.registration.0.workers.lock().map_err(run_failure)?);
        let wait = if self.registration.0.fatal_reason.get().is_some() {
            FATAL_STOP_WAIT
        } else {
            STOP_WAIT
        };
        let deadline = Instant::now() + wait;
        let mut incomplete = false;
        for worker in workers {
            while !worker.task.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if worker.task.is_finished() {
                if worker.task.join().is_err() {
                    incomplete = true;
                }
            } else {
                incomplete = true;
            }
        }
        if let Some(watchdog) = self.watchdog.take()
            && watchdog.join().is_err()
        {
            incomplete = true;
        }
        if let Some(reason) = self.registration.0.fatal_reason.get() {
            return Err(run_failure(reason));
        }
        if incomplete {
            return Err(run_failure(
                "native worker did not stop within the shutdown bound",
            ));
        }
        Ok(())
    }
}
impl Drop for FileMonitor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
#[allow(clippy::too_many_arguments)]
fn dispatch_forwarded_request(
    guard: &guard::Worker,
    resolver: &PathResolver,
    engine: &PolicyEngine,
    recorder: &DecisionRecorder,
    governed: &GovernedBox,
    root: RawFd,
    listener: RawFd,
    request: notify::Request,
) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    let request = notify::normalize(request);
    let response = if (request.data.number == libc::SYS_openat as i32
        && (request.data.args[2] & libc::O_CREAT as u64 == 0
            || request.data.args[2] & libc::O_PATH as u64 != 0))
        || request.data.number == libc::SYS_truncate as i32
    {
        broker::file_request(
            resolver, engine, root, listener, &request, governed, recorder,
        )
    } else {
        broker::entry_request(
            guard, resolver, engine, root, listener, &request, governed, recorder,
        )
    };
    match response {
        Ok(response) => {
            // A test-harness protocol line, not a message.
            #[cfg(feature = "test-support")]
            #[allow(clippy::print_stderr)]
            {
                eprintln!("NATIVE_RESEARCH_EVENT={response}");
            }
            Ok(Some(response))
        }
        Err(error)
            if error.downcast_ref::<io::Error>().is_some_and(|error| {
                matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
            }) && notify::valid(listener, request.id)
                .is_err_and(|error| error.raw_os_error() == Some(libc::ENOENT)) =>
        {
            // A test-harness protocol line, not a message.
            #[cfg(feature = "test-support")]
            #[allow(clippy::print_stderr)]
            {
                eprintln!("NATIVE_RESEARCH_EVENT={{\"outcome\":\"cancelled\"}}");
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl Registration {
    pub(crate) fn register(&self, mut control: std::os::unix::net::UnixStream) -> io::Result<()> {
        control.set_read_timeout(Some(REQUEST_DEADLINE))?;
        control.set_write_timeout(Some(REQUEST_DEADLINE))?;
        fault::at("registration")?;
        if self.0.stopped.load(Ordering::Acquire) {
            return Err(io::Error::other("native monitor stopped"));
        }
        let mut header = [0_u8; 8];
        control.read_exact(&mut header)?;
        if header != *b"BOXFS\0\x02\0" {
            return Err(io::Error::other(
                "unsupported native filesystem handoff version",
            ));
        }
        let mut handles = notify::receive_handles(&control, 3)?;
        let mut closed = [0_u8; 1];
        control.read_exact(&mut closed)?;
        notify::validate_registration(&header, &handles, closed[0])?;
        let mut forwarded = std::os::unix::net::UnixStream::from(
            handles.pop().expect("validated forwarding handle"),
        );
        forwarded.set_read_timeout(Some(REQUEST_DEADLINE))?;
        let state = Arc::clone(&self.0);
        let busy = Arc::new(Mutex::new(None));
        let active = Arc::clone(&busy);
        let (ready, registered) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let worker = std::thread::Builder::new()
            .name("linux-native-policy".into())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> Result<(), Box<dyn std::error::Error>> {
                        let guard =
                            match (|| -> Result<guard::Worker, Box<dyn std::error::Error>> {
                                notify::checked(unsafe { libc::unshare(libc::CLONE_FS) })?;
                                fault::at("worker-registration")?;
                                Ok(state.guard.register()?)
                            })() {
                                Ok(guard) => {
                                    ready.send(Ok(()))?;
                                    guard
                                }
                                Err(error) => {
                                    let _ = ready.send(Err(error.to_string()));
                                    return Err(error);
                                }
                            };
                        let listener = handles[0].as_raw_fd();
                        let root = handles[1].as_raw_fd();
                        while !state.stopped.load(Ordering::Acquire) {
                            let request = match notify::receive_forwarded(&mut forwarded) {
                                Ok(request) => request,
                                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
                                Err(error) => return Err(error.into()),
                            };
                            let _active = ActiveRequest::begin(Arc::clone(&active))?;
                            if state.stopped.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = dispatch_forwarded_request(
                                &guard,
                                &state.resolver,
                                &state.engine,
                                &state.recorder,
                                &state.governed,
                                root,
                                listener,
                                request,
                            )?;
                        }
                        Ok(())
                    },
                ));
                let reason = match outcome {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some("native worker panicked".to_string()),
                };
                if let Some(reason) = reason {
                    state.fail(reason);
                }
            })?;
        let mut workers = self
            .0
            .workers
            .lock()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut index = 0;
        while index < workers.len() {
            if workers[index].task.is_finished() {
                let completed = workers.swap_remove(index);
                completed
                    .task
                    .join()
                    .map_err(|_| io::Error::other("native worker panicked"))?;
            } else {
                index += 1;
            }
        }
        workers.push(Worker { task: worker, busy });
        drop(workers);
        match registered.recv_timeout(REQUEST_DEADLINE) {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => {
                self.0.stopped.store(true, Ordering::Release);
                return Err(io::Error::other(format!(
                    "native worker registration failed: {reason}"
                )));
            }
            Err(error) => {
                self.0.stopped.store(true, Ordering::Release);
                let detail = self
                    .0
                    .fatal_reason
                    .get()
                    .map(String::as_str)
                    .unwrap_or("worker exited before reporting status");
                return Err(io::Error::other(format!(
                    "native worker registration failed: {detail} ({error})"
                )));
            }
        }
        if self.0.stopped.load(Ordering::Acquire) {
            return Err(io::Error::other("native monitor stopped"));
        }
        control.write_all(&[1])
    }
}
pub(crate) fn selected(record: &crate::record::config::Record) -> bool {
    crate::record::config::process::uses_native_filesystem(
        record
            .agent
            .iter()
            .chain(record.tool.values())
            .chain(record.contained_mcp.values().map(|server| &server.spec)),
        record.experimental_features.native_filesystem_policy,
    )
}

pub(crate) fn preflight() -> Result<(), BoxError> {
    let mut sizes = [0_u16; 3];
    notify::checked(unsafe { libc::syscall(libc::SYS_seccomp, 3, 0, sizes.as_mut_ptr()) as i32 })
        .map_err(failure)?;
    if sizes != [80, 24, 64] {
        return Err(failure("unsupported Linux notification structure sizes"));
    }
    if PATH_HANDLES.get().is_none() {
        let supported = probe::path_handles().map_err(failure)?;
        let _ = PATH_HANDLES.set(supported);
        if !supported {
            ::diagnostics::diag!(
                B0801,
                "native filesystem policy: this kernel cannot transfer O_PATH handles; path-only opens are refused"
            );
        }
    }
    Ok(())
}

#[cfg(all(test, box_native_kernel_tests))]
mod mechanism_tests;

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    feature = "native-filesystem-policy"
))]
mod x86_64_e2e_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_monitor(fixture: &tempfile::TempDir) -> FileMonitor {
        let engine = Arc::new(
            PolicyEngine::open(Vec::new(), &fixture.path().join("dogwood.redb"))
                .expect("open policy engine"),
        );
        let (fatal, _rx) = tokio::sync::mpsc::unbounded_channel();
        FileMonitor::start(
            engine,
            DecisionRecorder::discarding(),
            "stop-timeout-test",
            fixture.path(),
            fatal,
            Some(EntryGuard::placeholder_for_test()),
        )
        .expect("start file monitor")
    }

    #[test]
    fn stop_waits_for_in_flight_worker_finishing_after_one_second() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let mut monitor = test_monitor(&fixture);
        let busy = Arc::new(Mutex::new(None));
        let worker_busy = Arc::clone(&busy);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let task = std::thread::spawn(move || {
            let _active = ActiveRequest::begin(worker_busy).expect("begin active request");
            entered_tx.send(()).expect("signal worker entered");
            // Simulate a post-delivery Dogwood record flush taking >1s on a short-lived child.
            std::thread::sleep(Duration::from_millis(1200));
        });
        monitor
            .registration
            .0
            .workers
            .lock()
            .expect("workers lock")
            .push(Worker { task, busy });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered");

        let started = Instant::now();
        monitor
            .stop()
            .expect("in-flight worker finishing at 1.2s must not fail with B1003");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(1) && elapsed < STOP_WAIT,
            "unexpected stop duration: {elapsed:?}"
        );
    }

    #[test]
    fn stop_returns_b1003_when_worker_stalls_beyond_shutdown_bound() {
        let fixture = tempfile::tempdir().expect("tempdir");
        let mut monitor = test_monitor(&fixture);
        let busy = Arc::new(Mutex::new(None));
        let worker_busy = Arc::clone(&busy);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let task = std::thread::spawn(move || {
            let _active = ActiveRequest::begin(worker_busy).expect("begin active request");
            entered_tx.send(()).expect("signal worker entered");
            let _ = release_rx.recv_timeout(Duration::from_secs(15));
        });
        monitor
            .registration
            .0
            .workers
            .lock()
            .expect("workers lock")
            .push(Worker { task, busy });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered");

        let started = Instant::now();
        let error = monitor
            .stop()
            .expect_err("stalled worker beyond shutdown bound must fail with B1003");
        let elapsed = started.elapsed();
        let _ = release_tx.send(());

        assert!(
            elapsed >= REQUEST_DEADLINE,
            "stop must allow the full request deadline before timing out: {elapsed:?}"
        );
        assert_eq!(error.code(), ::diagnostics::Code::B1003.into());
        assert!(
            error
                .to_string()
                .contains("native worker did not stop within the shutdown bound"),
            "{error}"
        );
    }
}
