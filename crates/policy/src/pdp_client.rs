//! Pure synchronous HTTP client for the remote `grimsel` (`dbox-server`) PDP API.
//!
//! [`PdpClient`] handles authorization decisions (`POST /v1/decide`), post-execution audit event
//! recording (`POST /v1/record`), bounded background flushing of indeterminate outcomes,
//! fail-closed pending-record buffering and replay, optional per-client and per-call
//! [`RequestEnvelope`] propagation, agent heartbeats (`POST /v1/agents/heartbeat`), MCP schema
//! discovery/registration (`GET /v1/schema/mcp`, `PUT /v1/schema/mcp/{server}`), and health
//! checks (`GET /v1/health`).

use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{self, Read as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use dbox_proto::{
    ApiError, DecideRequest, DecideResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse,
    ListMcpSchemasResponse, PutMcpSchemaRequest, RecordRequest, RecordResponse, RequestEnvelope,
    event_to_json,
};
use dogwood_language::Event;
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const INDETERMINATE_QUEUE_CAP: usize = 1024;
const PENDING_RECORDS_CAP: usize = 1024;
const RECORD_RETRY_BACKOFF: Duration = Duration::from_millis(100);
const DROP_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;

/// Configuration for constructing a [`PdpClient`].
#[derive(Clone)]
pub struct PdpClientConfig {
    /// Base HTTP(S) URL of the remote `dbox-server` PDP (without query string or fragment).
    pub base_url: String,
    /// End-to-end per-request timeout for PDP HTTP calls.
    pub timeout: Duration,
    /// Requires callers to propagate permanent recording errors during pending-queue flushes
    /// and outcome recording.
    pub strict_record: bool,
    /// Optional bearer token attached as `Authorization: Bearer <token>` on every PDP request.
    pub auth_token: Option<String>,
}

impl std::fmt::Debug for PdpClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PdpClientConfig")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .field("strict_record", &self.strict_record)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl PdpClientConfig {
    /// Creates a [`PdpClientConfig`] with a 5-second timeout, non-strict recording, and no token.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            timeout: Duration::from_secs(5),
            strict_record: false,
            auth_token: None,
        }
    }
}

impl Default for PdpClientConfig {
    fn default() -> Self {
        Self::new("http://127.0.0.1:8080")
    }
}

/// Errors returned by [`PdpClient`] configuration and HTTP operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Client configuration (such as `base_url` or `auth_token`) failed validation.
    #[error("invalid pdp client config: {0}")]
    InvalidConfig(String),
    /// The HTTP request to the PDP timed out.
    #[error("pdp request timed out: {0}")]
    Timeout(String),
    /// A transport failure or lost audit history prevented the operation.
    #[error("pdp transport error: {0}")]
    Transport(String),
    /// The PDP returned a non-2xx HTTP status.
    #[error("pdp server error ({status} {code}): {message}")]
    ServerError {
        /// HTTP status code returned by the PDP.
        status: u16,
        /// Machine-readable error code from `ApiError` or synthetic `HTTP_<status>`.
        code: String,
        /// Human-readable error summary (bounded to 4 KiB for non-JSON responses).
        message: String,
        /// Optional diagnostic detail lines from `ApiError`.
        details: Vec<String>,
    },
    /// A 2xx response body could not be decoded into the expected wire type.
    #[error("invalid pdp response: {0}")]
    InvalidResponse(String),
}

/// Detailed outcome-recording failure classification returned by
/// [`PdpClient::record_with_envelope_detailed`].
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// Recording hit a transient error and the outcome was buffered in the bounded pending queue
    /// for replay before the next authorization decision.
    #[error("remote outcome buffered for replay after transient error: {0}")]
    Buffered(#[source] ClientError),
    /// Recording hit a transient error, but the bounded pending queue was full and dropped the
    /// outcome; subsequent decisions will fail closed.
    #[error("remote outcome dropped because pending audit queue is full: {0}")]
    QueueOverflow(#[source] ClientError),
    /// Recording was permanently rejected (for example HTTP 4xx) and was not buffered.
    #[error("remote outcome permanently rejected: {0}")]
    Permanent(#[source] ClientError),
}

impl RecordError {
    /// Whether the outcome was safely buffered in the pending queue for priority replay.
    #[must_use]
    pub fn is_buffered(&self) -> bool {
        matches!(self, Self::Buffered(_))
    }

    /// Consumes this classification and returns the underlying [`ClientError`].
    #[must_use]
    pub fn into_client_error(self) -> ClientError {
        match self {
            Self::Buffered(err) | Self::QueueOverflow(err) | Self::Permanent(err) => err,
        }
    }
}

pub(crate) fn redact_secret_tokens(text: &str, tokens: &[Option<&str>]) -> String {
    let mut redacted = text.to_string();
    for token in tokens.iter().flatten() {
        if !token.is_empty() && redacted.contains(token) {
            redacted = redacted.replace(token, "<redacted>");
        }
    }
    redacted
}

fn redact_client_error(err: ClientError, tokens: &[Option<&str>]) -> ClientError {
    match err {
        ClientError::InvalidConfig(msg) => {
            ClientError::InvalidConfig(redact_secret_tokens(&msg, tokens))
        }
        ClientError::Timeout(msg) => ClientError::Timeout(redact_secret_tokens(&msg, tokens)),
        ClientError::Transport(msg) => ClientError::Transport(redact_secret_tokens(&msg, tokens)),
        ClientError::ServerError {
            status,
            code,
            message,
            details,
        } => ClientError::ServerError {
            status,
            code: redact_secret_tokens(&code, tokens),
            message: redact_secret_tokens(&message, tokens),
            details: details
                .into_iter()
                .map(|line| redact_secret_tokens(&line, tokens))
                .collect(),
        },
        ClientError::InvalidResponse(msg) => {
            ClientError::InvalidResponse(redact_secret_tokens(&msg, tokens))
        }
    }
}

struct DoneGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_all();
    }
}

#[derive(Default)]
struct DefaultEnvelope {
    delegation: Option<String>,
    task_id: Option<String>,
}

type PendingRecordEntry = (Event, Option<RequestEnvelope>);

#[derive(Default)]
struct PendingRecords {
    queue: VecDeque<PendingRecordEntry>,
    dropped: u64,
    dropped_indeterminate: u64,
}

pub(crate) fn is_residency_gate_blocked(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::ServerError {
            status: 403,
            code,
            ..
        } if code == dbox_proto::error_code::RESIDENCY_GATE_BLOCKED
    )
}

fn is_transient_record_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Timeout(_)
            | ClientError::Transport(_)
            | ClientError::ServerError {
                status: 429 | 500..=599,
                ..
            }
    ) || is_residency_gate_blocked(err)
}

fn buffer_pending_record(
    pending: &Mutex<PendingRecords>,
    event: Event,
    envelope: Option<RequestEnvelope>,
    indeterminate: bool,
) -> bool {
    let mut pending = pending.lock().unwrap_or_else(|e| e.into_inner());
    if pending.queue.len() < PENDING_RECORDS_CAP {
        pending.queue.push_back((event, envelope));
        return true;
    }
    pending.dropped += 1;
    if indeterminate {
        pending.dropped_indeterminate += 1;
    }
    let dropped = pending.dropped;
    let dropped_indeterminate = pending.dropped_indeterminate;
    drop(pending);
    diagnostics::diag!(
        P0301,
        "remote pending audit queue full; dropped {dropped} outcomes ({dropped_indeterminate} indeterminate)"
    );
    false
}

type ResidencyGateWake = Arc<dyn Fn() + Send + Sync + 'static>;

struct PdpClientInner {
    base_url: String,
    auth_header: Option<String>,
    raw_auth_token: Option<String>,
    agent: ureq::Agent,
    strict_record: bool,
    request_seq: AtomicU64,
    instance_nonce: u64,
    default_envelope: Arc<RwLock<DefaultEnvelope>>,
    pending_records: Arc<Mutex<PendingRecords>>,
    residency_suspended: Arc<AtomicBool>,
    residency_gate_wake: Arc<Mutex<Option<ResidencyGateWake>>>,
    flush_lock: Mutex<()>,
    flushed: AtomicBool,
    indeterminate_tx: Mutex<Option<SyncSender<PendingRecordEntry>>>,
    indeterminate_done: Arc<(Mutex<bool>, Condvar)>,
    indeterminate_worker: Mutex<Option<JoinHandle<()>>>,
}

impl PdpClientInner {
    fn pending(&self) -> std::sync::MutexGuard<'_, PendingRecords> {
        self.pending_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn redact_text(&self, text: &str, extra_delegation: Option<&str>) -> String {
        let default_deleg = self
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .delegation
            .clone();
        redact_secret_tokens(
            text,
            &[
                self.raw_auth_token.as_deref(),
                default_deleg.as_deref(),
                extra_delegation,
            ],
        )
    }

    fn redact_error(&self, err: ClientError, extra_delegation: Option<&str>) -> ClientError {
        let default_deleg = self
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .delegation
            .clone();
        redact_client_error(
            err,
            &[
                self.raw_auth_token.as_deref(),
                default_deleg.as_deref(),
                extra_delegation,
            ],
        )
    }

    /// Replay pending outcomes before a bounded decision, waiting for the replay lock only until
    /// `deadline`, so another thread's replay cannot hold this decision past its budget.
    fn flush_pending_records_before(&self, deadline: Instant) -> Result<(), ClientError> {
        let _flush = loop {
            match self.flush_lock.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(ClientError::Timeout(
                            "pending audit replay did not finish before the call deadline"
                                .to_string(),
                        ));
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            }
        };
        self.flush_pending_locked(Some(deadline))
    }

    fn flush_pending_records(&self, deadline: Option<Instant>) -> Result<(), ClientError> {
        let _flush = if deadline.is_some() {
            let Ok(guard) = self.flush_lock.try_lock() else {
                return Ok(());
            };
            guard
        } else {
            self.flush_lock.lock().unwrap_or_else(|e| e.into_inner())
        };
        self.flush_pending_locked(deadline)
    }

    fn wake_residency_gate(&self) {
        let cb = self
            .residency_gate_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    /// Replay pending outcomes in order while the caller holds `flush_lock`.
    fn flush_pending_locked(&self, deadline: Option<Instant>) -> Result<(), ClientError> {
        if self.residency_suspended.load(Ordering::Acquire) {
            return Err(ClientError::Transport(
                "residency gate suspended; pending audit replay paused".to_string(),
            ));
        }
        let mut first_perm_err = None;
        loop {
            if self.residency_suspended.load(Ordering::Acquire) {
                return Err(ClientError::Transport(
                    "residency gate suspended; pending audit replay paused".to_string(),
                ));
            }
            let (event, envelope) = {
                let pending = self.pending();
                if pending.dropped > 0 {
                    return Err(ClientError::Transport(
                        "pending audit outcome records were dropped; failing closed".to_string(),
                    ));
                }
                let Some(entry) = pending.queue.front() else {
                    break;
                };
                entry.clone()
            };
            let extra_deleg = envelope
                .as_ref()
                .and_then(|e| e.delegation_permit.as_deref());
            match send_record_once_or_connect_retry(
                &self.agent,
                &self.base_url,
                self.auth_header.as_deref(),
                &event,
                envelope.as_ref(),
                deadline,
            ) {
                Ok(_) => {
                    self.pending().queue.pop_front();
                }
                Err(err) => {
                    let err = self.redact_error(err, extra_deleg);
                    if is_residency_gate_blocked(&err) {
                        self.wake_residency_gate();
                    }
                    if is_transient_record_error(&err) {
                        return Err(err);
                    }
                    self.pending().queue.pop_front();
                    diagnostics::diag!(
                        P0301,
                        "dropping pending remote audit outcome after permanent record error: {err}"
                    );
                    if self.strict_record && first_perm_err.is_none() {
                        first_perm_err = Some(err);
                    }
                }
            }
        }
        match first_perm_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn flush_indeterminate(&self, timeout: Duration) {
        if self.flushed.swap(true, Ordering::AcqRel) {
            return;
        }
        let deadline = Instant::now().checked_add(timeout);
        {
            let mut tx = self
                .indeterminate_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            tx.take();
        }

        let (lock, cvar) = &*self.indeterminate_done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*finished {
            let remaining = match deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => break,
                },
                None => Duration::from_secs(3600),
            };
            let (guard, wait_res) = cvar
                .wait_timeout(finished, remaining)
                .unwrap_or_else(|e| e.into_inner());
            finished = guard;
            if wait_res.timed_out() && deadline.is_some() {
                break;
            }
        }
        let is_done = *finished;
        drop(finished);

        if is_done {
            let handle = self
                .indeterminate_worker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(handle) = handle {
                let _ = handle.join();
            }
            if let Err(err) = self.flush_pending_records(deadline) {
                diagnostics::diag!(
                    P0301,
                    "failed to flush pending remote audit outcomes: {err}"
                );
            }
        }
    }
}

impl Drop for PdpClientInner {
    fn drop(&mut self) {
        self.flush_indeterminate(DROP_FLUSH_TIMEOUT);
    }
}

/// Thread-safe, cloneable synchronous HTTP client for a remote `dbox-server` PDP.
///
/// Clones share the HTTP connection pool, request IDs, background indeterminate recorder, and
/// fail-closed pending audit queue. Dropping the last handle performs a bounded 2-second flush.
#[derive(Clone)]
pub struct PdpClient {
    inner: Arc<PdpClientInner>,
}

impl PdpClient {
    /// Validates `config` and constructs a new [`PdpClient`].
    ///
    /// Rejects non-HTTP(S) URLs, missing hosts, URLs containing query strings or fragments, and
    /// empty or header-unsafe `auth_token` values with [`ClientError::InvalidConfig`].
    pub fn new(config: PdpClientConfig) -> Result<Self, ClientError> {
        let base_url = validate_and_normalize_base_url(&config.base_url)?;
        let auth_header = validate_auth_token(config.auth_token.as_deref())?;
        let raw_auth_token = config.auth_token;

        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(config.timeout))
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let (tx, rx) = mpsc::sync_channel::<PendingRecordEntry>(INDETERMINATE_QUEUE_CAP);
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let default_envelope = Arc::new(RwLock::new(DefaultEnvelope::default()));
        let pending_records = Arc::new(Mutex::new(PendingRecords::default()));
        let residency_suspended = Arc::new(AtomicBool::new(false));
        let residency_gate_wake: Arc<Mutex<Option<ResidencyGateWake>>> =
            Arc::new(Mutex::new(None));
        let worker_pending = Arc::clone(&pending_records);
        let worker_suspended = Arc::clone(&residency_suspended);
        let worker_wake = Arc::clone(&residency_gate_wake);

        let worker_agent = agent.clone();
        let worker_base_url = base_url.clone();
        let worker_auth_header = auth_header.clone();
        let worker_raw_auth_token = raw_auth_token.clone();
        let worker_default_envelope = Arc::clone(&default_envelope);
        let worker_done = Arc::clone(&done);
        let spawn_res = thread::Builder::new()
            .name("dbox-indeterminate".to_string())
            .spawn(move || {
                let _guard = DoneGuard(worker_done);
                while let Ok((event, envelope)) = rx.recv() {
                    if worker_suspended.load(Ordering::Acquire) {
                        let _ = buffer_pending_record(&worker_pending, event, envelope, true);
                        continue;
                    }
                    if let Err(err) = send_record_once_or_connect_retry(
                        &worker_agent,
                        &worker_base_url,
                        worker_auth_header.as_deref(),
                        &event,
                        envelope.as_ref(),
                        None,
                    ) {
                        let default_deleg = worker_default_envelope
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .delegation
                            .clone();
                        let extra_deleg = envelope.as_ref().and_then(|e| e.delegation_permit.as_deref());
                        let err = redact_client_error(
                            err,
                            &[
                                worker_raw_auth_token.as_deref(),
                                default_deleg.as_deref(),
                                extra_deleg,
                            ],
                        );
                        if is_residency_gate_blocked(&err) {
                            let cb = worker_wake
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            if let Some(cb) = cb {
                                cb();
                            }
                        }
                        if is_transient_record_error(&err) {
                            let _ = buffer_pending_record(&worker_pending, event, envelope, true);
                            diagnostics::diag!(
                                P0301,
                                "failed to record remote indeterminate event: {err}"
                            );
                        } else {
                            diagnostics::diag!(
                                P0301,
                                "dropping remote indeterminate event after permanent record error: {err}"
                            );
                        }
                    }
                }
            });

        let (indeterminate_tx, indeterminate_worker) = match spawn_res {
            Ok(handle) => (Some(tx), Some(handle)),
            Err(err) => {
                diagnostics::diag!(
                    P0301,
                    "failed to spawn remote indeterminate worker thread: {err}"
                );
                let mut finished = done.0.lock().unwrap_or_else(|e| e.into_inner());
                *finished = true;
                (None, None)
            }
        };

        Ok(Self {
            inner: Arc::new(PdpClientInner {
                base_url,
                auth_header,
                raw_auth_token,
                agent,
                strict_record: config.strict_record,
                request_seq: AtomicU64::new(0),
                instance_nonce: RandomState::new()
                    .hash_one((SystemTime::now(), std::process::id())),
                default_envelope,
                pending_records,
                residency_suspended,
                residency_gate_wake,
                flush_lock: Mutex::new(()),
                flushed: AtomicBool::new(false),
                indeterminate_tx: Mutex::new(indeterminate_tx),
                indeterminate_done: done,
                indeterminate_worker: Mutex::new(indeterminate_worker),
            }),
        })
    }

    /// Sets or clears the default chained-HMAC delegation token attached to decisions and records.
    pub fn set_delegation_token(&self, token: Option<String>) {
        let mut guard = self
            .inner
            .default_envelope
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.delegation = token;
    }

    /// Returns the currently configured default delegation token, if any.
    pub fn delegation_token(&self) -> Option<String> {
        self.inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .delegation
            .clone()
    }

    /// Sets or clears the default task identifier attached to decisions and records.
    pub fn set_task_id(&self, task_id: Option<String>) {
        let mut guard = self
            .inner
            .default_envelope
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.task_id = task_id;
    }

    /// Returns the currently configured default task identifier, if any.
    pub fn task_id(&self) -> Option<String> {
        self.inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .task_id
            .clone()
    }

    fn merge_envelope(&self, per_call: Option<RequestEnvelope>) -> Option<RequestEnvelope> {
        let defaults = self
            .inner
            .default_envelope
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut merged = per_call.unwrap_or_default();
        if merged.delegation_permit.is_none() {
            merged.delegation_permit = defaults.delegation.clone();
        }
        if merged.task_id.is_none() {
            merged.task_id = defaults.task_id.clone();
        }
        drop(defaults);
        if merged.is_empty() {
            None
        } else {
            Some(merged)
        }
    }

    /// Returns the random 64-bit per-client instance nonce generated at client construction.
    pub fn instance_nonce(&self) -> u64 {
        self.inner.instance_nonce
    }

    /// Registers a callback invoked immediately when a `403 RESIDENCY_GATE_BLOCKED` response is
    /// observed on record or replay paths.
    pub(crate) fn set_residency_gate_wake(&self, wake: ResidencyGateWake) {
        *self
            .inner
            .residency_gate_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(wake);
    }

    pub(crate) fn clear_residency_gate_wake(&self) {
        *self
            .inner
            .residency_gate_wake
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(crate) fn set_residency_suspended(&self, suspended: bool) {
        self.inner
            .residency_suspended
            .store(suspended, Ordering::Release);
    }

    /// Attempts an immediate FIFO replay of buffered pending audit outcomes.
    pub(crate) fn flush_pending_records_now(&self) -> Result<(), ClientError> {
        self.inner.flush_pending_records(None)
    }

    /// Returns whether outcome recording failures surface as errors on permanent failures.
    pub fn strict_record(&self) -> bool {
        self.inner.strict_record
    }

    /// Returns the number of unconfirmed outcomes currently buffered for replay.
    pub fn pending_record_count(&self) -> usize {
        self.inner.pending().queue.len()
    }

    /// Generates a collision-resistant request ID from `prefix`, PID, client nonce, and sequence.
    pub fn next_request_id(&self, prefix: &str) -> String {
        let seq = self.inner.request_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!(
            "{prefix}-{}-{:016x}-{seq}",
            std::process::id(),
            self.inner.instance_nonce
        )
    }

    /// Redacts any configured auth or delegation tokens from diagnostic text.
    pub(crate) fn redact(&self, text: &str) -> String {
        self.inner.redact_text(text, None)
    }

    /// Synchronously evaluates `event` against the PDP via `POST /v1/decide`.
    pub fn decide_sync(&self, event: &Event) -> Result<DecideResponse, ClientError> {
        self.decide_with_envelope_sync(event, None)
    }

    /// Synchronously evaluates `event` with an optional per-call [`RequestEnvelope`] via
    /// `POST /v1/decide`.
    ///
    /// Flushes any pending buffered outcomes first; fails closed without sending the decision
    /// request if pending outcomes cannot be replayed or if the pending queue has overflowed.
    pub fn decide_with_envelope_sync(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<DecideResponse, ClientError> {
        self.decide_with_envelope_until(event, envelope, None)
    }

    /// Evaluates `event` like [`PdpClient::decide_with_envelope_sync`], finishing the pending
    /// replay and the decision before `deadline` when one is given.
    ///
    /// A call that would pass `deadline` fails with [`ClientError::Timeout`].
    pub fn decide_with_envelope_until(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
        deadline: Option<Instant>,
    ) -> Result<DecideResponse, ClientError> {
        match deadline {
            Some(end) => self.inner.flush_pending_records_before(end)?,
            None => self.inner.flush_pending_records(None)?,
        }
        let url = self.url("/v1/decide");
        let merged = self.merge_envelope(envelope);
        let extra_deleg = merged.as_ref().and_then(|e| e.delegation_permit.as_deref());
        let body = DecideRequest {
            event: event_to_json(event),
            envelope: merged.clone(),
        };
        post_json_until(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &body,
            deadline,
        )
        .map_err(|err| self.inner.redact_error(err, extra_deleg))
    }

    /// Synchronously records an outcome via `POST /v1/record`.
    pub fn record_sync(&self, event: &Event) -> Result<RecordResponse, ClientError> {
        self.record_with_envelope_sync(event, None)
    }

    /// Synchronously records an outcome with an optional per-call [`RequestEnvelope`] via
    /// `POST /v1/record`, buffering unconfirmed outcomes on transient errors for replay.
    pub fn record_with_envelope_sync(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<RecordResponse, ClientError> {
        self.record_with_envelope_detailed(event, envelope)
            .map_err(RecordError::into_client_error)
    }

    /// Synchronously records an outcome with an optional per-call [`RequestEnvelope`] via
    /// `POST /v1/record`, returning a [`RecordError`] that distinguishes buffered transient
    /// failures from queue-overflow drops and permanent rejections.
    pub fn record_with_envelope_detailed(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<RecordResponse, RecordError> {
        self.record_with_envelope_detailed_until(event, envelope, None)
    }

    /// Records an outcome like [`PdpClient::record_with_envelope_detailed`], giving up before
    /// `deadline` when one is given; a timed-out outcome is buffered for replay.
    pub fn record_with_envelope_detailed_until(
        &self,
        event: &Event,
        envelope: Option<RequestEnvelope>,
        deadline: Option<Instant>,
    ) -> Result<RecordResponse, RecordError> {
        let envelope = self.merge_envelope(envelope);
        if self.inner.residency_suspended.load(Ordering::Acquire) {
            let err = ClientError::ServerError {
                status: 403,
                code: dbox_proto::error_code::RESIDENCY_GATE_BLOCKED.to_string(),
                message: "residency gate suspended; outcome buffered for replay".to_string(),
                details: Vec::new(),
            };
            return if buffer_pending_record(
                &self.inner.pending_records,
                event.clone(),
                envelope,
                false,
            ) {
                Err(RecordError::Buffered(err))
            } else {
                Err(RecordError::QueueOverflow(err))
            };
        }
        let extra_deleg = envelope
            .as_ref()
            .and_then(|e| e.delegation_permit.as_deref());
        match send_record_once_or_connect_retry(
            &self.inner.agent,
            &self.inner.base_url,
            self.inner.auth_header.as_deref(),
            event,
            envelope.as_ref(),
            deadline,
        ) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                let err = self.inner.redact_error(err, extra_deleg);
                if is_residency_gate_blocked(&err) {
                    self.inner.wake_residency_gate();
                }
                if is_transient_record_error(&err) {
                    if buffer_pending_record(
                        &self.inner.pending_records,
                        event.clone(),
                        envelope,
                        false,
                    ) {
                        Err(RecordError::Buffered(err))
                    } else {
                        Err(RecordError::QueueOverflow(err))
                    }
                } else {
                    Err(RecordError::Permanent(err))
                }
            }
        }
    }

    /// Enqueues an indeterminate outcome onto the bounded background recorder without blocking.
    pub fn enqueue_indeterminate(&self, event: Event) {
        self.enqueue_indeterminate_with_envelope(event, None);
    }

    /// Enqueues an indeterminate outcome with an optional per-call [`RequestEnvelope`] onto the
    /// bounded background recorder without blocking.
    pub fn enqueue_indeterminate_with_envelope(
        &self,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) {
        let envelope = self.merge_envelope(envelope);
        let guard = self
            .inner
            .indeterminate_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = match guard.as_ref() {
            Some(tx) => match tx.try_send((event, envelope)) {
                Ok(()) => return,
                Err(TrySendError::Full(entry) | TrySendError::Disconnected(entry)) => entry,
            },
            None => (event, envelope),
        };
        drop(guard);
        let _ = buffer_pending_record(&self.inner.pending_records, entry.0, entry.1, true);
    }

    /// Sends an agent liveness and metadata heartbeat to the PDP via `POST /v1/agents/heartbeat`.
    pub fn send_heartbeat(&self, req: &HeartbeatRequest) -> Result<HeartbeatResponse, ClientError> {
        let url = self.url("/v1/agents/heartbeat");
        post_json(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
        )
        .map_err(|err| self.inner.redact_error(err, None))
    }

    /// Sends a heartbeat bounded by `timeout` (used for best-effort terminal shutdown heartbeats).
    pub(crate) fn send_heartbeat_with_timeout(
        &self,
        req: &HeartbeatRequest,
        timeout: Duration,
    ) -> Result<HeartbeatResponse, ClientError> {
        let url = self.url("/v1/agents/heartbeat");
        post_json_until(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            req,
            Instant::now().checked_add(timeout),
        )
        .map_err(|err| self.inner.redact_error(err, None))
    }

    /// Lists registered MCP Cedar schema fragments from the PDP via `GET /v1/schema/mcp`.
    pub fn list_mcp_schemas(&self) -> Result<ListMcpSchemasResponse, ClientError> {
        let url = self.url("/v1/schema/mcp");
        get_json(&self.inner.agent, &url, self.inner.auth_header.as_deref())
            .map_err(|err| self.inner.redact_error(err, None))
    }

    /// Registers a generated per-tool Cedar schema fragment for `server` via
    /// `PUT /v1/schema/mcp/{server}`.
    pub fn put_mcp_schema(&self, server: &str, schema_source: &str) -> Result<(), ClientError> {
        self.put_mcp_schema_if_generation(server, schema_source, None)
    }

    /// Registers a generated per-tool Cedar schema fragment for `server` via
    /// `PUT /v1/schema/mcp/{server}`, optionally guarded by CAS `expected_generation`.
    pub fn put_mcp_schema_if_generation(
        &self,
        server: &str,
        schema_source: &str,
        expected_generation: Option<u64>,
    ) -> Result<(), ClientError> {
        let server = validate_schema_server_segment(server)?;
        let url = self.url(&format!("/v1/schema/mcp/{server}"));
        let body = PutMcpSchemaRequest {
            schema_cedar: schema_source.to_string(),
            namespace: None,
            expected_generation,
        };
        put_json_unit(
            &self.inner.agent,
            &url,
            self.inner.auth_header.as_deref(),
            &body,
        )
        .map_err(|err| self.inner.redact_error(err, None))
    }

    /// Queries PDP liveness and policy generation metadata via `GET /v1/health`.
    pub fn health(&self) -> Result<HealthResponse, ClientError> {
        let url = self.url("/v1/health");
        get_json(&self.inner.agent, &url, self.inner.auth_header.as_deref())
            .map_err(|err| self.inner.redact_error(err, None))
    }

    /// Closes the background indeterminate queue, waits for the worker, and replays pending
    /// outcomes within `timeout`. Subsequent calls (including `Drop`) are no-ops.
    pub fn flush_indeterminate(&self, timeout: Duration) {
        self.inner.flush_indeterminate(timeout);
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.inner.base_url)
    }
}

fn validate_and_normalize_base_url(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        ClientError::InvalidConfig(format!("invalid pdp base_url '{trimmed}': {err}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ClientError::InvalidConfig(format!(
            "unsupported pdp base_url scheme '{}': expected http or https",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ClientError::InvalidConfig(format!(
            "pdp base_url '{trimmed}' must include a host"
        )));
    }
    if parsed.query().is_some() {
        return Err(ClientError::InvalidConfig(
            "pdp base_url must not contain a query string".to_string(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ClientError::InvalidConfig(
            "pdp base_url must not contain a fragment".to_string(),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn validate_auth_token(token: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(token) = token else {
        return Ok(None);
    };
    if token.trim().is_empty() {
        return Err(ClientError::InvalidConfig(
            "auth_token must not be empty or whitespace".to_string(),
        ));
    }
    let header = format!("Bearer {token}");
    ureq::http::HeaderValue::from_str(&header).map_err(|_| {
        ClientError::InvalidConfig("auth_token contains invalid header characters".to_string())
    })?;
    Ok(Some(header))
}

fn apply_auth<B>(
    req: ureq::RequestBuilder<B>,
    auth_header: Option<&str>,
) -> ureq::RequestBuilder<B> {
    match auth_header {
        Some(value) => req.header("authorization", value),
        None => req,
    }
}

fn send_record_once_or_connect_retry(
    agent: &ureq::Agent,
    base_url: &str,
    auth_header: Option<&str>,
    event: &Event,
    envelope: Option<&RequestEnvelope>,
    deadline: Option<Instant>,
) -> Result<RecordResponse, ClientError> {
    let url = format!("{base_url}/v1/record");
    let body = RecordRequest {
        event: event_to_json(event),
        envelope: envelope.cloned(),
    };
    let send = || {
        let mut config = apply_auth(agent.post(url.as_str()), auth_header)
            .config()
            .max_redirects(0);
        if let Some(end) = deadline {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ureq::Error::Timeout(ureq::Timeout::Global));
            }
            let timeout = agent.config().timeouts().global.unwrap_or(remaining);
            config = config.timeout_global(Some(timeout.min(remaining)));
        }
        config.build().send_json(&body)
    };
    let resp = retry_connect(send, deadline).map_err(map_ureq_error)?;
    decode_response(resp)
}

fn retry_connect<T>(
    mut send: impl FnMut() -> Result<T, ureq::Error>,
    deadline: Option<Instant>,
) -> Result<T, ureq::Error> {
    let result = send();
    if result.as_ref().is_err_and(is_connect_before_send)
        && deadline
            .is_none_or(|end| end.saturating_duration_since(Instant::now()) > RECORD_RETRY_BACKOFF)
    {
        thread::sleep(RECORD_RETRY_BACKOFF);
        return send();
    }
    result
}

fn is_connect_before_send(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
        ureq::Error::Io(err) => err.kind() == io::ErrorKind::ConnectionRefused,
        _ => false,
    }
}

fn get_json<T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
) -> Result<T, ClientError> {
    let resp = apply_auth(agent.get(url), auth_header)
        .call()
        .map_err(map_ureq_error)?;
    decode_response(resp)
}

fn post_json<B: Serialize, T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
    body: &B,
) -> Result<T, ClientError> {
    post_json_until(agent, url, auth_header, body, None)
}

fn post_json_until<B: Serialize, T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
    body: &B,
    deadline: Option<Instant>,
) -> Result<T, ClientError> {
    let request = apply_auth(agent.post(url), auth_header);
    let resp = match deadline {
        None => request.send_json(body),
        Some(end) => {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Timeout(
                    "no time left before the call deadline".to_string(),
                ));
            }
            let timeout = agent.config().timeouts().global.unwrap_or(remaining);
            request
                .config()
                .timeout_global(Some(timeout.min(remaining)))
                .build()
                .send_json(body)
        }
    }
    .map_err(map_ureq_error)?;
    decode_response(resp)
}

fn validate_schema_server_segment(server: &str) -> Result<&str, ClientError> {
    let trimmed = server.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed != server
        || server.chars().any(|ch| {
            ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#' | '%')
        })
    {
        return Err(ClientError::InvalidConfig(format!(
            "invalid MCP server path segment {server:?}"
        )));
    }
    Ok(server)
}

fn put_json_unit<B: Serialize>(
    agent: &ureq::Agent,
    url: &str,
    auth_header: Option<&str>,
    body: &B,
) -> Result<(), ClientError> {
    let resp = apply_auth(agent.put(url), auth_header)
        .send_json(body)
        .map_err(map_ureq_error)?;
    decode_unit_response(resp)
}

fn decode_unit_response(mut resp: ureq::http::Response<ureq::Body>) -> Result<(), ClientError> {
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(decode_error_response(status, resp.body_mut()));
    }
    Ok(())
}

fn decode_error_response(status: u16, body: &mut ureq::Body) -> ClientError {
    let mut limited = Vec::new();
    let mut reader = body.as_reader().take((MAX_ERROR_BODY_BYTES as u64) + 1);
    let _ = reader.read_to_end(&mut limited);
    let truncated = limited.len() > MAX_ERROR_BODY_BYTES;
    if truncated {
        limited.truncate(MAX_ERROR_BODY_BYTES);
    }
    if !truncated && let Ok(api_err) = serde_json::from_slice::<ApiError>(&limited) {
        return ClientError::ServerError {
            status,
            code: api_err.error.code,
            message: api_err.error.message,
            details: api_err.error.details,
        };
    }
    let body_text = truncate_error_message(&limited, truncated);
    ClientError::ServerError {
        status,
        code: format!("HTTP_{status}"),
        message: if body_text.is_empty() {
            format!("pdp returned HTTP {status}")
        } else {
            body_text
        },
        details: Vec::new(),
    }
}

fn decode_response<T: DeserializeOwned>(
    resp: ureq::http::Response<ureq::Body>,
) -> Result<T, ClientError> {
    decode_response_with_limit(resp, DEFAULT_MAX_RESPONSE_BYTES)
}

fn decode_response_with_limit<T: DeserializeOwned>(
    mut resp: ureq::http::Response<ureq::Body>,
    max_bytes: u64,
) -> Result<T, ClientError> {
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(decode_error_response(status, resp.body_mut()));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(max_bytes)
        .read_to_vec()
        .map_err(map_ureq_error)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        ClientError::InvalidResponse(format!("failed to decode JSON response: {err}"))
    })
}

fn truncate_error_message(bytes: &[u8], was_truncated: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if !was_truncated && trimmed.len() <= MAX_ERROR_BODY_BYTES {
        return trimmed.to_string();
    }
    const SUFFIX: &str = "...(truncated)";
    let max_prefix = MAX_ERROR_BODY_BYTES.saturating_sub(SUFFIX.len());
    let mut end = trimmed.len().min(max_prefix);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &trimmed[..end])
}

fn map_ureq_error(err: ureq::Error) -> ClientError {
    match err {
        ureq::Error::Timeout(timeout) => ClientError::Timeout(timeout.to_string()),
        ureq::Error::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut => {
            ClientError::Timeout(io_err.to_string())
        }
        other => ClientError::Transport(other.to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use dbox_proto::{
        ACTION_FS_READ, DecisionKind, FS_READ_OPERATION_TYPE, KIND_REQUEST, KIND_RESPONSE,
        NodeIdentity, Value, build_event, entity_value,
    };

    use super::*;

    pub(crate) const ALLOW_BODY: &str =
        r#"{"decision":"allow","ts_ns":1,"request_id":"req-1","generation":1,"policy_hash":"h"}"#;
    pub(crate) const RECORDED_BODY: &str = r#"{"recorded":true,"ts_ns":200,"offset":7}"#;

    pub(crate) fn read_http_request(stream: &mut TcpStream) -> (String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).expect("read http headers");
            assert!(n > 0, "unexpected EOF before HTTP headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).expect("read http body");
            assert!(n > 0, "unexpected EOF while reading HTTP body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        (headers, String::from_utf8_lossy(&body).into_owned())
    }

    pub(crate) fn write_http_response(stream: &mut TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(resp.as_bytes())
            .expect("write http response");
    }

    fn sample_event(kind: &str) -> Event {
        let id = NodeIdentity::new("agent-a", "team-dev");
        build_event(
            &id,
            ACTION_FS_READ,
            kind,
            "req-1",
            &[
                ("path", Value::String("~/a.txt".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
    }

    #[test]
    fn validates_base_url_and_auth_token() {
        assert!(matches!(
            PdpClient::new(PdpClientConfig::new("ftp://127.0.0.1:8080")),
            Err(ClientError::InvalidConfig(_))
        ));
        assert!(matches!(
            PdpClient::new(PdpClientConfig::new("http://127.0.0.1:8080?x=1")),
            Err(ClientError::InvalidConfig(_))
        ));
        assert!(matches!(
            PdpClient::new(PdpClientConfig::new("http://127.0.0.1:8080#frag")),
            Err(ClientError::InvalidConfig(_))
        ));
        let mut bad_tok = PdpClientConfig::new("http://127.0.0.1:8080");
        bad_tok.auth_token = Some("   ".to_string());
        assert!(matches!(
            PdpClient::new(bad_tok),
            Err(ClientError::InvalidConfig(_))
        ));
        let mut crlf_tok = PdpClientConfig::new("http://127.0.0.1:8080");
        crlf_tok.auth_token = Some("abc\r\nX-Inject: 1".to_string());
        assert!(matches!(
            PdpClient::new(crlf_tok),
            Err(ClientError::InvalidConfig(_))
        ));
    }

    #[test]
    fn decide_merges_default_and_per_call_envelopes_with_per_call_precedence() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let (headers, body) = read_http_request(&mut stream);
            write_http_response(&mut stream, "200 OK", ALLOW_BODY);
            (headers, body)
        });

        let mut cfg = PdpClientConfig::new(format!("http://{addr}/"));
        cfg.auth_token = Some("scoped-secret".to_string());
        let client = PdpClient::new(cfg).expect("client");
        client.set_delegation_token(Some("default-deleg".to_string()));
        client.set_task_id(Some("default-task".to_string()));

        let per_call = RequestEnvelope {
            delegation_permit: Some("override-deleg".to_string()),
            ..Default::default()
        };
        let resp = client
            .decide_with_envelope_sync(&sample_event(KIND_REQUEST), Some(per_call))
            .expect("decide");
        assert_eq!(resp.decision, DecisionKind::Allow);

        let (headers, body) = server.join().expect("server thread");
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("authorization: bearer scoped-secret")
        );
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json body");
        assert_eq!(parsed["envelope"]["delegation_permit"], "override-deleg");
        assert_eq!(parsed["envelope"]["task_id"], "default-task");
    }

    #[test]
    fn transient_record_buffers_and_flushes_before_next_decide() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let mut paths = Vec::new();
            // 1. record returns 503 (transient) -> buffered
            let (mut s1, _) = listener.accept().expect("accept 1");
            let (h1, _) = read_http_request(&mut s1);
            paths.push(h1.lines().next().unwrap_or_default().to_string());
            write_http_response(&mut s1, "503 Service Unavailable", "busy");

            // 2. next decide flushes buffered /v1/record first
            let (mut s2, _) = listener.accept().expect("accept 2");
            let (h2, _) = read_http_request(&mut s2);
            paths.push(h2.lines().next().unwrap_or_default().to_string());
            write_http_response(&mut s2, "200 OK", RECORDED_BODY);

            // 3. then sends /v1/decide
            let (mut s3, _) = listener.accept().expect("accept 3");
            let (h3, _) = read_http_request(&mut s3);
            paths.push(h3.lines().next().unwrap_or_default().to_string());
            write_http_response(&mut s3, "200 OK", ALLOW_BODY);
            paths
        });

        let client =
            PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).expect("client");
        assert!(client.record_sync(&sample_event(KIND_RESPONSE)).is_err());
        assert_eq!(client.pending_record_count(), 1);

        let resp = client
            .decide_sync(&sample_event(KIND_REQUEST))
            .expect("decide");
        assert_eq!(resp.decision, DecisionKind::Allow);
        assert_eq!(client.pending_record_count(), 0);

        let paths = server.join().expect("server");
        assert!(paths[0].starts_with("POST /v1/record "));
        assert!(paths[1].starts_with("POST /v1/record "));
        assert!(paths[2].starts_with("POST /v1/decide "));
    }

    #[test]
    fn pending_queue_overflow_causes_decide_to_fail_closed() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:9")).expect("client");
        let event = sample_event(KIND_RESPONSE);
        for _ in 0..=PENDING_RECORDS_CAP {
            buffer_pending_record(&client.inner.pending_records, event.clone(), None, false);
        }
        let err = client
            .decide_sync(&sample_event(KIND_REQUEST))
            .expect_err("must fail closed after pending record drop");
        assert!(err.to_string().contains("dropped"));
    }

    #[test]
    fn indeterminate_worker_and_heartbeat_deliver_to_pdp() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let (headers, body) = read_http_request(&mut stream);
                let line = headers.lines().next().unwrap_or_default().to_string();
                if line.starts_with("POST /v1/agents/heartbeat") {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        r#"{"ok":true,"server_ts_ns":100,"current_generation":1}"#,
                    );
                } else {
                    write_http_response(&mut stream, "200 OK", RECORDED_BODY);
                }
                seen.push((line, body));
            }
            seen
        });

        let client =
            PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).expect("client");
        let hb = client
            .send_heartbeat(&HeartbeatRequest {
                agent_id: "agent-a".to_string(),
                group_id: "team-dev".to_string(),
                instance_id: None,
                mode: "grimsel-box".to_string(),
                host: Some("localhost".to_string()),
                pid: Some(42),
                conversation_id: Some("conv-1".to_string()),
                workload: Some("claude".to_string()),
                policy_generation: None,
                labels: std::collections::BTreeMap::new(),
                ..Default::default()
            })
            .expect("heartbeat");
        assert!(hb.ok);

        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.flush_indeterminate(Duration::from_secs(2));

        let seen = server.join().expect("server");
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter()
                .any(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
        );
        assert!(seen.iter().any(|(l, _)| l.starts_with("POST /v1/record")));
    }

    #[test]
    fn record_detailed_distinguishes_confirmed_buffered_permanent_and_overflow() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            // 1. 200 OK -> confirmed
            let (mut s1, _) = listener.accept().expect("accept 1");
            let _ = read_http_request(&mut s1);
            write_http_response(&mut s1, "200 OK", RECORDED_BODY);

            // 2. 503 -> transient buffered
            let (mut s2, _) = listener.accept().expect("accept 2");
            let _ = read_http_request(&mut s2);
            write_http_response(&mut s2, "503 Service Unavailable", "temporary overload");

            // 3. 400 -> permanent rejection (not buffered)
            let (mut s3, _) = listener.accept().expect("accept 3");
            let _ = read_http_request(&mut s3);
            write_http_response(
                &mut s3,
                "400 Bad Request",
                r#"{"error":{"code":"BAD_EVENT","message":"invalid event","details":[]}}"#,
            );

            // 4. 503 when queue is already full -> queue overflow
            let (mut s4, _) = listener.accept().expect("accept 4");
            let _ = read_http_request(&mut s4);
            write_http_response(&mut s4, "503 Service Unavailable", "still overloaded");
        });

        let client =
            PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).expect("client");
        let event = sample_event(KIND_RESPONSE);

        // 1. Confirmed
        assert!(client.record_with_envelope_detailed(&event, None).is_ok());
        assert_eq!(client.pending_record_count(), 0);

        // 2. Transient -> Buffered
        let buffered = client
            .record_with_envelope_detailed(&event, None)
            .expect_err("503 should return Buffered");
        assert!(matches!(buffered, RecordError::Buffered(_)));
        assert!(buffered.is_buffered());
        assert_eq!(client.pending_record_count(), 1);

        // 3. Permanent 400 -> Permanent (not buffered, queue stays at 1)
        let permanent = client
            .record_with_envelope_detailed(&event, None)
            .expect_err("400 should return Permanent");
        assert!(matches!(permanent, RecordError::Permanent(_)));
        assert!(!permanent.is_buffered());
        assert_eq!(client.pending_record_count(), 1);

        // Fill the remaining queue capacity to trigger overflow on the next transient failure.
        for _ in 1..PENDING_RECORDS_CAP {
            assert!(buffer_pending_record(
                &client.inner.pending_records,
                event.clone(),
                None,
                false,
            ));
        }
        assert_eq!(client.pending_record_count(), PENDING_RECORDS_CAP);

        // 4. Transient on full queue -> QueueOverflow, and subsequent decide fails closed.
        let overflow = client
            .record_with_envelope_detailed(&event, None)
            .expect_err("503 on full queue should return QueueOverflow");
        assert!(matches!(overflow, RecordError::QueueOverflow(_)));
        assert!(!overflow.is_buffered());

        let decide_err = client
            .decide_sync(&sample_event(KIND_REQUEST))
            .expect_err("decide must fail closed after queue overflow");
        assert!(decide_err.to_string().contains("dropped"));

        server.join().expect("server");
    }

    #[test]
    fn debug_and_error_paths_redact_auth_and_delegation_tokens() {
        const SYNTH_AUTH: &str = "SYNTH_AUTH_SECRET_9f8e7d6c";
        const SYNTH_DELEG: &str = "SYNTH_DELEG_SECRET_1a2b3c4d";

        let mut cfg = PdpClientConfig::new("http://127.0.0.1:8080");
        cfg.auth_token = Some(SYNTH_AUTH.to_string());
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains(SYNTH_AUTH),
            "PdpClientConfig Debug leaked auth token: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            for (status, body) in [
                (
                    "401 Unauthorized",
                    format!(
                        r#"{{"error":{{"code":"UNAUTHORIZED","message":"bad bearer {SYNTH_AUTH} and deleg {SYNTH_DELEG}","details":["echo:{SYNTH_AUTH}","deleg:{SYNTH_DELEG}"]}}}}"#
                    ),
                ),
                (
                    "403 Forbidden",
                    format!("denied token={SYNTH_AUTH} deleg={SYNTH_DELEG}"),
                ),
                (
                    "401 Unauthorized",
                    format!("heartbeat rejected {SYNTH_AUTH} {SYNTH_DELEG}"),
                ),
            ] {
                let (mut stream, _) = listener.accept().expect("accept");
                let _ = read_http_request(&mut stream);
                write_http_response(&mut stream, status, &body);
            }
        });

        let mut cfg = PdpClientConfig::new(format!("http://{addr}"));
        cfg.auth_token = Some(SYNTH_AUTH.to_string());
        let client = PdpClient::new(cfg).expect("client");
        client.set_delegation_token(Some(SYNTH_DELEG.to_string()));

        let decide_err = client
            .decide_sync(&sample_event(KIND_REQUEST))
            .expect_err("401 decide");
        let decide_text = format!("{decide_err} | {decide_err:?}");
        assert!(
            !decide_text.contains(SYNTH_AUTH),
            "leaked auth: {decide_text}"
        );
        assert!(
            !decide_text.contains(SYNTH_DELEG),
            "leaked deleg: {decide_text}"
        );
        assert!(decide_text.contains("<redacted>"));

        let record_err = client
            .record_with_envelope_detailed(&sample_event(KIND_RESPONSE), None)
            .expect_err("403 record");
        let record_text = format!("{record_err} | {record_err:?}");
        assert!(
            !record_text.contains(SYNTH_AUTH),
            "leaked auth: {record_text}"
        );
        assert!(
            !record_text.contains(SYNTH_DELEG),
            "leaked deleg: {record_text}"
        );

        let hb_err = client
            .send_heartbeat(&HeartbeatRequest {
                agent_id: "agent-a".to_string(),
                group_id: "team-dev".to_string(),
                instance_id: None,
                mode: "grimsel-box".to_string(),
                host: None,
                pid: None,
                conversation_id: None,
                workload: None,
                policy_generation: None,
                labels: std::collections::BTreeMap::new(),
                ..Default::default()
            })
            .expect_err("401 heartbeat");
        let hb_text = format!("{hb_err} | {hb_err:?}");
        assert!(!hb_text.contains(SYNTH_AUTH), "leaked auth: {hb_text}");
        assert!(!hb_text.contains(SYNTH_DELEG), "leaked deleg: {hb_text}");

        server.join().expect("server");
    }

    #[test]
    fn record_and_indeterminate_propagate_default_envelope_and_per_call_overrides() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let (headers, body) = read_http_request(&mut stream);
                assert!(
                    headers
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .starts_with("POST /v1/record "),
                    "expected POST /v1/record, got: {headers}"
                );
                write_http_response(&mut stream, "200 OK", RECORDED_BODY);
                bodies.push(serde_json::from_str::<serde_json::Value>(&body).expect("json"));
            }
            bodies
        });

        let client =
            PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).expect("client");
        client.set_delegation_token(Some("default-deleg".to_string()));
        client.set_task_id(Some("default-task".to_string()));

        client
            .record_sync(&sample_event(KIND_RESPONSE))
            .expect("record_sync");
        client
            .record_with_envelope_sync(
                &sample_event(KIND_RESPONSE),
                Some(RequestEnvelope {
                    task_id: Some("override-task".to_string()),
                    ..Default::default()
                }),
            )
            .expect("record_with_envelope_sync");
        client.enqueue_indeterminate(sample_event(KIND_RESPONSE));
        client.flush_indeterminate(Duration::from_secs(2));

        let bodies = server.join().expect("server");
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0]["envelope"]["delegation_permit"], "default-deleg");
        assert_eq!(bodies[0]["envelope"]["task_id"], "default-task");
        assert_eq!(bodies[1]["envelope"]["delegation_permit"], "default-deleg");
        assert_eq!(bodies[1]["envelope"]["task_id"], "override-task");
        assert_eq!(bodies[2]["envelope"]["delegation_permit"], "default-deleg");
        assert_eq!(bodies[2]["envelope"]["task_id"], "default-task");
    }

    #[test]
    fn put_mcp_schema_sends_put_with_auth_and_rejects_invalid_server_names() {
        const SYNTH_AUTH: &str = "SYNTH_SCHEMA_AUTH_778899";

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let (mut s1, _) = listener.accept().expect("accept 1");
            let (h1, b1) = read_http_request(&mut s1);
            write_http_response(&mut s1, "200 OK", r#"{"ok":true}"#);

            let (mut s2, _) = listener.accept().expect("accept 2");
            let (h2, _b2) = read_http_request(&mut s2);
            write_http_response(
                &mut s2,
                "400 Bad Request",
                &format!(
                    r#"{{"error":{{"code":"BAD_SCHEMA","message":"bad schema with {SYNTH_AUTH}","details":[]}}}}"#
                ),
            );
            (h1, b1, h2)
        });

        let mut cfg = PdpClientConfig::new(format!("http://{addr}"));
        cfg.auth_token = Some(SYNTH_AUTH.to_string());
        let client = PdpClient::new(cfg).expect("client");

        for bad_server in ["", " ", "..", "a/b", "a?b", "a#b"] {
            assert!(
                matches!(
                    client.put_mcp_schema(bad_server, "namespace x {}"),
                    Err(ClientError::InvalidConfig(_))
                ),
                "bad server name must be rejected: {bad_server:?}"
            );
        }

        let schema_src = "namespace demo { action \"ping\" appliesTo { principal: [Box::Agent], resource: [Box::Resource] }; }";
        client
            .put_mcp_schema("demo-svc", schema_src)
            .expect("put_mcp_schema succeeds");

        let err = client
            .put_mcp_schema("demo-svc", "invalid")
            .expect_err("400 returns ServerError");
        let err_text = format!("{err} | {err:?}");
        assert!(
            !err_text.contains(SYNTH_AUTH),
            "put_mcp_schema error leaked auth token: {err_text}"
        );
        assert!(err_text.contains("BAD_SCHEMA"), "{err_text}");

        let (h1, b1, h2) = server.join().expect("server");
        assert!(
            h1.lines()
                .next()
                .unwrap_or_default()
                .starts_with("PUT /v1/schema/mcp/demo-svc "),
            "{h1}"
        );
        assert!(
            h1.to_ascii_lowercase().contains(&format!(
                "authorization: bearer {}",
                SYNTH_AUTH.to_ascii_lowercase()
            )),
            "{h1}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&b1).expect("json body");
        assert_eq!(parsed["schema_cedar"], schema_src);
        assert!(parsed.get("schema_source").is_none(), "{parsed}");
        let decoded: PutMcpSchemaRequest =
            serde_json::from_str(&b1).expect("PutMcpSchemaRequest wire DTO");
        assert_eq!(decoded.schema_cedar, schema_src);
        assert_eq!(decoded.namespace, None);
        assert_eq!(decoded.expected_generation, None);
        assert!(
            h2.lines()
                .next()
                .unwrap_or_default()
                .starts_with("PUT /v1/schema/mcp/demo-svc "),
            "{h2}"
        );
    }

    #[test]
    fn list_mcp_schemas_fetches_entries_and_redacts_errors() {
        const SYNTH_AUTH: &str = "SYNTH_LIST_SCHEMA_AUTH_445566";

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pdp");
        let addr = listener.local_addr().expect("mock addr");
        let server = thread::spawn(move || {
            let (mut s1, _) = listener.accept().expect("accept 1");
            let (h1, _b1) = read_http_request(&mut s1);
            write_http_response(
                &mut s1,
                "200 OK",
                r#"{"schemas":[{"server":"demo-svc","namespace":"demo_svc","schema_cedar":"namespace demo_svc {}"}],"schema_hash":"sh-1","model_hash":"mh-1","generation":4}"#,
            );

            let (mut s2, _) = listener.accept().expect("accept 2");
            let (h2, _b2) = read_http_request(&mut s2);
            write_http_response(
                &mut s2,
                "403 Forbidden",
                &format!(
                    r#"{{"error":{{"code":"FORBIDDEN","message":"denied for {SYNTH_AUTH}","details":[]}}}}"#
                ),
            );
            (h1, h2)
        });

        let mut cfg = PdpClientConfig::new(format!("http://{addr}"));
        cfg.auth_token = Some(SYNTH_AUTH.to_string());
        let client = PdpClient::new(cfg).expect("client");

        let list = client.list_mcp_schemas().expect("list_mcp_schemas");
        assert_eq!(list.generation, 4);
        assert_eq!(list.schema_hash, "sh-1");
        assert_eq!(list.model_hash, "mh-1");
        assert_eq!(list.schemas.len(), 1);
        assert_eq!(list.schemas[0].server, "demo-svc");
        assert_eq!(list.schemas[0].namespace, "demo_svc");
        assert_eq!(list.schemas[0].schema_cedar, "namespace demo_svc {}");

        let err = client
            .list_mcp_schemas()
            .expect_err("403 returns ServerError");
        let err_text = format!("{err} | {err:?}");
        assert!(
            !err_text.contains(SYNTH_AUTH),
            "list_mcp_schemas error leaked auth token: {err_text}"
        );
        assert!(err_text.contains("FORBIDDEN"), "{err_text}");

        let (h1, h2) = server.join().expect("server");
        assert!(
            h1.lines()
                .next()
                .unwrap_or_default()
                .starts_with("GET /v1/schema/mcp "),
            "{h1}"
        );
        assert!(
            h1.to_ascii_lowercase().contains(&format!(
                "authorization: bearer {}",
                SYNTH_AUTH.to_ascii_lowercase()
            )),
            "{h1}"
        );
        assert!(
            h2.lines()
                .next()
                .unwrap_or_default()
                .starts_with("GET /v1/schema/mcp "),
            "{h2}"
        );
    }
}
