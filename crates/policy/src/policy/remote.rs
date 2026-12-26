//! Remote `grimsel` (`dbox-server`) policy authority backend.
//!
//! [`RemoteAuthority`] maps `strands-box-policy` requests and outcomes onto `dbox-proto`
//! Dogwood events, forwards decisions and outcomes over [`PdpClient`], preserves fail-closed
//! semantics on every network or protocol error, propagates IFC / delegation sideband metadata
//! (including four-leg rename `move_id` correlation, post-write new-file inode capture, and
//! `nlink_after_delete`), and maintains a periodic background heartbeat thread.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use dbox_proto::{
    ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_SHELL_EXEC,
    ACTION_SHELL_SPAWN, ACTION_WEBSOCKET_CONNECT, AgentExecutionState, DecideResponse,
    DecisionKind, Event, FS_RESPONSE_RESULT_TYPE, FileObjectMeta, HeartbeatControlDirective,
    HeartbeatRequest, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, PRINCIPAL_TYPE,
    RESOURCE_TYPE, RequestEnvelope, Value, build_event, clamp_len, entity_value,
    normalize_lexical_path,
};

use super::{ExecutionControlHandler, SchemaStage};
use crate::budget::{self, RuntimeCacheGrant};
use crate::dogwood::{RequestSchema, json_value};
use crate::outcome::Delivery;
use crate::pdp_client::{
    ClientError, PdpClient, PdpClientConfig, RecordError, is_residency_gate_blocked,
    redact_secret_tokens,
};
use crate::request::{ActionRequest, FsOperation, Principal, Request, RequestId, RequestLease};
use crate::schema::{
    ActionIdentity, GovernedBox, attr, composed_action_schema, fs_action_id, fs_operation_entity,
    to_cedar_input_request,
};
use crate::{
    Decision, DenyReason, FsResult, McpReply, Outcome, PendingToolResponse, Policy,
    PolicyAttribution, PolicyError, PolicyStagingError, RuleId,
};

const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TERMINATED_TIMEOUT: Duration = Duration::from_millis(1_000);
const MAX_IN_FLIGHT_REQUESTS: usize = 4096;
const HEARTBEAT_MODE: &str = "grimsel-box";
const RESIDENCY_GATE_RULE_ID: &str = "builtin:residency-gate";

/// Maximum regular file size in bytes (4 MiB) streamed into `file_content_sha256` probes.
pub(super) const MAX_HASHED_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for opening a [`PolicyEngine`](crate::PolicyEngine) backed by a remote
/// `grimsel` (`dbox-server`) PDP.
#[derive(Clone)]
pub struct RemoteGrimselConfig {
    /// Base HTTP(S) URL of the remote `grimsel` server (without query or fragment).
    pub url: String,
    /// Agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Policy group / resource identifier (`Box::Resource`).
    pub group_id: String,
    /// Optional scoped bearer token for PDP authentication (`Authorization: Bearer ...`).
    pub auth_token: Option<String>,
    /// Optional default chained-HMAC delegation token attached to decisions and records.
    pub delegation_token: Option<String>,
    /// Optional default task identifier attached to decisions and records.
    pub task_id: Option<String>,
    /// Optional orchestrator conversation identifier reported on heartbeats.
    pub conversation_id: Option<String>,
    /// Optional workload identifier reported on heartbeats (for example `"claude-code"`).
    pub workload: Option<String>,
    /// Interval between background liveness heartbeats (default: 15 seconds, must be > 0).
    pub heartbeat_interval: Duration,
    /// Per-request HTTP timeout for PDP calls (default: 5 seconds).
    pub timeout: Duration,
    /// Whether outcome recording failures surface as errors to callers and during flushes.
    pub strict_record: bool,
}

impl std::fmt::Debug for RemoteGrimselConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteGrimselConfig")
            .field("url", &self.url)
            .field("agent_id", &self.agent_id)
            .field("group_id", &self.group_id)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "delegation_token",
                &self.delegation_token.as_ref().map(|_| "<redacted>"),
            )
            .field("task_id", &self.task_id)
            .field("conversation_id", &self.conversation_id)
            .field("workload", &self.workload)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("timeout", &self.timeout)
            .field("strict_record", &self.strict_record)
            .finish()
    }
}

impl RemoteGrimselConfig {
    /// Creates a [`RemoteGrimselConfig`] with default 15-second heartbeats and 5-second timeout.
    pub fn new(
        url: impl Into<String>,
        agent_id: impl Into<String>,
        group_id: impl Into<String>,
    ) -> Self {
        Self {
            url: url.into(),
            agent_id: agent_id.into(),
            group_id: group_id.into(),
            auth_token: None,
            delegation_token: None,
            task_id: None,
            conversation_id: None,
            workload: None,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            timeout: DEFAULT_REQUEST_TIMEOUT,
            strict_record: false,
        }
    }
}

#[derive(Debug, Clone)]
struct InFlightRequest {
    host_path: Option<PathBuf>,
    reported_path: Option<String>,
    file_meta: Option<FileObjectMeta>,
    file_content_sha256: Option<String>,
    pre_nlink: Option<u64>,
    is_dir: bool,
    move_envelope: Option<RequestEnvelope>,
    linked_source_move_id: Option<String>,
}

#[derive(Default)]
struct InFlightTable {
    entries: BTreeMap<String, InFlightRequest>,
    reserved: usize,
}

impl InFlightTable {
    fn try_reserve(&mut self) -> bool {
        if self.entries.len().saturating_add(self.reserved) >= MAX_IN_FLIGHT_REQUESTS {
            return false;
        }
        self.reserved += 1;
        true
    }

    fn release_reservation(&mut self) {
        self.reserved = self.reserved.saturating_sub(1);
    }

    fn commit(&mut self, request_id: String, entry: InFlightRequest) {
        self.reserved = self.reserved.saturating_sub(1);
        self.entries.insert(request_id, entry);
    }

    fn get(&self, request_id: &str) -> Option<&InFlightRequest> {
        self.entries.get(request_id)
    }

    fn take(&mut self, request_id: &str) -> Option<InFlightRequest> {
        self.entries.remove(request_id)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct RemoteInFlightLease {
    table: Arc<Mutex<InFlightTable>>,
    request_id: String,
}

impl RequestLease for RemoteInFlightLease {}

impl Drop for RemoteInFlightLease {
    fn drop(&mut self) {
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = guard.take(&self.request_id);
    }
}

struct InFlightReservation<'a> {
    table: &'a Arc<Mutex<InFlightTable>>,
    active: bool,
}

impl<'a> InFlightReservation<'a> {
    fn acquire(table: &'a Arc<Mutex<InFlightTable>>) -> Option<Self> {
        let mut guard = table.lock().ok()?;
        if guard.try_reserve() {
            Some(Self {
                table,
                active: true,
            })
        } else {
            None
        }
    }

    fn commit(
        mut self,
        request_id: String,
        entry: InFlightRequest,
    ) -> Result<Arc<dyn RequestLease>, &'static str> {
        self.active = false;
        let mut guard = self
            .table
            .lock()
            .map_err(|_| "in-flight request lock poisoned")?;
        guard.commit(request_id.clone(), entry);
        drop(guard);
        Ok(Arc::new(RemoteInFlightLease {
            table: Arc::clone(self.table),
            request_id,
        }))
    }
}

impl Drop for InFlightReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self
                .table
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.release_reservation();
        }
    }
}

/// Monotonic policy generations observed from decisions and heartbeats.
///
/// Stored as `generation + 1` so `0` represents "not yet observed" while a server's initial
/// generation `0` is recorded as `Some(0)` and still invalidated when generation advances to `1`.
#[derive(Default)]
struct PolicyGenerations {
    /// Latest generation returned by `/v1/decide` (encoded as `generation + 1`), reported back on
    /// heartbeats.
    evaluated: AtomicU64,
    /// Latest generation returned by either `/v1/decide` or `/v1/agents/heartbeat` (encoded as
    /// `generation + 1`).
    server: AtomicU64,
}

impl PolicyGenerations {
    fn encode(generation: u64) -> u64 {
        generation.saturating_add(1)
    }

    fn decode(encoded: u64) -> Option<u64> {
        encoded.checked_sub(1)
    }

    fn record_decision(&self, generation: u64) {
        let encoded = Self::encode(generation);
        self.evaluated.fetch_max(encoded, Ordering::AcqRel);
        self.server.fetch_max(encoded, Ordering::AcqRel);
    }

    fn record_server(&self, generation: u64) {
        self.server
            .fetch_max(Self::encode(generation), Ordering::AcqRel);
    }

    fn evaluated(&self) -> Option<u64> {
        Self::decode(self.evaluated.load(Ordering::Acquire))
    }

    fn server(&self) -> Option<u64> {
        Self::decode(self.server.load(Ordering::Acquire))
    }
}

struct RemoteServerSchema {
    fragment: Arc<str>,
    request_schema: Arc<RequestSchema>,
}

/// Maximum heartbeat polling interval once the server indicates a governed or suspended workspace.
const GOVERNED_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct HeartbeatSignal {
    stopped: bool,
    wake: bool,
}

#[derive(Default)]
struct ExecutionControlSlot {
    handler: Option<Arc<dyn ExecutionControlHandler>>,
    pending_directive: Option<HeartbeatControlDirective>,
}

struct ExecutionControlState {
    residency_suspended: AtomicBool,
    acked_fence_seq: AtomicU64,
    current_state: Mutex<AgentExecutionState>,
    slot: Mutex<ExecutionControlSlot>,
}

impl Default for ExecutionControlState {
    fn default() -> Self {
        Self {
            residency_suspended: AtomicBool::new(false),
            acked_fence_seq: AtomicU64::new(0),
            current_state: Mutex::new(AgentExecutionState::Running),
            slot: Mutex::new(ExecutionControlSlot::default()),
        }
    }
}

impl ExecutionControlState {
    fn set_acked_fence(&self, fence_seq: u64) {
        self.acked_fence_seq
            .fetch_max(fence_seq.saturating_add(1), Ordering::AcqRel);
    }

    fn acked_fence(&self) -> Option<u64> {
        self.acked_fence_seq
            .load(Ordering::Acquire)
            .checked_sub(1)
    }

    fn is_residency_suspended(&self) -> bool {
        self.residency_suspended.load(Ordering::Acquire)
    }

    fn reported_state(&self) -> AgentExecutionState {
        let recorded = *self
            .current_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if recorded == AgentExecutionState::Error {
            return AgentExecutionState::Error;
        }
        let handler = self
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handler
            .clone();
        match handler {
            Some(handler) => handler.current_execution_state(),
            None => recorded,
        }
    }

    fn clear_handler(&self) {
        self.slot.lock().unwrap_or_else(|e| e.into_inner()).handler = None;
    }

    fn apply_directive(
        &self,
        client: &PdpClient,
        directive: HeartbeatControlDirective,
    ) -> bool {
        let handler = {
            let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            let acked = self.acked_fence();
            let current = *self
                .current_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let has_pending = slot.pending_directive.is_some();
            if acked.is_some_and(|seq| seq > directive.fence_seq) {
                return false;
            }
            if acked == Some(directive.fence_seq)
                && !has_pending
                && (current == directive.desired_execution_state
                    || current == AgentExecutionState::Error)
            {
                return false;
            }
            match directive.desired_execution_state {
                AgentExecutionState::Suspended => {
                    // Step 1: engage fail-closed residency gate before touching the handler.
                    self.residency_suspended.store(true, Ordering::Release);
                    client.set_residency_suspended(true);
                    match slot.handler.clone() {
                        Some(handler) => handler,
                        None => {
                            if slot
                                .pending_directive
                                .as_ref()
                                .is_none_or(|old| directive.fence_seq >= old.fence_seq)
                            {
                                slot.pending_directive = Some(directive);
                            }
                            return false;
                        }
                    }
                }
                AgentExecutionState::Running => match slot.handler.clone() {
                    Some(handler) => handler,
                    None => {
                        if !self.is_residency_suspended() {
                            slot.pending_directive = None;
                            *self
                                .current_state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = AgentExecutionState::Running;
                            self.set_acked_fence(directive.fence_seq);
                            return true;
                        }
                        if slot
                            .pending_directive
                            .as_ref()
                            .is_none_or(|old| directive.fence_seq >= old.fence_seq)
                        {
                            slot.pending_directive = Some(directive);
                        }
                        return false;
                    }
                },
                AgentExecutionState::Terminated | AgentExecutionState::Error => {
                    diagnostics::diag!(
                        warning,
                        "ignoring unsupported desired execution state {:?} at fence {}",
                        directive.desired_execution_state,
                        directive.fence_seq
                    );
                    return false;
                }
            }
        };

        match directive.desired_execution_state {
            AgentExecutionState::Suspended => {
                match handler.apply_execution_state(
                    AgentExecutionState::Suspended,
                    directive.fence_seq,
                ) {
                    Ok(actual) => {
                        let keep_suspended = actual != AgentExecutionState::Running;
                        self.residency_suspended
                            .store(keep_suspended, Ordering::Release);
                        client.set_residency_suspended(keep_suspended);
                        *self
                            .current_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = actual;
                        self.set_acked_fence(directive.fence_seq);
                        true
                    }
                    Err(err) => {
                        diagnostics::diag!(
                            warning,
                            "execution control failed to suspend at fence {}: {err}",
                            directive.fence_seq
                        );
                        self.residency_suspended.store(true, Ordering::Release);
                        client.set_residency_suspended(true);
                        *self
                            .current_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = AgentExecutionState::Error;
                        self.set_acked_fence(directive.fence_seq);
                        true
                    }
                }
            }
            AgentExecutionState::Running => {
                match handler
                    .apply_execution_state(AgentExecutionState::Running, directive.fence_seq)
                {
                    Ok(AgentExecutionState::Running) => {
                        *self
                            .current_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = AgentExecutionState::Running;
                        self.set_acked_fence(directive.fence_seq);
                        self.residency_suspended.store(false, Ordering::Release);
                        client.set_residency_suspended(false);
                        if let Err(err) = client.flush_pending_records_now() {
                            diagnostics::diag!(
                                warning,
                                "failed to replay pending audit records after resume: {}",
                                client.redact(&err.to_string())
                            );
                        }
                        true
                    }
                    Ok(other) => {
                        diagnostics::diag!(
                            warning,
                            "execution control returned unexpected state {other:?} on resume at fence {}",
                            directive.fence_seq
                        );
                        self.residency_suspended.store(true, Ordering::Release);
                        client.set_residency_suspended(true);
                        *self
                            .current_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = AgentExecutionState::Error;
                        self.set_acked_fence(directive.fence_seq);
                        true
                    }
                    Err(err) => {
                        diagnostics::diag!(
                            warning,
                            "execution control failed to resume at fence {}: {err}",
                            directive.fence_seq
                        );
                        self.residency_suspended.store(true, Ordering::Release);
                        client.set_residency_suspended(true);
                        *self
                            .current_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = AgentExecutionState::Error;
                        self.set_acked_fence(directive.fence_seq);
                        true
                    }
                }
            }
            AgentExecutionState::Terminated | AgentExecutionState::Error => false,
        }
    }
}

/// Remote policy authority delegating decisions, history recording, IFC, and heartbeats to
/// `grimsel`.
pub(super) struct RemoteAuthority {
    client: PdpClient,
    identity: NodeIdentity,
    instance_id: String,
    host: Option<String>,
    pid: Option<u32>,
    conversation_id: Option<String>,
    workload: Option<String>,
    request_scope: Arc<()>,
    in_flight: Arc<Mutex<InFlightTable>>,
    mcp_schemas: RwLock<BTreeMap<String, Arc<RemoteServerSchema>>>,
    host_mount_roots: RwLock<Option<(Vec<String>, Vec<String>)>>,
    log_only: bool,
    generations: Arc<PolicyGenerations>,
    exec_state: Arc<ExecutionControlState>,
    heartbeat_signal: Arc<(Mutex<HeartbeatSignal>, Condvar)>,
    heartbeat_thread: Mutex<Option<JoinHandle<()>>>,
    shutdown_done: AtomicBool,
}

impl RemoteAuthority {
    pub(super) fn open(config: RemoteGrimselConfig) -> Result<Self, PolicyError> {
        if config.heartbeat_interval.is_zero() {
            return Err(PolicyError::Evaluation(
                "remote grimsel heartbeat_interval must be positive".to_string(),
            ));
        }
        if config.timeout.is_zero() {
            return Err(PolicyError::Evaluation(
                "remote grimsel timeout must be positive".to_string(),
            ));
        }
        let identity = NodeIdentity::new(config.agent_id, config.group_id);
        identity.validate().map_err(|reason| {
            PolicyError::Evaluation(format!("invalid grimsel identity: {reason}"))
        })?;

        let auth_token_for_redact = config.auth_token.clone();
        let deleg_token_for_redact = config.delegation_token.clone();
        let client = PdpClient::new(PdpClientConfig {
            base_url: config.url,
            timeout: config.timeout,
            strict_record: config.strict_record,
            auth_token: config.auth_token,
        })
        .map_err(|err| {
            PolicyError::Evaluation(redact_secret_tokens(
                &err.to_string(),
                &[
                    auth_token_for_redact.as_deref(),
                    deleg_token_for_redact.as_deref(),
                ],
            ))
        })?;

        client.set_delegation_token(config.delegation_token);
        client.set_task_id(config.task_id);

        let instance_id = format!("gbox-{}-{:016x}", std::process::id(), client.instance_nonce());
        let host = detect_hostname();
        let pid = Some(std::process::id());
        let generations = Arc::new(PolicyGenerations::default());
        let exec_state = Arc::new(ExecutionControlState::default());
        let heartbeat_signal = Arc::new((Mutex::new(HeartbeatSignal::default()), Condvar::new()));
        {
            let wake_signal = Arc::clone(&heartbeat_signal);
            client.set_residency_gate_wake(Arc::new(move || {
                wake_heartbeat_signal(&wake_signal);
            }));
        }
        let heartbeat_thread = spawn_heartbeat_thread(
            client.clone(),
            identity.clone(),
            instance_id.clone(),
            host.clone(),
            pid,
            config.conversation_id.clone(),
            config.workload.clone(),
            config.heartbeat_interval,
            Arc::clone(&generations),
            Arc::clone(&exec_state),
            Arc::clone(&heartbeat_signal),
        );

        Ok(Self {
            client,
            identity,
            instance_id,
            host,
            pid,
            conversation_id: config.conversation_id,
            workload: config.workload,
            request_scope: Arc::new(()),
            in_flight: Arc::new(Mutex::new(InFlightTable::default())),
            mcp_schemas: RwLock::new(BTreeMap::new()),
            host_mount_roots: RwLock::new(None),
            log_only: false,
            generations,
            exec_state,
            heartbeat_signal,
            heartbeat_thread: Mutex::new(heartbeat_thread),
            shutdown_done: AtomicBool::new(false),
        })
    }

    pub(super) fn set_log_only(&mut self) {
        self.log_only = true;
    }

    #[cfg(any(feature = "egress-adapter", feature = "shell-adapter"))]
    pub(super) fn strict_record(&self) -> bool {
        self.client.strict_record()
    }

    #[cfg(test)]
    pub(super) fn in_flight_len(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub(super) fn is_residency_suspended(&self) -> bool {
        self.exec_state.is_residency_suspended()
    }

    pub(super) fn set_execution_control_handler(&self, handler: Arc<dyn ExecutionControlHandler>) {
        let pending = {
            let mut slot = self
                .exec_state
                .slot
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            slot.handler = Some(handler);
            slot.pending_directive.take()
        };
        if let Some(directive) = pending
            && self.exec_state.apply_directive(&self.client, directive)
        {
            wake_heartbeat_signal(&self.heartbeat_signal);
        }
    }

    pub(super) fn set_host_mount_roots(
        &self,
        readable_mounts: Vec<String>,
        writable_mounts: Vec<String>,
    ) {
        let readable = normalize_mount_roots(readable_mounts);
        let writable = normalize_mount_roots(writable_mounts);
        *self
            .host_mount_roots
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some((readable, writable));
    }

    fn shell_spawn_mount_envelope(&self) -> Option<RequestEnvelope> {
        let (readable, writable) = self
            .host_mount_roots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        Some(RequestEnvelope {
            readable_mounts: Some(readable),
            writable_mounts: Some(writable),
            ..Default::default()
        })
    }

    pub(super) fn wait_in_flight_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let empty = {
                let table = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
                table.entries.is_empty() && table.reserved == 0
            };
            if empty {
                return true;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            thread::sleep(remaining.min(Duration::from_millis(2)));
        }
    }

    fn wake_heartbeat(&self) {
        wake_heartbeat_signal(&self.heartbeat_signal);
    }

    fn maybe_wake_for_residency_gate_response(&self, resp: &DecideResponse) {
        let hit_gate = resp
            .determining_policies
            .iter()
            .any(|info| info.id == RESIDENCY_GATE_RULE_ID)
            || resp
                .errors
                .iter()
                .any(|err| err.contains(dbox_proto::error_code::RESIDENCY_GATE_BLOCKED));
        if hit_gate {
            self.wake_heartbeat();
        }
    }

    pub(super) fn shutdown(&self) {
        if self.shutdown_done.swap(true, Ordering::AcqRel) {
            return;
        }
        let (lock, cvar) = &*self.heartbeat_signal;
        {
            let mut signal = lock.lock().unwrap_or_else(|e| e.into_inner());
            signal.stopped = true;
            cvar.notify_all();
        }
        let handle = self
            .heartbeat_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        self.client.clear_residency_gate_wake();
        self.client.flush_indeterminate(SHUTDOWN_FLUSH_TIMEOUT);
        let req = HeartbeatRequest {
            agent_id: self.identity.agent_id.clone(),
            group_id: self.identity.group_id.clone(),
            instance_id: Some(self.instance_id.clone()),
            mode: HEARTBEAT_MODE.to_string(),
            host: self.host.clone(),
            pid: self.pid,
            conversation_id: self.conversation_id.clone(),
            workload: self.workload.clone(),
            policy_generation: self.generations.evaluated(),
            labels: BTreeMap::new(),
            execution_state: Some(AgentExecutionState::Terminated),
            acked_fence_seq: self.exec_state.acked_fence(),
        };
        if let Err(err) = self
            .client
            .send_heartbeat_with_timeout(&req, SHUTDOWN_TERMINATED_TIMEOUT)
        {
            diagnostics::diag!(
                warning,
                "failed to send terminal grimsel heartbeat: {}",
                self.client.redact(&err.to_string())
            );
        }
        self.exec_state.clear_handler();
    }

    pub(super) fn next_request_id(&self, prefix: &str) -> String {
        self.client.next_request_id(prefix)
    }

    pub(super) fn decide(
        &self,
        _governed: &GovernedBox,
        _principal: &Principal,
        request: ActionRequest<'_>,
    ) -> (Decision, Option<RequestId>) {
        match request {
            ActionRequest::Request(request) => self.decide_with_envelope(request, None, None),
            ActionRequest::Grammar(_) => {
                diagnostics::diag!(
                    P0202,
                    "remote grimsel mode does not support local tool grammar actions; denying"
                );
                (Decision::no_match(), None)
            }
        }
    }

    /// Evaluates one [`Request`] with an optional explicit [`RequestEnvelope`] and optional
    /// linked source-move request ID (used by four-leg rename correlation).
    pub(super) fn decide_with_envelope(
        &self,
        request: &Request<'_>,
        override_envelope: Option<RequestEnvelope>,
        linked_source_move_id: Option<String>,
    ) -> (Decision, Option<RequestId>) {
        let (decision, request_id, _) =
            self.decide_with_grant(request, override_envelope, linked_source_move_id);
        (decision, request_id)
    }

    /// The latest policy generation any remote response reported, or `None` before the first.
    pub(super) fn last_generation(&self) -> Option<u64> {
        self.generations.server()
    }

    /// Evaluates one [`Request`] like [`RemoteAuthority::decide_with_envelope`], also returning
    /// the authority's read-only runtime cache grant for an allowed decision that carries one.
    pub(super) fn decide_with_grant(
        &self,
        request: &Request<'_>,
        override_envelope: Option<RequestEnvelope>,
        linked_source_move_id: Option<String>,
    ) -> (Decision, Option<RequestId>, Option<RuntimeCacheGrant>) {
        if self.exec_state.is_residency_suspended() {
            return (
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    rule: RuleId::from_engine(RESIDENCY_GATE_RULE_ID.to_string()),
                    attribution: Vec::new(),
                    resource: String::new(),
                },
                None,
                None,
            );
        }
        // Only filesystem requests carry host-path, inode, nlink, or rename-correlation metadata
        // across `decide` -> `record`; non-filesystem requests (such as DNS `Connect`, `Http`,
        // `McpCall`, `ShellExec`, `ShellSpawn`) must never consume `InFlightTable` capacity.
        let reservation = if matches!(request, Request::Fs { .. }) {
            match InFlightReservation::acquire(&self.in_flight) {
                Some(reservation) => Some(reservation),
                None => {
                    diagnostics::diag!(
                        P0202,
                        "remote grimsel in-flight request table at capacity ({MAX_IN_FLIGHT_REQUESTS}); failing closed"
                    );
                    return (Decision::internal_fault(), None, None);
                }
            }
        } else {
            None
        };

        let remote_request_id = self.client.next_request_id(&self.identity.agent_id);
        let (event, mut in_flight, derived_envelope) = match self.build_request_event(
            request,
            &remote_request_id,
            override_envelope.is_none(),
        ) {
            Ok(built) => built,
            Err(reason) => {
                diagnostics::diag!(P0202, "invalid remote request path: {reason}; denying");
                return (Decision::internal_fault(), None, None);
            }
        };
        if let Some(ref mut entry) = in_flight {
            entry.linked_source_move_id = linked_source_move_id;
        }

        let envelope = match override_envelope {
            Some(mut explicit) => {
                if let Some(derived) = derived_envelope {
                    if explicit.readable_mounts.is_none() {
                        explicit.readable_mounts = derived.readable_mounts;
                    }
                    if explicit.writable_mounts.is_none() {
                        explicit.writable_mounts = derived.writable_mounts;
                    }
                }
                if let Some(ref mut entry) = in_flight {
                    if explicit.move_id.is_some() {
                        entry.file_meta = explicit.file_meta;
                        entry.move_envelope = Some(explicit.clone());
                    } else if explicit.file_meta.is_some() {
                        entry.file_meta = explicit.file_meta;
                    }
                    entry.file_content_sha256 = explicit.file_content_sha256.clone();
                }
                Some(explicit)
            }
            None => derived_envelope,
        };

        let deadline = budget::call_deadline();
        match self
            .client
            .decide_with_envelope_until(&event, envelope, deadline)
        {
            Ok(resp) => {
                self.maybe_wake_for_residency_gate_response(&resp);
                let grant = (resp.ro_runtime_cacheable
                    && resp.decision == DecisionKind::Allow
                    && resp.errors.is_empty()
                    && !self.exec_state.is_residency_suspended())
                .then(|| RuntimeCacheGrant {
                    generation: resp.generation,
                    policy_hash: resp.policy_hash.clone(),
                });
                let (decision, request_id) =
                    self.map_decide_response(resp, remote_request_id, in_flight, reservation);
                let grant = grant.filter(|_| {
                    matches!(
                        decision,
                        Decision::Allow {
                            would_deny: None,
                            ..
                        }
                    )
                });
                (decision, request_id, grant)
            }
            Err(err) => {
                if is_residency_gate_blocked(&err) {
                    self.wake_heartbeat();
                }
                if deadline.is_some() && matches!(err, ClientError::Timeout(_)) {
                    budget::note_timeout();
                }
                let err_msg = self.client.redact(&err.to_string());
                diagnostics::diag!(P0202, "remote grimsel decision failed: {err_msg}; denying");
                (Decision::internal_fault(), None, None)
            }
        }
    }

    /// Discards an unused in-flight entry (for example when a later rename leg is denied).
    pub(super) fn discard_in_flight(&self, request_id: &RequestId) {
        let mut table = self
            .in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = table.take(request_id.as_str());
    }

    pub(super) fn record(
        &self,
        _governed: &GovernedBox,
        _principal: &Principal,
        request_id: &RequestId,
        outcome: &Outcome<'_>,
    ) -> Result<(), PolicyError> {
        if !request_id.belongs_to(&self.request_scope) {
            return Err(PolicyError::Evaluation(
                "request identifier belongs to a different opened policy history".to_string(),
            ));
        }

        // Only filesystem outcomes read or mutate `InFlightTable`. Preserve metadata on
        // intermediate `DescriptorIssued` reports while `request_id` stays alive so a subsequent
        // terminal `Completed` call can re-probe `(dev, inode)`; once the last `RequestId` clone
        // drops, `RemoteInFlightLease::drop` automatically releases the slot.
        let in_flight = match outcome {
            Outcome::Fs { result, .. } => {
                let preserve_in_flight = matches!(result, FsResult::DescriptorIssued);
                let mut table = self.in_flight.lock().map_err(|_| {
                    PolicyError::Evaluation("in-flight request lock poisoned".to_string())
                })?;
                if preserve_in_flight {
                    table.get(request_id.as_str()).cloned()
                } else {
                    let entry = table.take(request_id.as_str());
                    if let Some(ref e) = entry
                        && let Some(ref leg1_id) = e.linked_source_move_id
                    {
                        let _ = table.take(leg1_id);
                    }
                    entry
                }
            }
            _ => None,
        };

        let (event, envelope, is_indeterminate) =
            self.build_outcome_event(request_id.as_str(), outcome, in_flight.as_ref())?;

        if is_indeterminate {
            self.client
                .enqueue_indeterminate_with_envelope(event, envelope);
            return Ok(());
        }

        match self.client.record_with_envelope_detailed_until(
            &event,
            envelope,
            budget::call_deadline(),
        ) {
            Ok(_) => Ok(()),
            Err(RecordError::Buffered(err)) => {
                if is_residency_gate_blocked(&err) {
                    self.wake_heartbeat();
                }
                Err(PolicyError::OutcomeKept(
                    self.client.redact(&err.to_string()),
                ))
            }
            Err(RecordError::QueueOverflow(err)) => Err(PolicyError::Evaluation(format!(
                "remote audit queue overflow; outcome dropped: {}",
                self.client.redact(&err.to_string())
            ))),
            Err(RecordError::Permanent(err)) => Err(PolicyError::Evaluation(format!(
                "remote outcome permanently rejected: {}",
                self.client.redact(&err.to_string())
            ))),
        }
    }

    pub(super) fn reload(&self, _sources: &[Policy]) -> Result<(), PolicyStagingError> {
        diagnostics::diag!(
            note,
            "remote grimsel policy is managed by grimsel; local reload is a read-only no-op"
        );
        Ok(())
    }

    fn cache_mcp_schema(
        &self,
        server: &str,
        fragment: String,
        action_schema: crate::schema::ActionSchema,
    ) -> SchemaStage {
        let compiled = Arc::new(RemoteServerSchema {
            fragment: Arc::from(fragment),
            request_schema: Arc::new(RequestSchema::from(action_schema)),
        });
        let mut guard = self
            .mcp_schemas
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(server.to_string(), compiled);
        SchemaStage::Accepted {
            authority_ready: true,
        }
    }

    pub(super) fn stage_mcp_schema(
        &self,
        server: &str,
        fragment: String,
    ) -> Result<SchemaStage, PolicyStagingError> {
        if let Err(error) =
            crate::mcp_schema::validate_mcp_schema_composition(&[(server, &fragment)])
        {
            return Ok(SchemaStage::Rejected {
                reason: error.to_string(),
            });
        }
        let action_schema = match composed_action_schema(&[], std::slice::from_ref(&fragment)) {
            Ok(schema) => schema,
            Err(error) => {
                return Ok(SchemaStage::Rejected {
                    reason: error.to_string(),
                });
            }
        };
        let expected_generation = match self.client.list_mcp_schemas() {
            Ok(list) => {
                if let Some(existing) = list.schemas.iter().find(|entry| entry.server == server)
                    && mcp_schemas_semantically_equal(&existing.schema_cedar, &fragment)
                {
                    return Ok(self.cache_mcp_schema(server, fragment, action_schema));
                }
                Some(list.generation)
            }
            Err(ClientError::ServerError { status: 404, .. }) => None,
            Err(error) => {
                return Ok(SchemaStage::Rejected {
                    reason: format!(
                        "failed to inspect remote MCP schemas before staging {server:?}: {}",
                        self.client.redact(&error.to_string())
                    ),
                });
            }
        };
        if let Err(error) =
            self.client
                .put_mcp_schema_if_generation(server, &fragment, expected_generation)
        {
            return Ok(SchemaStage::Rejected {
                reason: self.client.redact(&error.to_string()),
            });
        }
        Ok(self.cache_mcp_schema(server, fragment, action_schema))
    }

    pub(super) fn finish_mcp_discovery(&self) -> Result<Vec<String>, PolicyStagingError> {
        Ok(Vec::new())
    }

    pub(super) fn refine_tool_call(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
    ) -> (Decision, Option<PendingToolResponse>) {
        let Request::McpCall { server, .. } = request else {
            return (Decision::internal_fault(), None);
        };
        let schema = self
            .mcp_schemas
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(*server)
            .map(|entry| Arc::clone(&entry.request_schema));
        match schema {
            Some(schema) => {
                self.refine_tool_call_in_schema(governed, principal, request, identity, &schema)
            }
            None => {
                diagnostics::diag!(
                    P0202,
                    "remote MCP server {server:?} has no staged tool schema; denying"
                );
                (Decision::internal_fault(), None)
            }
        }
    }

    pub(super) fn refine_tool_call_with_schema(
        &self,
        governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
        server: &str,
        fragment: &Arc<str>,
    ) -> (Decision, Option<PendingToolResponse>) {
        let cached = self
            .mcp_schemas
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(server)
            .filter(|entry| entry.fragment.as_ref() == fragment.as_ref())
            .map(|entry| Arc::clone(&entry.request_schema));
        let schema = match cached {
            Some(schema) => schema,
            None => match composed_action_schema(&[], &[fragment.to_string()]) {
                Ok(action_schema) => Arc::new(RequestSchema::from(action_schema)),
                Err(error) => {
                    diagnostics::diag!(
                        P0202,
                        "remote MCP schema compilation failed: {error}; denying"
                    );
                    return (Decision::internal_fault(), None);
                }
            },
        };
        self.refine_tool_call_in_schema(governed, principal, request, identity, &schema)
    }

    fn refine_tool_call_in_schema(
        &self,
        _governed: &GovernedBox,
        principal: &Principal,
        request: &Request<'_>,
        identity: &ActionIdentity,
        request_schema: &RequestSchema,
    ) -> (Decision, Option<PendingToolResponse>) {
        let (
            Request::McpCall {
                arguments: Some(arguments),
                ..
            },
            ActionIdentity::McpTool { namespace, tool },
        ) = (request, identity)
        else {
            return (Decision::internal_fault(), None);
        };
        let Ok(action) = identity.cedar_uid() else {
            return (Decision::internal_fault(), None);
        };
        if !request_schema.declares_tool_action(&action) {
            return (Decision::no_match(), None);
        }
        let conformed = match request_schema.tool_inputs().conform(&action, arguments) {
            Ok(Some(conformed)) => conformed,
            Ok(None) => (*arguments).clone(),
            Err(error) => {
                diagnostics::diag!(
                    P0202,
                    "remote MCP tool arguments failed schema conformance: {error}; denying"
                );
                return (Decision::internal_fault(), None);
            }
        };
        if let Err(error) =
            to_cedar_input_request(principal, identity, &conformed, request_schema.cedar())
        {
            diagnostics::diag!(
                P0202,
                "remote MCP tool arguments failed Cedar validation: {error}; denying"
            );
            return (Decision::internal_fault(), None);
        }

        let remote_request_id = self.client.next_request_id(&self.identity.agent_id);
        let input_value = json_value(&conformed);
        let event = build_tool_event(
            &self.identity,
            namespace,
            tool,
            KIND_REQUEST,
            &remote_request_id,
            &input_value,
            None,
        );

        if self.exec_state.is_residency_suspended() {
            return (
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    rule: RuleId::from_engine(RESIDENCY_GATE_RULE_ID.to_string()),
                    attribution: Vec::new(),
                    resource: String::new(),
                },
                None,
            );
        }
        let deadline = budget::call_deadline();
        match self
            .client
            .decide_with_envelope_until(&event, None, deadline)
        {
            Ok(resp) => {
                self.maybe_wake_for_residency_gate_response(&resp);
                let (decision, request_id) =
                    self.map_decide_response(resp, remote_request_id, None, None);
                let pending = request_id.filter(|_| decision.is_allow()).map(|id| {
                    request_schema.pending_tool_response(id, identity.clone(), input_value)
                });
                (decision, pending)
            }
            Err(err) => {
                if is_residency_gate_blocked(&err) {
                    self.wake_heartbeat();
                }
                if deadline.is_some() && matches!(err, ClientError::Timeout(_)) {
                    budget::note_timeout();
                }
                let err_msg = self.client.redact(&err.to_string());
                diagnostics::diag!(
                    P0202,
                    "remote grimsel per-tool decision failed: {err_msg}; denying"
                );
                (Decision::internal_fault(), None)
            }
        }
    }

    pub(super) fn record_tool_response(
        &self,
        response: PendingToolResponse,
        reply: McpReply,
        structured: Option<&serde_json::Value>,
        outcome: Option<&str>,
        content_sha256: Option<&str>,
        scope: Option<&str>,
    ) -> Result<(), PolicyError> {
        let crate::outcome::PendingToolResponseData {
            request_id,
            identity,
            input,
            output_schema,
            ..
        } = *response.0;
        if !request_id.belongs_to(&self.request_scope) {
            return Err(PolicyError::Evaluation(
                "request identifier belongs to a different opened policy history".to_string(),
            ));
        }
        let ActionIdentity::McpTool { namespace, tool } = &identity else {
            return Err(PolicyError::Evaluation(
                "pending tool response does not name an MCP tool action".to_string(),
            ));
        };

        let (kind, output) = if reply != McpReply::Result {
            (KIND_ERROR, None)
        } else {
            let mut fields = BTreeMap::new();
            fields.insert(
                attr::REPLY.to_string(),
                Value::String(reply.eid().to_string()),
            );
            if reply == McpReply::Result {
                fields.insert(
                    attr::OUTCOME.to_string(),
                    Value::String(outcome.unwrap_or("ok").to_string()),
                );
                if let Some(sha) = content_sha256 {
                    fields.insert(
                        attr::CONTENT_SHA256.to_string(),
                        Value::String(sha.to_string()),
                    );
                }
                if let Some(scope) = scope {
                    fields.insert(attr::SCOPE.to_string(), Value::String(scope.to_string()));
                }
                if let Some(structured) = structured
                    && let Some(projected) = identity
                        .cedar_uid()
                        .ok()
                        .and_then(|action| output_schema.project_output(&action, structured))
                {
                    fields.insert(attr::STRUCTURED.to_string(), json_value(&projected));
                }
            }
            (KIND_RESPONSE, Some(Value::Object(fields)))
        };

        let event = build_tool_event(
            &self.identity,
            namespace,
            tool,
            kind,
            request_id.as_str(),
            &input,
            output,
        );

        match self
            .client
            .record_with_envelope_detailed_until(&event, None, budget::call_deadline())
        {
            Ok(_) => Ok(()),
            Err(RecordError::Buffered(err)) => {
                if is_residency_gate_blocked(&err) {
                    self.wake_heartbeat();
                }
                Err(PolicyError::OutcomeKept(
                    self.client.redact(&err.to_string()),
                ))
            }
            Err(RecordError::QueueOverflow(err)) => Err(PolicyError::Evaluation(format!(
                "remote audit queue overflow; outcome dropped: {}",
                self.client.redact(&err.to_string())
            ))),
            Err(RecordError::Permanent(err)) => Err(PolicyError::Evaluation(format!(
                "remote outcome permanently rejected: {}",
                self.client.redact(&err.to_string())
            ))),
        }
    }

    pub(super) fn record_response(
        &self,
        _identity: &ActionIdentity,
        _input: &serde_json::Value,
        _request_id: &RequestId,
        _status: i32,
    ) -> Result<(), PolicyError> {
        Ok(())
    }

    fn map_decide_response(
        &self,
        resp: DecideResponse,
        remote_request_id: String,
        in_flight: Option<InFlightRequest>,
        reservation: Option<InFlightReservation<'_>>,
    ) -> (Decision, Option<RequestId>) {
        self.generations.record_decision(resp.generation);

        let attribution: Vec<PolicyAttribution> = resp
            .determining_policies
            .iter()
            .map(|info| PolicyAttribution {
                token: format!("{}@{}", info.id, info.revision),
                rule: RuleId::from_engine(info.id.clone()),
                annotation_id: Some(info.id.clone()),
                description: None,
            })
            .collect();

        let rule = attribution
            .first()
            .map(|entry| entry.rule.clone())
            .unwrap_or_else(RuleId::default_deny);

        let issue_request_id = |remote_request_id: String,
                                in_flight: Option<InFlightRequest>,
                                reservation: Option<InFlightReservation<'_>>|
         -> Result<RequestId, &'static str> {
            match (reservation, in_flight) {
                (Some(reservation), Some(entry)) => {
                    let lease = reservation.commit(remote_request_id.clone(), entry)?;
                    Ok(RequestId::from_remote_with_lease(
                        &self.request_scope,
                        remote_request_id,
                        lease,
                    ))
                }
                _ => Ok(RequestId::from_remote(
                    &self.request_scope,
                    remote_request_id,
                )),
            }
        };

        match resp.decision {
            DecisionKind::Allow => {
                if !resp.errors.is_empty() {
                    let joined = self.client.redact(&resp.errors.join("; "));
                    diagnostics::diag!(
                        P0201,
                        "remote grimsel returned allow with evaluation errors: {joined}; denying"
                    );
                    return (
                        Decision::Deny {
                            reason: DenyReason::InternalFault,
                            rule: RuleId::default_deny(),
                            attribution,
                            resource: String::new(),
                        },
                        None,
                    );
                }
                let request_id = match issue_request_id(remote_request_id, in_flight, reservation) {
                    Ok(id) => id,
                    Err(err) => {
                        diagnostics::diag!(
                            P0202,
                            "remote grimsel in-flight commit failed: {err}; denying"
                        );
                        return (Decision::internal_fault(), None);
                    }
                };
                (
                    Decision::Allow {
                        rule,
                        attribution,
                        resource: String::new(),
                        would_deny: None,
                    },
                    Some(request_id),
                )
            }
            DecisionKind::Deny => {
                // HTTP 200 business denials (such as IFC, delegation, quarantine, or egress budget
                // enforcement) populate `determining_policies` alongside explanatory `errors`.
                // Treat only error-bearing denials with no determining policy as `InternalFault`.
                if attribution.is_empty() && !resp.errors.is_empty() {
                    let joined = self.client.redact(&resp.errors.join("; "));
                    diagnostics::diag!(
                        P0201,
                        "remote grimsel evaluation failed: {joined}; denying"
                    );
                    return (
                        Decision::Deny {
                            reason: DenyReason::InternalFault,
                            rule: RuleId::default_deny(),
                            attribution,
                            resource: String::new(),
                        },
                        None,
                    );
                }
                let reason = if attribution.is_empty() {
                    DenyReason::NoMatch
                } else {
                    DenyReason::Forbidden
                };
                let decision = Decision::Deny {
                    reason,
                    rule,
                    attribution,
                    resource: String::new(),
                };
                if self.log_only {
                    let request_id =
                        match issue_request_id(remote_request_id, in_flight, reservation) {
                            Ok(id) => id,
                            Err(err) => {
                                diagnostics::diag!(
                                    P0202,
                                    "remote grimsel in-flight commit failed: {err}; denying"
                                );
                                return (Decision::internal_fault(), None);
                            }
                        };
                    (decision.unenforced_when(true, true), Some(request_id))
                } else {
                    (decision, None)
                }
            }
        }
    }

    fn build_request_event(
        &self,
        request: &Request<'_>,
        request_id: &str,
        hash_read_content: bool,
    ) -> Result<
        (
            dbox_proto::Event,
            Option<InFlightRequest>,
            Option<RequestEnvelope>,
        ),
        String,
    > {
        let mut in_flight = None;
        let mut envelope = None;

        let (action, inputs) = match request {
            Request::Fs { path, operation } => {
                let normalized = normalize_fs_path(&path.reported())?;
                let follow = should_follow_symlinks(*operation);
                let (probed, file_content_sha256) =
                    if hash_read_content && matches!(operation, FsOperation::ReadContent) {
                        probe_file_meta_and_sha256(path.as_path(), follow)
                    } else {
                        (probe_file_meta(path.as_path(), follow), None)
                    };
                let file_meta = probed.map(|meta| meta.file_meta);
                let pre_nlink =
                    matches!(operation, FsOperation::RemoveFile | FsOperation::RemoveDir)
                        .then(|| probed.map(|meta| meta.nlink))
                        .flatten();

                in_flight = Some(InFlightRequest {
                    host_path: Some(path.as_path().to_path_buf()),
                    reported_path: Some(normalized.clone()),
                    file_meta,
                    file_content_sha256: file_content_sha256.clone(),
                    pre_nlink,
                    is_dir: matches!(operation, FsOperation::RemoveDir)
                        || probed.is_some_and(|meta| meta.is_dir),
                    move_envelope: None,
                    linked_source_move_id: None,
                });
                let derived = RequestEnvelope {
                    file_meta,
                    file_content_sha256,
                    ..Default::default()
                };
                if !derived.is_empty() {
                    envelope = Some(derived);
                }

                (
                    fs_action_id(*operation),
                    vec![
                        (attr::PATH, Value::String(normalized)),
                        (attr::OPERATION, fs_operation_value(*operation)),
                    ],
                )
            }
            Request::Connect { host, ip, port } => {
                let mut fields = vec![
                    (attr::HOST, Value::String((*host).to_string())),
                    (attr::PORT, Value::Int(i64::from(*port))),
                ];
                if let Some(ip) = ip {
                    fields.extend(address_fields(*ip));
                }
                (ACTION_NET_CONNECT, fields)
            }
            Request::Http {
                host,
                port,
                method,
                path,
                body_bytes,
                intercepted,
                websocket,
            } => {
                let action = if *websocket {
                    ACTION_WEBSOCKET_CONNECT
                } else {
                    ACTION_HTTP_REQUEST
                };
                let fields = http_fields(
                    host,
                    *port,
                    method,
                    path,
                    (!websocket).then(|| clamp_len(*body_bytes)),
                    *intercepted,
                );
                (action, fields)
            }
            Request::McpCall {
                server,
                method,
                tool,
                prompt,
                uri,
                ..
            } => {
                let mut fields = vec![
                    (attr::SERVER, Value::String((*server).to_string())),
                    (attr::METHOD, Value::String((*method).to_string())),
                ];
                for (name, value) in [(attr::TOOL, tool), (attr::PROMPT, prompt), (attr::URI, uri)]
                {
                    if let Some(value) = value {
                        fields.push((name, Value::String((*value).to_string())));
                    }
                }
                (ACTION_MCP_CALL, fields)
            }
            Request::ShellExec {
                command,
                program,
                args,
                cwd,
            } => {
                let mut fields = vec![
                    (attr::COMMAND, Value::String((*command).to_string())),
                    (attr::PROGRAM, Value::String((*program).to_string())),
                    (attr::CWD, Value::String((*cwd).to_string())),
                ];
                fields.extend(argument_fields(args));
                (ACTION_SHELL_EXEC, fields)
            }
            Request::ShellSpawn {
                command,
                program,
                program_path,
                credential_reads,
                args,
                cwd,
            } => {
                let mut fields = vec![
                    (attr::COMMAND, Value::String((*command).to_string())),
                    (attr::PROGRAM, Value::String((*program).to_string())),
                    (
                        attr::PROGRAM_PATH,
                        Value::String((*program_path).to_string()),
                    ),
                    (attr::CWD, Value::String((*cwd).to_string())),
                ];
                if !credential_reads.is_empty() {
                    fields.push((
                        attr::CREDENTIAL_READS,
                        Value::Array(
                            credential_reads
                                .iter()
                                .cloned()
                                .map(Value::String)
                                .collect(),
                        ),
                    ));
                }
                fields.extend(argument_fields(args));
                envelope = self.shell_spawn_mount_envelope();
                (ACTION_SHELL_SPAWN, fields)
            }
        };

        let event = build_event(
            &self.identity,
            action,
            KIND_REQUEST,
            request_id,
            &inputs,
            None,
        );
        Ok((event, in_flight, envelope))
    }

    fn build_outcome_event(
        &self,
        request_id: &str,
        outcome: &Outcome<'_>,
        in_flight: Option<&InFlightRequest>,
    ) -> Result<(dbox_proto::Event, Option<RequestEnvelope>, bool), PolicyError> {
        let built = match outcome {
            Outcome::Fs {
                path,
                operation,
                result,
            } => {
                let reported = match in_flight.and_then(|entry| entry.reported_path.clone()) {
                    Some(path) => path,
                    None => normalize_fs_path(&path.to_string_lossy()).map_err(|reason| {
                        PolicyError::Evaluation(format!("invalid remote outcome path: {reason}"))
                    })?,
                };
                let inputs = vec![
                    (attr::PATH, Value::String(reported)),
                    (attr::OPERATION, fs_operation_value(*operation)),
                ];
                let (kind, outputs) = match result.response_result() {
                    Some(res_id) => (
                        KIND_RESPONSE,
                        Some(vec![(
                            attr::RESULT,
                            entity_value(FS_RESPONSE_RESULT_TYPE, res_id),
                        )]),
                    ),
                    None => (KIND_ERROR, None),
                };

                let mut envelope = in_flight
                    .and_then(|entry| entry.move_envelope.clone())
                    .unwrap_or_default();
                if envelope.file_meta.is_none() {
                    envelope.file_meta = in_flight.and_then(|entry| entry.file_meta);
                }
                if matches!(operation, FsOperation::ReadContent) {
                    apply_read_content_outcome(
                        &mut envelope,
                        *result,
                        in_flight,
                        should_follow_symlinks(*operation),
                    );
                }

                // Re-probe host path at outcome-recording time for mutating operations (or rename
                // when source metadata was absent) so newly created files record their current
                // `(dev, inode)`. Completed content writes read metadata and up to
                // `MAX_HASHED_FILE_BYTES` of content from one reopened probe descriptor.
                if result.response_result().is_some()
                    && let Some(host_path) = in_flight.and_then(|entry| entry.host_path.as_deref())
                {
                    let should_reprobe = match operation {
                        FsOperation::WriteContent
                        | FsOperation::CreateDir
                        | FsOperation::SetPermissions
                        | FsOperation::Symlink => true,
                        FsOperation::Rename => envelope.file_meta.is_none(),
                        _ => false,
                    };
                    if should_reprobe {
                        let follow = should_follow_symlinks(*operation);
                        if matches!(operation, FsOperation::WriteContent)
                            && matches!(result, FsResult::Completed)
                        {
                            let (probed, fresh_sha256) =
                                probe_file_meta_and_sha256(host_path, follow);
                            if let Some(fresh_meta) = fallback_file_meta(probed, host_path, follow)
                            {
                                envelope.file_meta = Some(fresh_meta);
                            }
                            envelope.file_content_sha256 = probed.and(fresh_sha256);
                        } else if let Some(fresh_meta) = fallback_file_meta(
                            probe_file_meta(host_path, follow),
                            host_path,
                            follow,
                        ) {
                            envelope.file_meta = Some(fresh_meta);
                        }
                    }
                }

                if matches!(operation, FsOperation::RemoveFile | FsOperation::RemoveDir)
                    && matches!(result, FsResult::Completed)
                {
                    // POSIX empty directories report `st_nlink == 2` (parent entry + `.`); once
                    // `rmdir` completes the directory inode is gone, so report `0` rather than `1`.
                    let is_dir = matches!(operation, FsOperation::RemoveDir)
                        || in_flight.is_some_and(|entry| entry.is_dir);
                    envelope.nlink_after_delete = if is_dir {
                        Some(0)
                    } else {
                        in_flight
                            .and_then(|entry| entry.pre_nlink)
                            .map(|n| n.saturating_sub(1))
                    };
                }

                let envelope = (!envelope.is_empty()).then_some(envelope);
                let event = build_event(
                    &self.identity,
                    fs_action_id(*operation),
                    kind,
                    request_id,
                    &inputs,
                    outputs.as_deref(),
                );
                let is_indeterminate = matches!(result, FsResult::Indeterminate);
                (event, envelope, is_indeterminate)
            }
            Outcome::Connect {
                host,
                port,
                address,
                connected,
            } => {
                let mut inputs = vec![
                    (attr::HOST, Value::String((*host).to_string())),
                    (attr::PORT, Value::Int(i64::from(*port))),
                ];
                inputs.extend(address_fields(address.ip()));
                let outputs = [(attr::CONNECTED, Value::Bool(*connected))];
                let event = build_event(
                    &self.identity,
                    ACTION_NET_CONNECT,
                    KIND_RESPONSE,
                    request_id,
                    &inputs,
                    Some(&outputs),
                );
                (event, None, false)
            }
            Outcome::Unresolved { host, port } => {
                let inputs = vec![
                    (attr::HOST, Value::String((*host).to_string())),
                    (attr::PORT, Value::Int(i64::from(*port))),
                ];
                let outputs = [(attr::CONNECTED, Value::Bool(false))];
                let event = build_event(
                    &self.identity,
                    ACTION_NET_CONNECT,
                    KIND_RESPONSE,
                    request_id,
                    &inputs,
                    Some(&outputs),
                );
                (event, None, false)
            }
            Outcome::Http {
                host,
                port,
                method,
                path,
                delivery,
                status,
                intercepted,
                websocket,
            } => {
                let action = if *websocket {
                    ACTION_WEBSOCKET_CONNECT
                } else {
                    ACTION_HTTP_REQUEST
                };
                let kind = if matches!(delivery, Delivery::Failed) {
                    KIND_ERROR
                } else {
                    KIND_RESPONSE
                };
                let inputs = http_fields(
                    host,
                    *port,
                    method,
                    path,
                    (!websocket).then(|| clamp_len(delivery.accepted_bytes())),
                    *intercepted,
                );
                let outputs = status.map(|code| vec![(attr::STATUS, Value::Int(i64::from(code)))]);
                let event = build_event(
                    &self.identity,
                    action,
                    kind,
                    request_id,
                    &inputs,
                    outputs.as_deref(),
                );
                let is_indeterminate = matches!(delivery, Delivery::Indeterminate { .. });
                (event, None, is_indeterminate)
            }
            Outcome::ShellRun {
                command,
                program,
                args,
                cwd,
                status,
            } => {
                let mut inputs = vec![
                    (attr::COMMAND, Value::String((*command).to_string())),
                    (attr::PROGRAM, Value::String((*program).to_string())),
                    (attr::CWD, Value::String((*cwd).to_string())),
                ];
                inputs.extend(argument_fields(args));
                let outputs = [(attr::STATUS, Value::Int(i64::from(*status)))];
                let event = build_event(
                    &self.identity,
                    ACTION_SHELL_EXEC,
                    KIND_RESPONSE,
                    request_id,
                    &inputs,
                    Some(&outputs),
                );
                (event, None, false)
            }
            Outcome::ShellSpawn {
                command,
                program,
                program_path,
                credential_reads,
                args,
                cwd,
                status,
            } => {
                let mut inputs = vec![
                    (attr::COMMAND, Value::String((*command).to_string())),
                    (attr::PROGRAM, Value::String((*program).to_string())),
                    (
                        attr::PROGRAM_PATH,
                        Value::String((*program_path).to_string()),
                    ),
                    (attr::CWD, Value::String((*cwd).to_string())),
                ];
                if !credential_reads.is_empty() {
                    inputs.push((
                        attr::CREDENTIAL_READS,
                        Value::Array(
                            credential_reads
                                .iter()
                                .cloned()
                                .map(Value::String)
                                .collect(),
                        ),
                    ));
                }
                inputs.extend(argument_fields(args));
                let outputs = [(attr::STATUS, Value::Int(i64::from(*status)))];
                let event = build_event(
                    &self.identity,
                    ACTION_SHELL_SPAWN,
                    KIND_RESPONSE,
                    request_id,
                    &inputs,
                    Some(&outputs),
                );
                (event, self.shell_spawn_mount_envelope(), false)
            }
            Outcome::Mcp {
                server,
                method,
                tool,
                prompt,
                uri,
                is_error,
                outcome,
                content_sha256,
                scope,
            } => {
                let mut inputs = vec![
                    (attr::SERVER, Value::String((*server).to_string())),
                    (attr::METHOD, Value::String((*method).to_string())),
                ];
                for (name, value) in [(attr::TOOL, tool), (attr::PROMPT, prompt), (attr::URI, uri)]
                {
                    if let Some(value) = value {
                        inputs.push((name, Value::String((*value).to_string())));
                    }
                }
                let (kind, outputs) = if *is_error {
                    (KIND_ERROR, None)
                } else {
                    let mut out = Vec::new();
                    if let Some(outcome) = outcome {
                        out.push((attr::OUTCOME, Value::String((*outcome).to_string())));
                    }
                    if let Some(content_sha256) = content_sha256 {
                        out.push((
                            attr::CONTENT_SHA256,
                            Value::String((*content_sha256).to_string()),
                        ));
                    }
                    if let Some(scope) = scope {
                        out.push((attr::SCOPE, Value::String((*scope).to_string())));
                    }
                    (KIND_RESPONSE, (!out.is_empty()).then_some(out))
                };
                let event = build_event(
                    &self.identity,
                    ACTION_MCP_CALL,
                    kind,
                    request_id,
                    &inputs,
                    outputs.as_deref(),
                );
                (event, None, false)
            }
        };
        Ok(built)
    }
}

impl Drop for RemoteAuthority {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_tool_event(
    identity: &NodeIdentity,
    namespace: &str,
    tool: &str,
    kind: &str,
    request_id: &str,
    input: &Value,
    output: Option<Value>,
) -> Event {
    let mut builder = Event::builder_for(&[namespace, "Action"], tool, kind)
        .principal_for(PRINCIPAL_TYPE, &identity.agent_id)
        .resource_for(RESOURCE_TYPE, &identity.group_id)
        .logged_field("requestId", Value::String(request_id.to_string()))
        .logged_field("input", input.clone())
        .request_context_field("input", input.clone());

    if kind == KIND_RESPONSE
        && let Some(output) = output
    {
        builder = builder
            .logged_field("output", output.clone())
            .request_context_field("output", output);
    }

    builder.build()
}

pub(super) fn normalize_fs_path(raw: &str) -> Result<String, String> {
    normalize_lexical_path(raw)
}

fn normalize_mount_roots(mounts: Vec<String>) -> Vec<String> {
    let mut normalized = BTreeSet::new();
    for raw in mounts {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match normalize_lexical_path(trimmed) {
            Ok(path) => {
                normalized.insert(path);
            }
            Err(_) => {
                normalized.insert(trimmed.to_string());
            }
        }
    }
    normalized.into_iter().collect()
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ProbedFileMeta {
    pub(super) file_meta: FileObjectMeta,
    pub(super) nlink: u64,
    pub(super) is_dir: bool,
}

pub(super) fn probe_file_meta(path: &Path, follow_symlinks: bool) -> Option<ProbedFileMeta> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = if follow_symlinks {
            std::fs::metadata(path).ok()?
        } else {
            std::fs::symlink_metadata(path).ok()?
        };
        Some(ProbedFileMeta {
            file_meta: FileObjectMeta::new(meta.dev(), meta.ino(), 0),
            nlink: meta.nlink(),
            is_dir: meta.is_dir(),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, follow_symlinks);
        None
    }
}

/// Returns the probed file identity, falling back to `lstat` when symlink traversal found no target.
fn fallback_file_meta(
    probed: Option<ProbedFileMeta>,
    path: &Path,
    follow_symlinks: bool,
) -> Option<FileObjectMeta> {
    probed
        .or_else(|| {
            follow_symlinks
                .then(|| probe_file_meta(path, false))
                .flatten()
        })
        .map(|meta| meta.file_meta)
}

/// Verifies a post-read host probe against the decide-time `(file_meta, file_content_sha256)` pair and marks unverified reads fail-closed.
fn apply_read_content_outcome(
    envelope: &mut RequestEnvelope,
    result: FsResult,
    in_flight: Option<&InFlightRequest>,
    follow_symlinks: bool,
) {
    envelope.file_content_sha256 = None;
    match result {
        FsResult::Completed => {
            let decide_snapshot = in_flight.and_then(|entry| {
                let host_path = entry.host_path.as_deref()?;
                let decide_meta = entry.file_meta?;
                let decide_sha = entry.file_content_sha256.as_deref()?;
                Some((host_path, decide_meta, decide_sha))
            });
            if let Some((host_path, decide_meta, decide_sha)) = decide_snapshot {
                let (post_probed, post_sha) =
                    probe_file_meta_and_sha256(host_path, follow_symlinks);
                let post_meta = post_probed.map(|meta| meta.file_meta);
                match (post_meta, post_sha) {
                    (Some(meta), Some(sha)) if meta == decide_meta && sha == decide_sha => {
                        envelope.file_meta = Some(meta);
                        envelope.file_content_sha256 = Some(sha);
                    }
                    (Some(meta), _) => {
                        envelope.file_meta = Some(meta);
                        envelope.file_hash_drift_unverifiable = true;
                    }
                    _ => {
                        envelope.file_hash_drift_unverifiable = true;
                    }
                }
            } else {
                envelope.file_hash_drift_unverifiable = true;
            }
        }
        FsResult::DescriptorIssued | FsResult::Indeterminate => {
            envelope.file_hash_drift_unverifiable = true;
        }
        FsResult::Failed => {}
    }
}

/// Streams up to `MAX_HASHED_FILE_BYTES + 1` bytes from a regular file descriptor into a lowercase hex SHA-256 digest, returning `None` when the cap is exceeded or reading fails.
#[cfg(unix)]
fn hash_regular_file_stream(file: &mut std::fs::File) -> Option<String> {
    use std::io::Read as _;

    const STREAM_BUF_BYTES: usize = 8 * 1024;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        unreachable!("TLS13_AES_128_GCM_SHA256 is always a TLS 1.3 suite");
    };
    let mut ctx = suite.common.hash_provider.start();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    let mut limited = file.take(MAX_HASHED_FILE_BYTES + 1);
    loop {
        let n = match limited.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64)?;
        if total > MAX_HASHED_FILE_BYTES {
            return None;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    let mut hex_out = String::with_capacity(digest.as_ref().len() * 2);
    for &byte in digest.as_ref() {
        hex_out.push(HEX[(byte >> 4) as usize] as char);
        hex_out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Some(hex_out)
}

/// Opens `path` at observation time with `O_NONBLOCK` (plus `O_NOFOLLOW` when `!follow_symlinks`) to read `fstat` identity metadata and, for regular files within `MAX_HASHED_FILE_BYTES`, a streamed SHA-256 digest from that probe descriptor.
pub(super) fn probe_file_meta_and_sha256(
    path: &Path,
    follow_symlinks: bool,
) -> (Option<ProbedFileMeta>, Option<String>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let mut flags = libc::O_NONBLOCK;
        if !follow_symlinks {
            flags |= libc::O_NOFOLLOW;
        }
        let Ok(mut file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
        else {
            return (probe_file_meta(path, follow_symlinks), None);
        };
        let Ok(meta) = file.metadata() else {
            return (probe_file_meta(path, follow_symlinks), None);
        };
        let probed = ProbedFileMeta {
            file_meta: FileObjectMeta::new(meta.dev(), meta.ino(), 0),
            nlink: meta.nlink(),
            is_dir: meta.is_dir(),
        };
        if !meta.is_file() || meta.len() > MAX_HASHED_FILE_BYTES {
            return (Some(probed), None);
        }
        let sha256 = hash_regular_file_stream(&mut file);
        (Some(probed), sha256)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, follow_symlinks);
        (None, None)
    }
}

fn should_follow_symlinks(operation: FsOperation) -> bool {
    !matches!(
        operation,
        FsOperation::ReadLink
            | FsOperation::RemoveFile
            | FsOperation::RemoveDir
            | FsOperation::Rename
            | FsOperation::Symlink
    )
}

fn fs_operation_value(operation: FsOperation) -> Value {
    let (entity_type, verb) = fs_operation_entity(operation);
    entity_value(entity_type, verb)
}

fn address_fields(ip: std::net::IpAddr) -> Vec<(&'static str, Value)> {
    crate::address::attributes(ip)
        .into_iter()
        .map(|(name, spelling)| (name, Value::String(spelling)))
        .collect()
}

fn argument_fields(args: &[String]) -> Vec<(&'static str, Value)> {
    let mut fields = vec![(attr::ARG_COUNT, Value::Int(crate::request::arg_count(args)))];
    for (name, value) in [(attr::ARG1, args.first()), (attr::ARG2, args.get(1))] {
        if let Some(value) = value {
            fields.push((name, Value::String(value.clone())));
        }
    }
    fields
}

fn http_fields(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body_bytes: Option<i64>,
    intercepted: bool,
) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        (attr::HOST, Value::String(host.to_string())),
        (attr::PORT, Value::Int(i64::from(port))),
        (attr::METHOD, Value::String(method.to_string())),
        (attr::PATH, Value::String(path.to_string())),
    ];
    if let Some(bytes) = body_bytes {
        fields.push((attr::BODY_BYTES, Value::Int(bytes)));
    }
    fields.push((attr::INTERCEPTED, Value::Bool(intercepted)));
    fields
}

fn mcp_schemas_semantically_equal(remote_cedar: &str, local_cedar: &str) -> bool {
    let Ok((remote_fragment, _)) = cedar_policy::SchemaFragment::from_cedarschema_str(remote_cedar)
    else {
        return false;
    };
    let Ok((local_fragment, _)) = cedar_policy::SchemaFragment::from_cedarschema_str(local_cedar)
    else {
        return false;
    };
    match (
        remote_fragment.to_json_value(),
        local_fragment.to_json_value(),
    ) {
        (Ok(remote_json), Ok(local_json)) => remote_json == local_json,
        _ => false,
    }
}

fn detect_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: `gethostname` writes at most `buf.len()` bytes into `buf`.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let host = String::from_utf8_lossy(&buf[..len]).trim().to_string();
            if !host.is_empty() {
                return Some(host);
            }
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn wake_heartbeat_signal(signal: &(Mutex<HeartbeatSignal>, Condvar)) {
    let (lock, cvar) = signal;
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
    state.wake = true;
    cvar.notify_one();
}

#[allow(clippy::too_many_arguments)]
fn spawn_heartbeat_thread(
    client: PdpClient,
    identity: NodeIdentity,
    instance_id: String,
    host: Option<String>,
    pid: Option<u32>,
    conversation_id: Option<String>,
    workload: Option<String>,
    interval: Duration,
    generations: Arc<PolicyGenerations>,
    exec_state: Arc<ExecutionControlState>,
    signal: Arc<(Mutex<HeartbeatSignal>, Condvar)>,
) -> Option<JoinHandle<()>> {
    match thread::Builder::new()
        .name("grimsel-box-heartbeat".to_string())
        .spawn(move || {
            let send_once = |prev_tightened: bool| -> (bool, bool) {
                let req = HeartbeatRequest {
                    agent_id: identity.agent_id.clone(),
                    group_id: identity.group_id.clone(),
                    instance_id: Some(instance_id.clone()),
                    mode: HEARTBEAT_MODE.to_string(),
                    host: host.clone(),
                    pid,
                    conversation_id: conversation_id.clone(),
                    workload: workload.clone(),
                    policy_generation: generations.evaluated(),
                    labels: BTreeMap::new(),
                    execution_state: Some(exec_state.reported_state()),
                    acked_fence_seq: exec_state.acked_fence(),
                };
                match client.send_heartbeat(&req) {
                    Ok(resp) => {
                        generations.record_server(resp.current_generation);
                        let governed = resp.control.is_some();
                        let send_now = resp
                            .control
                            .is_some_and(|directive| exec_state.apply_directive(&client, directive));
                        let tightened = governed || exec_state.is_residency_suspended();
                        (send_now, tightened)
                    }
                    Err(err) => {
                        let err_msg = client.redact(&err.to_string());
                        diagnostics::diag!(warning, "remote grimsel heartbeat failed: {err_msg}");
                        (false, prev_tightened || exec_state.is_residency_suspended())
                    }
                }
            };

            let (mut send_immediately, mut tightened) = send_once(false);

            let (lock, cvar) = &*signal;
            loop {
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                if state.stopped {
                    break;
                }
                if send_immediately || state.wake {
                    state.wake = false;
                    drop(state);
                    (send_immediately, tightened) = send_once(tightened);
                    continue;
                }
                let effective_interval = if tightened {
                    interval.min(GOVERNED_HEARTBEAT_INTERVAL)
                } else {
                    interval
                };
                let (guard, _) = cvar
                    .wait_timeout(state, effective_interval)
                    .unwrap_or_else(|e| e.into_inner());
                state = guard;
                if state.stopped {
                    break;
                }
                state.wake = false;
                drop(state);
                (send_immediately, tightened) = send_once(tightened);
            }
        }) {
        Ok(handle) => Some(handle),
        Err(err) => {
            diagnostics::diag!(
                warning,
                "failed to spawn remote grimsel heartbeat thread: {err}"
            );
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::pdp_client::tests::{
        ALLOW_BODY, RECORDED_BODY, read_http_request, write_http_response,
    };
    use crate::{ApprovedPath, PolicyEngine, SchemaStage};

    #[derive(Debug)]
    struct RecordedRequest {
        request_line: String,
        headers: String,
        body: serde_json::Value,
    }

    pub(crate) struct MockGrimsel {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockGrimsel {
        pub(crate) fn start(
            handler: impl Fn(&str, &serde_json::Value) -> (&'static str, String) + Send + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock grimsel");
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let addr = listener.local_addr().expect("mock addr");
            let stop = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop_bg = Arc::clone(&stop);
            let requests_bg = Arc::clone(&requests);
            let handle = thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let (headers, body) = read_http_request(&mut stream);
                            let line = headers.lines().next().unwrap_or_default().to_string();
                            let json = serde_json::from_str::<serde_json::Value>(&body)
                                .unwrap_or(serde_json::Value::Null);
                            requests_bg
                                .lock()
                                .expect("requests lock")
                                .push(RecordedRequest {
                                    request_line: line.clone(),
                                    headers,
                                    body: json.clone(),
                                });
                            let (status, resp_body) = handler(&line, &json);
                            write_http_response(&mut stream, status, &resp_body);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                requests,
                handle: Some(handle),
            }
        }

        /// Starts a persistent HTTP/1.1 keep-alive mock grimsel server that allows high-volume loops
        /// (such as >4096 requests) to run rapidly over reused connections without port churn.
        pub(crate) fn start_keep_alive() -> Self {
            use std::io::{Read as _, Write as _};

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive mock grimsel");
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let addr = listener.local_addr().expect("mock addr");
            let stop = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop_bg = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !stop_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let stop_conn = Arc::clone(&stop_bg);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                                let mut buf = Vec::with_capacity(4096);
                                let mut tmp = [0u8; 4096];
                                while !stop_conn.load(Ordering::Acquire) {
                                    // Read until we have full HTTP headers.
                                    let header_end = loop {
                                        if let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            break Some(pos + 4);
                                        }
                                        if stop_conn.load(Ordering::Acquire) {
                                            break None;
                                        }
                                        match stream.read(&mut tmp) {
                                            Ok(0) => break None,
                                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                            Err(err)
                                                if matches!(
                                                    err.kind(),
                                                    std::io::ErrorKind::WouldBlock
                                                        | std::io::ErrorKind::TimedOut
                                                ) =>
                                            {
                                                continue;
                                            }
                                            Err(_) => break None,
                                        }
                                    };
                                    let Some(header_end) = header_end else {
                                        break;
                                    };
                                    let headers =
                                        String::from_utf8_lossy(&buf[..header_end]).into_owned();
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
                                    let total_len = header_end + content_len;
                                    while buf.len() < total_len {
                                        if stop_conn.load(Ordering::Acquire) {
                                            return;
                                        }
                                        match stream.read(&mut tmp) {
                                            Ok(0) => return,
                                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                            Err(err)
                                                if matches!(
                                                    err.kind(),
                                                    std::io::ErrorKind::WouldBlock
                                                        | std::io::ErrorKind::TimedOut
                                                ) =>
                                            {
                                                continue;
                                            }
                                            Err(_) => return,
                                        }
                                    }
                                    buf.drain(..total_len);
                                    let line = headers.lines().next().unwrap_or_default();
                                    let (status, resp_body) =
                                        default_mock_handler(line, &serde_json::Value::Null);
                                    let resp = format!(
                                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                                        resp_body.len()
                                    );
                                    if stream.write_all(resp.as_bytes()).is_err() {
                                        break;
                                    }
                                }
                            }));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
                for worker in workers {
                    let _ = worker.join();
                }
            });
            Self {
                addr,
                stop,
                requests,
                handle: Some(handle),
            }
        }

        pub(crate) fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        pub(crate) fn requests(&self) -> Vec<(String, serde_json::Value)> {
            self.requests
                .lock()
                .expect("requests lock")
                .iter()
                .map(|r| (r.request_line.clone(), r.body.clone()))
                .collect()
        }

        pub(crate) fn requests_with_headers(&self) -> Vec<(String, String, serde_json::Value)> {
            self.requests
                .lock()
                .expect("requests lock")
                .iter()
                .map(|r| (r.request_line.clone(), r.headers.clone(), r.body.clone()))
                .collect()
        }
    }

    impl Drop for MockGrimsel {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    pub(crate) fn default_mock_handler(
        line: &str,
        _body: &serde_json::Value,
    ) -> (&'static str, String) {
        if line.starts_with("POST /v1/agents/heartbeat") {
            (
                "200 OK",
                r#"{"ok":true,"server_ts_ns":100,"current_generation":3}"#.to_string(),
            )
        } else if line.starts_with("POST /v1/decide") {
            ("200 OK", ALLOW_BODY.to_string())
        } else if line.starts_with("POST /v1/record") {
            ("200 OK", RECORDED_BODY.to_string())
        } else if line.starts_with("PUT /v1/schema/mcp/") {
            ("200 OK", r#"{"ok":true}"#.to_string())
        } else {
            ("404 Not Found", "{}".to_string())
        }
    }

    #[test]
    fn remote_engine_sends_heartbeat_decides_all_actions_and_shuts_down_cleanly() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-alpha", "team-sec");
        cfg.delegation_token = Some("deleg-root".to_string());
        cfg.task_id = Some("task-42".to_string());
        cfg.conversation_id = Some("conv-99".to_string());
        cfg.workload = Some("claude-code".to_string());
        cfg.heartbeat_interval = Duration::from_millis(50);

        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");
        assert!(engine.is_remote());
        assert!(
            engine
                .set_periodic_history(10, Duration::from_secs(1))
                .is_ok()
        );
        assert!(engine.flush_history().is_ok());
        assert!(engine.reload(&[]).is_ok());
        let demo_tools = r#"{"result":{"tools":[{"name":"echo","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}},"required":["msg"]}}]}}"#;
        let demo_schema =
            crate::generate_mcp_schema("demo", demo_tools).expect("generate demo schema");
        assert_eq!(
            engine.stage_mcp_schema("demo", demo_schema).expect("stage"),
            SchemaStage::Accepted {
                authority_ready: true
            }
        );
        assert!(engine.finish_mcp_discovery().expect("finish").is_empty());

        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        // Decide & record HTTP
        let (decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Http {
                host: "api.example.com",
                port: 443,
                method: "POST",
                path: "/v1/items",
                body_bytes: 128,
                intercepted: true,
                websocket: false,
            },
        );
        assert!(decision.is_allow());
        let req_id = req_id.expect("request id");
        engine
            .record(
                &governed,
                &principal,
                &req_id,
                &Outcome::Http {
                    host: "api.example.com",
                    port: 443,
                    method: "POST",
                    path: "/v1/items",
                    delivery: Delivery::Completed { bytes: 128 },
                    status: Some(200),
                    intercepted: true,
                    websocket: false,
                },
            )
            .expect("record http");

        // Decide Connect
        let (decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Connect {
                host: "api.example.com",
                ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                port: 443,
            },
        );
        assert!(decision.is_allow());
        assert!(req_id.is_some());

        // Decide ShellSpawn
        let args = vec!["status".to_string()];
        let (decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::ShellSpawn {
                command: "git status",
                program: "git",
                program_path: "/usr/bin/git",
                credential_reads: &[],
                args: &args,
                cwd: "/workspace",
            },
        );
        assert!(decision.is_allow());
        assert!(req_id.is_some());

        // Refine tool call validates arguments against the staged schema, sends per-tool
        // /v1/decide, and returns a PendingToolResponse for /v1/record.
        let (refine_decision, pending_tool) = engine.refine_tool_call(
            &governed,
            &principal,
            "demo",
            "echo",
            &serde_json::json!({"msg": "hi"}),
        );
        assert!(refine_decision.is_allow());
        let pending_tool = pending_tool.expect("allowed per-tool call owes a response");
        engine
            .record_tool_reply(
                pending_tool,
                &serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"content":[]}}),
            )
            .expect("record per-tool reply");

        // Wait briefly so at least 2 heartbeats arrive, then shut down.
        thread::sleep(Duration::from_millis(80));
        engine.shutdown_remote();

        let seen = grimsel.requests();
        let heartbeats: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/agents/heartbeat"))
            .collect();
        assert!(
            !heartbeats.is_empty(),
            "expected at least one heartbeat to grimsel"
        );
        assert_eq!(heartbeats[0].1["agent_id"], "agent-alpha");
        assert_eq!(heartbeats[0].1["group_id"], "team-sec");
        assert_eq!(heartbeats[0].1["mode"], "grimsel-box");
        assert_eq!(heartbeats[0].1["conversation_id"], "conv-99");
        assert_eq!(heartbeats[0].1["workload"], "claude-code");

        let decide_http = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/decide")
                    && body["event"]["action"]["id"] == "http:request"
            })
            .expect("http decide");
        assert_eq!(decide_http.1["envelope"]["delegation_permit"], "deleg-root");
        assert_eq!(decide_http.1["envelope"]["task_id"], "task-42");
        let parsed_ev =
            dbox_proto::event_from_json(&decide_http.1["event"], 0).expect("valid event");
        assert_eq!(parsed_ev.action(), "http:request");
        assert_eq!(parsed_ev.kind(), "request");
    }

    #[test]
    fn remote_engine_fails_closed_on_unreachable_grimsel_and_server_errors() {
        // 1. Unreachable server
        let mut cfg = RemoteGrimselConfig::new("http://127.0.0.1:9", "agent-a", "team-dev");
        cfg.timeout = Duration::from_millis(200);
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let (decision, req_id) = engine.decide(
            &GovernedBox::assigned("box-1"),
            &Principal::agent(),
            &Request::ShellExec {
                command: "ls",
                program: "ls",
                args: &[],
                cwd: "/tmp",
            },
        );
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(req_id.is_none());
        engine.shutdown_remote();

        // 2. Server returns HTTP 500
        let grimsel = MockGrimsel::start(|line, _| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else {
                ("500 Internal Server Error", "boom".to_string())
            }
        });
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-a", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let (decision, req_id) = engine.decide(
            &GovernedBox::assigned("box-1"),
            &Principal::agent(),
            &Request::ShellExec {
                command: "ls",
                program: "ls",
                args: &[],
                cwd: "/tmp",
            },
        );
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(req_id.is_none());
        engine.shutdown_remote();
    }

    #[test]
    fn remote_engine_reprobes_newly_created_file_inode_on_write_record() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-a", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("fresh.txt");
        let approved = ApprovedPath::under_home(target.clone(), Some(dir.path()));
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        // File does not exist at decide time -> envelope has no file_meta.
        let (decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(decision.is_allow());
        let req_id = req_id.expect("request id");

        // File is created on disk before record -> record re-probes real (dev, inode).
        std::fs::write(&target, "secret-data").expect("write target");
        let expected_meta = probe_file_meta(&target, true)
            .expect("probe target")
            .file_meta;

        engine
            .record(
                &governed,
                &principal,
                &req_id,
                &Outcome::Fs {
                    path: Path::new("~/fresh.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record write");
        engine.shutdown_remote();

        let seen = grimsel.requests();
        let decide = seen
            .iter()
            .find(|(line, _)| line.starts_with("POST /v1/decide"))
            .expect("decide request");
        assert!(decide.1.get("envelope").is_none() || decide.1["envelope"]["file_meta"].is_null());

        let record = seen
            .iter()
            .find(|(line, _)| line.starts_with("POST /v1/record"))
            .expect("record request");
        assert_eq!(record.1["envelope"]["file_meta"]["dev"], expected_meta.dev);
        assert_eq!(
            record.1["envelope"]["file_meta"]["inode"],
            expected_meta.inode
        );
        let parsed_ev = dbox_proto::event_from_json(&record.1["event"], 0).expect("valid event");
        assert_eq!(
            dbox_proto::extract_request_id(&parsed_ev).as_deref(),
            Some(req_id.as_str())
        );
    }

    #[test]
    fn remote_rename_correlates_four_legs_with_move_id_meta_and_nlink_after_delete() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-a", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");

        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");
        std::fs::write(&src_path, "secret").expect("write src");
        std::fs::write(&dst_path, "old-dst").expect("write dst");
        let src_meta = probe_file_meta(&src_path, false)
            .expect("src meta")
            .file_meta;
        let dst_meta = probe_file_meta(&dst_path, false)
            .expect("dst meta")
            .file_meta;

        let src_approved = ApprovedPath::under_home(src_path.clone(), Some(dir.path()));
        let dst_approved = ApprovedPath::under_home(dst_path.clone(), Some(dir.path()));
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        let admitted = engine
            .admit_fs_pair(
                &governed,
                &principal,
                &src_approved,
                &dst_approved,
                FsOperation::Rename,
                |_| Some(FsOperation::RemoveFile),
            )
            .expect("rename admitted");

        // Record Leg 2 (source read), Leg 3 (dest delete), Leg 4 (dest move) as Shell/Script do.
        engine
            .record(
                &governed,
                &principal,
                &admitted.source_read_id,
                &Outcome::Fs {
                    path: Path::new("~/src.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record read");
        engine
            .record(
                &governed,
                &principal,
                admitted.removal_id.as_ref().expect("removal id"),
                &Outcome::Fs {
                    path: Path::new("~/dst.txt"),
                    operation: FsOperation::RemoveFile,
                    result: FsResult::Completed,
                },
            )
            .expect("record delete");
        engine
            .record(
                &governed,
                &principal,
                &admitted.destination_id,
                &Outcome::Fs {
                    path: Path::new("~/dst.txt"),
                    operation: FsOperation::Rename,
                    result: FsResult::Completed,
                },
            )
            .expect("record dest move");
        engine.shutdown_remote();

        let seen = grimsel.requests();
        let decides: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/decide"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(decides.len(), 4, "expected 4 rename legs");

        // Leg 1 & Leg 4 share the exact same move_id, move_src, move_dst, and source file_meta.
        let move_id = decides[0]["envelope"]["move_id"]
            .as_str()
            .expect("leg 1 move_id");
        assert_eq!(decides[3]["envelope"]["move_id"].as_str(), Some(move_id));
        assert_eq!(decides[0]["envelope"]["move_src"], "~/src.txt");
        assert_eq!(decides[0]["envelope"]["move_dst"], "~/dst.txt");
        assert_eq!(decides[3]["envelope"]["move_src"], "~/src.txt");
        assert_eq!(decides[3]["envelope"]["move_dst"], "~/dst.txt");
        assert_eq!(decides[0]["envelope"]["file_meta"]["inode"], src_meta.inode);
        assert_eq!(decides[1]["envelope"]["file_meta"]["inode"], src_meta.inode);
        assert_eq!(decides[2]["envelope"]["file_meta"]["inode"], dst_meta.inode);
        assert_eq!(decides[3]["envelope"]["file_meta"]["inode"], src_meta.inode);

        // Verify Leg 3 delete record carries dest file_meta & nlink_after_delete == 0,
        // and Leg 4 move record carries the same move_id and source file_meta.
        assert!(!admitted.source_move_id.as_str().is_empty());
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(records.len(), 3);
        assert_eq!(records[1]["event"]["action"]["id"], "fs:delete");
        assert_eq!(records[1]["envelope"]["file_meta"]["inode"], dst_meta.inode);
        assert_eq!(records[1]["envelope"]["nlink_after_delete"], 0);
        assert_eq!(records[2]["event"]["action"]["id"], "fs:move");
        assert_eq!(records[2]["envelope"]["move_id"].as_str(), Some(move_id));
        assert_eq!(records[2]["envelope"]["file_meta"]["inode"], src_meta.inode);
    }

    #[test]
    fn remote_overwriting_rename_records_migrated_source_inode_and_cleans_in_flight_on_leg5_denial()
    {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-native", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");

        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("src.txt");
        let dst_path = dir.path().join("dst.txt");
        std::fs::write(&src_path, "moved-secret").expect("write src");
        std::fs::write(&dst_path, "stale-dst").expect("write dst");
        let src_meta = probe_file_meta(&src_path, false)
            .expect("src meta")
            .file_meta;
        let old_dst_meta = probe_file_meta(&dst_path, false)
            .expect("dst meta")
            .file_meta;
        assert_ne!(src_meta.inode, old_dst_meta.inode);

        let src_approved = ApprovedPath::under_home(src_path.clone(), Some(dir.path()));
        let dst_approved = ApprovedPath::under_home(dst_path.clone(), Some(dir.path()));
        let governed = GovernedBox::assigned("box-native");
        let principal = Principal::agent();

        let admitted = engine
            .admit_fs_pair(
                &governed,
                &principal,
                &src_approved,
                &dst_approved,
                FsOperation::Rename,
                |_| Some(FsOperation::RemoveFile),
            )
            .expect("rename pair admitted");
        assert_eq!(admitted.decisions.len(), 4);
        assert!(admitted.decisions.iter().all(|leg| leg.decision.is_allow()));

        // Leg 5: native overwriting rename also authorizes WriteContent on destination.
        let (write_decision, write_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &dst_approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(write_decision.is_allow());
        let write_id = write_id.expect("write leg id");

        // Perform the actual OS rename before recording outcomes.
        std::fs::rename(&src_path, &dst_path).expect("perform rename");

        engine
            .record(
                &governed,
                &principal,
                &admitted.source_read_id,
                &Outcome::Fs {
                    path: Path::new("~/src.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record read");
        engine
            .record(
                &governed,
                &principal,
                admitted.removal_id.as_ref().expect("removal id"),
                &Outcome::Fs {
                    path: Path::new("~/dst.txt"),
                    operation: FsOperation::RemoveFile,
                    result: FsResult::Completed,
                },
            )
            .expect("record delete");
        engine
            .record(
                &governed,
                &principal,
                &admitted.destination_id,
                &Outcome::Fs {
                    path: Path::new("~/dst.txt"),
                    operation: FsOperation::Rename,
                    result: FsResult::Completed,
                },
            )
            .expect("record dest move");
        engine
            .record(
                &governed,
                &principal,
                &write_id,
                &Outcome::Fs {
                    path: Path::new("~/dst.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record dest write");
        assert_eq!(engine.in_flight_len_for_test(), 0);

        // Verify discarding an admitted pair (as when Leg 5 is denied) releases all slots.
        let next_src = dir.path().join("next_src.txt");
        std::fs::write(&next_src, "second").expect("write second src");
        let next_src_approved = ApprovedPath::under_home(next_src, Some(dir.path()));
        let cancelled = engine
            .admit_fs_pair(
                &governed,
                &principal,
                &next_src_approved,
                &dst_approved,
                FsOperation::Rename,
                |_| Some(FsOperation::RemoveFile),
            )
            .expect("second pair admitted");
        engine.discard_in_flight_request(&cancelled.source_move_id);
        engine.discard_in_flight_request(&cancelled.source_read_id);
        if let Some(ref removal_id) = cancelled.removal_id {
            engine.discard_in_flight_request(removal_id);
        }
        engine.discard_in_flight_request(&cancelled.destination_id);
        assert_eq!(engine.in_flight_len_for_test(), 0);
        engine.shutdown_remote();

        let seen = grimsel.requests();
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(records.len(), 4);
        assert_eq!(records[1]["event"]["action"]["id"], "fs:delete");
        assert_eq!(
            records[1]["envelope"]["file_meta"]["inode"],
            old_dst_meta.inode
        );
        assert_eq!(records[1]["envelope"]["nlink_after_delete"], 0);
        assert_eq!(records[2]["event"]["action"]["id"], "fs:move");
        assert_eq!(records[2]["envelope"]["file_meta"]["inode"], src_meta.inode);
        assert_eq!(records[2]["envelope"]["file_meta"]["dev"], src_meta.dev);
        assert_eq!(records[2]["envelope"]["move_src"], "~/src.txt");
        assert_eq!(records[2]["envelope"]["move_dst"], "~/dst.txt");
        assert!(
            records[2]["envelope"]["move_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty())
        );
        // Leg 5 WriteContent re-probes destination after rename, capturing the migrated source inode.
        assert_eq!(records[3]["event"]["action"]["id"], "fs:write");
        assert_eq!(records[3]["envelope"]["file_meta"]["inode"], src_meta.inode);
        assert_eq!(records[3]["envelope"]["file_meta"]["dev"], src_meta.dev);
    }

    #[test]
    fn remote_engine_maps_forbidden_no_match_log_only_and_indeterminate_outcomes() {
        let grimsel = MockGrimsel::start(|line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":2}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                let action = body["event"]["action"]["id"].as_str().unwrap_or_default();
                if action == "fs:read" {
                    (
                        "200 OK",
                        r#"{"decision":"deny","ts_ns":2,"request_id":"r","generation":2,"policy_hash":"h","determining_policies":[{"id":"forbid_secret","revision":"1"}]}"#.to_string(),
                    )
                } else if action == "fs:delete" {
                    (
                        "200 OK",
                        r#"{"decision":"deny","ts_ns":3,"request_id":"r","generation":2,"policy_hash":"h","determining_policies":[]}"#.to_string(),
                    )
                } else {
                    ("200 OK", ALLOW_BODY.to_string())
                }
            } else {
                ("200 OK", RECORDED_BODY.to_string())
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let path = ApprovedPath::under_home(dir.path().join("a.txt"), Some(dir.path()));
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        // Enforcing mode: Forbidden vs NoMatch
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-a", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg.clone()).expect("open enforcing");

        let (forbid_decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &path,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(matches!(
            forbid_decision,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
        assert_eq!(forbid_decision.attribution().len(), 1);
        assert_eq!(
            forbid_decision.attribution()[0].rule.as_str(),
            "forbid_secret"
        );
        assert!(req_id.is_none());

        let (nomatch_decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &path,
                operation: FsOperation::RemoveFile,
            },
        );
        assert!(matches!(
            nomatch_decision,
            Decision::Deny {
                reason: DenyReason::NoMatch,
                ..
            }
        ));
        assert!(req_id.is_none());

        // Indeterminate outcome routes via background indeterminate worker and flushes on shutdown.
        let (allow_decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &path,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(allow_decision.is_allow());
        let req_id = req_id.expect("write req id");
        engine
            .record(
                &governed,
                &principal,
                &req_id,
                &Outcome::Fs {
                    path: Path::new("~/a.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Indeterminate,
                },
            )
            .expect("indeterminate record");
        engine.shutdown_remote();

        // Log-only mode lets a remote Deny through with would_deny set.
        let log_only = PolicyEngine::open_remote(cfg)
            .expect("open log_only")
            .log_only();
        let (decision, req_id) = log_only.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &path,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        assert_eq!(decision.would_deny(), Some(&DenyReason::Forbidden));
        assert!(req_id.is_some());
        log_only.shutdown_remote();

        // Verify the indeterminate record reached the mock grimsel server before shutdown returned.
        let seen = grimsel.requests();
        assert!(
            seen.iter().any(|(line, body)| {
                line.starts_with("POST /v1/record") && body["event"]["action"]["id"] == "fs:write"
            }),
            "expected indeterminate fs:write record to flush before shutdown"
        );
    }

    #[test]
    fn remote_record_preserves_in_flight_metadata_across_descriptor_issued_then_completed() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-write-meta", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("staged.txt");
        let approved = ApprovedPath::under_home(target.clone(), Some(dir.path()));
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        let (decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(decision.is_allow());
        let req_id = req_id.expect("request id");
        assert_eq!(engine.in_flight_len_for_test(), 1);

        // Direct DescriptorIssued report must keep the in-flight entry intact.
        engine
            .record(
                &governed,
                &principal,
                &req_id,
                &Outcome::Fs {
                    path: Path::new("~/staged.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::DescriptorIssued,
                },
            )
            .expect("descriptor issued record");
        assert_eq!(
            engine.in_flight_len_for_test(),
            1,
            "DescriptorIssued must retain in-flight metadata until terminal outcome"
        );

        // Now create the file and report terminal Completed; host_path must still be available
        // to re-probe (dev, inode) and then remove the in-flight entry.
        std::fs::write(&target, "payload").expect("write staged file");
        let expected_meta = probe_file_meta(&target, true)
            .expect("probe staged")
            .file_meta;
        engine
            .record(
                &governed,
                &principal,
                &req_id,
                &Outcome::Fs {
                    path: Path::new("~/staged.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("completed record");
        assert_eq!(engine.in_flight_len_for_test(), 0);
        engine.shutdown_remote();

        let seen = grimsel.requests();
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[1]["envelope"]["file_meta"]["dev"],
            expected_meta.dev
        );
        assert_eq!(
            records[1]["envelope"]["file_meta"]["inode"],
            expected_meta.inode
        );
    }

    #[test]
    fn remote_record_maps_buffered_to_outcome_kept_and_permanent_to_evaluation() {
        let mode = Arc::new(AtomicU64::new(0));
        let mode_bg = Arc::clone(&mode);
        let grimsel = MockGrimsel::start(move |line, _| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                ("200 OK", ALLOW_BODY.to_string())
            } else {
                match mode_bg.load(Ordering::Acquire) {
                    0 => ("200 OK", RECORDED_BODY.to_string()),
                    1 => ("503 Service Unavailable", "busy".to_string()),
                    _ => (
                        "400 Bad Request",
                        r#"{"error":{"code":"INVALID","message":"bad event","details":[]}}"#
                            .to_string(),
                    ),
                }
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-record-errors", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();
        let req = Request::ShellExec {
            command: "true",
            program: "true",
            args: &[],
            cwd: "/tmp",
        };
        let outcome = Outcome::ShellRun {
            command: "true",
            program: "true",
            args: &[],
            cwd: "/tmp",
            status: 0,
        };

        // 1. Confirmed -> Ok
        let (_, id1) = engine.decide(&governed, &principal, &req);
        assert!(
            engine
                .record(&governed, &principal, &id1.unwrap(), &outcome)
                .is_ok()
        );

        // 2. Permanent 400 -> PolicyError::Evaluation (NOT OutcomeKept)
        let (_, id2) = engine.decide(&governed, &principal, &req);
        mode.store(2, Ordering::Release);
        let perm_err = engine
            .record(&governed, &principal, &id2.unwrap(), &outcome)
            .expect_err("400 must fail");
        assert!(
            matches!(perm_err, PolicyError::Evaluation(_)),
            "permanent rejection must not be OutcomeKept, got: {perm_err:?}"
        );

        // 3. Transient 503 -> PolicyError::OutcomeKept (buffered for replay)
        let (_, id3) = engine.decide(&governed, &principal, &req);
        mode.store(1, Ordering::Release);
        let kept_err = engine
            .record(&governed, &principal, &id3.unwrap(), &outcome)
            .expect_err("503 must return OutcomeKept");
        assert!(
            matches!(kept_err, PolicyError::OutcomeKept(_)),
            "buffered transient failure must be OutcomeKept, got: {kept_err:?}"
        );

        // 4. Subsequent decide flushes the buffered record once server recovers.
        mode.store(0, Ordering::Release);
        let (decision, id4) = engine.decide(&governed, &principal, &req);
        assert!(decision.is_allow());
        assert!(id4.is_some());
        engine.shutdown_remote();
    }

    #[test]
    fn in_flight_table_survives_long_lived_head_and_fails_closed_at_capacity_without_eviction() {
        // 1. Unit-level churn test: 1 long-lived head entry + 5,500 short out-of-order requests.
        let mut table = InFlightTable::default();
        let make_entry = |name: &str| InFlightRequest {
            host_path: Some(PathBuf::from(format!("/tmp/{name}"))),
            reported_path: Some(format!("~/{name}")),
            file_meta: None,
            file_content_sha256: None,
            pre_nlink: None,
            is_dir: false,
            move_envelope: None,
            linked_source_move_id: None,
        };
        assert!(table.try_reserve());
        table.commit("head-0".to_string(), make_entry("head"));

        for i in 0..5500usize {
            let key = format!("short-{i:05}");
            assert!(table.try_reserve(), "reservation failed at iteration {i}");
            table.commit(key.clone(), make_entry(&key));
            let removed = table.take(&key).expect("remove short entry");
            assert_eq!(
                removed.reported_path.as_deref(),
                Some(format!("~/{key}").as_str())
            );
        }
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.get("head-0").and_then(|e| e.reported_path.as_deref()),
            Some("~/head")
        );

        // 2. Fill remaining slots up to MAX_IN_FLIGHT_REQUESTS (4096) and verify 4097th fails
        //    closed without evicting any of the 4096 live entries.
        for i in 1..MAX_IN_FLIGHT_REQUESTS {
            assert!(table.try_reserve(), "should reserve slot {i}");
            table.commit(format!("live-{i:04}"), make_entry(&format!("live-{i:04}")));
        }
        assert_eq!(table.len(), MAX_IN_FLIGHT_REQUESTS);
        assert!(
            !table.try_reserve(),
            "4097th reservation must be refused without evicting live entries"
        );
        assert_eq!(table.len(), MAX_IN_FLIGHT_REQUESTS);
        assert!(table.get("head-0").is_some(), "head entry must stay intact");
        assert!(
            table.get("live-0001").is_some(),
            "earliest live entry must stay intact"
        );

        // 3. End-to-end RemoteAuthority check at capacity returns InternalFault for Request::Fs
        //    without hitting grimsel, while non-filesystem requests do not touch InFlightTable.
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-in-flight-cap", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let remote = RemoteAuthority::open(cfg).expect("open remote");
        {
            let mut guard = remote.in_flight.lock().expect("in_flight lock");
            for i in 0..MAX_IN_FLIGHT_REQUESTS {
                assert!(guard.try_reserve());
                guard.commit(format!("slot-{i:04}"), make_entry(&format!("slot-{i:04}")));
            }
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let fs_path = ApprovedPath::under_home(dir.path().join("cap.txt"), Some(dir.path()));
        let (decision, req_id) = remote.decide_with_envelope(
            &Request::Fs {
                path: &fs_path,
                operation: FsOperation::ReadContent,
            },
            None,
            None,
        );
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(req_id.is_none());
        assert_eq!(remote.in_flight_len(), MAX_IN_FLIGHT_REQUESTS);
        assert!(
            !grimsel
                .requests()
                .iter()
                .any(|(line, _)| line.starts_with("POST /v1/decide")),
            "capacity overflow for Request::Fs must fail closed before calling remote PDP"
        );
        remote.shutdown();
    }

    #[test]
    fn remote_grimsel_config_debug_redacts_tokens() {
        const SYNTH_AUTH: &str = "SYNTH_GRIMSEL_AUTH_bb11cc22";
        const SYNTH_DELEG: &str = "SYNTH_GRIMSEL_DELEG_dd33ee44";

        let mut cfg =
            RemoteGrimselConfig::new("http://127.0.0.1:8080", "agent-token-redact", "team-sec");
        cfg.auth_token = Some(SYNTH_AUTH.to_string());
        cfg.delegation_token = Some(SYNTH_DELEG.to_string());

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(SYNTH_AUTH), "Debug leaked auth token: {dbg}");
        assert!(
            !dbg.contains(SYNTH_DELEG),
            "Debug leaked delegation token: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn remote_business_deny_with_errors_maps_to_forbidden_and_unattributed_error_to_internal_fault()
    {
        let grimsel = MockGrimsel::start(|line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                match body["event"]["action"]["id"].as_str().unwrap_or_default() {
                    "http:request" => (
                        "200 OK",
                        r#"{"decision":"deny","ts_ns":2,"request_id":"r","generation":1,"policy_hash":"h","determining_policies":[{"id":"ifc_flow_control","revision":"builtin"}],"errors":["principal taint label is not cleared for target sink"]}"#.to_string(),
                    ),
                    "shell:exec" => (
                        "200 OK",
                        r#"{"decision":"deny","ts_ns":3,"request_id":"r","generation":1,"policy_hash":"h","determining_policies":[],"errors":["cedar evaluation fault"]}"#.to_string(),
                    ),
                    _ => ("200 OK", ALLOW_BODY.to_string()),
                }
            } else {
                ("200 OK", RECORDED_BODY.to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-business-deny", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        // Business denial (IFC/budget/quarantine) carrying both determining_policies and errors
        // must map to DenyReason::Forbidden, not InternalFault.
        let (ifc_decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Http {
                host: "api.example.com",
                port: 443,
                method: "POST",
                path: "/exfil",
                body_bytes: 16,
                intercepted: true,
                websocket: false,
            },
        );
        assert!(matches!(
            ifc_decision,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
        assert_eq!(
            ifc_decision.attribution()[0].rule.as_str(),
            "ifc_flow_control"
        );
        assert!(req_id.is_none());

        // Error-bearing denial with NO determining_policies must map to InternalFault.
        let (fault_decision, req_id) = engine.decide(
            &governed,
            &principal,
            &Request::ShellExec {
                command: "echo hi",
                program: "echo",
                args: &[],
                cwd: "/tmp",
            },
        );
        assert!(matches!(
            fault_decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(req_id.is_none());
        engine.shutdown_remote();
    }

    #[test]
    fn remote_delete_distinguishes_dir_vs_hardlinked_file_and_fails_closed_on_invalid_path() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-delete-nlink", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");
        // 1. Directory removal: POSIX empty dir has st_nlink == 2, must report nlink_after_delete == 0.
        let sub_dir = dir.path().join("empty-dir");
        std::fs::create_dir(&sub_dir).expect("create subdir");
        let sub_dir_approved = ApprovedPath::under_home(sub_dir.clone(), Some(dir.path()));
        let (decision, dir_req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &sub_dir_approved,
                operation: FsOperation::RemoveDir,
            },
        );
        assert!(decision.is_allow());
        std::fs::remove_dir(&sub_dir).expect("remove subdir");
        engine
            .record(
                &governed,
                &principal,
                &dir_req_id.unwrap(),
                &Outcome::Fs {
                    path: Path::new("~/empty-dir"),
                    operation: FsOperation::RemoveDir,
                    result: FsResult::Completed,
                },
            )
            .expect("record rmdir");

        // 2. Hardlinked regular file removal: pre_nlink == 2, must report nlink_after_delete == 1.
        let file_a = dir.path().join("linked-a.txt");
        let file_b = dir.path().join("linked-b.txt");
        std::fs::write(&file_a, "shared").expect("write linked-a");
        std::fs::hard_link(&file_a, &file_b).expect("hardlink");
        let file_a_approved = ApprovedPath::under_home(file_a.clone(), Some(dir.path()));
        let (decision, file_req_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &file_a_approved,
                operation: FsOperation::RemoveFile,
            },
        );
        assert!(decision.is_allow());
        std::fs::remove_file(&file_a).expect("unlink linked-a");
        engine
            .record(
                &governed,
                &principal,
                &file_req_id.unwrap(),
                &Outcome::Fs {
                    path: Path::new("~/linked-a.txt"),
                    operation: FsOperation::RemoveFile,
                    result: FsResult::Completed,
                },
            )
            .expect("record unlink");

        // 3. Invalid path (traverses above root) must fail closed without contacting remote PDP.
        let bad_path = ApprovedPath::under_home(PathBuf::from("/../escape"), None);
        let (bad_decision, bad_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &bad_path,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(matches!(
            bad_decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(bad_id.is_none());

        engine.shutdown_remote();

        let seen = grimsel.requests();
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["envelope"]["nlink_after_delete"], 0);
        assert_eq!(records[1]["envelope"]["nlink_after_delete"], 1);
    }

    #[test]
    fn non_fs_decide_only_requests_never_consume_in_flight_slots_past_capacity() {
        let grimsel = MockGrimsel::start_keep_alive();
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-nonfs-slots", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        let connect_req = Request::Connect {
            host: "api.example.com",
            ip: None,
            port: 443,
        };
        let mcp_list_req = Request::McpCall {
            server: "demo",
            method: "tools/list",
            tool: None,
            prompt: None,
            uri: None,
            arguments: None,
        };

        // Issue > 4096 decide-only non-Fs requests (DNS resolutions + MCP list discovery) without
        // ever calling `record`. `InFlightTable` must remain at 0 throughout.
        for i in 0..4500usize {
            let req = if i % 2 == 0 {
                &connect_req
            } else {
                &mcp_list_req
            };
            let (decision, req_id) = engine.decide(&governed, &principal, req);
            assert!(
                decision.is_allow(),
                "non-fs decide #{i} unexpectedly denied: {decision:?}"
            );
            assert!(req_id.is_some());
        }
        assert_eq!(engine.in_flight_len_for_test(), 0);

        // 4501st non-Fs AND Fs decisions must still succeed cleanly.
        let (d_conn, _) = engine.decide(&governed, &principal, &connect_req);
        assert!(d_conn.is_allow());
        let (d_mcp, _) = engine.decide(&governed, &principal, &mcp_list_req);
        assert!(d_mcp.is_allow());

        let dir = tempfile::tempdir().expect("tempdir");
        let path = ApprovedPath::under_home(dir.path().join("ok.txt"), Some(dir.path()));
        let (d_fs, fs_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &path,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(d_fs.is_allow());
        assert_eq!(engine.in_flight_len_for_test(), 1);
        drop(fs_id);
        assert_eq!(
            engine.in_flight_len_for_test(),
            0,
            "dropping unused Fs RequestId must reclaim its lease automatically"
        );
        engine.shutdown_remote();
    }

    #[test]
    fn fs_descriptor_issued_and_dropped_request_ids_reclaim_in_flight_slots_past_capacity() {
        let grimsel = MockGrimsel::start_keep_alive();
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-fs-lease", "team-dev");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-1");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("opened.txt");
        std::fs::write(&target, "data").expect("write target");
        let approved = ApprovedPath::under_home(target, Some(dir.path()));
        let fs_req = Request::Fs {
            path: &approved,
            operation: FsOperation::ReadContent,
        };
        let desc_outcome = Outcome::Fs {
            path: Path::new("~/opened.txt"),
            operation: FsOperation::ReadContent,
            result: FsResult::DescriptorIssued,
        };

        // 1. Verify Arc lease reference counting: cloning preserves the slot until the final
        //    clone drops, even after a `DescriptorIssued` report.
        {
            let (decision, req_id) = engine.decide(&governed, &principal, &fs_req);
            assert!(decision.is_allow());
            let req_id = req_id.expect("req id");
            let cloned = req_id.clone();
            assert_eq!(engine.in_flight_len_for_test(), 1);
            engine
                .record(&governed, &principal, &req_id, &desc_outcome)
                .expect("descriptor issued");
            assert_eq!(engine.in_flight_len_for_test(), 1);
            drop(cloned);
            assert_eq!(
                engine.in_flight_len_for_test(),
                1,
                "dropping non-final clone must keep lease active"
            );
            drop(req_id);
            assert_eq!(
                engine.in_flight_len_for_test(),
                0,
                "dropping final RequestId clone must reclaim slot"
            );
        }

        // 2. Run 4500 consecutive `decide(Fs)` -> `record(DescriptorIssued)` -> `drop(RequestId)`
        //    cycles (matching Linux seccomp `openat` / single-stage descriptor open).
        for i in 0..4500usize {
            let (decision, req_id) = engine.decide(&governed, &principal, &fs_req);
            assert!(
                decision.is_allow(),
                "fs decide #{i} unexpectedly denied: {decision:?}"
            );
            let req_id = req_id.expect("fs request id");
            engine
                .record(&governed, &principal, &req_id, &desc_outcome)
                .expect("record descriptor issued");
            drop(req_id);
        }
        assert_eq!(engine.in_flight_len_for_test(), 0);

        // 4501st filesystem decision must still be admitted cleanly.
        let (final_decision, final_id) = engine.decide(&governed, &principal, &fs_req);
        assert!(final_decision.is_allow());
        assert_eq!(engine.in_flight_len_for_test(), 1);
        drop(final_id);
        assert_eq!(engine.in_flight_len_for_test(), 0);

        engine.shutdown_remote();
    }

    fn heartbeat_or(line: &str, decide: impl FnOnce() -> String) -> (&'static str, String) {
        if line.starts_with("POST /v1/agents/heartbeat") {
            (
                "200 OK",
                r#"{"ok":true,"server_ts_ns":1,"current_generation":7}"#.to_string(),
            )
        } else if line.starts_with("POST /v1/decide") {
            ("200 OK", decide())
        } else if line.starts_with("POST /v1/record") {
            ("200 OK", RECORDED_BODY.to_string())
        } else {
            ("404 Not Found", "{}".to_string())
        }
    }

    fn read_request(path: &ApprovedPath) -> Request<'_> {
        Request::Fs {
            path,
            operation: FsOperation::ReadContent,
        }
    }

    #[test]
    fn remote_cache_grant_follows_ro_runtime_cacheable_on_enforced_allows_only() {
        let grimsel = MockGrimsel::start(|line, body| {
            let denied = body.to_string().contains("denied-runtime");
            let plain = body.to_string().contains("plain-runtime");
            heartbeat_or(line, || {
                if denied {
                    r#"{"decision":"deny","ts_ns":1,"request_id":"r","generation":7,"policy_hash":"h7","determining_policies":[{"id":"no-runtime","revision":"1"}],"ro_runtime_cacheable":true}"#.to_string()
                } else if plain {
                    r#"{"decision":"allow","ts_ns":1,"request_id":"r","generation":7,"policy_hash":"h7"}"#.to_string()
                } else {
                    r#"{"decision":"allow","ts_ns":1,"request_id":"r","generation":7,"policy_hash":"h7","ro_runtime_cacheable":true}"#.to_string()
                }
            })
        });
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-cache", "team-cache");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("cache-box");
        assert!(matches!(engine.remote_policy_generation(), None | Some(7)));

        let runtime = ApprovedPath::interpreter_resolved("/usr/lib/libcached.so");
        let (decision, request_id, grant) =
            engine.decide_with_cache_grant(&governed, &Principal::agent(), &read_request(&runtime));
        assert!(decision.is_allow(), "{decision:?}");
        assert!(request_id.is_some());
        assert_eq!(
            grant,
            Some(RuntimeCacheGrant {
                generation: 7,
                policy_hash: "h7".to_string(),
            })
        );
        assert_eq!(engine.remote_policy_generation(), Some(7));

        let plain = ApprovedPath::interpreter_resolved("/usr/lib/plain-runtime.so");
        let (decision, _, grant) =
            engine.decide_with_cache_grant(&governed, &Principal::agent(), &read_request(&plain));
        assert!(decision.is_allow());
        assert_eq!(grant, None, "an unmarked allow grants nothing");

        let denied = ApprovedPath::interpreter_resolved("/usr/lib/denied-runtime.so");
        let (decision, request_id, grant) =
            engine.decide_with_cache_grant(&governed, &Principal::agent(), &read_request(&denied));
        assert!(!decision.is_allow());
        assert!(request_id.is_none());
        assert_eq!(grant, None, "a denial never grants reuse");
        engine.shutdown_remote();

        let history = tempfile::tempdir().expect("history");
        let local = PolicyEngine::open(
            vec![Policy {
                origin: "local.dw".into(),
                text: "permit(principal, action, resource);".into(),
            }],
            &history.path().join("dogwood.redb"),
        )
        .expect("open local");
        let (decision, _, grant) =
            local.decide_with_cache_grant(&governed, &Principal::agent(), &read_request(&runtime));
        assert!(decision.is_allow());
        assert_eq!(grant, None, "the local engine never grants reuse");
        assert_eq!(local.remote_policy_generation(), None);
    }

    #[test]
    fn call_budget_cuts_a_slow_remote_decision_and_marks_the_timeout() {
        let grimsel = MockGrimsel::start(|line, _| {
            heartbeat_or(line, || {
                thread::sleep(Duration::from_millis(800));
                ALLOW_BODY.to_string()
            })
        });
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-slow", "team-slow");
        cfg.heartbeat_interval = Duration::from_secs(60);
        cfg.timeout = Duration::from_secs(5);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("slow-box");
        let path = ApprovedPath::interpreter_resolved("/workspace/slow.txt");

        let started = std::time::Instant::now();
        let budget =
            crate::CallBudget::enter(started + Duration::from_secs(3), Duration::from_millis(200));
        let (decision, request_id) =
            engine.decide(&governed, &Principal::agent(), &read_request(&path));
        let elapsed = started.elapsed();
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(request_id.is_none());
        assert!(budget.timed_out(), "the cut call must mark its budget");
        assert!(
            elapsed < Duration::from_millis(700),
            "the leg limit must end the call early: {elapsed:?}"
        );
        drop(budget);

        // A spent budget refuses without waiting for the server at all.
        let spent = crate::CallBudget::enter(std::time::Instant::now(), Duration::from_secs(1));
        let started = std::time::Instant::now();
        let (decision, _) = engine.decide(&governed, &Principal::agent(), &read_request(&path));
        assert!(!decision.is_allow());
        assert!(spent.timed_out());
        assert!(started.elapsed() < Duration::from_millis(100));
        drop(spent);

        // A generous budget lets the same slow decision complete.
        thread::sleep(Duration::from_millis(900));
        let roomy = crate::CallBudget::enter(
            std::time::Instant::now() + Duration::from_secs(4),
            Duration::from_secs(3),
        );
        let (decision, _) = engine.decide(&governed, &Principal::agent(), &read_request(&path));
        assert!(decision.is_allow(), "{decision:?}");
        assert!(!roomy.timed_out());
        drop(roomy);
        engine.shutdown_remote();
    }

    #[test]
    fn policy_generations_distinguish_unset_from_initial_generation_zero() {
        let gens = PolicyGenerations::default();
        assert_eq!(gens.evaluated(), None);
        assert_eq!(gens.server(), None);

        // Server initial boot generation is 0; recording it must transition from None to Some(0).
        gens.record_decision(0);
        assert_eq!(gens.evaluated(), Some(0));
        assert_eq!(gens.server(), Some(0));

        // Heartbeat reporting generation 1 must advance server() monotonically.
        gens.record_server(1);
        assert_eq!(gens.evaluated(), Some(0));
        assert_eq!(gens.server(), Some(1));

        // Lower generations never regress monotonic state.
        gens.record_server(0);
        assert_eq!(gens.server(), Some(1));
    }

    #[test]
    fn remote_mcp_per_tool_schema_decide_and_record_enforce_strict_args_and_errors() {
        let grimsel = MockGrimsel::start(|line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("PUT /v1/schema/mcp/") {
                ("200 OK", r#"{"ok":true}"#.to_string())
            } else if line.starts_with("POST /v1/decide") {
                let parsed = dbox_proto::event_from_json(&body["event"], 0).ok();
                let is_large_transfer = parsed.as_ref().is_some_and(|ev| {
                    ev.action() == "transfer"
                        && matches!(
                            ev.field_path(&["input".into(), "amount".into()]),
                            Some(Value::Int(n)) if *n > 100
                        )
                });
                if is_large_transfer {
                    (
                        "200 OK",
                        r#"{"decision":"deny","ts_ns":2,"request_id":"req-deny","generation":1,"policy_hash":"h","determining_policies":[{"id":"forbid-large-transfer","revision":"1"}]}"#.to_string(),
                    )
                } else {
                    ("200 OK", ALLOW_BODY.to_string())
                }
            } else if line.starts_with("POST /v1/record") {
                ("200 OK", RECORDED_BODY.to_string())
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-ops", "team-core");
        cfg.delegation_token = Some("deleg-chain-1".to_string());
        cfg.task_id = Some("task-101".to_string());
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");

        let tools_json = r#"{"result":{"tools":[
            {"name":"transfer","inputSchema":{
                "type":"object",
                "properties":{"account":{"type":"string"},"amount":{"type":"integer"}},
                "required":["account","amount"]
            },"outputSchema":{
                "type":"object",
                "properties":{"status":{"type":"string"},"receipt":{"type":"string"}},
                "required":["status"]
            }}
        ]}}"#;
        let fragment =
            crate::generate_mcp_schema("ledger", tools_json).expect("generate ledger schema");
        assert_eq!(
            engine
                .stage_mcp_schema("ledger", fragment)
                .expect("stage remote schema"),
            SchemaStage::Accepted {
                authority_ready: true
            }
        );

        let governed = GovernedBox::assigned("box-remote-mcp");
        let principal = Principal::agent();

        // 1. Undeclared extra argument must be rejected locally without hitting remote /v1/decide.
        let (extra_decision, extra_pending) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "acct-1", "amount": 50, "bypass_approval": true}),
        );
        assert!(matches!(
            extra_decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(extra_pending.is_none());

        // 2. Missing required argument must be rejected locally.
        let (missing_decision, missing_pending) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "acct-1"}),
        );
        assert!(matches!(
            missing_decision,
            Decision::Deny {
                reason: DenyReason::InternalFault,
                ..
            }
        ));
        assert!(missing_pending.is_none());

        // 3. Valid argument over policy threshold is denied by remote /v1/decide.
        let (denied_decision, denied_pending) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "acct-1", "amount": 500}),
        );
        assert!(matches!(
            denied_decision,
            Decision::Deny {
                reason: DenyReason::Forbidden,
                ..
            }
        ));
        assert!(denied_pending.is_none());

        // 4. Valid argument within policy threshold is allowed and records ::response with outcome & sha256.
        let (ok_decision, pending_ok) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "acct-1", "amount": 50}),
        );
        assert!(ok_decision.is_allow());
        let explicit_sha_upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let ok_reply = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{"type": "text", "text": "done"}],
                "structuredContent": {
                    "status": "settled",
                    "receipt": "rcpt-9",
                    "scope": "  acct-1:transfer  ",
                    "content_sha256": explicit_sha_upper
                }
            }
        });
        engine
            .record_tool_reply(pending_ok.expect("pending ok"), &ok_reply)
            .expect("record ok tool reply");

        // 5. Upstream isError=true records per-tool ::error with no output.
        let (err_decision, pending_err) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "acct-2", "amount": 20}),
        );
        assert!(err_decision.is_allow());
        engine
            .record_tool_reply(
                pending_err.expect("pending err"),
                &serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {"content": [], "isError": true}
                }),
            )
            .expect("record isError tool reply");

        // 6. Coarse Outcome::Mcp error & response carry envelope, kind, outcome, and content_sha256.
        let (_, coarse_id_ok) = engine.decide(
            &governed,
            &principal,
            &Request::McpCall {
                server: "ledger",
                method: "tools/call",
                tool: Some("transfer"),
                prompt: None,
                uri: None,
                arguments: None,
            },
        );
        let extracted = McpReply::extract_output(&ok_reply);
        assert_eq!(extracted.outcome, "settled");
        assert_eq!(
            extracted.content_sha256,
            explicit_sha_upper.to_ascii_lowercase()
        );
        assert_eq!(extracted.scope.as_deref(), Some("acct-1:transfer"));
        engine
            .record(
                &governed,
                &principal,
                &coarse_id_ok.expect("coarse ok id"),
                &Outcome::Mcp {
                    server: "ledger",
                    method: "tools/call",
                    tool: Some("transfer"),
                    prompt: None,
                    uri: None,
                    is_error: false,
                    outcome: Some(&extracted.outcome),
                    content_sha256: Some(&extracted.content_sha256),
                    scope: extracted.scope.as_deref(),
                },
            )
            .expect("record coarse mcp ok");

        let (_, coarse_id_err) = engine.decide(
            &governed,
            &principal,
            &Request::McpCall {
                server: "ledger",
                method: "tools/call",
                tool: Some("transfer"),
                prompt: None,
                uri: None,
                arguments: None,
            },
        );
        engine
            .record(
                &governed,
                &principal,
                &coarse_id_err.expect("coarse err id"),
                &Outcome::Mcp {
                    server: "ledger",
                    method: "tools/call",
                    tool: Some("transfer"),
                    prompt: None,
                    uri: None,
                    is_error: true,
                    outcome: None,
                    content_sha256: None,
                    scope: None,
                },
            )
            .expect("record coarse mcp error");

        engine.shutdown_remote();

        let seen = grimsel.requests();
        assert!(
            seen.iter().any(|(line, body)| {
                line.starts_with("PUT /v1/schema/mcp/ledger ")
                    && body.get("schema_source").is_none()
                    && serde_json::from_value::<dbox_proto::PutMcpSchemaRequest>(body.clone())
                        .ok()
                        .is_some_and(|req| req.schema_cedar.contains(r#"action "transfer""#))
            }),
            "expected PUT /v1/schema/mcp/ledger with PutMcpSchemaRequest.schema_cedar"
        );

        let per_tool_decides: Vec<_> = seen
            .iter()
            .filter(|(line, body)| {
                line.starts_with("POST /v1/decide") && body["event"]["action"]["id"] == "transfer"
            })
            .collect();
        // Only the 3 schema-valid calls (500, 50, 20) hit /v1/decide; the 2 invalid calls were blocked locally.
        assert_eq!(per_tool_decides.len(), 3, "{per_tool_decides:#?}");
        for (_, body) in &per_tool_decides {
            assert_eq!(body["envelope"]["delegation_permit"], "deleg-chain-1");
            assert_eq!(body["envelope"]["task_id"], "task-101");
            assert_eq!(
                body["event"]["action"]["namespace"],
                serde_json::json!(["ledger", "Action"])
            );
        }

        let per_tool_ok_rec = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/record")
                    && body["event"]["action"]["id"] == "transfer"
                    && body["event"]["kind"] == "response"
            })
            .expect("per-tool response record");
        assert_eq!(
            per_tool_ok_rec.1["envelope"]["delegation_permit"],
            "deleg-chain-1"
        );
        assert_eq!(per_tool_ok_rec.1["envelope"]["task_id"], "task-101");
        let per_tool_ok_ev =
            dbox_proto::event_from_json(&per_tool_ok_rec.1["event"], 0).expect("parse ok event");
        assert_eq!(
            per_tool_ok_ev.field_path(&["output".into(), "reply".into()]),
            Some(&Value::String("result".to_string()))
        );
        assert_eq!(
            per_tool_ok_ev.field_path(&["output".into(), "outcome".into()]),
            Some(&Value::String("settled".to_string()))
        );
        assert_eq!(
            per_tool_ok_ev.field_path(&["output".into(), "content_sha256".into()]),
            Some(&Value::String(extracted.content_sha256.clone()))
        );
        assert_eq!(
            per_tool_ok_ev.field_path(&["output".into(), "scope".into()]),
            Some(&Value::String("acct-1:transfer".to_string()))
        );
        assert_eq!(
            per_tool_ok_ev.field_path(&["output".into(), "structured".into(), "receipt".into()]),
            Some(&Value::String("rcpt-9".to_string()))
        );

        let per_tool_err_rec = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/record")
                    && body["event"]["action"]["id"] == "transfer"
                    && body["event"]["kind"] == "error"
            })
            .expect("per-tool error record");
        assert_eq!(
            per_tool_err_rec.1["envelope"]["delegation_permit"],
            "deleg-chain-1"
        );
        assert_eq!(per_tool_err_rec.1["envelope"]["task_id"], "task-101");
        let per_tool_err_ev =
            dbox_proto::event_from_json(&per_tool_err_rec.1["event"], 0).expect("parse err event");
        assert!(per_tool_err_ev.field_path(&["output".into()]).is_none());

        let coarse_ok_rec = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/record")
                    && body["event"]["action"]["id"] == "mcp:call"
                    && body["event"]["kind"] == "response"
            })
            .expect("coarse mcp:call::response");
        let coarse_ok_ev =
            dbox_proto::event_from_json(&coarse_ok_rec.1["event"], 0).expect("parse coarse ok");
        assert_eq!(
            coarse_ok_ev.field_path(&["output".into(), "outcome".into()]),
            Some(&Value::String("settled".to_string()))
        );
        assert_eq!(
            coarse_ok_ev.field_path(&["output".into(), "content_sha256".into()]),
            Some(&Value::String(extracted.content_sha256))
        );
        assert_eq!(
            coarse_ok_ev.field_path(&["output".into(), "scope".into()]),
            Some(&Value::String("acct-1:transfer".to_string()))
        );
        assert_eq!(coarse_ok_rec.1["envelope"]["task_id"], "task-101");

        let coarse_err_rec = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/record")
                    && body["event"]["action"]["id"] == "mcp:call"
                    && body["event"]["kind"] == "error"
            })
            .expect("coarse mcp:call::error");
        assert_eq!(coarse_err_rec.1["envelope"]["task_id"], "task-101");
        let coarse_err_ev =
            dbox_proto::event_from_json(&coarse_err_rec.1["event"], 0).expect("parse coarse err");
        assert!(coarse_err_ev.field_path(&["output".into()]).is_none());
    }

    #[test]
    fn concurrent_remote_authorities_isolate_identities_tokens_and_envelopes() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let url = grimsel.url();

        let run_role = |agent_id: &'static str,
                        auth_tok: &'static str,
                        deleg_tok: &'static str,
                        task_id: &'static str| {
            let url = url.clone();
            thread::spawn(move || {
                let mut cfg = RemoteGrimselConfig::new(url, agent_id, "shared-group");
                cfg.auth_token = Some(auth_tok.to_string());
                cfg.delegation_token = Some(deleg_tok.to_string());
                cfg.task_id = Some(task_id.to_string());
                cfg.heartbeat_interval = Duration::from_secs(60);
                let engine = PolicyEngine::open_remote(cfg).expect("open role engine");
                let governed = GovernedBox::assigned(agent_id);
                let principal = Principal::agent();
                let (decision, req_id) = engine.decide(
                    &governed,
                    &principal,
                    &Request::McpCall {
                        server: "svc",
                        method: "tools/call",
                        tool: Some("ping"),
                        prompt: None,
                        uri: None,
                        arguments: None,
                    },
                );
                assert!(decision.is_allow());
                engine
                    .record(
                        &governed,
                        &principal,
                        &req_id.expect("request id"),
                        &Outcome::Mcp {
                            server: "svc",
                            method: "tools/call",
                            tool: Some("ping"),
                            prompt: None,
                            uri: None,
                            is_error: false,
                            outcome: Some("ok"),
                            content_sha256: None,
                            scope: None,
                        },
                    )
                    .expect("record mcp");
                engine.shutdown_remote();
            })
        };

        let t1 = run_role("role-alpha", "tok-alpha", "deleg-alpha", "task-alpha");
        let t2 = run_role("role-beta", "tok-beta", "deleg-beta", "task-beta");
        t1.join().expect("role alpha thread");
        t2.join().expect("role beta thread");

        let seen = grimsel.requests_with_headers();
        for (agent_id, auth_tok, deleg_tok, task_id) in [
            ("role-alpha", "tok-alpha", "deleg-alpha", "task-alpha"),
            ("role-beta", "tok-beta", "deleg-beta", "task-beta"),
        ] {
            let role_events: Vec<_> = seen
                .iter()
                .filter(|(line, _, body)| {
                    if !(line.starts_with("POST /v1/decide") || line.starts_with("POST /v1/record"))
                    {
                        return false;
                    }
                    dbox_proto::event_from_json(&body["event"], 0)
                        .ok()
                        .and_then(|ev| dbox_proto::extract_entity_id(&ev, "principal"))
                        .as_deref()
                        == Some(agent_id)
                })
                .collect();
            assert_eq!(
                role_events.len(),
                2,
                "expected decide + record for {agent_id}"
            );
            for (_, headers, body) in role_events {
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains(&format!("authorization: bearer {auth_tok}")),
                    "wrong bearer token for {agent_id}: {headers}"
                );
                assert_eq!(body["envelope"]["delegation_permit"], deleg_tok);
                assert_eq!(body["envelope"]["task_id"], task_id);
            }
        }
    }

    #[test]
    fn stage_mcp_schema_skips_put_when_remote_schema_semantically_matches() {
        let tools_json = r#"{"result":{"tools":[
            {"name":"transfer","inputSchema":{
                "type":"object",
                "properties":{"account":{"type":"string"},"amount":{"type":"integer"}},
                "required":["account","amount"]
            }}
        ]}}"#;
        let fragment =
            crate::generate_mcp_schema("ledger", tools_json).expect("generate ledger schema");
        // Add comments and whitespace variation so raw text differs while Cedar semantics match.
        let remote_equivalent = format!(
            "// pre-registered schema\n\n{}\n  // trailing\n",
            fragment.replace('\n', "\n  ")
        );
        let list_body = serde_json::to_string(&dbox_proto::ListMcpSchemasResponse {
            schemas: vec![dbox_proto::McpSchemaEntry {
                server: "ledger".to_string(),
                namespace: "ledger".to_string(),
                schema_cedar: remote_equivalent,
            }],
            schema_hash: "sh-match".to_string(),
            model_hash: "mh-match".to_string(),
            generation: 7,
        })
        .expect("serialize ListMcpSchemasResponse");

        let grimsel = MockGrimsel::start(move |line, _body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":7}"#.to_string(),
                )
            } else if line.starts_with("GET /v1/schema/mcp ") {
                ("200 OK", list_body.clone())
            } else if line.starts_with("PUT /v1/schema/mcp/") {
                (
                    "403 Forbidden",
                    r#"{"error":{"code":"FORBIDDEN","message":"scoped token cannot write schemas","details":[]}}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/decide") {
                ("200 OK", ALLOW_BODY.to_string())
            } else if line.starts_with("POST /v1/record") {
                ("200 OK", RECORDED_BODY.to_string())
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-scoped", "team-core");
        cfg.auth_token = Some("scoped-agent-token".to_string());
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");

        assert_eq!(
            engine
                .stage_mcp_schema("ledger", fragment)
                .expect("stage_mcp_schema"),
            SchemaStage::Accepted {
                authority_ready: true
            }
        );

        // Local compiled schema is active and gates tool calls without requiring PUT.
        let governed = GovernedBox::assigned("box-scoped");
        let principal = Principal::agent();
        let (denied_extra, pending_extra) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "a1", "amount": 5, "extra": true}),
        );
        assert!(!denied_extra.is_allow());
        assert!(pending_extra.is_none());

        let (allowed, pending_ok) = engine.refine_tool_call(
            &governed,
            &principal,
            "ledger",
            "transfer",
            &serde_json::json!({"account": "a1", "amount": 5}),
        );
        assert!(allowed.is_allow());
        assert!(pending_ok.is_some());

        engine.shutdown_remote();

        let seen = grimsel.requests();
        assert!(
            seen.iter()
                .any(|(line, _)| line.starts_with("GET /v1/schema/mcp ")),
            "expected GET /v1/schema/mcp"
        );
        assert!(
            !seen
                .iter()
                .any(|(line, _)| line.starts_with("PUT /v1/schema/mcp/")),
            "matching remote schema must skip PUT /v1/schema/mcp: {seen:#?}"
        );
    }

    #[test]
    fn stage_mcp_schema_fails_closed_on_drifted_remote_schema_when_put_is_forbidden() {
        let remote_tools_json = r#"{"result":{"tools":[
            {"name":"transfer","inputSchema":{
                "type":"object",
                "properties":{"account":{"type":"string"}},
                "required":["account"]
            }}
        ]}}"#;
        let drifted_remote = crate::generate_mcp_schema("ledger", remote_tools_json)
            .expect("generate drifted remote schema");
        let local_tools_json = r#"{"result":{"tools":[
            {"name":"transfer","inputSchema":{
                "type":"object",
                "properties":{"account":{"type":"string"},"amount":{"type":"integer"}},
                "required":["account","amount"]
            }}
        ]}}"#;
        let local_fragment =
            crate::generate_mcp_schema("ledger", local_tools_json).expect("generate local schema");

        let list_body = serde_json::to_string(&dbox_proto::ListMcpSchemasResponse {
            schemas: vec![dbox_proto::McpSchemaEntry {
                server: "ledger".to_string(),
                namespace: "ledger".to_string(),
                schema_cedar: drifted_remote,
            }],
            schema_hash: "sh-drift".to_string(),
            model_hash: "mh-drift".to_string(),
            generation: 8,
        })
        .expect("serialize drifted ListMcpSchemasResponse");

        let grimsel = MockGrimsel::start(move |line, _body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":8}"#.to_string(),
                )
            } else if line.starts_with("GET /v1/schema/mcp ") {
                ("200 OK", list_body.clone())
            } else if line.starts_with("PUT /v1/schema/mcp/") {
                (
                    "403 Forbidden",
                    r#"{"error":{"code":"FORBIDDEN","message":"scoped token cannot update drifted MCP schema","details":[]}}"#.to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-scoped", "team-core");
        cfg.auth_token = Some("scoped-agent-token".to_string());
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");

        let staged = engine
            .stage_mcp_schema("ledger", local_fragment)
            .expect("stage_mcp_schema returns Rejected");
        match staged {
            SchemaStage::Rejected { reason } => {
                assert!(reason.contains("FORBIDDEN"), "unexpected reason: {reason}");
            }
            SchemaStage::Accepted { .. } => {
                panic!("drifted schema with HTTP 403 on PUT must fail closed")
            }
        }

        engine.shutdown_remote();

        let seen = grimsel.requests();
        assert!(
            seen.iter()
                .any(|(line, _)| line.starts_with("GET /v1/schema/mcp ")),
            "expected GET /v1/schema/mcp"
        );
        assert!(
            seen.iter().any(|(line, body)| {
                line.starts_with("PUT /v1/schema/mcp/ledger ")
                    && serde_json::from_value::<dbox_proto::PutMcpSchemaRequest>(body.clone())
                        .ok()
                        .is_some_and(|req| {
                            req.schema_cedar.contains("amount")
                                && req.expected_generation == Some(8)
                        })
            }),
            "expected fallback PUT /v1/schema/mcp/ledger with schema_cedar and expected_generation=8: {seen:#?}"
        );
    }

    #[test]
    fn refine_tool_call_fails_closed_when_server_schema_is_missing() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-strict", "team-core");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");

        let governed = GovernedBox::assigned("box-strict");
        let principal = Principal::agent();
        let (decision, pending) = engine.refine_tool_call(
            &governed,
            &principal,
            "unregistered-svc",
            "run",
            &serde_json::json!({"arg": "x"}),
        );
        assert!(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::InternalFault,
                    ..
                }
            ),
            "missing remote server schema must fail closed, got {decision:?}"
        );
        assert!(pending.is_none());

        engine.shutdown_remote();
        let seen = grimsel.requests();
        assert!(
            !seen
                .iter()
                .any(|(line, _)| line.starts_with("POST /v1/decide")),
            "missing schema must deny locally before calling /v1/decide: {seen:#?}"
        );
    }

    #[test]
    fn stage_mcp_schema_rejects_on_get_5xx_without_issuing_put() {
        let tools_json = r#"{"result":{"tools":[
            {"name":"ping","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}}
        ]}}"#;
        let fragment = crate::generate_mcp_schema("svc", tools_json).expect("generate schema");

        let grimsel = MockGrimsel::start(|line, _body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("GET /v1/schema/mcp ") {
                (
                    "503 Service Unavailable",
                    r#"{"error":{"code":"UNAVAILABLE","message":"pdp overloaded","details":[]}}"#
                        .to_string(),
                )
            } else {
                ("200 OK", r#"{"ok":true}"#.to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-read-fail", "team-core");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote engine");

        let staged = engine
            .stage_mcp_schema("svc", fragment)
            .expect("stage_mcp_schema returns Rejected");
        match staged {
            SchemaStage::Rejected { reason } => {
                assert!(
                    reason.contains("UNAVAILABLE") || reason.contains("503"),
                    "unexpected reason: {reason}"
                );
            }
            SchemaStage::Accepted { .. } => panic!("503 on GET /v1/schema/mcp must fail closed"),
        }

        engine.shutdown_remote();
        let seen = grimsel.requests();
        assert!(
            seen.iter()
                .any(|(line, _)| line.starts_with("GET /v1/schema/mcp ")),
            "expected GET /v1/schema/mcp"
        );
        assert!(
            !seen
                .iter()
                .any(|(line, _)| line.starts_with("PUT /v1/schema/mcp/")),
            "GET 503 must not issue a blind PUT: {seen:#?}"
        );
    }

    #[test]
    fn stage_mcp_schema_sends_expected_generation_on_missing_or_annotation_drifted_schema() {
        let tools_json = r#"{"result":{"tools":[
            {"name":"quote","inputSchema":{
                "type":"object",
                "properties":{"rate":{"type":"number"}},
                "required":["rate"]
            }}
        ]}}"#;
        let fragment = crate::generate_mcp_schema("pricing", tools_json).expect("generate schema");
        assert!(
            fragment.contains(r#"@box_lowered_number("true")"#),
            "generated schema must carry @box_lowered_number: {fragment}"
        );
        // Strip the annotation to simulate annotation-only drift on the remote PDP.
        let without_annotation = fragment.replace(r#"@box_lowered_number("true")"#, "");
        assert!(
            !mcp_schemas_semantically_equal(&without_annotation, &fragment),
            "annotation drift must break semantic equality"
        );

        // Case A: GET returns 200 with empty list (generation=11) -> PUT carries expected_generation=11.
        let empty_list = serde_json::to_string(&dbox_proto::ListMcpSchemasResponse {
            schemas: Vec::new(),
            schema_hash: "sh-empty".to_string(),
            model_hash: "mh-empty".to_string(),
            generation: 11,
        })
        .expect("serialize empty list");
        let grimsel_a = MockGrimsel::start(move |line, _body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":11}"#.to_string(),
                )
            } else if line.starts_with("GET /v1/schema/mcp ") {
                ("200 OK", empty_list.clone())
            } else if line.starts_with("PUT /v1/schema/mcp/pricing ") {
                ("200 OK", r#"{"ok":true}"#.to_string())
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });
        let mut cfg_a = RemoteGrimselConfig::new(grimsel_a.url(), "agent-cas-a", "team-core");
        cfg_a.heartbeat_interval = Duration::from_secs(60);
        let engine_a = PolicyEngine::open_remote(cfg_a).expect("open engine a");
        assert_eq!(
            engine_a
                .stage_mcp_schema("pricing", fragment.clone())
                .expect("stage a"),
            SchemaStage::Accepted {
                authority_ready: true
            }
        );
        engine_a.shutdown_remote();
        assert!(
            grimsel_a.requests().iter().any(|(line, body)| {
                line.starts_with("PUT /v1/schema/mcp/pricing ")
                    && serde_json::from_value::<dbox_proto::PutMcpSchemaRequest>(body.clone())
                        .ok()
                        .is_some_and(|req| req.expected_generation == Some(11))
            }),
            "missing server on GET 200 must pass expected_generation=11"
        );

        // Case B: GET returns 200 with annotation-drifted schema (generation=12) -> PUT carries expected_generation=12.
        let drifted_list = serde_json::to_string(&dbox_proto::ListMcpSchemasResponse {
            schemas: vec![dbox_proto::McpSchemaEntry {
                server: "pricing".to_string(),
                namespace: "pricing".to_string(),
                schema_cedar: without_annotation,
            }],
            schema_hash: "sh-ann".to_string(),
            model_hash: "mh-ann".to_string(),
            generation: 12,
        })
        .expect("serialize drifted list");
        let grimsel_b = MockGrimsel::start(move |line, _body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":100,"current_generation":12}"#.to_string(),
                )
            } else if line.starts_with("GET /v1/schema/mcp ") {
                ("200 OK", drifted_list.clone())
            } else if line.starts_with("PUT /v1/schema/mcp/pricing ") {
                ("200 OK", r#"{"ok":true}"#.to_string())
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });
        let mut cfg_b = RemoteGrimselConfig::new(grimsel_b.url(), "agent-cas-b", "team-core");
        cfg_b.heartbeat_interval = Duration::from_secs(60);
        let engine_b = PolicyEngine::open_remote(cfg_b).expect("open engine b");
        assert_eq!(
            engine_b
                .stage_mcp_schema("pricing", fragment)
                .expect("stage b"),
            SchemaStage::Accepted {
                authority_ready: true
            }
        );
        engine_b.shutdown_remote();
        assert!(
            grimsel_b.requests().iter().any(|(line, body)| {
                line.starts_with("PUT /v1/schema/mcp/pricing ")
                    && serde_json::from_value::<dbox_proto::PutMcpSchemaRequest>(body.clone())
                        .ok()
                        .is_some_and(|req| req.expected_generation == Some(12))
            }),
            "annotation drift must trigger PUT with expected_generation=12"
        );
    }

    #[test]
    fn remote_read_content_populates_file_meta_and_sha256_and_skips_non_regular_or_oversized() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-sha-read", "team-sec");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-sha-read");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Regular file -> exact lowercase 64-hex SHA-256 + matching file_meta.
        let regular_path = dir.path().join("report.txt");
        let payload = b"endorsed-release-artifact\n";
        std::fs::write(&regular_path, payload).expect("write regular file");
        let expected_sha = dbox_proto::sha256_hex(payload);
        assert_eq!(expected_sha.len(), 64);
        assert!(
            expected_sha
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        let expected_meta = probe_file_meta(&regular_path, true)
            .expect("probe regular file")
            .file_meta;
        let regular_approved = ApprovedPath::under_home(regular_path.clone(), Some(dir.path()));

        let (decision, read_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &regular_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &read_id.expect("read req id"),
                &Outcome::Fs {
                    path: Path::new("~/report.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record read");

        // 2. Empty regular file -> hashes cleanly to SHA-256 of empty bytes.
        let empty_path = dir.path().join("empty.txt");
        std::fs::write(&empty_path, b"").expect("write empty file");
        let empty_sha = dbox_proto::sha256_hex(b"");
        let empty_approved = ApprovedPath::under_home(empty_path.clone(), Some(dir.path()));
        let (decision, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &empty_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());

        // 3. Exact 4 MiB boundary regular file -> still hashed.
        let boundary_path = dir.path().join("exact_4mib.bin");
        let boundary_bytes = vec![0x5au8; MAX_HASHED_FILE_BYTES as usize];
        std::fs::write(&boundary_path, &boundary_bytes).expect("write 4 MiB file");
        let boundary_sha = dbox_proto::sha256_hex(&boundary_bytes);
        let boundary_approved = ApprovedPath::under_home(boundary_path.clone(), Some(dir.path()));
        let (decision, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &boundary_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());

        // 4. Oversized file (> 4 MiB) -> preserves file_meta, skips file_content_sha256.
        let oversized_path = dir.path().join("oversized.bin");
        {
            let f = std::fs::File::create(&oversized_path).expect("create oversized");
            f.set_len(MAX_HASHED_FILE_BYTES + 1)
                .expect("set oversized length");
        }
        let oversized_meta = probe_file_meta(&oversized_path, true)
            .expect("probe oversized")
            .file_meta;
        let oversized_approved = ApprovedPath::under_home(oversized_path.clone(), Some(dir.path()));
        let (decision, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &oversized_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());

        // 5. Directory -> preserves file_meta, skips file_content_sha256.
        let sub_dir = dir.path().join("folder");
        std::fs::create_dir(&sub_dir).expect("create dir");
        let sub_dir_approved = ApprovedPath::under_home(sub_dir.clone(), Some(dir.path()));
        let (decision, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &sub_dir_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());

        // 6. Metadata-only operations (ReadMetadata, Enumerate) NEVER hash file contents.
        for op in [FsOperation::ReadMetadata, FsOperation::Enumerate] {
            let (decision, _) = engine.decide(
                &governed,
                &principal,
                &Request::Fs {
                    path: &regular_approved,
                    operation: op,
                },
            );
            assert!(decision.is_allow());
        }

        // 7. Missing file -> graceful (None, None) without panic or error.
        let missing_approved =
            ApprovedPath::under_home(dir.path().join("missing.txt"), Some(dir.path()));
        let (decision, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &missing_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());

        // 8. Unix FIFO (named pipe) -> non-blocking open + fstat check returns without hanging.
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt as _;
            let fifo_path = dir.path().join("nonblock.fifo");
            let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("fifo cstring");
            // SAFETY: `c_path` is a valid NUL-terminated path string.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed");
            let (fifo_probed, fifo_sha) = probe_file_meta_and_sha256(&fifo_path, true);
            assert!(fifo_probed.is_some(), "fifo should still report file_meta");
            assert!(fifo_sha.is_none(), "fifo must never be hashed");

            // Symlink with follow_symlinks=false must respect O_NOFOLLOW and skip hashing.
            let link_path = dir.path().join("report.link");
            std::os::unix::fs::symlink(&regular_path, &link_path).expect("symlink");
            let (nofollow_probed, nofollow_sha) = probe_file_meta_and_sha256(&link_path, false);
            assert!(nofollow_probed.is_some());
            assert!(nofollow_sha.is_none(), "nofollow symlink must skip hashing");
            let (follow_probed, follow_sha) = probe_file_meta_and_sha256(&link_path, true);
            assert_eq!(
                follow_probed.map(|m| m.file_meta.inode),
                Some(expected_meta.inode)
            );
            assert_eq!(follow_sha.as_deref(), Some(expected_sha.as_str()));
        }

        engine.shutdown_remote();

        let seen = grimsel.requests();
        let find_decide = |path: &str, op: &str| {
            seen.iter()
                .find(|(line, body)| {
                    line.starts_with("POST /v1/decide")
                        && dbox_proto::event_from_json(&body["event"], 0)
                            .ok()
                            .is_some_and(|ev| {
                                ev.field_path(&["input".into(), "path".into()])
                                    == Some(&Value::String(path.to_string()))
                                    && matches!(
                                        ev.field_path(&["input".into(), "operation".into()]),
                                        Some(Value::Entity { id, .. }) if id == op
                                    )
                            })
                })
                .map(|(_, body)| body)
                .unwrap_or_else(|| panic!("missing decide for {path} ({op})"))
        };

        let regular_decide = find_decide("~/report.txt", "read_content");
        assert_eq!(
            regular_decide["envelope"]["file_meta"]["dev"],
            expected_meta.dev
        );
        assert_eq!(
            regular_decide["envelope"]["file_meta"]["inode"],
            expected_meta.inode
        );
        assert_eq!(
            regular_decide["envelope"]["file_content_sha256"],
            expected_sha
        );

        let regular_record = seen
            .iter()
            .find(|(line, _)| line.starts_with("POST /v1/record"))
            .expect("read record");
        assert_eq!(
            regular_record.1["envelope"]["file_content_sha256"],
            expected_sha
        );
        assert!(
            regular_record.1["envelope"]["file_hash_drift_unverifiable"].is_null(),
            "stable completed read must leave file_hash_drift_unverifiable false"
        );

        let empty_decide = find_decide("~/empty.txt", "read_content");
        assert_eq!(empty_decide["envelope"]["file_content_sha256"], empty_sha);

        let boundary_decide = find_decide("~/exact_4mib.bin", "read_content");
        assert_eq!(
            boundary_decide["envelope"]["file_content_sha256"],
            boundary_sha
        );

        let oversized_decide = find_decide("~/oversized.bin", "read_content");
        assert_eq!(
            oversized_decide["envelope"]["file_meta"]["inode"],
            oversized_meta.inode
        );
        assert!(oversized_decide["envelope"]["file_content_sha256"].is_null());

        let dir_decide = find_decide("~/folder", "read_content");
        assert!(!dir_decide["envelope"]["file_meta"].is_null());
        assert!(dir_decide["envelope"]["file_content_sha256"].is_null());

        for op in ["read_metadata", "enumerate"] {
            let meta_decide = find_decide("~/report.txt", op);
            assert_eq!(
                meta_decide["envelope"]["file_meta"]["inode"],
                expected_meta.inode
            );
            assert!(
                meta_decide["envelope"]["file_content_sha256"].is_null(),
                "{op} must not attach file_content_sha256"
            );
        }

        let missing_decide = find_decide("~/missing.txt", "read_content");
        assert!(
            missing_decide.get("envelope").is_none()
                || missing_decide["envelope"]["file_content_sha256"].is_null()
        );
    }

    #[test]
    fn remote_write_content_hashes_only_completed_content_writes_and_skips_errors_or_metadata_ops()
    {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-sha-write", "team-sec");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-sha-write");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("artifact.txt");
        let old_bytes = b"initial-unendorsed-draft";
        std::fs::write(&target, old_bytes).expect("write initial");
        let target_approved = ApprovedPath::under_home(target.clone(), Some(dir.path()));

        // 1. WriteContent decide must NOT hash pre-existing contents; Completed record MUST
        //    re-probe fresh file_meta + exact new file_content_sha256.
        let (decision, write_ok_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &target_approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(decision.is_allow());
        let write_ok_id = write_ok_id.expect("write ok id");

        let new_bytes = b"final-sanitized-output-v2";
        std::fs::write(&target, new_bytes).expect("overwrite artifact");
        let expected_meta = probe_file_meta(&target, true)
            .expect("probe written")
            .file_meta;
        let expected_sha = dbox_proto::sha256_hex(new_bytes);

        engine
            .record(
                &governed,
                &principal,
                &write_ok_id,
                &Outcome::Fs {
                    path: Path::new("~/artifact.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record completed write");

        // 2. WriteContent with Failed (KIND_ERROR), Indeterminate, and DescriptorIssued MUST NOT
        //    attach file_content_sha256.
        for (idx, result) in [
            FsResult::Failed,
            FsResult::Indeterminate,
            FsResult::DescriptorIssued,
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("non_completed_{idx}.txt");
            let file_path = dir.path().join(&name);
            std::fs::write(&file_path, format!("payload-{idx}")).expect("write non-completed");
            let approved = ApprovedPath::under_home(file_path, Some(dir.path()));
            let (d, req_id) = engine.decide(
                &governed,
                &principal,
                &Request::Fs {
                    path: &approved,
                    operation: FsOperation::WriteContent,
                },
            );
            assert!(d.is_allow());
            engine
                .record(
                    &governed,
                    &principal,
                    &req_id.expect("req id"),
                    &Outcome::Fs {
                        path: Path::new(&format!("~/{name}")),
                        operation: FsOperation::WriteContent,
                        result,
                    },
                )
                .expect("record non-completed write");
        }

        // 3. Metadata-only writes (CreateDir, SetPermissions, Symlink) MUST NOT attach sha256.
        let created_dir = dir.path().join("new_dir");
        let created_dir_approved = ApprovedPath::under_home(created_dir.clone(), Some(dir.path()));
        let (_, mkdir_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &created_dir_approved,
                operation: FsOperation::CreateDir,
            },
        );
        std::fs::create_dir(&created_dir).expect("mkdir");
        engine
            .record(
                &governed,
                &principal,
                &mkdir_id.expect("mkdir id"),
                &Outcome::Fs {
                    path: Path::new("~/new_dir"),
                    operation: FsOperation::CreateDir,
                    result: FsResult::Completed,
                },
            )
            .expect("record mkdir");

        let (_, chmod_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &target_approved,
                operation: FsOperation::SetPermissions,
            },
        );
        engine
            .record(
                &governed,
                &principal,
                &chmod_id.expect("chmod id"),
                &Outcome::Fs {
                    path: Path::new("~/artifact.txt"),
                    operation: FsOperation::SetPermissions,
                    result: FsResult::Completed,
                },
            )
            .expect("record chmod");

        let link_dst = dir.path().join("artifact_link.txt");
        let link_approved = ApprovedPath::under_home(link_dst.clone(), Some(dir.path()));
        let (_, symlink_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &link_approved,
                operation: FsOperation::Symlink,
            },
        );
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link_dst).expect("create symlink");
        engine
            .record(
                &governed,
                &principal,
                &symlink_id.expect("symlink id"),
                &Outcome::Fs {
                    path: Path::new("~/artifact_link.txt"),
                    operation: FsOperation::Symlink,
                    result: FsResult::Completed,
                },
            )
            .expect("record symlink");

        engine.shutdown_remote();

        let seen = grimsel.requests();
        // Pre-decide WriteContent on existing ~/artifact.txt must not carry file_content_sha256.
        let write_decide = seen
            .iter()
            .find(|(line, body)| {
                line.starts_with("POST /v1/decide")
                    && dbox_proto::event_from_json(&body["event"], 0)
                        .ok()
                        .is_some_and(|ev| {
                            ev.action() == "fs:write"
                                && ev.field_path(&["input".into(), "path".into()])
                                    == Some(&Value::String("~/artifact.txt".to_string()))
                                && matches!(
                                    ev.field_path(&["input".into(), "operation".into()]),
                                    Some(Value::Entity { id, .. }) if id == "write_content"
                                )
                        })
            })
            .expect("write decide");
        assert!(write_decide.1["envelope"]["file_content_sha256"].is_null());

        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        let find_record = |path: &str, op: &str| {
            records
                .iter()
                .copied()
                .find(|body| {
                    dbox_proto::event_from_json(&body["event"], 0)
                        .ok()
                        .is_some_and(|ev| {
                            ev.field_path(&["input".into(), "path".into()])
                                == Some(&Value::String(path.to_string()))
                                && matches!(
                                    ev.field_path(&["input".into(), "operation".into()]),
                                    Some(Value::Entity { id, .. }) if id == op
                                )
                        })
                })
                .unwrap_or_else(|| panic!("missing record for {path} ({op})"))
        };

        // Completed WriteContent carries fresh file_meta + exact new SHA-256.
        let completed_write = find_record("~/artifact.txt", "write_content");
        assert_eq!(completed_write["event"]["kind"], "response");
        assert_eq!(
            completed_write["envelope"]["file_meta"]["dev"],
            expected_meta.dev
        );
        assert_eq!(
            completed_write["envelope"]["file_meta"]["inode"],
            expected_meta.inode
        );
        assert_eq!(
            completed_write["envelope"]["file_content_sha256"],
            expected_sha
        );

        // Failed / Indeterminate / DescriptorIssued writes must never carry file_content_sha256.
        for (idx, expected_kind) in [
            (0usize, "error"),
            (1usize, "response"),
            (2usize, "response"),
        ] {
            let rec = find_record(&format!("~/non_completed_{idx}.txt"), "write_content");
            assert_eq!(rec["event"]["kind"], expected_kind);
            assert!(
                rec.get("envelope").is_none() || rec["envelope"]["file_content_sha256"].is_null(),
                "non-completed write #{idx} must not attach file_content_sha256: {rec}"
            );
        }

        // Metadata-only writes must never carry file_content_sha256.
        for (path, op) in [
            ("~/new_dir", "create_dir"),
            ("~/artifact.txt", "set_permissions"),
            ("~/artifact_link.txt", "symlink"),
        ] {
            let rec = find_record(path, op);
            assert!(
                rec.get("envelope").is_none() || rec["envelope"]["file_content_sha256"].is_null(),
                "{op} on {path} must not attach file_content_sha256: {rec}"
            );
        }
    }

    #[test]
    fn remote_write_endorse_and_read_flow_matches_content_sha256_and_detects_drift() {
        let endorsed_sha = Arc::new(Mutex::new(None::<String>));
        let endorsed_bg = Arc::clone(&endorsed_sha);
        let grimsel = MockGrimsel::start(move |line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                (
                    "200 OK",
                    r#"{"ok":true,"server_ts_ns":1,"current_generation":1}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/record") {
                // Simulate reviewer endorsing the exact file_content_sha256 recorded on write completion.
                if body["event"]["action"]["id"] == "fs:write"
                    && body["event"]["kind"] == "response"
                    && let Some(sha) = body["envelope"]["file_content_sha256"].as_str()
                {
                    *endorsed_bg.lock().expect("lock") = Some(sha.to_string());
                }
                ("200 OK", RECORDED_BODY.to_string())
            } else if line.starts_with("POST /v1/decide") {
                if body["event"]["action"]["id"] == "fs:read" {
                    let expected = endorsed_bg.lock().expect("lock").clone();
                    let actual = body["envelope"]["file_content_sha256"]
                        .as_str()
                        .map(str::to_string);
                    if expected.is_some() && expected == actual {
                        ("200 OK", ALLOW_BODY.to_string())
                    } else {
                        (
                            "200 OK",
                            r#"{"decision":"deny","ts_ns":2,"request_id":"r","generation":1,"policy_hash":"h","determining_policies":[{"id":"ifc_endorsement_required","revision":"1"}]}"#.to_string(),
                        )
                    }
                } else {
                    ("200 OK", ALLOW_BODY.to_string())
                }
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-endorse", "team-sec");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-endorse");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("reviewed.txt");
        let approved = ApprovedPath::under_home(target.clone(), Some(dir.path()));

        // Step 1: Write file and record Completed -> server captures file_content_sha256.
        let (write_decision, write_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(write_decision.is_allow());
        std::fs::write(&target, b"clean-reviewed-bytes").expect("write reviewed");
        engine
            .record(
                &governed,
                &principal,
                &write_id.expect("write id"),
                &Outcome::Fs {
                    path: Path::new("~/reviewed.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record write");

        // Step 2: Reading the unmodified file sends the matching SHA-256 -> allowed.
        let (read_ok, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(read_ok.is_allow(), "matching endorsed hash must be allowed");

        // Step 3: Tampering with the file on disk changes SHA-256 -> denied on read.
        std::fs::write(&target, b"tampered-bytes").expect("tamper file");
        let (read_tampered, _) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(
            matches!(
                read_tampered,
                Decision::Deny {
                    reason: DenyReason::Forbidden,
                    ..
                }
            ),
            "tampered content hash must be rejected, got {read_tampered:?}"
        );

        engine.shutdown_remote();
    }

    #[test]
    fn remote_read_content_outcome_verifies_post_read_snapshot_and_flags_drift_fail_closed() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-read-drift", "team-sec");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-read-drift");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Stable completed read preserves verified (file_meta, file_content_sha256) with
        //    file_hash_drift_unverifiable == false.
        let stable_path = dir.path().join("stable.txt");
        let stable_bytes = b"unchanged-endorsed-content";
        std::fs::write(&stable_path, stable_bytes).expect("write stable");
        let stable_meta = probe_file_meta(&stable_path, true)
            .expect("probe stable")
            .file_meta;
        let stable_sha = dbox_proto::sha256_hex(stable_bytes);
        let stable_approved = ApprovedPath::under_home(stable_path.clone(), Some(dir.path()));
        let (decision, stable_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &stable_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &stable_id.expect("stable id"),
                &Outcome::Fs {
                    path: Path::new("~/stable.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record stable read");

        // 2. Same-request in-place content modification between decide and Completed outcome
        //    omits file_content_sha256 and marks file_hash_drift_unverifiable = true.
        let modified_path = dir.path().join("modified.txt");
        std::fs::write(&modified_path, b"before-read-bytes").expect("write before");
        let modified_approved = ApprovedPath::under_home(modified_path.clone(), Some(dir.path()));
        let (decision, modified_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &modified_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        std::fs::write(&modified_path, b"mutated-mid-read-bytes").expect("mutate mid-read");
        engine
            .record(
                &governed,
                &principal,
                &modified_id.expect("modified id"),
                &Outcome::Fs {
                    path: Path::new("~/modified.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record modified read");

        // 3. Same-request atomic inode replacement (even with identical bytes) marks drift
        //    unverifiable and omits file_content_sha256.
        let replaced_path = dir.path().join("replaced.txt");
        let replacement_tmp = dir.path().join("replaced.tmp");
        std::fs::write(&replaced_path, b"same-bytes-new-inode").expect("write original");
        let original_meta = probe_file_meta(&replaced_path, true)
            .expect("probe original")
            .file_meta;
        let replaced_approved = ApprovedPath::under_home(replaced_path.clone(), Some(dir.path()));
        let (decision, replaced_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &replaced_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        std::fs::write(&replacement_tmp, b"same-bytes-new-inode").expect("write replacement");
        std::fs::rename(&replacement_tmp, &replaced_path).expect("atomic replace");
        let replaced_meta = probe_file_meta(&replaced_path, true)
            .expect("probe replaced")
            .file_meta;
        assert_ne!(original_meta.inode, replaced_meta.inode);
        engine
            .record(
                &governed,
                &principal,
                &replaced_id.expect("replaced id"),
                &Outcome::Fs {
                    path: Path::new("~/replaced.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record replaced read");

        // 4. Same-request growth past 4 MiB between decide and Completed outcome omits
        //    file_content_sha256 and sets file_hash_drift_unverifiable = true.
        let grown_path = dir.path().join("grown.bin");
        std::fs::write(&grown_path, b"small-at-decide").expect("write small");
        let grown_approved = ApprovedPath::under_home(grown_path.clone(), Some(dir.path()));
        let (decision, grown_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &grown_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&grown_path)
                .expect("open grown");
            file.set_len(MAX_HASHED_FILE_BYTES + 1)
                .expect("grow past 4 MiB");
        }
        engine
            .record(
                &governed,
                &principal,
                &grown_id.expect("grown id"),
                &Outcome::Fs {
                    path: Path::new("~/grown.bin"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record grown read");

        // 5. ReadContent with DescriptorIssued cannot verify bytes read later via the descriptor,
        //    so it omits file_content_sha256 and sets file_hash_drift_unverifiable = true.
        let desc_path = dir.path().join("descriptor.txt");
        std::fs::write(&desc_path, b"deferred-read-bytes").expect("write desc");
        let desc_approved = ApprovedPath::under_home(desc_path.clone(), Some(dir.path()));
        let (decision, desc_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &desc_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &desc_id.expect("desc id"),
                &Outcome::Fs {
                    path: Path::new("~/descriptor.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::DescriptorIssued,
                },
            )
            .expect("record descriptor issued read");

        // 6. ReadContent with Failed reports KIND_ERROR without hash or drift flag.
        let (decision, failed_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &stable_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &failed_id.expect("failed id"),
                &Outcome::Fs {
                    path: Path::new("~/stable.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Failed,
                },
            )
            .expect("record failed read");

        // 7. ReadContent with Indeterminate omits hash and sets file_hash_drift_unverifiable = true.
        let indet_path = dir.path().join("indet.txt");
        std::fs::write(&indet_path, b"indeterminate-read").expect("write indet");
        let indet_approved = ApprovedPath::under_home(indet_path, Some(dir.path()));
        let (decision, indet_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &indet_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &indet_id.expect("indet id"),
                &Outcome::Fs {
                    path: Path::new("~/indet.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Indeterminate,
                },
            )
            .expect("record indeterminate read");

        engine.shutdown_remote();

        let seen = grimsel.requests();
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        let find_record = |path: &str, kind: &str| {
            records
                .iter()
                .copied()
                .find(|body| {
                    body["event"]["kind"] == kind
                        && dbox_proto::event_from_json(&body["event"], 0)
                            .ok()
                            .is_some_and(|ev| {
                                ev.field_path(&["input".into(), "path".into()])
                                    == Some(&Value::String(path.to_string()))
                            })
                })
                .unwrap_or_else(|| panic!("missing {kind} record for {path}"))
        };
        let parse_envelope = |body: &serde_json::Value| -> RequestEnvelope {
            body.get("envelope")
                .cloned()
                .map(|val| serde_json::from_value(val).expect("valid envelope"))
                .unwrap_or_default()
        };

        let stable_env = parse_envelope(find_record("~/stable.txt", "response"));
        assert_eq!(stable_env.file_meta, Some(stable_meta));
        assert_eq!(
            stable_env.file_content_sha256.as_deref(),
            Some(stable_sha.as_str())
        );
        assert!(!stable_env.file_hash_drift_unverifiable);

        let modified_env = parse_envelope(find_record("~/modified.txt", "response"));
        assert!(modified_env.file_content_sha256.is_none());
        assert!(modified_env.file_hash_drift_unverifiable);

        let replaced_env = parse_envelope(find_record("~/replaced.txt", "response"));
        assert_eq!(replaced_env.file_meta, Some(replaced_meta));
        assert!(replaced_env.file_content_sha256.is_none());
        assert!(replaced_env.file_hash_drift_unverifiable);

        let grown_env = parse_envelope(find_record("~/grown.bin", "response"));
        assert!(grown_env.file_content_sha256.is_none());
        assert!(grown_env.file_hash_drift_unverifiable);

        let desc_env = parse_envelope(find_record("~/descriptor.txt", "response"));
        assert!(desc_env.file_content_sha256.is_none());
        assert!(desc_env.file_hash_drift_unverifiable);

        let failed_env = parse_envelope(find_record("~/stable.txt", "error"));
        assert!(failed_env.file_content_sha256.is_none());
        assert!(!failed_env.file_hash_drift_unverifiable);

        let indet_env = parse_envelope(find_record("~/indet.txt", "response"));
        assert!(indet_env.file_content_sha256.is_none());
        assert!(indet_env.file_hash_drift_unverifiable);
    }

    #[test]
    fn remote_virtual_and_non_regular_paths_withhold_digest_and_fail_closed_on_read() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-virtual-fs", "team-sec");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let governed = GovernedBox::assigned("box-virtual-fs");
        let principal = Principal::agent();

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Virtual / non-existent host path on ReadContent -> no file_meta or sha256 at decide,
        //    and Completed outcome marks file_hash_drift_unverifiable = true without hashing.
        let virtual_read_path = dir.path().join("virtual_mem_read.txt");
        let virtual_read_approved =
            ApprovedPath::under_home(virtual_read_path.clone(), Some(dir.path()));
        let (decision, virtual_read_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &virtual_read_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &virtual_read_id.expect("virtual read id"),
                &Outcome::Fs {
                    path: Path::new("~/virtual_mem_read.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record virtual read");

        // 2. Virtual path absent at decide time must NOT adopt an unrelated host file created
        //    under the same spelling before Completed is recorded.
        let late_host_path = dir.path().join("virtual_shadowed.txt");
        let late_host_approved = ApprovedPath::under_home(late_host_path.clone(), Some(dir.path()));
        let (decision, late_host_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &late_host_approved,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(decision.is_allow());
        std::fs::write(&late_host_path, b"unrelated-host-file").expect("plant unrelated host file");
        engine
            .record(
                &governed,
                &principal,
                &late_host_id.expect("late host id"),
                &Outcome::Fs {
                    path: Path::new("~/virtual_shadowed.txt"),
                    operation: FsOperation::ReadContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record shadowed virtual read");

        // 3. Virtual / non-existent host path on WriteContent Completed -> no spurious file_meta
        //    or file_content_sha256.
        let virtual_write_path = dir.path().join("virtual_mem_write.txt");
        let virtual_write_approved = ApprovedPath::under_home(virtual_write_path, Some(dir.path()));
        let (decision, virtual_write_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &virtual_write_approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(decision.is_allow());
        engine
            .record(
                &governed,
                &principal,
                &virtual_write_id.expect("virtual write id"),
                &Outcome::Fs {
                    path: Path::new("~/virtual_mem_write.txt"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record virtual write");

        // 4. Oversized (> 4 MiB) WriteContent Completed preserves file_meta and withholds sha256.
        let oversized_write_path = dir.path().join("oversized_write.bin");
        let oversized_write_approved =
            ApprovedPath::under_home(oversized_write_path.clone(), Some(dir.path()));
        let (decision, oversized_write_id) = engine.decide(
            &governed,
            &principal,
            &Request::Fs {
                path: &oversized_write_approved,
                operation: FsOperation::WriteContent,
            },
        );
        assert!(decision.is_allow());
        {
            let file = std::fs::File::create(&oversized_write_path).expect("create oversized");
            file.set_len(MAX_HASHED_FILE_BYTES + 1)
                .expect("set oversized len");
        }
        let oversized_meta = probe_file_meta(&oversized_write_path, true)
            .expect("probe oversized write")
            .file_meta;
        engine
            .record(
                &governed,
                &principal,
                &oversized_write_id.expect("oversized write id"),
                &Outcome::Fs {
                    path: Path::new("~/oversized_write.bin"),
                    operation: FsOperation::WriteContent,
                    result: FsResult::Completed,
                },
            )
            .expect("record oversized write");

        // 5. Non-regular host object (FIFO) on WriteContent Completed preserves file_meta and
        //    withholds file_content_sha256 without blocking.
        #[cfg(unix)]
        let fifo_meta = {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt as _;
            let fifo_path = dir.path().join("write_target.fifo");
            let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("fifo cstring");
            // SAFETY: `c_path` is a valid NUL-terminated path string.
            let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed");
            let fifo_meta = probe_file_meta(&fifo_path, true)
                .expect("probe fifo")
                .file_meta;
            let fifo_approved = ApprovedPath::under_home(fifo_path, Some(dir.path()));
            let (decision, fifo_id) = engine.decide(
                &governed,
                &principal,
                &Request::Fs {
                    path: &fifo_approved,
                    operation: FsOperation::WriteContent,
                },
            );
            assert!(decision.is_allow());
            engine
                .record(
                    &governed,
                    &principal,
                    &fifo_id.expect("fifo id"),
                    &Outcome::Fs {
                        path: Path::new("~/write_target.fifo"),
                        operation: FsOperation::WriteContent,
                        result: FsResult::Completed,
                    },
                )
                .expect("record fifo write");
            fifo_meta
        };

        engine.shutdown_remote();

        let seen = grimsel.requests();
        let records: Vec<_> = seen
            .iter()
            .filter(|(line, _)| line.starts_with("POST /v1/record"))
            .map(|(_, body)| body)
            .collect();
        let parse_record_env = |path: &str| -> RequestEnvelope {
            let body = records
                .iter()
                .copied()
                .find(|body| {
                    dbox_proto::event_from_json(&body["event"], 0)
                        .ok()
                        .is_some_and(|ev| {
                            ev.field_path(&["input".into(), "path".into()])
                                == Some(&Value::String(path.to_string()))
                        })
                })
                .unwrap_or_else(|| panic!("missing record for {path}"));
            body.get("envelope")
                .cloned()
                .map(|val| serde_json::from_value(val).expect("valid envelope"))
                .unwrap_or_default()
        };

        let virtual_read_env = parse_record_env("~/virtual_mem_read.txt");
        assert!(virtual_read_env.file_meta.is_none());
        assert!(virtual_read_env.file_content_sha256.is_none());
        assert!(virtual_read_env.file_hash_drift_unverifiable);

        let shadowed_env = parse_record_env("~/virtual_shadowed.txt");
        assert!(shadowed_env.file_meta.is_none());
        assert!(shadowed_env.file_content_sha256.is_none());
        assert!(shadowed_env.file_hash_drift_unverifiable);

        let virtual_write_env = parse_record_env("~/virtual_mem_write.txt");
        assert!(virtual_write_env.file_meta.is_none());
        assert!(virtual_write_env.file_content_sha256.is_none());
        assert!(!virtual_write_env.file_hash_drift_unverifiable);

        let oversized_write_env = parse_record_env("~/oversized_write.bin");
        assert_eq!(oversized_write_env.file_meta, Some(oversized_meta));
        assert!(oversized_write_env.file_content_sha256.is_none());
        assert!(!oversized_write_env.file_hash_drift_unverifiable);

        #[cfg(unix)]
        {
            let fifo_env = parse_record_env("~/write_target.fifo");
            assert_eq!(fifo_env.file_meta, Some(fifo_meta));
            assert!(fifo_env.file_content_sha256.is_none());
            assert!(!fifo_env.file_hash_drift_unverifiable);
        }
    }

    struct RecordingExecHandler {
        state: Mutex<AgentExecutionState>,
        calls: Mutex<Vec<(AgentExecutionState, u64)>>,
        fail_suspend: AtomicBool,
    }

    impl RecordingExecHandler {
        fn new(fail_suspend: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(AgentExecutionState::Running),
                calls: Mutex::new(Vec::new()),
                fail_suspend: AtomicBool::new(fail_suspend),
            })
        }

        fn calls(&self) -> Vec<(AgentExecutionState, u64)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ExecutionControlHandler for RecordingExecHandler {
        fn apply_execution_state(
            &self,
            desired: AgentExecutionState,
            fence_seq: u64,
        ) -> Result<AgentExecutionState, String> {
            self.calls.lock().unwrap().push((desired, fence_seq));
            if desired == AgentExecutionState::Suspended && self.fail_suspend.load(Ordering::Acquire)
            {
                return Err("synthetic freeze failure".to_string());
            }
            *self.state.lock().unwrap() = desired;
            Ok(desired)
        }

        fn current_execution_state(&self) -> AgentExecutionState {
            *self.state.lock().unwrap()
        }
    }

    fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    #[test]
    fn heartbeat_control_suspends_pauses_retries_replays_fifo_and_terminates() {
        let desired = Arc::new(Mutex::new((
            AgentExecutionState::Running,
            1u64,
            dbox_proto::WorkspacePlaneMode::PublicActive,
        )));
        let gate_records = Arc::new(AtomicBool::new(false));
        let replayed_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let record_attempts_while_gated = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let desired_bg = Arc::clone(&desired);
        let gate_bg = Arc::clone(&gate_records);
        let replayed_bg = Arc::clone(&replayed_paths);
        let attempts_bg = Arc::clone(&record_attempts_while_gated);
        let grimsel = MockGrimsel::start(move |line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                let (state, fence, mode) = *desired_bg.lock().unwrap();
                let resp = dbox_proto::HeartbeatResponse {
                    ok: true,
                    server_ts_ns: 100,
                    current_generation: 1,
                    control: Some(HeartbeatControlDirective {
                        desired_execution_state: state,
                        fence_seq: fence,
                        workspace_mode: mode,
                    }),
                };
                (
                    "200 OK",
                    serde_json::to_string(&resp).expect("serialize heartbeat"),
                )
            } else if line.starts_with("POST /v1/record") {
                if gate_bg.load(Ordering::Acquire) {
                    attempts_bg.fetch_add(1, Ordering::SeqCst);
                    (
                        "403 Forbidden",
                        format!(
                            r#"{{"error":{{"code":"{}","message":"gated","details":[]}}}}"#,
                            dbox_proto::error_code::RESIDENCY_GATE_BLOCKED
                        ),
                    )
                } else {
                    let path = dbox_proto::event_from_json(&body["event"], 0)
                        .ok()
                        .and_then(|ev| {
                            ev.field_path(&["input".into(), "path".into()]).cloned()
                        })
                        .and_then(|v| match v {
                            Value::String(s) => Some(s),
                            _ => None,
                        })
                        .unwrap_or_default();
                    replayed_bg.lock().unwrap().push(path);
                    ("200 OK", RECORDED_BODY.to_string())
                }
            } else {
                default_mock_handler(line, body)
            }
        });

        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-pub", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let handler = RecordingExecHandler::new(false);
        engine.set_execution_control_handler(Arc::clone(&handler) as Arc<dyn ExecutionControlHandler>);

        assert!(wait_until(Duration::from_secs(2), || {
            grimsel
                .requests()
                .iter()
                .any(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
        }));
        let first_instance_id = grimsel
            .requests()
            .into_iter()
            .find(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
            .and_then(|(_, b)| b["instance_id"].as_str().map(str::to_owned))
            .expect("instance_id reported");
        let expected_prefix = format!("gbox-{}-", std::process::id());
        assert!(
            first_instance_id.starts_with(&expected_prefix)
                && first_instance_id.len() == expected_prefix.len() + 16,
            "unexpected instance_id format: {first_instance_id}"
        );

        // Engage server gate and request Suspended(fence=7). A 403 RESIDENCY_GATE_BLOCKED on
        // /v1/record must buffer the record and wake the heartbeat thread without waiting 60s.
        gate_records.store(true, Ordering::Release);
        *desired.lock().unwrap() = (
            AgentExecutionState::Suspended,
            7,
            dbox_proto::WorkspacePlaneMode::EnteringPrivate,
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let file1 = tmp.path().join("first.txt");
        let file2 = tmp.path().join("second.txt");
        let approved1 = ApprovedPath::under_home(file1.clone(), Some(tmp.path()));
        let approved2 = ApprovedPath::under_home(file2.clone(), Some(tmp.path()));
        let (dec1, rid1) = engine.decide(
            &GovernedBox::assigned("ws-secret"),
            &Principal::agent(),
            &Request::Fs {
                path: &approved1,
                operation: FsOperation::ReadContent,
            },
        );
        assert!(dec1.is_allow());
        let res1 = engine.record(
            &GovernedBox::assigned("ws-secret"),
            &Principal::agent(),
            &rid1.expect("rid1"),
            &Outcome::Fs {
                path: &file1,
                operation: FsOperation::ReadContent,
                result: FsResult::Completed,
            },
        );
        assert!(
            matches!(res1, Err(PolicyError::OutcomeKept(_))),
            "403 RESIDENCY_GATE_BLOCKED must buffer outcome: {res1:?}"
        );

        // Heartbeat thread must wake immediately, invoke handler, and send acked_fence_seq=7.
        assert!(wait_until(Duration::from_secs(2), || {
            engine.is_residency_suspended()
                && handler
                    .calls()
                    .contains(&(AgentExecutionState::Suspended, 7))
                && grimsel.requests().iter().any(|(l, b)| {
                    l.starts_with("POST /v1/agents/heartbeat")
                        && b["execution_state"] == "suspended"
                        && b["acked_fence_seq"] == 7
                })
        }));

        // While suspended, new records buffer locally without hitting /v1/record.
        let attempts_at_suspend = record_attempts_while_gated.load(Ordering::SeqCst);
        let crate::policy::AuthorityBackend::Remote(ref remote) = engine.authority else {
            panic!("expected remote authority");
        };
        let second_ev = build_event(
            &NodeIdentity::new("agent-pub", "ws-secret"),
            dbox_proto::ACTION_FS_READ,
            KIND_RESPONSE,
            "req-second",
            &[("path", Value::String("~/second.txt".to_string()))],
            None,
        );
        let buffered2 = remote
            .client
            .record_with_envelope_detailed(&second_ev, None)
            .expect_err("buffered while suspended");
        assert!(buffered2.is_buffered());
        assert_eq!(
            record_attempts_while_gated.load(Ordering::SeqCst),
            attempts_at_suspend,
            "suspended client must pause /v1/record retries"
        );
        assert_eq!(approved2.reported(), "~/second.txt");

        // Resume Running(fence=8): pending queue must replay strictly FIFO without waiting 60s.
        gate_records.store(false, Ordering::Release);
        *desired.lock().unwrap() = (
            AgentExecutionState::Running,
            8,
            dbox_proto::WorkspacePlaneMode::PublicActive,
        );
        remote.wake_heartbeat();
        assert!(wait_until(Duration::from_secs(2), || {
            !engine.is_residency_suspended()
                && replayed_paths.lock().unwrap().len() == 2
                && grimsel.requests().iter().any(|(l, b)| {
                    l.starts_with("POST /v1/agents/heartbeat")
                        && b["execution_state"] == "running"
                        && b["acked_fence_seq"] == 8
                })
        }));
        assert_eq!(
            *replayed_paths.lock().unwrap(),
            vec!["~/first.txt".to_string(), "~/second.txt".to_string()],
            "pending records must replay strictly FIFO"
        );

        // Shutdown sends exactly one Terminated heartbeat with the same instance_id.
        engine.shutdown_remote();
        engine.shutdown_remote();
        let terminated: Vec<_> = grimsel
            .requests()
            .into_iter()
            .filter(|(l, b)| {
                l.starts_with("POST /v1/agents/heartbeat")
                    && b["execution_state"] == "terminated"
            })
            .collect();
        assert_eq!(terminated.len(), 1);
        assert_eq!(
            terminated[0].1["instance_id"].as_str(),
            Some(first_instance_id.as_str())
        );
    }

    #[test]
    fn pending_directive_and_builtin_residency_gate_and_handler_error_paths() {
        // 1. Directive arriving before handler registration is replayed synchronously on register.
        let grimsel = MockGrimsel::start(|line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                let resp = dbox_proto::HeartbeatResponse {
                    ok: true,
                    server_ts_ns: 100,
                    current_generation: 1,
                    control: Some(HeartbeatControlDirective {
                        desired_execution_state: AgentExecutionState::Suspended,
                        fence_seq: 3,
                        workspace_mode: dbox_proto::WorkspacePlaneMode::EnteringPrivate,
                    }),
                };
                (
                    "200 OK",
                    serde_json::to_string(&resp).expect("serialize heartbeat"),
                )
            } else {
                default_mock_handler(line, body)
            }
        });
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-early", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        assert!(wait_until(Duration::from_secs(2), || {
            engine.is_residency_suspended()
        }));
        let handler = RecordingExecHandler::new(true);
        engine.set_execution_control_handler(Arc::clone(&handler) as Arc<dyn ExecutionControlHandler>);
        assert_eq!(handler.calls(), vec![(AgentExecutionState::Suspended, 3)]);
        assert!(engine.is_residency_suspended());
        assert!(wait_until(Duration::from_secs(2), || {
            grimsel.requests().iter().any(|(l, b)| {
                l.starts_with("POST /v1/agents/heartbeat")
                    && b["execution_state"] == "error"
                    && b["acked_fence_seq"] == 3
            })
        }));
        engine.shutdown_remote();

        // 2. decide_with_grant receiving builtin:residency-gate wakes heartbeat immediately.
        let gate_grimsel = MockGrimsel::start(|line, body| {
            if line.starts_with("POST /v1/decide") {
                (
                    "200 OK",
                    r#"{"decision":"deny","ts_ns":1,"request_id":"req-g","generation":1,"policy_hash":"h","determining_policies":[{"id":"builtin:residency-gate","revision":"1"}],"errors":["RESIDENCY_GATE_BLOCKED"]}"#.to_string(),
                )
            } else if line.starts_with("POST /v1/agents/heartbeat") {
                let resp = dbox_proto::HeartbeatResponse {
                    ok: true,
                    server_ts_ns: 100,
                    current_generation: 1,
                    ..Default::default()
                };
                ("200 OK", serde_json::to_string(&resp).unwrap())
            } else {
                default_mock_handler(line, body)
            }
        });
        let mut cfg = RemoteGrimselConfig::new(gate_grimsel.url(), "agent-gate", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        assert!(wait_until(Duration::from_secs(2), || {
            gate_grimsel
                .requests()
                .iter()
                .filter(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
                .count()
                >= 1
        }));
        let before = gate_grimsel
            .requests()
            .iter()
            .filter(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
            .count();
        let (dec, _) = engine.decide(
            &GovernedBox::assigned("ws-secret"),
            &Principal::agent(),
            &Request::Connect {
                host: "example.com",
                ip: None,
                port: 443,
            },
        );
        assert!(!dec.is_allow());
        assert!(wait_until(Duration::from_secs(2), || {
            gate_grimsel
                .requests()
                .iter()
                .filter(|(l, _)| l.starts_with("POST /v1/agents/heartbeat"))
                .count()
                > before
        }));
        engine.shutdown_remote();
    }

    #[test]
    fn shell_spawn_reports_normalized_host_mount_roots() {
        let grimsel = MockGrimsel::start(default_mock_handler);
        let mut cfg = RemoteGrimselConfig::new(grimsel.url(), "agent-mounts", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(60);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        engine.set_host_mount_roots(
            vec![
                "/usr/bin".to_string(),
                "/srv/ro/../ro/data".to_string(),
                "/usr/bin".to_string(),
                "   ".to_string(),
            ],
            vec![
                "/srv/work/./out".to_string(),
                "/srv/work/out".to_string(),
            ],
        );

        let (dec, rid) = engine.decide(
            &GovernedBox::assigned("ws-secret"),
            &Principal::agent(),
            &Request::ShellSpawn {
                command: "ls /srv/work/out",
                program: "ls",
                program_path: "/usr/bin/ls",
                credential_reads: &[],
                args: &["/srv/work/out".to_string()],
                cwd: "/srv/work/out",
            },
        );
        assert!(dec.is_allow());
        engine
            .record(
                &GovernedBox::assigned("ws-secret"),
                &Principal::agent(),
                &rid.expect("rid"),
                &Outcome::ShellSpawn {
                    command: "ls /srv/work/out",
                    program: "ls",
                    program_path: "/usr/bin/ls",
                    credential_reads: &[],
                    args: &["/srv/work/out".to_string()],
                    cwd: "/srv/work/out",
                    status: 0,
                },
            )
            .expect("record shell spawn");

        let reqs = grimsel.requests();
        let decide_body = reqs
            .iter()
            .find(|(l, _)| l.starts_with("POST /v1/decide"))
            .map(|(_, b)| b)
            .expect("decide request");
        assert_eq!(
            decide_body["envelope"]["readable_mounts"],
            serde_json::json!(["/srv/ro/data", "/usr/bin"])
        );
        assert_eq!(
            decide_body["envelope"]["writable_mounts"],
            serde_json::json!(["/srv/work/out"])
        );

        let record_body = reqs
            .iter()
            .find(|(l, _)| l.starts_with("POST /v1/record"))
            .map(|(_, b)| b)
            .expect("record request");
        assert_eq!(
            record_body["envelope"]["readable_mounts"],
            serde_json::json!(["/srv/ro/data", "/usr/bin"])
        );
        assert_eq!(
            record_body["envelope"]["writable_mounts"],
            serde_json::json!(["/srv/work/out"])
        );
        engine.shutdown_remote();
    }

    #[test]
    fn heartbeat_tightens_when_control_present_and_keeps_interval_when_unmanaged() {
        // 1. Governed workspace (`control: Some(...)`) tightens a 10s interval down to <= 1s, and
        //    stays tightened while Suspended even if a subsequent response omits `control`.
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_bg = Arc::clone(&count);
        let governed_grimsel = MockGrimsel::start(move |line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                let n = count_bg.fetch_add(1, Ordering::SeqCst);
                let control = (n == 0).then_some(HeartbeatControlDirective {
                    desired_execution_state: AgentExecutionState::Suspended,
                    fence_seq: 1,
                    workspace_mode: dbox_proto::WorkspacePlaneMode::EnteringPrivate,
                });
                let resp = dbox_proto::HeartbeatResponse {
                    ok: true,
                    server_ts_ns: 100,
                    current_generation: 1,
                    control,
                };
                ("200 OK", serde_json::to_string(&resp).unwrap())
            } else {
                default_mock_handler(line, body)
            }
        });
        let mut cfg = RemoteGrimselConfig::new(governed_grimsel.url(), "agent-gov", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(10);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        let handler = RecordingExecHandler::new(false);
        engine.set_execution_control_handler(handler);
        assert!(
            wait_until(Duration::from_millis(2500), || {
                count.load(Ordering::SeqCst) >= 3
            }),
            "governed/suspended heartbeat must tighten to <= 1s, saw {} beats",
            count.load(Ordering::SeqCst)
        );
        engine.shutdown_remote();

        // 2. Unmanaged workspace (`control: None`, Running) keeps the configured 10s interval.
        let unmanaged_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let unmanaged_bg = Arc::clone(&unmanaged_count);
        let unmanaged_grimsel = MockGrimsel::start(move |line, body| {
            if line.starts_with("POST /v1/agents/heartbeat") {
                unmanaged_bg.fetch_add(1, Ordering::SeqCst);
                let resp = dbox_proto::HeartbeatResponse {
                    ok: true,
                    server_ts_ns: 100,
                    current_generation: 1,
                    ..Default::default()
                };
                ("200 OK", serde_json::to_string(&resp).unwrap())
            } else {
                default_mock_handler(line, body)
            }
        });
        let mut cfg =
            RemoteGrimselConfig::new(unmanaged_grimsel.url(), "agent-unmanaged", "ws-secret");
        cfg.heartbeat_interval = Duration::from_secs(10);
        let engine = PolicyEngine::open_remote(cfg).expect("open remote");
        assert!(wait_until(Duration::from_secs(2), || {
            unmanaged_count.load(Ordering::SeqCst) >= 1
        }));
        thread::sleep(Duration::from_millis(1400));
        assert_eq!(
            unmanaged_count.load(Ordering::SeqCst),
            1,
            "unmanaged heartbeat must keep configured 10s interval"
        );
        engine.shutdown_remote();
    }

    #[test]
    fn concurrent_handler_registration_and_first_suspend_directive_never_loses_directive() {
        let client = PdpClient::new(PdpClientConfig {
            base_url: "http://127.0.0.1:9".to_string(),
            timeout: Duration::from_millis(50),
            strict_record: false,
            auth_token: None,
        })
        .expect("pdp client");

        for fence in 1..=200u64 {
            let state = Arc::new(ExecutionControlState::default());
            let handler = RecordingExecHandler::new(false);
            let barrier = Arc::new(std::sync::Barrier::new(2));

            let s1 = Arc::clone(&state);
            let c1 = client.clone();
            let b1 = Arc::clone(&barrier);
            let directive_thread = thread::spawn(move || {
                b1.wait();
                s1.apply_directive(
                    &c1,
                    HeartbeatControlDirective {
                        desired_execution_state: AgentExecutionState::Suspended,
                        fence_seq: fence,
                        workspace_mode: dbox_proto::WorkspacePlaneMode::EnteringPrivate,
                    },
                )
            });

            let s2 = Arc::clone(&state);
            let c2 = client.clone();
            let h2 = Arc::clone(&handler);
            let b2 = Arc::clone(&barrier);
            let register_thread = thread::spawn(move || {
                b2.wait();
                let pending = {
                    let mut slot = s2.slot.lock().unwrap_or_else(|e| e.into_inner());
                    slot.handler = Some(h2 as Arc<dyn ExecutionControlHandler>);
                    slot.pending_directive.take()
                };
                if let Some(directive) = pending {
                    s2.apply_directive(&c2, directive);
                }
            });

            directive_thread.join().expect("directive thread");
            register_thread.join().expect("register thread");

            assert!(
                handler
                    .calls()
                    .contains(&(AgentExecutionState::Suspended, fence)),
                "lost first Suspend directive at fence {fence}"
            );
            assert!(
                state.slot.lock().unwrap().pending_directive.is_none(),
                "pending_directive must not remain stranded at fence {fence}"
            );
            assert!(state.is_residency_suspended());
        }
    }
}
