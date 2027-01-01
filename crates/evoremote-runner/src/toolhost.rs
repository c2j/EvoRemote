use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use evoremote_protocol::e2::{
    CreateApprovalBody, LeaseBeginBody, LeaseSettleBody, RunnerEventBody,
};
use evoremote_protocol::{
    ApprovalId, ApprovalOption, ApprovalScope, AttemptId, IdempotencyKey, OperationId, TaskId,
    ToolClass,
};
use serde_json::{Value, json};

use crate::client::{ControllerClient, LeaseBeginView, LeaseSettleView, LeaseView};
use crate::effects::{ApplyError, EffectGate};
use crate::error::{EffectError, RunnerError};
use crate::fsutil::{resolve_workspace_path, sha256_prefixed};
use crate::runtime::RuntimeState;
use crate::state::{
    ApprovalTrackingRecord, AttemptContext, BarrierTrackingRecord, EffectState,
    LeaseTrackingRecord, RunnerStore,
};
use crate::terminal::{TerminalExit, TerminalHandle, TerminalManager, TerminalSpec};

pub const MAX_FS_READ_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct HostLifecycle {
    boundary: bool,
    active: usize,
}

type LifecycleHandle = Arc<(Mutex<HostLifecycle>, Condvar)>;

struct ActiveRequestGuard {
    lifecycle: LifecycleHandle,
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.lifecycle;
        let mut guard = lock.lock().expect("lifecycle mutex");
        guard.active = guard.active.saturating_sub(1);
        if guard.active == 0 {
            condvar.notify_all();
        }
    }
}

fn with_lifecycle_gate<T>(lifecycle: &LifecycleHandle, f: impl FnOnce() -> T) -> Option<T> {
    let (lock, _) = &**lifecycle;
    let guard = lock.lock().expect("lifecycle mutex");
    if guard.boundary { None } else { Some(f()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpPermissionOptionKind {
    AllowOnce,
    AllowAlways,
    RejectOnce,
    RejectAlways,
}

impl AcpPermissionOptionKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow_once" => Some(Self::AllowOnce),
            "allow_always" => Some(Self::AllowAlways),
            "reject_once" => Some(Self::RejectOnce),
            "reject_always" => Some(Self::RejectAlways),
            _ => None,
        }
    }

    pub fn is_allow(self) -> bool {
        matches!(self, Self::AllowOnce | Self::AllowAlways)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionMode {
    FailClosed,
    AutoApprove,
    Deny,
    /// M1/M2 authoritative Controller approval + ExecutionLease begin/settle.
    /// Never auto-approves locally; freezes side effects in WaitingApproval.
    ControllerEnforced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseSettlement {
    Applied,
    NotApplied,
    Unknown,
}

impl LeaseSettlement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::NotApplied => "not_applied",
            Self::Unknown => "unknown",
        }
    }
}

/// Configuration for Controller-enforced approvals on M1/M2 profiles.
/// Local `PermissionMode::AutoApprove` is forbidden unless
/// `allow_local_auto_approve` is explicitly `true` (legacy/test-only opt-in).
/// Execution lease begin is always required on `ControllerEnforced` paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerApprovalConfig {
    pub grant_version: u64,
    pub policy_version: Option<u64>,
    pub policy_digest: Option<String>,
    pub approval_ttl_ms: u64,
    pub allow_local_auto_approve: bool,
}

impl ControllerApprovalConfig {
    pub fn m2_default(
        grant_version: u64,
        policy_version: u64,
        policy_digest: impl Into<String>,
    ) -> Self {
        Self {
            grant_version,
            policy_version: Some(policy_version),
            policy_digest: Some(policy_digest.into()),
            approval_ttl_ms: 300_000,
            allow_local_auto_approve: false,
        }
    }

    /// Explicit opt-in for legacy/test-only local `PermissionMode::AutoApprove`.
    /// Must never be used for M1/M2 controller-enforced profiles.
    pub fn legacy_local_auto_approve_for_tests() -> Self {
        Self {
            grant_version: 1,
            policy_version: None,
            policy_digest: None,
            approval_ttl_ms: 300_000,
            allow_local_auto_approve: true,
        }
    }
}

/// Authoritative approval answer delivered to the Runner for consumption.
#[derive(Clone, Debug)]
pub struct ApprovalAnswerDelivery {
    pub approval_id: ApprovalId,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub grant_version: u64,
    pub policy_version: Option<u64>,
    pub policy_digest: Option<String>,
    pub option_id: String,
    pub decision_kind: String,
    pub lease: Option<LeaseView>,
}

#[derive(Clone, Debug)]
pub enum ConsumedApproval {
    ApprovedWithActiveLease {
        approval_id: ApprovalId,
        option_id: String,
        lease: LeaseBeginView,
    },
    Rejected {
        approval_id: ApprovalId,
        option_id: String,
        reason: String,
    },
}

fn validate_provider_options(options: &[ApprovalOption]) -> Result<(), String> {
    let mut seen_ids = std::collections::BTreeSet::new();
    for option in options {
        let id = option.option_id.trim();
        if id.is_empty() {
            return Err("empty_option_id".to_string());
        }
        if !seen_ids.insert(id.to_string()) {
            return Err("duplicate_option_id".to_string());
        }
        let raw_kind = option.kind.as_deref().unwrap_or("");
        if AcpPermissionOptionKind::parse(raw_kind).is_none() {
            return Err("unknown_permission_kind".to_string());
        }
    }
    Ok(())
}

fn find_unique_allow_once(options: &[ApprovalOption]) -> Result<&ApprovalOption, String> {
    validate_provider_options(options)?;
    let matches: Vec<&ApprovalOption> = options
        .iter()
        .filter(|option| {
            option
                .kind
                .as_deref()
                .and_then(AcpPermissionOptionKind::parse)
                == Some(AcpPermissionOptionKind::AllowOnce)
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err("auto_grant_no_allow_once".to_string()),
        _ => Err("multiple_allow_once".to_string()),
    }
}

#[derive(Clone, Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(-32000, message)
    }
}

pub struct ToolHost {
    pub workspace: PathBuf,
    pub ctx: AttemptContext,
    pub store: Arc<RunnerStore>,
    pub client: Arc<ControllerClient>,
    pub effects: Arc<EffectGate>,
    pub terminals: Arc<TerminalManager>,
    pub permission_mode: PermissionMode,
    pub controller_approval: Option<ControllerApprovalConfig>,
    terminal_effects: Arc<Mutex<BTreeMap<String, OperationId>>>,
    terminal_leases: Arc<Mutex<BTreeMap<String, String>>>,
    approval_seq: Arc<Mutex<u64>>,
    answer_consume_lock: Arc<Mutex<()>>,
    lifecycle: LifecycleHandle,
}

impl ToolHost {
    pub fn new(
        workspace: PathBuf,
        ctx: AttemptContext,
        store: Arc<RunnerStore>,
        client: Arc<ControllerClient>,
        effects: Arc<EffectGate>,
        terminals: Arc<TerminalManager>,
        permission_mode: PermissionMode,
    ) -> Self {
        Self {
            workspace,
            ctx,
            store,
            client,
            effects,
            terminals,
            permission_mode,
            controller_approval: None,
            terminal_effects: Arc::new(Mutex::new(BTreeMap::new())),
            terminal_leases: Arc::new(Mutex::new(BTreeMap::new())),
            approval_seq: Arc::new(Mutex::new(0)),
            answer_consume_lock: Arc::new(Mutex::new(())),
            lifecycle: Arc::new((Mutex::new(HostLifecycle::default()), Condvar::new())),
        }
    }

    pub fn with_controller_approval(mut self, config: ControllerApprovalConfig) -> Self {
        self.controller_approval = Some(config);
        self
    }

    fn ensure_effects_allowed(&self) -> Result<(), RpcError> {
        if self.store.blocked() {
            return Err(RpcError::new(
                -32000,
                "effect_error:persistence_blocked: local store persistence is blocked",
            ));
        }
        if let Some(attempt) = self.store.attempt() {
            match attempt.state {
                RuntimeState::Running => Ok(()),
                RuntimeState::WaitingApproval => Err(RpcError::new(
                    -32000,
                    "effect_error:approval_waiting_frozen: side effects are frozen while waiting for approval",
                )),
                other => Err(RpcError::new(
                    -32000,
                    format!(
                        "effect_error:attempt_not_running: attempt state is {}",
                        other.as_str()
                    ),
                )),
            }
        } else {
            Ok(())
        }
    }

    fn scope_covers_effect(
        scope: &ApprovalScope,
        required_class: &str,
        relative_path: Option<&str>,
    ) -> bool {
        if scope.tool_class.as_str() != required_class {
            return false;
        }
        if required_class == "fs_write" {
            if let Some(raw_prefix) = scope.logical_path_prefix.as_deref() {
                let mut norm = raw_prefix.trim();
                while let Some(stripped) = norm.strip_prefix("./") {
                    norm = stripped;
                }
                let norm = norm.trim_matches('/');
                if !norm.is_empty() && norm != "." {
                    let Some(rel) = relative_path else {
                        return false;
                    };
                    let mut rel_norm = rel.trim();
                    while let Some(stripped) = rel_norm.strip_prefix("./") {
                        rel_norm = stripped;
                    }
                    let rel_norm = rel_norm.trim_matches('/');
                    return rel_norm == norm
                        || rel_norm
                            .strip_prefix(norm)
                            .is_some_and(|rest| rest.starts_with('/'));
                }
            }
        }
        true
    }

    fn require_active_lease_for_effect(
        &self,
        required_class: &str,
        relative_path: Option<&str>,
    ) -> Result<Option<LeaseTrackingRecord>, RpcError> {
        if self.permission_mode != PermissionMode::ControllerEnforced {
            return Ok(None);
        }
        let active_leases = self.store.active_leases_for_attempt(&self.ctx.attempt_id);
        if active_leases.is_empty() {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "lease_gate",
                    "rejected:lease_required",
                    format!(
                        "effect {required_class} rejected: no active execution lease"
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(
                -32000,
                "effect_error:lease_required: no active execution lease for side effect",
            ));
        }
        let mut matched: Option<LeaseTrackingRecord> = None;
        for lease in active_leases {
            let scope = lease
                .scope
                .clone()
                .or_else(|| self.store.approval(&lease.approval_id).map(|a| a.scope));
            if let Some(ref s) = scope {
                if Self::scope_covers_effect(s, required_class, relative_path) {
                    matched = Some(lease);
                    break;
                }
            }
        }
        let Some(lease) = matched else {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "lease_gate",
                    "rejected:lease_scope_mismatch",
                    format!(
                        "effect {required_class} (path={:?}) rejected: no active lease covers scope",
                        relative_path
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(
                -32000,
                "effect_error:lease_scope_mismatch: active lease scope does not cover this side effect",
            ));
        };
        let now = self.store.now();
        if now > lease.expires_at_unix_ms {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "lease_gate",
                    "rejected:lease_expired",
                    format!(
                        "lease {} expired before effect {required_class} (now={now} > exp={})",
                        lease.lease_id, lease.expires_at_unix_ms
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(
                -32000,
                "effect_error:lease_expired: active execution lease expired before side effect",
            ));
        }
        Ok(Some(lease))
    }

    /// Settle a lease after a side effect has already been applied (or observed
    /// exiting / killed). On ANY settlement failure (transport or non-transport
    /// rejection like `lease_not_active`), fail-closed: freeze locally, move
    /// attempt to Blocked, mark/audit the effect for review, and return a
    /// distinct error message indicating the effect was already applied so the
    /// agent does not retry and cause duplicate side effects.
    fn settle_applied_lease(
        &self,
        lease_id: &str,
        operation_id: Option<&OperationId>,
        settlement: LeaseSettlement,
    ) -> Result<(), RpcError> {
        match self.settle_active_lease(lease_id, settlement) {
            Ok(_) => Ok(()),
            Err(settle_err) => {
                let reason = format!(
                    "lease_settle_failed_after_apply:{}:{}",
                    lease_id, settle_err.message
                );
                let _ = self.store.freeze_locally(&reason);
                if let Some(attempt) = self.store.attempt() {
                    if matches!(
                        attempt.state,
                        RuntimeState::Running | RuntimeState::WaitingApproval
                    ) {
                        let _ = self
                            .store
                            .transition_attempt(&attempt.attempt_id, RuntimeState::Blocked);
                    }
                }
                if let Some(op) = operation_id {
                    let detail = format!(
                        "effect applied locally but lease {lease_id} settle({:?}) failed: {}",
                        settlement, settle_err.message
                    );
                    if self
                        .store
                        .mark_effect_unknown(op, &detail, None)
                        .is_err()
                    {
                        let _ = self.store.record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "effect_review",
                            "rejected:applied_effect_lease_settle_failed",
                            format!("{op}: {detail}"),
                        );
                    }
                }
                Err(RpcError::new(
                    -32000,
                    format!(
                        "effect_applied_but_lease_settle_failed: effect was applied locally but Controller rejected lease {lease_id} settlement ({}); runner frozen and blocked to prevent duplicate apply",
                        settle_err.message
                    ),
                ))
            }
        }
    }

    fn settle_lease_on_effect_error(
        &self,
        lease_id: Option<&str>,
        operation_id: Option<&OperationId>,
        err: &EffectError,
    ) -> Result<(), RpcError> {
        let Some(lease_id) = lease_id else {
            return Ok(());
        };
        let settlement = classify_effect_error_settlement(err);
        if settlement == LeaseSettlement::Unknown {
            return self.settle_applied_lease(lease_id, operation_id, settlement);
        }
        self.settle_active_lease(lease_id, settlement).map(|_| ())
    }

    fn next_approval_id(&self, tool_call: &Value) -> (ApprovalId, IdempotencyKey) {
        let mut seq = self.approval_seq.lock().expect("approval seq mutex");
        *seq += 1;
        let current = *seq;
        drop(seq);
        let call_hint = tool_call
            .get("toolCallId")
            .and_then(Value::as_str)
            .map(|raw| {
                raw.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .take(24)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("s{current}"));
        let raw_id = format!(
            "appr-{}-e{}-{call_hint}-{current}",
            self.ctx.attempt_id.as_str(),
            self.ctx.execution_epoch
        );
        let trimmed: String = raw_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect();
        let id = ApprovalId::new(trimmed.clone())
            .unwrap_or_else(|_| ApprovalId::new(format!("appr-e{}-{current}", self.ctx.execution_epoch)).expect("valid approval id"));
        let key = IdempotencyKey::new(format!("ikey-{trimmed}"))
            .unwrap_or_else(|_| IdempotencyKey::new(format!("ikey-e{}-{current}", self.ctx.execution_epoch)).expect("valid idem key"));
        (id, key)
    }

    pub fn mark_stop_boundary(&self) {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").boundary = true;
    }

    pub fn is_stop_boundary(&self) -> bool {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").boundary
    }

    pub fn active_requests(&self) -> usize {
        let (lock, _) = &*self.lifecycle;
        lock.lock().expect("lifecycle mutex").active
    }

    pub fn wait_requests_quiescent(&self, timeout: Duration) -> bool {
        let (lock, condvar) = &*self.lifecycle;
        let deadline = Instant::now() + timeout;
        let mut guard = lock.lock().expect("lifecycle mutex");
        while guard.active > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, wait) = condvar
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .expect("lifecycle condvar");
            guard = next;
            if wait.timed_out() && guard.active > 0 {
                return false;
            }
        }
        true
    }

    fn begin_request(&self) -> Option<ActiveRequestGuard> {
        let (lock, _) = &*self.lifecycle;
        let mut guard = lock.lock().expect("lifecycle mutex");
        if guard.boundary {
            return None;
        }
        guard.active += 1;
        Some(ActiveRequestGuard {
            lifecycle: Arc::clone(&self.lifecycle),
        })
    }

    pub fn emit_event(&self, event_type: &str, payload: Value) {
        match self.store.record_event(
            Some(self.ctx.attempt_id.clone()),
            event_type,
            payload.clone(),
        ) {
            Ok(_) => {}
            Err(RunnerError::Protocol(reason)) => {
                let detail = format!("{event_type}: {reason}");
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "event",
                    "rejected:event_payload_limit",
                    detail,
                );
                return;
            }
            Err(_) => {}
        }
        let body = RunnerEventBody {
            task_id: self.ctx.task_id.clone(),
            execution_id: self.ctx.execution_id.clone(),
            attempt_id: self.ctx.attempt_id.clone(),
            execution_epoch: self.ctx.execution_epoch,
            event_type: event_type.to_string(),
            payload,
        };
        let _ = self.client.report_event(&body);
    }

    pub fn handle_request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let _active = self
            .begin_request()
            .ok_or_else(|| RpcError::new(-32000, "runner_stop_boundary"))?;
        match method {
            "fs/read_text_file" => self.handle_fs_read(&params),
            "fs/write_text_file" => self.handle_fs_write(&params),
            "terminal/create" => self.handle_terminal_create(&params),
            "terminal/output" => self.handle_terminal_output(&params),
            "terminal/wait_for_exit" => self.handle_terminal_wait(&params),
            "terminal/kill" => self.handle_terminal_kill(&params),
            "terminal/release" => self.handle_terminal_release(&params),
            "session/request_permission" => self.handle_permission(&params),
            other => Err(RpcError::new(
                -32601,
                format!("acp client method not supported: {other}"),
            )),
        }
    }

    fn resolve_for_agent(&self, raw: &str) -> Result<String, RpcError> {
        resolve_workspace_path(&self.workspace, raw)
            .map_err(|code| RpcError::new(-32000, format!("path_denied: {code}")))
    }

    fn handle_fs_read(&self, params: &Value) -> Result<Value, RpcError> {
        let raw = params
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/read_text_file requires path"))?;
        let relative = self.resolve_for_agent(raw)?;
        let root = std::fs::canonicalize(&self.workspace)
            .map_err(|e| RpcError::new(-32000, format!("workspace_unavailable: {e}")))?;
        let target = std::fs::canonicalize(self.workspace.join(&relative))
            .map_err(|e| RpcError::new(-32000, format!("file_not_found: {e}")))?;
        if !target.starts_with(&root) {
            return Err(RpcError::new(-32000, "path_escape_denied"));
        }
        let metadata = std::fs::metadata(&target)
            .map_err(|e| RpcError::new(-32000, format!("fs_read_failed: {e}")))?;
        if metadata.len() > MAX_FS_READ_BYTES as u64 {
            return Err(RpcError::new(
                -32000,
                format!(
                    "fs_read_limit_exceeded: {} bytes (limit {MAX_FS_READ_BYTES})",
                    metadata.len()
                ),
            ));
        }
        let content = std::fs::read_to_string(&target)
            .map_err(|e| RpcError::new(-32000, format!("fs_read_failed: {e}")))?;
        let line = params
            .get("line")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .map(|v| v as usize);
        let sliced = if params.get("line").is_some() || params.get("limit").is_some() {
            let lines: Vec<&str> = content.split_inclusive('\n').collect();
            let start = line.saturating_sub(1).min(lines.len());
            let end = match limit {
                Some(limit) => (start + limit).min(lines.len()),
                None => lines.len(),
            };
            lines[start..end].concat()
        } else {
            content
        };
        Ok(json!({"content": sliced}))
    }

    fn handle_fs_write(&self, params: &Value) -> Result<Value, RpcError> {
        self.ensure_effects_allowed()?;
        let raw = params
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/write_text_file requires path"))?;
        let content = params
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("fs/write_text_file requires content"))?;
        let relative = self.resolve_for_agent(raw)?;
        let active_lease = self.require_active_lease_for_effect("fs_write", Some(&relative))?;
        let lease_id = active_lease.as_ref().map(|l| l.lease_id.clone());
        match self
            .effects
            .fs_write(&self.ctx, &self.workspace, &relative, content.as_bytes())
        {
            Ok((outcome, record)) => {
                if let Some(lid) = lease_id.as_deref() {
                    self.settle_applied_lease(
                        lid,
                        Some(&record.operation_id),
                        LeaseSettlement::Applied,
                    )?;
                }
                self.emit_event(
                    "fs_write",
                    json!({
                        "path": outcome.path,
                        "sha256": outcome.sha256,
                        "bytes": outcome.bytes,
                        "operation_id": record.operation_id,
                        "operation": "fs_write",
                    }),
                );
                Ok(Value::Null)
            }
            Err(err) => {
                if let Err(settle_err) =
                    self.settle_lease_on_effect_error(lease_id.as_deref(), None, &err)
                {
                    return Err(RpcError::new(
                        -32000,
                        format!(
                            "effect_error:{}: {} (lease_settle_failed: {})",
                            err.code(),
                            err.message(),
                            settle_err.message
                        ),
                    ));
                }
                Err(RpcError::new(
                    -32000,
                    format!("effect_error:{}: {}", err.code(), err.message()),
                ))
            }
        }
    }

    fn handle_terminal_create(&self, params: &Value) -> Result<Value, RpcError> {
        self.ensure_effects_allowed()?;
        let command = params
            .get("command")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| RpcError::invalid_params("terminal/create requires command"))?
            .to_string();
        let mut args = Vec::new();
        if let Some(list) = params.get("args") {
            let array = list
                .as_array()
                .ok_or_else(|| RpcError::invalid_params("terminal/create args must be an array"))?;
            for item in array {
                let text = item
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("terminal args must be strings"))?;
                args.push(text.to_string());
            }
        }
        let cwd = match params.get("cwd").and_then(Value::as_str) {
            Some(raw) if !raw.is_empty() => {
                let workspace_text = self.workspace.to_string_lossy().into_owned();
                let trimmed_workspace = workspace_text.trim_end_matches('/');
                let trimmed_raw = raw.trim_end_matches('/');
                if trimmed_raw == trimmed_workspace {
                    self.workspace.clone()
                } else {
                    let relative = self.resolve_for_agent(raw)?;
                    let candidate = self.workspace.join(&relative);
                    let root = std::fs::canonicalize(&self.workspace).map_err(|e| {
                        RpcError::new(-32000, format!("workspace_unavailable: {e}"))
                    })?;
                    let canonical = std::fs::canonicalize(&candidate)
                        .map_err(|e| RpcError::new(-32000, format!("terminal_cwd_invalid: {e}")))?;
                    if !canonical.starts_with(&root) {
                        return Err(RpcError::new(-32000, "terminal_cwd_escape_denied"));
                    }
                    canonical
                }
            }
            _ => self.workspace.clone(),
        };
        let mut env = Vec::new();
        if let Some(value) = params.get("env") {
            match value {
                Value::Array(items) => {
                    for item in items {
                        let name = item
                            .get("name")
                            .or_else(|| item.get("key"))
                            .and_then(Value::as_str);
                        let val = item.get("value").and_then(Value::as_str);
                        if let (Some(name), Some(val)) = (name, val) {
                            if name.contains('=') || name.is_empty() {
                                return Err(RpcError::invalid_params("invalid terminal env name"));
                            }
                            env.push((name.to_string(), val.to_string()));
                        } else {
                            return Err(RpcError::invalid_params(
                                "terminal env entries require name and value",
                            ));
                        }
                    }
                }
                Value::Object(map) => {
                    for (name, val) in map {
                        if let Some(val) = val.as_str() {
                            env.push((name.clone(), val.to_string()));
                        }
                    }
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "terminal env must be array or object",
                    ));
                }
            }
        }
        let output_byte_limit = params
            .get("outputByteLimit")
            .and_then(Value::as_u64)
            .map(|v| v as usize);
        let spec = TerminalSpec {
            command: command.clone(),
            args,
            cwd: Some(cwd.to_string_lossy().into_owned()),
            env,
            output_byte_limit,
        };
        let active_lease = self.require_active_lease_for_effect("terminal", None)?;
        let lease_id = active_lease.as_ref().map(|l| l.lease_id.clone());
        let description = format!("terminal:{command}");
        let mapping = Arc::clone(&self.terminal_effects);
        let lease_mapping = Arc::clone(&self.terminal_leases);
        let lease_id_for_spawn = lease_id.clone();
        let terminals = Arc::clone(&self.terminals);
        let store = Arc::clone(&self.store);
        let lifecycle = Arc::clone(&self.lifecycle);
        let ctx = self.ctx.clone();
        let result = self
            .effects
            .terminal_execute(&self.ctx, &description, move |record| {
                let gated = with_lifecycle_gate(&lifecycle, || {
                    let handle: TerminalHandle = terminals
                        .spawn(spec)
                        .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
                    mapping
                        .lock()
                        .expect("terminal mapping mutex")
                        .insert(handle.terminal_id.clone(), record.operation_id.clone());
                    if let Some(lid) = lease_id_for_spawn {
                        lease_mapping
                            .lock()
                            .expect("terminal lease mapping mutex")
                            .insert(handle.terminal_id.clone(), lid);
                    }
                    if let Err(err) = store.set_effect_process(
                        &record.operation_id,
                        handle.pid,
                        handle.pgid,
                        Some(handle.terminal_id.clone()),
                    ) {
                        let _ = terminals.kill(&handle.terminal_id);
                        return Err(ApplyError::MaybeApplied(format!(
                            "terminal spawned but process binding failed to persist: {err}"
                        )));
                    }
                    let _ = ctx;
                    Ok((
                        handle.clone(),
                        json!({
                            "terminal_id": handle.terminal_id,
                            "pid": handle.pid,
                            "pgid": handle.pgid,
                            "spawned": true,
                        }),
                    ))
                });
                match gated {
                    Some(result) => result,
                    None => Err(ApplyError::NotApplied(
                        "runner stop boundary rejected terminal spawn".to_string(),
                    )),
                }
            });
        match result {
            Ok((handle, record)) => {
                // N2: Do NOT settle the terminal lease at spawn time. Keep it
                // active until process exit is observed (wait_for_exit / output)
                // or kill/release/stop boundary settles it as `unknown`.
                self.emit_event(
                    "terminal_spawned",
                    json!({
                        "terminal_id": handle.terminal_id,
                        "pid": handle.pid,
                        "pgid": handle.pgid,
                        "operation_id": record.operation_id,
                        "command": command,
                    }),
                );
                Ok(json!({"terminalId": handle.terminal_id}))
            }
            Err(err) => {
                if let Err(settle_err) =
                    self.settle_lease_on_effect_error(lease_id.as_deref(), None, &err)
                {
                    return Err(RpcError::new(
                        -32000,
                        format!(
                            "effect_error:{}: {} (lease_settle_failed: {})",
                            err.code(),
                            err.message(),
                            settle_err.message
                        ),
                    ));
                }
                Err(RpcError::new(
                    -32000,
                    format!("effect_error:{}: {}", err.code(), err.message()),
                ))
            }
        }
    }

    fn record_terminal_effect_unknown(
        &self,
        operation_id: &OperationId,
        reason: &str,
        evidence_value: Value,
    ) {
        match self
            .store
            .mark_effect_unknown(operation_id, reason, Some(evidence_value.clone()))
        {
            Ok(_) => {}
            Err(RunnerError::Protocol(message)) if message.contains("not applying") => {
                if let Err(err) = self
                    .store
                    .attach_unknown_stop_evidence(operation_id, evidence_value)
                {
                    let _ = self.store.record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "effect_review",
                        "rejected:stop_evidence_attach_failed",
                        format!("{operation_id}: {err}"),
                    );
                }
            }
            Err(err) => {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "effect_review",
                    "rejected:terminal_unknown_mark_failed",
                    format!("{operation_id}: {err}"),
                );
            }
        }
    }

    pub fn terminate_all_terminals(&self, reason: &str) -> Vec<crate::terminal::StopEvidence> {
        let mut ids: Vec<String> = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .keys()
            .cloned()
            .collect();
        for handle in self.terminals.active_terminals() {
            if !ids.contains(&handle.terminal_id) {
                ids.push(handle.terminal_id);
            }
        }
        let mut evidences = Vec::new();
        for terminal_id in ids {
            let mapped_operation = self
                .terminal_effects
                .lock()
                .expect("terminal mapping mutex")
                .remove(&terminal_id);
            let evidence = match self.terminals.kill(&terminal_id) {
                Ok(evidence) => evidence,
                Err(_) => {
                    if let Some(operation_id) = mapped_operation {
                        let mut mapping = self
                            .terminal_effects
                            .lock()
                            .expect("terminal mapping mutex");
                        mapping.entry(terminal_id).or_insert(operation_id);
                    }
                    continue;
                }
            };
            let operation_id = mapped_operation.or_else(|| {
                self.store
                    .effects()
                    .into_iter()
                    .find(|record| {
                        record.terminal_id.as_deref() == Some(terminal_id.as_str())
                            && matches!(
                                record.state,
                                EffectState::Applying | EffectState::UnknownRequiresReview
                            )
                    })
                    .map(|record| record.operation_id)
            });
            if let Ok(evidence_value) = serde_json::to_value(&evidence) {
                self.emit_event(
                    "terminal_stop_evidence",
                    json!({
                        "terminal_id": terminal_id,
                        "reason": reason,
                        "evidence": evidence_value,
                        "operation_id": operation_id,
                    }),
                );
                if let Some(op) = operation_id.as_ref() {
                    let detail = format!("terminated by runner ({reason})");
                    self.record_terminal_effect_unknown(op, &detail, evidence_value);
                }
                let lease_id = self
                    .terminal_leases
                    .lock()
                    .expect("terminal lease mapping mutex")
                    .remove(&terminal_id);
                if let Some(lid) = lease_id {
                    if let Err(err) = self.settle_applied_lease(
                        &lid,
                        operation_id.as_ref(),
                        LeaseSettlement::Unknown,
                    ) {
                        let _ = self.store.record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "lease_settle",
                            "rejected:terminate_unknown_settle_failed",
                            format!("terminal {terminal_id} lease {lid}: {}", err.message),
                        );
                    }
                }
            }
            evidences.push(evidence);
        }
        evidences
    }

    fn handle_terminal_output(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/output requires terminalId"))?;
        let output = self
            .terminals
            .output(terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let mut value = json!({
            "output": output.output,
            "truncated": output.truncated,
        });
        if let Some(exit) = output.exit {
            value["exitStatus"] = acp_exit_json(exit);
            let operation_id = self
                .terminal_effects
                .lock()
                .expect("terminal mapping mutex")
                .remove(terminal_id);
            if let Some(op) = operation_id.as_ref() {
                let outcome = json!({
                    "terminal_id": terminal_id,
                    "exit": exit,
                    "killed": false,
                });
                if let Err(err) = self.effects.complete_effect(op, outcome, None) {
                    let _ = self.store.record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "effect",
                        "rejected:terminal_exit_completion_failed",
                        format!("{op}: {err}"),
                    );
                }
            }
            let lease_id = self
                .terminal_leases
                .lock()
                .expect("terminal lease mapping mutex")
                .remove(terminal_id);
            if let Some(lid) = lease_id {
                self.settle_applied_lease(
                    &lid,
                    operation_id.as_ref(),
                    LeaseSettlement::Applied,
                )?;
            }
        }
        Ok(value)
    }

    fn handle_terminal_wait(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/wait_for_exit requires terminalId"))?
            .to_string();
        let timeout_ms = params
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(30_000);
        let exit = self
            .terminals
            .wait_for_exit(&terminal_id, Some(Duration::from_millis(timeout_ms)))
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let operation_id = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .remove(&terminal_id);
        if let Some(op) = operation_id.as_ref() {
            let outcome = json!({
                "terminal_id": terminal_id,
                "exit": exit,
                "killed": false,
            });
            if let Err(err) = self.effects.complete_effect(op, outcome, None) {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "effect",
                    "rejected:terminal_exit_completion_failed",
                    format!("{op}: {err}"),
                );
            }
        }
        let lease_id = self
            .terminal_leases
            .lock()
            .expect("terminal lease mapping mutex")
            .remove(&terminal_id);
        if let Some(lid) = lease_id {
            self.settle_applied_lease(&lid, operation_id.as_ref(), LeaseSettlement::Applied)?;
        }
        self.emit_event(
            "terminal_exit",
            json!({
                "terminal_id": terminal_id,
                "exit": exit,
                "operation_id": operation_id,
            }),
        );
        Ok(acp_exit_json(exit))
    }

    fn handle_terminal_kill(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/kill requires terminalId"))?
            .to_string();
        let evidence = self
            .terminals
            .kill(&terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        let evidence_value = serde_json::to_value(&evidence)
            .map_err(|e| RpcError::internal(format!("stop evidence encode failed: {e}")))?;
        self.emit_event(
            "terminal_stop_evidence",
            json!({
                "terminal_id": terminal_id,
                "reason": "kill",
                "evidence": evidence_value,
                "operation_id": self
                    .terminal_effects
                    .lock()
                    .expect("terminal mapping mutex")
                    .get(&terminal_id)
                    .cloned(),
            }),
        );
        let operation_id = self
            .terminal_effects
            .lock()
            .expect("terminal mapping mutex")
            .remove(&terminal_id);
        if let Some(op) = operation_id.as_ref() {
            self.record_terminal_effect_unknown(
                op,
                "terminal killed by agent; outcome requires review",
                evidence_value,
            );
        }
        let lease_id = self
            .terminal_leases
            .lock()
            .expect("terminal lease mapping mutex")
            .remove(&terminal_id);
        if let Some(lid) = lease_id {
            self.settle_applied_lease(&lid, operation_id.as_ref(), LeaseSettlement::Unknown)?;
        }
        Ok(Value::Null)
    }

    fn handle_terminal_release(&self, params: &Value) -> Result<Value, RpcError> {
        let terminal_id = params
            .get("terminalId")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("terminal/release requires terminalId"))?
            .to_string();
        let evidence = self
            .terminals
            .release(&terminal_id)
            .map_err(|e| RpcError::new(-32000, e.to_string()))?;
        if let Some(evidence) = evidence {
            let evidence_value = serde_json::to_value(&evidence)
                .map_err(|e| RpcError::internal(format!("stop evidence encode failed: {e}")))?;
            self.emit_event(
                "terminal_stop_evidence",
                json!({
                    "terminal_id": terminal_id,
                    "reason": "release",
                    "evidence": evidence_value,
                }),
            );
            let operation_id = self
                .terminal_effects
                .lock()
                .expect("terminal mapping mutex")
                .remove(&terminal_id);
            if let Some(op) = operation_id.as_ref() {
                self.record_terminal_effect_unknown(
                    op,
                    "terminal killed by release; outcome requires review",
                    evidence_value,
                );
            }
            let lease_id = self
                .terminal_leases
                .lock()
                .expect("terminal lease mapping mutex")
                .remove(&terminal_id);
            if let Some(lid) = lease_id {
                self.settle_applied_lease(&lid, operation_id.as_ref(), LeaseSettlement::Unknown)?;
            }
        } else {
            let lease_id = self
                .terminal_leases
                .lock()
                .expect("terminal lease mapping mutex")
                .remove(&terminal_id);
            if let Some(lid) = lease_id {
                self.settle_applied_lease(&lid, None, LeaseSettlement::Applied)?;
            }
        }
        Ok(Value::Null)
    }

    fn handle_permission(&self, params: &Value) -> Result<Value, RpcError> {
        if self.permission_mode == PermissionMode::ControllerEnforced {
            return self.handle_controller_permission(params);
        }
        if self.permission_mode == PermissionMode::AutoApprove
            && !self
                .controller_approval
                .as_ref()
                .is_some_and(|cfg| cfg.allow_local_auto_approve)
        {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "permission",
                    "rejected:local_auto_approve_forbidden",
                    "local AutoApprove is forbidden without explicit legacy opt-in".to_string(),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Ok(json!({
                "outcome": {
                    "outcome": "cancelled",
                    "reason": "local_auto_approve_forbidden",
                }
            }));
        }
        let tool_call = params.get("toolCall").cloned().unwrap_or(Value::Null);
        let options = params
            .get("options")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if self
            .store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::WaitingApproval)
            .is_err()
        {
            // Rejected transition is already persisted as an audit entry; fail
            // closed without granting the tool call.
            return Ok(json!({"outcome": {"outcome": "cancelled"}}));
        }
        self.emit_event(
            "approval_waiting",
            json!({
                "tool_call": tool_call,
                "options": options,
                "policy_mode": format!("{:?}", self.permission_mode),
            }),
        );
        let mut unknown_kinds: Vec<String> = Vec::new();
        let mut parsed_options: Vec<(AcpPermissionOptionKind, Option<String>)> = Vec::new();
        for option in &options {
            let raw_kind = option.get("kind").and_then(Value::as_str).unwrap_or("");
            match AcpPermissionOptionKind::parse(raw_kind) {
                Some(kind) => {
                    let option_id = option
                        .get("optionId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .map(str::to_string);
                    parsed_options.push((kind, option_id));
                }
                None => unknown_kinds.push(raw_kind.to_string()),
            }
        }
        let selected_option = match self.permission_mode {
            PermissionMode::AutoApprove => {
                if unknown_kinds.is_empty() {
                    parsed_options
                        .iter()
                        .find(|(kind, option_id)| kind.is_allow() && option_id.is_some())
                        .and_then(|(_, option_id)| option_id.clone())
                } else {
                    None
                }
            }
            PermissionMode::Deny | PermissionMode::FailClosed | PermissionMode::ControllerEnforced => None,
        };
        let resume = self
            .store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running);
        let resume_ok = resume.is_ok();
        if !unknown_kinds.is_empty() {
            for kind in &unknown_kinds {
                let _ = self.store.record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "permission",
                    "rejected:unknown_permission_kind",
                    format!(
                        "unknown ACP permission kind {}",
                        if kind.is_empty() { "<missing>" } else { kind }
                    ),
                );
            }
        }
        let response = if resume_ok {
            if let Some(option_id) = selected_option {
                self.emit_event(
                    "approval_resolved",
                    json!({"decision": "selected", "option_id": option_id, "tool_call": tool_call}),
                );
                json!({"outcome": {"outcome": "selected", "optionId": option_id}})
            } else {
                let mut payload = json!({"decision": "cancelled", "tool_call": tool_call});
                if !unknown_kinds.is_empty() {
                    payload["reason"] = Value::String("unknown_permission_kind".to_string());
                }
                self.emit_event("approval_resolved", payload);
                json!({"outcome": {"outcome": "cancelled"}})
            }
        } else {
            json!({"outcome": {"outcome": "cancelled"}})
        };
        let _ = params;
        Ok(response)
    }

    fn parse_approval_scope(
        &self,
        params: &Value,
        tool_call: &Value,
    ) -> Result<ApprovalScope, String> {
        let raw_class = tool_call
            .get("toolClass")
            .or_else(|| tool_call.get("kind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing_tool_class".to_string())?;
        let mapped = match raw_class {
            "edit" | "write" | "fs_write" => "fs_write",
            "read" | "fs_read" => "fs_read",
            "execute" | "bash" | "terminal" => "terminal",
            "network" | "fetch" => "network",
            "browser" => "browser",
            _ => return Err("unknown_tool_class".to_string()),
        };
        let tool_class =
            ToolClass::new(mapped).map_err(|_| "unknown_tool_class".to_string())?;
        let logical_path_prefix = tool_call
            .get("logicalPathPrefix")
            .or_else(|| tool_call.get("path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        let derived = ApprovalScope {
            tool_class,
            logical_path_prefix,
        };
        if let Some(scope_value) = params.get("scope") {
            let supplied = serde_json::from_value::<ApprovalScope>(scope_value.clone())
                .map_err(|_| "invalid_supplied_scope".to_string())?;
            if supplied != derived {
                return Err("scope_override_rejected".to_string());
            }
        }
        Ok(derived)
    }

    fn parse_approval_options(&self, params: &Value) -> Vec<ApprovalOption> {
        let raw_options = params
            .get("options")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(raw_options.len());
        for option in &raw_options {
            let option_id = option
                .get("optionId")
                .or_else(|| option.get("option_id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let label = option
                .get("name")
                .or_else(|| option.get("label"))
                .and_then(Value::as_str)
                .unwrap_or(&option_id)
                .to_string();
            let kind = option.get("kind").and_then(Value::as_str).map(str::to_string);
            out.push(ApprovalOption {
                option_id,
                label,
                kind,
            });
        }
        out
    }

    fn verify_lease_binding(
        &self,
        lease: &LeaseView,
        approval_id: &ApprovalId,
        expected_option_id: &str,
        cfg: &ControllerApprovalConfig,
        now: u64,
    ) -> Result<(), String> {
        if lease.task_id != self.ctx.task_id {
            return Err("lease_task_mismatch".to_string());
        }
        if lease.attempt_id != self.ctx.attempt_id {
            return Err("lease_attempt_mismatch".to_string());
        }
        if lease.execution_epoch != self.ctx.execution_epoch {
            return Err("stale_epoch".to_string());
        }
        if &lease.approval_id != approval_id {
            return Err("lease_approval_mismatch".to_string());
        }
        if lease.grant_version != cfg.grant_version {
            return Err("stale_grant_version".to_string());
        }
        if let Some(expected_ver) = cfg.policy_version {
            if lease.policy_version != expected_ver {
                return Err("fingerprint_changed".to_string());
            }
        }
        if let Some(expected_digest) = cfg.policy_digest.as_deref() {
            if lease.policy_digest != expected_digest {
                return Err("fingerprint_changed".to_string());
            }
        }
        if lease.option_id != expected_option_id {
            return Err("lease_option_mismatch".to_string());
        }
        if lease.state != "issued" {
            return Err(format!("lease_not_issued:{}", lease.state));
        }
        if now > lease.expires_at_unix_ms {
            return Err("lease_expired".to_string());
        }
        Ok(())
    }

    fn persist_lease_view(
        &self,
        lease: &LeaseView,
        begin_idempotency_key: Option<String>,
        settle_idempotency_key: Option<String>,
    ) -> Result<(), RunnerError> {
        if let Some(existing) = self.store.lease(&lease.lease_id) {
            if is_terminal_lease_state(&existing.state) && !is_terminal_lease_state(&lease.state) {
                return Err(RunnerError::Protocol(format!(
                    "refusing to overwrite terminal lease {} state={} with {}",
                    lease.lease_id, existing.state, lease.state
                )));
            }
            let merged_begin_key = begin_idempotency_key.or(existing.begin_idempotency_key);
            let merged_settle_key = settle_idempotency_key.or(existing.settle_idempotency_key);
            let merged_scope = existing
                .scope
                .or_else(|| self.store.approval(&lease.approval_id).map(|a| a.scope));
            return self.store.upsert_lease(LeaseTrackingRecord {
                lease_id: lease.lease_id.clone(),
                approval_id: lease.approval_id.clone(),
                task_id: lease.task_id.clone(),
                migration_id: lease.migration_id.clone(),
                attempt_id: lease.attempt_id.clone(),
                execution_epoch: lease.execution_epoch,
                grant_id: lease.grant_id.clone(),
                grant_version: lease.grant_version,
                policy_version: lease.policy_version,
                policy_digest: lease.policy_digest.clone(),
                option_id: lease.option_id.clone(),
                option_fingerprint: lease.option_fingerprint.clone(),
                fence_token: lease.fence_token,
                state: lease.state.clone(),
                settlement: lease.settlement.clone(),
                expires_at_unix_ms: lease.expires_at_unix_ms,
                begun_at_unix_ms: lease.begun_at_unix_ms,
                settled_at_unix_ms: lease.settled_at_unix_ms,
                revoke_requested_at_unix_ms: lease.revoke_requested_at_unix_ms,
                unknown_effect_review_id: lease.unknown_effect_review_id.clone(),
                begin_idempotency_key: merged_begin_key,
                settle_idempotency_key: merged_settle_key,
                scope: merged_scope,
            });
        }
        let scope = self.store.approval(&lease.approval_id).map(|a| a.scope);
        self.store.upsert_lease(LeaseTrackingRecord {
            lease_id: lease.lease_id.clone(),
            approval_id: lease.approval_id.clone(),
            task_id: lease.task_id.clone(),
            migration_id: lease.migration_id.clone(),
            attempt_id: lease.attempt_id.clone(),
            execution_epoch: lease.execution_epoch,
            grant_id: lease.grant_id.clone(),
            grant_version: lease.grant_version,
            policy_version: lease.policy_version,
            policy_digest: lease.policy_digest.clone(),
            option_id: lease.option_id.clone(),
            option_fingerprint: lease.option_fingerprint.clone(),
            fence_token: lease.fence_token,
            state: lease.state.clone(),
            settlement: lease.settlement.clone(),
            expires_at_unix_ms: lease.expires_at_unix_ms,
            begun_at_unix_ms: lease.begun_at_unix_ms,
            settled_at_unix_ms: lease.settled_at_unix_ms,
            revoke_requested_at_unix_ms: lease.revoke_requested_at_unix_ms,
            unknown_effect_review_id: lease.unknown_effect_review_id.clone(),
            begin_idempotency_key,
            settle_idempotency_key,
            scope,
        })
    }

    fn handle_controller_permission(&self, params: &Value) -> Result<Value, RpcError> {
        let Some(cfg) = self.controller_approval.clone() else {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_create",
                    "rejected:controller_approval_config_missing",
                    "ControllerEnforced permission request lacked controller_approval config"
                        .to_string(),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::internal("controller_approval_config_missing"));
        };
        let tool_call = params.get("toolCall").cloned().unwrap_or(Value::Null);
        let options = self.parse_approval_options(params);
        let scope = match self.parse_approval_scope(params, &tool_call) {
            Ok(scope) => scope,
            Err(reason) => {
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "approval_scope",
                        &format!("rejected:{reason}"),
                        format!("rejected toolCall scope derivation: {reason}"),
                    )
                    .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
                return Ok(json!({
                    "outcome": {
                        "outcome": "cancelled",
                        "reason": reason,
                    }
                }));
            }
        };
        let description = tool_call
            .get("title")
            .or_else(|| tool_call.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("tool permission request")
            .to_string();
        // m2: Always generate approval_id and idempotency_key internally so
        // untrusted agent input cannot collide with or probe existing approvals.
        let (approval_id, idempotency_key) = self.next_approval_id(&tool_call);
        let now = self.store.now();
        let max_expires_at = now.saturating_add(cfg.approval_ttl_ms);
        let expires_at_unix_ms = params
            .get("expiresAtUnixMs")
            .and_then(Value::as_u64)
            .map(|supplied| supplied.min(max_expires_at))
            .unwrap_or(max_expires_at);

        if let Err(err) = self
            .store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::WaitingApproval)
        {
            if matches!(
                err,
                RunnerError::Persistence(_) | RunnerError::PersistenceBlocked
            ) {
                return Err(RpcError::internal(format!(
                    "waiting_approval_persist_failed: {err}"
                )));
            }
            return Ok(json!({
                "outcome": {
                    "outcome": "cancelled",
                    "reason": "waiting_approval_transition_denied",
                }
            }));
        }

        let mut tracking = ApprovalTrackingRecord {
            approval_id: approval_id.clone(),
            task_id: self.ctx.task_id.clone(),
            attempt_id: self.ctx.attempt_id.clone(),
            execution_epoch: self.ctx.execution_epoch,
            grant_version: cfg.grant_version,
            policy_version: cfg.policy_version,
            policy_digest: cfg.policy_digest.clone(),
            scope: scope.clone(),
            description: description.clone(),
            options: options.clone(),
            expires_at_unix_ms,
            state: "pending".to_string(),
            decision_kind: None,
            selected_option_id: None,
            idempotency_key: idempotency_key.as_str().to_string(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            last_error: None,
        };
        if let Err(err) = self.store.upsert_approval(tracking.clone()) {
            let block_note = match self
                .store
                .transition_attempt(&self.ctx.attempt_id, RuntimeState::Blocked)
            {
                Ok(_) => String::new(),
                Err(block_err) => format!("; block_transition_failed: {block_err}"),
            };
            return Err(RpcError::internal(format!(
                "approval_persist_failed: {err}{block_note}"
            )));
        }

        let body = CreateApprovalBody {
            approval_id: approval_id.clone(),
            task_id: self.ctx.task_id.clone(),
            attempt_id: self.ctx.attempt_id.clone(),
            execution_epoch: self.ctx.execution_epoch,
            grant_version: cfg.grant_version,
            scope,
            description,
            options: options.clone(),
            expires_at_unix_ms,
            idempotency_key: Some(idempotency_key),
        };
        let reply = match self.client.create_approval(&body) {
            Ok(reply) => reply,
            Err(err) => {
                tracking.last_error = Some(err.code.clone());
                tracking.updated_at_unix_ms = self.store.now();
                if err.is_transport() || err.is_frozen_response() {
                    self.store
                        .upsert_approval(tracking)
                        .map_err(|e| RpcError::internal(format!("approval_persist_failed: {e}")))?;
                    self.store
                        .freeze_locally(&format!(
                            "controller_approval_unreachable:{}",
                            err.code
                        ))
                        .map_err(|e| RpcError::internal(format!("freeze_persist_failed: {e}")))?;
                    self.store
                        .record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "approval_create",
                            &format!("frozen:{}", err.code),
                            err.message,
                        )
                        .map_err(|e| RpcError::internal(format!("audit_persist_failed: {e}")))?;
                    return Ok(json!({
                        "outcome": {
                            "outcome": "cancelled",
                            "reason": err.code,
                            "approvalId": approval_id,
                            "frozen": true,
                        }
                    }));
                }
                if err.code == "approval_exists" {
                    self.store
                        .record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "approval_create",
                            "rejected:approval_exists",
                            err.message,
                        )
                        .map_err(|e| RpcError::internal(format!("audit_persist_failed: {e}")))?;
                    self.store
                        .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                        .map_err(|e| {
                            RpcError::internal(format!("transition_persist_failed: {e}"))
                        })?;
                    return Ok(json!({
                        "outcome": {
                            "outcome": "cancelled",
                            "reason": err.code,
                            "approvalId": approval_id,
                        }
                    }));
                }
                tracking.state = match err.code.as_str() {
                    "revoked" => "revoked".to_string(),
                    "invalid_expires_at" => "expired".to_string(),
                    _ => "rejected".to_string(),
                };
                tracking.decision_kind = Some("rejected".to_string());
                self.store
                    .upsert_approval(tracking)
                    .map_err(|e| RpcError::internal(format!("approval_persist_failed: {e}")))?;
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "approval_create",
                        &format!("rejected:{}", err.code),
                        err.message,
                    )
                    .map_err(|e| RpcError::internal(format!("audit_persist_failed: {e}")))?;
                if matches!(err.code.as_str(), "service_blocked" | "persistence_failed") {
                    self.store
                        .transition_attempt(&self.ctx.attempt_id, RuntimeState::Blocked)
                        .map_err(|e| {
                            RpcError::internal(format!("transition_persist_failed: {e}"))
                        })?;
                } else {
                    self.store
                        .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                        .map_err(|e| {
                            RpcError::internal(format!("transition_persist_failed: {e}"))
                        })?;
                }
                return Ok(json!({
                    "outcome": {
                        "outcome": "cancelled",
                        "reason": err.code,
                        "approvalId": approval_id,
                    }
                }));
            }
        };

        if reply.status == "approved" {
            let Some(option_id) = reply.option_id.clone() else {
                return self.fail_closed_approval(
                    tracking,
                    "missing_selected_option",
                    "controller returned approved without option_id",
                );
            };
            if reply.decision_kind.as_deref() != Some("auto_approved") {
                return self.fail_closed_approval(
                    tracking,
                    "unexpected_decision_kind",
                    "controller returned approved with non-auto_approved decision_kind",
                );
            }
            let allow_once = match find_unique_allow_once(&options) {
                Ok(opt) => opt,
                Err(reason) => {
                    return self.fail_closed_approval(
                        tracking,
                        &reason,
                        "auto_approved options failed exact provider-kind check",
                    );
                }
            };
            if allow_once.option_id != option_id {
                return self.fail_closed_approval(
                    tracking,
                    "auto_approve_option_mismatch",
                    "controller selected option does not match unique allow_once",
                );
            }
            let Some(lease) = reply.lease.clone() else {
                return self.fail_closed_approval(
                    tracking,
                    "missing_execution_lease",
                    "auto_approved response lacked execution lease",
                );
            };
            let check_now = self.store.now();
            if let Err(reason) =
                self.verify_lease_binding(&lease, &approval_id, &option_id, &cfg, check_now)
            {
                return self.fail_closed_approval(
                    tracking,
                    &reason,
                    "execution lease binding verification failed",
                );
            }
            tracking.state = "approved".to_string();
            tracking.decision_kind = Some("auto_approved".to_string());
            tracking.selected_option_id = Some(option_id.clone());
            tracking.updated_at_unix_ms = check_now;
            if let Err(err) = self.store.upsert_approval(tracking.clone()) {
                return Err(RpcError::internal(format!(
                    "approval_persist_failed: {err}"
                )));
            }
            let begun = match self.begin_tracked_lease(&lease) {
                Ok(begun) => begun,
                Err(err) => {
                    // m1: Do not leave attempt stuck in WaitingApproval with no
                    // pending approval after auto-approve lease.begin failure.
                    tracking.state = if err.message.contains("expired") {
                        "expired".to_string()
                    } else {
                        "invalid".to_string()
                    };
                    tracking.decision_kind = Some(if tracking.state == "expired" {
                        "expired".to_string()
                    } else {
                        "rejected".to_string()
                    });
                    tracking.last_error = Some(err.message.clone());
                    tracking.updated_at_unix_ms = self.store.now();
                    self.store
                        .upsert_approval(tracking)
                        .map_err(|e| RpcError::internal(format!("approval_persist_failed: {e}")))?;
                    let target_state = if self.store.is_frozen() {
                        RuntimeState::Blocked
                    } else {
                        RuntimeState::Running
                    };
                    if self
                        .store
                        .attempt()
                        .is_some_and(|attempt| attempt.state == RuntimeState::WaitingApproval)
                    {
                        self.store
                            .transition_attempt(&self.ctx.attempt_id, target_state)
                            .map_err(|e| {
                                RpcError::internal(format!("transition_persist_failed: {e}"))
                            })?;
                    }
                    return Ok(json!({
                        "outcome": {
                            "outcome": "cancelled",
                            "reason": err.message,
                            "approvalId": approval_id,
                            "leaseId": lease.lease_id,
                        }
                    }));
                }
            };
            self.store
                .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                .map_err(|err| RpcError::internal(format!("transition_persist_failed: {err}")))?;
            self.emit_event(
                "approval_resolved",
                json!({
                    "decision": "selected",
                    "decision_kind": "auto_approved",
                    "approval_id": approval_id,
                    "option_id": option_id,
                    "lease_id": begun.lease.lease_id,
                    "fence_token": begun.lease.fence_token,
                    "tool_call": tool_call,
                }),
            );
            return Ok(json!({
                "outcome": {
                    "outcome": "selected",
                    "optionId": option_id,
                    "approvalId": approval_id,
                    "leaseId": begun.lease.lease_id,
                    "fenceToken": begun.lease.fence_token,
                }
            }));
        }

        // Pending: keep attempt in WaitingApproval to freeze all side effects!
        self.emit_event(
            "approval_waiting",
            json!({
                "approval_id": approval_id,
                "tool_call": tool_call,
                "options": options,
                "policy_mode": "ControllerEnforced",
                "details": reply.details,
            }),
        );
        Ok(json!({
            "outcome": {
                "outcome": "cancelled",
                "pending": true,
                "approvalId": approval_id,
                "reason": "waiting_approval",
            }
        }))
    }

    fn close_unrecoverable_approval_and_unfreeze(
        &self,
        record: &mut ApprovalTrackingRecord,
        reason: &str,
        now: u64,
    ) -> Result<(), RpcError> {
        let is_expired = reason.contains("expired");
        record.state = if is_expired {
            "expired".to_string()
        } else {
            "invalid".to_string()
        };
        record.decision_kind = Some(if is_expired {
            "expired".to_string()
        } else {
            "rejected".to_string()
        });
        record.last_error = Some(reason.to_string());
        record.updated_at_unix_ms = now;
        self.store
            .upsert_approval(record.clone())
            .map_err(|err| RpcError::internal(format!("approval_persist_failed: {err}")))?;
        self.store
            .record_audit(
                Some(self.ctx.attempt_id.clone()),
                "approval_answer",
                &format!("closed:{}", record.state),
                format!(
                    "approval {} closed on unrecoverable rejection ({reason}); attempt unfrozen",
                    record.approval_id
                ),
            )
            .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
        if self
            .store
            .attempt()
            .is_some_and(|attempt| attempt.state == RuntimeState::WaitingApproval)
        {
            self.store
                .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                .map_err(|err| RpcError::internal(format!("transition_persist_failed: {err}")))?;
        }
        Ok(())
    }

    fn fail_closed_approval(
        &self,
        mut tracking: ApprovalTrackingRecord,
        reason: &str,
        detail: &str,
    ) -> Result<Value, RpcError> {
        tracking.state = "invalid".to_string();
        tracking.decision_kind = Some("rejected".to_string());
        tracking.last_error = Some(reason.to_string());
        tracking.updated_at_unix_ms = self.store.now();
        let approval_id = tracking.approval_id.clone();
        self.store
            .upsert_approval(tracking)
            .map_err(|err| RpcError::internal(format!("approval_persist_failed: {err}")))?;
        self.store
            .record_audit(
                Some(self.ctx.attempt_id.clone()),
                "approval_verify",
                &format!("rejected:{reason}"),
                detail.to_string(),
            )
            .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
        self.store
            .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
            .map_err(|err| RpcError::internal(format!("transition_persist_failed: {err}")))?;
        Ok(json!({
            "outcome": {
                "outcome": "cancelled",
                "reason": reason,
                "approvalId": approval_id,
            }
        }))
    }

    /// Begin an issued execution lease on the Controller before any side effect
    /// starts. Persists the lease locally before and after the Controller call.
    /// Never resurrects a locally settled/expired/revoked/invalid lease.
    pub fn begin_tracked_lease(&self, lease: &LeaseView) -> Result<LeaseBeginView, RpcError> {
        if let Some(existing) = self.store.lease(&lease.lease_id) {
            if is_terminal_lease_state(&existing.state) {
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "lease_begin",
                        &format!("rejected:lease_terminal_{}", existing.state),
                        format!(
                            "refusing to begin lease {} already in terminal state {}",
                            lease.lease_id, existing.state
                        ),
                    )
                    .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
                return Err(RpcError::new(
                    -32000,
                    format!("lease_already_{}", existing.state),
                ));
            }
        }
        let raw_begin_key = format!(
            "begin-{}-e{}-f{}",
            lease.lease_id, lease.execution_epoch, lease.fence_token
        );
        let begin_key = IdempotencyKey::new(raw_begin_key).map_err(|err| {
            RpcError::invalid_params(format!("invalid_lease_id_for_begin_key: {err}"))
        })?;
        self.persist_lease_view(lease, Some(begin_key.as_str().to_string()), None)
            .map_err(|err| RpcError::internal(format!("lease_persist_failed: {err}")))?;
        let body = LeaseBeginBody {
            task_id: lease.task_id.clone(),
            attempt_id: lease.attempt_id.clone(),
            execution_epoch: lease.execution_epoch,
            fence_token: lease.fence_token,
            idempotency_key: Some(begin_key.clone()),
        };
        match self.client.begin_lease(&lease.lease_id, &body) {
            Ok(begun) => {
                if begun.status != "active" || begun.lease.state != "active" {
                    self.store
                        .record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "lease_begin",
                            "rejected:lease_not_active",
                            format!("lease {} returned status {}", lease.lease_id, begun.status),
                        )
                        .map_err(|err| {
                            RpcError::internal(format!("audit_persist_failed: {err}"))
                        })?;
                    return Err(RpcError::new(-32000, "lease_not_active"));
                }
                if begun.lease.fence_token != lease.fence_token {
                    self.store
                        .record_audit(
                            Some(self.ctx.attempt_id.clone()),
                            "lease_begin",
                            "rejected:fence_mismatch",
                            format!(
                                "lease {} fence changed from {} to {}",
                                lease.lease_id, lease.fence_token, begun.lease.fence_token
                            ),
                        )
                        .map_err(|err| {
                            RpcError::internal(format!("audit_persist_failed: {err}"))
                        })?;
                    return Err(RpcError::new(-32000, "fence_mismatch"));
                }
                self.persist_lease_view(
                    &begun.lease,
                    Some(begin_key.as_str().to_string()),
                    None,
                )
                .map_err(|err| RpcError::internal(format!("lease_persist_failed: {err}")))?;
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "lease_begin",
                        "applied:active",
                        format!(
                            "lease {} active immutable_fence={}",
                            begun.lease.lease_id, begun.lease.fence_token
                        ),
                    )
                    .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
                self.emit_event(
                    "lease_begun",
                    json!({
                        "lease_id": begun.lease.lease_id,
                        "approval_id": begun.lease.approval_id,
                        "fence_token": begun.lease.fence_token,
                        "option_id": begun.lease.option_id,
                    }),
                );
                Ok(begun)
            }
            Err(err) => {
                let mut updated = lease.clone();
                updated.state = match err.code.as_str() {
                    "lease_revoked" => "revoked".to_string(),
                    "lease_expired" => "expired".to_string(),
                    "fence_mismatch" => "revoked".to_string(),
                    _ => updated.state,
                };
                self.persist_lease_view(
                    &updated,
                    Some(begin_key.as_str().to_string()),
                    None,
                )
                .map_err(|e| RpcError::internal(format!("lease_persist_failed: {e}")))?;
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "lease_begin",
                        &format!("rejected:{}", err.code),
                        err.message.clone(),
                    )
                    .map_err(|e| RpcError::internal(format!("audit_persist_failed: {e}")))?;
                if err.is_transport() || err.is_frozen_response() {
                    self.store
                        .freeze_locally(&format!("controller_lease_begin_failed:{}", err.code))
                        .map_err(|e| RpcError::internal(format!("freeze_persist_failed: {e}")))?;
                }
                Err(RpcError::new(-32000, err.code))
            }
        }
    }

    /// Consume a delivered human approval answer for a persisted pending
    /// approval. Enforces exact option/provider-kind, epoch/attempt/grant/
    /// policy binding, expiry, `decision_kind`, terminal lease guard, and
    /// `lease.begin` before unfreezing side effects.
    pub fn consume_approval_answer(
        &self,
        answer: &ApprovalAnswerDelivery,
    ) -> Result<ConsumedApproval, RpcError> {
        let _guard = self
            .answer_consume_lock
            .lock()
            .expect("answer consume mutex");
        let now = self.store.now();
        let Some(mut record) = self.store.approval(&answer.approval_id) else {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:approval_not_found",
                    format!("unknown approval {}", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "approval_not_found"));
        };
        if record.task_id != answer.task_id
            || record.attempt_id != answer.attempt_id
            || answer.task_id != self.ctx.task_id
            || answer.attempt_id != self.ctx.attempt_id
        {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:stale_attempt",
                    format!("approval {} attempt/task mismatch", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "stale_attempt"));
        }
        if record.execution_epoch != answer.execution_epoch
            || answer.execution_epoch != self.ctx.execution_epoch
        {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:stale_epoch",
                    format!("approval {} epoch mismatch", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "stale_epoch"));
        }
        if record.state == "revoked" {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:revoked",
                    format!("approval {} already revoked", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "revoked"));
        }
        if record.state == "expired" {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:expired",
                    format!("approval {} already expired", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "expired"));
        }
        if record.state == "approved" || record.state == "rejected" {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:already_answered",
                    format!("approval {} already {}", answer.approval_id, record.state),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "already_answered"));
        }
        if record.state != "pending" {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:invalid_state",
                    format!("approval {} state is {}", answer.approval_id, record.state),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "invalid_state"));
        }
        if now > record.expires_at_unix_ms {
            record.state = "expired".to_string();
            record.decision_kind = Some("expired".to_string());
            record.last_error = Some("expired".to_string());
            record.updated_at_unix_ms = now;
            self.store
                .upsert_approval(record)
                .map_err(|err| RpcError::internal(format!("approval_persist_failed: {err}")))?;
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:expired",
                    format!("approval {} expired before answer consumption", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "expired"));
        }
        if record.grant_version != answer.grant_version {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:stale_grant_version",
                    format!(
                        "approval {} grant_version {} != {}",
                        answer.approval_id, record.grant_version, answer.grant_version
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "stale_grant_version"));
        }
        if record.policy_version.is_some() && record.policy_version != answer.policy_version {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:fingerprint_changed",
                    format!(
                        "approval {} policy_version {:?} != {:?}",
                        answer.approval_id, record.policy_version, answer.policy_version
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "fingerprint_changed"));
        }
        if record.policy_digest.is_some() && record.policy_digest != answer.policy_digest {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:fingerprint_changed",
                    format!(
                        "approval {} policy_digest changed",
                        answer.approval_id
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "fingerprint_changed"));
        }
        if let Err(reason) = validate_provider_options(&record.options) {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    &format!("rejected:{reason}"),
                    format!("approval {} options invalid: {reason}", answer.approval_id),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, reason));
        }
        let Some(selected) = record
            .options
            .iter()
            .find(|option| option.option_id == answer.option_id)
            .cloned()
        else {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:unknown_option",
                    format!(
                        "approval {} unknown option {}",
                        answer.approval_id, answer.option_id
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "unknown_option"));
        };
        let kind = selected
            .kind
            .as_deref()
            .and_then(AcpPermissionOptionKind::parse)
            .ok_or_else(|| RpcError::new(-32000, "unknown_permission_kind"))?;

        let valid_decision_kind = if kind.is_allow() {
            answer.decision_kind == "human_answered"
        } else {
            matches!(answer.decision_kind.as_str(), "human_answered" | "rejected")
        };
        if !valid_decision_kind {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:invalid_decision_kind",
                    format!(
                        "approval {} unexpected decision_kind {}",
                        answer.approval_id, answer.decision_kind
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "invalid_decision_kind"));
        }

        if !kind.is_allow() {
            record.state = "rejected".to_string();
            record.decision_kind = Some(answer.decision_kind.clone());
            record.selected_option_id = Some(selected.option_id.clone());
            record.updated_at_unix_ms = now;
            self.store
                .upsert_approval(record)
                .map_err(|err| RpcError::internal(format!("approval_persist_failed: {err}")))?;
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "applied:rejected_option",
                    format!(
                        "approval {} rejected with option {}",
                        answer.approval_id, selected.option_id
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            if self
                .store
                .attempt()
                .is_some_and(|attempt| attempt.state == RuntimeState::WaitingApproval)
            {
                self.store
                    .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                    .map_err(|err| {
                        RpcError::internal(format!("transition_persist_failed: {err}"))
                    })?;
            }
            return Ok(ConsumedApproval::Rejected {
                approval_id: answer.approval_id.clone(),
                option_id: selected.option_id,
                reason: "rejected_by_answer".to_string(),
            });
        }

        let Some(lease) = answer.lease.as_ref() else {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    "rejected:missing_execution_lease",
                    format!(
                        "approval {} allow answer lacked execution lease",
                        answer.approval_id
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "missing_execution_lease"));
        };
        if let Some(existing_lease) = self.store.lease(&lease.lease_id) {
            if is_terminal_lease_state(&existing_lease.state) {
                let reason = format!("lease_already_{}", existing_lease.state);
                self.close_unrecoverable_approval_and_unfreeze(&mut record, &reason, now)?;
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "approval_answer",
                        &format!("rejected:{reason}"),
                        format!(
                            "approval {} cannot replay answer for terminal lease {} state={}",
                            answer.approval_id, existing_lease.lease_id, existing_lease.state
                        ),
                    )
                    .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
                return Err(RpcError::new(-32000, reason));
            }
        }
        let cfg = self
            .controller_approval
            .clone()
            .unwrap_or_else(|| ControllerApprovalConfig {
                grant_version: record.grant_version,
                policy_version: record.policy_version,
                policy_digest: record.policy_digest.clone(),
                approval_ttl_ms: 300_000,
                allow_local_auto_approve: false,
            });
        if let Err(reason) =
            self.verify_lease_binding(lease, &answer.approval_id, &selected.option_id, &cfg, now)
        {
            self.close_unrecoverable_approval_and_unfreeze(&mut record, &reason, now)?;
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "approval_answer",
                    &format!("rejected:{reason}"),
                    format!(
                        "approval {} lease binding failed: {reason}",
                        answer.approval_id
                    ),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, reason));
        }

        let begun = match self.begin_tracked_lease(lease) {
            Ok(begun) => begun,
            Err(err) => {
                let unrecoverable = matches!(
                    err.message.as_str(),
                    "lease_revoked"
                        | "lease_expired"
                        | "fence_mismatch"
                        | "lease_not_active"
                ) || err.message.starts_with("lease_already_");
                if unrecoverable {
                    self.close_unrecoverable_approval_and_unfreeze(
                        &mut record,
                        &err.message,
                        self.store.now(),
                    )?;
                }
                return Err(err);
            }
        };
        record.state = "approved".to_string();
        record.decision_kind = Some(answer.decision_kind.clone());
        record.selected_option_id = Some(selected.option_id.clone());
        record.updated_at_unix_ms = self.store.now();
        self.store
            .upsert_approval(record)
            .map_err(|err| RpcError::internal(format!("approval_persist_failed: {err}")))?;
        if self
            .store
            .attempt()
            .is_some_and(|attempt| attempt.state == RuntimeState::WaitingApproval)
        {
            self.store
                .transition_attempt(&self.ctx.attempt_id, RuntimeState::Running)
                .map_err(|err| RpcError::internal(format!("transition_persist_failed: {err}")))?;
        }
        self.emit_event(
            "approval_resolved",
            json!({
                "decision": "selected",
                "decision_kind": answer.decision_kind,
                "approval_id": answer.approval_id,
                "option_id": selected.option_id,
                "lease_id": begun.lease.lease_id,
                "fence_token": begun.lease.fence_token,
            }),
        );
        Ok(ConsumedApproval::ApprovedWithActiveLease {
            approval_id: answer.approval_id.clone(),
            option_id: selected.option_id,
            lease: begun,
        })
    }

    /// Settle an active execution lease using its immutable `fence_token`
    /// (docs/17 §4.6 settle exception: succeeds even after `current_fence` has
    /// been incremented by revoke/tighten/expire).
    pub fn settle_active_lease(
        &self,
        lease_id: &str,
        settlement: LeaseSettlement,
    ) -> Result<LeaseSettleView, RpcError> {
        let Some(mut tracked) = self.store.lease(lease_id) else {
            return Err(RpcError::new(-32000, "lease_not_found"));
        };
        if tracked.state != "active" && tracked.state != "settled" {
            self.store
                .record_audit(
                    Some(self.ctx.attempt_id.clone()),
                    "lease_settle",
                    "rejected:lease_not_active",
                    format!("lease {lease_id} state is {}", tracked.state),
                )
                .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
            return Err(RpcError::new(-32000, "lease_not_active"));
        }
        let settle_key = tracked
            .settle_idempotency_key
            .clone()
            .unwrap_or_else(|| format!("settle-{lease_id}-{}", settlement.as_str()));
        tracked.settle_idempotency_key = Some(settle_key.clone());
        self.store
            .upsert_lease(tracked.clone())
            .map_err(|err| RpcError::internal(format!("lease_persist_failed: {err}")))?;

        let body = LeaseSettleBody {
            task_id: tracked.task_id.clone(),
            attempt_id: tracked.attempt_id.clone(),
            execution_epoch: tracked.execution_epoch,
            fence_token: tracked.fence_token,
            settlement: settlement.as_str().to_string(),
            idempotency_key: IdempotencyKey::new(settle_key.clone()).ok(),
        };
        match self.client.settle_lease(lease_id, &body) {
            Ok(settled) => {
                self.persist_lease_view(
                    &settled.lease,
                    tracked.begin_idempotency_key.clone(),
                    Some(settle_key),
                )
                .map_err(|err| RpcError::internal(format!("lease_persist_failed: {err}")))?;
                let barriers: Vec<BarrierTrackingRecord> = settled
                    .barriers
                    .iter()
                    .map(|b| BarrierTrackingRecord {
                        barrier_id: b.barrier_id.clone(),
                        task_id: b.task_id.clone(),
                        migration_id: b.migration_id.clone(),
                        attempt_id: b.attempt_id.clone(),
                        triggered_by: b.triggered_by.clone(),
                        fence_at_trigger: b.fence_at_trigger,
                        state: b.state.clone(),
                        pending_lease_ids: b.pending_lease_ids.clone(),
                        started_at_unix_ms: b.started_at_unix_ms,
                        deadline_unix_ms: b.deadline_unix_ms,
                        unknown_effect_review_ids: b.unknown_effect_review_ids.clone(),
                    })
                    .collect();
                if !barriers.is_empty() {
                    self.store
                        .replace_barriers_for_attempt(&tracked.attempt_id, barriers)
                        .map_err(|err| {
                            RpcError::internal(format!("barrier_persist_failed: {err}"))
                        })?;
                }
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "lease_settle",
                        "applied:settled",
                        format!(
                            "lease {lease_id} settled={} immutable_fence={} drained={}",
                            settled.settlement, settled.lease.fence_token, settled.drained
                        ),
                    )
                    .map_err(|err| RpcError::internal(format!("audit_persist_failed: {err}")))?;
                self.emit_event(
                    "lease_settled",
                    json!({
                        "lease_id": lease_id,
                        "settlement": settled.settlement,
                        "fence_token": settled.lease.fence_token,
                        "drained": settled.drained,
                        "revocation_pending": settled.revocation_pending,
                    }),
                );
                Ok(settled)
            }
            Err(err) => {
                self.store
                    .record_audit(
                        Some(self.ctx.attempt_id.clone()),
                        "lease_settle",
                        &format!("rejected:{}", err.code),
                        err.message.clone(),
                    )
                    .map_err(|e| RpcError::internal(format!("audit_persist_failed: {e}")))?;
                if err.is_transport() || err.is_frozen_response() {
                    self.store
                        .freeze_locally(&format!("controller_lease_settle_failed:{}", err.code))
                        .map_err(|e| RpcError::internal(format!("freeze_persist_failed: {e}")))?;
                }
                Err(RpcError::new(-32000, err.code))
            }
        }
    }
}

fn is_terminal_lease_state(state: &str) -> bool {
    matches!(state, "settled" | "expired" | "revoked" | "invalid")
}

fn classify_effect_error_settlement(err: &EffectError) -> LeaseSettlement {
    match err {
        EffectError::SimulatedCrash { .. } | EffectError::Persistence { .. } => {
            LeaseSettlement::Unknown
        }
        EffectError::ApplyFailed { code, .. } if code == "apply_outcome_unknown" => {
            LeaseSettlement::Unknown
        }
        EffectError::LocalFrozen { .. }
        | EffectError::Rejected { .. }
        | EffectError::ApplyFailed { .. } => LeaseSettlement::NotApplied,
    }
}

fn acp_exit_json(exit: TerminalExit) -> Value {
    match exit {
        TerminalExit::Code { exit_code } => json!({"exitCode": exit_code}),
        TerminalExit::Signal { signal } => json!({"signal": signal}),
    }
}

pub fn event_body(ctx: &AttemptContext, event_type: &str, payload: Value) -> RunnerEventBody {
    RunnerEventBody {
        task_id: ctx.task_id.clone(),
        execution_id: ctx.execution_id.clone(),
        attempt_id: ctx.attempt_id.clone(),
        execution_epoch: ctx.execution_epoch,
        event_type: event_type.to_string(),
        payload,
    }
}

pub fn fs_output_digest(content: &[u8]) -> String {
    sha256_prefixed(content)
}
