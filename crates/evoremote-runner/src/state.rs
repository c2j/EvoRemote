use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use evoremote_protocol::e2::SideEffectClass;
use evoremote_protocol::{
    ApprovalId, ApprovalOption, ApprovalScope, AttemptId, ExecutionId, IntentId, MigrationId,
    OperationId, PlatformInstanceId, RunnerId, TaskId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::RunnerError;
use crate::fsutil::{
    ensure_private_dir, json_depth, now_unix_ms, random_hex, write_private_atomic,
};
use crate::runtime::{RuntimeState, check_transition};

pub const RUNNER_STATE_SCHEMA_VERSION: u32 = 1;
pub const STATE_FILE: &str = "state.json";
pub const LOCK_FILE: &str = "owner.lock";
pub const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STATE_JSON_DEPTH: usize = 48;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_EVENT_PAYLOAD_DEPTH: usize = 32;
pub const MAX_AUDIT_DETAIL_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopBoundaryKind {
    Finish,
    Cancel,
    Fault,
}

impl StopBoundaryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StopBoundaryKind::Finish => "finish",
            StopBoundaryKind::Cancel => "cancel",
            StopBoundaryKind::Fault => "fault",
        }
    }
}

#[derive(Clone, Debug)]
pub struct StopBoundaryOutcome {
    pub attempt: AttemptRecord,
    pub transition: Option<(RuntimeState, RuntimeState)>,
    pub unknown_effects: Vec<EffectRecord>,
    pub rejected_dispatch_pending: Vec<OperationId>,
    pub reviews: Vec<EffectReview>,
}

pub fn side_effect_class_str(class: SideEffectClass) -> &'static str {
    match class {
        SideEffectClass::TerminalCommand => "terminal_command",
        SideEffectClass::BackgroundProcess => "background_process",
        SideEffectClass::FileOrNetwork => "file_or_network",
    }
}

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(now_unix_ms)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionResult {
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub session_id: String,
    pub workspace: String,
    pub artifacts: BTreeMap<String, String>,
    pub workspace_digest: String,
    pub completed_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptContext {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub platform_instance_id: PlatformInstanceId,
}

impl AttemptRecord {
    pub fn context(&self) -> AttemptContext {
        AttemptContext {
            task_id: self.task_id.clone(),
            execution_id: self.execution_id.clone(),
            migration_id: self.migration_id.clone(),
            attempt_id: self.attempt_id.clone(),
            execution_epoch: self.execution_epoch,
            platform_instance_id: self.platform_instance_id.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub platform_instance_id: PlatformInstanceId,
    pub expected_manifest_digest: String,
    pub policy_version: u64,
    pub state: RuntimeState,
    pub intent_id: Option<IntentId>,
    pub goal: String,
    pub workspace: String,
    pub session_id: Option<String>,
    pub session_package_path: Option<String>,
    pub restore_summary: Option<Value>,
    pub execution_result: Option<ExecutionResult>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub last_error: Option<String>,
}

impl AttemptRecord {
    pub fn workspace_path(&self) -> PathBuf {
        PathBuf::from(&self.workspace)
    }

    pub fn result_ready(&self) -> bool {
        self.execution_result.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectState {
    DispatchPending,
    Applying,
    Completed,
    Rejected,
    UnknownRequiresReview,
    UnappliedAfterRestart,
}

impl EffectState {
    pub fn as_str(self) -> &'static str {
        match self {
            EffectState::DispatchPending => "dispatch_pending",
            EffectState::Applying => "applying",
            EffectState::Completed => "completed",
            EffectState::Rejected => "rejected",
            EffectState::UnknownRequiresReview => "unknown_requires_review",
            EffectState::UnappliedAfterRestart => "unapplied_after_restart",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRecord {
    pub operation_id: OperationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub class: SideEffectClass,
    pub description: String,
    pub state: EffectState,
    pub accepted_at_unix_ms: Option<u64>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    pub outcome: Value,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub zero_increment_claim: bool,
    pub effect_status: String,
    pub review_decision: Option<String>,
    pub stop_evidence: Option<Value>,
    pub root_pid: Option<u32>,
    pub pgid: Option<i32>,
    pub terminal_id: Option<String>,
}

impl EffectRecord {
    pub fn pending_review(&self) -> bool {
        self.state == EffectState::UnknownRequiresReview
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectReview {
    pub operation_id: OperationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub class: SideEffectClass,
    pub operation: String,
    pub state: EffectState,
    pub effect_status: String,
    pub review_decision: Option<String>,
    pub zero_increment_claim: bool,
    pub replayed: bool,
    pub stop_evidence: Option<Value>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerAudit {
    pub sequence: u64,
    pub attempt_id: Option<AttemptId>,
    pub operation: String,
    pub outcome: String,
    pub detail: String,
    pub occurred_at_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalEvent {
    pub sequence: u64,
    pub attempt_id: Option<AttemptId>,
    pub event_type: String,
    pub payload: Value,
    pub occurred_at_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTrackingRecord {
    pub approval_id: ApprovalId,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub grant_version: u64,
    #[serde(default)]
    pub policy_version: Option<u64>,
    #[serde(default)]
    pub policy_digest: Option<String>,
    pub scope: ApprovalScope,
    #[serde(default)]
    pub description: String,
    pub options: Vec<ApprovalOption>,
    pub expires_at_unix_ms: u64,
    pub state: String,
    #[serde(default)]
    pub decision_kind: Option<String>,
    #[serde(default)]
    pub selected_option_id: Option<String>,
    pub idempotency_key: String,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl ApprovalTrackingRecord {
    pub fn is_pending(&self) -> bool {
        self.state == "pending"
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseTrackingRecord {
    pub lease_id: String,
    pub approval_id: ApprovalId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    #[serde(default)]
    pub grant_id: Option<String>,
    pub grant_version: u64,
    pub policy_version: u64,
    pub policy_digest: String,
    pub option_id: String,
    pub option_fingerprint: String,
    pub fence_token: u64,
    pub state: String,
    #[serde(default)]
    pub settlement: Option<String>,
    pub expires_at_unix_ms: u64,
    #[serde(default)]
    pub begun_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub settled_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub revoke_requested_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub unknown_effect_review_id: Option<String>,
    #[serde(default)]
    pub begin_idempotency_key: Option<String>,
    #[serde(default)]
    pub settle_idempotency_key: Option<String>,
    #[serde(default)]
    pub scope: Option<ApprovalScope>,
}

impl LeaseTrackingRecord {
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }

    pub fn is_settled(&self) -> bool {
        self.state == "settled"
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BarrierTrackingRecord {
    pub barrier_id: String,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub triggered_by: String,
    pub fence_at_trigger: u64,
    pub state: String,
    #[serde(default)]
    pub pending_lease_ids: Vec<String>,
    pub started_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    #[serde(default)]
    pub unknown_effect_review_ids: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ApprovalRecoveryReport {
    pub kept_pending_approvals: Vec<ApprovalId>,
    pub closed_approvals: Vec<(ApprovalId, String, String)>,
    pub closed_issued_leases: Vec<(String, String)>,
    pub active_leases_needing_settle: Vec<String>,
    pub draining_barriers: Vec<String>,
    pub drained_barriers: Vec<String>,
    pub escalated_barriers: Vec<(String, Vec<String>)>,
    pub blocked_attempt: Option<AttemptId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerState {
    pub schema_version: u32,
    pub runner_id: RunnerId,
    pub incarnation: String,
    pub attempt: Option<AttemptRecord>,
    pub imported_sessions: Vec<String>,
    pub effects: Vec<EffectRecord>,
    pub audits: Vec<RunnerAudit>,
    pub events: Vec<LocalEvent>,
    #[serde(default)]
    pub approvals: Vec<ApprovalTrackingRecord>,
    #[serde(default)]
    pub leases: Vec<LeaseTrackingRecord>,
    #[serde(default)]
    pub barriers: Vec<BarrierTrackingRecord>,
    pub next_effect_sequence: u64,
    pub next_audit_sequence: u64,
    pub next_event_sequence: u64,
    /// Persisted monotonic source for Runner-generated `approval_id` /
    /// idempotency keys. Unlike an in-memory counter it survives a restart,
    /// so a new incarnation can never regenerate an id an earlier one already
    /// used (which would overwrite the earlier local approval record).
    #[serde(default)]
    pub next_approval_sequence: u64,
    pub frozen: bool,
    pub freeze_since_unix_ms: Option<u64>,
    pub freeze_reason: Option<String>,
    pub last_reconcile_at_unix_ms: Option<u64>,
}

impl RunnerState {
    fn new(runner_id: RunnerId, incarnation: String) -> Self {
        Self {
            schema_version: RUNNER_STATE_SCHEMA_VERSION,
            runner_id,
            incarnation,
            attempt: None,
            imported_sessions: Vec::new(),
            effects: Vec::new(),
            audits: Vec::new(),
            events: Vec::new(),
            approvals: Vec::new(),
            leases: Vec::new(),
            barriers: Vec::new(),
            next_effect_sequence: 0,
            next_audit_sequence: 0,
            next_event_sequence: 0,
            next_approval_sequence: 0,
            frozen: false,
            freeze_since_unix_ms: None,
            freeze_reason: None,
            last_reconcile_at_unix_ms: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryReport {
    pub newly_flagged: Vec<EffectReview>,
    pub reviews: Vec<EffectReview>,
    pub unapplied: Vec<EffectRecord>,
    pub attempts_blocked: Vec<AttemptId>,
    pub replayed: bool,
}

#[derive(Clone, Debug)]
pub struct RecoveryResult {
    pub report: RecoveryReport,
    pub attempt: Option<AttemptRecord>,
    pub frozen: bool,
}

fn truncate_utf8(mut text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let mut boundary = limit;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    text.truncate(boundary);
    text
}

fn push_audit(
    candidate: &mut RunnerState,
    attempt_id: Option<AttemptId>,
    operation: &str,
    outcome: &str,
    detail: String,
    now: u64,
) {
    let sequence = candidate.next_audit_sequence;
    candidate.next_audit_sequence += 1;
    candidate.audits.push(RunnerAudit {
        sequence,
        attempt_id,
        operation: operation.to_string(),
        outcome: outcome.to_string(),
        detail: truncate_utf8(detail, MAX_AUDIT_DETAIL_BYTES),
        occurred_at_unix_ms: now,
    });
}

fn validate_event_payload(payload: &Value) -> Result<(), String> {
    if json_depth(payload) > MAX_EVENT_PAYLOAD_DEPTH {
        return Err(format!(
            "event payload depth limit exceeded ({MAX_EVENT_PAYLOAD_DEPTH})"
        ));
    }
    let size = serde_json::to_vec(payload)
        .map(|bytes| bytes.len())
        .map_err(|e| format!("event payload serialization failed: {e}"))?;
    if size > MAX_EVENT_PAYLOAD_BYTES {
        return Err(format!(
            "event payload size limit exceeded ({MAX_EVENT_PAYLOAD_BYTES})"
        ));
    }
    Ok(())
}

fn validate_state_limits(state: &RunnerState) -> Result<(), String> {
    for event in &state.events {
        validate_event_payload(&event.payload)?;
    }
    for audit in &state.audits {
        if audit.detail.len() > MAX_AUDIT_DETAIL_BYTES {
            return Err(format!(
                "audit detail limit exceeded ({MAX_AUDIT_DETAIL_BYTES})"
            ));
        }
    }
    Ok(())
}

fn push_event_record(
    candidate: &mut RunnerState,
    attempt_id: Option<AttemptId>,
    event_type: &str,
    payload: Value,
    now: u64,
) -> LocalEvent {
    let sequence = candidate.next_event_sequence;
    candidate.next_event_sequence += 1;
    let event = LocalEvent {
        sequence,
        attempt_id,
        event_type: event_type.to_string(),
        payload,
        occurred_at_unix_ms: now,
    };
    candidate.events.push(event.clone());
    event
}

fn effect_to_review(record: &EffectRecord) -> EffectReview {
    EffectReview {
        operation_id: record.operation_id.clone(),
        attempt_id: record.attempt_id.clone(),
        execution_epoch: record.execution_epoch,
        class: record.class,
        operation: record.description.clone(),
        state: record.state,
        effect_status: record.effect_status.clone(),
        review_decision: record.review_decision.clone(),
        zero_increment_claim: record.zero_increment_claim,
        replayed: false,
        stop_evidence: record.stop_evidence.clone(),
        reason: record
            .error_message
            .clone()
            .or_else(|| record.error_code.clone())
            .unwrap_or_default(),
    }
}

struct StoreInner {
    dir: PathBuf,
    state: RunnerState,
    blocked: bool,
    // Held for the lifetime of the store; closing the file releases flock.
    // The lock file is intentionally never unlinked.
    _lock: File,
}

pub struct RunnerStore {
    inner: Mutex<StoreInner>,
    clock: Clock,
}

impl RunnerStore {
    pub fn open(dir: &Path, runner_id: RunnerId) -> Result<Arc<Self>, RunnerError> {
        Self::open_with_clock(dir, runner_id, system_clock())
    }

    pub fn open_with_clock(
        dir: &Path,
        runner_id: RunnerId,
        clock: Clock,
    ) -> Result<Arc<Self>, RunnerError> {
        ensure_private_dir(dir)?;
        let lock = acquire_owner_lock(dir)?;
        let state_path = dir.join(STATE_FILE);
        let state = if state_path.exists() {
            let metadata = fs::metadata(&state_path).map_err(|e| {
                RunnerError::StateCorrupt(format!("cannot stat {}: {e}", state_path.display()))
            })?;
            if metadata.len() > MAX_STATE_BYTES as u64 {
                return Err(RunnerError::StateCorrupt(format!(
                    "state file size {} exceeds limit {MAX_STATE_BYTES}",
                    metadata.len()
                )));
            }
            let bytes = fs::read(&state_path).map_err(|e| {
                RunnerError::StateCorrupt(format!("cannot read {}: {e}", state_path.display()))
            })?;
            if bytes.len() > MAX_STATE_BYTES {
                return Err(RunnerError::StateCorrupt(format!(
                    "state file size {} exceeds limit {MAX_STATE_BYTES}",
                    bytes.len()
                )));
            }
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|e| RunnerError::StateCorrupt(format!("invalid state json: {e}")))?;
            if json_depth(&value) > MAX_STATE_JSON_DEPTH {
                return Err(RunnerError::StateCorrupt(format!(
                    "state json depth limit exceeded ({MAX_STATE_JSON_DEPTH})"
                )));
            }
            let parsed: RunnerState = serde_json::from_value(value)
                .map_err(|e| RunnerError::StateCorrupt(format!("invalid state structure: {e}")))?;
            validate_state_limits(&parsed).map_err(|reason| RunnerError::StateCorrupt(reason))?;
            if parsed.schema_version != RUNNER_STATE_SCHEMA_VERSION {
                return Err(RunnerError::StateCorrupt(format!(
                    "unsupported schema_version {}",
                    parsed.schema_version
                )));
            }
            if parsed.runner_id != runner_id {
                return Err(RunnerError::IdentityMismatch(format!(
                    "state belongs to runner {} not {}",
                    parsed.runner_id, runner_id
                )));
            }
            parsed
        } else {
            let state = RunnerState::new(runner_id, random_hex(16));
            let bytes =
                serde_json::to_vec(&state).map_err(|e| RunnerError::Persistence(e.to_string()))?;
            write_private_atomic(dir, STATE_FILE, &bytes)
                .map_err(|e| RunnerError::Persistence(e.to_string()))?;
            state
        };
        let store = Arc::new(Self {
            inner: Mutex::new(StoreInner {
                dir: dir.to_path_buf(),
                state,
                blocked: false,
                _lock: lock,
            }),
            clock,
        });
        Ok(store)
    }

    pub fn dir(&self) -> PathBuf {
        self.inner.lock().expect("store mutex").dir.clone()
    }

    pub fn blocked(&self) -> bool {
        self.inner.lock().expect("store mutex").blocked
    }

    pub fn snapshot(&self) -> RunnerState {
        self.inner.lock().expect("store mutex").state.clone()
    }

    pub fn incarnation(&self) -> String {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .incarnation
            .clone()
    }

    pub fn attempt(&self) -> Option<AttemptRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .attempt
            .clone()
    }

    pub fn effects(&self) -> Vec<EffectRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .effects
            .clone()
    }

    pub fn audits(&self) -> Vec<RunnerAudit> {
        self.inner.lock().expect("store mutex").state.audits.clone()
    }

    pub fn events(&self) -> Vec<LocalEvent> {
        self.inner.lock().expect("store mutex").state.events.clone()
    }

    pub fn is_frozen(&self) -> bool {
        self.inner.lock().expect("store mutex").state.frozen
    }

    pub fn freeze_reason(&self) -> Option<String> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .freeze_reason
            .clone()
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    fn persist_candidate(
        &self,
        guard: &mut StoreInner,
        candidate: RunnerState,
    ) -> Result<(), RunnerError> {
        if guard.blocked {
            return Err(RunnerError::PersistenceBlocked);
        }
        validate_state_limits(&candidate).map_err(|reason| RunnerError::Protocol(reason))?;
        let bytes =
            serde_json::to_vec(&candidate).map_err(|e| RunnerError::Persistence(e.to_string()))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(RunnerError::Persistence(format!(
                "state size {} exceeds limit {MAX_STATE_BYTES}",
                bytes.len()
            )));
        }
        match write_private_atomic(&guard.dir, STATE_FILE, &bytes) {
            Ok(()) => {
                guard.state = candidate;
                Ok(())
            }
            Err(err) => {
                // Persist-first: memory keeps the previous authoritative state
                // and the store latches blocked so no further mutation is
                // applied on top of an unpersisted decision.
                guard.blocked = true;
                Err(RunnerError::Persistence(err.to_string()))
            }
        }
    }

    pub fn record_audit(
        &self,
        attempt_id: Option<AttemptId>,
        operation: &str,
        outcome: &str,
        detail: String,
    ) -> Result<(), RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        push_audit(&mut candidate, attempt_id, operation, outcome, detail, now);
        self.persist_candidate(&mut guard, candidate)
    }

    pub fn create_attempt(&self, mut record: AttemptRecord) -> Result<AttemptRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        if let Some(existing) = guard.state.attempt.as_ref() {
            if existing.attempt_id == record.attempt_id
                && existing.execution_epoch == record.execution_epoch
                && existing.platform_instance_id == record.platform_instance_id
            {
                return Ok(existing.clone());
            }
            return Err(RunnerError::AttemptConflict(format!(
                "runner already bound to attempt {} epoch {}",
                existing.attempt_id, existing.execution_epoch
            )));
        }
        let mut candidate = guard.state.clone();
        record.created_at_unix_ms = now;
        record.updated_at_unix_ms = now;
        let attempt_id = record.attempt_id.clone();
        candidate.attempt = Some(record.clone());
        push_audit(
            &mut candidate,
            Some(attempt_id.clone()),
            "attempt",
            "applied",
            format!(
                "created attempt {} epoch {}",
                record.attempt_id, record.execution_epoch
            ),
            now,
        );
        push_event_record(
            &mut candidate,
            Some(attempt_id),
            "attempt_created",
            serde_json::json!({
                "attempt_id": record.attempt_id,
                "execution_epoch": record.execution_epoch,
                "runtime_state": record.state,
            }),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(record)
    }

    fn mutate_attempt<F>(&self, attempt_id: &AttemptId, f: F) -> Result<AttemptRecord, RunnerError>
    where
        F: FnOnce(&mut AttemptRecord),
    {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let Some(attempt) = candidate.attempt.as_mut() else {
            return Err(RunnerError::NoActiveAttempt);
        };
        if &attempt.attempt_id != attempt_id {
            return Err(RunnerError::AttemptNotFound(attempt_id.to_string()));
        }
        f(attempt);
        attempt.updated_at_unix_ms = now;
        let updated = attempt.clone();
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn set_attempt_intent(
        &self,
        attempt_id: &AttemptId,
        intent_id: IntentId,
    ) -> Result<AttemptRecord, RunnerError> {
        let intent_clone = intent_id.clone();
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.intent_id = Some(intent_clone);
        })
    }

    pub fn set_attempt_goal(
        &self,
        attempt_id: &AttemptId,
        goal: String,
    ) -> Result<AttemptRecord, RunnerError> {
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.goal = goal;
        })
    }

    pub fn set_attempt_session(
        &self,
        attempt_id: &AttemptId,
        session_id: String,
        session_package_path: Option<String>,
    ) -> Result<AttemptRecord, RunnerError> {
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.session_id = Some(session_id);
            if session_package_path.is_some() {
                attempt.session_package_path = session_package_path;
            }
        })
    }

    pub fn set_attempt_restore_summary(
        &self,
        attempt_id: &AttemptId,
        summary: Value,
    ) -> Result<AttemptRecord, RunnerError> {
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.restore_summary = Some(summary);
        })
    }

    pub fn set_attempt_error(
        &self,
        attempt_id: &AttemptId,
        error: String,
    ) -> Result<AttemptRecord, RunnerError> {
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.last_error = Some(error);
        })
    }

    pub fn set_attempt_result(
        &self,
        attempt_id: &AttemptId,
        result: ExecutionResult,
    ) -> Result<AttemptRecord, RunnerError> {
        self.mutate_attempt(attempt_id, |attempt| {
            attempt.execution_result = Some(result);
        })
    }

    pub fn add_imported_session(
        &self,
        attempt_id: &AttemptId,
        session_id: &str,
    ) -> Result<(), RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        if !candidate.imported_sessions.iter().any(|s| s == session_id) {
            candidate.imported_sessions.push(session_id.to_string());
        }
        push_audit(
            &mut candidate,
            Some(attempt_id.clone()),
            "session_import",
            "applied",
            format!("imported session {session_id}"),
            now,
        );
        self.persist_candidate(&mut guard, candidate)
    }

    pub fn complete_restore(
        &self,
        attempt_id: &AttemptId,
        session_id: &str,
        session_package_path: Option<String>,
        summary: Value,
    ) -> Result<AttemptRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let Some(attempt) = candidate.attempt.as_mut() else {
            return Err(RunnerError::NoActiveAttempt);
        };
        if &attempt.attempt_id != attempt_id {
            return Err(RunnerError::AttemptNotFound(attempt_id.to_string()));
        }
        attempt.session_id = Some(session_id.to_string());
        if session_package_path.is_some() {
            attempt.session_package_path = session_package_path;
        }
        attempt.restore_summary = Some(summary);
        attempt.updated_at_unix_ms = now;
        if !candidate
            .imported_sessions
            .iter()
            .any(|id| id == session_id)
        {
            candidate.imported_sessions.push(session_id.to_string());
        }
        let updated = attempt.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id.clone()),
            "session_import",
            "applied",
            format!("imported session {session_id}"),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn transition_attempt(
        &self,
        attempt_id: &AttemptId,
        next: RuntimeState,
    ) -> Result<AttemptRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let Some(attempt) = candidate.attempt.as_ref() else {
            return Err(RunnerError::NoActiveAttempt);
        };
        if &attempt.attempt_id != attempt_id {
            return Err(RunnerError::AttemptNotFound(attempt_id.to_string()));
        }
        let from = attempt.state;
        if check_transition(from, next).is_err() {
            push_audit(
                &mut candidate,
                Some(attempt_id.clone()),
                "runtime_transition",
                "rejected:runtime_transition_denied",
                format!("{from} -> {next}"),
                now,
            );
            self.persist_candidate(&mut guard, candidate)?;
            return Err(RunnerError::IllegalTransition { from, to: next });
        }
        let attempt = candidate.attempt.as_mut().expect("attempt checked");
        attempt.state = next;
        attempt.updated_at_unix_ms = now;
        let updated = attempt.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id.clone()),
            "runtime_transition",
            "applied",
            format!("{from} -> {next}"),
            now,
        );
        push_event_record(
            &mut candidate,
            Some(attempt_id.clone()),
            "runtime_state_changed",
            serde_json::json!({"from": from, "to": next}),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn freeze_locally(&self, reason: &str) -> Result<bool, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        if guard.state.frozen {
            return Ok(false);
        }
        let mut candidate = guard.state.clone();
        candidate.frozen = true;
        candidate.freeze_since_unix_ms = Some(now);
        candidate.freeze_reason = Some(reason.to_string());
        let attempt_id = candidate.attempt.as_ref().map(|a| a.attempt_id.clone());
        push_audit(
            &mut candidate,
            attempt_id.clone(),
            "freeze",
            "applied",
            reason.to_string(),
            now,
        );
        push_event_record(
            &mut candidate,
            attempt_id,
            "runner_frozen",
            serde_json::json!({"reason": reason, "since_unix_ms": now}),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(true)
    }

    pub fn clear_frozen(&self, reason: &str) -> Result<bool, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        if !guard.state.frozen {
            return Ok(false);
        }
        let mut candidate = guard.state.clone();
        let previous_reason = candidate.freeze_reason.clone();
        candidate.frozen = false;
        candidate.freeze_since_unix_ms = None;
        candidate.freeze_reason = None;
        candidate.last_reconcile_at_unix_ms = Some(now);
        let attempt_id = candidate.attempt.as_ref().map(|a| a.attempt_id.clone());
        push_audit(
            &mut candidate,
            attempt_id.clone(),
            "reconcile",
            "applied",
            reason.to_string(),
            now,
        );
        push_event_record(
            &mut candidate,
            attempt_id,
            "runner_unfrozen",
            serde_json::json!({"reason": reason, "previous_freeze_reason": previous_reason}),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(true)
    }

    pub fn attach_unknown_stop_evidence(
        &self,
        operation_id: &OperationId,
        stop_evidence: Value,
    ) -> Result<EffectRecord, RunnerError> {
        validate_event_payload(&stop_evidence).map_err(RunnerError::Protocol)?;
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if record.state != EffectState::UnknownRequiresReview {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} not unknown_requires_review (is {})",
                record.state.as_str()
            )));
        }
        record.stop_evidence = Some(stop_evidence);
        record.updated_at_unix_ms = now;
        let attempt_id = record.attempt_id.clone();
        let updated = record.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id),
            "effect_review",
            "applied",
            format!("{operation_id} stop_evidence_attached"),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn enter_stop_boundary(
        &self,
        attempt_id: &AttemptId,
        kind: StopBoundaryKind,
        reason: &str,
    ) -> Result<StopBoundaryOutcome, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let Some(attempt) = candidate.attempt.as_ref() else {
            return Err(RunnerError::NoActiveAttempt);
        };
        if &attempt.attempt_id != attempt_id {
            return Err(RunnerError::AttemptNotFound(attempt_id.to_string()));
        }
        let from = attempt.state;
        let has_applying = candidate.effects.iter().any(|record| {
            &record.attempt_id == attempt_id && record.state == EffectState::Applying
        });
        let has_unknown = candidate.effects.iter().any(|record| {
            &record.attempt_id == attempt_id && record.state == EffectState::UnknownRequiresReview
        });
        let next = match kind {
            StopBoundaryKind::Finish => match from {
                RuntimeState::Running | RuntimeState::WaitingApproval => {
                    if has_applying || has_unknown {
                        RuntimeState::Blocked
                    } else {
                        RuntimeState::Stopping
                    }
                }
                RuntimeState::Blocked => RuntimeState::Blocked,
                RuntimeState::Stopping => RuntimeState::Stopping,
                RuntimeState::Stopped => {
                    return Err(RunnerError::Protocol(format!(
                        "attempt {attempt_id} already stopped"
                    )));
                }
            },
            StopBoundaryKind::Cancel => match from {
                RuntimeState::Running | RuntimeState::WaitingApproval | RuntimeState::Blocked => {
                    RuntimeState::Stopping
                }
                RuntimeState::Stopping => RuntimeState::Stopping,
                RuntimeState::Stopped => {
                    return Err(RunnerError::Protocol(format!(
                        "attempt {attempt_id} already stopped"
                    )));
                }
            },
            StopBoundaryKind::Fault => match from {
                RuntimeState::Running | RuntimeState::WaitingApproval => RuntimeState::Blocked,
                RuntimeState::Blocked => RuntimeState::Blocked,
                RuntimeState::Stopping => RuntimeState::Stopping,
                RuntimeState::Stopped => {
                    return Err(RunnerError::Protocol(format!(
                        "attempt {attempt_id} already stopped"
                    )));
                }
            },
        };
        let mut transition = None;
        if next != from {
            if check_transition(from, next).is_err() {
                push_audit(
                    &mut candidate,
                    Some(attempt_id.clone()),
                    "runtime_transition",
                    "rejected:runtime_transition_denied",
                    format!("{from} -> {next} (stop_boundary:{})", kind.as_str()),
                    now,
                );
                self.persist_candidate(&mut guard, candidate)?;
                return Err(RunnerError::IllegalTransition { from, to: next });
            }
            if let Some(attempt) = candidate.attempt.as_mut() {
                attempt.state = next;
                attempt.updated_at_unix_ms = now;
            }
            transition = Some((from, next));
            push_audit(
                &mut candidate,
                Some(attempt_id.clone()),
                "runtime_transition",
                "applied",
                format!("{from} -> {next} (stop_boundary:{})", kind.as_str()),
                now,
            );
            push_event_record(
                &mut candidate,
                Some(attempt_id.clone()),
                "runtime_state_changed",
                serde_json::json!({
                    "from": from,
                    "to": next,
                    "reason": format!("stop_boundary:{}", kind.as_str()),
                }),
                now,
            );
        }
        if matches!(kind, StopBoundaryKind::Fault) || next == RuntimeState::Blocked {
            if let Some(attempt) = candidate.attempt.as_mut() {
                attempt.last_error = Some(reason.to_string());
                attempt.updated_at_unix_ms = now;
            }
        }
        let mut unknown_effects = Vec::new();
        let mut rejected_dispatch_pending = Vec::new();
        for index in 0..candidate.effects.len() {
            if &candidate.effects[index].attempt_id != attempt_id {
                continue;
            }
            let state = candidate.effects[index].state;
            let operation_id = candidate.effects[index].operation_id.clone();
            match state {
                EffectState::Applying => {
                    let class = candidate.effects[index].class;
                    candidate.effects[index].state = EffectState::UnknownRequiresReview;
                    candidate.effects[index].effect_status = "unknown_requires_review".to_string();
                    candidate.effects[index].review_decision =
                        Some("pending_operator_review".to_string());
                    candidate.effects[index].zero_increment_claim = false;
                    candidate.effects[index].error_code =
                        Some("unknown_effect_requires_review".to_string());
                    candidate.effects[index].error_message = Some(reason.to_string());
                    candidate.effects[index].updated_at_unix_ms = now;
                    push_audit(
                        &mut candidate,
                        Some(attempt_id.clone()),
                        "effect_review",
                        "rejected:unknown_requires_review",
                        format!(
                            "{operation_id} {} stopped at {} boundary: {reason}",
                            side_effect_class_str(class),
                            kind.as_str()
                        ),
                        now,
                    );
                    unknown_effects.push(candidate.effects[index].clone());
                }
                EffectState::DispatchPending => {
                    let class = candidate.effects[index].class;
                    candidate.effects[index].state = EffectState::Rejected;
                    candidate.effects[index].effect_status = "rejected_stop_boundary".to_string();
                    candidate.effects[index].error_code = Some("attempt_stop_boundary".to_string());
                    candidate.effects[index].error_message = Some(format!(
                        "rejected at {} boundary before apply: {reason}",
                        kind.as_str()
                    ));
                    candidate.effects[index].updated_at_unix_ms = now;
                    push_audit(
                        &mut candidate,
                        Some(attempt_id.clone()),
                        "effect",
                        "rejected:attempt_stop_boundary",
                        format!(
                            "{operation_id} {} {}: {reason}",
                            side_effect_class_str(class),
                            kind.as_str()
                        ),
                        now,
                    );
                    rejected_dispatch_pending.push(operation_id);
                }
                _ => {}
            }
        }
        push_audit(
            &mut candidate,
            Some(attempt_id.clone()),
            "stop_boundary",
            "applied",
            format!("{}: {reason}", kind.as_str()),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        let state = guard.state.clone();
        let attempt = state
            .attempt
            .clone()
            .ok_or_else(|| RunnerError::NoActiveAttempt)?;
        let reviews = state
            .effects
            .iter()
            .filter(|record| record.pending_review())
            .map(effect_to_review)
            .collect();
        Ok(StopBoundaryOutcome {
            attempt,
            transition,
            unknown_effects,
            rejected_dispatch_pending,
            reviews,
        })
    }

    pub fn record_event(
        &self,
        attempt_id: Option<AttemptId>,
        event_type: &str,
        payload: Value,
    ) -> Result<LocalEvent, RunnerError> {
        validate_event_payload(&payload).map_err(RunnerError::Protocol)?;
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let event = push_event_record(&mut candidate, attempt_id, event_type, payload, now);
        self.persist_candidate(&mut guard, candidate)?;
        Ok(event)
    }

    pub fn prepare_effect(
        &self,
        attempt: &AttemptContext,
        class: SideEffectClass,
        description: String,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let sequence = candidate.next_effect_sequence + 1;
        candidate.next_effect_sequence = sequence;
        let operation_id = OperationId::new(format!("op-{}-{}", attempt.execution_epoch, sequence))
            .map_err(|e| RunnerError::Protocol(e.to_string()))?;
        let rejection = if candidate.frozen {
            Some((
                "runner_locally_frozen",
                format!(
                    "runner frozen ({}) before dispatch; no side effect was started",
                    candidate.freeze_reason.clone().unwrap_or_default()
                ),
                "rejected_local_freeze",
                "rejected:runner_locally_frozen",
            ))
        } else if let Some(active) = candidate.attempt.as_ref() {
            if active.attempt_id != attempt.attempt_id || active.state != RuntimeState::Running {
                Some((
                    "attempt_not_running",
                    format!(
                        "attempt {} is {} (not running); new side-effect dispatch rejected",
                        active.attempt_id, active.state
                    ),
                    "rejected_attempt_not_running",
                    "rejected:attempt_not_running",
                ))
            } else if candidate
                .effects
                .iter()
                .any(|record| record.state == EffectState::UnknownRequiresReview)
            {
                Some((
                    "unknown_effect_requires_review",
                    "an earlier side effect is unknown and requires operator review; new side-effect dispatch rejected"
                        .to_string(),
                    "rejected_unknown_requires_review",
                    "rejected:unknown_effect_requires_review",
                ))
            } else {
                None
            }
        } else {
            Some((
                "no_active_attempt",
                "runner has no active attempt; new side-effect dispatch rejected".to_string(),
                "rejected_no_active_attempt",
                "rejected:no_active_attempt",
            ))
        };
        let mut record = EffectRecord {
            operation_id: operation_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            execution_epoch: attempt.execution_epoch,
            class,
            description: description.clone(),
            state: if rejection.is_some() {
                EffectState::Rejected
            } else {
                EffectState::DispatchPending
            },
            accepted_at_unix_ms: None,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            outcome: Value::Null,
            error_code: rejection
                .as_ref()
                .map(|(code, _, _, _)| (*code).to_string()),
            error_message: rejection.as_ref().map(|(_, message, _, _)| message.clone()),
            zero_increment_claim: false,
            effect_status: rejection
                .as_ref()
                .map(|(_, _, status, _)| (*status).to_string())
                .unwrap_or_else(|| "dispatch_pending".to_string()),
            review_decision: None,
            stop_evidence: None,
            root_pid: None,
            pgid: None,
            terminal_id: None,
        };
        if let Some((code, message, _, audit_outcome)) = rejection {
            candidate.effects.push(record.clone());
            push_audit(
                &mut candidate,
                Some(attempt.attempt_id.clone()),
                "effect",
                audit_outcome,
                format!(
                    "{} {} {}",
                    operation_id,
                    side_effect_class_str(class),
                    description
                ),
                now,
            );
            self.persist_candidate(&mut guard, candidate)?;
            return Err(RunnerError::EffectRejected {
                code: code.to_string(),
                operation_id: operation_id.to_string(),
                message,
            });
        }
        record.state = EffectState::DispatchPending;
        candidate.effects.push(record.clone());
        push_audit(
            &mut candidate,
            Some(attempt.attempt_id.clone()),
            "effect_prepare",
            "applied",
            format!(
                "{} {} {}",
                operation_id,
                side_effect_class_str(class),
                description
            ),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(record)
    }

    fn locate_effect<'a>(
        state: &'a mut RunnerState,
        operation_id: &OperationId,
    ) -> Result<&'a mut EffectRecord, RunnerError> {
        state
            .effects
            .iter_mut()
            .find(|record| &record.operation_id == operation_id)
            .ok_or_else(|| {
                RunnerError::Protocol(format!("effect {operation_id} not found in runner store"))
            })
    }

    pub fn set_effect_accepted(
        &self,
        operation_id: &OperationId,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        if let Some(attempt) = candidate.attempt.as_ref() {
            if attempt.state != RuntimeState::Running {
                return Err(RunnerError::Protocol(format!(
                    "effect {operation_id} cannot enter applying: attempt is {} (stop boundary)",
                    attempt.state
                )));
            }
        }
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if record.state != EffectState::DispatchPending {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} not dispatch_pending (is {})",
                record.state.as_str()
            )));
        }
        record.state = EffectState::Applying;
        record.accepted_at_unix_ms = Some(now);
        record.updated_at_unix_ms = now;
        record.effect_status = "accepted_in_flight".to_string();
        let updated = record.clone();
        let class = updated.class;
        push_audit(
            &mut candidate,
            Some(updated.attempt_id.clone()),
            "effect_dispatch",
            "applied",
            format!(
                "{} {} accepted_in_flight",
                operation_id,
                side_effect_class_str(class)
            ),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn set_effect_process(
        &self,
        operation_id: &OperationId,
        root_pid: u32,
        pgid: i32,
        terminal_id: Option<String>,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if record.state != EffectState::Applying {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} not applying (is {})",
                record.state.as_str()
            )));
        }
        record.root_pid = Some(root_pid);
        record.pgid = Some(pgid);
        if terminal_id.is_some() {
            record.terminal_id = terminal_id;
        }
        record.updated_at_unix_ms = now;
        let updated = record.clone();
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn complete_effect(
        &self,
        operation_id: &OperationId,
        outcome: Value,
        stop_evidence: Option<Value>,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if record.state != EffectState::Applying {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} not applying (is {})",
                record.state.as_str()
            )));
        }
        record.state = EffectState::Completed;
        record.outcome = outcome;
        record.stop_evidence = stop_evidence;
        record.effect_status = "completed".to_string();
        record.updated_at_unix_ms = now;
        let attempt_id = record.attempt_id.clone();
        let class = record.class;
        let updated = record.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id),
            "effect",
            "applied",
            format!("{operation_id} {} completed", side_effect_class_str(class)),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn reject_effect(
        &self,
        operation_id: &OperationId,
        code: &str,
        message: &str,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if matches!(
            record.state,
            EffectState::Completed | EffectState::UnknownRequiresReview
        ) {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} already terminal ({})",
                record.state.as_str()
            )));
        }
        record.state = EffectState::Rejected;
        record.error_code = Some(code.to_string());
        record.error_message = Some(message.to_string());
        record.effect_status = "rejected".to_string();
        record.updated_at_unix_ms = now;
        let attempt_id = record.attempt_id.clone();
        let class = record.class;
        let updated = record.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id),
            "effect",
            &format!("rejected:{code}"),
            format!("{operation_id} {}: {message}", side_effect_class_str(class)),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn mark_effect_unknown(
        &self,
        operation_id: &OperationId,
        reason: &str,
        stop_evidence: Option<Value>,
    ) -> Result<EffectRecord, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let record = Self::locate_effect(&mut candidate, operation_id)?;
        if record.state != EffectState::Applying {
            return Err(RunnerError::Protocol(format!(
                "effect {operation_id} not applying (is {})",
                record.state.as_str()
            )));
        }
        record.state = EffectState::UnknownRequiresReview;
        record.effect_status = "unknown_requires_review".to_string();
        record.review_decision = Some("pending_operator_review".to_string());
        record.zero_increment_claim = false;
        record.error_code = Some("unknown_effect_requires_review".to_string());
        record.error_message = Some(reason.to_string());
        if stop_evidence.is_some() {
            record.stop_evidence = stop_evidence;
        }
        record.updated_at_unix_ms = now;
        let attempt_id = record.attempt_id.clone();
        let class = record.class;
        let updated = record.clone();
        push_audit(
            &mut candidate,
            Some(attempt_id),
            "effect_review",
            "rejected:unknown_requires_review",
            format!("{operation_id} {}: {reason}", side_effect_class_str(class)),
            now,
        );
        self.persist_candidate(&mut guard, candidate)?;
        Ok(updated)
    }

    pub fn effects_with_state(&self, state: EffectState) -> Vec<EffectRecord> {
        self.effects()
            .into_iter()
            .filter(|record| record.state == state)
            .collect()
    }

    pub fn pending_reviews(&self) -> Vec<EffectReview> {
        self.effects()
            .into_iter()
            .filter(|record| record.pending_review())
            .map(|record| effect_to_review(&record))
            .collect()
    }

    pub fn recover_in_flight(
        &self,
        evidence: &BTreeMap<String, Value>,
    ) -> Result<RecoveryResult, RunnerError> {
        let now = self.now();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let mut changed = false;
        let mut newly_flagged_ids: BTreeSet<String> = BTreeSet::new();
        let mut unapplied = Vec::new();
        for index in 0..candidate.effects.len() {
            let state = candidate.effects[index].state;
            match state {
                EffectState::Applying => {
                    let operation_id = candidate.effects[index].operation_id.clone();
                    candidate.effects[index].state = EffectState::UnknownRequiresReview;
                    candidate.effects[index].effect_status = "unknown_requires_review".to_string();
                    candidate.effects[index].review_decision =
                        Some("pending_operator_review".to_string());
                    candidate.effects[index].zero_increment_claim = false;
                    candidate.effects[index].error_code =
                        Some("unknown_effect_requires_review".to_string());
                    candidate.effects[index].error_message = Some(
                        "runner restarted while effect was applying; side effect may have landed; no replay performed"
                            .to_string(),
                    );
                    if let Some(value) = evidence.get(operation_id.as_str()) {
                        candidate.effects[index].stop_evidence = Some(value.clone());
                    }
                    candidate.effects[index].updated_at_unix_ms = now;
                    let attempt_id = candidate.effects[index].attempt_id.clone();
                    let class = candidate.effects[index].class;
                    push_audit(
                        &mut candidate,
                        Some(attempt_id),
                        "effect_review",
                        "rejected:unknown_requires_review",
                        format!(
                            "{operation_id} {} recovered in applying state after restart",
                            side_effect_class_str(class)
                        ),
                        now,
                    );
                    newly_flagged_ids.insert(operation_id.to_string());
                    changed = true;
                }
                EffectState::DispatchPending => {
                    let operation_id = candidate.effects[index].operation_id.clone();
                    candidate.effects[index].state = EffectState::UnappliedAfterRestart;
                    candidate.effects[index].effect_status =
                        "not_applied_no_side_effect".to_string();
                    candidate.effects[index].error_code =
                        Some("runner_restarted_before_apply".to_string());
                    candidate.effects[index].error_message = Some(
                        "runner restarted before effect was applied; not replayed because controller acceptance may or may not have been observed"
                            .to_string(),
                    );
                    candidate.effects[index].updated_at_unix_ms = now;
                    let attempt_id = candidate.effects[index].attempt_id.clone();
                    push_audit(
                        &mut candidate,
                        Some(attempt_id),
                        "effect_recovery",
                        "rejected:not_applied_after_restart",
                        format!("{operation_id} dispatch pending at restart"),
                        now,
                    );
                    candidate.effects[index].stop_evidence = None;
                    unapplied.push(candidate.effects[index].clone());
                    changed = true;
                }
                _ => {}
            }
        }
        let has_unknown = candidate
            .effects
            .iter()
            .any(|record| record.state == EffectState::UnknownRequiresReview);
        let mut attempts_blocked = Vec::new();
        if let Some(attempt) = candidate.attempt.clone() {
            if has_unknown
                && matches!(
                    attempt.state,
                    RuntimeState::Running | RuntimeState::WaitingApproval
                )
            {
                if let Ok(()) = check_transition(attempt.state, RuntimeState::Blocked) {
                    let from = attempt.state;
                    if let Some(record) = candidate.attempt.as_mut() {
                        record.state = RuntimeState::Blocked;
                        record.updated_at_unix_ms = now;
                    }
                    push_audit(
                        &mut candidate,
                        Some(attempt.attempt_id.clone()),
                        "runtime_transition",
                        "applied",
                        format!("{from} -> blocked (unknown effect requires review)"),
                        now,
                    );
                    push_event_record(
                        &mut candidate,
                        Some(attempt.attempt_id.clone()),
                        "runtime_state_changed",
                        serde_json::json!({
                            "from": from,
                            "to": RuntimeState::Blocked,
                            "reason": "unknown_effect_review",
                        }),
                        now,
                    );
                    attempts_blocked.push(attempt.attempt_id.clone());
                    changed = true;
                }
            }
        }
        if changed {
            self.persist_candidate(&mut guard, candidate)?;
        }
        let state = guard.state.clone();
        let newly_flagged = state
            .effects
            .iter()
            .filter(|record| newly_flagged_ids.contains(record.operation_id.as_str()))
            .map(effect_to_review)
            .collect();
        let reviews = state
            .effects
            .iter()
            .filter(|record| record.pending_review())
            .map(effect_to_review)
            .collect();
        drop(guard);
        Ok(RecoveryResult {
            report: RecoveryReport {
                newly_flagged,
                reviews,
                unapplied,
                attempts_blocked,
                replayed: false,
            },
            attempt: state.attempt.clone(),
            frozen: state.frozen,
        })
    }

    pub fn approvals(&self) -> Vec<ApprovalTrackingRecord> {
        self.inner.lock().expect("store mutex").state.approvals.clone()
    }

    pub fn approval(&self, approval_id: &ApprovalId) -> Option<ApprovalTrackingRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .approvals
            .iter()
            .find(|record| &record.approval_id == approval_id)
            .cloned()
    }

    pub fn has_unresolved_pending_approval(
        &self,
        attempt_id: &AttemptId,
        execution_epoch: u64,
    ) -> bool {
        let now = (self.clock)();
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .approvals
            .iter()
            .any(|record| {
                &record.attempt_id == attempt_id
                    && record.execution_epoch == execution_epoch
                    && record.state == "pending"
                    && now <= record.expires_at_unix_ms
            })
    }

    pub fn upsert_approval(&self, record: ApprovalTrackingRecord) -> Result<(), RunnerError> {
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        if let Some(existing) = candidate
            .approvals
            .iter_mut()
            .find(|item| item.approval_id == record.approval_id)
        {
            *existing = record;
        } else {
            candidate.approvals.push(record);
        }
        self.persist_candidate(&mut guard, candidate)
    }

    /// Reserve the next approval sequence number (persist-first). The counter
    /// is part of the persisted state, so ids derived from it stay unique
    /// across Runner restarts; a failed persist leaves the counter unchanged
    /// and latches the store blocked.
    pub fn next_approval_sequence(&self) -> Result<u64, RunnerError> {
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        candidate.next_approval_sequence = candidate.next_approval_sequence.saturating_add(1);
        let next = candidate.next_approval_sequence;
        self.persist_candidate(&mut guard, candidate)?;
        Ok(next)
    }

    /// Close every still-`pending` approval of `attempt_id` / `execution_epoch`
    /// whose TTL has passed. Such an approval can no longer be consumed (a late
    /// answer is rejected as `expired`), so keeping it `pending` would only
    /// keep the attempt frozen in `WaitingApproval`. Persist-first in a single
    /// write; returns the ids that were closed.
    pub fn expire_pending_approvals(
        &self,
        attempt_id: &AttemptId,
        execution_epoch: u64,
    ) -> Result<Vec<ApprovalId>, RunnerError> {
        let now = (self.clock)();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let mut closed = Vec::new();
        for index in 0..candidate.approvals.len() {
            let record = &candidate.approvals[index];
            if record.state != "pending"
                || &record.attempt_id != attempt_id
                || record.execution_epoch != execution_epoch
                || now <= record.expires_at_unix_ms
            {
                continue;
            }
            let approval_id = record.approval_id.clone();
            let expires_at = record.expires_at_unix_ms;
            let record = &mut candidate.approvals[index];
            record.state = "expired".to_string();
            record.decision_kind = Some("expired".to_string());
            record.last_error = Some("expired".to_string());
            record.updated_at_unix_ms = now;
            push_audit(
                &mut candidate,
                Some(attempt_id.clone()),
                "approval_reconcile",
                "closed:expired",
                format!(
                    "{approval_id} closed in-process: approval ttl expired before answer consumption (now={now} > exp={expires_at})"
                ),
                now,
            );
            closed.push(approval_id);
        }
        if !closed.is_empty() {
            self.persist_candidate(&mut guard, candidate)?;
        }
        Ok(closed)
    }

    pub fn leases(&self) -> Vec<LeaseTrackingRecord> {
        self.inner.lock().expect("store mutex").state.leases.clone()
    }

    pub fn lease(&self, lease_id: &str) -> Option<LeaseTrackingRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .leases
            .iter()
            .find(|record| record.lease_id == lease_id)
            .cloned()
    }

    pub fn active_lease_for_attempt(&self, attempt_id: &AttemptId) -> Option<LeaseTrackingRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .leases
            .iter()
            .find(|record| &record.attempt_id == attempt_id && record.state == "active")
            .cloned()
    }

    pub fn active_leases_for_attempt(&self, attempt_id: &AttemptId) -> Vec<LeaseTrackingRecord> {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .leases
            .iter()
            .filter(|record| &record.attempt_id == attempt_id && record.state == "active")
            .cloned()
            .collect()
    }

    pub fn upsert_lease(&self, record: LeaseTrackingRecord) -> Result<(), RunnerError> {
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        if let Some(existing) = candidate
            .leases
            .iter_mut()
            .find(|item| item.lease_id == record.lease_id)
        {
            *existing = record;
        } else {
            candidate.leases.push(record);
        }
        self.persist_candidate(&mut guard, candidate)
    }

    pub fn barriers(&self) -> Vec<BarrierTrackingRecord> {
        self.inner.lock().expect("store mutex").state.barriers.clone()
    }

    pub fn has_draining_barriers(&self, attempt_id: &AttemptId) -> bool {
        self.inner
            .lock()
            .expect("store mutex")
            .state
            .barriers
            .iter()
            .any(|barrier| &barrier.attempt_id == attempt_id && barrier.state == "draining")
    }

    pub fn upsert_barrier(&self, barrier: BarrierTrackingRecord) -> Result<(), RunnerError> {
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        if let Some(existing) = candidate
            .barriers
            .iter_mut()
            .find(|item| item.barrier_id == barrier.barrier_id)
        {
            *existing = barrier;
        } else {
            candidate.barriers.push(barrier);
        }
        self.persist_candidate(&mut guard, candidate)
    }

    pub fn replace_barriers_for_attempt(
        &self,
        attempt_id: &AttemptId,
        barriers: Vec<BarrierTrackingRecord>,
    ) -> Result<(), RunnerError> {
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        candidate
            .barriers
            .retain(|item| &item.attempt_id != attempt_id);
        candidate.barriers.extend(barriers);
        self.persist_candidate(&mut guard, candidate)
    }

    /// Reconcile persisted approvals, execution leases, and G3 revocation
    /// barriers after a Runner restart. Persist-first: rejects stale/expired
    /// records, keeps valid pending approvals waiting, never fabricates
    /// approvals/leases, and restores draining barriers to either keep waiting,
    /// drain when all leases are settled, or escalate to unknown-effect review
    /// past the barrier deadline.
    pub fn reconcile_approvals_and_barriers_on_restart(
        &self,
    ) -> Result<ApprovalRecoveryReport, RunnerError> {
        let now = (self.clock)();
        let mut guard = self.inner.lock().expect("store mutex");
        let mut candidate = guard.state.clone();
        let mut report = ApprovalRecoveryReport::default();
        let mut changed = false;

        let current_attempt = candidate
            .attempt
            .as_ref()
            .map(|attempt| (attempt.attempt_id.clone(), attempt.execution_epoch, attempt.state));

        // 1. Reconcile pending approvals.
        for index in 0..candidate.approvals.len() {
            if candidate.approvals[index].state != "pending" {
                continue;
            }
            let approval_id = candidate.approvals[index].approval_id.clone();
            let attempt_id = candidate.approvals[index].attempt_id.clone();
            let epoch = candidate.approvals[index].execution_epoch;
            let expires_at = candidate.approvals[index].expires_at_unix_ms;
            let matches_current = current_attempt
                .as_ref()
                .is_some_and(|(cur_attempt, cur_epoch, _)| {
                    cur_attempt == &attempt_id && *cur_epoch == epoch
                });
            if !matches_current {
                candidate.approvals[index].state = "invalid".to_string();
                candidate.approvals[index].decision_kind = Some("rejected".to_string());
                candidate.approvals[index].last_error =
                    Some("stale_attempt_or_epoch".to_string());
                candidate.approvals[index].updated_at_unix_ms = now;
                push_audit(
                    &mut candidate,
                    Some(attempt_id.clone()),
                    "approval_reconcile",
                    "closed:invalid",
                    format!("{approval_id} closed on restart: stale_attempt_or_epoch"),
                    now,
                );
                report.closed_approvals.push((
                    approval_id,
                    "invalid".to_string(),
                    "stale_attempt_or_epoch".to_string(),
                ));
                changed = true;
            } else if now > expires_at {
                candidate.approvals[index].state = "expired".to_string();
                candidate.approvals[index].decision_kind = Some("expired".to_string());
                candidate.approvals[index].last_error = Some("expired".to_string());
                candidate.approvals[index].updated_at_unix_ms = now;
                push_audit(
                    &mut candidate,
                    Some(attempt_id.clone()),
                    "approval_reconcile",
                    "closed:expired",
                    format!("{approval_id} closed on restart: expired"),
                    now,
                );
                report.closed_approvals.push((
                    approval_id,
                    "expired".to_string(),
                    "expired".to_string(),
                ));
                changed = true;
            } else {
                report.kept_pending_approvals.push(approval_id);
            }
        }

        // 2. Reconcile issued leases (active leases are collected after step 3
        //    so leases escalated/expired by a timed-out barrier are not also
        //    sent to Controller settle(unknown)).
        for index in 0..candidate.leases.len() {
            let lease_state = candidate.leases[index].state.clone();
            let lease_id = candidate.leases[index].lease_id.clone();
            let attempt_id = candidate.leases[index].attempt_id.clone();
            let epoch = candidate.leases[index].execution_epoch;
            let expires_at = candidate.leases[index].expires_at_unix_ms;
            if lease_state == "issued" {
                let matches_current = current_attempt
                    .as_ref()
                    .is_some_and(|(cur_attempt, cur_epoch, _)| {
                        cur_attempt == &attempt_id && *cur_epoch == epoch
                    });
                let reason = if !matches_current {
                    Some(("invalid", "stale_attempt_or_epoch"))
                } else if now > expires_at {
                    Some(("expired", "lease_expired"))
                } else {
                    None
                };
                if let Some((new_state, reason)) = reason {
                    candidate.leases[index].state = new_state.to_string();
                    push_audit(
                        &mut candidate,
                        Some(attempt_id),
                        "lease_reconcile",
                        &format!("closed:{new_state}"),
                        format!("{lease_id} issued lease closed on restart: {reason}"),
                        now,
                    );
                    report
                        .closed_issued_leases
                        .push((lease_id, reason.to_string()));
                    changed = true;
                }
            }
        }

        // 3. Reconcile G3 revocation barriers (never escalate already-settled leases).
        let mut escalated_any = false;
        let settled_lease_ids: BTreeSet<String> = candidate
            .leases
            .iter()
            .filter(|lease| lease.state == "settled")
            .map(|lease| lease.lease_id.clone())
            .collect();
        for index in 0..candidate.barriers.len() {
            if candidate.barriers[index].state != "draining" {
                continue;
            }
            let barrier_id = candidate.barriers[index].barrier_id.clone();
            let attempt_id = candidate.barriers[index].attempt_id.clone();
            let deadline = candidate.barriers[index].deadline_unix_ms;
            let remaining: Vec<String> = candidate.barriers[index]
                .pending_lease_ids
                .iter()
                .filter(|id| !settled_lease_ids.contains(*id))
                .cloned()
                .collect();
            if remaining.is_empty() {
                candidate.barriers[index].pending_lease_ids.clear();
                candidate.barriers[index].state = "drained".to_string();
                push_audit(
                    &mut candidate,
                    Some(attempt_id.clone()),
                    "barrier_reconcile",
                    "applied:drained",
                    format!("{barrier_id} drained on restart (all leases settled)"),
                    now,
                );
                push_event_record(
                    &mut candidate,
                    Some(attempt_id),
                    "barrier_drained",
                    serde_json::json!({"barrier_id": barrier_id}),
                    now,
                );
                report.drained_barriers.push(barrier_id);
                changed = true;
            } else if now >= deadline {
                let mut review_ids = candidate.barriers[index].unknown_effect_review_ids.clone();
                let mut escalated_leases: Vec<(String, String)> = Vec::new();
                for lease_id in &remaining {
                    let review_id = format!("rev-{barrier_id}-{lease_id}");
                    if !review_ids.contains(&review_id) {
                        review_ids.push(review_id.clone());
                    }
                    if let Some(lease) = candidate
                        .leases
                        .iter_mut()
                        .find(|item| &item.lease_id == lease_id && item.state != "settled")
                    {
                        lease.state = "expired".to_string();
                        lease.unknown_effect_review_id = Some(review_id.clone());
                        escalated_leases.push((lease_id.clone(), review_id));
                    }
                }
                for (lease_id, review_id) in escalated_leases {
                    push_audit(
                        &mut candidate,
                        Some(attempt_id.clone()),
                        "lease_reconcile",
                        "escalated:expired",
                        format!(
                            "{lease_id} escalated on barrier {barrier_id} timeout; review={review_id}"
                        ),
                        now,
                    );
                    push_event_record(
                        &mut candidate,
                        Some(attempt_id.clone()),
                        "lease_unknown_effect_escalated",
                        serde_json::json!({
                            "barrier_id": barrier_id,
                            "lease_id": lease_id,
                            "unknown_effect_review_id": review_id,
                        }),
                        now,
                    );
                }
                candidate.barriers[index].pending_lease_ids = remaining;
                candidate.barriers[index].state = "unknown_effect_escalated".to_string();
                candidate.barriers[index].unknown_effect_review_ids = review_ids.clone();
                push_audit(
                    &mut candidate,
                    Some(attempt_id.clone()),
                    "barrier_reconcile",
                    "escalated:unknown_effect_escalated",
                    format!(
                        "{barrier_id} timed out on restart; reviews={}",
                        review_ids.join(",")
                    ),
                    now,
                );
                push_event_record(
                    &mut candidate,
                    Some(attempt_id),
                    "barrier_unknown_effect_escalated",
                    serde_json::json!({
                        "barrier_id": barrier_id,
                        "unknown_effect_review_ids": review_ids,
                    }),
                    now,
                );
                report.escalated_barriers.push((barrier_id, review_ids));
                escalated_any = true;
                changed = true;
            } else {
                if candidate.barriers[index].pending_lease_ids != remaining {
                    candidate.barriers[index].pending_lease_ids = remaining;
                    changed = true;
                }
                report.draining_barriers.push(barrier_id);
            }
        }

        // Collect remaining `active` leases (excluding any already expired/escalated above).
        for lease in &candidate.leases {
            if lease.state == "active" {
                report.active_leases_needing_settle.push(lease.lease_id.clone());
            }
        }

        if escalated_any {
            if let Some(attempt) = candidate.attempt.clone() {
                if matches!(
                    attempt.state,
                    RuntimeState::Running | RuntimeState::WaitingApproval
                ) {
                    if let Ok(()) = check_transition(attempt.state, RuntimeState::Blocked) {
                        let from = attempt.state;
                        if let Some(record) = candidate.attempt.as_mut() {
                            record.state = RuntimeState::Blocked;
                            record.updated_at_unix_ms = now;
                        }
                        push_audit(
                            &mut candidate,
                            Some(attempt.attempt_id.clone()),
                            "runtime_transition",
                            "applied",
                            format!("{from} -> blocked (barrier timeout escalated)"),
                            now,
                        );
                        push_event_record(
                            &mut candidate,
                            Some(attempt.attempt_id.clone()),
                            "runtime_state_changed",
                            serde_json::json!({
                                "from": from,
                                "to": RuntimeState::Blocked,
                                "reason": "barrier_unknown_effect_escalated",
                            }),
                            now,
                        );
                        report.blocked_attempt = Some(attempt.attempt_id);
                        changed = true;
                    }
                }
            }
        }

        if changed {
            self.persist_candidate(&mut guard, candidate)?;
        }
        Ok(report)
    }
}

fn acquire_owner_lock(dir: &Path) -> Result<File, RunnerError> {
    let lock_path = dir.join(LOCK_FILE);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&lock_path)
        .map_err(|e| RunnerError::Io(format!("cannot open lock {}: {e}", lock_path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // A forked but not yet execed child (e.g. an agent spawn on another
        // thread) inherits the locked open file description until exec despite
        // FD_CLOEXEC. Wait out that brief window; a real live owner keeps the
        // lock past the deadline.
        let deadline = Instant::now() + Duration::from_millis(50);
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(RunnerError::Io(format!("owner lock failed: {err}")));
            }
            if Instant::now() >= deadline {
                return Err(RunnerError::OwnerConflict {
                    dir: dir.display().to_string(),
                });
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }
    Ok(file)
}
