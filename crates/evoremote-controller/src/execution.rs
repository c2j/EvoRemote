//! Net-new execution-right transaction core for the networked controller.
//!
//! This is deliberately not the legacy [`crate::Controller`] state machine:
//! the legacy crate remains the local handoff skeleton, while this module owns
//! the authoritative execution-right transaction store exposed by the daemon.
//!
//! Invariants:
//! - Every mutation is computed on a cloned candidate, persisted atomically
//!   (private temp file, fsync, rename) and only then applied in memory.
//!   Persistence failure leaves memory and disk unchanged and latches an
//!   explicit service-blocked state.
//! - `owner`, `execution epoch`, target attempt, platform instance binding and
//!   the one-time start intent are written in one authoritative record. A
//!   commit is one durable transition; a failed persist cannot leave partial
//!   execution rights behind.
//! - External command surface has named operations only. There is no generic
//!   phase-transition operation; phase advances are internal effects of
//!   named, evidence-checked operations.
//! - Release and commit evidence are verified before rights change. Credentials
//!   are bound to migration/task/epoch/manifest/image/policy and are single-use
//!   with expiry; rejected evidence and rejected callers are audited.
//! - Old epochs are persistently fenced. A fence is written on source release
//!   and retained across commit/restart. Old epoch credentials, start messages
//!   and write requests are rejected and audited. A commit reply loss never
//!   unfreezes the source. SourceReleased has no abort edge in the transition
//!   table (`released_source_is_never_aborted_on_any_path`), so no recovery
//!   credential is issued and source unfreeze remains denied.
//! - Runner control identities are bound to the controller incarnation.
//!   Restart rotates the incarnation and revokes old runner credentials.

use crate::approval;
use crate::package::{self, PackageRejection};
use crate::production::{self, ProductionPolicy, TenantCounters};
use crate::registry;
use evoremote_protocol::e2::*;
use evoremote_protocol::{
    ApprovalId, ApprovalOption, ApprovalScope, AttemptId, CaptureId, CredentialId, EventId,
    ExecutionId, ExecutionOwner, IdempotencyKey, IntentId, MigrationId, MigrationPhase,
    OperationId, OwnerKind, PlatformInstanceId, RunnerId, TaskId, TenantId, ToolClass, UploadId,
    UserId, valid_sha256,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const AUTHORITY_SCHEMA_VERSION: u32 = 1;
pub const UPLOAD_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_PACKAGE_SIZE: u64 = 16 * 1024 * 1024;
pub const MAX_CHUNKS: usize = 256;
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;
/// Fail-closed bound on unresolved persistent pending ApprovalRecords per
/// attempt (`state == "pending"` or legacy `state == None` unanswered). Every
/// unresolved record occupies a slot regardless of expiry; expired records
/// are only released after they are actually closed by sweep or restart
/// reconciliation, so a runaway Runner cannot grow the persistent queue
/// unbounded by injecting already-expired requests.
pub const MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT: usize = 16;
pub const DEFAULT_IDEMPOTENCY_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProtocolError {
    pub code: String,
    pub message: String,
    pub status: u16,
    pub authoritative_state_required: bool,
    pub details: Value,
}

impl ProtocolError {
    pub fn new(
        code: impl Into<String>,
        status: u16,
        message: impl Into<String>,
        authoritative_state_required: bool,
        details: Value,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status,
            authoritative_state_required,
            details,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new("bad_request", 400, message, false, json!({}))
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new("unauthenticated", 401, message, false, json!({}))
    }

    pub fn runner_credential_rejected() -> Self {
        Self::new(
            "runner_credential_rejected",
            401,
            "runner credential is unknown, revoked, or tied to an old controller incarnation",
            false,
            json!({}),
        )
    }

    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(code, 404, message, false, json!({}))
    }

    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self::new(code, 409, message, true, json!({}))
    }

    pub fn conflict_details(code: &str, message: impl Into<String>, details: Value) -> Self {
        Self::new(code, 409, message, true, details)
    }

    pub fn frozen(code: &str, message: impl Into<String>, details: Value) -> Self {
        Self::new(code, 423, message, true, details)
    }

    pub fn package_rejected(rejection: &PackageRejection) -> Self {
        Self::new(
            "package_rejected",
            422,
            rejection.message.clone(),
            false,
            json!({
                "kind": rejection.kind.as_str(),
                "category": rejection.category,
                "message": rejection.message,
                "detail": rejection.detail,
            }),
        )
    }

    pub fn persistence_failed(cause: impl Into<String>) -> Self {
        Self::new(
            "persistence_failed",
            503,
            format!("authoritative persistence failed: {}", cause.into()),
            true,
            json!({"blocked": true}),
        )
    }

    pub fn service_blocked() -> Self {
        Self::new(
            "service_blocked",
            503,
            "controller is explicitly blocked after a persistence failure; reopen required",
            true,
            json!({"blocked": true}),
        )
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Forward,
    Reverse,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StartIntentState {
    Issued,
    ClaimedUnknown,
    Confirmed,
    Canceled,
}

impl StartIntentState {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::ClaimedUnknown => "claimed_unknown",
            Self::Confirmed => "confirmed",
            Self::Canceled => "canceled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceReleaseRecord {
    source_runner_id: RunnerId,
    source_epoch: u64,
    manifest_digest: String,
    stop_proof_digest: String,
    released_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitRecord {
    old_owner: ExecutionOwner,
    new_owner: ExecutionOwner,
    old_epoch: u64,
    new_epoch: u64,
    committed_at_unix_ms: u64,
    credential_id: CredentialId,
    start_intent_id: IntentId,
    manifest_digest: String,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    grant_version: Option<u64>,
    #[serde(default)]
    policy_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartIntent {
    intent_id: IntentId,
    migration_id: MigrationId,
    task_id: TaskId,
    execution_id: ExecutionId,
    runner_id: RunnerId,
    attempt_id: AttemptId,
    platform_instance_id: PlatformInstanceId,
    execution_epoch: u64,
    manifest_digest: String,
    issued_at_unix_ms: u64,
    state: StartIntentState,
    claimed_at_unix_ms: Option<u64>,
    confirmed_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityMigration {
    tenant_id: TenantId,
    task_id: TaskId,
    execution_id: ExecutionId,
    migration_id: MigrationId,
    direction: Direction,
    phase: MigrationPhase,
    review_origin: Option<MigrationPhase>,
    state_version: u64,
    source_owner: ExecutionOwner,
    owner: ExecutionOwner,
    target_kind: OwnerKind,
    target_runner_id: RunnerId,
    target_attempt_id: AttemptId,
    platform_instance_id: PlatformInstanceId,
    image_digest: String,
    policy_version: u64,
    manifest_digest: Option<String>,
    package_verified: bool,
    upload_id: Option<UploadId>,
    ready_credential: Option<ReadyCredential>,
    source_release: Option<SourceReleaseRecord>,
    commit: Option<CommitRecord>,
    start_intent: Option<StartIntent>,
    // Accepted only when loading state written before recovery credentials
    // were removed; never serialized or read by any logic.
    #[serde(default, rename = "recovery_credential", skip_serializing)]
    _legacy_recovery_credential: Option<Value>,
    needs_review_reason: Option<String>,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkRecord {
    index: u64,
    offset: u64,
    len: u64,
    digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadSession {
    upload_id: UploadId,
    tenant_id: TenantId,
    migration_id: MigrationId,
    manifest_digest: String,
    total_size: u64,
    chunks: Vec<ChunkRecord>,
    completed: bool,
    created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReadyCredential {
    tenant_id: TenantId,
    credential: ReadyCredential,
    consumed: bool,
    consumed_at_unix_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FenceState {
    Active,
    // Accepted for legacy persisted state; source unfreeze no longer issues
    // recovery credentials and never moves a fence out of Active.
    Unfrozen,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceRecord {
    tenant_id: TenantId,
    task_id: TaskId,
    execution_id: ExecutionId,
    migration_id: MigrationId,
    fenced_epoch: u64,
    new_epoch: Option<u64>,
    state: FenceState,
    reason: String,
    // Legacy state compatibility only; never serialized or read.
    #[serde(default, rename = "recovery_credential_id", skip_serializing)]
    _legacy_recovery_credential_id: Option<Value>,
    created_at_unix_ms: u64,
    unfrozen_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerCredentialRecord {
    token_hash: String,
    tenant_id: TenantId,
    runner_id: RunnerId,
    incarnation: String,
    active: bool,
    created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerControlRecord {
    tenant_id: TenantId,
    runner_id: RunnerId,
    incarnation: String,
    last_heartbeat_unix_ms: Option<u64>,
    frozen_since_unix_ms: Option<u64>,
    requires_reconcile: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DispatchDisposition {
    AcceptedInFlight,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchRecord {
    tenant_id: TenantId,
    runner_id: RunnerId,
    task_id: TaskId,
    attempt_id: AttemptId,
    execution_epoch: u64,
    operation_id: OperationId,
    class: SideEffectClass,
    accepted_at_unix_ms: u64,
    disposition: DispatchDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CancelState {
    Requested,
    Acknowledged,
    ExitConfirmed,
    ExitUnconfirmed,
}

impl CancelState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Acknowledged => "acknowledged",
            Self::ExitConfirmed => "exit_confirmed",
            Self::ExitUnconfirmed => "exit_unconfirmed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskCancelRecord {
    tenant_id: TenantId,
    task_id: TaskId,
    state: CancelState,
    execution_epoch: Option<u64>,
    attempt_id: Option<AttemptId>,
    requested_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRecord {
    tenant_id: TenantId,
    approval_id: ApprovalId,
    task_id: TaskId,
    attempt_id: AttemptId,
    execution_epoch: u64,
    grant_version: u64,
    scope: ApprovalScope,
    description: String,
    options: Vec<ApprovalOption>,
    expires_at_unix_ms: u64,
    answered_option: Option<String>,
    answered_at_unix_ms: Option<u64>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    decision_kind: Option<String>,
    #[serde(default)]
    policy_denied: bool,
    #[serde(default)]
    denial_kind: Option<String>,
    #[serde(default)]
    details: Option<Value>,
    #[serde(default)]
    options_fingerprint: Option<String>,
    #[serde(default)]
    policy_version: Option<u64>,
    #[serde(default)]
    policy_digest: Option<String>,
}

/// A record is unresolved pending when it still awaits a decision: either the
/// M1 explicit `state == "pending"` or the legacy shape with no state and no
/// answered option. Expiry alone does not release it; only closing the record
/// (answer/sweep/restart reconciliation) removes it from the pending set.
fn approval_is_unresolved_pending(record: &ApprovalRecord) -> bool {
    record.state.as_deref() == Some("pending")
        || (record.state.is_none() && record.answered_option.is_none())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlSessionRecord {
    session_id: evoremote_protocol::ControlSessionId,
    tenant_id: TenantId,
    device_id: evoremote_protocol::DeviceId,
    subject: UserId,
    device_label: String,
    opened_at_unix_ms: u64,
    closed_at_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskEventRecord {
    sequence: u64,
    stream_epoch: String,
    tenant_id: TenantId,
    task_id: TaskId,
    execution_id: ExecutionId,
    attempt_id: AttemptId,
    execution_epoch: u64,
    event_type: String,
    payload: Value,
    occurred_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdempotencyRecord {
    tenant_id: TenantId,
    key: IdempotencyKey,
    operation: String,
    request_fingerprint: String,
    migration_id: Option<MigrationId>,
    response: Value,
    created_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuditOutcome {
    Applied,
    Rejected(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    sequence: u64,
    tenant_id: TenantId,
    actor: String,
    task_id: Option<TaskId>,
    migration_id: Option<MigrationId>,
    operation: String,
    outcome: AuditOutcome,
    detail: String,
    occurred_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityState {
    schema_version: u32,
    incarnation: String,
    next_audit_sequence: u64,
    next_event_sequence: u64,
    migrations: Vec<AuthorityMigration>,
    uploads: Vec<UploadSession>,
    credentials: Vec<StoredReadyCredential>,
    // Legacy state compatibility only; never serialized or read.
    #[serde(default, rename = "recovery_credentials", skip_serializing)]
    _legacy_recovery_credentials: Vec<Value>,
    fences: Vec<FenceRecord>,
    used_stop_proofs: Vec<String>,
    runner_credentials: Vec<RunnerCredentialRecord>,
    runner_controls: Vec<RunnerControlRecord>,
    dispatches: Vec<DispatchRecord>,
    task_cancels: Vec<TaskCancelRecord>,
    approvals: Vec<ApprovalRecord>,
    control_sessions: Vec<ControlSessionRecord>,
    events: Vec<TaskEventRecord>,
    idempotency: Vec<IdempotencyRecord>,
    audits: Vec<AuditRecord>,
    #[serde(default)]
    approval_domain: approval::ApprovalDomain,
}

impl AuthorityState {
    fn new(incarnation: String) -> Self {
        Self {
            schema_version: AUTHORITY_SCHEMA_VERSION,
            incarnation,
            next_audit_sequence: 1,
            next_event_sequence: 1,
            migrations: Vec::new(),
            uploads: Vec::new(),
            credentials: Vec::new(),
            _legacy_recovery_credentials: Vec::new(),
            fences: Vec::new(),
            used_stop_proofs: Vec::new(),
            runner_credentials: Vec::new(),
            runner_controls: Vec::new(),
            dispatches: Vec::new(),
            task_cancels: Vec::new(),
            approvals: Vec::new(),
            control_sessions: Vec::new(),
            events: Vec::new(),
            idempotency: Vec::new(),
            audits: Vec::new(),
            approval_domain: approval::ApprovalDomain::default(),
        }
    }
}

fn sha256_tag(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::session_portability::sha256_hex(bytes))
}

fn hash_token(token: &str) -> String {
    crate::session_portability::sha256_hex(token.as_bytes())
}

fn stream_epoch_for(task_id: &TaskId) -> String {
    format!(
        "stream_{}",
        &crate::session_portability::sha256_hex(task_id.as_str().as_bytes())[..16]
    )
}

fn new_id<T: TryFrom<String, Error = evoremote_protocol::WireError>>(prefix: &str) -> T {
    let raw = crate::random_token(prefix);
    T::try_from(raw).expect("generated token is a valid id")
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// Next-day visible alert emitted when authoritative state persistence fails
/// or owner lock is lost (docs/21 §1.3, docs/01 §10.3). Stored both in memory
/// (visible even while `blocked == true`) and best-effort appended to an
/// out-of-band JSONL failure-audit log separate from the state file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceFailureAlert {
    pub alert_id: String,
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    pub scope: String,
    pub reason: String,
    pub error: String,
    pub occurred_at_unix_ms: u64,
    pub acknowledged: bool,
    pub acknowledged_at_unix_ms: Option<u64>,
    pub acknowledged_by: Option<String>,
}

const MAX_FAILURE_ALERTS: usize = 256;
pub const DEFAULT_FAILURE_AUDIT_MAX_BYTES: u64 = 1024 * 1024;
pub const MIN_FAILURE_AUDIT_MAX_BYTES: u64 = 1024;
pub const HARD_CAP_FAILURE_AUDIT_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_FAILURE_AUDIT_MAX_ENTRIES: usize = 512;
pub const MIN_FAILURE_AUDIT_MAX_ENTRIES: usize = 1;
pub const HARD_CAP_FAILURE_AUDIT_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureAuditConfig {
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl Default for FailureAuditConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_FAILURE_AUDIT_MAX_BYTES,
            max_entries: DEFAULT_FAILURE_AUDIT_MAX_ENTRIES,
        }
    }
}

impl FailureAuditConfig {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.max_bytes < MIN_FAILURE_AUDIT_MAX_BYTES
            || self.max_bytes > HARD_CAP_FAILURE_AUDIT_MAX_BYTES
        {
            return Err(ProtocolError::new(
                "invalid_failure_audit_config",
                400,
                format!(
                    "failure_audit.max_bytes must be within {}..={}",
                    MIN_FAILURE_AUDIT_MAX_BYTES, HARD_CAP_FAILURE_AUDIT_MAX_BYTES
                ),
                false,
                json!({"field": "max_bytes", "value": self.max_bytes}),
            ));
        }
        if self.max_entries < MIN_FAILURE_AUDIT_MAX_ENTRIES
            || self.max_entries > HARD_CAP_FAILURE_AUDIT_MAX_ENTRIES
        {
            return Err(ProtocolError::new(
                "invalid_failure_audit_config",
                400,
                format!(
                    "failure_audit.max_entries must be within {}..={}",
                    MIN_FAILURE_AUDIT_MAX_ENTRIES, HARD_CAP_FAILURE_AUDIT_MAX_ENTRIES
                ),
                false,
                json!({"field": "max_entries", "value": self.max_entries}),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum FailureAuditEntry {
    Alert {
        alert: PersistenceFailureAlert,
    },
    Ack {
        alert_id: String,
        acknowledged_by: String,
        acknowledged_at_unix_ms: u64,
    },
}

fn failure_audit_path(state_path: &Path) -> PathBuf {
    crate::data_dir(state_path).join("failure-audit.jsonl")
}

fn rotate_failure_audit_if_needed(path: &Path, config: FailureAuditConfig) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let meta = std::fs::metadata(path)?;
    let bytes = std::fs::read(path)?;
    let lines: Vec<&[u8]> = bytes
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .collect();
    if meta.len() <= config.max_bytes && lines.len() <= config.max_entries {
        return Ok(());
    }
    let max_bytes = config.max_bytes as usize;
    let mut kept_rev: Vec<&[u8]> = Vec::new();
    let mut total_bytes: usize = 0;
    for line in lines.iter().rev() {
        let entry_len = line.len().saturating_add(1); // include trailing '\n'
        if kept_rev.len() >= config.max_entries {
            break;
        }
        if !kept_rev.is_empty() && total_bytes.saturating_add(entry_len) > max_bytes {
            break;
        }
        if kept_rev.is_empty() && entry_len > max_bytes {
            // Keep the newest single entry only if it cannot fit otherwise,
            // bounded strictly on subsequent writes.
            kept_rev.push(*line);
            break;
        }
        kept_rev.push(*line);
        total_bytes = total_bytes.saturating_add(entry_len);
    }
    kept_rev.reverse();
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent dir"))?;
    let tmp_path = parent.join(format!(".failure-audit.{}.tmp", crate::random_token("rot")));
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)?;
    for line in kept_rev {
        out.write_all(line)?;
        out.write_all(b"\n")?;
    }
    out.sync_all()?;
    drop(out);
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn rewrite_failure_audit_alerts(
    path: &Path,
    alerts: &[PersistenceFailureAlert],
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if !path.exists() && alerts.is_empty() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent dir"))?;
    std::fs::create_dir_all(parent)?;
    let tmp_path = parent.join(format!(
        ".failure-audit.{}.tmp",
        crate::random_token("prune")
    ));
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)?;
    for alert in alerts {
        let entry = FailureAuditEntry::Alert {
            alert: alert.clone(),
        };
        let mut line = serde_json::to_vec(&entry)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        line.push(b'\n');
        out.write_all(&line)?;
    }
    out.sync_all()?;
    drop(out);
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn append_failure_audit_entry(
    path: &Path,
    entry: &FailureAuditEntry,
    config: FailureAuditConfig,
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_vec(entry)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    line.push(b'\n');
    let needs_leading_newline = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(mut existing) => {
            let len = existing.metadata()?.len();
            if len > 0 {
                existing.seek(SeekFrom::End(-1))?;
                let mut last = [0u8; 1];
                existing.read_exact(&mut last)?;
                last[0] != b'\n'
            } else {
                false
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    // Tighten permissions even if the file previously existed with a looser mode.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    if needs_leading_newline {
        file.write_all(b"\n")?;
    }
    file.write_all(&line)?;
    file.sync_all()?;
    drop(file);
    let _ = rotate_failure_audit_if_needed(path, config);
    Ok(())
}

fn load_failure_alerts(path: &Path) -> Vec<PersistenceFailureAlert> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut alerts: Vec<PersistenceFailureAlert> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<FailureAuditEntry>(trimmed) {
            Ok(FailureAuditEntry::Alert { alert }) => {
                if !alerts.iter().any(|existing| existing.alert_id == alert.alert_id) {
                    alerts.push(alert);
                }
            }
            Ok(FailureAuditEntry::Ack {
                alert_id,
                acknowledged_by,
                acknowledged_at_unix_ms,
            }) => {
                if let Some(alert) = alerts.iter_mut().find(|entry| entry.alert_id == alert_id) {
                    alert.acknowledged = true;
                    alert.acknowledged_by = Some(acknowledged_by);
                    alert.acknowledged_at_unix_ms = Some(acknowledged_at_unix_ms);
                }
            }
            Err(_) => {
                // Ignore truncated/corrupt tail lines from crashes.
            }
        }
    }
    if alerts.len() > MAX_FAILURE_ALERTS {
        let excess = alerts.len() - MAX_FAILURE_ALERTS;
        alerts.drain(..excess);
    }
    alerts
}

pub struct Authority {
    path: PathBuf,
    failure_audit_log: PathBuf,
    failure_audit_config: FailureAuditConfig,
    alerts: Vec<PersistenceFailureAlert>,
    state: AuthorityState,
    clock: Clock,
    owner: crate::OwnerGuard,
    blocked: bool,
    idempotency_retention_ms: u64,
    numeric_cap_mode: approval::NumericCapMode,
    production: ProductionPolicy,
}

impl Authority {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ProtocolError> {
        Self::open_with_clock(path, Box::new(now_unix_ms))
    }

    fn reconcile_pending_approvals_on_open(state: &mut AuthorityState, now: u64) {
        let mut closures: Vec<(usize, String, String, Option<usize>)> = Vec::new();
        for (index, approval) in state.approvals.iter().enumerate() {
            if !approval_is_unresolved_pending(approval) {
                continue;
            }
            let task_migrations: Vec<usize> = state
                .migrations
                .iter()
                .enumerate()
                .filter(|(_, migration)| {
                    migration.tenant_id == approval.tenant_id
                        && migration.task_id == approval.task_id
                })
                .map(|(index, _)| index)
                .collect();
            if task_migrations.is_empty() {
                closures.push((
                    index,
                    "invalid".to_owned(),
                    "task_migration_missing".to_owned(),
                    None,
                ));
                continue;
            }
            // A pending approval belongs to the executing migration whose
            // owner attempt/epoch match its own; never assume the most
            // recently appended migration owns it. An uncommitted reverse
            // migration (Preparing..SourceReleased) is appended while the
            // forward migration is still Committed/Resumed with the same
            // owner/epoch, and must not fence the pending forward request.
            // Once a newer epoch commits (reverse Committed/Resumed with a
            // higher owner epoch), the highest-epoch executing migration wins
            // and the old approval is fenced as stale.
            let Some(current_index) =
                Authority::executing_task_index(state, &approval.tenant_id, &approval.task_id)
            else {
                if let Some(&aborted_index) = task_migrations
                    .iter()
                    .rev()
                    .find(|&&migration_index| {
                        state.migrations[migration_index].phase == MigrationPhase::Aborted
                    })
                {
                    closures.push((
                        index,
                        "revoked".to_owned(),
                        "migration_aborted".to_owned(),
                        Some(aborted_index),
                    ));
                } else {
                    let latest_index = *task_migrations.last().expect("non-empty migrations");
                    closures.push((
                        index,
                        "invalid".to_owned(),
                        "migration_not_executing".to_owned(),
                        Some(latest_index),
                    ));
                }
                continue;
            };
            let migration = &state.migrations[current_index];
            if migration.owner.attempt_id != approval.attempt_id
                || migration.owner.execution_epoch != approval.execution_epoch
            {
                closures.push((
                    index,
                    "invalid".to_owned(),
                    "stale_attempt_or_epoch".to_owned(),
                    Some(current_index),
                ));
            } else if now > approval.expires_at_unix_ms {
                closures.push((
                    index,
                    "expired".to_owned(),
                    "expired".to_owned(),
                    Some(current_index),
                ));
            }
        }
        for (index, new_state, reason, migration_index) in closures {
            let tenant_id = state.approvals[index].tenant_id.clone();
            let task_id = state.approvals[index].task_id.clone();
            let approval_id = state.approvals[index].approval_id.clone();
            let attempt_id = state.approvals[index].attempt_id.clone();
            let execution_epoch = state.approvals[index].execution_epoch;
            state.approvals[index].state = Some(new_state.clone());
            state.approvals[index].decision_kind = Some(
                if new_state == "expired" {
                    "expired"
                } else {
                    "rejected"
                }
                .to_owned(),
            );
            let migration_id = migration_index.map(|mi| state.migrations[mi].migration_id.clone());
            Authority::audit_apply(
                state,
                &tenant_id,
                "authority.restart_reconcile",
                Some(&task_id),
                migration_id.as_ref(),
                "approval_reconcile",
                format!(
                    "approval {approval_id} closed as {new_state} on controller restart: {reason}"
                ),
                now,
            );
            if let Some(mi) = migration_index {
                let execution_id = state.migrations[mi].execution_id.clone();
                Authority::push_event(
                    state,
                    &tenant_id,
                    &task_id,
                    &execution_id,
                    &attempt_id,
                    execution_epoch,
                    "approval_reconciled",
                    json!({
                        "approval_id": approval_id,
                        "state": new_state,
                        "reason": reason,
                    }),
                    now,
                );
            }
        }
    }

    pub fn open_with_clock(path: impl Into<PathBuf>, clock: Clock) -> Result<Self, ProtocolError> {
        let path = path.into();
        let dir = crate::data_dir(&path).to_path_buf();
        crate::create_private_dir(&dir)
            .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
        let owner = crate::acquire_owner(&dir).map_err(open_error)?;
        let previous = if path.exists() {
            let bytes = std::fs::read(&path)
                .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
            let state: AuthorityState = serde_json::from_slice(&bytes).map_err(|error| {
                ProtocolError::new(
                    "corrupt_state",
                    500,
                    format!("authority state corrupt: {error}"),
                    true,
                    json!({}),
                )
            })?;
            validate_state(&state)?;
            Some(state)
        } else {
            None
        };
        let incarnation = format!(
            "inc-{}-{}",
            crate::random_token("authority"),
            std::process::id()
        );
        let startup_now = clock();
        let mut state = match previous {
            Some(state) => state,
            None => AuthorityState::new(incarnation.clone()),
        };
        state.incarnation = incarnation;
        // Restart reconciliation of persisted pending approvals: expired
        // records close as expired, records fenced by a new epoch/attempt or
        // an aborted migration close as invalid/revoked. Never auto-approve
        // and never revive a stale request.
        Self::reconcile_pending_approvals_on_open(&mut state, startup_now);
        // Restart revokes every runner credential issued by an older
        // incarnation. Records are retained (hashed only) so replays are
        // rejected and auditable.
        for credential in &mut state.runner_credentials {
            if credential.incarnation != state.incarnation {
                credential.active = false;
            }
        }
        let production = ProductionPolicy::default();
        let idempotency_retention_ms = production.idempotency_retention_ms;
        let failure_audit_log = failure_audit_path(&path);
        let alerts = load_failure_alerts(&failure_audit_log);
        let clock_for_struct = clock;
        let mut authority = Self {
            path,
            failure_audit_log,
            failure_audit_config: FailureAuditConfig::default(),
            alerts,
            state: AuthorityState::new(state.incarnation.clone()),
            clock: clock_for_struct,
            owner,
            blocked: false,
            idempotency_retention_ms,
            numeric_cap_mode: approval::NumericCapMode::StrictReject,
            production,
        };
        authority.commit_state(state)?;
        Ok(authority)
    }

    pub fn set_failure_audit_config(
        &mut self,
        config: FailureAuditConfig,
    ) -> Result<(), ProtocolError> {
        config.validate()?;
        self.failure_audit_config = config;
        Ok(())
    }

    pub fn failure_audit_config(&self) -> FailureAuditConfig {
        self.failure_audit_config
    }

    pub fn set_numeric_cap_mode(&mut self, mode: approval::NumericCapMode) {
        self.numeric_cap_mode = mode;
    }

    pub fn numeric_cap_mode(&self) -> approval::NumericCapMode {
        self.numeric_cap_mode
    }

    pub fn list_policy_ceilings(&self, tenant_filter: Option<&TenantId>) -> Value {
        let items: Vec<Value> = self
            .state
            .approval_domain
            .policy_ceilings
            .iter()
            .filter(|c| tenant_filter.is_none_or(|t| &c.tenant_id == t))
            .map(|c| {
                json!({
                    "ceiling_id": c.ceiling_id,
                    "tenant_id": c.tenant_id,
                    "scope": c.scope.describe(),
                    "policy_digest": c.policy_digest,
                    "registered_at_unix_ms": c.registered_at_unix_ms,
                    "note": c.note,
                })
            })
            .collect();
        json!({
            "total": items.len(),
            "ceilings": items,
        })
    }

    /// M3-B1 executable data retention cleanup (docs/01 §10.5).
    ///
    /// Runs persist-first: clones `self.state`, prunes only expired
    /// non-authoritative records (idempotency keys, approval idempotency keys
    /// meeting B5 conditions, replayable events for terminal migrations, and
    /// non-security `Applied` operational audits), counts removals per tenant,
    /// appends a `retention_cleanup` audit record per affected tenant, and
    /// persists atomically before updating in-memory state. Pruned alerts are
    /// removed from `failure-audit.jsonl` first; if the authoritative commit
    /// that follows fails, they are appended back to the log (best effort) so
    /// disk and memory stay aligned. Unacknowledged
    /// alerts, security rejections (`AuditOutcome::Rejected`), fences,
    /// migrations, live leases, pending approvals, and policy ceilings are
    /// NEVER deleted.
    ///
    /// When `config.dry_run` is true, computes counts without mutating state
    /// or persisting.
    pub fn run_retention_cleanup(
        &mut self,
        config: &crate::production::RetentionGovernanceConfig,
        tenant_scope: Option<&TenantId>,
        actor: &str,
        now: u64,
    ) -> Result<Value, ProtocolError> {
        if let Err(err) = config.validate() {
            return Err(ProtocolError::new(
                err.code,
                400,
                err.detail,
                false,
                json!({}),
            ));
        }
        self.check_blocked()?;

        let mut candidate = self.state.clone();
        let mut removed_idempotency: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut removed_events: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut removed_audits: BTreeMap<TenantId, usize> = BTreeMap::new();
        let mut removed_alerts: BTreeMap<TenantId, usize> = BTreeMap::new();

        // Determine tasks that still have any non-terminal migration.
        let active_tasks: std::collections::BTreeSet<(TenantId, TaskId)> = candidate
            .migrations
            .iter()
            .filter(|m| m.phase != MigrationPhase::Aborted && m.phase != MigrationPhase::Resumed)
            .map(|m| (m.tenant_id.clone(), m.task_id.clone()))
            .collect();

        // 1. Prune expired general idempotency records.
        let idem_retention = config.idempotency_retention_ms;
        candidate.idempotency.retain(|record| {
            let in_scope = tenant_scope.is_none_or(|t| &record.tenant_id == t);
            if in_scope && now.saturating_sub(record.created_at_unix_ms) >= idem_retention {
                *removed_idempotency
                    .entry(record.tenant_id.clone())
                    .or_insert(0) += 1;
                false
            } else {
                true
            }
        });

        // 2. Prune approval idempotency records meeting B5 conditions (30d + terminal),
        // strictly bounded by tenant_scope when provided.
        let removed_approval_idempotency =
            self.cleanup_approval_idempotency(&mut candidate, tenant_scope, now);
        let removed_approval_idem: usize = removed_approval_idempotency.values().sum();

        // 3. Prune expired replayable task events ONLY for terminal tasks.
        let event_retention = config.event_retention_ms;
        candidate.events.retain(|event| {
            let in_scope = tenant_scope.is_none_or(|t| &event.tenant_id == t);
            let task_active =
                active_tasks.contains(&(event.tenant_id.clone(), event.task_id.clone()));
            if in_scope
                && !task_active
                && now.saturating_sub(event.occurred_at_unix_ms) >= event_retention
            {
                *removed_events.entry(event.tenant_id.clone()).or_insert(0) += 1;
                false
            } else {
                true
            }
        });

        // 4. Prune expired non-security operational Applied audits ONLY.
        // Security rejections, ceiling registrations, fence ops, and retention
        // cleanup audits are authoritative security records and are preserved.
        let audit_retention = config.audit_retention_ms;
        let is_protected_audit = |record: &AuditRecord| -> bool {
            matches!(record.outcome, AuditOutcome::Rejected(_))
                || matches!(
                    record.operation.as_str(),
                    "policy_ceiling_register"
                        | "retention_cleanup"
                        | "approval_idempotency_cleanup"
                        | "source_release"
                        | "commit"
                        | "abort"
                        | "unfreeze_source"
                )
                || record
                    .task_id
                    .as_ref()
                    .is_some_and(|tid| active_tasks.contains(&(record.tenant_id.clone(), tid.clone())))
        };
        candidate.audits.retain(|record| {
            let in_scope = tenant_scope.is_none_or(|t| &record.tenant_id == t);
            if in_scope
                && !is_protected_audit(record)
                && now.saturating_sub(record.occurred_at_unix_ms) >= audit_retention
            {
                *removed_audits.entry(record.tenant_id.clone()).or_insert(0) += 1;
                false
            } else {
                true
            }
        });

        // 5. Compute acknowledged expired alerts to prune (unacknowledged NEVER removed).
        let alert_retention = config.alert_retention_ms;
        let mut system_removed_alerts: usize = 0;
        let mut kept_alerts = Vec::with_capacity(self.alerts.len());
        let mut pruned_alerts: Vec<PersistenceFailureAlert> = Vec::new();
        for alert in &self.alerts {
            let in_scope = match (tenant_scope, alert.tenant_id.as_ref()) {
                (None, _) => true,
                (Some(t), Some(at)) => t == at,
                (Some(_), None) => false,
            };
            let ack_ts = alert.acknowledged_at_unix_ms.unwrap_or(alert.occurred_at_unix_ms);
            if in_scope
                && alert.acknowledged
                && now.saturating_sub(ack_ts) >= alert_retention
            {
                if let Some(tid) = &alert.tenant_id {
                    *removed_alerts.entry(tid.clone()).or_insert(0) += 1;
                } else {
                    system_removed_alerts = system_removed_alerts.saturating_add(1);
                }
                pruned_alerts.push(alert.clone());
            } else {
                kept_alerts.push(alert.clone());
            }
        }

        let mut affected_tenants: std::collections::BTreeSet<TenantId> =
            std::collections::BTreeSet::new();
        affected_tenants.extend(removed_idempotency.keys().cloned());
        affected_tenants.extend(removed_approval_idempotency.keys().cloned());
        affected_tenants.extend(removed_events.keys().cloned());
        affected_tenants.extend(removed_audits.keys().cloned());
        affected_tenants.extend(removed_alerts.keys().cloned());

        let mut by_tenant = serde_json::Map::new();
        for tid in &affected_tenants {
            let idemp = removed_idempotency.get(tid).copied().unwrap_or(0);
            let app_idemp = removed_approval_idempotency.get(tid).copied().unwrap_or(0);
            let evts = removed_events.get(tid).copied().unwrap_or(0);
            let auds = removed_audits.get(tid).copied().unwrap_or(0);
            let alrts = removed_alerts.get(tid).copied().unwrap_or(0);
            by_tenant.insert(
                tid.as_str().to_owned(),
                json!({
                    "idempotency": idemp,
                    "approval_idempotency": app_idemp,
                    "events": evts,
                    "audits": auds,
                    "alerts": alrts,
                }),
            );
            if !config.dry_run {
                Self::audit_apply(
                    &mut candidate,
                    tid,
                    actor,
                    None,
                    None,
                    "retention_cleanup",
                    format!(
                        "cleaned idempotency={idemp}, approval_idempotency={app_idemp}, events={evts}, audits={auds}, alerts={alrts}"
                    ),
                    now,
                );
            }
        }

        let total_removed_idempotency = removed_idempotency.values().sum::<usize>();
        let total_removed_events = removed_events.values().sum::<usize>();
        let total_removed_audits = removed_audits.values().sum::<usize>();
        let total_removed_alerts = self.alerts.len().saturating_sub(kept_alerts.len());
        let has_changes = total_removed_idempotency > 0
            || removed_approval_idem > 0
            || total_removed_events > 0
            || total_removed_audits > 0
            || total_removed_alerts > 0;

        let response = json!({
            "dry_run": config.dry_run,
            "occurred_at_unix_ms": now,
            "removed": {
                "idempotency": total_removed_idempotency,
                "approval_idempotency": removed_approval_idem,
                "events": total_removed_events,
                "audits": total_removed_audits,
                "alerts": total_removed_alerts,
                "system_alerts": system_removed_alerts,
            },
            "by_tenant": by_tenant,
        });

        if config.dry_run || !has_changes {
            return Ok(response);
        }

        // Persist-first for out-of-band failure-audit log: fail closed before
        // committing retention_cleanup audit or mutating in-memory alerts.
        // The owner-lock check mirrors `persist_state`: the log is never
        // rewritten by an instance that no longer owns the data directory.
        if total_removed_alerts > 0 {
            self.ensure_owner(tenant_scope)?;
            rewrite_failure_audit_alerts(&self.failure_audit_log, &kept_alerts).map_err(|err| {
                ProtocolError::persistence_failed(format!(
                    "failed to rewrite failure-audit log during retention cleanup: {err}"
                ))
            })?;
        }

        // Persist-first: commit authoritative state before pruning in-memory alerts.
        // If the commit fails AFTER the log was rewritten, the pruned alerts
        // are already gone from disk while memory (and the 503) still holds
        // them; put them back so a restart cannot drop acknowledged alerts
        // without the `retention_cleanup` audit that was never committed.
        if let Err(error) = self.commit_state_for_tenant(tenant_scope, candidate) {
            return Err(self.restore_pruned_alerts(&pruned_alerts, error));
        }
        self.alerts = kept_alerts;
        Ok(response)
    }

    /// Best-effort rollback of the on-disk prune after the authoritative
    /// commit failed: re-appends the pruned (acknowledged) alerts to
    /// `failure-audit.jsonl` so the file matches the in-memory alert list
    /// again. The alerts keep their embedded acknowledgement state; only their
    /// position in the file changes (they become the newest lines, which
    /// matters solely for the 256-entry in-memory cap on reload). When the
    /// restore itself fails (same disk fault) the caller-visible 503 message
    /// says so, because at that point the response is the only remaining trace.
    fn restore_pruned_alerts(
        &self,
        pruned: &[PersistenceFailureAlert],
        mut error: ProtocolError,
    ) -> ProtocolError {
        for alert in pruned {
            if let Err(rollback_err) = append_failure_audit_entry(
                &self.failure_audit_log,
                &FailureAuditEntry::Alert {
                    alert: alert.clone(),
                },
                self.failure_audit_config,
            ) {
                error.message = format!(
                    "{}; restoring {} pruned alert(s) in failure-audit.jsonl also failed: {rollback_err}",
                    error.message,
                    pruned.len()
                );
                break;
            }
        }
        error
    }

    pub fn incarnation(&self) -> String {
        self.state.incarnation.clone()
    }

    pub fn set_production_policy(
        &mut self,
        policy: ProductionPolicy,
    ) -> Result<(), crate::production::ChecklistError> {
        policy.validate()?;
        self.idempotency_retention_ms = policy.idempotency_retention_ms;
        self.production = policy;
        Ok(())
    }

    pub fn production_policy(&self) -> &ProductionPolicy {
        &self.production
    }

    pub fn register_egress_profile(
        &mut self,
        profile_id: &str,
        policy_digest: &str,
        adapter: &str,
        lease_begin_supported: bool,
    ) {
        self.state.approval_domain.register_egress_profile(
            profile_id,
            policy_digest,
            adapter,
            lease_begin_supported,
        );
    }

    /// Registers or replaces a server-side policy ceiling for a tenant or a
    /// tenant+task scope (docs/17 §3.3 step 5). Never callable from a package:
    /// operator configuration only. Rejects inconsistent tenant/task stacks
    /// fail-closed and audits both accepted and rejected updates.
    /// Audits an HTTP-layer rejection of `POST /admin/v1/policy-ceilings`
    /// once a valid `tenant_id` has been parsed.
    ///
    /// The audit record is filed under the request's tenant, but the outcome
    /// is reported to the caller instead of being swallowed (r2 Minor-R2-3):
    ///
    /// * while `blocked` the rejection cannot be made durable either, so it is
    ///   refused with `service_blocked` (503) rather than answered `4xx`;
    /// * a failed persist latches `blocked` and returns `persistence_failed`
    ///   (503, `authoritative_state_required=true`). The resulting alert is a
    ///   controller-level fault caused by an operator request, so it is
    ///   attributed to `system` (`tenant_id: None`) rather than to the tenant
    ///   named in the request body.
    pub fn audit_policy_ceiling_rejection(
        &mut self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        error: &ProtocolError,
    ) -> Result<(), ProtocolError> {
        self.check_blocked()?;
        let now = self.now();
        let mut candidate = self.state.clone();
        Self::audit_push(
            &mut candidate,
            tenant_id,
            "operator.policy_ceiling",
            task_id,
            None,
            "policy_ceiling_register",
            AuditOutcome::Rejected(error.code.clone()),
            error.message.clone(),
            now,
        );
        self.commit_state_for_tenant(None, candidate)
    }

    pub fn register_policy_ceiling(
        &mut self,
        tenant_id: &TenantId,
        scope: approval::CeilingScope,
        policy: approval::ApprovalPolicy,
        ceiling_id: &str,
        note: impl Into<String>,
    ) -> Result<Value, ProtocolError> {
        self.check_blocked()?;
        let now = self.now();
        let actor = "operator.policy_ceiling";
        let task_ref = match &scope {
            approval::CeilingScope::Tenant => None,
            approval::CeilingScope::Task(task_id) => Some(task_id),
        };
        if let Err(error) = approval::validate_policy(&policy) {
            let err = ProtocolError::new(
                error.detail,
                422,
                error.message,
                false,
                json!({"reason": error.detail, "policy_error": error.code}),
            );
            self.audit_reject_only(
                tenant_id,
                actor,
                task_ref,
                None,
                "policy_ceiling_register",
                &err,
                now,
            )?;
            return Err(err);
        }
        let digest = approval::policy_digest(&policy).map_err(|error| {
            ProtocolError::new(
                error.detail,
                422,
                error.message,
                false,
                json!({"reason": error.detail, "policy_error": error.code}),
            )
        })?;
        let record = approval::PolicyCeiling {
            ceiling_id: ceiling_id.to_owned(),
            tenant_id: tenant_id.clone(),
            scope: scope.clone(),
            policy,
            policy_digest: digest.clone(),
            registered_at_unix_ms: now,
            note: note.into(),
        };
        let mut candidate = self.state.clone();
        if let Some(pos) = candidate
            .approval_domain
            .policy_ceilings
            .iter()
            .position(|existing| existing.tenant_id == *tenant_id && existing.scope == scope)
        {
            candidate.approval_domain.policy_ceilings[pos] = record.clone();
        } else {
            if candidate.approval_domain.policy_ceilings.len() >= approval::MAX_POLICY_CEILINGS {
                let err = ProtocolError::conflict_details(
                    "policy_ceiling_limit_reached",
                    format!(
                        "policy ceiling store reached maximum {}",
                        approval::MAX_POLICY_CEILINGS
                    ),
                    json!({"max_policy_ceilings": approval::MAX_POLICY_CEILINGS}),
                );
                self.audit_reject_only(
                    tenant_id,
                    actor,
                    task_ref,
                    None,
                    "policy_ceiling_register",
                    &err,
                    now,
                )?;
                return Err(err);
            }
            candidate.approval_domain.policy_ceilings.push(record.clone());
        }
        // Validate that the registered stack stays self-consistent: every
        // task-scope ceiling under this tenant must not relax the tenant
        // ceiling.
        let tenant_ceiling = candidate
            .approval_domain
            .ceiling_for(tenant_id, &approval::CeilingScope::Tenant)
            .cloned();
        if let Some(upper) = tenant_ceiling {
            for lower in candidate.approval_domain.policy_ceilings.iter().filter(|c| {
                c.tenant_id == *tenant_id && matches!(c.scope, approval::CeilingScope::Task(_))
            }) {
                if let Err(error) = approval::intersect_ceilings(&upper, lower) {
                    let err = ProtocolError::conflict_details(
                        error.detail,
                        error.message,
                        json!({"reason": error.detail, "ceiling_id": lower.ceiling_id}),
                    );
                    self.audit_reject_only(
                        tenant_id,
                        actor,
                        task_ref,
                        None,
                        "policy_ceiling_register",
                        &err,
                        now,
                    )?;
                    return Err(err);
                }
            }
        }
        let response = json!({
            "ceiling_id": record.ceiling_id,
            "tenant_id": record.tenant_id,
            "scope": record.scope.describe(),
            "policy_digest": record.policy_digest,
            "registered_at_unix_ms": record.registered_at_unix_ms,
        });
        Self::audit_apply(
            &mut candidate,
            tenant_id,
            actor,
            task_ref,
            None,
            "policy_ceiling_register",
            format!(
                "registered policy ceiling {} for scope {} (digest {})",
                record.ceiling_id,
                record.scope.describe(),
                digest
            ),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    fn check_blocked(&self) -> Result<(), ProtocolError> {
        if self.blocked {
            return Err(ProtocolError::service_blocked());
        }
        Ok(())
    }

    /// Persist first, then apply. Failed persist leaves memory unchanged,
    /// latches the explicit blocked state, and records a next-day visible
    /// alert in memory plus best-effort out-of-band `failure-audit.jsonl`.
    fn commit_state(&mut self, candidate: AuthorityState) -> Result<(), ProtocolError> {
        let inferred_tenant = if candidate.audits.len() > self.state.audits.len() {
            candidate.audits.last().map(|entry| entry.tenant_id.clone())
        } else {
            None
        };
        self.commit_state_for_tenant(inferred_tenant.as_ref(), candidate)
    }

    fn commit_state_for_tenant(
        &mut self,
        tenant_id: Option<&TenantId>,
        candidate: AuthorityState,
    ) -> Result<(), ProtocolError> {
        if self.blocked {
            return Err(ProtocolError::service_blocked());
        }
        self.ensure_owner(tenant_id)?;
        match persist_state(&self.path, &self.owner, &candidate) {
            Ok(()) => {
                self.state = candidate;
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                self.blocked = true;
                self.record_persistence_failure(tenant_id, "state_persist_failed", &message);
                Err(ProtocolError::persistence_failed(message))
            }
        }
    }

    /// Owner-lock guard shared by every durable write (state file and the
    /// out-of-band failure-audit log): once another instance owns the data
    /// directory this instance latches `blocked`, records an alert and fails
    /// closed instead of writing (AGENTS.md: at most one lock holder writes).
    fn ensure_owner(&mut self, tenant_id: Option<&TenantId>) -> Result<(), ProtocolError> {
        if self.owner.still_owns_path() {
            return Ok(());
        }
        self.blocked = true;
        self.record_persistence_failure(
            tenant_id,
            "owner_lock_replaced",
            "owner lock replaced",
        );
        Err(ProtocolError::persistence_failed("owner lock replaced"))
    }

    fn record_persistence_failure(
        &mut self,
        tenant_id: Option<&TenantId>,
        reason: &str,
        error: &str,
    ) {
        let now = self.now();
        let scope = match tenant_id {
            Some(tid) => format!("tenant:{}", tid.as_str()),
            None => "system".to_owned(),
        };
        let alert = PersistenceFailureAlert {
            alert_id: crate::random_token("alert"),
            tenant_id: tenant_id.cloned(),
            scope,
            reason: reason.to_owned(),
            error: error.to_owned(),
            occurred_at_unix_ms: now,
            acknowledged: false,
            acknowledged_at_unix_ms: None,
            acknowledged_by: None,
        };
        if self.alerts.len() >= MAX_FAILURE_ALERTS {
            let excess = self.alerts.len() - MAX_FAILURE_ALERTS + 1;
            self.alerts.drain(..excess);
        }
        self.alerts.push(alert.clone());
        let _ = append_failure_audit_entry(
            &self.failure_audit_log,
            &FailureAuditEntry::Alert { alert },
            self.failure_audit_config,
        );
    }

    /// Read-only list of next-day visible persistence-failure alerts scoped to
    /// the authenticated device's tenant. Readable even when `blocked == true`.
    /// Alerts belonging to other tenants or unscoped system alerts are never
    /// returned to tenant device callers.
    pub fn list_alerts(&self, device: &DevicePrincipal) -> Result<Value, ProtocolError> {
        let tenant_alerts: Vec<&PersistenceFailureAlert> = self
            .alerts
            .iter()
            .filter(|alert| alert.tenant_id.as_ref() == Some(&device.tenant_id))
            .collect();
        let unacknowledged = tenant_alerts
            .iter()
            .filter(|alert| !alert.acknowledged)
            .count();
        Ok(json!({
            "blocked": self.blocked,
            "total": tenant_alerts.len(),
            "unacknowledged": unacknowledged,
            "alerts": tenant_alerts,
        }))
    }

    /// Operator-only view of all persistence-failure alerts across tenants,
    /// including unscoped system alerts. Readable even when `blocked == true`.
    pub fn list_all_alerts_operator(&self) -> Value {
        let unacknowledged = self.alerts.iter().filter(|alert| !alert.acknowledged).count();
        json!({
            "blocked": self.blocked,
            "total": self.alerts.len(),
            "unacknowledged": unacknowledged,
            "alerts": self.alerts,
        })
    }

    /// Marks a tenant-scoped persistence-failure alert acknowledged. Naturally
    /// idempotent: acknowledging an already-acknowledged alert replays its
    /// current state. Cross-tenant or missing alert IDs both return 404
    /// `alert_not_found` (no existence oracle). Does not clear `blocked`.
    pub fn acknowledge_alert(
        &mut self,
        device: &DevicePrincipal,
        alert_id: &str,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        let Some(alert) = self.alerts.iter_mut().find(|entry| {
            entry.alert_id == alert_id && entry.tenant_id.as_ref() == Some(&device.tenant_id)
        }) else {
            return Err(ProtocolError::not_found("alert_not_found", "alert not found"));
        };
        let already = alert.acknowledged;
        if !already {
            alert.acknowledged = true;
            alert.acknowledged_at_unix_ms = Some(now);
            alert.acknowledged_by = Some(device.device_id.as_str().to_owned());
            let _ = append_failure_audit_entry(
                &self.failure_audit_log,
                &FailureAuditEntry::Ack {
                    alert_id: alert.alert_id.clone(),
                    acknowledged_by: device.device_id.as_str().to_owned(),
                    acknowledged_at_unix_ms: now,
                },
                self.failure_audit_config,
            );
        }
        Ok(json!({
            "alert": alert.clone(),
            "replayed": already,
            "blocked": self.blocked,
        }))
    }

    pub fn failure_audit_log_path(&self) -> &Path {
        &self.failure_audit_log
    }

    fn staging_dir(&self) -> PathBuf {
        crate::data_dir(&self.path).join("staging")
    }

    fn upload_dir(&self, upload_id: &UploadId) -> PathBuf {
        self.staging_dir().join(upload_id.as_str())
    }

    fn audit_push(
        state: &mut AuthorityState,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        operation: &str,
        outcome: AuditOutcome,
        detail: impl Into<String>,
        now: u64,
    ) {
        let sequence = state.next_audit_sequence;
        state.next_audit_sequence += 1;
        state.audits.push(AuditRecord {
            sequence,
            tenant_id: tenant_id.clone(),
            actor: actor.to_owned(),
            task_id: task_id.cloned(),
            migration_id: migration_id.cloned(),
            operation: operation.to_owned(),
            outcome,
            detail: detail.into(),
            occurred_at_unix_ms: now,
        });
    }

    fn audit_apply(
        state: &mut AuthorityState,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        operation: &str,
        detail: impl Into<String>,
        now: u64,
    ) {
        Self::audit_push(
            state,
            tenant_id,
            actor,
            task_id,
            migration_id,
            operation,
            AuditOutcome::Applied,
            detail,
            now,
        );
    }

    fn audit_reject_only(
        &mut self,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        operation: &str,
        error: &ProtocolError,
        now: u64,
    ) -> Result<(), ProtocolError> {
        let mut candidate = self.state.clone();
        Self::audit_push(
            &mut candidate,
            tenant_id,
            actor,
            task_id,
            migration_id,
            operation,
            AuditOutcome::Rejected(error.code.clone()),
            error.message.clone(),
            now,
        );
        self.commit_state(candidate)
    }

    fn reject_audited(
        &mut self,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        operation: &str,
        error: ProtocolError,
        now: u64,
    ) -> Result<Value, ProtocolError> {
        self.audit_reject_only(
            tenant_id,
            actor,
            task_id,
            migration_id,
            operation,
            &error,
            now,
        )
        .map_err(|audit_error| audit_error)?;
        Err(error)
    }

    fn push_event(
        state: &mut AuthorityState,
        tenant_id: &TenantId,
        task_id: &TaskId,
        execution_id: &ExecutionId,
        attempt_id: &AttemptId,
        execution_epoch: u64,
        event_type: &str,
        payload: Value,
        now: u64,
    ) -> u64 {
        let sequence = state.next_event_sequence;
        state.next_event_sequence += 1;
        state.events.push(TaskEventRecord {
            sequence,
            stream_epoch: stream_epoch_for(task_id),
            tenant_id: tenant_id.clone(),
            task_id: task_id.clone(),
            execution_id: execution_id.clone(),
            attempt_id: attempt_id.clone(),
            execution_epoch,
            event_type: event_type.to_owned(),
            payload,
            occurred_at_unix_ms: now,
        });
        sequence
    }

    fn apply_due_grant_expiry(
        state: &mut AuthorityState,
        tenant_id: &TenantId,
        migration: &AuthorityMigration,
        actor: &str,
        operation: &str,
        now: u64,
    ) -> Result<Vec<approval::RevocationBarrier>, ProtocolError> {
        let result = approval::expire_due_grants(
            &mut state.approval_domain,
            tenant_id,
            &migration.task_id,
            &migration.migration_id,
            now,
            &crate::random_token("barrier"),
        )
        .map_err(approval_protocol_error)?;
        if !result.expired_grants.is_empty() {
            Self::audit_apply(
                state,
                tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&migration.migration_id),
                "grant_expired",
                format!(
                    "{operation} observed due grant expiry: {:?}",
                    result.expired_grants
                ),
                now,
            );
        }
        for barrier in &result.barriers {
            Self::audit_apply(
                state,
                tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&migration.migration_id),
                "revocation_barrier",
                format!(
                    "barrier {} state={:?} pending={:?} fence_at_trigger={}",
                    barrier.barrier_id,
                    barrier.state,
                    barrier.pending_lease_ids,
                    barrier.fence_at_trigger
                ),
                now,
            );
            Self::push_event(
                state,
                tenant_id,
                &migration.task_id,
                &migration.execution_id,
                &migration.owner.attempt_id,
                migration.owner.execution_epoch,
                "revocation_barrier",
                barrier_view(barrier),
                now,
            );
        }
        Ok(result.barriers)
    }

    fn reject_candidate(
        &mut self,
        mut candidate: AuthorityState,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        operation: &str,
        idem_operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        error: ProtocolError,
        now: u64,
    ) -> Result<Value, ProtocolError> {
        Self::audit_push(
            &mut candidate,
            tenant_id,
            actor,
            task_id,
            migration_id,
            operation,
            AuditOutcome::Rejected(error.code.clone()),
            error.message.clone(),
            now,
        );
        Self::approval_remember_rejection(
            &mut candidate,
            tenant_id,
            actor,
            idem_operation,
            resource_scope,
            key,
            body_value,
            &error,
            migration_id,
            now,
        );
        self.commit_state(candidate)?;
        Err(error)
    }

    fn reject_approval_audited(
        &mut self,
        tenant_id: &TenantId,
        actor: &str,
        task_id: Option<&TaskId>,
        migration_id: Option<&MigrationId>,
        audit_operation: &str,
        idem_operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        error: ProtocolError,
        now: u64,
    ) -> Result<Value, ProtocolError> {
        let mut candidate = self.state.clone();
        Self::audit_push(
            &mut candidate,
            tenant_id,
            actor,
            task_id,
            migration_id,
            audit_operation,
            AuditOutcome::Rejected(error.code.clone()),
            error.message.clone(),
            now,
        );
        Self::approval_remember_rejection(
            &mut candidate,
            tenant_id,
            actor,
            idem_operation,
            resource_scope,
            key,
            body_value,
            &error,
            migration_id,
            now,
        );
        self.commit_state(candidate)?;
        Err(error)
    }

    fn migration_view(migration: &AuthorityMigration) -> Value {
        let start_intent = migration.start_intent.as_ref().map(|intent| {
            json!({
                "intent_id": intent.intent_id,
                "runner_id": intent.runner_id,
                "attempt_id": intent.attempt_id,
                "platform_instance_id": intent.platform_instance_id,
                "execution_epoch": intent.execution_epoch,
                "start_state": intent.state.as_str(),
                "claimed_at_unix_ms": intent.claimed_at_unix_ms,
                "confirmed_at_unix_ms": intent.confirmed_at_unix_ms,
            })
        });
        let commit = migration.commit.as_ref().map(|commit| {
            json!({
                "old_epoch": commit.old_epoch,
                "new_epoch": commit.new_epoch,
                "old_owner": commit.old_owner,
                "new_owner": commit.new_owner,
                "committed_at_unix_ms": commit.committed_at_unix_ms,
                "credential_id": commit.credential_id,
                "start_intent_id": commit.start_intent_id,
                "manifest_digest": commit.manifest_digest,
                "grant_id": commit.grant_id,
                "grant_version": commit.grant_version,
                "policy_digest": commit.policy_digest,
            })
        });
        let source_release = migration.source_release.as_ref().map(|release| {
            json!({
                "source_runner_id": release.source_runner_id,
                "source_epoch": release.source_epoch,
                "manifest_digest": release.manifest_digest,
                "stop_proof_digest": release.stop_proof_digest,
                "released_at_unix_ms": release.released_at_unix_ms,
            })
        });
        json!({
            "tenant_id": migration.tenant_id,
            "task_id": migration.task_id,
            "execution_id": migration.execution_id,
            "migration_id": migration.migration_id,
            "direction": migration.direction,
            "phase": migration.phase,
            "review_origin": migration.review_origin,
            "state_version": migration.state_version,
            "owner": migration.owner,
            "owner_epoch": migration.owner.execution_epoch,
            "source_owner": migration.source_owner,
            "target_kind": migration.target_kind,
            "target_runner_id": migration.target_runner_id,
            "target_attempt_id": migration.target_attempt_id,
            "platform_instance_id": migration.platform_instance_id,
            "image_digest": migration.image_digest,
            "policy_version": migration.policy_version,
            "manifest_digest": migration.manifest_digest,
            "package_verified": migration.package_verified,
            "ready_credential_id": migration.ready_credential.as_ref().map(|credential| credential.credential_id.clone()),
            "source_release": source_release,
            "commit": commit,
            "start_intent": start_intent,
            "recovery_credential_id": Value::Null,
            "needs_review_reason": migration.needs_review_reason,
            "created_at_unix_ms": migration.created_at_unix_ms,
            "updated_at_unix_ms": migration.updated_at_unix_ms,
        })
    }

    fn index_by_migration(
        state: &AuthorityState,
        tenant_id: &TenantId,
        migration_id: &MigrationId,
    ) -> Option<usize> {
        state
            .migrations
            .iter()
            .position(|m| m.tenant_id == *tenant_id && m.migration_id == *migration_id)
    }

    fn latest_task_index(
        state: &AuthorityState,
        tenant_id: &TenantId,
        task_id: &TaskId,
    ) -> Option<usize> {
        state
            .migrations
            .iter()
            .rposition(|m| m.tenant_id == *tenant_id && m.task_id == *task_id)
    }

    /// Select the task's current executing migration: among
    /// `Committed`/`Resumed` migrations of the task, the one with the highest
    /// `(owner.execution_epoch, index)`. An uncommitted reverse migration
    /// (`Preparing..SourceReleased`) is appended while the forward migration
    /// is still `Committed`/`Resumed` with the same owner/epoch and must not
    /// supersede it; once a reverse commit lands (higher epoch, `Committed`),
    /// the new migration becomes executing and fences the old owner. Shared
    /// by startup reconciliation and the answer path so both choose the same
    /// ownership/policy.
    fn executing_task_index(
        state: &AuthorityState,
        tenant_id: &TenantId,
        task_id: &TaskId,
    ) -> Option<usize> {
        state
            .migrations
            .iter()
            .enumerate()
            .filter(|(_, migration)| {
                migration.tenant_id == *tenant_id
                    && migration.task_id == *task_id
                    && matches!(
                        migration.phase,
                        MigrationPhase::Committed | MigrationPhase::Resumed
                    )
            })
            .max_by_key(|(index, migration)| (migration.owner.execution_epoch, *index))
            .map(|(index, _)| index)
    }

    fn latest_task_exec_index(
        state: &AuthorityState,
        tenant_id: &TenantId,
        task_id: &TaskId,
        execution_id: &ExecutionId,
    ) -> Option<usize> {
        state.migrations.iter().rposition(|m| {
            m.tenant_id == *tenant_id && m.task_id == *task_id && m.execution_id == *execution_id
        })
    }

    fn apply_phase(
        state: &mut AuthorityState,
        index: usize,
        next: MigrationPhase,
        tenant_id: &TenantId,
        actor: &str,
        operation: &str,
        reason: &str,
        now: u64,
    ) -> Result<(), ProtocolError> {
        let current_phase = state.migrations[index].phase;
        let current_origin = state.migrations[index].review_origin;
        let migration_id = state.migrations[index].migration_id.clone();
        let task_id = state.migrations[index].task_id.clone();
        if !current_phase.allows(current_origin, next) {
            return Err(ProtocolError::conflict_details(
                "invalid_transition",
                format!("{current_phase:?} -> {next:?} is not allowed"),
                json!({"from": current_phase, "to": next}),
            ));
        }
        {
            let migration = &mut state.migrations[index];
            migration.review_origin =
                MigrationPhase::next_review_origin(migration.phase, migration.review_origin, next);
            migration.phase = next;
            migration.state_version += 1;
            migration.updated_at_unix_ms = now;
        }
        Self::audit_apply(
            state,
            tenant_id,
            actor,
            Some(&task_id),
            Some(&migration_id),
            operation,
            format!("phase {current_phase:?} -> {next:?}: {reason}"),
            now,
        );
        Ok(())
    }

    fn is_epoch_fenced(
        state: &AuthorityState,
        tenant_id: &TenantId,
        task_id: &TaskId,
        execution_id: &ExecutionId,
        epoch: u64,
    ) -> bool {
        state.fences.iter().any(|fence| {
            fence.tenant_id == *tenant_id
                && fence.task_id == *task_id
                && fence.execution_id == *execution_id
                && fence.fenced_epoch == epoch
                && fence.state == FenceState::Active
        })
    }

    fn ensure_identity_ids(
        task_id: &TaskId,
        execution_id: &ExecutionId,
        migration_id: &MigrationId,
    ) -> Result<(), ProtocolError> {
        if task_id.as_str().is_empty()
            || execution_id.as_str().is_empty()
            || migration_id.as_str().is_empty()
        {
            return Err(ProtocolError::bad_request("identity ids must not be empty"));
        }
        Ok(())
    }

    fn tenant_active_occupancy(
        state: &AuthorityState,
        tenant_id: &TenantId,
        extra_resumed_source_task: Option<&TaskId>,
    ) -> (usize, usize) {
        let active: Vec<&AuthorityMigration> = state
            .migrations
            .iter()
            .filter(|migration| {
                migration.tenant_id == *tenant_id && !migration.phase.is_terminal()
            })
            .collect();
        let mut active_tasks = active
            .iter()
            .map(|migration| migration.task_id.clone())
            .collect::<BTreeSet<_>>();
        let mut active_migrations = active.len();
        if let Some(task_id) = extra_resumed_source_task {
            // m3-mutation:reverse-source-occupancy
            active_migrations += 1;
            active_tasks.insert(task_id.clone());
        }
        (active_migrations, active_tasks.len())
    }

    fn quota_error(
        &self,
        tenant_id: &TenantId,
        operation: &str,
        now: u64,
        state: &AuthorityState,
    ) -> Option<ProtocolError> {
        self.quota_error_with_extra_source(tenant_id, operation, now, state, None)
    }

    fn quota_error_with_extra_source(
        &self,
        tenant_id: &TenantId,
        operation: &str,
        now: u64,
        state: &AuthorityState,
        extra_resumed_source_task: Option<&TaskId>,
    ) -> Option<ProtocolError> {
        let (active_migrations, active_tasks) = Self::tenant_active_occupancy(
            state,
            tenant_id,
            extra_resumed_source_task,
        );
        production::check_quota(
            &self.production.limits,
            active_migrations,
            active_tasks,
            operation,
        )
        .err()
        .map(|mut error| {
            if let Some(details) = error.details.as_object_mut() {
                details.insert("tenant_id".into(), json!(tenant_id));
                details.insert("occurred_at_unix_ms".into(), json!(now));
            }
            error
        })
    }

    fn cleanup_idempotency(
        &self,
        candidate: &mut AuthorityState,
        now: u64,
    ) -> Result<(), ProtocolError> {
        let retention = self.idempotency_retention_ms;
        candidate
            .idempotency
            .retain(|record| now.saturating_sub(record.created_at_unix_ms) < retention);
        let _ = self.cleanup_approval_idempotency(candidate, None, now);
        Ok(())
    }

    /// Scoped wiring of [`approval::ApprovalDomain::cleanup_idempotency`] /
    /// [`approval::ApprovalDomain::release_idempotency`] (docs/17 B5, 30-day
    /// retention after a migration is terminal). A record is only released
    /// when retention has elapsed AND its target migration is terminal (aborted
    /// or superseded by a newer executing migration) with no unresolved
    /// pending approval and no live (`Issued`/`Active`) lease.
    fn cleanup_approval_idempotency(
        &self,
        candidate: &mut AuthorityState,
        tenant_scope: Option<&TenantId>,
        now: u64,
    ) -> BTreeMap<TenantId, usize> {
        let retention = approval::POLICY_DIGEST_RETENTION_MS;
        let migrations = &candidate.migrations;
        let approvals = &candidate.approvals;
        let live_leases: Vec<(TenantId, MigrationId)> = candidate
            .approval_domain
            .leases
            .iter()
            .filter(|lease| {
                matches!(
                    lease.state,
                    approval::LeaseState::Issued | approval::LeaseState::Active
                )
            })
            .map(|lease| (lease.tenant_id.clone(), lease.migration_id.clone()))
            .collect();
        let mut removed_by_tenant: BTreeMap<TenantId, usize> = BTreeMap::new();
        let removed = candidate.approval_domain.release_idempotency(|record| {
            if tenant_scope.is_some_and(|t| record.tenant_id != *t) {
                return false;
            }
            if now.saturating_sub(record.created_at_unix_ms) < retention {
                return false;
            }
            let tenant_id = &record.tenant_id;
            match record.migration_id.as_ref() {
                Some(migration_id) => {
                    let Some(migration) = migrations.iter().find(|entry| {
                        entry.tenant_id == *tenant_id && entry.migration_id == *migration_id
                    }) else {
                        return false;
                    };
                    let has_live_lease = live_leases.iter().any(|(lease_tenant, lease_mig)| {
                        lease_tenant == tenant_id && lease_mig == migration_id
                    });
                    if has_live_lease {
                        return false;
                    }
                    let has_pending_for_task = approvals.iter().any(|approval| {
                        approval.tenant_id == *tenant_id
                            && approval.task_id == migration.task_id
                            && approval_is_unresolved_pending(approval)
                    });
                    if has_pending_for_task {
                        return false;
                    }
                    if migration.phase == MigrationPhase::Aborted {
                        return true;
                    }
                    // Superseded only when another migration for the same task
                    // is executing at a strictly higher epoch.
                    migrations.iter().any(|other| {
                        other.tenant_id == *tenant_id
                            && other.task_id == migration.task_id
                            && other.migration_id != *migration_id
                            && matches!(
                                other.phase,
                                MigrationPhase::Committed | MigrationPhase::Resumed
                            )
                            && other.owner.execution_epoch > migration.owner.execution_epoch
                    })
                }
                None => {
                    // Legacy record without migration_id: release only when
                    // the whole tenant is quiescent.
                    let has_active_migration = migrations.iter().any(|entry| {
                        entry.tenant_id == *tenant_id && entry.phase != MigrationPhase::Aborted
                    });
                    let has_pending = approvals.iter().any(|approval| {
                        approval.tenant_id == *tenant_id
                            && approval_is_unresolved_pending(approval)
                    });
                    let has_live_lease = live_leases
                        .iter()
                        .any(|(lease_tenant, _)| lease_tenant == tenant_id);
                    !has_active_migration && !has_pending && !has_live_lease
                }
            }
        });
        for record in removed {
            *removed_by_tenant.entry(record.tenant_id).or_insert(0) += 1;
        }
        for (tenant_id, count) in &removed_by_tenant {
            Self::audit_apply(
                candidate,
                tenant_id,
                "authority.cleanup",
                None,
                None,
                "approval_idempotency_cleanup",
                format!(
                    "released {count} terminal approval idempotency record(s) past {retention}ms retention"
                ),
                now,
            );
        }
        removed_by_tenant
    }

    /// Returns the stored response for an exact replay, or `idempotency_conflict`
    /// for the same key with different request content. `None` means proceed.
    fn idempotency_lookup(
        &mut self,
        tenant_id: &TenantId,
        key: Option<&IdempotencyKey>,
        operation: &str,
        fingerprint: &str,
        migration_id: Option<&MigrationId>,
        actor: &str,
        now: u64,
    ) -> Result<Option<Value>, ProtocolError> {
        let Some(key) = key else {
            return Ok(None);
        };
        let existing = self
            .state
            .idempotency
            .iter()
            .find(|record| record.tenant_id == *tenant_id && record.key == *key)
            .cloned();
        if let Some(existing) = existing {
            if existing.operation != operation || existing.request_fingerprint != fingerprint {
                let error = ProtocolError::conflict(
                    "idempotency_conflict",
                    "idempotency key conflicts with a different request",
                );
                self.audit_reject_only(
                    tenant_id,
                    actor,
                    None,
                    migration_id,
                    operation,
                    &error,
                    now,
                )?;
                return Err(error);
            }
            return Ok(Some(existing.response));
        }
        Ok(None)
    }

    fn remember_idempotency(
        &self,
        candidate: &mut AuthorityState,
        tenant_id: &TenantId,
        key: Option<&IdempotencyKey>,
        operation: &str,
        fingerprint: &str,
        migration_id: Option<&MigrationId>,
        response: &Value,
        now: u64,
    ) {
        let Some(key) = key else {
            return;
        };
        candidate.idempotency.push(IdempotencyRecord {
            tenant_id: tenant_id.clone(),
            key: key.clone(),
            operation: operation.to_owned(),
            request_fingerprint: fingerprint.to_owned(),
            migration_id: migration_id.cloned(),
            response: response.clone(),
            created_at_unix_ms: now,
        });
    }

    // -----------------------------------------------------------------------
    // Authentication / runner registration
    // -----------------------------------------------------------------------

    pub fn register_runner(
        &mut self,
        tenant_id: &TenantId,
        runner_id: &RunnerId,
    ) -> Result<(RunnerPrincipal, String), ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let token = crate::random_token("rt");
        let token_hash = hash_token(&token);
        let mut candidate = self.state.clone();
        let incarnation = self.state.incarnation.clone();
        candidate.runner_credentials.push(RunnerCredentialRecord {
            token_hash,
            tenant_id: tenant_id.clone(),
            runner_id: runner_id.clone(),
            incarnation: incarnation.clone(),
            active: true,
            created_at_unix_ms: now,
        });
        if !candidate
            .runner_controls
            .iter()
            .any(|record| record.tenant_id == *tenant_id && record.runner_id == *runner_id)
        {
            candidate.runner_controls.push(RunnerControlRecord {
                tenant_id: tenant_id.clone(),
                runner_id: runner_id.clone(),
                incarnation: incarnation.clone(),
                last_heartbeat_unix_ms: None,
                frozen_since_unix_ms: None,
                requires_reconcile: false,
            });
        }
        Self::audit_apply(
            &mut candidate,
            tenant_id,
            runner_id.as_str(),
            None,
            None,
            "runner_registered",
            "runner control credential issued",
            now,
        );
        self.commit_state(candidate)?;
        Ok((
            RunnerPrincipal {
                tenant_id: tenant_id.clone(),
                runner_id: runner_id.clone(),
                incarnation,
            },
            token,
        ))
    }

    pub fn authenticate_runner(&mut self, token: &str) -> Result<RunnerPrincipal, ProtocolError> {
        let now = self.now();
        let token_hash = hash_token(token);
        let record = self
            .state
            .runner_credentials
            .iter()
            .find(|record| record.token_hash == token_hash)
            .cloned();
        let Some(record) = record else {
            return Err(ProtocolError::runner_credential_rejected());
        };
        let current = record.active && record.incarnation == self.state.incarnation;
        if !current {
            let error = ProtocolError::runner_credential_rejected();
            let _ = self.audit_reject_only(
                &record.tenant_id,
                record.runner_id.as_str(),
                None,
                None,
                "runner_authenticate",
                &error,
                now,
            );
            return Err(error);
        }
        Ok(RunnerPrincipal {
            tenant_id: record.tenant_id,
            runner_id: record.runner_id,
            incarnation: record.incarnation,
        })
    }

    // -----------------------------------------------------------------------
    // External device operations: create / reverse / upload / validate / release / commit / abort
    // -----------------------------------------------------------------------

    pub fn create_migration(
        &mut self,
        device: &DevicePrincipal,
        idempotency_key: Option<&IdempotencyKey>,
        body: CreateMigrationBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                ProtocolError::bad_request("idempotency_key is required for migration create"),
                now,
            );
        };
        Self::ensure_identity_ids(
            &body.task_id,
            &body.execution_id,
            &body.migration_id,
        )?;
        let fingerprint = format!(
            "create_migration:{}:{}",
            body.migration_id,
            serde_json::to_string(&body).unwrap_or_default()
        );
        if let Some(replay) = self.idempotency_lookup(
            &device.tenant_id,
            Some(key),
            "create_migration",
            &fingerprint,
            Some(&body.migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        if !valid_sha256(&body.image_digest) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                ProtocolError::new(
                    "invalid_image_digest",
                    400,
                    "image digest must be a pinned sha256",
                    false,
                    json!({}),
                ),
                now,
            );
        }
        if body.source_epoch == 0 || body.policy_version == 0 {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                ProtocolError::new(
                    "invalid_create_fields",
                    400,
                    "source_epoch and policy_version must be >= 1",
                    false,
                    json!({}),
                ),
                now,
            );
        }
        let mut candidate = self.state.clone();
        self.cleanup_idempotency(&mut candidate, now)?;
        if Self::index_by_migration(&candidate, &device.tenant_id, &body.migration_id).is_some() {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                ProtocolError::conflict("migration_exists", "migration id already exists"),
                now,
            );
        }
        if let Some(active) = candidate.migrations.iter().find(|migration| {
            migration.tenant_id == device.tenant_id
                && migration.execution_id == body.execution_id
                && !migration.phase.is_terminal()
        }) {
            let existing_id = active.migration_id.clone();
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                ProtocolError::conflict_details(
                    "active_migration_exists",
                    format!("execution already has active migration {existing_id}"),
                    json!({"active_migration_id": existing_id}),
                ),
                now,
            );
        }
        if let Some(error) =
            self.quota_error(&device.tenant_id, "create_migration", now, &candidate)
        {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&body.migration_id),
                "create_migration",
                error,
                now,
            );
        }
        let source_owner = ExecutionOwner {
            kind: OwnerKind::LocalRunner,
            runner_id: body.source_runner_id.clone(),
            attempt_id: body.source_attempt_id.clone(),
            execution_epoch: body.source_epoch,
        };
        let migration = AuthorityMigration {
            tenant_id: device.tenant_id.clone(),
            task_id: body.task_id.clone(),
            execution_id: body.execution_id.clone(),
            migration_id: body.migration_id.clone(),
            direction: Direction::Forward,
            phase: MigrationPhase::Preparing,
            review_origin: None,
            state_version: 1,
            source_owner: source_owner.clone(),
            owner: source_owner.clone(),
            target_kind: OwnerKind::RemoteRunner,
            target_runner_id: body.target_runner_id.clone(),
            target_attempt_id: body.target_attempt_id.clone(),
            platform_instance_id: body.platform_instance_id.clone(),
            image_digest: body.image_digest.clone(),
            policy_version: body.policy_version,
            manifest_digest: None,
            package_verified: false,
            upload_id: None,
            ready_credential: None,
            source_release: None,
            commit: None,
            start_intent: None,
            _legacy_recovery_credential: None,
            needs_review_reason: None,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        candidate.migrations.push(migration);
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&body.migration_id),
            "create_migration",
            "execution-right transaction created",
            now,
        );
        let view = Self::migration_view(
            candidate
                .migrations
                .last()
                .expect("just pushed migration"),
        );
        let response = json!({"migration": view});
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &body.task_id,
            &body.execution_id,
            &body.source_attempt_id,
            body.source_epoch,
            "migration_created",
            json!({"migration_id": body.migration_id, "phase": "preparing"}),
            now,
        );
        self.remember_idempotency(
            &mut candidate,
            &device.tenant_id,
            Some(key),
            "create_migration",
            &fingerprint,
            Some(&body.migration_id),
            &response,
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn reverse_migration(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        idempotency_key: Option<&IdempotencyKey>,
        body: ReverseMigrationBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                ProtocolError::bad_request("idempotency_key is required for reverse migration"),
                now,
            );
        };
        let fingerprint = format!(
            "reverse_migration:{}:{}:{}",
            task_id,
            body.migration_id,
            serde_json::to_string(&body).unwrap_or_default()
        );
        if let Some(replay) = self.idempotency_lookup(
            &device.tenant_id,
            Some(key),
            "reverse_migration",
            &fingerprint,
            Some(&body.migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        if !valid_sha256(&body.image_digest) || body.policy_version == 0 {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                ProtocolError::new(
                    "invalid_create_fields",
                    400,
                    "reverse migration needs a pinned image digest and policy_version >= 1",
                    false,
                    json!({}),
                ),
                now,
            );
        }
        let Some(current_index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let current = self.state.migrations[current_index].clone();
        if current.phase != MigrationPhase::Resumed || current.owner.kind != OwnerKind::RemoteRunner
        {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                ProtocolError::conflict_details(
                    "reverse_not_ready",
                    "reverse migration requires a confirmed remote owner (Resumed)",
                    json!({"phase": current.phase}),
                ),
                now,
            );
        }
        if Self::index_by_migration(&self.state, &device.tenant_id, &body.migration_id).is_some() {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                ProtocolError::conflict("migration_exists", "migration id already exists"),
                now,
            );
        }
        let mut candidate = self.state.clone();
        self.cleanup_idempotency(&mut candidate, now)?;
        if let Some(error) = self.quota_error_with_extra_source(
            &device.tenant_id,
            "reverse_migration",
            now,
            &candidate,
            Some(task_id),
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&body.migration_id),
                "reverse_migration",
                error,
                now,
            );
        }
        let source_owner = current.owner.clone();
        let migration = AuthorityMigration {
            tenant_id: device.tenant_id.clone(),
            task_id: task_id.clone(),
            execution_id: current.execution_id.clone(),
            migration_id: body.migration_id.clone(),
            direction: Direction::Reverse,
            phase: MigrationPhase::Preparing,
            review_origin: None,
            state_version: 1,
            source_owner: source_owner.clone(),
            owner: source_owner,
            target_kind: OwnerKind::LocalRunner,
            target_runner_id: body.target_runner_id.clone(),
            target_attempt_id: body.target_attempt_id.clone(),
            platform_instance_id: body.platform_instance_id.clone(),
            image_digest: body.image_digest.clone(),
            policy_version: body.policy_version,
            manifest_digest: None,
            package_verified: false,
            upload_id: None,
            ready_credential: None,
            source_release: None,
            commit: None,
            start_intent: None,
            _legacy_recovery_credential: None,
            needs_review_reason: None,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        };
        candidate.migrations.push(migration);
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(task_id),
            Some(&body.migration_id),
            "reverse_migration",
            "reverse execution-right transaction created from latest state",
            now,
        );
        let view = Self::migration_view(candidate.migrations.last().unwrap());
        let response = json!({"migration": view});
        self.remember_idempotency(
            &mut candidate,
            &device.tenant_id,
            Some(key),
            "reverse_migration",
            &fingerprint,
            Some(&body.migration_id),
            &response,
            now,
        );
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            task_id,
            &current.execution_id,
            &current.owner.attempt_id,
            current.owner.execution_epoch,
            "reverse_migration_created",
            json!({"migration_id": body.migration_id}),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn create_upload(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        body: CreateUploadBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "create_upload",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if !valid_sha256(&body.manifest_digest) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "create_upload",
                ProtocolError::new(
                    "invalid_digest",
                    400,
                    "manifest digest must be a pinned sha256",
                    false,
                    json!({}),
                ),
                now,
            );
        }
        if body.total_size == 0 || body.total_size > MAX_PACKAGE_SIZE {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "create_upload",
                ProtocolError::new(
                    "upload_size_invalid",
                    413,
                    format!("upload size must be 1..={MAX_PACKAGE_SIZE}"),
                    false,
                    json!({"max": MAX_PACKAGE_SIZE}),
                ),
                now,
            );
        }
        if !matches!(
            migration.phase,
            MigrationPhase::Preparing
                | MigrationPhase::Quiescing
                | MigrationPhase::Exporting
                | MigrationPhase::Validating
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "create_upload",
                ProtocolError::conflict_details(
                    "invalid_phase",
                    "uploads are only accepted before Ready",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if let Some(existing) = &migration.manifest_digest {
            if existing != &body.manifest_digest {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "create_upload",
                    ProtocolError::conflict(
                        "manifest_mismatch",
                        "upload manifest digest differs from the bound package digest",
                    ),
                    now,
                );
            }
        }
        let upload_id: UploadId = new_id("upl");
        let upload_dir = self.upload_dir(&upload_id);
        if let Err(error) = crate::create_private_dir(&upload_dir) {
            return Err(ProtocolError::persistence_failed(error.to_string()));
        }
        let mut candidate = self.state.clone();
        let task_id = {
            let migration = &mut candidate.migrations[index];
            if migration.manifest_digest.is_none() {
                migration.manifest_digest = Some(body.manifest_digest.clone());
                migration.updated_at_unix_ms = now;
            }
            migration.task_id.clone()
        };
        candidate.uploads.push(UploadSession {
            upload_id: upload_id.clone(),
            tenant_id: device.tenant_id.clone(),
            migration_id: migration_id.clone(),
            manifest_digest: body.manifest_digest.clone(),
            total_size: body.total_size,
            chunks: Vec::new(),
            completed: false,
            created_at_unix_ms: now,
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&task_id),
            Some(migration_id),
            "create_upload",
            format!("upload {upload_id} bound to manifest digest"),
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "upload_id": upload_id,
            "manifest_digest": body.manifest_digest,
            "total_size": body.total_size,
            "chunk_size": UPLOAD_CHUNK_SIZE,
            "completed": false,
        }))
    }

    fn find_upload_index(
        &self,
        tenant_id: &TenantId,
        migration_id: &MigrationId,
        upload_id: &UploadId,
    ) -> Option<usize> {
        self.state.uploads.iter().position(|upload| {
            upload.tenant_id == *tenant_id
                && upload.migration_id == *migration_id
                && upload.upload_id == *upload_id
        })
    }

    pub fn put_chunk(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        upload_id: &UploadId,
        index: u64,
        bytes: &[u8],
        claimed_digest: Option<&str>,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(migration_index) =
            Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "put_chunk",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let task_id = self.state.migrations[migration_index].task_id.clone();
        let Some(upload_index) = self.find_upload_index(&device.tenant_id, migration_id, upload_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::not_found("upload_not_found", "upload not found"),
                now,
            );
        };
        let upload = self.state.uploads[upload_index].clone();
        if upload.completed {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::conflict("upload_already_completed", "upload is already complete"),
                now,
            );
        }
        if index >= MAX_CHUNKS as u64 {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::new(
                    "chunk_index_out_of_bounds",
                    400,
                    format!("chunk index must be < {MAX_CHUNKS}"),
                    false,
                    json!({}),
                ),
                now,
            );
        }
        if bytes.is_empty() || bytes.len() > UPLOAD_CHUNK_SIZE {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::new(
                    "chunk_size_invalid",
                    400,
                    format!("chunk length must be 1..={UPLOAD_CHUNK_SIZE}"),
                    false,
                    json!({}),
                ),
                now,
            );
        }
        let offset = index
            .checked_mul(UPLOAD_CHUNK_SIZE as u64)
            .ok_or_else(|| ProtocolError::bad_request("chunk offset overflow"))?;
        if offset + bytes.len() as u64 > upload.total_size {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::new(
                    "chunk_out_of_bounds",
                    400,
                    "chunk exceeds declared upload size",
                    false,
                    json!({"offset": offset, "total_size": upload.total_size}),
                ),
                now,
            );
        }
        let digest = sha256_tag(bytes);
        if let Some(claimed) = claimed_digest {
            if !valid_sha256(claimed) || claimed != digest {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&task_id),
                    Some(migration_id),
                    "put_chunk",
                    ProtocolError::conflict("chunk_hash_mismatch", "chunk digest does not match bytes"),
                    now,
                );
            }
        }
        let record = ChunkRecord {
            index,
            offset,
            len: bytes.len() as u64,
            digest: digest.clone(),
        };
        if let Some(existing) = upload.chunks.iter().find(|chunk| chunk.index == index) {
            if existing.offset == record.offset
                && existing.len == record.len
                && existing.digest == record.digest
            {
                return Ok(json!({
                    "upload_id": upload_id,
                    "index": index,
                    "offset": offset,
                    "digest": digest,
                    "replayed": true,
                }));
            }
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "put_chunk",
                ProtocolError::conflict(
                    "chunk_conflict",
                    "chunk index already holds different content",
                ),
                now,
            );
        }
        let dir = self.upload_dir(upload_id);
        if let Err(error) = crate::create_private_dir(&dir) {
            return Err(ProtocolError::persistence_failed(error.to_string()));
        }
        let chunk_path = dir.join(format!("chunk-{index}.bin"));
        let tmp_path = dir.join(format!("chunk-{index}.tmp"));
        {
            use std::io::Write;
            let mut file = match crate::private_file_options().create(true).truncate(true).open(&tmp_path) {
                Ok(file) => file,
                Err(error) => return Err(ProtocolError::persistence_failed(error.to_string())),
            };
            if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ProtocolError::persistence_failed(error.to_string()));
            }
        }
        if let Err(error) = std::fs::rename(&tmp_path, &chunk_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ProtocolError::persistence_failed(error.to_string()));
        }
        let mut candidate = self.state.clone();
        candidate.uploads[upload_index].chunks.push(record.clone());
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&task_id),
            Some(migration_id),
            "put_chunk",
            format!("chunk {index} stored"),
            now,
        );
        if let Err(error) = self.commit_state(candidate) {
            let _ = std::fs::remove_file(&chunk_path);
            return Err(error);
        }
        Ok(json!({
            "upload_id": upload_id,
            "index": index,
            "offset": offset,
            "digest": digest,
            "replayed": false,
        }))
    }

    pub fn complete_upload(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        upload_id: &UploadId,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(migration_index) =
            Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "complete_upload",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let task_id = self.state.migrations[migration_index].task_id.clone();
        let Some(upload_index) = self.find_upload_index(&device.tenant_id, migration_id, upload_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "complete_upload",
                ProtocolError::not_found("upload_not_found", "upload not found"),
                now,
            );
        };
        let upload = self.state.uploads[upload_index].clone();
        if upload.completed {
            return Ok(json!({
                "upload_id": upload_id,
                "completed": true,
                "manifest_digest": upload.manifest_digest,
                "total_size": upload.total_size,
                "replayed": true,
            }));
        }
        let migration = self.state.migrations[migration_index].clone();
        if !matches!(
            migration.phase,
            MigrationPhase::Preparing | MigrationPhase::Quiescing | MigrationPhase::Exporting
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "complete_upload",
                ProtocolError::conflict_details(
                    "invalid_phase",
                    "upload complete is only valid before validation",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let mut chunks = upload.chunks.clone();
        chunks.sort_by_key(|chunk| chunk.index);
        let mut expected_offset = 0u64;
        for (expected_index, chunk) in chunks.iter().enumerate() {
            if chunk.index != expected_index as u64 || chunk.offset != expected_offset {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&task_id),
                    Some(migration_id),
                    "complete_upload",
                    ProtocolError::conflict_details(
                        "upload_incomplete",
                        "upload chunks are missing or not contiguous",
                        json!({"expected_index": expected_index, "found_index": chunk.index}),
                    ),
                    now,
                );
            }
            expected_offset += chunk.len;
        }
        if expected_offset != upload.total_size {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "complete_upload",
                ProtocolError::conflict_details(
                    "upload_incomplete",
                    "upload chunks do not cover the declared size",
                    json!({"covered": expected_offset, "total_size": upload.total_size}),
                ),
                now,
            );
        }
        let dir = self.upload_dir(upload_id);
        let mut bytes = Vec::with_capacity(upload.total_size as usize);
        for chunk in &chunks {
            let path = dir.join(format!("chunk-{}.bin", chunk.index));
            let data = match std::fs::read(&path) {
                Ok(data) => data,
                Err(error) => {
                    return self.reject_audited(
                        &device.tenant_id,
                        actor,
                        Some(&task_id),
                        Some(migration_id),
                        "complete_upload",
                        ProtocolError::persistence_failed(format!(
                            "staged chunk {} missing: {error}",
                            chunk.index
                        )),
                        now,
                    );
                }
            };
            if data.len() as u64 != chunk.len || sha256_tag(&data) != chunk.digest {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&task_id),
                    Some(migration_id),
                    "complete_upload",
                    ProtocolError::conflict(
                        "chunk_hash_mismatch",
                        "staged chunk content no longer matches its recorded digest",
                    ),
                    now,
                );
            }
            bytes.extend_from_slice(&data);
        }
        if sha256_tag(&bytes) != upload.manifest_digest {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "complete_upload",
                ProtocolError::conflict_details(
                    "upload_hash_mismatch",
                    "assembled package digest does not match manifest digest",
                    json!({"expected": upload.manifest_digest}),
                ),
                now,
            );
        }
        // Format check before validate: full category validation runs at
        // validate; complete only rejects non-package bytes.
        let format_ok = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| {
                value
                    .get("schema_version")
                    .and_then(Value::as_u64)
                    .map(|version| version == PACKAGE_SCHEMA_VERSION as u64)
            })
            .unwrap_or(false);
        if !format_ok {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&task_id),
                Some(migration_id),
                "complete_upload",
                ProtocolError::new(
                    "package_rejected",
                    422,
                    "uploaded bytes are not a supported handoff package",
                    false,
                    json!({"kind": "unsupported_schema_version"}),
                ),
                now,
            );
        }
        let package_path = dir.join("package.bin");
        let tmp_path = dir.join("package.tmp");
        {
            use std::io::Write;
            let mut file = match crate::private_file_options()
                .create(true)
                .truncate(true)
                .open(&tmp_path)
            {
                Ok(file) => file,
                Err(error) => return Err(ProtocolError::persistence_failed(error.to_string())),
            };
            if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ProtocolError::persistence_failed(error.to_string()));
            }
        }
        if let Err(error) = std::fs::rename(&tmp_path, &package_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ProtocolError::persistence_failed(error.to_string()));
        }
        let mut candidate = self.state.clone();
        candidate.uploads[upload_index].completed = true;
        candidate.migrations[migration_index].upload_id = Some(upload_id.clone());
        candidate.migrations[migration_index].manifest_digest = Some(upload.manifest_digest.clone());
        candidate.migrations[migration_index].updated_at_unix_ms = now;
        if candidate.migrations[migration_index].phase == MigrationPhase::Preparing {
            Self::apply_phase(
                &mut candidate,
                migration_index,
                MigrationPhase::Quiescing,
                &device.tenant_id,
                actor,
                "complete_upload",
                "consistent snapshot barrier staged",
                now,
            )?;
        }
        if candidate.migrations[migration_index].phase == MigrationPhase::Quiescing {
            Self::apply_phase(
                &mut candidate,
                migration_index,
                MigrationPhase::Exporting,
                &device.tenant_id,
                actor,
                "complete_upload",
                "package exported and staged",
                now,
            )?;
        }
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&task_id),
            Some(migration_id),
            "complete_upload",
            format!("upload {upload_id} complete; package staged non-executable"),
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "upload_id": upload_id,
            "completed": true,
            "manifest_digest": upload.manifest_digest,
            "total_size": upload.total_size,
            "replayed": false,
        }))
    }

    pub fn validate(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "validate",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if migration.phase == MigrationPhase::Ready {
            if let Some(credential) = &migration.ready_credential {
                return Ok(json!({
                    "migration": Self::migration_view(&migration),
                    "ready_credential": credential,
                    "needs_review": false,
                    "replayed": true,
                    "tool_call_count": 0,
                    "non_retryable_tool_calls": 0,
                }));
            }
        }
        if migration.phase == MigrationPhase::NeedsReview
            && migration.needs_review_reason.is_some()
        {
            return Ok(json!({
                "migration": Self::migration_view(&migration),
                "ready_credential": Value::Null,
                "needs_review": true,
                "reason": migration.needs_review_reason,
                "replayed": true,
                "tool_call_count": 0,
                "non_retryable_tool_calls": 0,
            }));
        }
        if !matches!(
            migration.phase,
            MigrationPhase::Exporting | MigrationPhase::Validating
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "validate",
                ProtocolError::conflict_details(
                    "invalid_phase",
                    "validate requires a completed upload in Exporting/Validating",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let Some(upload_id) = migration.upload_id.clone() else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "validate",
                ProtocolError::conflict("upload_not_ready", "no completed upload for migration"),
                now,
            );
        };
        let Some(upload_index) =
            self.find_upload_index(&device.tenant_id, migration_id, &upload_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "validate",
                ProtocolError::conflict("upload_not_ready", "completed upload is missing"),
                now,
            );
        };
        if !self.state.uploads[upload_index].completed {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "validate",
                ProtocolError::conflict("upload_not_ready", "upload has not completed"),
                now,
            );
        }
        let package_path = self.upload_dir(&upload_id).join("package.bin");
        let bytes = match std::fs::read(&package_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "validate",
                    ProtocolError::persistence_failed(format!(
                        "staged package unreadable: {error}"
                    )),
                    now,
                );
            }
        };
        let validation = match package::validate_package_bytes(&bytes) {
            Ok(validation) => validation,
            Err(rejection) => {
                return self.reject_package(
                    device,
                    actor,
                    &migration,
                    migration_id,
                    &rejection,
                    now,
                );
            }
        };
        if validation.package.policy.policy_version != migration.policy_version {
            let rejection = PackageRejection {
                kind: package::RejectionKind::InvalidCategoryContent,
                category: Some("policy".into()),
                message: format!(
                    "policy version {} does not match transaction policy version {}",
                    validation.package.policy.policy_version, migration.policy_version
                ),
                detail: Some("policy_version_mismatch".into()),
            };
            return self.reject_package(
                device,
                actor,
                &migration,
                migration_id,
                &rejection,
                now,
            );
        }
        let reject_invalid = |message: String, detail: Option<&str>| PackageRejection {
            kind: package::RejectionKind::InvalidCategoryContent,
            category: Some("policy".into()),
            message: if let Some(detail) = detail {
                format!("{message} (details: {detail})")
            } else {
                message
            },
            detail: detail.map(str::to_owned),
        };
        let Some(raw_policy) = &validation.package.policy.approval_policy else {
            let rejection = reject_invalid(
                "approval_policy is required in M1 packages".into(),
                Some("missing_approval_policy"),
            );
            return self.reject_package(
                device,
                actor,
                &migration,
                migration_id,
                &rejection,
                now,
            );
        };
        let parsed_policy = {
            let raw_bytes = match serde_json::to_vec(raw_policy) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let rejection = reject_invalid("approval_policy is not valid JSON".into(), None);
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
            };
            let policy = match approval::parse_bounded_policy(&raw_bytes) {
                Ok(policy) => policy,
                Err(error) => {
                    let rejection = reject_invalid(
                        error.message.clone(),
                        Some(error.detail),
                    );
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
            };
            let digest = match approval::policy_digest(&policy) {
                Ok(digest) => digest,
                Err(error) => {
                    let rejection = reject_invalid(error.message.clone(), Some(error.detail));
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
            };
            if validation.package.policy.digest != digest {
                let rejection = reject_invalid(
                    "policy digest does not match canonical approval_policy digest".into(),
                    Some("digest_mismatch"),
                );
                return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
            }
            let Some(profile) = self
                .state
                .approval_domain
                .egress_profile(&policy.network.egress_profile_id)
            else {
                let rejection = reject_invalid(
                    "network.egress_profile_id is not a registered profile".into(),
                    Some("network_binding_invalid"),
                );
                return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
            };
            if profile.policy_digest != policy.network.egress_policy_digest {
                let rejection = reject_invalid(
                    "network.egress_policy_digest does not match registered profile digest".into(),
                    Some("network_binding_invalid"),
                );
                return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
            }
            if let Some(existing) = self
                .state
                .approval_domain
                .policy_for(&device.tenant_id, migration_id)
            {
                if migration.policy_version < existing.policy_version {
                    let rejection = reject_invalid(
                        "approval policy version must be monotonic".into(),
                        Some("policy_version_regression"),
                    );
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
                if migration.policy_version == existing.policy_version
                    && digest != existing.policy_digest
                {
                    let rejection = reject_invalid(
                        "same policy version cannot change approval policy digest".into(),
                        Some("policy_version_frozen"),
                    );
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
                if migration.policy_version > existing.policy_version {
                    if let Err(error) = approval::check_policy_widening(&existing.policy, &policy) {
                        let rejection = reject_invalid(error.message.clone(), Some(error.detail));
                        return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                    }
                }
            }
            // Server-side policy ceiling (docs/17 §3.3 step 5). The declared
            // policy may only equal or tighten the operator-registered
            // tenant/task ceilings: an explicit relaxation is rejected
            // fail-closed (never silently clipped) and audited through the
            // validate rejection below; silence is intersected into the
            // effective policy recorded with the bound policy. Checked after
            // the version/widening rules so their error precedence is kept.
            let ceiling_application = match self
                .state
                .approval_domain
                .folded_ceiling(&device.tenant_id, &migration.task_id)
            {
                Ok(None) => None,
                Ok(Some(folded)) => match approval::apply_policy_ceiling_with_mode(&policy, &folded, self.numeric_cap_mode) {
                    Ok(application) => Some((folded, application)),
                    Err(error) => {
                        let rejection = reject_invalid(error.message.clone(), Some(error.detail));
                        return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                    }
                },
                Err(error) => {
                    let rejection = reject_invalid(error.message.clone(), Some(error.detail));
                    return self.reject_package(device, actor, &migration, migration_id, &rejection, now);
                }
            };
            (policy, digest, profile.lease_begin_supported, ceiling_application)
        };
        let mut candidate = self.state.clone();
        if candidate.migrations[index].phase == MigrationPhase::Exporting {
            Self::apply_phase(
                &mut candidate,
                index,
                MigrationPhase::Validating,
                &device.tenant_id,
                actor,
                "validate",
                "package validation started",
                now,
            )?;
        }
        if validation.needs_review {
            Self::apply_phase(
                &mut candidate,
                index,
                MigrationPhase::NeedsReview,
                &device.tenant_id,
                actor,
                "validate",
                "tool call with effect_confirmed=false requires review",
                now,
            )?;
            candidate.migrations[index].needs_review_reason = Some(
                "tool_call effect_confirmed=false requires human review; non-retryable calls are never replayed"
                    .to_owned(),
            );
            candidate.migrations[index].package_verified = true;
            let view = Self::migration_view(&candidate.migrations[index]);
            let response = json!({
                "migration": view,
                "ready_credential": Value::Null,
                "needs_review": true,
                "reason": candidate.migrations[index].needs_review_reason,
                "replayed": false,
                "tool_call_count": validation.tool_call_count,
                "non_retryable_tool_calls": validation.non_retryable_tool_calls,
            });
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "validate",
                "package valid but effect_confirmed=false events require review",
                now,
            );
            Self::push_event(
                &mut candidate,
                &device.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                &migration.owner.attempt_id,
                migration.owner.execution_epoch,
                "validation_needs_review",
                json!({"migration_id": migration_id}),
                now,
            );
            self.commit_state(candidate)?;
            return Ok(response);
        }
        Self::apply_phase(
            &mut candidate,
            index,
            MigrationPhase::Ready,
            &device.tenant_id,
            actor,
            "validate",
            "package validated with bound credential",
            now,
        )?;
        let policy_digest_value = Some(parsed_policy.1.clone());
        let ceiling_report = ceiling_view(parsed_policy.3.as_ref());
        {
            let (policy, digest, profile_supports_lease_begin, ceiling_application) = &parsed_policy;
            candidate.approval_domain.policies.push(approval::StoredApprovalPolicy {
                tenant_id: device.tenant_id.clone(),
                task_id: migration.task_id.clone(),
                migration_id: migration_id.clone(),
                policy_version: migration.policy_version,
                policy_digest: digest.clone(),
                policy: policy.clone(),
                effective_policy: ceiling_application
                    .as_ref()
                    .map(|(_, application)| application.effective_policy.clone()),
                effective_policy_digest: ceiling_application
                    .as_ref()
                    .map(|(_, application)| application.effective_digest.clone()),
                ceiling_sources: ceiling_application
                    .as_ref()
                    .map(|(folded, _)| folded.sources.clone())
                    .unwrap_or_default(),
                profile_supports_lease_begin: *profile_supports_lease_begin,
                registered_at_unix_ms: now,
            });
        }
        let credential = ReadyCredential {
            credential_version: CREDENTIAL_VERSION,
            credential_id: new_id("cred"),
            migration_id: migration_id.clone(),
            task_id: migration.task_id.clone(),
            target_runner_id: migration.target_runner_id.clone(),
            target_attempt_id: migration.target_attempt_id.clone(),
            platform_instance_id: migration.platform_instance_id.clone(),
            manifest_digest: migration.manifest_digest.clone().unwrap_or_default(),
            image_digest: migration.image_digest.clone(),
            policy_version: migration.policy_version,
            issued_epoch: migration.owner.execution_epoch,
            issued_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(CREDENTIAL_TTL_MS),
            grant_id: None,
            grant_version: None,
            policy_digest: policy_digest_value,
        };
        candidate.credentials.push(StoredReadyCredential {
            tenant_id: device.tenant_id.clone(),
            credential: credential.clone(),
            consumed: false,
            consumed_at_unix_ms: None,
        });
        candidate.migrations[index].ready_credential = Some(credential.clone());
        candidate.migrations[index].package_verified = true;
        let view = Self::migration_view(&candidate.migrations[index]);
        let response = json!({
            "migration": view,
            "ready_credential": credential,
            "needs_review": false,
            "replayed": false,
            "tool_call_count": validation.tool_call_count,
            "non_retryable_tool_calls": validation.non_retryable_tool_calls,
            "policy_ceiling": ceiling_report,
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "validate",
            if parsed_policy.3.is_some() {
                format!(
                    "package accepted; Ready credential issued; policy ceiling applied: {}",
                    ceiling_report["tightened_by"]
                )
            } else {
                "package accepted; Ready credential issued".to_owned()
            },
            now,
        );
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &migration.owner.attempt_id,
            migration.owner.execution_epoch,
            "validated_ready",
            json!({"migration_id": migration_id}),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    fn reject_package(
        &mut self,
        device: &DevicePrincipal,
        actor: &str,
        migration: &AuthorityMigration,
        migration_id: &MigrationId,
        rejection: &PackageRejection,
        now: u64,
    ) -> Result<Value, ProtocolError> {
        let error = ProtocolError::package_rejected(rejection);
        self.reject_audited(
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "validate",
            error,
            now,
        )
    }

    pub fn source_release(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
        body: SourceReleaseBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let fingerprint = format!(
            "source_release:{}:{}",
            migration_id,
            serde_json::to_string(&body).unwrap_or_default()
        );
        if let Some(replay) = self.idempotency_lookup(
            &device.tenant_id,
            idempotency_key,
            "source_release",
            &fingerprint,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "source_release",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if migration.phase != MigrationPhase::Ready {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                ProtocolError::conflict_details(
                    "not_source_releasable",
                    "source release requires Ready",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let invalid = |reason: &str, details: Value| {
            ProtocolError::conflict_details(
                "source_release_invalid",
                format!("source-release evidence rejected: {reason}"),
                details,
            )
        };
        if !valid_sha256(&body.stop_proof_digest) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                invalid(
                    "stop proof digest must be a pinned sha256",
                    json!({"field": "stop_proof_digest"}),
                ),
                now,
            );
        }
        if body.source_runner_id != migration.source_owner.runner_id {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                invalid(
                    "source runner identity does not match registered source owner",
                    json!({"field": "source_runner_id"}),
                ),
                now,
            );
        }
        if body.source_epoch != migration.source_owner.execution_epoch {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                invalid(
                    "source epoch does not match current owner epoch",
                    json!({"field": "source_epoch"}),
                ),
                now,
            );
        }
        if migration.manifest_digest.as_deref() != Some(body.manifest_digest.as_str()) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                invalid(
                    "manifest digest does not match uploaded/validated package",
                    json!({"field": "manifest_digest"}),
                ),
                now,
            );
        }
        if self
            .state
            .used_stop_proofs
            .iter()
            .any(|proof| proof == &body.stop_proof_digest)
        {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "source_release",
                ProtocolError::conflict(
                    "source_release_replayed",
                    "stop proof digest was already used for a source release",
                ),
                now,
            );
        }
        let mut candidate = self.state.clone();
        candidate.used_stop_proofs.push(body.stop_proof_digest.clone());
        candidate.migrations[index].source_release = Some(SourceReleaseRecord {
            source_runner_id: body.source_runner_id.clone(),
            source_epoch: body.source_epoch,
            manifest_digest: body.manifest_digest.clone(),
            stop_proof_digest: body.stop_proof_digest.clone(),
            released_at_unix_ms: now,
        });
        candidate.fences.push(FenceRecord {
            tenant_id: device.tenant_id.clone(),
            task_id: migration.task_id.clone(),
            execution_id: migration.execution_id.clone(),
            migration_id: migration_id.clone(),
            fenced_epoch: migration.source_owner.execution_epoch,
            new_epoch: None,
            state: FenceState::Active,
            reason: "source_released".into(),
            _legacy_recovery_credential_id: None,
            created_at_unix_ms: now,
            unfrozen_at_unix_ms: None,
        });
        Self::apply_phase(
            &mut candidate,
            index,
            MigrationPhase::SourceReleased,
            &device.tenant_id,
            actor,
            "source_release",
            "authenticated source stop proof accepted; persistent fence recorded",
            now,
        )?;
        let view = Self::migration_view(&candidate.migrations[index]);
        let response = json!({"migration": view});
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "source_release",
            "source-release evidence accepted",
            now,
        );
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &migration.source_owner.attempt_id,
            migration.source_owner.execution_epoch,
            "source_released",
            json!({"migration_id": migration_id, "fenced_epoch": migration.source_owner.execution_epoch}),
            now,
        );
        self.remember_idempotency(
            &mut candidate,
            &device.tenant_id,
            idempotency_key,
            "source_release",
            &fingerprint,
            Some(migration_id),
            &response,
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn commit(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
        request_epoch: Option<u64>,
        body: CommitBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "commit",
                ProtocolError::bad_request("idempotency_key is required for commit"),
                now,
            );
        };
        let fingerprint = format!(
            "commit:{}:{}",
            migration_id,
            serde_json::to_string(&body).unwrap_or_default()
        );
        if let Some(replay) = self.idempotency_lookup(
            &device.tenant_id,
            Some(key),
            "commit",
            &fingerprint,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "commit",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if migration.phase == MigrationPhase::Aborted {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "commit",
                ProtocolError::conflict_details(
                    "not_committable",
                    "migration was aborted; commit rejected",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            let replay_code = if self
                .state
                .credentials
                .iter()
                .any(|stored| stored.credential.credential_id == body.ready_credential.credential_id && stored.consumed)
            {
                "credential_replayed"
            } else {
                "not_committable"
            };
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "commit",
                ProtocolError::conflict_details(
                    replay_code,
                    "migration is already committed",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if migration.phase != MigrationPhase::SourceReleased {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "commit",
                ProtocolError::conflict_details(
                    "not_committable",
                    "commit requires SourceReleased",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if let Err(error) = self.validate_commit_credential(
            &device.tenant_id,
            migration_id,
            &migration,
            request_epoch,
            &body.ready_credential,
            now,
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "commit",
                error,
                now,
            );
        }
        let policy_binding = self
            .state
            .approval_domain
            .policy_for(&device.tenant_id, migration_id)
            .cloned();
        let mut redeemed_grant: Option<(usize, String, u64, String)> = None;
        if let Some(policy) = &policy_binding {
            if body.ready_credential.policy_digest.as_deref() != Some(policy.policy_digest.as_str())
            {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "commit",
                    ProtocolError::conflict_details(
                        "credential_invalid",
                        "ready credential is not bound to the current approval policy digest",
                        json!({"reason": "policy_digest_mismatch"}),
                    ),
                    now,
                );
            }
            let mut candidate = self.state.clone();
            match approval::check_grant_redemption(
                &mut candidate.approval_domain,
                &device.tenant_id,
                &migration.task_id,
                migration_id,
                false,
                migration.policy_version,
                &policy.policy_digest,
                now,
            ) {
                Ok(index) => {
                    let grant = &candidate.approval_domain.grants[index];
                    let mismatch = if body.grant_id.as_deref() != Some(grant.grant_id.as_str()) {
                        Some("grant_missing")
                    } else if body.grant_version != Some(grant.grant_version) {
                        Some("stale_grant_version")
                    } else {
                        None
                    };
                    if let Some(reason) = mismatch {
                        let error = ProtocolError::conflict_details(
                            "grant_redeem_rejected",
                            format!("grant redemption rejected: {reason}"),
                            json!({"reason": reason, "grant_rejected": true}),
                        );
                        Self::audit_push(
                            &mut candidate,
                            &device.tenant_id,
                            actor,
                            Some(&migration.task_id),
                            Some(migration_id),
                            "grant_redeem_rejected",
                            AuditOutcome::Rejected(error.code.clone()),
                            format!("reason={reason}"),
                            now,
                        );
                        self.commit_state(candidate)?;
                        return Err(error);
                    }
                    redeemed_grant = Some((
                        index,
                        grant.grant_id.clone(),
                        grant.grant_version,
                        grant.policy_digest.clone(),
                    ));
                }
                Err(reject) => {
                    let error = ProtocolError::conflict_details(
                        "grant_redeem_rejected",
                        format!("grant redemption rejected: {}", reject.reason()),
                        json!({"reason": reject.reason(), "grant_rejected": true}),
                    );
                    Self::audit_push(
                        &mut candidate,
                        &device.tenant_id,
                        actor,
                        Some(&migration.task_id),
                        Some(migration_id),
                        "grant_redeem_rejected",
                        AuditOutcome::Rejected(error.code.clone()),
                        format!("reason={}", reject.reason()),
                        now,
                    );
                    self.commit_state(candidate)?;
                    return Err(error);
                }
            }
        }
        let old_epoch = migration.owner.execution_epoch;
        let new_epoch = old_epoch
            .checked_add(1)
            .ok_or_else(|| ProtocolError::conflict("epoch_overflow", "execution epoch overflow"))?;
        let old_owner = migration.owner.clone();
        let new_owner = ExecutionOwner {
            kind: migration.target_kind,
            runner_id: migration.target_runner_id.clone(),
            attempt_id: migration.target_attempt_id.clone(),
            execution_epoch: new_epoch,
        };
        let intent_id: IntentId = new_id("intent");
        let manifest_digest = migration.manifest_digest.clone().unwrap_or_default();
        let mut candidate = self.state.clone();
        self.cleanup_idempotency(&mut candidate, now)?;
        if let Some((grant_index, grant_id, grant_version, policy_digest)) = redeemed_grant.clone() {
            approval::redeem_grant(
                &mut candidate.approval_domain,
                grant_index,
                &new_owner.attempt_id,
                new_epoch,
                now,
            )
            .map_err(|error| ProtocolError::conflict(error.code, error.message))?;
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_redeemed",
                format!(
                    "grant {grant_id} v{grant_version} redeemed for attempt {} epoch {new_epoch}",
                    new_owner.attempt_id
                ),
                now,
            );
            Self::push_event(
                &mut candidate,
                &device.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                &new_owner.attempt_id,
                new_epoch,
                "grant_redeemed",
                json!({
                    "grant_id": grant_id,
                    "grant_version": grant_version,
                    "attempt_id": new_owner.attempt_id,
                    "execution_epoch": new_epoch,
                    "policy_digest": policy_digest,
                }),
                now,
            );
            let _ = policy_digest;
        }
        // Consume credential first (borrow check safe).
        if let Some(stored) = candidate
            .credentials
            .iter_mut()
            .find(|stored| {
                stored.tenant_id == device.tenant_id
                    && stored.credential.credential_id == body.ready_credential.credential_id
            })
        {
            stored.consumed = true;
            stored.consumed_at_unix_ms = Some(now);
        }
        let migration_mut = &mut candidate.migrations[index];
        migration_mut.commit = Some(CommitRecord {
            old_owner,
            new_owner: new_owner.clone(),
            old_epoch,
            new_epoch,
            committed_at_unix_ms: now,
            credential_id: body.ready_credential.credential_id.clone(),
            start_intent_id: intent_id.clone(),
            manifest_digest: manifest_digest.clone(),
            grant_id: redeemed_grant.as_ref().map(|(_, id, _, _)| id.clone()),
            grant_version: redeemed_grant.as_ref().map(|(_, _, version, _)| *version),
            policy_digest: redeemed_grant
                .as_ref()
                .map(|(_, _, _, digest)| digest.clone())
                .or_else(|| policy_binding.as_ref().map(|policy| policy.policy_digest.clone())),
        });
        migration_mut.owner = new_owner.clone();
        migration_mut.start_intent = Some(StartIntent {
            intent_id: intent_id.clone(),
            migration_id: migration_id.clone(),
            task_id: migration.task_id.clone(),
            execution_id: migration.execution_id.clone(),
            runner_id: new_owner.runner_id.clone(),
            attempt_id: new_owner.attempt_id.clone(),
            platform_instance_id: migration.platform_instance_id.clone(),
            execution_epoch: new_epoch,
            manifest_digest: manifest_digest.clone(),
            issued_at_unix_ms: now,
            state: StartIntentState::Issued,
            claimed_at_unix_ms: None,
            confirmed_at_unix_ms: None,
        });
        // Fence is updated in the same durable transaction as owner/epoch.
        if let Some(fence) = candidate.fences.iter_mut().find(|fence| {
            fence.tenant_id == device.tenant_id
                && fence.migration_id == *migration_id
                && fence.fenced_epoch == old_epoch
                && fence.state == FenceState::Active
        }) {
            fence.new_epoch = Some(new_epoch);
            fence.reason = "superseded_by_new_epoch".into();
        } else {
            candidate.fences.push(FenceRecord {
                tenant_id: device.tenant_id.clone(),
                task_id: migration.task_id.clone(),
                execution_id: migration.execution_id.clone(),
                migration_id: migration_id.clone(),
                fenced_epoch: old_epoch,
                new_epoch: Some(new_epoch),
                state: FenceState::Active,
                reason: "superseded_by_new_epoch".into(),
                _legacy_recovery_credential_id: None,
                created_at_unix_ms: now,
                unfrozen_at_unix_ms: None,
            });
        }
        Self::apply_phase(
            &mut candidate,
            index,
            MigrationPhase::Committed,
            &device.tenant_id,
            actor,
            "commit",
            "owner/epoch/attempt/platform binding/start intent persisted atomically",
            now,
        )?;
        let view = Self::migration_view(&candidate.migrations[index]);
        let response = json!({"migration": view});
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "commit",
            format!("execution right committed: epoch {old_epoch} -> {new_epoch}"),
            now,
        );
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &new_owner.attempt_id,
            new_epoch,
            "execution_committed",
            json!({
                "migration_id": migration_id,
                "old_epoch": old_epoch,
                "new_epoch": new_epoch,
                "owner": new_owner,
                "start_intent_id": intent_id,
            }),
            now,
        );
        self.remember_idempotency(
            &mut candidate,
            &device.tenant_id,
            Some(key),
            "commit",
            &fingerprint,
            Some(migration_id),
            &response,
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    fn validate_commit_credential(
        &self,
        tenant_id: &TenantId,
        migration_id: &MigrationId,
        migration: &AuthorityMigration,
        request_epoch: Option<u64>,
        credential: &ReadyCredential,
        now: u64,
    ) -> Result<(), ProtocolError> {
        if credential.credential_version != CREDENTIAL_VERSION {
            return Err(ProtocolError::conflict(
                "credential_invalid",
                "unsupported ready credential version",
            ));
        }
        if credential.migration_id != *migration_id || credential.task_id != migration.task_id {
            return Err(ProtocolError::conflict_details(
                "credential_cross_task",
                "ready credential is bound to another migration/task",
                json!({"credential_migration": credential.migration_id, "migration_id": migration_id}),
            ));
        }
        if credential.issued_epoch != migration.owner.execution_epoch
            || request_epoch.is_some_and(|epoch| epoch != migration.owner.execution_epoch)
        {
            return Err(ProtocolError::conflict_details(
                "credential_cross_epoch",
                "ready credential or request epoch does not match current owner epoch",
                json!({
                    "credential_epoch": credential.issued_epoch,
                    "current_epoch": migration.owner.execution_epoch,
                    "request_epoch": request_epoch,
                }),
            ));
        }
        let stored = self
            .state
            .credentials
            .iter()
            .find(|stored| {
                stored.tenant_id == *tenant_id
                    && stored.credential.credential_id == credential.credential_id
            })
            .ok_or_else(|| {
                ProtocolError::conflict("credential_invalid", "ready credential was not issued")
            })?;
        if stored.credential != *credential {
            return Err(ProtocolError::conflict(
                "credential_invalid",
                "ready credential content does not match the issued record",
            ));
        }
        if stored.consumed {
            return Err(ProtocolError::conflict_details(
                "credential_replayed",
                "ready credential was already consumed",
                json!({"credential_id": credential.credential_id}),
            ));
        }
        if now > credential.expires_at_unix_ms {
            return Err(ProtocolError::conflict_details(
                "credential_expired",
                "ready credential has expired",
                json!({"expires_at_unix_ms": credential.expires_at_unix_ms, "now": now}),
            ));
        }
        if credential.manifest_digest != migration.manifest_digest.clone().unwrap_or_default()
            || credential.image_digest != migration.image_digest
            || credential.policy_version != migration.policy_version
            || credential.target_runner_id != migration.target_runner_id
            || credential.target_attempt_id != migration.target_attempt_id
            || credential.platform_instance_id != migration.platform_instance_id
        {
            return Err(ProtocolError::conflict(
                "credential_invalid",
                "ready credential bindings do not match the migration record",
            ));
        }
        Ok(())
    }

    pub fn abort(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "abort",
                ProtocolError::bad_request("idempotency_key is required for abort"),
                now,
            );
        };
        let fingerprint = format!("abort:{migration_id}");
        if let Some(replay) = self.idempotency_lookup(
            &device.tenant_id,
            Some(key),
            "abort",
            &fingerprint,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "abort",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "abort",
                ProtocolError::conflict_details(
                    "not_abortable",
                    "committed migration cannot be aborted; use a reverse migration",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if migration.phase == MigrationPhase::Aborted {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "abort",
                ProtocolError::conflict_details(
                    "not_abortable",
                    "migration is already aborted",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let allowed = migration.phase.allows(migration.review_origin, MigrationPhase::Aborted);
        if !allowed {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "abort",
                ProtocolError::conflict_details(
                    "not_abortable",
                    "migration cannot be aborted from this phase",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let mut candidate = self.state.clone();
        self.cleanup_idempotency(&mut candidate, now)?;
        let abort_barriers = match approval::revoke_grants_for_migration(
            &mut candidate.approval_domain,
            &device.tenant_id,
            &migration.task_id,
            migration_id,
            None,
            None,
            "migration_aborted",
            approval::GrantState::Revoked,
            "migration_aborted",
            now,
            &crate::random_token("barrier"),
        ) {
            Ok(barriers) => barriers,
            Err(error) => {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "abort",
                    approval_protocol_error(error),
                    now,
                );
            }
        };
        Self::apply_phase(
            &mut candidate,
            index,
            MigrationPhase::Aborted,
            &device.tenant_id,
            actor,
            "abort",
            "explicit abort before source release",
            now,
        )?;
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "abort",
            "migration aborted",
            now,
        );
        for barrier in &abort_barriers {
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "revocation_barrier",
                format!(
                    "barrier {} state={:?} pending={:?} fence_at_trigger={}",
                    barrier.barrier_id,
                    barrier.state,
                    barrier.pending_lease_ids,
                    barrier.fence_at_trigger
                ),
                now,
            );
        }
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &migration.source_owner.attempt_id,
            migration.source_owner.execution_epoch,
            "migration_aborted",
            json!({"migration_id": migration_id}),
            now,
        );
        let view = Self::migration_view(&candidate.migrations[index]);
        let response = json!({
            "migration": view,
            "recovery_credential": Value::Null,
            "barriers": abort_barriers.iter().map(barrier_view).collect::<Vec<_>>(),
            "drained": abort_barriers.iter().all(|barrier| barrier.state == approval::BarrierState::Drained),
            "revocation_pending": abort_barriers.iter().any(|barrier| barrier.state == approval::BarrierState::Draining),
        });
        self.remember_idempotency(
            &mut candidate,
            &device.tenant_id,
            Some(key),
            "abort",
            &fingerprint,
            Some(migration_id),
            &response,
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn unfreeze_source(
        &mut self,
        runner: &RunnerPrincipal,
        body: UnfreezeBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let migration_id = body.recovery_credential.migration_id.clone();
        let Some(index) = Self::index_by_migration(&self.state, &runner.tenant_id, &migration_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                None,
                Some(&migration_id),
                "unfreeze_source",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if runner.runner_id != body.source_runner_id {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&migration_id),
                "unfreeze_source",
                ProtocolError::conflict("source_unfreeze_denied", "runner identity mismatch"),
                now,
            );
        }
        if migration.phase != MigrationPhase::Aborted {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&migration_id),
                "unfreeze_source",
                ProtocolError::conflict_details(
                    "source_unfreeze_denied",
                    "source stays frozen unless an authenticated authoritative abort issued a recovery credential",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        // SourceReleased has no abort edge, so no recovery credential is ever
        // issued; unfreeze stays denied and the persistent fence stays active.
        self.reject_audited(
            &runner.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(&migration_id),
            "unfreeze_source",
            ProtocolError::conflict("source_unfreeze_denied", "no recovery credential for migration"),
            now,
        )
    }

    // -----------------------------------------------------------------------
    // External read / task / control session / approval operations
    // -----------------------------------------------------------------------

    pub fn get_migration(
        &self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
    ) -> Result<Value, ProtocolError> {
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return Err(ProtocolError::not_found("migration_not_found", "migration not found"));
        };
        Ok(json!({"migration": Self::migration_view(&self.state.migrations[index])}))
    }

    pub fn get_task(&self, device: &DevicePrincipal, task_id: &TaskId) -> Result<Value, ProtocolError> {
        let Some(index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        };
        let migration = &self.state.migrations[index];
        let cancel = self.state.task_cancels.iter().find(|record| {
            record.tenant_id == device.tenant_id && record.task_id == *task_id
        });
        let active_fences: Vec<u64> = self
            .state
            .fences
            .iter()
            .filter(|fence| {
                fence.tenant_id == device.tenant_id
                    && fence.task_id == *task_id
                    && fence.state == FenceState::Active
            })
            .map(|fence| fence.fenced_epoch)
            .collect();
        Ok(json!({
            "task": {
                "tenant_id": device.tenant_id,
                "task_id": task_id,
                "execution_id": migration.execution_id,
                "latest_migration_id": migration.migration_id,
                "phase": migration.phase,
                "state_version": migration.state_version,
                "owner": migration.owner,
                "execution_epoch": migration.owner.execution_epoch,
                "current_attempt": migration.owner.attempt_id,
                "platform_instance_id": migration.platform_instance_id,
                "start_intent_id": migration.start_intent.as_ref().map(|intent| intent.intent_id.clone()),
                "start_state": migration.start_intent.as_ref().map(|intent| intent.state.as_str()),
                "cancel_state": cancel.map(|record| record.state.as_str()),
                "active_fenced_epochs": active_fences,
                "stream_epoch": stream_epoch_for(task_id),
            }
        }))
    }

    pub fn task_events(
        &self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        after: Option<u64>,
        stream_epoch: Option<&str>,
    ) -> Result<(String, Vec<Value>), ProtocolError> {
        let Some(_) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        };
        let stream = stream_epoch_for(task_id);
        if let Some(requested) = stream_epoch {
            if requested != stream {
                return Err(ProtocolError::conflict(
                    "event_stream_reset",
                    "stream epoch mismatch; reacquire a consistent snapshot",
                ));
            }
        }
        let last = self
            .state
            .events
            .iter()
            .filter(|event| event.tenant_id == device.tenant_id && event.task_id == *task_id)
            .map(|event| event.sequence)
            .max()
            .unwrap_or(0);
        if let Some(after) = after {
            if after > last {
                return Err(ProtocolError::conflict(
                    "event_cursor_ahead",
                    "cursor is ahead of the durable event stream",
                ));
            }
        }
        let events: Vec<Value> = self
            .state
            .events
            .iter()
            .filter(|event| {
                event.tenant_id == device.tenant_id
                    && event.task_id == *task_id
                    && after.is_none_or(|cursor| event.sequence > cursor)
            })
            .map(Self::event_view)
            .collect();
        Ok((stream, events))
    }

    fn event_view(event: &TaskEventRecord) -> Value {
        json!({
            "sequence": event.sequence,
            "event_id": format!("evt_{}", event.sequence),
            "stream_epoch": event.stream_epoch,
            "task_id": event.task_id,
            "execution_id": event.execution_id,
            "attempt_id": event.attempt_id,
            "execution_epoch": event.execution_epoch,
            "type": event.event_type,
            "payload": event.payload,
            "occurred_at_unix_ms": event.occurred_at_unix_ms,
        })
    }

    pub fn post_message(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        text: &str,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                None,
                "post_message",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        if text.is_empty() || text.len() > 64 * 1024 {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                None,
                "post_message",
                ProtocolError::bad_request("message must be 1..=64KiB"),
                now,
            );
        }
        let migration = self.state.migrations[index].clone();
        let mut candidate = self.state.clone();
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            task_id,
            &migration.execution_id,
            &migration.owner.attempt_id,
            migration.owner.execution_epoch,
            "user_message",
            json!({"text": text}),
            now,
        );
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(task_id),
            Some(&migration.migration_id),
            "post_message",
            "user message accepted",
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({"accepted": true}))
    }

    pub fn cancel_task(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        reason: &str,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                None,
                "cancel_task",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        let mut candidate = self.state.clone();
        if let Some(record) = candidate.task_cancels.iter_mut().find(|record| {
            record.tenant_id == device.tenant_id && record.task_id == *task_id
        }) {
            record.state = CancelState::Requested;
            record.execution_epoch = Some(migration.owner.execution_epoch);
            record.attempt_id = Some(migration.owner.attempt_id.clone());
            record.updated_at_unix_ms = now;
        } else {
            candidate.task_cancels.push(TaskCancelRecord {
                tenant_id: device.tenant_id.clone(),
                task_id: task_id.clone(),
                state: CancelState::Requested,
                execution_epoch: Some(migration.owner.execution_epoch),
                attempt_id: Some(migration.owner.attempt_id.clone()),
                requested_at_unix_ms: now,
                updated_at_unix_ms: now,
            });
        }
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            task_id,
            &migration.execution_id,
            &migration.owner.attempt_id,
            migration.owner.execution_epoch,
            "cancel_requested",
            json!({"reason": reason}),
            now,
        );
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(task_id),
            Some(&migration.migration_id),
            "cancel_task",
            "cancel requested (not acknowledged, not exit-confirmed)",
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({"cancel_state": "requested", "acknowledged": false, "exit_confirmed": false}))
    }

    pub fn open_control_session(
        &mut self,
        device: &DevicePrincipal,
        body: OpenControlSessionBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        if body.device_label.is_empty() || body.device_label.len() > 128 {
            return Err(ProtocolError::bad_request("device_label must be 1..=128 bytes"));
        }
        let session_id: evoremote_protocol::ControlSessionId = new_id("cs");
        let mut candidate = self.state.clone();
        candidate.control_sessions.push(ControlSessionRecord {
            session_id: session_id.clone(),
            tenant_id: device.tenant_id.clone(),
            device_id: device.device_id.clone(),
            subject: device.subject.clone(),
            device_label: body.device_label,
            opened_at_unix_ms: now,
            closed_at_unix_ms: None,
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            device.subject.as_str(),
            None,
            None,
            "control_session_open",
            "device service-control session opened",
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({"session_id": session_id, "opened": true}))
    }

    pub fn close_control_session(
        &mut self,
        device: &DevicePrincipal,
        session_id: &evoremote_protocol::ControlSessionId,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(session_index) = self.state.control_sessions.iter().position(|session| {
            session.session_id == *session_id && session.tenant_id == device.tenant_id
        }) else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                None,
                "control_session_close",
                ProtocolError::not_found("control_session_not_found", "control session not found"),
                now,
            );
        };
        let session = self.state.control_sessions[session_index].clone();
        if session.closed_at_unix_ms.is_some() {
            return Ok(json!({"closed": true, "canceled_tasks": [], "preserved_remote_tasks": [], "replayed": true}));
        }
        let mut candidate = self.state.clone();
        candidate.control_sessions[session_index].closed_at_unix_ms = Some(now);
        // Latest migration per task in this tenant.
        let mut seen_tasks = std::collections::BTreeSet::new();
        let mut latest_indices = Vec::new();
        for (index, migration) in candidate.migrations.iter().enumerate().rev() {
            if migration.tenant_id == device.tenant_id
                && seen_tasks.insert(migration.task_id.clone())
            {
                latest_indices.push(index);
            }
        }
        let mut canceled_tasks = Vec::new();
        let mut preserved_remote_tasks = Vec::new();
        for index in latest_indices {
            let migration = candidate.migrations[index].clone();
            let unhanded_local = !migration.phase.source_released()
                && !migration.phase.is_terminal()
                && migration.owner.kind == OwnerKind::LocalRunner;
            if unhanded_local {
                if let Some(record) = candidate.task_cancels.iter_mut().find(|record| {
                    record.tenant_id == device.tenant_id
                        && record.task_id == migration.task_id
                }) {
                    record.state = CancelState::Requested;
                    record.updated_at_unix_ms = now;
                } else {
                    candidate.task_cancels.push(TaskCancelRecord {
                        tenant_id: device.tenant_id.clone(),
                        task_id: migration.task_id.clone(),
                        state: CancelState::Requested,
                        execution_epoch: Some(migration.owner.execution_epoch),
                        attempt_id: Some(migration.owner.attempt_id.clone()),
                        requested_at_unix_ms: now,
                        updated_at_unix_ms: now,
                    });
                }
                Self::push_event(
                    &mut candidate,
                    &device.tenant_id,
                    &migration.task_id,
                    &migration.execution_id,
                    &migration.owner.attempt_id,
                    migration.owner.execution_epoch,
                    "cancel_requested",
                    json!({"reason": "control_session_closed_local_task_55_default", "session_id": session_id}),
                    now,
                );
                Self::audit_apply(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(&migration.migration_id),
                    "control_session_close_local_cancel",
                    "local unhanded task cancel requested on control session exit (#55 default preserved)",
                    now,
                );
                canceled_tasks.push(migration.task_id.clone());
            } else if migration.phase.source_released()
                && matches!(
                    migration.phase,
                    MigrationPhase::Committed | MigrationPhase::Resumed
                )
            {
                Self::audit_apply(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(&migration.migration_id),
                    "control_session_close_remote_preserved",
                    "desktop control session exit does not cancel remote execution",
                    now,
                );
                preserved_remote_tasks.push(migration.task_id.clone());
            }
        }
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            None,
            None,
            "control_session_close",
            "device service-control session closed",
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "closed": true,
            "canceled_tasks": canceled_tasks,
            "preserved_remote_tasks": preserved_remote_tasks,
            "replayed": false,
        }))
    }

    pub fn create_approval(
        &mut self,
        runner: &RunnerPrincipal,
        body: CreateApprovalBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "create_approval",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if migration.owner.runner_id != runner.runner_id
            || migration.owner.attempt_id != body.attempt_id
            || migration.owner.execution_epoch != body.execution_epoch
            || !matches!(
                migration.phase,
                MigrationPhase::Committed | MigrationPhase::Resumed
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                ProtocolError::conflict("second_writer_denied", "runner is not the current owner"),
                now,
            );
        }
        let policy = self
            .state
            .approval_domain
            .policy_for(&runner.tenant_id, &migration.migration_id)
            .cloned();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!(
            "task:{}:migration:{}",
            body.task_id.as_str(),
            migration.migration_id.as_str()
        );
        if policy.is_some() {
            if let Some(replay) = self.approval_idem_lookup(
                &runner.tenant_id,
                actor,
                "approval_create",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                Some(&migration.migration_id),
                actor,
                now,
            )? {
                return Ok(replay);
            }
            if body.idempotency_key.is_none() {
                return self.reject_audited(
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    ProtocolError::bad_request("idempotency_key is required for approval create"),
                    now,
                );
            }
        }
        if self.state.approvals.iter().any(|record| {
            record.tenant_id == runner.tenant_id && record.approval_id == body.approval_id
        }) {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                "approval_create",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                ProtocolError::conflict("approval_exists", "approval id already exists"),
                now,
            );
        }
        if body.expires_at_unix_ms <= now {
            let error = ProtocolError::new(
                "invalid_expires_at",
                400,
                "expires_at_unix_ms must be greater than the current time",
                false,
                json!({
                    "reason": "expires_at_not_in_future",
                    "expires_at_unix_ms": body.expires_at_unix_ms,
                    "now": now,
                }),
            );
            if policy.is_some() {
                return self.reject_approval_audited(
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    "approval_create",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    error,
                    now,
                );
            }
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                error,
                now,
            );
        }
        // Count every unresolved persistent pending record (including legacy
        // state=None unanswered records and expired records not yet closed);
        // expiry does not free a slot until a real closure path runs.
        let active_pending = self
            .state
            .approvals
            .iter()
            .filter(|record| {
                record.tenant_id == runner.tenant_id
                    && record.task_id == body.task_id
                    && record.attempt_id == body.attempt_id
                    && approval_is_unresolved_pending(record)
            })
            .count();
        if active_pending >= MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT {
            let error = ProtocolError::conflict_details(
                "approval_queue_full",
                "attempt already has the maximum number of unresolved pending approval records",
                json!({
                    "active_pending": active_pending,
                    "max_active_pending": MAX_ACTIVE_PENDING_APPROVALS_PER_ATTEMPT,
                    "reason": "approval_queue_full",
                }),
            );
            if policy.is_some() {
                let candidate = self.state.clone();
                return self.reject_candidate(
                    candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    "approval_create",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    error,
                    now,
                );
            }
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                error,
                now,
            );
        }
        let options_fp = approval::sha256_prefixed(
            approval::canonical_json(
                &serde_json::to_value(&body.options).unwrap_or(Value::Null),
            )
            .as_bytes(),
        );
        let mut candidate = self.state.clone();
        if policy.is_some() {
            if let Err(error) = Self::apply_due_grant_expiry(
                &mut candidate,
                &runner.tenant_id,
                &migration,
                actor,
                "create_approval",
                now,
            ) {
                return self.reject_approval_audited(
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    "approval_create",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    error,
                    now,
                );
            }
        }
        if policy.is_none() {
            candidate.approvals.push(ApprovalRecord {
                tenant_id: runner.tenant_id.clone(),
                approval_id: body.approval_id.clone(),
                task_id: body.task_id.clone(),
                attempt_id: body.attempt_id.clone(),
                execution_epoch: body.execution_epoch,
                grant_version: body.grant_version,
                scope: body.scope,
                description: body.description,
                options: body.options.clone(),
                expires_at_unix_ms: body.expires_at_unix_ms,
                answered_option: None,
                answered_at_unix_ms: None,
                state: None,
                decision_kind: None,
                policy_denied: false,
                denial_kind: None,
                details: None,
                options_fingerprint: Some(options_fp.clone()),
                policy_version: None,
                policy_digest: None,
            });
            Self::push_event(
                &mut candidate,
                &runner.tenant_id,
                &body.task_id,
                &migration.execution_id,
                &body.attempt_id,
                body.execution_epoch,
                "approval_requested",
                json!({"approval_id": body.approval_id}),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                "approval requested",
                now,
            );
            self.commit_state(candidate)?;
            return Ok(json!({"approval_id": body.approval_id, "status": "pending"}));
        }
        let policy = policy.expect("policy present");
        let task_disabled = self
            .state
            .task_cancels
            .iter()
            .any(|record| record.tenant_id == runner.tenant_id && record.task_id == body.task_id);
        let request = approval::RuntimeRequest {
            tenant_id: &runner.tenant_id,
            task_id: &body.task_id,
            migration_id: &migration.migration_id,
            attempt_id: &body.attempt_id,
            execution_epoch: body.execution_epoch,
            grant_version: body.grant_version,
            policy_version: policy.policy_version,
            policy_digest: &policy.policy_digest,
            scope: &body.scope,
            options: &body.options,
            now,
        };
        let decision = approval::evaluate_runtime_request(
            &candidate.approval_domain,
            &policy,
            &request,
            task_disabled,
            false,
        );
        let policy_denied = decision
            .details
            .get("policy_denied")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let denial_kind = decision
            .details
            .get("denial_kind")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut record = ApprovalRecord {
            tenant_id: runner.tenant_id.clone(),
            approval_id: body.approval_id.clone(),
            task_id: body.task_id.clone(),
            attempt_id: body.attempt_id.clone(),
            execution_epoch: body.execution_epoch,
            grant_version: body.grant_version,
            scope: body.scope.clone(),
            description: body.description.clone(),
            options: body.options.clone(),
            expires_at_unix_ms: body.expires_at_unix_ms,
            answered_option: None,
            answered_at_unix_ms: None,
            state: Some(decision.state.to_owned()),
            decision_kind: None,
            policy_denied,
            denial_kind: denial_kind.clone(),
            details: Some(decision.details.clone()),
            options_fingerprint: Some(options_fp),
            policy_version: Some(policy.policy_version),
            policy_digest: Some(policy.policy_digest.clone()),
        };
        if decision.state == "approved" {
            let option_id = decision
                .details
                .get("option_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let options = body.options.clone();
            let selected = option_id.as_deref().and_then(|id| {
                options
                    .iter()
                    .find(|option| option.option_id == id)
                    .cloned()
            });
            let Some(selected) = selected else {
                return self.reject_candidate(
                    candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    "approval_create",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    ProtocolError::conflict(
                        "approval_decision_invalid",
                        "approved decision did not resolve to exactly one allow_once option",
                    ),
                    now,
                );
            };
            let grants = candidate
                .approval_domain
                .grants_for(&runner.tenant_id, &body.task_id, &migration.migration_id);
            let Some(grant) = grants.iter().find(|grant| {
                grant.state == approval::GrantState::Redeemed
                    && grant.redeemed_attempt_id.as_ref() == Some(&body.attempt_id)
                    && grant.redeemed_epoch == Some(body.execution_epoch)
                    && grant.grant_version == body.grant_version
            }) else {
                return self.reject_candidate(
                    candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "create_approval",
                    "approval_create",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    ProtocolError::conflict(
                        "grant_missing",
                        "approved decision has no redeemed grant bound to the attempt",
                    ),
                    now,
                );
            };
            let grant = (*grant).clone();
            let ttl = approval::LEASE_DEFAULT_TTL_MS
                .min(grant.expires_at_unix_ms.saturating_sub(now))
                .max(1);
            let lease = match approval::issue_lease(
                &mut candidate.approval_domain,
                approval::LeaseIssueInput {
                    lease_id: crate::random_token("lease"),
                    tenant_id: &runner.tenant_id,
                    task_id: &body.task_id,
                    migration_id: &migration.migration_id,
                    attempt_id: &body.attempt_id,
                    execution_epoch: body.execution_epoch,
                    approval_id: &body.approval_id,
                    decision_kind: approval::DecisionKind::AutoApproved,
                    grant_id: Some(grant.grant_id.clone()),
                    grant_version: grant.grant_version,
                    policy_version: policy.policy_version,
                    policy_digest: &policy.policy_digest,
                    option: &selected,
                    lease_scope: &body.scope,
                    now,
                    ttl_ms: ttl,
                },
            ) {
                Ok(lease) => lease,
                Err(error) => {
                    return self.reject_candidate(
                        candidate,
                        &runner.tenant_id,
                        actor,
                        Some(&body.task_id),
                        Some(&migration.migration_id),
                        "create_approval",
                        "approval_create",
                        &resource_scope,
                        body.idempotency_key.as_ref(),
                        &body_value,
                        approval_protocol_error(error),
                        now,
                    );
                }
            };
            record.answered_option = Some(selected.option_id.clone());
            record.answered_at_unix_ms = Some(now);
            record.decision_kind = Some("auto_approved".to_owned());
            record.state = Some("approved".to_owned());
            let response = json!({
                "approval_id": body.approval_id,
                "status": "approved",
                "state": "approved",
                "decision_kind": "auto_approved",
                "option_id": selected.option_id,
                "lease": lease_view(&lease),
                "details": decision.details,
                "replayed": false,
            });
            candidate.approvals.push(record);
            Self::push_event(
                &mut candidate,
                &runner.tenant_id,
                &body.task_id,
                &migration.execution_id,
                &body.attempt_id,
                body.execution_epoch,
                "approval_requested",
                json!({
                    "approval_id": body.approval_id,
                    "gate_state": decision.state,
                    "details": decision.details,
                }),
                now,
            );
            Self::push_event(
                &mut candidate,
                &runner.tenant_id,
                &body.task_id,
                &migration.execution_id,
                &body.attempt_id,
                body.execution_epoch,
                "auto_approved",
                json!({
                    "approval_id": body.approval_id,
                    "option_id": selected.option_id,
                    "grant_id": grant.grant_id,
                    "lease_id": lease.lease_id,
                }),
                now,
            );
            Self::push_event(
                &mut candidate,
                &runner.tenant_id,
                &body.task_id,
                &migration.execution_id,
                &body.attempt_id,
                body.execution_epoch,
                "approval_answered",
                json!({
                    "approval_id": body.approval_id,
                    "option_id": selected.option_id,
                    "decision_kind": "auto_approved",
                    "lease_id": lease.lease_id,
                }),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "auto_approved",
                format!(
                    "auto_approved approval {} option {} grant={} lease={}",
                    body.approval_id, selected.option_id, grant.grant_id, lease.lease_id
                ),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                format!(
                    "auto-approved option {} with lease {} issued (begin required before side effect)",
                    selected.option_id, lease.lease_id
                ),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "lease_issued",
                format!(
                    "lease {} issued auto_approved fence_token={} grant={}",
                    lease.lease_id, lease.fence_token, grant.grant_id
                ),
                now,
            );
            Self::approval_remember(
                &mut candidate,
                &runner.tenant_id,
                actor,
                "approval_create",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                &response,
                Some(&migration.migration_id),
                now,
            );
            self.commit_state(candidate)?;
            return Ok(response);
        }
        if decision.state == "pending" {
            let response = json!({
                "approval_id": body.approval_id,
                "status": "pending",
                "state": "pending",
                "decision_kind": Value::Null,
                "lease": Value::Null,
                "details": decision.details,
                "replayed": false,
            });
            candidate.approvals.push(record);
            Self::push_event(
                &mut candidate,
                &runner.tenant_id,
                &body.task_id,
                &migration.execution_id,
                &body.attempt_id,
                body.execution_epoch,
                "approval_requested",
                json!({
                    "approval_id": body.approval_id,
                    "gate_state": decision.state,
                    "gate_reason": decision.reason,
                    "details": decision.details,
                }),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "create_approval",
                format!(
                    "approval queued pending: {} details={}",
                    decision.reason.unwrap_or("not_approved"),
                    decision.details
                ),
                now,
            );
            if decision
                .details
                .get("audit_reason")
                .and_then(Value::as_str)
                == Some("lease_begin_unsupported")
            {
                Self::audit_apply(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_begin_unsupported",
                    "profile lacks lease.begin capability; auto-approval gate stays closed",
                    now,
                );
            }
            Self::approval_remember(
                &mut candidate,
                &runner.tenant_id,
                actor,
                "approval_create",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                &response,
                Some(&migration.migration_id),
                now,
            );
            self.commit_state(candidate)?;
            return Ok(response);
        }
        // Explicit deny / undeclared / revoked / invalid: persist the approval
        // record and rejection audit, then return structured error.
        let code = match decision.state {
            "undeclared" => "undeclared",
            "revoked" => "revoked",
            "disabled" => "disabled",
            _ => "fingerprint_changed",
        };
        record.decision_kind = Some("rejected".to_owned());
        candidate.approvals.push(record);
        Self::push_event(
            &mut candidate,
            &runner.tenant_id,
            &body.task_id,
            &migration.execution_id,
            &body.attempt_id,
            body.execution_epoch,
            "approval_requested",
            json!({
                "approval_id": body.approval_id,
                "gate_state": decision.state,
                "gate_reason": decision.reason,
                "details": decision.details,
            }),
            now,
        );
        let mut error_details = match decision.details {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        error_details.insert("approval_id".to_owned(), json!(body.approval_id));
        error_details.insert("state".to_owned(), json!(decision.state));
        error_details.insert("reason".to_owned(), json!(decision.reason));
        let error = ProtocolError::conflict_details(
            code,
            format!(
                "approval gate rejected request: state={} reason={}",
                decision.state,
                decision.reason.unwrap_or("denied")
            ),
            Value::Object(error_details),
        );
        Self::audit_push(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&migration.migration_id),
            "create_approval",
            AuditOutcome::Rejected(error.code.clone()),
            format!(
                "{} details(policy_denied={} denial_kind={})",
                error.message, policy_denied, denial_kind.as_deref().unwrap_or("null")
            ),
            now,
        );
        Self::approval_remember_rejection(
            &mut candidate,
            &runner.tenant_id,
            actor,
            "approval_create",
            &resource_scope,
            body.idempotency_key.as_ref(),
            &body_value,
            &error,
            Some(&migration.migration_id),
            now,
        );
        self.commit_state(candidate)?;
        Err(error)
    }

    /// Read-only listing of unresolved pending approvals for a task, optionally
    /// filtered by `attempt_id`. Cross-tenant callers receive `404 task_not_found`
    /// with no existence oracle.
    pub fn list_pending_approvals(
        &self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        attempt_id: Option<&AttemptId>,
    ) -> Result<Value, ProtocolError> {
        if Self::latest_task_index(&self.state, &device.tenant_id, task_id).is_none() {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        }
        let now = self.now();
        let pending: Vec<Value> = self
            .state
            .approvals
            .iter()
            .filter(|record| {
                record.tenant_id == device.tenant_id
                    && record.task_id == *task_id
                    && approval_is_unresolved_pending(record)
                    && attempt_id.is_none_or(|filter| record.attempt_id == *filter)
            })
            .map(|record| {
                json!({
                    "approval_id": record.approval_id,
                    "task_id": record.task_id,
                    "attempt_id": record.attempt_id,
                    "execution_epoch": record.execution_epoch,
                    "grant_version": record.grant_version,
                    "scope": record.scope,
                    "description": record.description,
                    "options": record.options,
                    "state": record.state.as_deref().unwrap_or("pending"),
                    "expires_at_unix_ms": record.expires_at_unix_ms,
                    "expired": now > record.expires_at_unix_ms,
                    "policy_version": record.policy_version,
                    "policy_digest": record.policy_digest,
                })
            })
            .collect();
        Ok(json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "count": pending.len(),
            "pending": pending,
        }))
    }

    /// Next-day batch approval answering (docs/21 §1.1, docs/17 §5.3/§6).
    /// Evaluates every item independently through [`Self::answer_approval_with_key`]
    /// with its own epoch/attempt/grant_version/state-gate/idempotency key.
    /// Partial failures are reported explicitly per item without rolling back
    /// or suppressing already-committed items.
    pub fn batch_answer_approvals(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        body: evoremote_protocol::e2::BatchAnswerApprovalsBody,
    ) -> Result<Value, ProtocolError> {
        self.check_blocked()?;
        if Self::latest_task_index(&self.state, &device.tenant_id, task_id).is_none() {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        }
        if body.answers.len() > evoremote_protocol::e2::MAX_BATCH_APPROVAL_ANSWERS {
            let now = self.now();
            let err = ProtocolError::new(
                "batch_too_large",
                400,
                format!(
                    "batch contains {} answers, maximum is {}",
                    body.answers.len(),
                    evoremote_protocol::e2::MAX_BATCH_APPROVAL_ANSWERS
                ),
                false,
                json!({
                    "count": body.answers.len(),
                    "max_batch_size": evoremote_protocol::e2::MAX_BATCH_APPROVAL_ANSWERS,
                }),
            );
            self.audit_reject_only(
                &device.tenant_id,
                device.device_id.as_str(),
                Some(task_id),
                None,
                "approval_batch_answer",
                &err,
                now,
            )?;
            return Err(err);
        }
        let mut results = Vec::with_capacity(body.answers.len());
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        for (index, item) in body.answers.into_iter().enumerate() {
            let approval_id = item.approval_id.clone();
            let single = AnswerApprovalBody {
                option_id: item.option_id,
                execution_epoch: item.execution_epoch,
                attempt_id: item.attempt_id,
                grant_version: item.grant_version,
            };
            match self.answer_approval_with_key(
                device,
                task_id,
                &approval_id,
                single,
                Some(&item.idempotency_key),
            ) {
                Ok(value) => {
                    succeeded += 1;
                    results.push(json!({
                        "index": index,
                        "approval_id": approval_id,
                        "ok": true,
                        "status": 200,
                        "response": value,
                    }));
                }
                Err(err) => {
                    // Persistence failure / blocked authority halts the batch
                    // immediately (fail-closed; no further mutations attempted).
                    if err.code == "service_blocked" || err.code == "persistence_failed" {
                        return Err(err);
                    }
                    failed += 1;
                    results.push(json!({
                        "index": index,
                        "approval_id": approval_id,
                        "ok": false,
                        "status": err.status,
                        "code": err.code,
                        "message": err.message,
                        "details": err.details,
                    }));
                }
            }
        }
        Ok(json!({
            "task_id": task_id,
            "total": succeeded + failed,
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }))
    }

    pub fn answer_approval(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        approval_id: &ApprovalId,
        body: AnswerApprovalBody,
    ) -> Result<Value, ProtocolError> {
        self.answer_approval_with_key(device, task_id, approval_id, body, None)
    }

    pub fn answer_approval_with_key(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        approval_id: &ApprovalId,
        body: AnswerApprovalBody,
        idempotency_key: Option<&IdempotencyKey>,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(approval_index) = self.state.approvals.iter().position(|record| {
            record.tenant_id == device.tenant_id
                && record.task_id == *task_id
                && record.approval_id == *approval_id
        }) else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                None,
                "answer_approval",
                ProtocolError::not_found("approval_not_found", "approval not found"),
                now,
            );
        };
        // Select the task's current executing migration with the same
        // Committed/Resumed (owner epoch, index) rule used by startup
        // reconciliation. Never let the most recently appended uncommitted
        // reverse migration pick the approval policy (a reverse Preparing
        // migration has no policy and would drop a legitimate forward M1
        // pending into the legacy no-policy branch).
        let task_migrations: Vec<usize> = self
            .state
            .migrations
            .iter()
            .enumerate()
            .filter(|(_, migration)| {
                migration.tenant_id == device.tenant_id && migration.task_id == *task_id
            })
            .map(|(index, _)| index)
            .collect();
        let Some(&fallback_index) = task_migrations.last() else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                None,
                "answer_approval",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let executing_index =
            Self::executing_task_index(&self.state, &device.tenant_id, task_id);
        let executing = executing_index.is_some();
        let migration_index = executing_index.unwrap_or(fallback_index);
        let approval = self.state.approvals[approval_index].clone();
        let migration = self.state.migrations[migration_index].clone();
        let policy = self
            .state
            .approval_domain
            .policy_for(&device.tenant_id, &migration.migration_id)
            .cloned();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!(
            "task:{}:approval:{}",
            task_id.as_str(),
            approval_id.as_str()
        );
        if policy.is_some() {
            if let Some(replay) = self.approval_idem_lookup(
                &device.tenant_id,
                actor,
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                Some(&migration.migration_id),
                actor,
                now,
            )? {
                return Ok(replay);
            }
        }
        let reject_answer = |reason: &str, details: Value| {
            ProtocolError::conflict_details(
                "approval_rejected",
                format!("approval answer rejected: {reason}"),
                json!({"reason": reason, "details": details}),
            )
        };
        if policy.is_none() {
            let approval_state = approval.state.as_deref();
            let revoked = approval_state == Some("revoked")
                || migration.phase == MigrationPhase::Aborted;
            // Preserve legacy reason priorities: already_answered → revoked
            // → expired → other non-pending (invalid_state) → stale epoch /
            // attempt / grant version / option → non-executing. Expiry is
            // checked before the state gate so a reconciled/expired record
            // still reports `expired`; the expired writeback only touches
            // state None/pending so closed states (invalid/revoked) are kept.
            let reject_reason = if approval.answered_option.is_some() {
                Some("already_answered")
            } else if revoked {
                Some("revoked")
            } else if now > approval.expires_at_unix_ms {
                Some("expired")
            } else if approval_state.is_some_and(|state| state != "pending") {
                Some("invalid_state")
            } else if body.execution_epoch != approval.execution_epoch
                || body.execution_epoch != migration.owner.execution_epoch
            {
                Some("stale_epoch")
            } else if body.attempt_id != approval.attempt_id
                || body.attempt_id != migration.owner.attempt_id
            {
                Some("stale_attempt")
            } else if body.grant_version != approval.grant_version {
                Some("stale_grant_version")
            } else if !approval.options.iter().any(|option| option.option_id == body.option_id) {
                Some("unknown_option")
            } else if !executing {
                Some("invalid_state")
            } else {
                None
            };
            if let Some(reason) = reject_reason {
                let details = if reason == "invalid_state" {
                    json!({"state": approval.state})
                } else {
                    Value::Null
                };
                let error = reject_answer(reason, details);
                if reason == "expired" {
                    let mut candidate = self.state.clone();
                    if approval.state.as_deref().is_none()
                        || approval.state.as_deref() == Some("pending")
                    {
                        candidate.approvals[approval_index].state = Some("expired".to_owned());
                        candidate.approvals[approval_index].decision_kind =
                            Some("expired".to_owned());
                    }
                    Self::audit_push(
                        &mut candidate,
                        &device.tenant_id,
                        actor,
                        Some(task_id),
                        Some(&migration.migration_id),
                        "answer_approval",
                        AuditOutcome::Rejected(error.code.clone()),
                        error.message.clone(),
                        now,
                    );
                    self.commit_state(candidate)?;
                    return Err(error);
                }
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(task_id),
                    Some(&migration.migration_id),
                    "answer_approval",
                    error,
                    now,
                );
            }
            let mut candidate = self.state.clone();
            candidate.approvals[approval_index].answered_option = Some(body.option_id.clone());
            candidate.approvals[approval_index].answered_at_unix_ms = Some(now);
            Self::push_event(
                &mut candidate,
                &device.tenant_id,
                task_id,
                &migration.execution_id,
                &migration.owner.attempt_id,
                migration.owner.execution_epoch,
                "approval_answered",
                json!({"approval_id": approval_id, "option_id": body.option_id}),
                now,
            );
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval answered with current epoch/attempt/grant version",
                now,
            );
            self.commit_state(candidate)?;
            return Ok(json!({
                "approval_id": approval_id,
                "answered": true,
                "option_id": body.option_id
            }));
        }
        let policy = policy.expect("policy present");
        if idempotency_key.is_none() {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                ProtocolError::bad_request("idempotency_key is required for approval answer"),
                now,
            );
        }
        let mut candidate = self.state.clone();
        if let Err(error) = Self::apply_due_grant_expiry(
            &mut candidate,
            &device.tenant_id,
            &migration,
            actor,
            "answer_approval",
            now,
        ) {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                error,
                now,
            );
        }
        let grants = candidate
            .approval_domain
            .grants_for(&device.tenant_id, task_id, &migration.migration_id);
        let current_grant_version = candidate
            .approval_domain
            .current_grant_version(&device.tenant_id, &migration.migration_id);
        let current_grant = grants
            .iter()
            .find(|grant| grant.grant_version == current_grant_version)
            .copied();
        let revoked = approval.state.as_deref() == Some("revoked")
            || migration.phase == MigrationPhase::Aborted
            || current_grant.is_some_and(|grant| grant.state == approval::GrantState::Revoked);
        let reason: Option<&str> = if approval.answered_option.is_some() {
            Some("already_answered")
        } else if revoked {
            Some("revoked")
        } else if now > approval.expires_at_unix_ms {
            Some("expired")
        } else if body.execution_epoch != approval.execution_epoch
            || body.execution_epoch != migration.owner.execution_epoch
        {
            Some("stale_epoch")
        } else if body.attempt_id != approval.attempt_id
            || body.attempt_id != migration.owner.attempt_id
        {
            Some("stale_attempt")
        } else if approval.policy_version != Some(policy.policy_version)
            || approval.policy_digest.as_deref() != Some(policy.policy_digest.as_str())
        {
            Some("fingerprint_changed")
        } else if body.grant_version != approval.grant_version
            || (!grants.is_empty() && current_grant_version != approval.grant_version)
        {
            Some("stale_grant_version")
        } else if !approval
            .options
            .iter()
            .any(|option| option.option_id == body.option_id)
        {
            Some("unknown_option")
        } else {
            None
        };
        if let Some(reason) = reason {
            if reason == "expired" {
                if approval.state.as_deref().is_none()
                    || approval.state.as_deref() == Some("pending")
                {
                    candidate.approvals[approval_index].state = Some("expired".to_owned());
                }
                let error = reject_answer(reason, Value::Null);
                Self::audit_push(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    Some(task_id),
                    Some(&migration.migration_id),
                    "answer_approval",
                    AuditOutcome::Rejected(error.code.clone()),
                    error.message.clone(),
                    now,
                );
                Self::approval_remember_rejection(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    "approval_answer",
                    &resource_scope,
                    idempotency_key,
                    &body_value,
                    &error,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                return Err(error);
            }
            if reason == "revoked" {
                candidate.approvals[approval_index].state = Some("revoked".to_owned());
                candidate.approvals[approval_index].decision_kind = Some("rejected".to_owned());
                let error = reject_answer(reason, Value::Null);
                Self::audit_push(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    Some(task_id),
                    Some(&migration.migration_id),
                    "answer_approval",
                    AuditOutcome::Rejected(error.code.clone()),
                    format!("{}; approval record closed as revoked", error.message),
                    now,
                );
                Self::approval_remember_rejection(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    "approval_answer",
                    &resource_scope,
                    idempotency_key,
                    &body_value,
                    &error,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                return Err(error);
            }
            return self.reject_candidate(
                candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                reject_answer(reason, Value::Null),
                now,
            );
        }
        if approval.state.as_deref() == Some("disabled") || approval.policy_denied {
            let error = ProtocolError::conflict_details(
                "disabled",
                "approval answer rejected: explicit policy denial",
                json!({
                    "reason": "disabled",
                    "policy_denied": true,
                    "denial_kind": approval.denial_kind,
                }),
            );
            return self.reject_candidate(
                candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                error,
                now,
            );
        }
        if approval.state.as_deref() == Some("undeclared") {
            return self.reject_candidate(
                candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                ProtocolError::conflict_details(
                    "undeclared",
                    "approval answer rejected: scope undeclared in policy",
                    json!({"reason": "undeclared"}),
                ),
                now,
            );
        }
        // Only pending records (explicit M1 pending or legacy state=None
        // unanswered) owned by the task's current executing migration may be
        // answered. Records closed by restart reconciliation (e.g. invalid),
        // otherwise non-pending, or with no executing migration (an
        // uncommitted/aborted task) must be rejected explicitly instead of
        // falling through to lease issuance.
        if !executing
            || (approval.state.as_deref() != Some("pending")
                && !(approval.state.is_none() && approval.answered_option.is_none()))
        {
            let state = approval.state.clone();
            return self.reject_candidate(
                candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                reject_answer("invalid_state", json!({"state": state})),
                now,
            );
        }
        let selected = approval
            .options
            .iter()
            .find(|option| option.option_id == body.option_id)
            .cloned()
            .expect("unknown_option checked above");
        let known_kind = selected
            .kind
            .as_deref()
            .is_some_and(|kind| approval::KNOWN_PERMISSION_KINDS.contains(&kind));
        if !known_kind {
            return self.reject_candidate(
                candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "answer_approval",
                "approval_answer",
                &resource_scope,
                idempotency_key,
                &body_value,
                ProtocolError::conflict_details(
                    "approval_rejected",
                    "approval answer rejected: unknown_permission_kind",
                    json!({"reason": "unknown_permission_kind"}),
                ),
                now,
            );
        }
        let allow_option = matches!(
            selected.kind.as_deref(),
            Some("allow_once") | Some("allow_always")
        );
        let mut issued_lease: Option<approval::ExecutionLeaseRecord> = None;
        if allow_option {
            let matching_grant = grants.iter().find(|grant| {
                grant.state == approval::GrantState::Redeemed
                    && grant.redeemed_attempt_id.as_ref() == Some(&approval.attempt_id)
                    && grant.redeemed_epoch == Some(approval.execution_epoch)
                    && grant.grant_version == approval.grant_version
            });
            let ttl = match matching_grant {
                Some(grant) => approval::LEASE_DEFAULT_TTL_MS
                    .min(grant.expires_at_unix_ms.saturating_sub(now))
                    .max(1),
                None => approval::LEASE_DEFAULT_TTL_MS,
            };
            let grant_id = matching_grant.map(|grant| grant.grant_id.clone());
            let grant_version = matching_grant
                .map(|grant| grant.grant_version)
                .unwrap_or(approval.grant_version);
            match approval::issue_lease(
                &mut candidate.approval_domain,
                approval::LeaseIssueInput {
                    lease_id: crate::random_token("lease"),
                    tenant_id: &device.tenant_id,
                    task_id,
                    migration_id: &migration.migration_id,
                    attempt_id: &approval.attempt_id,
                    execution_epoch: approval.execution_epoch,
                    approval_id,
                    decision_kind: approval::DecisionKind::HumanAnswered,
                    grant_id,
                    grant_version,
                    policy_version: policy.policy_version,
                    policy_digest: &policy.policy_digest,
                    option: &selected,
                    lease_scope: &approval.scope,
                    now,
                    ttl_ms: ttl,
                },
            ) {
                Ok(lease) => issued_lease = Some(lease),
                Err(error) => {
                    return self.reject_candidate(
                        candidate,
                        &device.tenant_id,
                        actor,
                        Some(task_id),
                        Some(&migration.migration_id),
                        "answer_approval",
                        "approval_answer",
                        &resource_scope,
                        idempotency_key,
                        &body_value,
                        approval_protocol_error(error),
                        now,
                    );
                }
            }
        }
        candidate.approvals[approval_index].answered_option = Some(body.option_id.clone());
        candidate.approvals[approval_index].answered_at_unix_ms = Some(now);
        candidate.approvals[approval_index].state = Some("approved".to_owned());
        candidate.approvals[approval_index].decision_kind = Some("human_answered".to_owned());
        let response = json!({
            "approval_id": approval_id,
            "answered": true,
            "option_id": body.option_id,
            "state": "approved",
            "decision_kind": "human_answered",
            "lease": issued_lease.as_ref().map(lease_view),
            "replayed": false,
        });
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            task_id,
            &migration.execution_id,
            &migration.owner.attempt_id,
            migration.owner.execution_epoch,
            "approval_answered",
            json!({
                "approval_id": approval_id,
                "option_id": body.option_id,
                "lease_id": issued_lease.as_ref().map(|lease| lease.lease_id.clone()),
            }),
            now,
        );
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(task_id),
            Some(&migration.migration_id),
            "answer_approval",
            if let Some(lease) = &issued_lease {
                format!(
                    "approval answered option {}; lease {} issued (begin required before side effect)",
                    body.option_id, lease.lease_id
                )
            } else {
                format!("approval answered option {}; no lease issued for reject option", body.option_id)
            },
            now,
        );
        if let Some(lease) = &issued_lease {
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "lease_issued",
                format!(
                    "lease {} issued human_answered fence_token={}",
                    lease.lease_id, lease.fence_token
                ),
                now,
            );
        }
        Self::approval_remember(
            &mut candidate,
            &device.tenant_id,
            actor,
            "approval_answer",
            &resource_scope,
            idempotency_key,
            &body_value,
            &response,
            Some(&migration.migration_id),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn observability(&self, device: &DevicePrincipal) -> Value {
        let now = self.now();
        let counters = self.tenant_counters(&device.tenant_id, now);
        production::build_observability(
            &device.tenant_id,
            &counters,
            &self.production,
            self.blocked,
            &self.state.incarnation,
            now,
        )
    }

    fn tenant_counters(&self, tenant_id: &TenantId, now: u64) -> TenantCounters {
        let state = &self.state;
        let mut counters = TenantCounters::default();
        let mut active_tasks = BTreeSet::new();
        let mut active_executions = BTreeSet::new();
        let mut phases: BTreeMap<String, u64> = BTreeMap::new();
        for migration in state
            .migrations
            .iter()
            .filter(|migration| migration.tenant_id == *tenant_id) // m3-mutation:tenant-scope
        {
            counters.migrations_total += 1;
            let phase_name = serde_json::to_value(migration.phase)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", migration.phase).to_ascii_lowercase());
            *phases.entry(phase_name).or_insert(0) += 1;
            if !migration.phase.is_terminal() {
                counters.active_migrations += 1;
                active_tasks.insert(migration.task_id.clone());
                active_executions.insert(migration.execution_id.clone());
            }
        }
        counters.migrations_by_phase = phases;
        counters.active_tasks = active_tasks.len() as u64;
        counters.active_executions = active_executions.len() as u64;
        counters.active_uploads = state
            .uploads
            .iter()
            .filter(|upload| upload.tenant_id == *tenant_id && !upload.completed)
            .count() as u64;
        counters.unconsumed_ready_credentials = state
            .credentials
            .iter()
            .filter(|stored| {
                stored.tenant_id == *tenant_id
                    && !stored.consumed
                    && stored.credential.expires_at_unix_ms > now
            })
            .count() as u64;
        counters.pending_approvals = state
            .approvals
            .iter()
            .filter(|approval| {
                approval.tenant_id == *tenant_id
                    && approval.answered_option.is_none()
                    && approval
                        .state
                        .as_deref()
                        .is_none_or(|value| value == "pending")
            })
            .count() as u64;
        counters.unknown_effect_reviews = state
            .approval_domain
            .barriers
            .iter()
            .filter(|barrier| barrier.tenant_id == *tenant_id)
            .map(|barrier| barrier.unknown_effect_review_ids.len() as u64)
            .sum();
        counters.active_fences = state
            .fences
            .iter()
            .filter(|fence| fence.tenant_id == *tenant_id && fence.state == FenceState::Active)
            .count() as u64;
        counters.frozen_runners = state
            .runner_controls
            .iter()
            .filter(|control| {
                control.tenant_id == *tenant_id && Self::effective_frozen(control, now).0
            })
            .count() as u64;
        counters.pending_cancels = state
            .task_cancels
            .iter()
            .filter(|cancel| {
                cancel.tenant_id == *tenant_id
                    && matches!(cancel.state, CancelState::Requested | CancelState::Acknowledged)
            })
            .count() as u64;
        counters.dispatches_total = state
            .dispatches
            .iter()
            .filter(|dispatch| dispatch.tenant_id == *tenant_id)
            .count() as u64;
        counters.events_total = state
            .events
            .iter()
            .filter(|event| event.tenant_id == *tenant_id)
            .count() as u64;
        counters.audits_total = state
            .audits
            .iter()
            .filter(|audit| audit.tenant_id == *tenant_id)
            .count() as u64;
        counters.idempotency_records = state
            .idempotency
            .iter()
            .filter(|record| record.tenant_id == *tenant_id)
            .count() as u64;
        counters.approval_idempotency_records = state
            .approval_domain
            .idempotency
            .iter()
            .filter(|record| record.tenant_id == *tenant_id)
            .count() as u64;
        counters.tenant_storage_bytes = Self::tenant_storage_bytes(state, tenant_id);
        counters
    }

    fn serialized_len<T: Serialize>(value: &T) -> u64 {
        serde_json::to_vec(value)
            .map(|bytes| bytes.len() as u64)
            .unwrap_or(0)
    }

    fn tenant_storage_bytes(state: &AuthorityState, tenant_id: &TenantId) -> u64 {
        let mut bytes = 0u64;
        for migration in &state.migrations {
            if migration.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(migration));
            }
        }
        for upload in &state.uploads {
            if upload.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(upload));
            }
        }
        for stored in &state.credentials {
            if stored.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(stored));
            }
        }
        for fence in &state.fences {
            if fence.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(fence));
            }
        }
        for credential in &state.runner_credentials {
            if credential.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(credential));
            }
        }
        for control in &state.runner_controls {
            if control.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(control));
            }
        }
        for dispatch in &state.dispatches {
            if dispatch.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(dispatch));
            }
        }
        for cancel in &state.task_cancels {
            if cancel.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(cancel));
            }
        }
        for approval in &state.approvals {
            if approval.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(approval));
            }
        }
        for session in &state.control_sessions {
            if session.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(session));
            }
        }
        for event in &state.events {
            if event.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(event));
            }
        }
        for record in &state.idempotency {
            if record.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(record));
            }
        }
        for audit in &state.audits {
            if audit.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(audit));
            }
        }
        for policy in &state.approval_domain.policies {
            if policy.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(policy));
            }
        }
        for grant in &state.approval_domain.grants {
            if grant.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(grant));
            }
        }
        for lease in &state.approval_domain.leases {
            if lease.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(lease));
            }
        }
        for fence in &state.approval_domain.attempt_fences {
            if fence.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(fence));
            }
        }
        for barrier in &state.approval_domain.barriers {
            if barrier.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(barrier));
            }
        }
        for record in &state.approval_domain.idempotency {
            if record.tenant_id == *tenant_id {
                bytes = bytes.saturating_add(Self::serialized_len(record));
            }
        }
        bytes
    }

    pub fn audit_events(&self, device: &DevicePrincipal) -> Vec<Value> {
        self.state
            .audits
            .iter()
            .filter(|record| record.tenant_id == device.tenant_id)
            .map(|record| {
                let outcome = match &record.outcome {
                    AuditOutcome::Applied => "applied".to_owned(),
                    AuditOutcome::Rejected(code) => format!("rejected:{code}"),
                };
                json!({
                    "sequence": record.sequence,
                    "tenant_id": record.tenant_id,
                    "actor": record.actor,
                    "task_id": record.task_id,
                    "migration_id": record.migration_id,
                    "operation": record.operation,
                    "outcome": outcome,
                    "detail": record.detail,
                    "occurred_at_unix_ms": record.occurred_at_unix_ms,
                })
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Runner control channel
    // -----------------------------------------------------------------------

    fn runner_control_index(
        state: &AuthorityState,
        tenant_id: &TenantId,
        runner_id: &RunnerId,
    ) -> Option<usize> {
        state
            .runner_controls
            .iter()
            .position(|record| record.tenant_id == *tenant_id && record.runner_id == *runner_id)
    }

    fn effective_frozen(control: &RunnerControlRecord, now: u64) -> (bool, Option<u64>) {
        if control.requires_reconcile {
            return (true, control.frozen_since_unix_ms);
        }
        match control.last_heartbeat_unix_ms {
            Some(heartbeat) if now > heartbeat.saturating_add(FREEZE_LEASE_MS) => {
                (true, Some(heartbeat.saturating_add(FREEZE_LEASE_MS)))
            }
            Some(_) => (false, None),
            None => (false, None),
        }
    }

    pub fn heartbeat(
        &mut self,
        runner: &RunnerPrincipal,
        _body: RunnerHeartbeatBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let mut candidate = self.state.clone();
        let Some(control_index) =
            Self::runner_control_index(&candidate, &runner.tenant_id, &runner.runner_id)
        else {
            return Err(ProtocolError::conflict(
                "runner_not_registered",
                "runner control record not found",
            ));
        };
        let control = &mut candidate.runner_controls[control_index];
        let (was_frozen, frozen_since) = Self::effective_frozen(control, now);
        if was_frozen {
            control.requires_reconcile = true;
            control.frozen_since_unix_ms = control.frozen_since_unix_ms.or(frozen_since);
        }
        control.last_heartbeat_unix_ms = Some(now);
        control.incarnation = runner.incarnation.clone();
        let frozen = control.requires_reconcile;
        if was_frozen || !frozen {
            // Persist last heartbeat/freeze latch; no audit entry per beat.
            self.commit_state(candidate)?;
        }
        Ok(json!({
            "runner_id": runner.runner_id,
            "frozen": frozen,
            "requires_reconcile": frozen,
            "last_heartbeat_unix_ms": now,
        }))
    }

    pub fn claim_start(
        &mut self,
        runner: &RunnerPrincipal,
        body: StartClaimBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::index_by_migration(&self.state, &runner.tenant_id, &body.migration_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                None,
                Some(&body.migration_id),
                "claim_start",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if !matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            let error = if migration.phase == MigrationPhase::Aborted {
                ProtocolError::conflict_details(
                    "not_committable",
                    "aborted migration has no start intent",
                    json!({"phase": migration.phase}),
                )
            } else {
                ProtocolError::conflict_details(
                    "not_committed",
                    "no start intent exists before commit",
                    json!({"phase": migration.phase}),
                )
            };
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                error,
                now,
            );
        }
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                ProtocolError::conflict_details(
                    "epoch_fenced",
                    "old epoch start message replayed",
                    json!({
                        "epoch": body.execution_epoch,
                        "current_epoch": migration.owner.execution_epoch,
                    }),
                ),
                now,
            );
        }
        let Some(intent) = migration.start_intent.clone() else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                ProtocolError::conflict("start_intent_missing", "no start intent recorded"),
                now,
            );
        };
        if runner.runner_id != intent.runner_id
            || body.attempt_id != intent.attempt_id
            || body.platform_instance_id != intent.platform_instance_id
            || intent.execution_epoch != body.execution_epoch
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                ProtocolError::conflict_details(
                    "second_writer_denied",
                    "start claim does not match the bound attempt/platform instance",
                    json!({
                        "bound_attempt": intent.attempt_id,
                        "bound_platform_instance_id": intent.platform_instance_id,
                    }),
                ),
                now,
            );
        }
        if intent.state == StartIntentState::Canceled {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                ProtocolError::conflict("second_writer_denied", "start intent was canceled"),
                now,
            );
        }
        if intent.state == StartIntentState::Issued {
            let mut candidate = self.state.clone();
            if let Some(stored) = candidate.migrations[index].start_intent.as_mut() {
                stored.state = StartIntentState::ClaimedUnknown;
                stored.claimed_at_unix_ms = Some(now);
            }
            Self::audit_apply(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "claim_start",
                "platform start claimed; confirmation still unknown until ack",
                now,
            );
            self.commit_state(candidate)?;
        }
        Ok(json!({
            "intent_id": intent.intent_id,
            "migration_id": body.migration_id,
            "attempt_id": intent.attempt_id,
            "platform_instance_id": intent.platform_instance_id,
            "execution_epoch": intent.execution_epoch,
            "start_state": if intent.state == StartIntentState::Issued { "claimed_unknown" } else { intent.state.as_str() },
            "replayed": intent.state != StartIntentState::Issued,
        }))
    }

    pub fn ack_start(
        &mut self,
        runner: &RunnerPrincipal,
        body: StartAckBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::index_by_migration(&self.state, &runner.tenant_id, &body.migration_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                None,
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if !matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict_details(
                    "not_committable",
                    "migration is not in a startable state",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict_details(
                    "epoch_fenced",
                    "old epoch start confirmation replayed",
                    json!({
                        "epoch": body.execution_epoch,
                        "current_epoch": migration.owner.execution_epoch,
                    }),
                ),
                now,
            );
        }
        let Some(intent) = migration.start_intent.clone() else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict("start_intent_missing", "no start intent recorded"),
                now,
            );
        };
        if runner.runner_id != intent.runner_id
            || body.intent_id != intent.intent_id
            || body.attempt_id != intent.attempt_id
            || body.platform_instance_id != intent.platform_instance_id
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict_details(
                    "second_writer_denied",
                    "start confirmation does not match the bound attempt/platform instance",
                    json!({"bound_attempt": intent.attempt_id}),
                ),
                now,
            );
        }
        if !body.confirmed_resumed {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict("start_not_resumed", "agent resume was not confirmed"),
                now,
            );
        }
        if intent.state == StartIntentState::Issued {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict(
                    "start_not_claimed",
                    "start must be claimed before confirmation",
                ),
                now,
            );
        }
        if intent.state == StartIntentState::Canceled {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(&body.migration_id),
                "ack_start",
                ProtocolError::conflict("second_writer_denied", "start intent was canceled"),
                now,
            );
        }
        if intent.state == StartIntentState::Confirmed {
            return Ok(json!({
                "intent_id": intent.intent_id,
                "start_state": "confirmed",
                "phase": migration.phase,
                "replayed": true,
            }));
        }
        let mut candidate = self.state.clone();
        if let Some(stored) = candidate.migrations[index].start_intent.as_mut() {
            stored.state = StartIntentState::Confirmed;
            stored.confirmed_at_unix_ms = Some(now);
        }
        if candidate.migrations[index].phase == MigrationPhase::Committed {
            Self::apply_phase(
                &mut candidate,
                index,
                MigrationPhase::Resumed,
                &runner.tenant_id,
                actor,
                "ack_start",
                "target runner confirmed platform instance and agent resume",
                now,
            )?;
        }
        Self::audit_apply(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(&body.migration_id),
            "ack_start",
            "start confirmation recorded (agent resumed)",
            now,
        );
        Self::push_event(
            &mut candidate,
            &runner.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &intent.attempt_id,
            intent.execution_epoch,
            "execution_resumed",
            json!({"migration_id": body.migration_id, "intent_id": intent.intent_id}),
            now,
        );
        let phase = candidate.migrations[index].phase;
        self.commit_state(candidate)?;
        Ok(json!({
            "intent_id": intent.intent_id,
            "start_state": "confirmed",
            "phase": phase,
            "replayed": false,
        }))
    }

    pub fn dispatch(
        &mut self,
        runner: &RunnerPrincipal,
        body: DispatchBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "dispatch",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if !matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::conflict_details(
                    "not_committed",
                    "target has no task write authority before commit",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::conflict_details(
                    "epoch_fenced",
                    "old epoch write request rejected by persistent fence",
                    json!({
                        "epoch": body.execution_epoch,
                        "current_epoch": migration.owner.execution_epoch,
                    }),
                ),
                now,
            );
        }
        if runner.runner_id != migration.owner.runner_id
            || body.attempt_id != migration.owner.attempt_id
            || body.platform_instance_id != migration.platform_instance_id
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::conflict_details(
                    "second_writer_denied",
                    "dispatch does not match the single recognized execution instance",
                    json!({"owner_attempt": migration.owner.attempt_id}),
                ),
                now,
            );
        }
        if let Some(existing) = self.state.dispatches.iter().find(|record| {
            record.tenant_id == runner.tenant_id
                && record.runner_id == runner.runner_id
                && record.operation_id == body.operation_id
        }) {
            if existing.task_id == body.task_id
                && existing.attempt_id == body.attempt_id
                && existing.execution_epoch == body.execution_epoch
                && existing.class == body.class
            {
                return Ok(json!({
                    "operation_id": body.operation_id,
                    "accepted": true,
                    "disposition": "accepted_in_flight",
                    "replayed": true,
                }));
            }
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::conflict(
                    "idempotency_conflict",
                    "operation_id conflicts with a different dispatch",
                ),
                now,
            );
        }
        if let Some(intent) = &migration.start_intent {
            if intent.state != StartIntentState::Confirmed {
                return self.reject_audited(
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "dispatch",
                    ProtocolError::frozen(
                        "start_unknown_frozen",
                        "start confirmation is unknown; new side effects frozen and no new writer created",
                        json!({"start_state": intent.state.as_str()}),
                    ),
                    now,
                );
            }
        } else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::frozen(
                    "start_unknown_frozen",
                    "no confirmed start intent",
                    json!({}),
                ),
                now,
            );
        }
        let Some(control_index) =
            Self::runner_control_index(&self.state, &runner.tenant_id, &runner.runner_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                ProtocolError::frozen(
                    "runner_frozen",
                    "runner control record missing; frozen fail-closed",
                    json!({}),
                ),
                now,
            );
        };
        let control = self.state.runner_controls[control_index].clone();
        let (frozen, frozen_since) = Self::effective_frozen(&control, now);
        if frozen {
            // Latch the freeze durably with the rejection audit.
            let mut candidate = self.state.clone();
            let latch = &mut candidate.runner_controls[control_index];
            latch.requires_reconcile = true;
            latch.frozen_since_unix_ms = latch.frozen_since_unix_ms.or(frozen_since);
            let error = ProtocolError::frozen(
                "runner_frozen",
                "controller lost runner control channel; new side-effect dispatch frozen",
                json!({
                    "frozen_since_unix_ms": latch.frozen_since_unix_ms,
                    "lease_ms": FREEZE_LEASE_MS,
                }),
            );
            Self::audit_push(
                &mut candidate,
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "dispatch",
                AuditOutcome::Rejected(error.code.clone()),
                error.message.clone(),
                now,
            );
            self.commit_state(candidate)?;
            return Err(error);
        }
        let mut candidate = self.state.clone();
        candidate.dispatches.push(DispatchRecord {
            tenant_id: runner.tenant_id.clone(),
            runner_id: runner.runner_id.clone(),
            task_id: body.task_id.clone(),
            attempt_id: body.attempt_id.clone(),
            execution_epoch: body.execution_epoch,
            operation_id: body.operation_id.clone(),
            class: body.class,
            accepted_at_unix_ms: now,
            disposition: DispatchDisposition::AcceptedInFlight,
        });
        Self::audit_apply(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&migration.migration_id),
            "dispatch",
            format!("side-effect dispatch accepted: {:?}/{}", body.class, body.operation_id),
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "operation_id": body.operation_id,
            "accepted": true,
            "disposition": "accepted_in_flight",
            "replayed": false,
        }))
    }

    pub fn report_event(
        &mut self,
        runner: &RunnerPrincipal,
        body: RunnerEventBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) = Self::latest_task_exec_index(
            &self.state,
            &runner.tenant_id,
            &body.task_id,
            &body.execution_id,
        ) else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "report_event",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_event",
                ProtocolError::conflict_details(
                    "epoch_fenced",
                    "old epoch write/event request rejected by persistent fence",
                    json!({
                        "epoch": body.execution_epoch,
                        "current_epoch": migration.owner.execution_epoch,
                    }),
                ),
                now,
            );
        }
        if runner.runner_id != migration.owner.runner_id
            || body.attempt_id != migration.owner.attempt_id
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_event",
                ProtocolError::conflict_details(
                    "second_writer_denied",
                    "event reported by a non-owned attempt",
                    json!({"owner_attempt": migration.owner.attempt_id}),
                ),
                now,
            );
        }
        if !matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        ) {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_event",
                ProtocolError::conflict_details(
                    "not_committed",
                    "migration is not accepting remote events",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if body.event_type.is_empty() || body.event_type.len() > 128 {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_event",
                ProtocolError::bad_request("event_type must be 1..=128 bytes"),
                now,
            );
        }
        if serde_json::to_vec(&body.payload).map_or(true, |bytes| bytes.len() > MAX_EVENT_BYTES) {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_event",
                ProtocolError::new(
                    "event_too_large",
                    413,
                    format!("event payload exceeds {MAX_EVENT_BYTES} bytes"),
                    false,
                    json!({}),
                ),
                now,
            );
        }
        let mut candidate = self.state.clone();
        let sequence = Self::push_event(
            &mut candidate,
            &runner.tenant_id,
            &body.task_id,
            &body.execution_id,
            &body.attempt_id,
            body.execution_epoch,
            &body.event_type,
            body.payload,
            now,
        );
        Self::audit_apply(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&migration.migration_id),
            "report_event",
            format!("remote event accepted: {}", body.event_type),
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "sequence": sequence,
            "stream_epoch": stream_epoch_for(&body.task_id),
            "accepted": true,
        }))
    }

    pub fn report_cancel_status(
        &mut self,
        runner: &RunnerPrincipal,
        body: CancelStatusBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "report_cancel_status",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_cancel_status",
                ProtocolError::conflict_details(
                    "epoch_fenced",
                    "old epoch cancel status rejected",
                    json!({"epoch": body.execution_epoch}),
                ),
                now,
            );
        }
        if runner.runner_id != migration.owner.runner_id
            || body.attempt_id != migration.owner.attempt_id
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_cancel_status",
                ProtocolError::conflict("second_writer_denied", "not the current attempt"),
                now,
            );
        }
        let Some(record_index) = self.state.task_cancels.iter().position(|record| {
            record.tenant_id == runner.tenant_id && record.task_id == body.task_id
        }) else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_cancel_status",
                ProtocolError::conflict("cancel_not_requested", "no cancel request is pending"),
                now,
            );
        };
        let new_state = match body.status {
            CancelStatusReport::Acknowledged => CancelState::Acknowledged,
            CancelStatusReport::ExitConfirmed => CancelState::ExitConfirmed,
            CancelStatusReport::ExitUnconfirmed => CancelState::ExitUnconfirmed,
        };
        let current = self.state.task_cancels[record_index].state;
        let allowed = match (current, new_state) {
            (CancelState::Requested, CancelState::Acknowledged)
            | (CancelState::Requested, CancelState::ExitUnconfirmed)
            | (CancelState::Acknowledged, CancelState::ExitConfirmed)
            | (CancelState::Acknowledged, CancelState::ExitUnconfirmed) => true,
            (CancelState::ExitConfirmed, _) | (CancelState::ExitUnconfirmed, _) => false,
            (a, b) if a == b => true,
            _ => false,
        };
        if !allowed {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "report_cancel_status",
                ProtocolError::conflict_details(
                    "cancel_status_invalid",
                    "cancel status transition rejected",
                    json!({"from": current.as_str(), "to": new_state.as_str()}),
                ),
                now,
            );
        }
        let mut candidate = self.state.clone();
        candidate.task_cancels[record_index].state = new_state;
        candidate.task_cancels[record_index].updated_at_unix_ms = now;
        Self::push_event(
            &mut candidate,
            &runner.tenant_id,
            &body.task_id,
            &migration.execution_id,
            &body.attempt_id,
            body.execution_epoch,
            "cancel_status",
            json!({"status": new_state.as_str()}),
            now,
        );
        Self::audit_apply(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&migration.migration_id),
            "report_cancel_status",
            format!("cancel status -> {}", new_state.as_str()),
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({"cancel_state": new_state.as_str()}))
    }

    pub fn reconcile(
        &mut self,
        runner: &RunnerPrincipal,
        body: ReconcileBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let Some(index) =
            Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "reconcile",
                ProtocolError::not_found("task_not_found", "task not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if body.execution_epoch != migration.owner.execution_epoch
            || Self::is_epoch_fenced(
                &self.state,
                &runner.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                body.execution_epoch,
            )
        {
            // Keep freeze latched; wrong epoch never reconciles.
            if let Some(control_index) =
                Self::runner_control_index(&self.state, &runner.tenant_id, &runner.runner_id)
            {
                let mut candidate = self.state.clone();
                candidate.runner_controls[control_index].requires_reconcile = true;
                candidate.runner_controls[control_index].frozen_since_unix_ms =
                    candidate.runner_controls[control_index]
                        .frozen_since_unix_ms
                        .or(Some(now));
                candidate.audits.push(AuditRecord {
                    sequence: candidate.next_audit_sequence,
                    tenant_id: runner.tenant_id.clone(),
                    actor: actor.to_owned(),
                    task_id: Some(body.task_id.clone()),
                    migration_id: Some(migration.migration_id.clone()),
                    operation: "reconcile".into(),
                    outcome: AuditOutcome::Rejected("epoch_fenced".into()),
                    detail: "wrong epoch reconcile leaves runner frozen".into(),
                    occurred_at_unix_ms: now,
                });
                candidate.next_audit_sequence += 1;
                self.commit_state(candidate)?;
            }
            return Err(ProtocolError::conflict_details(
                "epoch_fenced",
                "reconcile rejected: wrong epoch; runner stays frozen",
                json!({"epoch": body.execution_epoch, "current_epoch": migration.owner.execution_epoch}),
            ));
        }
        if runner.runner_id != migration.owner.runner_id
            || body.attempt_id != migration.owner.attempt_id
            || body.platform_instance_id != migration.platform_instance_id
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "reconcile",
                ProtocolError::conflict(
                    "second_writer_denied",
                    "reconcile does not match the single recognized execution instance",
                ),
                now,
            );
        }
        if migration.phase != MigrationPhase::Resumed
            || migration
                .start_intent
                .as_ref()
                .is_none_or(|intent| intent.state != StartIntentState::Confirmed)
        {
            return self.reject_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "reconcile",
                ProtocolError::frozen(
                    "start_unknown_frozen",
                    "authoritative start is not confirmed; freeze stays until start reconciliation",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        let Some(control_index) =
            Self::runner_control_index(&self.state, &runner.tenant_id, &runner.runner_id)
        else {
            return Err(ProtocolError::frozen(
                "runner_frozen",
                "runner control record missing",
                json!({}),
            ));
        };
        let mut candidate = self.state.clone();
        let control = &mut candidate.runner_controls[control_index];
        let was_frozen = control.requires_reconcile
            || Self::effective_frozen(control, now).0;
        control.requires_reconcile = false;
        control.frozen_since_unix_ms = None;
        control.last_heartbeat_unix_ms = Some(now);
        control.incarnation = runner.incarnation.clone();
        Self::audit_apply(
            &mut candidate,
            &runner.tenant_id,
            actor,
            Some(&body.task_id),
            Some(&migration.migration_id),
            "reconcile",
            "runner reconciled against authoritative state; freeze cleared",
            now,
        );
        self.commit_state(candidate)?;
        Ok(json!({
            "reconciled": true,
            "frozen": false,
            "was_frozen": was_frozen,
            "authoritative_epoch": migration.owner.execution_epoch,
            "attempt_id": migration.owner.attempt_id,
        }))
    }

    pub fn freeze_report(
        &self,
        runner: &RunnerPrincipal,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        let Some(control_index) =
            Self::runner_control_index(&self.state, &runner.tenant_id, &runner.runner_id)
        else {
            return Err(ProtocolError::not_found("runner_not_registered", "runner not registered"));
        };
        let control = &self.state.runner_controls[control_index];
        let (frozen, derived_since) = Self::effective_frozen(control, now);
        let frozen_since = control.frozen_since_unix_ms.or(derived_since);
        let in_flight: Vec<Value> = self
            .state
            .dispatches
            .iter()
            .filter(|record| {
                record.tenant_id == runner.tenant_id && record.runner_id == runner.runner_id
            })
            .map(|record| {
                let (disposition_class, effect_status) = match record.class {
                    SideEffectClass::TerminalCommand => (
                        "await_exit_status_or_unknown_effect_review",
                        if frozen {
                            "unknown_requires_review"
                        } else {
                            "accepted_in_flight"
                        },
                    ),
                    SideEffectClass::BackgroundProcess => (
                        "terminate_tree_evidence_or_unknown_effect_review",
                        if frozen {
                            "unknown_requires_review"
                        } else {
                            "accepted_in_flight"
                        },
                    ),
                    SideEffectClass::FileOrNetwork => (
                        "irreversible_keep_review",
                        if frozen {
                            "unknown_requires_review"
                        } else {
                            "accepted_in_flight"
                        },
                    ),
                };
                json!({
                    "operation_id": record.operation_id,
                    "task_id": record.task_id,
                    "attempt_id": record.attempt_id,
                    "execution_epoch": record.execution_epoch,
                    "class": record.class,
                    "accepted_at_unix_ms": record.accepted_at_unix_ms,
                    "disposition": disposition_class,
                    "effect_status": effect_status,
                    "stop_evidence": Value::Null,
                })
            })
            .collect();
        let cancel_checks: Vec<Value> = self
            .state
            .task_cancels
            .iter()
            .filter(|record| record.tenant_id == runner.tenant_id)
            .map(|record| {
                json!({
                    "task_id": record.task_id,
                    "state": record.state.as_str(),
                    "acknowledged": matches!(record.state, CancelState::Acknowledged | CancelState::ExitConfirmed),
                    "exit_confirmed": record.state == CancelState::ExitConfirmed,
                    "exit_unconfirmed": matches!(record.state, CancelState::Requested | CancelState::ExitUnconfirmed),
                })
            })
            .collect();
        Ok(json!({
            "runner_id": runner.runner_id,
            "incarnation": self.state.incarnation,
            "frozen": frozen,
            "new_dispatch_frozen": frozen,
            "frozen_since_unix_ms": frozen_since,
            "lease_ms": FREEZE_LEASE_MS,
            "in_flight": in_flight,
            "cancel_checks": cancel_checks,
            "zero_increment_claim": false,
            "claim": "new_dispatch_frozen_in_flight_effects_under_review",
            "stop_evidence_available": false,
            "requires_reconcile": frozen,
        }))
    }

    // -----------------------------------------------------------------------
    // M1 approval semantics (docs/17): grants, leases, fencing, barriers
    // -----------------------------------------------------------------------

    fn approval_idem_lookup(
        &mut self,
        tenant_id: &TenantId,
        principal: &str,
        operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        migration_id: Option<&MigrationId>,
        actor: &str,
        now: u64,
    ) -> Result<Option<Value>, ProtocolError> {
        let Some(key) = key else {
            return Ok(None);
        };
        let fingerprint = approval::approval_fingerprint(operation, resource_scope, body_value);
        match self.state.approval_domain.idempotency_lookup(
            tenant_id,
            principal,
            operation,
            resource_scope,
            key.as_str(),
            &fingerprint,
        ) {
            Ok(Some(record)) => Self::approval_replay_record(record).map(Some),
            Ok(None) => Ok(None),
            Err(error) => {
                let error = approval_protocol_error(error);
                self.audit_reject_only(
                    tenant_id,
                    actor,
                    None,
                    migration_id,
                    operation,
                    &error,
                    now,
                )?;
                Err(error)
            }
        }
    }

    fn approval_replay_record(
        record: approval::ApprovalIdempotencyRecord,
    ) -> Result<Value, ProtocolError> {
        let approval::ApprovalIdempotencyRecord {
            status,
            code,
            body,
            ..
        } = record;
        if code.is_none() {
            return Ok(body);
        }
        let fallback_code = body
            .get("code")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let message = body
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let authoritative_state_required = body
            .get("authoritative_state_required")
            .and_then(Value::as_bool)
            .unwrap_or(status >= 400);
        let details = body.get("details").cloned().unwrap_or(Value::Null);
        Err(ProtocolError {
            code: code.or(fallback_code).unwrap_or_default(),
            message,
            status,
            authoritative_state_required,
            details,
        })
    }

    fn approval_error_response_body(error: &ProtocolError) -> Value {
        json!({
            "code": error.code,
            "message": error.message,
            "operation_id": Value::Null,
            "authoritative_state_required": error.authoritative_state_required,
            "details": error.details,
            "status": error.status,
        })
    }

    fn approval_remember(
        candidate: &mut AuthorityState,
        tenant_id: &TenantId,
        principal: &str,
        operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        response: &Value,
        migration_id: Option<&MigrationId>,
        now: u64,
    ) {
        Self::approval_remember_outcome(
            candidate,
            tenant_id,
            principal,
            operation,
            resource_scope,
            key,
            body_value,
            200,
            None,
            response.clone(),
            migration_id,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn approval_remember_rejection(
        candidate: &mut AuthorityState,
        tenant_id: &TenantId,
        principal: &str,
        operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        error: &ProtocolError,
        migration_id: Option<&MigrationId>,
        now: u64,
    ) {
        Self::approval_remember_outcome(
            candidate,
            tenant_id,
            principal,
            operation,
            resource_scope,
            key,
            body_value,
            error.status,
            Some(error.code.clone()),
            Self::approval_error_response_body(error),
            migration_id,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn approval_remember_outcome(
        candidate: &mut AuthorityState,
        tenant_id: &TenantId,
        principal: &str,
        operation: &str,
        resource_scope: &str,
        key: Option<&IdempotencyKey>,
        body_value: &Value,
        status: u16,
        code: Option<String>,
        body: Value,
        migration_id: Option<&MigrationId>,
        now: u64,
    ) {
        let Some(key) = key else {
            return;
        };
        let fingerprint = approval::approval_fingerprint(operation, resource_scope, body_value);
        candidate
            .approval_domain
            .remember_idempotency(approval::ApprovalIdempotencyRecord {
                tenant_id: tenant_id.clone(),
                principal_id: principal.to_owned(),
                operation: operation.to_owned(),
                resource_scope: resource_scope.to_owned(),
                key: key.as_str().to_owned(),
                request_fingerprint: fingerprint,
                status,
                code,
                body,
                created_at_unix_ms: now,
                migration_id: migration_id.cloned(),
            });
    }

    pub fn issue_grant(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
        body: GrantIssueBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!("migration:{}", migration_id.as_str());
        if let Some(replay) = self.approval_idem_lookup(
            &device.tenant_id,
            actor,
            "grant_issue",
            &resource_scope,
            idempotency_key,
            &body_value,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "grant_issue",
                ProtocolError::bad_request("idempotency_key is required for grant issue"),
                now,
            );
        };
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        let Some(policy) = self
            .state
            .approval_domain
            .policy_for(&device.tenant_id, migration_id)
            .cloned()
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "approval_policy_missing",
                    "migration has no registered approval policy",
                ),
                now,
            );
        };
        if migration.phase != MigrationPhase::Ready {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict_details(
                    "grant_state_invalid",
                    "grant issuance requires Ready phase after validate and before SourceReleased/commit",
                    json!({"phase": migration.phase}),
                ),
                now,
            );
        }
        if let Err(error) = approval::validate_grant_scope(policy.effective(), &body.scope) {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict_details(
                    error.detail,
                    error.message,
                    json!({"reason": error.detail, "scope_error": error.code}),
                ),
                now,
            );
        }
        let max_ttl = policy
            .effective()
            .grant_policy
            .max_ttl_seconds
            .min(approval::M1_MAX_GRANT_TTL_SECONDS);
        if body.ttl_seconds == 0 || body.ttl_seconds > max_ttl {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict_details(
                    "grant_ttl_exceeds_bound",
                    format!("grant ttl must be in 1..={max_ttl} seconds"),
                    json!({"ttl_seconds": body.ttl_seconds, "max_ttl_seconds": max_ttl}),
                ),
                now,
            );
        }
        let ready = match &migration.ready_credential {
            Some(credential) => self.state.credentials.iter().find(|stored| {
                stored.tenant_id == device.tenant_id
                    && stored.credential.credential_id == credential.credential_id
            }),
            None => None,
        };
        let ready_ok = ready.is_some_and(|stored| {
            !stored.consumed
                && now <= stored.credential.expires_at_unix_ms
                && stored.credential.policy_digest.as_deref() == Some(policy.policy_digest.as_str())
        });
        if !ready_ok {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "ready_credential_required",
                    "grant issuance requires a live Ready credential bound to the approval policy",
                ),
                now,
            );
        }
        let existing = self
            .state
            .approval_domain
            .grants_for(&device.tenant_id, &migration.task_id, migration_id);
        if existing.iter().any(|grant| grant.state == approval::GrantState::Issued) {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_issue",
                "grant_issue",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "grant_conflict",
                    "at most one non-terminal grant per migration; existing issued grant must be revoked or expire",
                ),
                now,
            );
        }
        let grant_version = if existing.is_empty() {
            1
        } else {
            self.state
                .approval_domain
                .current_grant_version(&device.tenant_id, migration_id)
                + 1
        };
        let grant = approval::GrantRecord {
            grant_id: crate::random_token("grant"),
            tenant_id: device.tenant_id.clone(),
            task_id: migration.task_id.clone(),
            migration_id: migration_id.clone(),
            policy_version: policy.policy_version,
            policy_digest: policy.policy_digest.clone(),
            grant_version,
            scope: body.scope.clone(),
            issued_by: actor.to_owned(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now.saturating_add(body.ttl_seconds.saturating_mul(1000)),
            state: approval::GrantState::Issued,
            redeemed_attempt_id: None,
            redeemed_epoch: None,
            redeemed_at_unix_ms: None,
            terminal_reason: None,
        };
        let mut candidate = self.state.clone();
        candidate.approval_domain.grants.push(grant.clone());
        let response = json!({
            "grant": grant_view(&grant),
            "status": "issued",
            "replayed": false,
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "grant_issued",
            format!(
                "grant {} v{} issued ttl={}s policy_digest={}",
                grant.grant_id, grant.grant_version, body.ttl_seconds, grant.policy_digest
            ),
            now,
        );
        Self::push_event(
            &mut candidate,
            &device.tenant_id,
            &migration.task_id,
            &migration.execution_id,
            &migration.owner.attempt_id,
            migration.owner.execution_epoch,
            "grant_issued",
            json!({"migration_id": migration_id, "grant": grant_view(&grant)}),
            now,
        );
        Self::approval_remember(
            &mut candidate,
            &device.tenant_id,
            actor,
            "grant_issue",
            &resource_scope,
            Some(key),
            &body_value,
            &response,
            Some(migration_id),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn revoke_grant(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
        body: GrantRevokeBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!("migration:{}", migration_id.as_str());
        if let Some(replay) = self.approval_idem_lookup(
            &device.tenant_id,
            actor,
            "grant_revoke",
            &resource_scope,
            idempotency_key,
            &body_value,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "grant_revoke",
                ProtocolError::bad_request("idempotency_key is required for grant revoke"),
                now,
            );
        };
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "grant_revoke",
                "grant_revoke",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if self
            .state
            .approval_domain
            .grants_for(&device.tenant_id, &migration.task_id, migration_id)
            .is_empty()
        {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "grant_revoke",
                "grant_revoke",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict("grant_missing", "migration has no grant to revoke"),
                now,
            );
        }
        let committed = matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        );
        let current_attempt = committed.then(|| migration.owner.attempt_id.clone());
        let current_epoch = committed.then_some(migration.owner.execution_epoch);
        let mut candidate = self.state.clone();
        let barriers = match approval::revoke_grants_for_migration(
            &mut candidate.approval_domain,
            &device.tenant_id,
            &migration.task_id,
            migration_id,
            current_attempt.as_ref(),
            current_epoch,
            "grant_revoked",
            approval::GrantState::Revoked,
            &body.reason,
            now,
            &crate::random_token("barrier"),
        ) {
            Ok(barriers) => barriers,
            Err(error) => {
                return self.reject_approval_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "grant_revoke",
                    "grant_revoke",
                    &resource_scope,
                    Some(key),
                    &body_value,
                    approval_protocol_error(error),
                    now,
                );
            }
        };
        for barrier in &barriers {
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "revocation_barrier",
                format!(
                    "barrier {} state={:?} pending={:?} fence_at_trigger={}",
                    barrier.barrier_id,
                    barrier.state,
                    barrier.pending_lease_ids,
                    barrier.fence_at_trigger
                ),
                now,
            );
            Self::push_event(
                &mut candidate,
                &device.tenant_id,
                &migration.task_id,
                &migration.execution_id,
                &migration.owner.attempt_id,
                migration.owner.execution_epoch,
                "revocation_barrier",
                barrier_view(barrier),
                now,
            );
        }
        let response = json!({
            "migration_id": migration_id,
            "revoked": true,
            "reason": body.reason,
            "barriers": barriers.iter().map(|barrier| barrier_view(barrier)).collect::<Vec<_>>(),
            "drained": barriers.iter().all(|barrier| barrier.state == approval::BarrierState::Drained),
            "revocation_pending": barriers.iter().any(|barrier| barrier.state == approval::BarrierState::Draining),
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "grant_revoked",
            format!("grant revoked: {}", body.reason),
            now,
        );
        Self::approval_remember(
            &mut candidate,
            &device.tenant_id,
            actor,
            "grant_revoke",
            &resource_scope,
            Some(key),
            &body_value,
            &response,
            Some(migration_id),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn tighten_grant_policy(
        &mut self,
        device: &DevicePrincipal,
        migration_id: &MigrationId,
        idempotency_key: Option<&IdempotencyKey>,
        body: GrantTightenBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!("migration:{}", migration_id.as_str());
        if let Some(replay) = self.approval_idem_lookup(
            &device.tenant_id,
            actor,
            "policy_tighten",
            &resource_scope,
            idempotency_key,
            &body_value,
            Some(migration_id),
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(key) = idempotency_key else {
            return self.reject_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "policy_tighten",
                ProtocolError::bad_request("idempotency_key is required for policy tighten"),
                now,
            );
        };
        let Some(index) = Self::index_by_migration(&self.state, &device.tenant_id, migration_id)
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                None,
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::not_found("migration_not_found", "migration not found"),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        let Some(existing) = self
            .state
            .approval_domain
            .policy_for(&device.tenant_id, migration_id)
            .cloned()
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "approval_policy_missing",
                    "migration has no registered approval policy",
                ),
                now,
            );
        };
        let raw_bytes = match serde_json::to_vec(&body.approval_policy) {
            Ok(bytes) => bytes,
            Err(_) => Vec::new(),
        };
        let policy = match approval::parse_bounded_policy(&raw_bytes) {
            Ok(policy) => policy,
            Err(error) => {
                return self.reject_approval_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "policy_tighten",
                    "policy_tighten",
                    &resource_scope,
                    Some(key),
                    &body_value,
                    ProtocolError::new(
                        "invalid_category_content",
                        422,
                        error.message,
                        false,
                        json!({"category": "policy", "detail": error.detail}),
                    ),
                    now,
                );
            }
        };
        let digest = match approval::policy_digest(&policy) {
            Ok(digest) => digest,
            Err(error) => {
                return self.reject_approval_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "policy_tighten",
                    "policy_tighten",
                    &resource_scope,
                    Some(key),
                    &body_value,
                    ProtocolError::new(
                        "invalid_category_content",
                        422,
                        error.message,
                        false,
                        json!({"category": "policy", "detail": error.detail}),
                    ),
                    now,
                );
            }
        };
        if body.policy_version <= existing.policy_version {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict_details(
                    "policy_version_invalid",
                    "tightened policy version must be strictly greater than the current version",
                    json!({"current": existing.policy_version, "requested": body.policy_version}),
                ),
                now,
            );
        }
        if let Err(error) = approval::check_policy_widening(&existing.policy, &policy) {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::new(
                    "invalid_category_content",
                    422,
                    error.message,
                    false,
                    json!({"category": "policy", "detail": error.detail}),
                ),
                now,
            );
        }
        let Some(profile) = self
            .state
            .approval_domain
            .egress_profile(&policy.network.egress_profile_id)
        else {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "network_binding_invalid",
                    "network.egress_profile_id is not a registered profile",
                ),
                now,
            );
        };
        if profile.policy_digest != policy.network.egress_policy_digest {
            return self.reject_approval_audited(
                &device.tenant_id,
                actor,
                Some(&migration.task_id),
                Some(migration_id),
                "policy_tighten",
                "policy_tighten",
                &resource_scope,
                Some(key),
                &body_value,
                ProtocolError::conflict(
                    "network_binding_invalid",
                    "network.egress_policy_digest does not match registered profile digest",
                ),
                now,
            );
        }
        let ceiling_application = match self
            .state
            .approval_domain
            .folded_ceiling(&device.tenant_id, &migration.task_id)
        {
            Ok(None) => None,
            Ok(Some(folded)) => match approval::apply_policy_ceiling_with_mode(&policy, &folded, self.numeric_cap_mode) {
                Ok(application) => Some((folded, application)),
                Err(error) => {
                    return self.reject_approval_audited(
                        &device.tenant_id,
                        actor,
                        Some(&migration.task_id),
                        Some(migration_id),
                        "policy_tighten",
                        "policy_tighten",
                        &resource_scope,
                        Some(key),
                        &body_value,
                        ProtocolError::conflict_details(
                            error.detail,
                            error.message,
                            json!({"reason": error.detail, "policy_error": error.code}),
                        ),
                        now,
                    );
                }
            },
            Err(error) => {
                return self.reject_approval_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "policy_tighten",
                    "policy_tighten",
                    &resource_scope,
                    Some(key),
                    &body_value,
                    ProtocolError::conflict_details(
                        error.detail,
                        error.message,
                        json!({"reason": error.detail, "policy_error": error.code}),
                    ),
                    now,
                );
            }
        };
        let ceiling_report = ceiling_view(ceiling_application.as_ref());
        let committed = matches!(
            migration.phase,
            MigrationPhase::Committed | MigrationPhase::Resumed
        );
        let current_attempt = committed.then(|| migration.owner.attempt_id.clone());
        let current_epoch = committed.then_some(migration.owner.execution_epoch);
        let supports = profile.lease_begin_supported;
        let mut candidate = self.state.clone();
        candidate.migrations[index].policy_version = body.policy_version;
        candidate.approval_domain.policies.push(approval::StoredApprovalPolicy {
            tenant_id: device.tenant_id.clone(),
            task_id: migration.task_id.clone(),
            migration_id: migration_id.clone(),
            policy_version: body.policy_version,
            policy_digest: digest.clone(),
            policy,
            effective_policy: ceiling_application
                .as_ref()
                .map(|(_, application)| application.effective_policy.clone()),
            effective_policy_digest: ceiling_application
                .as_ref()
                .map(|(_, application)| application.effective_digest.clone()),
            ceiling_sources: ceiling_application
                .as_ref()
                .map(|(folded, _)| folded.sources.clone())
                .unwrap_or_default(),
            profile_supports_lease_begin: supports,
            registered_at_unix_ms: now,
        });
        let barriers = match approval::revoke_grants_for_migration(
            &mut candidate.approval_domain,
            &device.tenant_id,
            &migration.task_id,
            migration_id,
            current_attempt.as_ref(),
            current_epoch,
            "policy_tightened",
            approval::GrantState::Revoked,
            "policy_superseded",
            now,
            &crate::random_token("barrier"),
        ) {
            Ok(barriers) => barriers,
            Err(error) => {
                return self.reject_approval_audited(
                    &device.tenant_id,
                    actor,
                    Some(&migration.task_id),
                    Some(migration_id),
                    "policy_tighten",
                    "policy_tighten",
                    &resource_scope,
                    Some(key),
                    &body_value,
                    approval_protocol_error(error),
                    now,
                );
            }
        };
        let response = json!({
            "migration_id": migration_id,
            "tightened": true,
            "policy_version": body.policy_version,
            "policy_digest": digest,
            "policy_ceiling": ceiling_report,
            "barriers": barriers.iter().map(|barrier| barrier_view(barrier)).collect::<Vec<_>>(),
            "drained": barriers.iter().all(|barrier| barrier.state == approval::BarrierState::Drained),
            "revocation_pending": barriers.iter().any(|barrier| barrier.state == approval::BarrierState::Draining),
        });
        Self::audit_apply(
            &mut candidate,
            &device.tenant_id,
            actor,
            Some(&migration.task_id),
            Some(migration_id),
            "policy_tightened",
            format!(
                "approval policy tightened v{} -> v{} ({})",
                existing.policy_version, body.policy_version, body.reason
            ),
            now,
        );
        Self::approval_remember(
            &mut candidate,
            &device.tenant_id,
            actor,
            "policy_tighten",
            &resource_scope,
            Some(key),
            &body_value,
            &response,
            Some(migration_id),
            now,
        );
        self.commit_state(candidate)?;
        Ok(response)
    }

    pub fn begin_lease(
        &mut self,
        runner: &RunnerPrincipal,
        lease_id: &str,
        body: LeaseBeginBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!(
            "task:{}:attempt:{}:lease:{}",
            body.task_id.as_str(),
            body.attempt_id.as_str(),
            lease_id
        );
        if let Some(replay) = self.approval_idem_lookup(
            &runner.tenant_id,
            actor,
            "lease_begin",
            &resource_scope,
            body.idempotency_key.as_ref(),
            &body_value,
            None,
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(index) = Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "lease_begin",
                "lease_begin",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                ProtocolError::conflict(
                    "lease_not_found",
                    "execution lease not found for current owner",
                ),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        let owner_ok = migration.owner.runner_id == runner.runner_id
            && migration.owner.attempt_id == body.attempt_id
            && migration.owner.execution_epoch == body.execution_epoch
            && matches!(migration.phase, MigrationPhase::Committed | MigrationPhase::Resumed);
        if !owner_ok {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "lease_begin",
                "lease_begin",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                ProtocolError::conflict(
                    "lease_not_found",
                    "execution lease not found for current owner",
                ),
                now,
            );
        }
        let policy = self
            .state
            .approval_domain
            .policy_for(&runner.tenant_id, &migration.migration_id)
            .cloned();
        let profile_supports = policy
            .as_ref()
            .is_some_and(|policy| policy.profile_supports_lease_begin);
        let mut candidate = self.state.clone();
        if let Err(error) = Self::apply_due_grant_expiry(
            &mut candidate,
            &runner.tenant_id,
            &migration,
            actor,
            "lease_begin",
            now,
        ) {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "lease_begin",
                "lease_begin",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                error,
                now,
            );
        }
        match approval::begin_lease(
            &mut candidate.approval_domain,
            approval::BeginLeaseInput {
                tenant_id: &runner.tenant_id,
                task_id: &body.task_id,
                attempt_id: &body.attempt_id,
                execution_epoch: body.execution_epoch,
                lease_id,
                fence_token: body.fence_token,
                now,
                profile_supports_lease_begin: profile_supports,
            },
        ) {
            Ok(lease) => {
                let response = json!({
                    "lease": lease_view(&lease),
                    "status": "active",
                    "replayed": false,
                });
                Self::audit_apply(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_begun",
                    format!(
                        "lease {} active fence_token={} attempt={} epoch={}",
                        lease.lease_id, lease.fence_token, lease.attempt_id, lease.execution_epoch
                    ),
                    now,
                );
                Self::push_event(
                    &mut candidate,
                    &runner.tenant_id,
                    &body.task_id,
                    &migration.execution_id,
                    &body.attempt_id,
                    body.execution_epoch,
                    "lease_begun",
                    lease_view(&lease),
                    now,
                );
                Self::approval_remember(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    "lease_begin",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    &response,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                Ok(response)
            }
            Err(error) => {
                let protocol_error = approval_protocol_error(error);
                Self::audit_push(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_begin",
                    AuditOutcome::Rejected(protocol_error.code.clone()),
                    protocol_error.message.clone(),
                    now,
                );
                Self::approval_remember_rejection(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    "lease_begin",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    &protocol_error,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                Err(protocol_error)
            }
        }
    }

    pub fn settle_lease(
        &mut self,
        runner: &RunnerPrincipal,
        lease_id: &str,
        body: LeaseSettleBody,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = runner.runner_id.as_str();
        let body_value = serde_json::to_value(&body).unwrap_or(Value::Null);
        let resource_scope = format!(
            "task:{}:attempt:{}:lease:{}",
            body.task_id.as_str(),
            body.attempt_id.as_str(),
            lease_id
        );
        if let Some(replay) = self.approval_idem_lookup(
            &runner.tenant_id,
            actor,
            "lease_settle",
            &resource_scope,
            body.idempotency_key.as_ref(),
            &body_value,
            None,
            actor,
            now,
        )? {
            return Ok(replay);
        }
        let Some(index) = Self::latest_task_index(&self.state, &runner.tenant_id, &body.task_id)
        else {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                None,
                "lease_settle",
                "lease_settle",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                ProtocolError::conflict(
                    "lease_not_found",
                    "execution lease not found for current owner",
                ),
                now,
            );
        };
        let migration = self.state.migrations[index].clone();
        if migration.owner.runner_id != runner.runner_id {
            return self.reject_approval_audited(
                &runner.tenant_id,
                actor,
                Some(&body.task_id),
                Some(&migration.migration_id),
                "lease_settle",
                "lease_settle",
                &resource_scope,
                body.idempotency_key.as_ref(),
                &body_value,
                ProtocolError::conflict(
                    "lease_not_found",
                    "execution lease not found for current owner",
                ),
                now,
            );
        }
        let settlement = match body.settlement.as_str() {
            "applied" => approval::Settlement::Applied,
            "not_applied" => approval::Settlement::NotApplied,
            "unknown" => approval::Settlement::Unknown,
            _ => {
                return self.reject_approval_audited(
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_settle",
                    "lease_settle",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    ProtocolError::new(
                        "invalid_settlement",
                        400,
                        "settlement must be one of applied|not_applied|unknown",
                        false,
                        json!({}),
                    ),
                    now,
                );
            }
        };
        let mut candidate = self.state.clone();
        match approval::settle_lease(
            &mut candidate.approval_domain,
            &runner.tenant_id,
            &body.task_id,
            &body.attempt_id,
            body.execution_epoch,
            lease_id,
            body.fence_token,
            settlement,
            now,
        ) {
            Ok(lease) => {
                let barriers = approval::effective_barriers(
                    &candidate.approval_domain,
                    &runner.tenant_id,
                    &body.task_id,
                    &body.attempt_id,
                );
                let response = json!({
                    "lease": lease_view(&lease),
                    "status": "settled",
                    "settlement": body.settlement,
                    "barriers": barriers.iter().map(|barrier| barrier_view(barrier)).collect::<Vec<_>>(),
                    "drained": barriers.iter().all(|barrier| barrier.state == approval::BarrierState::Drained),
                    "revocation_pending": barriers.iter().any(|barrier| barrier.state == approval::BarrierState::Draining),
                    "replayed": false,
                });
                Self::audit_apply(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_settled",
                    format!(
                        "lease {} settled settlement={} immutable_fence={}",
                        lease.lease_id, body.settlement, lease.fence_token
                    ),
                    now,
                );
                Self::push_event(
                    &mut candidate,
                    &runner.tenant_id,
                    &body.task_id,
                    &migration.execution_id,
                    &body.attempt_id,
                    body.execution_epoch,
                    "lease_settled",
                    json!({"lease": lease_view(&lease), "settlement": body.settlement}),
                    now,
                );
                Self::approval_remember(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    "lease_settle",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    &response,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                Ok(response)
            }
            Err(error) => {
                let protocol_error = approval_protocol_error(error);
                Self::audit_push(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    Some(&body.task_id),
                    Some(&migration.migration_id),
                    "lease_settle",
                    AuditOutcome::Rejected(protocol_error.code.clone()),
                    protocol_error.message.clone(),
                    now,
                );
                Self::approval_remember_rejection(
                    &mut candidate,
                    &runner.tenant_id,
                    actor,
                    "lease_settle",
                    &resource_scope,
                    body.idempotency_key.as_ref(),
                    &body_value,
                    &protocol_error,
                    Some(&migration.migration_id),
                    now,
                );
                self.commit_state(candidate)?;
                Err(protocol_error)
            }
        }
    }

    pub fn attempt_barriers(
        &self,
        device: &DevicePrincipal,
        task_id: &TaskId,
        attempt_id: &AttemptId,
    ) -> Result<Value, ProtocolError> {
        let Some(index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        };
        let migration = &self.state.migrations[index];
        let barriers = approval::effective_barriers(
            &self.state.approval_domain,
            &device.tenant_id,
            task_id,
            attempt_id,
        );
        Ok(json!({
            "task_id": task_id,
            "attempt_id": attempt_id,
            "migration_id": migration.migration_id,
            "current_fence": self.state.approval_domain.current_fence(&device.tenant_id, task_id, attempt_id),
            "barriers": barriers.iter().map(|barrier| barrier_view(barrier)).collect::<Vec<_>>(),
        }))
    }

    pub fn sweep_lease_timeouts(
        &mut self,
        device: &DevicePrincipal,
        task_id: &TaskId,
    ) -> Result<Value, ProtocolError> {
        let now = self.now();
        self.check_blocked()?;
        let actor = device.subject.as_str();
        let Some(index) = Self::latest_task_index(&self.state, &device.tenant_id, task_id) else {
            return Err(ProtocolError::not_found("task_not_found", "task not found"));
        };
        let migration = self.state.migrations[index].clone();
        let mut candidate = self.state.clone();
        let expiry_barriers = match Self::apply_due_grant_expiry(
            &mut candidate,
            &device.tenant_id,
            &migration,
            actor,
            "lease_timeout_sweep",
            now,
        ) {
            Ok(barriers) => barriers,
            Err(error) => {
                return self.reject_audited(
                    &device.tenant_id,
                    actor,
                    Some(task_id),
                    Some(&migration.migration_id),
                    "lease_timeout_sweep",
                    error,
                    now,
                );
            }
        };
        let expired_leases = approval::expire_due_issued_leases(
            &mut candidate.approval_domain,
            &device.tenant_id,
            task_id,
            now,
        );
        for lease_id in &expired_leases {
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "lease_expired",
                format!("issued lease {lease_id} expired before begin at ttl"),
                now,
            );
        }
        let review_ids = approval::escalate_lease_timeouts(
            &mut candidate.approval_domain,
            &device.tenant_id,
            task_id,
            now,
        );
        let mut escalation_records = Vec::new();
        for review_id in &review_ids {
            if let Some(lease) = candidate
                .approval_domain
                .leases
                .iter()
                .find(|lease| lease.unknown_effect_review_id.as_deref() == Some(review_id.as_str()))
                .cloned()
            {
                Self::audit_apply(
                    &mut candidate,
                    &device.tenant_id,
                    actor,
                    Some(&lease.task_id),
                    Some(&lease.migration_id),
                    "lease_timeout_unknown_effect",
                    format!(
                        "lease {} timed out; unknown effect review {} required (never marked not executed)",
                        lease.lease_id, review_id
                    ),
                    now,
                );
                escalation_records.push(json!({
                    "review_id": review_id,
                    "lease_id": lease.lease_id,
                    "task_id": lease.task_id,
                    "attempt_id": lease.attempt_id,
                }));
            }
        }
        let mut expired_approvals = Vec::new();
        let approval_indices: Vec<usize> = candidate
            .approvals
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                record.tenant_id == device.tenant_id
                    && record.task_id == *task_id
                    && approval_is_unresolved_pending(record)
                    && now > record.expires_at_unix_ms
            })
            .map(|(index, _)| index)
            .collect();
        for approval_index in approval_indices {
            let approval_id = candidate.approvals[approval_index].approval_id.clone();
            let attempt_id = candidate.approvals[approval_index].attempt_id.clone();
            let execution_epoch = candidate.approvals[approval_index].execution_epoch;
            candidate.approvals[approval_index].state = Some("expired".to_owned());
            candidate.approvals[approval_index].decision_kind = Some("expired".to_owned());
            Self::audit_apply(
                &mut candidate,
                &device.tenant_id,
                actor,
                Some(task_id),
                Some(&migration.migration_id),
                "approval_expired",
                format!("approval {approval_id} expired at ttl without auto-approval or execution"),
                now,
            );
            Self::push_event(
                &mut candidate,
                &device.tenant_id,
                task_id,
                &migration.execution_id,
                &attempt_id,
                execution_epoch,
                "approval_expired",
                json!({
                    "approval_id": approval_id,
                    "decision": "cancelled",
                    "reason": "expired"
                }),
                now,
            );
            expired_approvals.push(approval_id.to_string());
        }
        let task_barriers: Vec<approval::RevocationBarrier> = candidate
            .approval_domain
            .barriers
            .iter()
            .filter(|barrier| {
                barrier.tenant_id == device.tenant_id && barrier.task_id == *task_id
            })
            .cloned()
            .collect();
        let before_idempotency = candidate.approval_domain.idempotency.len();
        let _ = self.cleanup_approval_idempotency(&mut candidate, None, now);
        let idempotency_cleaned = candidate.approval_domain.idempotency.len() != before_idempotency;
        let changed = !expiry_barriers.is_empty()
            || !expired_leases.is_empty()
            || !review_ids.is_empty()
            || !expired_approvals.is_empty()
            || idempotency_cleaned;
        if changed {
            self.commit_state(candidate)?;
        }
        Ok(json!({
            "escalated": escalation_records,
            "review_ids": review_ids,
            "expired_leases": expired_leases,
            "expired_approvals": expired_approvals,
            "barriers": task_barriers.iter().map(barrier_view).collect::<Vec<_>>(),
            "drained": task_barriers.iter().all(|barrier| barrier.state == approval::BarrierState::Drained),
            "revocation_pending": task_barriers.iter().any(|barrier| barrier.state == approval::BarrierState::Draining),
        }))
    }
}

fn approval_protocol_error(error: approval::ApprovalError) -> ProtocolError {
    ProtocolError::conflict_details(
        error.code,
        error.message,
        json!({"reason": error.reason}),
    )
}

/// Wire view of how the server-side policy ceiling affected an accepted
/// policy (docs/17 §3.3 step 5 "注明来源").
fn ceiling_view(
    application: Option<&(approval::FoldedCeiling, approval::CeilingApplication)>,
) -> Value {
    match application {
        None => json!({
            "applied": false,
            "sources": [],
            "tightened_by": [],
            "effective_policy_digest": Value::Null,
        }),
        Some((folded, application)) => json!({
            "applied": true,
            "sources": folded.sources,
            "tightened_by": application.tightened_by,
            "effective_policy_digest": application.effective_digest,
        }),
    }
}

fn grant_view(grant: &approval::GrantRecord) -> Value {
    json!({
        "grant_id": grant.grant_id,
        "tenant_id": grant.tenant_id,
        "task_id": grant.task_id,
        "migration_id": grant.migration_id,
        "policy_version": grant.policy_version,
        "policy_digest": grant.policy_digest,
        "grant_version": grant.grant_version,
        "scope": grant.scope,
        "issued_by": grant.issued_by,
        "issued_at_unix_ms": grant.issued_at_unix_ms,
        "expires_at_unix_ms": grant.expires_at_unix_ms,
        "state": grant.state.as_str(),
        "redeemed_attempt_id": grant.redeemed_attempt_id,
        "redeemed_epoch": grant.redeemed_epoch,
        "redeemed_at_unix_ms": grant.redeemed_at_unix_ms,
        "terminal_reason": grant.terminal_reason,
    })
}

fn lease_view(lease: &approval::ExecutionLeaseRecord) -> Value {
    json!({
        "lease_id": lease.lease_id,
        "tenant_id": lease.tenant_id,
        "task_id": lease.task_id,
        "migration_id": lease.migration_id,
        "attempt_id": lease.attempt_id,
        "execution_epoch": lease.execution_epoch,
        "approval_id": lease.approval_id,
        "decision_kind": lease.decision_kind,
        "grant_id": lease.grant_id,
        "grant_version": lease.grant_version,
        "policy_version": lease.policy_version,
        "policy_digest": lease.policy_digest,
        "option_id": lease.option_id,
        "option_fingerprint": lease.option_fingerprint,
        "lease_scope": lease.lease_scope,
        "fence_token": lease.fence_token,
        "state": lease.state.as_str(),
        "issued_at_unix_ms": lease.issued_at_unix_ms,
        "expires_at_unix_ms": lease.expires_at_unix_ms,
        "begun_at_unix_ms": lease.begun_at_unix_ms,
        "settled_at_unix_ms": lease.settled_at_unix_ms,
        "settlement": lease.settlement.map(|settlement| match settlement {
            approval::Settlement::Applied => "applied",
            approval::Settlement::NotApplied => "not_applied",
            approval::Settlement::Unknown => "unknown",
        }),
        "revoke_requested_at_unix_ms": lease.revoke_requested_at_unix_ms,
        "outstanding_timeout_at_unix_ms": lease.outstanding_timeout_at_unix_ms,
        "unknown_effect_review_id": lease.unknown_effect_review_id,
    })
}

fn barrier_view(barrier: &approval::RevocationBarrier) -> Value {
    json!({
        "barrier_id": barrier.barrier_id,
        "tenant_id": barrier.tenant_id,
        "task_id": barrier.task_id,
        "migration_id": barrier.migration_id,
        "attempt_id": barrier.attempt_id,
        "triggered_by": barrier.triggered_by,
        "fence_at_trigger": barrier.fence_at_trigger,
        "state": match barrier.state {
            approval::BarrierState::Draining => "draining",
            approval::BarrierState::Drained => "drained",
            approval::BarrierState::UnknownEffectEscalated => "unknown_effect_escalated",
        },
        "pending_lease_ids": barrier.pending_lease_ids,
        "started_at_unix_ms": barrier.started_at_unix_ms,
        "deadline_unix_ms": barrier.deadline_unix_ms,
        "unknown_effect_review_ids": barrier.unknown_effect_review_ids,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeReportSummary {
    pub frozen: bool,
    pub zero_increment_claim: bool,
}

fn open_error(error: crate::ControllerError) -> ProtocolError {
    match error {
        crate::ControllerError::Conflict { existing } => ProtocolError::new(
            "owner_conflict",
            409,
            format!("data directory already owned by pid {}", existing.pid),
            false,
            json!({"pid": existing.pid, "owner_id": existing.owner_id}),
        ),
        crate::ControllerError::OwnerLockUnreadable => ProtocolError::new(
            "owner_lock_unreadable",
            409,
            "owner lock unreadable",
            false,
            json!({}),
        ),
        other => ProtocolError::persistence_failed(other.to_string()),
    }
}

fn validate_state(state: &AuthorityState) -> Result<(), ProtocolError> {
    let corrupt = |reason: &str| {
        Err(ProtocolError::new(
            "corrupt_state",
            500,
            format!("authority state corrupt: {reason}"),
            true,
            json!({}),
        ))
    };
    if state.schema_version != AUTHORITY_SCHEMA_VERSION
        || state.next_audit_sequence == 0
        || state.next_event_sequence == 0
        || state.incarnation.is_empty()
    {
        return corrupt("unsupported schema or sequence");
    }
    if state.audits.iter().any(|audit| audit.sequence >= state.next_audit_sequence) {
        return corrupt("audit sequence ahead");
    }
    if state
        .audits
        .windows(2)
        .any(|pair| pair[0].sequence >= pair[1].sequence)
    {
        return corrupt("audit sequence not strictly increasing");
    }
    if state
        .events
        .iter()
        .any(|event| event.sequence >= state.next_event_sequence)
    {
        return corrupt("event sequence ahead");
    }
    if state
        .events
        .windows(2)
        .any(|pair| pair[0].sequence >= pair[1].sequence)
    {
        return corrupt("event sequence not strictly increasing");
    }
    for (index, migration) in state.migrations.iter().enumerate() {
        if state.migrations[..index].iter().any(|other| {
            other.tenant_id == migration.tenant_id && other.migration_id == migration.migration_id
        }) {
            return corrupt("duplicate tenant-scoped migration id");
        }
        if migration.state_version == 0 {
            return corrupt("migration state_version must start at 1");
        }
        if migration.phase.is_escalation() != migration.review_origin.is_some() {
            return corrupt("phase and review_origin inconsistent");
        }
    }
    for (index, record) in state.idempotency.iter().enumerate() {
        if state.idempotency[..index]
            .iter()
            .any(|other| other.tenant_id == record.tenant_id && other.key == record.key)
        {
            return corrupt("duplicate tenant-scoped idempotency key");
        }
    }
    Ok(())
}

fn persist_state(
    path: &Path,
    owner: &crate::OwnerGuard,
    state: &AuthorityState,
) -> Result<(), ProtocolError> {
    let parent = crate::data_dir(path);
    crate::create_private_dir(&owner.scratch_dir)
        .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
    let file_name = path.file_name().unwrap_or_else(|| std::ffi::OsStr::new("state"));
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = owner.scratch_dir.join(tmp_name);
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
    {
        use std::io::Write;
        let mut file = crate::private_file_options()
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
        }
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| ProtocolError::persistence_failed(error.to_string()))?;
    }
    if !owner.still_owns_path() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ProtocolError::persistence_failed("owner lock replaced"));
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ProtocolError::persistence_failed(error.to_string()));
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

// Keep the unused imports referenced in schema positions above tidy for tests.
#[allow(dead_code)]
fn _type_anchors(
    _: Option<CaptureId>,
    _: Option<EventId>,
    _: Option<ToolClass>,
    _: Option<UploadId>,
    _: Option<serde_json::Map<String, Value>>,
    _: Option<BTreeMap<String, Value>>,
) {
    let _ = registry::views();
}

#[cfg(test)]
mod r1_retention_tests {
    use super::*;
    use crate::production::RetentionGovernanceConfig;

    fn tid(raw: &str) -> TenantId {
        TenantId::try_from(raw.to_owned()).unwrap()
    }

    fn task(raw: &str) -> TaskId {
        TaskId::try_from(raw.to_owned()).unwrap()
    }

    fn new_test_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "evoremote-{label}-{}-{}",
            std::process::id(),
            crate::random_token("unit")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cleanup_config() -> RetentionGovernanceConfig {
        RetentionGovernanceConfig {
            idempotency_retention_ms: 86_400_000,
            audit_retention_ms: 86_400_000,
            event_retention_ms: 86_400_000,
            alert_retention_ms: 86_400_000,
            dry_run: false,
        }
    }

    /// Expired approval idempotency record. `migration_id: None` is the legacy
    /// shape (released only once the whole tenant is quiescent); `Some(..)`
    /// points at a migration whose phase decides releasability.
    fn seed_approval_idempotency(
        auth: &mut Authority,
        tenant_id: &TenantId,
        key: &str,
        migration_id: Option<&MigrationId>,
        t0: u64,
    ) {
        auth.state
            .approval_domain
            .idempotency
            .push(approval::ApprovalIdempotencyRecord {
                tenant_id: tenant_id.clone(),
                principal_id: "dev".to_owned(),
                operation: "grant".to_owned(),
                resource_scope: "scope".to_owned(),
                key: key.to_owned(),
                request_fingerprint: "fp".to_owned(),
                status: 200,
                code: None,
                body: json!({}),
                created_at_unix_ms: t0,
                migration_id: migration_id.cloned(),
            });
    }

    fn seed_migration(
        auth: &mut Authority,
        tenant_id: &TenantId,
        task_id: &TaskId,
        suffix: &str,
        phase: MigrationPhase,
        t0: u64,
    ) -> MigrationId {
        let owner = ExecutionOwner {
            kind: OwnerKind::LocalRunner,
            runner_id: RunnerId::try_from("runner-1".to_owned()).unwrap(),
            attempt_id: AttemptId::try_from("att-1".to_owned()).unwrap(),
            execution_epoch: 1,
        };
        let migration_id = MigrationId::try_from(format!("mig-{suffix}")).unwrap();
        auth.state.migrations.push(AuthorityMigration {
            tenant_id: tenant_id.clone(),
            task_id: task_id.clone(),
            execution_id: ExecutionId::try_from(format!("exec-{suffix}")).unwrap(),
            migration_id: migration_id.clone(),
            direction: Direction::Forward,
            phase,
            review_origin: None,
            state_version: 1,
            source_owner: owner.clone(),
            owner,
            target_kind: OwnerKind::RemoteRunner,
            target_runner_id: RunnerId::try_from("runner-2".to_owned()).unwrap(),
            target_attempt_id: AttemptId::try_from("att-2".to_owned()).unwrap(),
            platform_instance_id: PlatformInstanceId::try_from("plat-1".to_owned()).unwrap(),
            image_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001".to_owned(),
            policy_version: 1,
            manifest_digest: None,
            package_verified: false,
            upload_id: None,
            ready_credential: None,
            source_release: None,
            commit: None,
            start_intent: None,
            _legacy_recovery_credential: None,
            needs_review_reason: None,
            created_at_unix_ms: t0,
            updated_at_unix_ms: t0,
        });
        migration_id
    }

    fn remaining_keys(auth: &Authority) -> Vec<String> {
        auth.state
            .approval_domain
            .idempotency
            .iter()
            .map(|record| record.key.clone())
            .collect()
    }

    #[test]
    fn retention_cleanup_scopes_approval_idempotency_protects_unfreeze_and_active_events() {
        let dir = new_test_dir("r1-unit");
        let data_path = dir.join("authority.json");
        let t0: u64 = 1_700_000_000_000;
        let clock: Clock = Box::new(move || t0);
        let mut auth = Authority::open_with_clock(&data_path, clock).unwrap();

        let tenant_a = tid("tenant-a");
        let tenant_b = tid("tenant-b");
        let task_a = task("task-active-a");
        let task_done = task("task-done-a");

        // Legacy (migration_id: None) records for both tenants, past retention.
        seed_approval_idempotency(&mut auth, &tenant_a, "idem-a", None, t0);
        seed_approval_idempotency(&mut auth, &tenant_b, "idem-b", None, t0);

        // Seed an active migration for task_a (non-terminal) with an expired event.
        // This also keeps tenant-a NON-quiescent, so `idem-a` is held back by the
        // "legacy record + active migration" rule on its own.
        seed_migration(&mut auth, &tenant_a, &task_a, "active-a", MigrationPhase::Preparing, t0);
        // Add an extra event for task_a (active -> must NOT be pruned, kills M18).
        auth.state.events.push(TaskEventRecord {
            sequence: 1,
            stream_epoch: "epoch-1".to_owned(),
            tenant_id: tenant_a.clone(),
            task_id: task_a.clone(),
            execution_id: ExecutionId::try_from("exec-active-a".to_owned()).unwrap(),
            attempt_id: AttemptId::try_from("att-1".to_owned()).unwrap(),
            execution_epoch: 1,
            event_type: "output".to_owned(),
            payload: json!({"text": "hi"}),
            occurred_at_unix_ms: t0,
        });
        // Add an Applied "unfreeze_source" audit on terminal task_done (Minor-C-1 -> must NOT be pruned).
        Authority::audit_apply(
            &mut auth.state,
            &tenant_a,
            "runner",
            Some(&task_done),
            None,
            "unfreeze_source",
            "unfroze".to_owned(),
            t0,
        );

        // r2 Major-R2-1: an Aborted migration for tenant-a plus an expired record that
        // points at it. That record satisfies EVERY releasability rule (retention elapsed,
        // target migration terminal, no pending approval, no live lease), so within a
        // tenant-b scoped cleanup the tenant_scope guard is its only protection. Without
        // this record the guard was never the object under test (mutation N1 survived).
        let aborted = seed_migration(
            &mut auth,
            &tenant_a,
            &task("task-aborted-a"),
            "aborted-a",
            MigrationPhase::Aborted,
            t0,
        );
        seed_approval_idempotency(&mut auth, &tenant_a, "idem-a-aborted", Some(&aborted), t0);

        let now = t0 + 40 * 24 * 60 * 60 * 1000;
        let cfg = cleanup_config();

        // Scope cleanup to tenant-b FIRST: must remove ONLY tenant-b's approval idempotency record.
        let res_b = auth
            .run_retention_cleanup(&cfg, Some(&tenant_b), "operator:admin", now)
            .unwrap();
        assert_eq!(res_b["removed"]["approval_idempotency"], 1, "exactly tenant-b's record");
        assert_eq!(res_b["by_tenant"]["tenant-b"]["approval_idempotency"], 1);
        assert!(res_b["by_tenant"].get("tenant-a").is_none());
        assert_eq!(
            remaining_keys(&auth),
            vec!["idem-a".to_owned(), "idem-a-aborted".to_owned()],
            "tenant-a's releasable Aborted-migration record must survive a tenant-b scoped cleanup"
        );

        // Global cleanup now: active task event (M18) & unfreeze_source audit (Minor-C-1) MUST remain.
        // The Aborted-migration record is released; the legacy record stays (tenant not quiescent).
        let res_all = auth
            .run_retention_cleanup(&cfg, None, "operator:admin", now)
            .unwrap();
        assert_eq!(res_all["removed"]["approval_idempotency"], 1);
        assert_eq!(res_all["by_tenant"]["tenant-a"]["approval_idempotency"], 1);
        assert_eq!(res_all["removed"]["events"], 0, "active task events must be kept");
        assert_eq!(remaining_keys(&auth), vec!["idem-a".to_owned()]);
        assert!(
            auth.state
                .audits
                .iter()
                .any(|a| a.operation == "unfreeze_source"),
            "unfreeze_source audit must be protected"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // r2 review (Major-R2-1): tenant-a is QUIESCENT (no migration / no pending / no live
    // lease), so a tenant-b scoped cleanup can only be held back by the tenant_scope guard
    // itself. Deleting the guard releases tenant-a's record in the B-scoped pass below.
    #[test]
    fn r2_tenant_scope_guard_is_the_only_protection_for_quiescent_tenant() {
        let dir = new_test_dir("r2-unit");
        let data_path = dir.join("authority.json");
        let t0: u64 = 1_700_000_000_000;
        let clock: Clock = Box::new(move || t0);
        let mut auth = Authority::open_with_clock(&data_path, clock).unwrap();
        let tenant_a = tid("tenant-a");
        let tenant_b = tid("tenant-b");
        for (t, k) in [(&tenant_a, "idem-a"), (&tenant_b, "idem-b")] {
            seed_approval_idempotency(&mut auth, t, k, None, t0);
        }
        let now = t0 + 40 * 24 * 60 * 60 * 1000;
        let cfg = cleanup_config();
        let res_b = auth
            .run_retention_cleanup(&cfg, Some(&tenant_b), "operator:admin", now)
            .unwrap();
        assert_eq!(res_b["removed"]["approval_idempotency"], 1);
        assert_eq!(remaining_keys(&auth), vec!["idem-a".to_owned()]);
        assert!(
            auth.state
                .audits
                .iter()
                .filter(|a| a.operation == "approval_idempotency_cleanup")
                .all(|a| a.tenant_id == tenant_b),
            "no approval_idempotency_cleanup audit may be filed against tenant-a"
        );
        // dry_run reports the same scope split without touching state (kills M22 here too).
        let dry = RetentionGovernanceConfig {
            dry_run: true,
            ..cleanup_config()
        };
        let res_dry = auth
            .run_retention_cleanup(&dry, Some(&tenant_a), "operator:admin", now)
            .unwrap();
        assert_eq!(res_dry["removed"]["approval_idempotency"], 1);
        assert_eq!(remaining_keys(&auth), vec!["idem-a".to_owned()]);
        // Global cleanup releases the remaining quiescent record.
        let res_all = auth
            .run_retention_cleanup(&cfg, None, "operator:admin", now)
            .unwrap();
        assert_eq!(res_all["removed"]["approval_idempotency"], 1);
        assert!(auth.state.approval_domain.idempotency.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
