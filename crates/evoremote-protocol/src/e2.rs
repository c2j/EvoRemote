//! E2 wire schema: authenticated control requests for the networked
//! controller, execution-right evidence, and the v1 handoff package.
//!
//! Every request body rejects unknown fields. Authentication principals are
//! constructed by the server only and are deliberately not deserializable.

use crate::{
    ApprovalOption, ApprovalScope, AttemptId, CaptureId, CredentialId, DeviceId,
    ExecutionId, IntentId, MigrationId, OperationId, PlatformInstanceId,
    RunnerId, TaskId, TenantId, ToolCallId, ToolClass, UserId,
};
use serde::{Deserialize, Serialize};

pub const PACKAGE_SCHEMA_VERSION: u32 = 1;
pub const CREDENTIAL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePrincipal {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub subject: UserId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerPrincipal {
    pub tenant_id: TenantId,
    pub runner_id: RunnerId,
    pub incarnation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMigrationBody {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub source_runner_id: RunnerId,
    pub source_attempt_id: AttemptId,
    pub source_epoch: u64,
    pub target_runner_id: RunnerId,
    pub target_attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub image_digest: String,
    pub policy_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseMigrationBody {
    pub migration_id: MigrationId,
    pub target_runner_id: RunnerId,
    pub target_attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub image_digest: String,
    pub policy_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUploadBody {
    pub manifest_digest: String,
    pub total_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateBody {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteUploadBody {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceReleaseBody {
    pub source_runner_id: RunnerId,
    pub source_epoch: u64,
    pub manifest_digest: String,
    pub stop_proof_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyCredential {
    pub credential_version: u32,
    pub credential_id: CredentialId,
    pub migration_id: MigrationId,
    pub task_id: TaskId,
    pub target_runner_id: RunnerId,
    pub target_attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub manifest_digest: String,
    pub image_digest: String,
    pub policy_version: u64,
    pub issued_epoch: u64,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryCredential {
    pub credential_version: u32,
    pub credential_id: CredentialId,
    pub migration_id: MigrationId,
    pub task_id: TaskId,
    pub source_runner_id: RunnerId,
    pub source_epoch: u64,
    pub manifest_digest: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitBody {
    pub ready_credential: ReadyCredential,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_version: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbortBody {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfreezeBody {
    pub source_runner_id: RunnerId,
    pub source_epoch: u64,
    pub manifest_digest: String,
    pub recovery_credential: RecoveryCredential,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRunnerBody {
    pub runner_id: RunnerId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerHeartbeatBody {
    pub execution_epoch: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartClaimBody {
    pub migration_id: MigrationId,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAckBody {
    pub migration_id: MigrationId,
    pub intent_id: IntentId,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub confirmed_resumed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffectClass {
    TerminalCommand,
    BackgroundProcess,
    FileOrNetwork,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchBody {
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
    pub execution_epoch: u64,
    pub operation_id: OperationId,
    pub class: SideEffectClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileBody {
    pub task_id: TaskId,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub platform_instance_id: PlatformInstanceId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerEventBody {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub event_type: String,
    pub payload: serde_json::Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelStatusReport {
    Acknowledged,
    ExitConfirmed,
    ExitUnconfirmed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelStatusBody {
    pub task_id: TaskId,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub status: CancelStatusReport,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenControlSessionBody {
    pub device_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseControlSessionBody {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelTaskBody {
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerApprovalBody {
    pub option_id: String,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub grant_version: u64,
}

/// Upper bound on the number of items in one
/// [`BatchAnswerApprovalsBody`]; larger batches are rejected before any item
/// is evaluated so a batch cannot hold the authority lock for unbounded time.
pub const MAX_BATCH_APPROVAL_ANSWERS: usize = 64;

/// One item of a next-day batch answer (docs/17 §5.3 / §6). Every item
/// carries the same binding fields as [`AnswerApprovalBody`] plus its own
/// idempotency key: each item is evaluated and committed independently
/// through the single-answer path, so a batch never weakens the per-answer
/// gate and replays per item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchAnswerItem {
    pub approval_id: crate::ApprovalId,
    pub option_id: String,
    pub execution_epoch: u64,
    pub attempt_id: AttemptId,
    pub grant_version: u64,
    pub idempotency_key: crate::IdempotencyKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchAnswerApprovalsBody {
    pub answers: Vec<BatchAnswerItem>,
}

/// Acknowledging a persistence-failure alert is naturally idempotent per
/// tenant (a second acknowledgement replays the current state), so the body
/// is empty and carries no idempotency key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeAlertBody {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantIssueBody {
    pub scope: Vec<ApprovalScope>,
    pub ttl_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeBody {
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTightenBody {
    pub approval_policy: serde_json::Value,
    pub policy_version: u64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseBeginBody {
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub fence_token: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<crate::IdempotencyKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSettleBody {
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub fence_token: u64,
    pub settlement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<crate::IdempotencyKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApprovalBody {
    pub approval_id: crate::ApprovalId,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub grant_version: u64,
    pub scope: ApprovalScope,
    pub description: String,
    pub options: Vec<ApprovalOption>,
    pub expires_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<crate::IdempotencyKey>,
}

// ---------------------------------------------------------------------------
// v1 handoff package schema (docs/14 section 2 gap 4 category table)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryDigest {
    pub authority: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCategory {
    pub authority: String,
    pub capture_id: CaptureId,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Barrier {
    pub workspace_digest: String,
    pub provider_digest: String,
    pub events_digest: String,
    pub events_from: u64,
    pub events_to: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestCategory {
    pub authority: String,
    pub digest: String,
    pub capture_id: CaptureId,
    pub barrier: Barrier,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInvokeRequest {
    pub service: String,
    pub method: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCategory {
    pub authority: String,
    pub digest: String,
    pub policy_version: u64,
    pub requested_host_invoke: Vec<HostInvokeRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_policy: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRefEntry {
    pub name: String,
    pub reference: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRefsCategory {
    pub authority: String,
    pub entries: Vec<SecretRefEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    pub logical_path: String,
    pub sha256: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsCategory {
    pub authority: String,
    pub entries: Vec<ArtifactEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallEvent {
    pub tool_call_id: ToolCallId,
    pub tool_class: ToolClass,
    pub exit_status: Option<i32>,
    pub effect_confirmed: bool,
    pub retry_allowed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsCategory {
    pub authority: String,
    pub capture_id: CaptureId,
    pub digest: String,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub tool_call_segment: bool,
    pub tool_calls: Vec<ToolCallEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffPackageV1 {
    pub schema_version: u32,
    pub capture_id: CaptureId,
    pub manifest: ManifestCategory,
    pub task_state: CategoryDigest,
    pub provider_state: ScopedCategory,
    pub workspace: ScopedCategory,
    pub policy: PolicyCategory,
    pub secret_refs: Option<SecretRefsCategory>,
    pub artifacts: Option<ArtifactsCategory>,
    pub events: EventsCategory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CategoryRuleView {
    pub category: &'static str,
    pub disposition: &'static str,
    pub authority_source: &'static str,
    pub missing_behavior: &'static str,
}

pub const CREDENTIAL_TTL_MS: u64 = 300_000;
pub const RECOVERY_CREDENTIAL_TTL_MS: u64 = 600_000;
pub const FREEZE_LEASE_MS: u64 = 10_000;

pub const AUTHORITY_MANIFEST: &str = "eb-handoff-packager";
pub const AUTHORITY_TASK_STATE: &str = "desktop-task-state-whitelist";
pub const AUTHORITY_PROVIDER_STATE: &str = "session-portability-adapter";
pub const AUTHORITY_WORKSPACE: &str = "quiescent-snapshot";
pub const AUTHORITY_POLICY: &str = "desktop-policy-export";
pub const AUTHORITY_SECRET_REFS: &str = "source-packager-secret-refs";
pub const AUTHORITY_ARTIFACTS: &str = "session-portability-artifacts";
pub const AUTHORITY_EVENTS: &str = "source-event-stream";

pub fn category_rules() -> Vec<CategoryRuleView> {
    vec![
        CategoryRuleView {
            category: "manifest",
            disposition: "required",
            authority_source: AUTHORITY_MANIFEST,
            missing_behavior: "reject_import",
        },
        CategoryRuleView {
            category: "task_state",
            disposition: "required",
            authority_source: AUTHORITY_TASK_STATE,
            missing_behavior: "reject_import",
        },
        CategoryRuleView {
            category: "provider_state",
            disposition: "required",
            authority_source: AUTHORITY_PROVIDER_STATE,
            missing_behavior: "reject_import",
        },
        CategoryRuleView {
            category: "workspace",
            disposition: "required",
            authority_source: AUTHORITY_WORKSPACE,
            missing_behavior: "reject_import",
        },
        CategoryRuleView {
            category: "policy",
            disposition: "required",
            authority_source: AUTHORITY_POLICY,
            missing_behavior: "reject_import",
        },
        CategoryRuleView {
            category: "secret_refs",
            disposition: "optional",
            authority_source: AUTHORITY_SECRET_REFS,
            missing_behavior: "legal_no_injected_secret",
        },
        CategoryRuleView {
            category: "artifacts",
            disposition: "optional",
            authority_source: AUTHORITY_ARTIFACTS,
            missing_behavior: "legal_empty_artifact_set",
        },
        CategoryRuleView {
            category: "events",
            disposition: "required_with_explicit_empty_segment",
            authority_source: AUTHORITY_EVENTS,
            missing_behavior: "reject_import_without_explicit_empty_segment",
        },
        CategoryRuleView {
            category: "pid_process_handle_approval_responder_socket_home",
            disposition: "rejected",
            authority_source: "none",
            missing_behavior: "present_means_reject",
        },
    ]
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RegistryEntryView {
    pub service: &'static str,
    pub method: &'static str,
    pub capability: &'static str,
    pub mutation: bool,
    pub idempotent: bool,
    pub since: &'static str,
    pub status: &'static str,
}
