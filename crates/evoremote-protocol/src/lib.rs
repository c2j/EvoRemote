use serde::{Deserialize, Serialize};
use std::fmt;

pub const API_VERSION: u32 = 1;
pub const HANDOFF_SCHEMA_VERSION: u32 = 1;

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(TaskId);
id_type!(ExecutionId);
id_type!(MigrationId);
id_type!(AttemptId);
id_type!(RunnerId);
id_type!(RequestId);
id_type!(EventId);
id_type!(ApprovalId);
id_type!(TenantId);
id_type!(UserId);
id_type!(IdempotencyKey);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest<T> {
    pub protocol_version: u32,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub task_id: Option<TaskId>,
    pub execution_id: Option<ExecutionId>,
    pub migration_id: Option<MigrationId>,
    pub execution_epoch: Option<u64>,
    pub expected_state_version: Option<u64>,
    pub body: T,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub tenant_id: TenantId,
    pub subject: UserId,
    pub roles: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    LocalRunner,
    RemoteRunner,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOwner {
    pub kind: OwnerKind,
    pub runner_id: RunnerId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    Preparing,
    Quiescing,
    Exporting,
    Validating,
    Ready,
    SourceReleased,
    Committed,
    Resumed,
    Aborted,
    Blocked,
    NeedsReview,
}

impl MigrationPhase {
    pub fn allows(self, next: Self) -> bool {
        use MigrationPhase::*;
        matches!(
            (self, next),
            (Preparing, Quiescing | Aborted | Blocked)
                | (Quiescing, Exporting | Aborted | Blocked | NeedsReview)
                | (Exporting, Validating | Aborted | Blocked | NeedsReview)
                | (Validating, Ready | Aborted | Blocked | NeedsReview)
                | (Ready, SourceReleased | Aborted | Blocked | NeedsReview)
                | (SourceReleased, Committed | NeedsReview)
                | (Committed, Resumed | Blocked | NeedsReview)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortabilityEvidence {
    pub agent_id: String,
    pub agent_version: String,
    pub target_image_digest: String,
    pub native_state_export_verified: bool,
    pub same_host_resume_verified: bool,
    pub cross_directory_resume_verified: bool,
    pub cross_host_resume_verified: bool,
    pub target_linux_resume_verified: bool,
    pub workspace_consistency_verified: bool,
    pub quiescence_and_process_exit_verified: bool,
    pub secret_boundary_reviewed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortabilityGate {
    AgentIdentity,
    TargetImageDigest,
    NativeStateExport,
    SameHostResume,
    CrossDirectoryResume,
    CrossHostResume,
    TargetLinuxResume,
    WorkspaceConsistency,
    QuiescenceAndProcessExit,
    SecretBoundaryReview,
}

impl PortabilityEvidence {
    pub fn unmet_gates(&self) -> Vec<PortabilityGate> {
        let mut gates = Vec::new();
        if self.agent_id.trim().is_empty() || self.agent_version.trim().is_empty() {
            gates.push(PortabilityGate::AgentIdentity);
        }
        if !valid_sha256(&self.target_image_digest) {
            gates.push(PortabilityGate::TargetImageDigest);
        }
        for (verified, gate) in [
            (
                self.native_state_export_verified,
                PortabilityGate::NativeStateExport,
            ),
            (
                self.same_host_resume_verified,
                PortabilityGate::SameHostResume,
            ),
            (
                self.cross_directory_resume_verified,
                PortabilityGate::CrossDirectoryResume,
            ),
            (
                self.cross_host_resume_verified,
                PortabilityGate::CrossHostResume,
            ),
            (
                self.target_linux_resume_verified,
                PortabilityGate::TargetLinuxResume,
            ),
            (
                self.workspace_consistency_verified,
                PortabilityGate::WorkspaceConsistency,
            ),
            (
                self.quiescence_and_process_exit_verified,
                PortabilityGate::QuiescenceAndProcessExit,
            ),
            (
                self.secret_boundary_reviewed,
                PortabilityGate::SecretBoundaryReview,
            ),
        ] {
            if !verified {
                gates.push(gate);
            }
        }
        gates
    }

    pub fn permits_handoff(&self) -> bool {
        self.unmet_gates().is_empty()
    }
}

fn valid_sha256(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationSnapshot {
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub phase: MigrationPhase,
    pub owner: ExecutionOwner,
    pub state_version: u64,
    pub manifest_digest: Option<String>,
    pub image_digest: Option<String>,
    pub current_attempt: Option<AttemptId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCursor {
    pub stream_epoch: String,
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope<T> {
    pub protocol_version: u32,
    pub event_id: EventId,
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub cursor: EventCursor,
    pub occurred_at_unix_ms: u64,
    pub payload: T,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: ApprovalId,
    pub task_id: TaskId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub grant_version: u64,
    pub scope: ApprovalScope,
    pub description: String,
    pub options: Vec<ApprovalOption>,
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalScope {
    pub tool_class: String,
    pub logical_path_prefix: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalOption {
    pub option_id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    pub operation_id: Option<String>,
    pub authoritative_state_required: bool,
    pub details: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portability_gate_rejects_capability_claims_without_evidence() {
        let evidence = PortabilityEvidence {
            agent_id: "opencode".into(),
            agent_version: "2.5.1".into(),
            target_image_digest: format!("sha256:{}", "a".repeat(64)),
            native_state_export_verified: true,
            same_host_resume_verified: true,
            cross_directory_resume_verified: false,
            cross_host_resume_verified: false,
            target_linux_resume_verified: false,
            workspace_consistency_verified: true,
            quiescence_and_process_exit_verified: true,
            secret_boundary_reviewed: true,
        };
        assert!(!evidence.permits_handoff());
        assert_eq!(
            evidence.unmet_gates(),
            vec![
                PortabilityGate::CrossDirectoryResume,
                PortabilityGate::CrossHostResume,
                PortabilityGate::TargetLinuxResume,
            ]
        );
    }

    #[test]
    fn portability_gate_requires_digest_and_identity() {
        let evidence = PortabilityEvidence {
            agent_id: "".into(),
            agent_version: "".into(),
            target_image_digest: "tag:latest".into(),
            native_state_export_verified: true,
            same_host_resume_verified: true,
            cross_directory_resume_verified: true,
            cross_host_resume_verified: true,
            target_linux_resume_verified: true,
            workspace_consistency_verified: true,
            quiescence_and_process_exit_verified: true,
            secret_boundary_reviewed: true,
        };
        assert_eq!(
            evidence.unmet_gates()[..2],
            [
                PortabilityGate::AgentIdentity,
                PortabilityGate::TargetImageDigest
            ]
        );
    }

    #[test]
    fn migration_state_machine_never_aborts_after_source_release_or_commit() {
        assert!(MigrationPhase::Preparing.allows(MigrationPhase::Quiescing));
        assert!(MigrationPhase::Ready.allows(MigrationPhase::SourceReleased));
        assert!(MigrationPhase::SourceReleased.allows(MigrationPhase::Committed));
        assert!(!MigrationPhase::SourceReleased.allows(MigrationPhase::Aborted));
        assert!(!MigrationPhase::Committed.allows(MigrationPhase::Aborted));
        assert!(!MigrationPhase::Resumed.allows(MigrationPhase::Preparing));
        assert!(MigrationPhase::Committed.allows(MigrationPhase::Resumed));
    }

    #[test]
    fn client_cannot_supply_authoritative_tenant_scope() {
        let request = r#"{
            "protocol_version":1,
            "request_id":"req_1",
            "idempotency_key":null,
            "task_id":null,
            "execution_id":null,
            "migration_id":null,
            "execution_epoch":null,
            "expected_state_version":null,
            "tenant_id":"tenant_victim",
            "body":{}
        }"#;
        assert!(serde_json::from_str::<ControlRequest<serde_json::Value>>(request).is_err());
    }

    #[test]
    fn wire_request_round_trips_with_cas_and_idempotency_fields() {
        let request = ControlRequest {
            protocol_version: API_VERSION,
            request_id: RequestId("req_1".into()),
            idempotency_key: Some(IdempotencyKey("create-migration-1".into())),
            task_id: Some(TaskId("task_1".into())),
            execution_id: Some(ExecutionId("exec_1".into())),
            migration_id: None,
            execution_epoch: Some(7),
            expected_state_version: Some(12),
            body: serde_json::json!({"mode":"handoff"}),
        };
        let json = serde_json::to_string(&request).unwrap();
        let decoded: ControlRequest<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn event_cursor_keeps_stream_and_execution_epochs_distinct() {
        let event = EventEnvelope {
            protocol_version: API_VERSION,
            event_id: EventId("evt_1".into()),
            task_id: TaskId("task_1".into()),
            execution_id: ExecutionId("exec_1".into()),
            attempt_id: AttemptId("attempt_2".into()),
            execution_epoch: 9,
            cursor: EventCursor {
                stream_epoch: "stream_a".into(),
                sequence: 42,
            },
            occurred_at_unix_ms: 1,
            payload: "status",
        };
        assert_ne!(event.execution_epoch, event.cursor.sequence);
        assert_eq!(event.cursor.stream_epoch, "stream_a");
    }
}
