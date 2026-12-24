use serde::{Deserialize, Serialize};
use std::fmt;

pub const API_VERSION: u32 = 1;
pub const HANDOFF_SCHEMA_VERSION: u32 = 1;
pub const MAX_ID_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    InvalidId {
        kind: &'static str,
        reason: &'static str,
    },
    UnsupportedProtocolVersion(u32),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId { kind, reason } => write!(f, "invalid {kind}: {reason}"),
            Self::UnsupportedProtocolVersion(version) => {
                write!(f, "unsupported protocol version {version}, expected {API_VERSION}")
            }
        }
    }
}

impl std::error::Error for WireError {}

fn validate_id(kind: &'static str, value: &str) -> Result<(), WireError> {
    let reason = if value.is_empty() {
        "must not be empty"
    } else if value.len() > MAX_ID_LEN {
        "exceeds maximum length"
    } else if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        "contains characters outside [A-Za-z0-9_.:-]"
    } else {
        return Ok(());
    };
    Err(WireError::InvalidId { kind, reason })
}

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, WireError> {
                let value = value.into();
                validate_id(stringify!($name), &value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = WireError;

            fn try_from(value: String) -> Result<Self, WireError> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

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
id_type!(AgentId);
id_type!(AgentVersion);
id_type!(StreamEpoch);
id_type!(ToolClass);
id_type!(DeviceId);
id_type!(PlatformInstanceId);
id_type!(UploadId);
id_type!(CredentialId);
id_type!(CaptureId);
id_type!(ToolCallId);
id_type!(IntentId);
id_type!(ControlSessionId);
id_type!(OperationId);

pub mod e2;

/// Wire protocol version. Deserialization fails for any version other than
/// [`API_VERSION`], so handlers never see a request in an unknown dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct ProtocolVersion(u32);

impl ProtocolVersion {
    pub const CURRENT: Self = Self(API_VERSION);

    pub fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for ProtocolVersion {
    type Error = WireError;

    fn try_from(version: u32) -> Result<Self, WireError> {
        if version == API_VERSION {
            Ok(Self(version))
        } else {
            Err(WireError::UnsupportedProtocolVersion(version))
        }
    }
}

impl From<ProtocolVersion> for u32 {
    fn from(version: ProtocolVersion) -> u32 {
        version.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest<T> {
    pub protocol_version: ProtocolVersion,
    pub request_id: RequestId,
    pub idempotency_key: Option<IdempotencyKey>,
    pub task_id: Option<TaskId>,
    pub execution_id: Option<ExecutionId>,
    pub migration_id: Option<MigrationId>,
    pub execution_epoch: Option<u64>,
    pub expected_state_version: Option<u64>,
    pub body: T,
}

/// Built by the authentication layer only; deliberately not deserializable.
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
#[serde(deny_unknown_fields)]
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
    pub const ALL: [Self; 11] = [
        Self::Preparing,
        Self::Quiescing,
        Self::Exporting,
        Self::Validating,
        Self::Ready,
        Self::SourceReleased,
        Self::Committed,
        Self::Resumed,
        Self::Aborted,
        Self::Blocked,
        Self::NeedsReview,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Resumed | Self::Aborted)
    }

    /// The source has given up execution rights; aborting back to it is forbidden.
    pub fn source_released(self) -> bool {
        matches!(self, Self::SourceReleased | Self::Committed | Self::Resumed)
    }

    pub fn is_escalation(self) -> bool {
        matches!(self, Self::Blocked | Self::NeedsReview)
    }

    /// Transition table. `review_origin` is the last non-escalation phase
    /// before entering `Blocked`/`NeedsReview` (see [`Self::next_review_origin`]);
    /// it decides how an escalation may be resolved:
    /// - `Blocked` (stop not confirmed) is only reachable before the source is
    ///   released and resolves to `Aborted` or escalates to `NeedsReview`.
    /// - `NeedsReview` before release resolves to `Aborted`; after
    ///   `SourceReleased` only to `Committed`; after `Committed` only to
    ///   `Resumed`. A released source is never handed back by abort.
    pub fn allows(self, review_origin: Option<Self>, next: Self) -> bool {
        use MigrationPhase::*;
        let pre_release_origin = review_origin
            .is_some_and(|origin| !origin.source_released() && !origin.is_escalation() && !origin.is_terminal());
        match self {
            Preparing => matches!(next, Quiescing | Aborted | Blocked | NeedsReview),
            Quiescing => matches!(next, Exporting | Aborted | Blocked | NeedsReview),
            Exporting => matches!(next, Validating | Aborted | Blocked | NeedsReview),
            Validating => matches!(next, Ready | Aborted | Blocked | NeedsReview),
            Ready => matches!(next, SourceReleased | Aborted | Blocked | NeedsReview),
            SourceReleased => matches!(next, Committed | NeedsReview),
            Committed => matches!(next, Resumed | NeedsReview),
            Resumed | Aborted => false,
            Blocked => pre_release_origin && matches!(next, Aborted | NeedsReview),
            NeedsReview => match review_origin {
                Some(SourceReleased) => next == Committed,
                Some(Committed) => next == Resumed,
                Some(_) if pre_release_origin => next == Aborted,
                _ => false,
            },
        }
    }

    pub fn next_review_origin(current: Self, current_origin: Option<Self>, next: Self) -> Option<Self> {
        if !next.is_escalation() {
            None
        } else if current.is_escalation() {
            current_origin
        } else {
            Some(current)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortabilityGate {
    /// No controller-side profile exists for the agent id/version.
    AgentIdentity,
    /// The controller profile keeps `resume_session=false` (docs/04).
    ResumeSessionDisabled,
    /// The provider does not even declare ACP `loadSession`.
    LoadSessionNotDeclared,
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

impl PortabilityGate {
    /// Gates that need a recorded verification. The others are derived from
    /// controller configuration and the request itself and cannot be recorded.
    pub const VERIFIABLE: [Self; 8] = [
        Self::NativeStateExport,
        Self::SameHostResume,
        Self::CrossDirectoryResume,
        Self::CrossHostResume,
        Self::TargetLinuxResume,
        Self::WorkspaceConsistency,
        Self::QuiescenceAndProcessExit,
        Self::SecretBoundaryReview,
    ];

    pub fn is_verifiable(self) -> bool {
        Self::VERIFIABLE.contains(&self)
    }
}

/// `sha256:` followed by 64 lowercase hex digits; the all-zero placeholder is rejected.
pub fn valid_sha256(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && hex.bytes().any(|byte| byte != b'0')
}

/// Body of a create-handoff request. It carries no portability evidence and
/// no tenant: the controller evaluates gates from its own profiles and
/// recorded verifications, and takes the tenant from the principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateHandoffBody {
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub owner: ExecutionOwner,
    pub agent_id: AgentId,
    pub agent_version: AgentVersion,
    pub target_image_digest: String,
}

/// Outbound view of a migration. Serialize-only: clients can never submit it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationSnapshot {
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub execution_id: ExecutionId,
    pub migration_id: MigrationId,
    pub phase: MigrationPhase,
    pub review_origin: Option<MigrationPhase>,
    pub owner: ExecutionOwner,
    pub state_version: u64,
    pub manifest_digest: Option<String>,
    pub image_digest: String,
    pub current_attempt: Option<AttemptId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventCursor {
    /// Validated like other ids so a cursor cannot carry path or control
    /// characters into stores keyed by epoch.
    pub stream_epoch: StreamEpoch,
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope<T> {
    pub protocol_version: ProtocolVersion,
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct ApprovalScope {
    pub tool_class: ToolClass,
    pub logical_path_prefix: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalOption {
    pub option_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    use MigrationPhase::*;

    fn request_json(extra: &str, version: u32, request_id: &str) -> String {
        format!(
            r#"{{
            "protocol_version":{version},
            "request_id":"{request_id}",
            "idempotency_key":null,
            "task_id":null,
            "execution_id":null,
            "migration_id":null,
            "execution_epoch":null,
            "expected_state_version":null,
            {extra}
            "body":{{}}
        }}"#
        )
    }

    fn handoff_body_json(extra: &str) -> String {
        format!(
            r#"{{
            "task_id":"task_1","execution_id":"exec_1","migration_id":"m_1",
            "owner":{{"kind":"local_runner","runner_id":"r_1","attempt_id":"a_1","execution_epoch":1}},
            "agent_id":"opencode","agent_version":"2.5.1",
            {extra}
            "target_image_digest":"sha256:{}"
        }}"#,
            "a".repeat(64)
        )
    }

    fn reachable_from(start: MigrationPhase) -> Vec<(MigrationPhase, Option<MigrationPhase>)> {
        let mut seen = vec![(start, None)];
        let mut queue = vec![(start, None)];
        while let Some((phase, origin)) = queue.pop() {
            for next in MigrationPhase::ALL {
                if phase.allows(origin, next) {
                    let state = (next, MigrationPhase::next_review_origin(phase, origin, next));
                    if !seen.contains(&state) {
                        seen.push(state);
                        queue.push(state);
                    }
                }
            }
        }
        seen
    }

    fn exits(phase: MigrationPhase, origin: Option<MigrationPhase>) -> Vec<MigrationPhase> {
        MigrationPhase::ALL
            .into_iter()
            .filter(|next| phase.allows(origin, *next))
            .collect()
    }

    #[test]
    fn transition_table_is_exhaustively_pinned() {
        let table = [
            (Preparing, vec![Quiescing, Aborted, Blocked, NeedsReview]),
            (Quiescing, vec![Exporting, Aborted, Blocked, NeedsReview]),
            (Exporting, vec![Validating, Aborted, Blocked, NeedsReview]),
            (Validating, vec![Ready, Aborted, Blocked, NeedsReview]),
            (Ready, vec![SourceReleased, Aborted, Blocked, NeedsReview]),
            (SourceReleased, vec![Committed, NeedsReview]),
            (Committed, vec![Resumed, NeedsReview]),
            (Resumed, vec![]),
            (Aborted, vec![]),
            (Blocked, vec![]),
            (NeedsReview, vec![]),
        ];
        for (phase, expected) in table {
            assert_eq!(exits(phase, None), expected, "{phase:?}");
        }
        assert_eq!(exits(Blocked, Some(Ready)), vec![Aborted, NeedsReview]);
        assert_eq!(exits(NeedsReview, Some(Ready)), vec![Aborted]);
        assert_eq!(exits(NeedsReview, Some(SourceReleased)), vec![Committed]);
        assert_eq!(exits(NeedsReview, Some(Committed)), vec![Resumed]);
        assert_eq!(exits(Blocked, Some(SourceReleased)), vec![]);
        assert_eq!(exits(NeedsReview, Some(Blocked)), vec![]);
    }

    #[test]
    fn released_source_is_never_aborted_on_any_path() {
        for start in [SourceReleased, Committed] {
            assert!(
                reachable_from(start).iter().all(|(phase, _)| *phase != Aborted),
                "{start:?} can reach Aborted"
            );
        }
        assert!(!Committed.allows(None, Blocked));
    }

    #[test]
    fn every_reachable_non_terminal_state_has_an_exit() {
        let states = reachable_from(Preparing);
        assert!(states.contains(&(NeedsReview, Some(Committed))));
        assert!(states.contains(&(NeedsReview, Some(Ready))));
        for (phase, origin) in states {
            if !phase.is_terminal() {
                assert!(!exits(phase, origin).is_empty(), "{phase:?}/{origin:?} is a dead end");
            }
        }
    }

    #[test]
    fn review_origin_is_tracked_across_escalations() {
        assert_eq!(MigrationPhase::next_review_origin(Ready, None, Blocked), Some(Ready));
        assert_eq!(
            MigrationPhase::next_review_origin(Blocked, Some(Ready), NeedsReview),
            Some(Ready)
        );
        assert_eq!(MigrationPhase::next_review_origin(NeedsReview, Some(Ready), Aborted), None);
    }

    #[test]
    fn ids_reject_empty_oversized_and_unsafe_values() {
        assert!(TaskId::new("").is_err());
        assert!(TaskId::new("a".repeat(MAX_ID_LEN + 1)).is_err());
        assert!(TaskId::new("../etc").is_err());
        assert!(TaskId::new("tenant a").is_err());
        assert!(TaskId::new("task_1.v2:x-y").is_ok());
        assert!(serde_json::from_str::<MigrationId>(r#""""#).is_err());
        assert!(serde_json::from_str::<MigrationId>(r#""m\n1""#).is_err());
    }

    #[test]
    fn control_request_rejects_tenant_injection_bad_version_and_empty_ids() {
        type Request = ControlRequest<serde_json::Value>;
        assert!(serde_json::from_str::<Request>(&request_json("", 1, "req_1")).is_ok());
        assert!(
            serde_json::from_str::<Request>(&request_json(r#""tenant_id":"tenant_victim","#, 1, "req_1"))
                .is_err()
        );
        assert!(serde_json::from_str::<Request>(&request_json("", 999, "req_1")).is_err());
        assert!(serde_json::from_str::<Request>(&request_json("", 0, "req_1")).is_err());
        assert!(serde_json::from_str::<Request>(&request_json("", 1, "")).is_err());
    }

    #[test]
    fn handoff_body_rejects_evidence_tenant_and_unknown_fields() {
        assert!(serde_json::from_str::<CreateHandoffBody>(&handoff_body_json("")).is_ok());
        for injected in [
            r#""tenant_id":"tenant_victim","#,
            r#""loadSession":true,"#,
            r#""evidence":{"cross_host_resume_verified":true},"#,
        ] {
            assert!(
                serde_json::from_str::<CreateHandoffBody>(&handoff_body_json(injected)).is_err(),
                "accepted {injected}"
            );
        }
        let nested = handoff_body_json("").replace(r#""execution_epoch":1"#, r#""execution_epoch":1,"evil":1"#);
        assert!(serde_json::from_str::<CreateHandoffBody>(&nested).is_err());
    }

    #[test]
    fn digest_validation_rejects_tags_case_and_placeholders() {
        assert!(valid_sha256(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_sha256(&format!("sha256:{}", "0".repeat(64))));
        assert!(!valid_sha256(&format!("sha256:{}", "A".repeat(64))));
        assert!(!valid_sha256("sha256:"));
        assert!(!valid_sha256("tag:latest"));
    }

    #[test]
    fn wire_request_round_trips_with_state_version_and_idempotency_fields() {
        let request = ControlRequest {
            protocol_version: ProtocolVersion::CURRENT,
            request_id: RequestId::new("req_1").unwrap(),
            idempotency_key: Some(IdempotencyKey::new("create-migration-1").unwrap()),
            task_id: Some(TaskId::new("task_1").unwrap()),
            execution_id: Some(ExecutionId::new("exec_1").unwrap()),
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
    fn event_envelope_round_trips_and_rejects_unknown_fields_and_versions() {
        let event = EventEnvelope {
            protocol_version: ProtocolVersion::CURRENT,
            event_id: EventId::new("evt_1").unwrap(),
            task_id: TaskId::new("task_1").unwrap(),
            execution_id: ExecutionId::new("exec_1").unwrap(),
            attempt_id: AttemptId::new("attempt_2").unwrap(),
            execution_epoch: 9,
            cursor: EventCursor {
                stream_epoch: StreamEpoch::new("stream_a").unwrap(),
                sequence: 42,
            },
            occurred_at_unix_ms: 1,
            payload: "status".to_string(),
        };
        let json = serde_json::to_value(&event).unwrap();
        let decoded: EventEnvelope<String> = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, event);
        assert_eq!(decoded.execution_epoch, 9);
        assert_eq!(decoded.cursor.sequence, 42);

        for bad in ["", "../epoch", "epoch a", "epoch\n"] {
            let mut tampered = json.clone();
            tampered["cursor"]["stream_epoch"] = serde_json::json!(bad);
            assert!(
                serde_json::from_value::<EventEnvelope<String>>(tampered).is_err(),
                "accepted stream_epoch {bad:?}"
            );
        }
        let scope = serde_json::json!({"tool_class": "../shell", "logical_path_prefix": null});
        assert!(serde_json::from_value::<ApprovalScope>(scope).is_err());
        let scope = serde_json::json!({"tool_class": "fs.write", "logical_path_prefix": null});
        assert!(serde_json::from_value::<ApprovalScope>(scope).is_ok());

        let mut injected = json.clone();
        injected["cursor"]["execution_epoch"] = serde_json::json!(1);
        assert!(serde_json::from_value::<EventEnvelope<String>>(injected).is_err());
        let mut future = json;
        future["protocol_version"] = serde_json::json!(2);
        assert!(serde_json::from_value::<EventEnvelope<String>>(future).is_err());
    }
}
