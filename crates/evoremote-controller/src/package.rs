//! v1 handoff package category validation (docs/14 gap 4 category table) and
//! checkpoint barrier alignment.
//!
//! Categories are adjudicated before any executable restore state is reached:
//! required categories missing -> reject; rejected categories present ->
//! reject (including unknown top-level keys); optional categories missing ->
//! legal defaults; events must carry an explicit tool_call segment declaration;
//! workspace/provider/events must bind one capture_id and one closed event
//! interval in the manifest barrier. Requested `host.invoke` methods pass the
//! EvoPlugin-Spec PR#10 registry status gate (mutation=true still closed).

use crate::registry::{RegistryError, authorize};
use evoremote_protocol::e2::{
    AUTHORITY_ARTIFACTS, AUTHORITY_EVENTS, AUTHORITY_MANIFEST, AUTHORITY_POLICY,
    AUTHORITY_PROVIDER_STATE, AUTHORITY_SECRET_REFS, AUTHORITY_TASK_STATE, AUTHORITY_WORKSPACE,
    HandoffPackageV1, PACKAGE_SCHEMA_VERSION,
};
use evoremote_protocol::valid_sha256;
use serde_json::Value;

pub const REJECTED_CATEGORIES: &[&str] = &[
    "pid",
    "pids",
    "process_handles",
    "process_handle",
    "approval_responder",
    "open_sockets",
    "sockets",
    "open_socket",
    "home",
    "home_directory",
    "open_file_handles",
];

const REQUIRED_CATEGORIES: &[&str] = &[
    "schema_version",
    "capture_id",
    "manifest",
    "task_state",
    "provider_state",
    "workspace",
    "policy",
    "events",
];

const KNOWN_TOP_LEVEL_CATEGORIES: &[&str] = &[
    "schema_version",
    "capture_id",
    "manifest",
    "task_state",
    "provider_state",
    "workspace",
    "policy",
    "secret_refs",
    "artifacts",
    "events",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectionKind {
    MalformedPackage,
    MissingRequiredCategory,
    RejectedCategory,
    UnsupportedSchemaVersion,
    WrongAuthoritySource,
    BarrierMisaligned,
    BarrierIntervalGap,
    InvalidDigest,
    HostInvokeGated,
    InvalidCategoryContent,
}

impl RejectionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MalformedPackage => "malformed_package",
            Self::MissingRequiredCategory => "missing_required_category",
            Self::RejectedCategory => "rejected_category",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::WrongAuthoritySource => "wrong_authority_source",
            Self::BarrierMisaligned => "barrier_misaligned",
            Self::BarrierIntervalGap => "barrier_interval_gap",
            Self::InvalidDigest => "invalid_digest",
            Self::HostInvokeGated => "host_invoke_gated",
            Self::InvalidCategoryContent => "invalid_category_content",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageRejection {
    pub kind: RejectionKind,
    pub category: Option<String>,
    pub message: String,
    pub detail: Option<String>,
}

impl PackageRejection {
    fn new(kind: RejectionKind, category: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            kind,
            category: category.map(str::to_owned),
            message: message.into(),
            detail: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageValidation {
    pub package: HandoffPackageV1,
    /// At least one tool_call event had `effect_confirmed=false`; docs/01
    /// section 6.2 requires review instead of executable restore.
    pub needs_review: bool,
    pub non_retryable_tool_calls: usize,
    pub tool_call_count: usize,
}

fn check_authority(category: &str, actual: &str, expected: &str) -> Result<(), PackageRejection> {
    if actual != expected {
        return Err(PackageRejection::new(
            RejectionKind::WrongAuthoritySource,
            Some(category),
            format!("{category} authority source {actual:?} is not the authoritative {expected:?}"),
        ));
    }
    Ok(())
}

fn check_digest(category: &str, digest: &str) -> Result<(), PackageRejection> {
    if !valid_sha256(digest) {
        return Err(PackageRejection::new(
            RejectionKind::InvalidDigest,
            Some(category),
            format!("{category} digest must be a pinned sha256"),
        ));
    }
    Ok(())
}

fn value_str<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn value_u64(value: &Value, pointer: &str) -> Option<u64> {
    value.pointer(pointer).and_then(Value::as_u64)
}

pub fn validate_package_bytes(bytes: &[u8]) -> Result<PackageValidation, PackageRejection> {
    let raw: Value = crate::approval::parse_strict_value(bytes).map_err(|error| {
        PackageRejection::new(
            RejectionKind::MalformedPackage,
            None,
            format!("package is not JSON: {}", error.message),
        )
    })?;
    let object = raw.as_object().ok_or_else(|| {
        PackageRejection::new(
            RejectionKind::MalformedPackage,
            None,
            "package root must be an object",
        )
    })?;

    // Rejected categories and unknown top-level keys take precedence over
    // everything else so shape errors cannot mask hostile/non-portable input.
    for key in object.keys() {
        if REJECTED_CATEGORIES.contains(&key.as_str()) {
            return Err(PackageRejection::new(
                RejectionKind::RejectedCategory,
                Some(key),
                format!("rejected category {key:?} is present"),
            ));
        }
        if !KNOWN_TOP_LEVEL_CATEGORIES.contains(&key.as_str()) {
            return Err(PackageRejection::new(
                RejectionKind::RejectedCategory,
                Some(key),
                format!("unknown top-level category {key:?} is rejected"),
            ));
        }
    }
    for required in REQUIRED_CATEGORIES {
        if !object.contains_key(*required) {
            return Err(PackageRejection::new(
                RejectionKind::MissingRequiredCategory,
                Some(required),
                format!("required category {required:?} is missing"),
            ));
        }
    }

    // Barrier alignment is checked on the raw tree so missing capture_id /
    // range mismatches have an explicit, stable rejection reason.
    let capture_id = value_str(&raw, "/capture_id").filter(|id| !id.is_empty());
    let Some(capture_id) = capture_id else {
        return Err(PackageRejection::new(
            RejectionKind::BarrierMisaligned,
            Some("capture_id"),
            "checkpoint barrier capture_id is missing or empty",
        ));
    };
    for (category, pointer) in [
        ("manifest", "/manifest/capture_id"),
        ("provider_state", "/provider_state/capture_id"),
        ("workspace", "/workspace/capture_id"),
        ("events", "/events/capture_id"),
    ] {
        let Some(other) = value_str(&raw, pointer).filter(|id| !id.is_empty()) else {
            return Err(PackageRejection::new(
                RejectionKind::BarrierMisaligned,
                Some(category),
                format!("{category} does not bind a capture_id"),
            ));
        };
        if other != capture_id {
            return Err(PackageRejection::new(
                RejectionKind::BarrierMisaligned,
                Some(category),
                format!("{category} capture_id {other:?} disagrees with barrier {capture_id:?}"),
            ));
        }
    }

    let Some(barrier) = raw.pointer("/manifest/barrier").and_then(Value::as_object) else {
        return Err(PackageRejection::new(
            RejectionKind::BarrierMisaligned,
            Some("manifest"),
            "manifest barrier is missing",
        ));
    };
    for (category, barrier_pointer, category_pointer) in [
        ("workspace", "/workspace_digest", "/workspace/digest"),
        ("provider_state", "/provider_digest", "/provider_state/digest"),
        ("events", "/events_digest", "/events/digest"),
    ] {
        let barrier_digest = barrier
            .get(barrier_pointer.trim_start_matches('/'))
            .and_then(Value::as_str);
        let category_digest = value_str(&raw, category_pointer);
        match (barrier_digest, category_digest) {
            (Some(a), Some(b)) if a == b && !a.is_empty() => {}
            (Some(a), Some(b)) => {
                return Err(PackageRejection::new(
                    RejectionKind::BarrierMisaligned,
                    Some(category),
                    format!("{category} digest {b:?} disagrees with barrier {a:?}"),
                ));
            }
            _ => {
                return Err(PackageRejection::new(
                    RejectionKind::BarrierMisaligned,
                    Some(category),
                    format!("{category} barrier digest is missing"),
                ));
            }
        }
    }
    let barrier_from = barrier.get("events_from").and_then(Value::as_u64);
    let barrier_to = barrier.get("events_to").and_then(Value::as_u64);
    let events_from = value_u64(&raw, "/events/from_sequence");
    let events_to = value_u64(&raw, "/events/to_sequence");
    match (barrier_from, barrier_to, events_from, events_to) {
        (Some(bf), Some(bt), Some(ef), Some(et)) => {
            if (bf, bt) != (ef, et) {
                return Err(PackageRejection::new(
                    RejectionKind::BarrierIntervalGap,
                    Some("events"),
                    format!(
                        "barrier event coverage [{bf},{bt}) does not match events [{ef},{et})"
                    ),
                ));
            }
            if ef >= et {
                return Err(PackageRejection::new(
                    RejectionKind::BarrierIntervalGap,
                    Some("events"),
                    format!("event coverage interval [{ef},{et}) is empty or inverted"),
                ));
            }
        }
        _ => {
            return Err(PackageRejection::new(
                RejectionKind::BarrierIntervalGap,
                Some("events"),
                "event coverage interval is missing",
            ));
        }
    }

    let package: HandoffPackageV1 = serde_json::from_value(raw).map_err(|error| {
        PackageRejection::new(
            RejectionKind::MalformedPackage,
            None,
            format!("package shape rejected: {error}"),
        )
    })?;
    validate_package(package)
}

pub fn validate_package(package: HandoffPackageV1) -> Result<PackageValidation, PackageRejection> {
    if package.schema_version != PACKAGE_SCHEMA_VERSION {
        return Err(PackageRejection::new(
            RejectionKind::UnsupportedSchemaVersion,
            Some("manifest"),
            format!(
                "package schema_version {} is not supported ({PACKAGE_SCHEMA_VERSION})",
                package.schema_version
            ),
        ));
    }
    check_authority("manifest", &package.manifest.authority, AUTHORITY_MANIFEST)?;
    check_authority("task_state", &package.task_state.authority, AUTHORITY_TASK_STATE)?;
    check_authority(
        "provider_state",
        &package.provider_state.authority,
        AUTHORITY_PROVIDER_STATE,
    )?;
    check_authority("workspace", &package.workspace.authority, AUTHORITY_WORKSPACE)?;
    check_authority("policy", &package.policy.authority, AUTHORITY_POLICY)?;
    if let Some(secret_refs) = &package.secret_refs {
        check_authority("secret_refs", &secret_refs.authority, AUTHORITY_SECRET_REFS)?;
    }
    if let Some(artifacts) = &package.artifacts {
        check_authority("artifacts", &artifacts.authority, AUTHORITY_ARTIFACTS)?;
    }
    check_authority("events", &package.events.authority, AUTHORITY_EVENTS)?;

    check_digest("manifest", &package.manifest.digest)?;
    check_digest("task_state", &package.task_state.digest)?;
    check_digest("provider_state", &package.provider_state.digest)?;
    check_digest("workspace", &package.workspace.digest)?;
    check_digest("policy", &package.policy.digest)?;
    check_digest("events", &package.events.digest)?;
    check_digest("manifest.barrier.workspace", &package.manifest.barrier.workspace_digest)?;
    check_digest("manifest.barrier.provider", &package.manifest.barrier.provider_digest)?;
    check_digest("manifest.barrier.events", &package.manifest.barrier.events_digest)?;

    if package.manifest.capture_id != package.capture_id
        || package.provider_state.capture_id != package.capture_id
        || package.workspace.capture_id != package.capture_id
        || package.events.capture_id != package.capture_id
    {
        return Err(PackageRejection::new(
            RejectionKind::BarrierMisaligned,
            None,
            "capture_id mismatch between manifest, provider_state, workspace and events",
        ));
    }

    if !package.events.tool_call_segment {
        return Err(PackageRejection::new(
            RejectionKind::InvalidCategoryContent,
            Some("events"),
            "events must declare an explicit tool_call segment (even when empty)",
        ));
    }
    let mut needs_review = false;
    let mut non_retryable = 0usize;
    for call in &package.events.tool_calls {
        if !call.effect_confirmed {
            needs_review = true;
        }
        if !call.retry_allowed {
            non_retryable += 1;
        }
        if call.tool_call_id.as_str().is_empty() {
            return Err(PackageRejection::new(
                RejectionKind::InvalidCategoryContent,
                Some("events"),
                "tool_call_id must not be empty",
            ));
        }
    }

    for secret in package
        .secret_refs
        .iter()
        .flat_map(|category| category.entries.iter())
    {
        if secret.name.is_empty()
            || secret.name.len() > 128
            || secret.reference.is_empty()
            || secret.reference.len() > 1024
        {
            return Err(PackageRejection::new(
                RejectionKind::InvalidCategoryContent,
                Some("secret_refs"),
                "secret reference entry is malformed (references only, never values)",
            ));
        }
    }
    for artifact in package
        .artifacts
        .iter()
        .flat_map(|category| category.entries.iter())
    {
        if artifact.logical_path.is_empty()
            || artifact.logical_path.starts_with('/')
            || artifact.logical_path.split('/').any(|part| part == "..")
        {
            return Err(PackageRejection::new(
                RejectionKind::InvalidCategoryContent,
                Some("artifacts"),
                "artifact logical_path must be relative without '..'",
            ));
        }
        if !valid_sha256(&artifact.sha256) {
            return Err(PackageRejection::new(
                RejectionKind::InvalidDigest,
                Some("artifacts"),
                "artifact sha256 must be a pinned sha256",
            ));
        }
    }

    // Policy category: registry status gate. PR#10 mutation=true entries are
    // registered candidates that remain closed.
    for request in &package.policy.requested_host_invoke {
        match authorize(&request.service, &request.method) {
            Ok(_) => {}
            Err(RegistryError::NotOpen { status }) => {
                return Err(PackageRejection::new(
                    RejectionKind::HostInvokeGated,
                    Some("policy"),
                    format!(
                        "requested host.invoke {}.{} is gated: {status}",
                        request.service, request.method
                    ),
                ));
            }
            Err(RegistryError::UnknownMethod) => {
                return Err(PackageRejection::new(
                    RejectionKind::HostInvokeGated,
                    Some("policy"),
                    format!(
                        "requested host.invoke {}.{} is not registered",
                        request.service, request.method
                    ),
                ));
            }
        }
    }

    let tool_call_count = package.events.tool_calls.len();
    Ok(PackageValidation {
        package,
        needs_review,
        non_retryable_tool_calls: non_retryable,
        tool_call_count,
    })
}
