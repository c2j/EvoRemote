//! M3-B1 Profile matrix and upgrade/rollback checklist validation.
//!
//! Enforces fail-closed validation of container image profiles (docs/01 §4,
//! docs/14 §4 M3) and upgrade/rollback checklists. Every profile intended for
//! admission must pin its image by `sha256:` digest, enforce non-root read-only
//! container policy, reference `docs/24` for secret injection (refs only), and
//! cite verified E4 spike freeze-capability evidence.

use crate::production::{
    CONDITIONAL_ASCII_PHRASES, CONDITIONAL_CJK_PHRASES, ChecklistError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub const PROFILE_MATRIX_SCHEMA_VERSION: u32 = 1;
pub const UPGRADE_ROLLBACK_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDirectories {
    pub workspace: String,
    pub state: String,
    pub tmp: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerPolicy {
    pub non_root: bool,
    pub read_only_root: bool,
    pub no_new_privileges: bool,
    pub docker_socket_mounted: bool,
    pub host_home_mounted: bool,
    pub host_pid_namespace: bool,
    pub privileged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Verified,
    PendingE4Spike,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeCapabilityEvidence {
    pub status: EvidenceStatus,
    pub reference: Option<String>,
    pub sha256_digest: Option<String>,
    pub terminal_wait_and_kill_verified: bool,
    pub process_tree_stop_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileCapabilities {
    pub native_resume: bool,
    pub pause_quiesce: bool,
    pub cancel_ack: bool,
    pub exit_probe: bool,
    pub max_concurrency: u32,
    pub freeze_capability_evidence: FreezeCapabilityEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretInjectionScope {
    pub doc_ref: String,
    pub refs_only: bool,
    pub bundle_values_forbidden: bool,
    pub allowed_secret_namespaces: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionStatus {
    Admitted,
    BlockedPendingEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEntry {
    pub profile_id: String,
    pub image_digest: String,
    pub base_os: String,
    pub arch: String,
    pub runner_version: String,
    pub protocol_version: String,
    pub agent_version: String,
    pub adapter_version: String,
    pub toolchain_version: String,
    pub user: String,
    pub locale: String,
    pub path: String,
    pub directories: ProfileDirectories,
    pub container_policy: ContainerPolicy,
    pub capabilities: ProfileCapabilities,
    pub egress_profile_id: String,
    pub egress_whitelist: Vec<String>,
    pub secret_injection_scope: SecretInjectionScope,
    pub admission_status: AdmissionStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileMatrix {
    pub schema_version: u32,
    pub profiles: Vec<ProfileEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeRollbackChecklist {
    pub schema_version: u32,
    pub profile_id: String,
    pub from_digest: String,
    pub to_digest: String,
    pub quiesce_required: bool,
    pub preserve_authoritative_state: bool,
    pub upgrade_steps: Vec<String>,
    pub rollback_steps: Vec<String>,
    pub verification_checks: Vec<String>,
}

fn err(code: &'static str, detail: impl Into<String>) -> ChecklistError {
    ChecklistError {
        code,
        detail: detail.into(),
    }
}

fn is_valid_sha256_digest(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_normalized_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `user` is `account[:group]`, each part 1..=32 bytes of `[A-Za-z0-9_.-]`
/// (a POSIX/Docker account name or numeric id). The positive ASCII grammar
/// rejects every other spelling outright (whitespace, control / format
/// characters, `@`, empty group, extra colons), so `root :wheel` or `root\u{200b}`
/// can never pass a comparison here and resolve to root in a consumer that
/// normalises components. The Python gate applies the identical grammar.
fn is_valid_user_syntax(raw: &str) -> bool {
    let valid_part = |part: &str| -> bool {
        !part.is_empty()
            && part.len() <= 32
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    let mut parts = raw.split(':');
    if !valid_part(parts.next().unwrap_or("")) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(group) => valid_part(group) && parts.next().is_none(),
    }
}

/// The account is the part before the first colon. Root is denied however it
/// is spelled (`root`, `ROOT`, `root:0`, `root:wheel`, `0`, `00`, `0:0`, ...),
/// not only when the whole string equals `root` (r2 Minor-R2-7).
fn is_root_user(raw: &str) -> bool {
    let account = raw.split(':').next().unwrap_or("");
    if account.eq_ignore_ascii_case("root") {
        return true;
    }
    !account.is_empty() && account.bytes().all(|b| b == b'0')
}

/// `protocol_version` is a positive integer string that fits a `u64`
/// (`1..=18446744073709551615`); the Python gate applies the same bound.
fn is_valid_protocol_version(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) && raw.parse::<u64>().is_ok_and(|v| v >= 1)
}

/// ASCII host syntax (RFC 1123): dot-separated labels of letters, digits and
/// inner hyphens, 1..=63 bytes each, at most 253 bytes in total. IPv6 is not
/// supported. A host whose last label is all digits can only be a canonical
/// dotted-quad IPv4 literal (four labels, no leading zeros), which rejects the
/// abbreviated / octal / hexadecimal spellings (`127.1`, `0177.0.0.1`,
/// `0x7f.1`) that `inet_aton`-style resolvers fold into loopback.
fn is_valid_egress_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let valid_label = |label: &str| -> bool {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && label.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if !labels.iter().all(|label| valid_label(label)) {
        return false;
    }
    if labels
        .last()
        .is_some_and(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return labels.len() == 4
            && labels.iter().all(|label| {
                label
                    .parse::<u8>()
                    .is_ok_and(|octet| octet.to_string() == *label)
            });
    }
    true
}

fn is_valid_egress_entry(raw: &str) -> bool {
    if raw != raw.trim()
        || raw.bytes().any(|b| {
            matches!(b, b'*' | b'?' | b'[' | b']' | b'\\' | b'/')
        })
        || raw.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Some((host, port_str)) = raw.rsplit_once(':') else {
        return false;
    };
    if !is_valid_egress_host(host) {
        return false;
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) || port_str.is_empty() {
        return false;
    }
    matches!(port_str.parse::<u16>(), Ok(1..=65535))
}

/// An allowed secret namespace is a literal path such as
/// `evoremote/provider/opencode`. Glob metacharacters are rejected anywhere in
/// the entry (`evoremote/*`, `evoremote/**`, `*/*`, `**`, `*`, `evoremote/?`)
/// so a glob-interpreting backend can never widen the scope.
fn is_valid_secret_namespace(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !raw
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'\\'))
}

fn dirs_are_nested(a: &str, b: &str) -> bool {
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

fn is_canonical_abs_dir(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 4096
        && !raw.contains('\0')
        && raw.starts_with('/')
        && raw != "/"
        && !raw.ends_with('/')
        && !raw.contains("//")
        && !raw
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn require_non_empty(field: &str, value: &str) -> Result<(), ChecklistError> {
    if value.trim().is_empty() {
        return Err(err(
            "missing_required_field",
            format!("{field} must be non-empty"),
        ));
    }
    Ok(())
}

fn reject_conditional_step(field: &str, value: &str) -> Result<(), ChecklistError> {
    if value.trim().is_empty() || value.len() > 2048 {
        return Err(err(
            "invalid_upgrade_rollback_step",
            format!("{field} must be a non-empty fixed procedure (1..=2048 bytes)"),
        ));
    }
    let lower = value.to_ascii_lowercase();
    let normalized = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    if CONDITIONAL_ASCII_PHRASES
        .iter()
        .any(|phrase| normalized.contains(phrase))
        || CONDITIONAL_CJK_PHRASES
            .iter()
            .any(|phrase| value.contains(phrase))
    {
        return Err(err(
            "conditional_upgrade_rollback_step",
            format!("{field} must not contain conditional wording"),
        ));
    }
    Ok(())
}

impl ProfileEntry {
    /// Validates structural correctness of a single profile entry.
    pub fn validate_schema(&self) -> Result<(), ChecklistError> {
        if !is_normalized_id(&self.profile_id) {
            return Err(err(
                "invalid_profile_id",
                format!("invalid profile_id: {}", self.profile_id),
            ));
        }
        if !is_valid_sha256_digest(&self.image_digest) {
            return Err(err(
                "invalid_image_digest",
                format!(
                    "profile {} image_digest must be pinned as sha256:<64 lowercase hex>",
                    self.profile_id
                ),
            ));
        }
        for (field, val) in [
            ("base_os", self.base_os.as_str()),
            ("arch", self.arch.as_str()),
            ("runner_version", self.runner_version.as_str()),
            ("protocol_version", self.protocol_version.as_str()),
            ("agent_version", self.agent_version.as_str()),
            ("adapter_version", self.adapter_version.as_str()),
            ("toolchain_version", self.toolchain_version.as_str()),
            ("user", self.user.as_str()),
            ("locale", self.locale.as_str()),
            ("path", self.path.as_str()),
            ("egress_profile_id", self.egress_profile_id.as_str()),
        ] {
            require_non_empty(field, val)?;
        }
        if !is_valid_protocol_version(&self.protocol_version) {
            return Err(err(
                "invalid_protocol_version",
                format!(
                    "profile {} protocol_version must be a positive integer string",
                    self.profile_id
                ),
            ));
        }
        if !is_valid_user_syntax(&self.user) {
            return Err(err(
                "invalid_user",
                format!(
                    "profile {} user must be name[:group] or uid[:gid] with 1..=32 bytes of [A-Za-z0-9_.-] per part",
                    self.profile_id
                ),
            ));
        }
        if is_root_user(&self.user) {
            return Err(err(
                "root_user_denied",
                format!("profile {} must not run as root", self.profile_id),
            ));
        }
        for (name, dir) in [
            ("directories.workspace", self.directories.workspace.as_str()),
            ("directories.state", self.directories.state.as_str()),
            ("directories.tmp", self.directories.tmp.as_str()),
        ] {
            if !is_canonical_abs_dir(dir) {
                return Err(err(
                    "invalid_profile_directory",
                    format!("{name} must be a canonical absolute path other than /"),
                ));
            }
        }
        let dirs = [
            self.directories.workspace.as_str(),
            self.directories.state.as_str(),
            self.directories.tmp.as_str(),
        ];
        let unique_dirs: BTreeSet<&str> = dirs.into_iter().collect();
        if unique_dirs.len() != 3 {
            return Err(err(
                "duplicate_profile_directory",
                "workspace, state, and tmp directories must be distinct",
            ));
        }
        if dirs_are_nested(dirs[0], dirs[1])
            || dirs_are_nested(dirs[0], dirs[2])
            || dirs_are_nested(dirs[1], dirs[2])
        {
            return Err(err(
                "nested_profile_directory",
                "workspace, state, and tmp directories must not be nested inside one another",
            ));
        }
        let cp = &self.container_policy;
        if !cp.non_root
            || !cp.read_only_root
            || !cp.no_new_privileges
            || cp.docker_socket_mounted
            || cp.host_home_mounted
            || cp.host_pid_namespace
            || cp.privileged
        {
            return Err(err(
                "insecure_container_policy",
                format!(
                    "profile {} violates docs/01 §4 container isolation contract",
                    self.profile_id
                ),
            ));
        }
        if self.capabilities.max_concurrency == 0 {
            return Err(err(
                "invalid_max_concurrency",
                "capabilities.max_concurrency must be >= 1",
            ));
        }
        if self.egress_whitelist.is_empty()
            || self.egress_whitelist.iter().any(|h| !is_valid_egress_entry(h))
        {
            return Err(err(
                "invalid_egress_whitelist",
                "egress_whitelist must be a non-empty list of host:port entries (ASCII hostname or canonical IPv4, port 1..=65535; no wildcards, userinfo, IPv6 or CIDRs)",
            ));
        }
        let sec = &self.secret_injection_scope;
        if sec.doc_ref != "docs/24-m2-security-gates.md" {
            return Err(err(
                "missing_secret_doc_ref",
                "secret_injection_scope.doc_ref must reference docs/24-m2-security-gates.md",
            ));
        }
        if !sec.refs_only || !sec.bundle_values_forbidden {
            return Err(err(
                "insecure_secret_injection_scope",
                "secret_injection_scope must enforce refs_only=true and bundle_values_forbidden=true",
            ));
        }
        if sec.allowed_secret_namespaces.is_empty()
            || sec
                .allowed_secret_namespaces
                .iter()
                .any(|ns| !is_valid_secret_namespace(ns))
        {
            return Err(err(
                "invalid_secret_namespaces",
                "allowed_secret_namespaces must be non-empty literal paths without empty entries or glob metacharacters (* ? [ ] \\)",
            ));
        }
        if self.admission_status == AdmissionStatus::Admitted {
            self.validate_admission()?;
        }
        Ok(())
    }

    /// Fail-closed admission gate: requires all mandatory capabilities and
    /// verified E4 spike freeze-capability evidence.
    pub fn validate_admission(&self) -> Result<(), ChecklistError> {
        let caps = &self.capabilities;
        if !caps.native_resume || !caps.pause_quiesce || !caps.cancel_ack || !caps.exit_probe {
            return Err(err(
                "missing_required_capability",
                format!(
                    "profile {} is missing one or more required capabilities (native_resume/pause_quiesce/cancel_ack/exit_probe)",
                    self.profile_id
                ),
            ));
        }
        let ev = &caps.freeze_capability_evidence;
        if ev.status != EvidenceStatus::Verified
            || !ev.terminal_wait_and_kill_verified
            || !ev.process_tree_stop_verified
        {
            return Err(err(
                "missing_freeze_capability_evidence",
                format!(
                    "profile {} cannot be admitted without verified E4 spike freeze capability evidence",
                    self.profile_id
                ),
            ));
        }
        let reference = ev.reference.as_deref().unwrap_or("");
        if reference.trim().is_empty() {
            return Err(err(
                "missing_freeze_capability_evidence",
                format!(
                    "profile {} freeze_capability_evidence.reference must be non-empty",
                    self.profile_id
                ),
            ));
        }
        let digest = ev.sha256_digest.as_deref().unwrap_or("");
        if !is_valid_sha256_digest(digest) {
            return Err(err(
                "invalid_evidence_digest",
                format!(
                    "profile {} freeze_capability_evidence.sha256_digest must be sha256:<64 lowercase hex>",
                    self.profile_id
                ),
            ));
        }
        Ok(())
    }
}

impl ProfileMatrix {
    pub fn from_json_str(raw: &str) -> Result<Self, ChecklistError> {
        serde_json::from_str(raw)
            .map_err(|e| err("malformed_profile_matrix", e.to_string()))
    }

    pub fn from_path(path: &Path) -> Result<Self, ChecklistError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            err(
                "profile_matrix_read_failed",
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        Self::from_json_str(&raw)
    }

    /// Validates schema structure and rejects duplicate profile IDs.
    /// Entries marked `admitted` must also pass [`ProfileEntry::validate_admission`].
    pub fn validate(&self) -> Result<(), ChecklistError> {
        if self.schema_version != PROFILE_MATRIX_SCHEMA_VERSION {
            return Err(err(
                "unsupported_schema_version",
                format!(
                    "profile matrix schema_version must be {PROFILE_MATRIX_SCHEMA_VERSION}, got {}",
                    self.schema_version
                ),
            ));
        }
        if self.profiles.is_empty() {
            return Err(err(
                "empty_profile_matrix",
                "profile matrix must contain at least one profile",
            ));
        }
        let mut seen = BTreeSet::new();
        for profile in &self.profiles {
            if !seen.insert(profile.profile_id.as_str()) {
                return Err(err(
                    "duplicate_profile_id",
                    format!("duplicate profile_id: {}", profile.profile_id),
                ));
            }
            profile.validate_schema()?;
        }
        Ok(())
    }

    /// Validates schema AND requires every specified profile (or all profiles)
    /// to pass full admission (including verified E4 spike evidence).
    pub fn validate_for_admission(&self, profile_id: &str) -> Result<&ProfileEntry, ChecklistError> {
        self.validate()?;
        let entry = self
            .profiles
            .iter()
            .find(|p| p.profile_id == profile_id)
            .ok_or_else(|| {
                err(
                    "profile_not_found",
                    format!("profile {profile_id} not found in matrix"),
                )
            })?;
        entry.validate_admission()?;
        if entry.admission_status != AdmissionStatus::Admitted {
            return Err(err(
                "profile_not_admitted",
                format!(
                    "profile {} has admission_status {:?}, expected admitted",
                    entry.profile_id, entry.admission_status
                ),
            ));
        }
        Ok(entry)
    }
}

impl UpgradeRollbackChecklist {
    pub fn from_json_str(raw: &str) -> Result<Self, ChecklistError> {
        serde_json::from_str(raw)
            .map_err(|e| err("malformed_upgrade_rollback_checklist", e.to_string()))
    }

    pub fn from_path(path: &Path) -> Result<Self, ChecklistError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            err(
                "upgrade_rollback_read_failed",
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        Self::from_json_str(&raw)
    }

    pub fn validate(&self) -> Result<(), ChecklistError> {
        if self.schema_version != UPGRADE_ROLLBACK_SCHEMA_VERSION {
            return Err(err(
                "unsupported_schema_version",
                format!(
                    "upgrade/rollback checklist schema_version must be {UPGRADE_ROLLBACK_SCHEMA_VERSION}, got {}",
                    self.schema_version
                ),
            ));
        }
        if !is_normalized_id(&self.profile_id) {
            return Err(err("invalid_profile_id", "profile_id must be normalized"));
        }
        if !is_valid_sha256_digest(&self.from_digest) {
            return Err(err(
                "invalid_image_digest",
                "from_digest must be sha256:<64 lowercase hex>",
            ));
        }
        if !is_valid_sha256_digest(&self.to_digest) {
            return Err(err(
                "invalid_image_digest",
                "to_digest must be sha256:<64 lowercase hex>",
            ));
        }
        if self.from_digest == self.to_digest {
            return Err(err(
                "digest_drift_invalid",
                "from_digest and to_digest must differ for an upgrade/rollback checklist",
            ));
        }
        if !self.quiesce_required {
            return Err(err(
                "quiesce_required",
                "upgrade/rollback must require quiescing before cutover",
            ));
        }
        if !self.preserve_authoritative_state {
            return Err(err(
                "preserve_authoritative_state_required",
                "upgrade/rollback must preserve authoritative state",
            ));
        }
        if self.upgrade_steps.is_empty() {
            return Err(err("missing_upgrade_steps", "upgrade_steps must be non-empty"));
        }
        for (i, step) in self.upgrade_steps.iter().enumerate() {
            reject_conditional_step(&format!("upgrade_steps[{i}]"), step)?;
        }
        if self.rollback_steps.is_empty() {
            return Err(err("missing_rollback_steps", "rollback_steps must be non-empty"));
        }
        for (i, step) in self.rollback_steps.iter().enumerate() {
            reject_conditional_step(&format!("rollback_steps[{i}]"), step)?;
        }
        if self.verification_checks.is_empty() {
            return Err(err(
                "missing_verification_checks",
                "verification_checks must be non-empty",
            ));
        }
        for (i, step) in self.verification_checks.iter().enumerate() {
            reject_conditional_step(&format!("verification_checks[{i}]"), step)?;
        }
        Ok(())
    }
}
