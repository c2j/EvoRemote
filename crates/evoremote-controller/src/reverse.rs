//! Reverse-handback bundle consumption and local restore (E7-min / E6-min).
//!
//! A remote Runner exports a quiescent reverse bundle (`export_reverse_bundle`)
//! carrying workspace files, per-file sha256 artifact hashes and a canonical
//! workspace digest. The local side consumes that bundle before it reacquires
//! execution ownership:
//!
//! - The bundle is untrusted input: schema version, unknown fields, quiescent
//!   snapshot claim, zero-increment claim, path safety, entry/size caps and
//!   artifact hashes are verified before any local file is touched.
//! - Every incoming file is hash-verified against its artifact entry, and the
//!   canonical digest over the artifact map must equal `workspace_digest`.
//! - Restore is three-way against a persisted local baseline (the last settled
//!   handback state), current local files and the incoming remote version.
//!   Conflicts are never overwritten: local content stays byte-identical and
//!   the restore reports structured conflicts plus a human-readable prompt.
//! - Non-conflicting files are written through the symlink-safe contained
//!   writer and verified again after the write. A bundle mismatch aborts
//!   before any local write.

use crate::session_portability::{PackagePolicy, sha256_hex, write_contained};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path};

pub const REVERSE_BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const LOCAL_BASELINE_SCHEMA_VERSION: u32 = 2;
pub const LOCAL_BASELINE_DIR: &str = "reverse-handback";
pub const LOCAL_BASELINE_FILE: &str = "local-baseline.json";
pub const LOCAL_BASELINE_TASKS_DIR: &str = "baselines";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseError {
    pub code: &'static str,
    pub message: String,
}

impl ReverseError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for ReverseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ReverseError {}

/// Reverse bundle exported by the remote Runner and consumed locally.
/// Unknown fields are rejected so a newer bundle schema cannot lose meaning.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseBundle {
    pub schema_version: u32,
    pub attempt_id: String,
    pub migration_id: String,
    pub execution_epoch: u64,
    pub session_id: String,
    pub session_package_path: Option<String>,
    pub workspace: String,
    pub workspace_digest: String,
    pub artifacts: BTreeMap<String, String>,
    pub files: BTreeMap<String, String>,
    pub quiescent: bool,
    pub zero_increment_claim: bool,
}

fn valid_prefixed_sha256(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

fn prefixed_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Canonical artifact digest: sorted `path \0 sha256:<hex> \n` records.
/// Mirrors `evoremote_runner::artifacts_digest` without a crate dependency.
pub fn canonical_artifacts_digest(artifacts: &BTreeMap<String, String>) -> String {
    let mut canonical = Vec::new();
    for (path, digest) in artifacts {
        canonical.extend_from_slice(path.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(digest.as_bytes());
        canonical.push(b'\n');
    }
    prefixed_sha256(&canonical)
}

fn normalize_bundle_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty path".into());
    }
    if raw.contains('\0') {
        return Err("path contains NUL".into());
    }
    if raw.contains('\\') {
        return Err("path contains a backslash".into());
    }
    if Path::new(raw).is_absolute() {
        return Err("absolute path".into());
    }
    let mut parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("path is not a normalized relative path".into());
        }
        parts.push(segment);
    }
    for component in Path::new(raw).components() {
        if !matches!(component, Component::Normal(_)) {
            return Err("path contains an illegal component".into());
        }
    }
    let path = parts.join("/");
    let file_name = path.rsplit('/').next().unwrap_or(&path);
    if file_name.starts_with("opencode.db") {
        return Err("path matches the state-package denylist (opencode.db*)".into());
    }
    Ok(path)
}

impl ReverseBundle {
    /// Parses and fully verifies a reverse bundle before any local write.
    pub fn parse(bytes: &[u8], policy: &PackagePolicy) -> Result<Self, ReverseError> {
        if bytes.len() > policy.max_package_bytes {
            return Err(ReverseError::new(
                "bundle_invalid",
                format!(
                    "bundle is {} bytes, above the {} byte cap",
                    bytes.len(),
                    policy.max_package_bytes
                ),
            ));
        }
        let bundle: Self = serde_json::from_slice(bytes).map_err(|error| {
            ReverseError::new("bundle_invalid", format!("bundle is malformed: {error}"))
        })?;
        bundle.verify(policy)?;
        Ok(bundle)
    }

    pub fn verify(&self, policy: &PackagePolicy) -> Result<(), ReverseError> {
        if self.schema_version != REVERSE_BUNDLE_SCHEMA_VERSION {
            return Err(ReverseError::new(
                "bundle_schema_unsupported",
                format!(
                    "bundle schema_version {} is not supported ({REVERSE_BUNDLE_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        if self.attempt_id.is_empty()
            || self.migration_id.is_empty()
            || self.session_id.is_empty()
            || self.workspace.is_empty()
        {
            return Err(ReverseError::new(
                "bundle_invalid",
                "bundle identity fields must not be empty",
            ));
        }
        if !self.quiescent {
            return Err(ReverseError::new(
                "bundle_not_quiescent",
                "reverse bundle does not attest a quiescent source snapshot",
            ));
        }
        if self.zero_increment_claim {
            return Err(ReverseError::new(
                "bundle_claim_rejected",
                "reverse bundle makes an unsupported zero-increment side-effect claim",
            ));
        }
        if !valid_prefixed_sha256(&self.workspace_digest) {
            return Err(ReverseError::new(
                "bundle_workspace_digest_mismatch",
                format!(
                    "workspace_digest {:?} is not a sha256 digest",
                    self.workspace_digest
                ),
            ));
        }
        if self.files.len() > policy.max_artifact_entries {
            return Err(ReverseError::new(
                "bundle_invalid",
                format!(
                    "bundle has {} files, above the {} entry cap",
                    self.files.len(),
                    policy.max_artifact_entries
                ),
            ));
        }
        if self.files.len() != self.artifacts.len() {
            return Err(ReverseError::new(
                "bundle_files_artifacts_mismatch",
                format!(
                    "bundle carries {} files but {} artifact hashes",
                    self.files.len(),
                    self.artifacts.len()
                ),
            ));
        }
        let mut total_bytes = 0u64;
        for (path, content) in &self.files {
            let normalized = normalize_bundle_path(path).map_err(|reason| {
                ReverseError::new(
                    "bundle_path_unsafe",
                    format!("bundle path {path:?} rejected: {reason}"),
                )
            })?;
            if normalized != *path {
                return Err(ReverseError::new(
                    "bundle_path_unsafe",
                    format!("bundle path {path:?} is not normalized"),
                ));
            }
            let Some(expected_hash) = self.artifacts.get(path) else {
                return Err(ReverseError::new(
                    "bundle_files_artifacts_mismatch",
                    format!("file {path:?} has no artifact hash entry"),
                ));
            };
            if !valid_prefixed_sha256(expected_hash) {
                return Err(ReverseError::new(
                    "bundle_artifact_hash_mismatch",
                    format!("artifact {path:?} has malformed sha256 {expected_hash:?}"),
                ));
            }
            let bytes = content.as_bytes();
            if bytes.len() as u64 > policy.max_artifact_bytes {
                return Err(ReverseError::new(
                    "bundle_invalid",
                    format!(
                        "file {path:?} is {} bytes, above the {} byte artifact cap",
                        bytes.len(),
                        policy.max_artifact_bytes
                    ),
                ));
            }
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > policy.max_total_rebuild_bytes {
                return Err(ReverseError::new(
                    "bundle_invalid",
                    format!(
                        "bundle exceeds the {} byte total restore cap",
                        policy.max_total_rebuild_bytes
                    ),
                ));
            }
            let actual = prefixed_sha256(bytes);
            if actual != *expected_hash {
                return Err(ReverseError::new(
                    "bundle_artifact_hash_mismatch",
                    format!(
                        "artifact {path:?} content hash {actual} does not match bundle hash {expected_hash}"
                    ),
                ));
            }
        }
        for path in self.artifacts.keys() {
            if !self.files.contains_key(path) {
                return Err(ReverseError::new(
                    "bundle_files_artifacts_mismatch",
                    format!("artifact {path:?} has no file content entry"),
                ));
            }
        }
        let digest = canonical_artifacts_digest(&self.artifacts);
        if digest != self.workspace_digest {
            return Err(ReverseError::new(
                "bundle_workspace_digest_mismatch",
                format!(
                    "recomputed workspace digest {digest} does not match bundle workspace_digest {}",
                    self.workspace_digest
                ),
            ));
        }
        Ok(())
    }
}

/// Identity envelope for a persisted baseline. A baseline may only be reused
/// for the same verified handback and the same local workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineScope {
    pub migration_id: String,
    pub attempt_id: String,
    pub execution_epoch: u64,
    pub session_id: String,
    pub session_package_path: Option<String>,
    pub remote_workspace: String,
    pub local_workspace: String,
}

impl BaselineScope {
    fn validate(&self) -> Result<(), ReverseError> {
        if self.migration_id.is_empty()
            || self.attempt_id.is_empty()
            || self.session_id.is_empty()
            || self.remote_workspace.is_empty()
            || self.local_workspace.is_empty()
        {
            return Err(ReverseError::new(
                "baseline_invalid",
                "baseline scope identity fields must not be empty",
            ));
        }
        if normalize_bundle_path(&self.local_workspace).is_ok() {
            return Err(ReverseError::new(
                "baseline_invalid",
                "baseline local_workspace must be an absolute path",
            ));
        }
        Ok(())
    }
}

/// Persisted local baseline: the last settled handback state used as the
/// common ancestor for three-way conflict detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBaseline {
    pub schema_version: u32,
    pub scope: Option<BaselineScope>,
    pub files: BTreeMap<String, String>,
}

impl LocalBaseline {
    /// Empty baseline for a first restore; `restore_reverse_bundle` adopts the
    /// verified handback scope. Persisted baselines always require a scope.
    pub fn new() -> Self {
        Self {
            schema_version: LOCAL_BASELINE_SCHEMA_VERSION,
            scope: None,
            files: BTreeMap::new(),
        }
    }

    pub fn with_scope(scope: BaselineScope) -> Self {
        Self {
            schema_version: LOCAL_BASELINE_SCHEMA_VERSION,
            scope: Some(scope),
            files: BTreeMap::new(),
        }
    }

    pub fn baseline_path(state_dir: &Path) -> std::path::PathBuf {
        state_dir.join(LOCAL_BASELINE_DIR).join(LOCAL_BASELINE_FILE)
    }

    /// Per-task baseline store used by multi-task E7-hardening handbacks so
    /// concurrent tasks on one state directory never clobber each other.
    pub fn baseline_path_for_task(
        state_dir: &Path,
        task_id: &str,
    ) -> Result<std::path::PathBuf, ReverseError> {
        if task_id.is_empty() || task_id.len() > 256 {
            return Err(ReverseError::new(
                "baseline_invalid",
                "baseline store task id is empty or above 256 bytes",
            ));
        }
        Ok(state_dir
            .join(LOCAL_BASELINE_DIR)
            .join(LOCAL_BASELINE_TASKS_DIR)
            .join(format!("task-{}.json", sha256_hex(task_id.as_bytes()))))
    }

    pub fn load(state_dir: &Path) -> Result<Option<Self>, ReverseError> {
        Self::load_from_path(&Self::baseline_path(state_dir))
    }

    pub fn load_for_task(state_dir: &Path, task_id: &str) -> Result<Option<Self>, ReverseError> {
        Self::load_from_path(&Self::baseline_path_for_task(state_dir, task_id)?)
    }

    fn load_from_path(path: &Path) -> Result<Option<Self>, ReverseError> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ReverseError::new(
                    "baseline_invalid",
                    format!("read {}: {error}", path.display()),
                ));
            }
        };
        let baseline: Self = serde_json::from_slice(&bytes).map_err(|error| {
            ReverseError::new(
                "baseline_invalid",
                format!("baseline {} is malformed: {error}", path.display()),
            )
        })?;
        baseline.validate()?;
        Ok(Some(baseline))
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), ReverseError> {
        self.save_with(state_dir, || Ok(()), sync_directory)
    }

    pub fn save_for_task(&self, state_dir: &Path, task_id: &str) -> Result<(), ReverseError> {
        let target = Self::baseline_path_for_task(state_dir, task_id)?;
        self.save_to_with(&target, || Ok(()), sync_directory)
    }

    fn save_with<B, S>(
        &self,
        state_dir: &Path,
        before_rename: B,
        sync_dir: S,
    ) -> Result<(), ReverseError>
    where
        B: FnOnce() -> Result<(), ReverseError>,
        S: FnOnce(&Path) -> Result<(), ReverseError>,
    {
        self.save_to_with(&Self::baseline_path(state_dir), before_rename, sync_dir)
    }

    fn save_to_with<B, S>(
        &self,
        target: &Path,
        before_rename: B,
        sync_dir: S,
    ) -> Result<(), ReverseError>
    where
        B: FnOnce() -> Result<(), ReverseError>,
        S: FnOnce(&Path) -> Result<(), ReverseError>,
    {
        self.validate()?;
        let dir = target.parent().filter(|path| !path.as_os_str().is_empty()).ok_or_else(|| {
            ReverseError::new("io", format!("baseline target {} has no parent directory", target.display()))
        })?;
        crate::create_private_dir(dir).map_err(|error| {
            ReverseError::new("io", format!("create {}: {error}", dir.display()))
        })?;
        let bytes = serde_json::to_vec_pretty(self).map_err(|error| {
            ReverseError::new("baseline_invalid", format!("encode baseline: {error}"))
        })?;
        let file_name = target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| LOCAL_BASELINE_FILE.to_owned());
        let tmp = dir.join(format!(
            ".{file_name}.{}.tmp",
            crate::random_token("baseline")
        ));
        let result = (|| {
            use std::io::Write;
            let mut file = crate::private_file_options()
                .create_new(true)
                .open(&tmp)
                .map_err(|error| {
                    ReverseError::new("io", format!("create {}: {error}", tmp.display()))
                })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            file.write_all(&bytes)
                .map_err(|error| ReverseError::new("io", format!("write baseline: {error}")))?;
            file.sync_all()
                .map_err(|error| ReverseError::new("io", format!("sync baseline: {error}")))?;
            before_rename()?;
            std::fs::rename(&tmp, target)
                .map_err(|error| ReverseError::new("io", format!("rename baseline: {error}")))?;
            sync_dir(dir)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Validates a baseline that is about to be persisted or loaded, including
    /// its handback scope envelope.
    pub fn validate(&self) -> Result<(), ReverseError> {
        self.validate_files()?;
        let Some(scope) = &self.scope else {
            return Err(ReverseError::new(
                "baseline_scope_missing",
                "persisted baseline is missing its handback scope binding",
            ));
        };
        scope.validate()?;
        Ok(())
    }

    fn validate_files(&self) -> Result<(), ReverseError> {
        if self.schema_version != LOCAL_BASELINE_SCHEMA_VERSION {
            return Err(ReverseError::new(
                "baseline_invalid",
                format!(
                    "baseline schema_version {} is not supported ({LOCAL_BASELINE_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        for (path, hash) in &self.files {
            if normalize_bundle_path(path).is_err() {
                return Err(ReverseError::new(
                    "baseline_invalid",
                    format!("baseline path {path:?} is unsafe"),
                ));
            }
            if !valid_prefixed_sha256(hash) {
                return Err(ReverseError::new(
                    "baseline_invalid",
                    format!("baseline hash for {path:?} is not a sha256 digest"),
                ));
            }
        }
        Ok(())
    }
}

fn sync_directory(dir: &Path) -> Result<(), ReverseError> {
    let dir_file = std::fs::File::open(dir).map_err(|error| {
        ReverseError::new(
            "io",
            format!("open directory {} for sync: {error}", dir.display()),
        )
    })?;
    dir_file.sync_all().map_err(|error| {
        ReverseError::new("io", format!("sync directory {}: {error}", dir.display()))
    })
}

impl Default for LocalBaseline {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreStatus {
    Clean,
    ConflictsPresent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppliedAction {
    Created,
    Updated,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppliedFile {
    pub path: String,
    pub action: AppliedAction,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeptLocalFile {
    pub path: String,
    pub local_sha256: String,
    pub baseline_sha256: String,
    pub remote_sha256: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestoreConflict {
    pub path: String,
    pub kind: &'static str,
    pub local_sha256: Option<String>,
    pub remote_sha256: String,
    pub baseline_sha256: Option<String>,
    pub local_preserved: bool,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReverseRestoreReport {
    pub status: RestoreStatus,
    pub workspace: String,
    pub bundle_workspace_digest: String,
    pub verified_files: usize,
    pub applied: Vec<AppliedFile>,
    pub kept_local: Vec<KeptLocalFile>,
    pub conflicts: Vec<RestoreConflict>,
    pub conflict_prompt: Option<String>,
}

impl ReverseRestoreReport {
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct ReverseRestoreOutcome {
    pub report: ReverseRestoreReport,
    pub baseline: LocalBaseline,
    pub bundle: ReverseBundle,
}

enum LocalEntry {
    Missing,
    File(String),
    Unsupported(&'static str),
}

fn inspect_local(workspace: &Path, relative: &str) -> Result<LocalEntry, ReverseError> {
    let parts: Vec<&str> = relative.split('/').collect();
    let mut current = workspace.to_path_buf();
    for (index, part) in parts.iter().enumerate() {
        current.push(part);
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LocalEntry::Missing);
            }
            Err(error) => {
                return Err(ReverseError::new(
                    "io",
                    format!("stat {}: {error}", current.display()),
                ));
            }
        };
        let file_type = metadata.file_type();
        let last = index + 1 == parts.len();
        if last {
            if file_type.is_symlink() {
                return Ok(LocalEntry::Unsupported("local path is a symlink"));
            }
            if !file_type.is_file() {
                return Ok(LocalEntry::Unsupported(
                    "local path exists but is not a regular file",
                ));
            }
            let bytes = std::fs::read(&current).map_err(|error| {
                ReverseError::new("io", format!("read {}: {error}", current.display()))
            })?;
            return Ok(LocalEntry::File(prefixed_sha256(&bytes)));
        }
        if file_type.is_symlink() || !file_type.is_dir() {
            return Ok(LocalEntry::Unsupported(
                "local parent component is not a real directory",
            ));
        }
    }
    Ok(LocalEntry::Missing)
}

fn prompt_for_conflicts(conflicts: &[RestoreConflict]) -> String {
    let mut prompt = format!(
        "回迁冲突提示：发现 {} 个冲突文件，本地改动未被覆盖：\n",
        conflicts.len()
    );
    for conflict in conflicts {
        prompt.push_str(&format!(
            "- {}（{}）：已保留本地文件，未覆盖远端回迁版本\n",
            conflict.path, conflict.kind
        ));
    }
    prompt.push_str("请先人工处理冲突文件后再重新执行回迁；其余无冲突文件已通过 hash 校验恢复。");
    prompt
}

/// Restores a verified reverse bundle into `workspace` without overwriting
/// conflicting local changes. Nothing is written until the whole bundle has
/// passed schema, path, hash, digest and size verification.
pub fn restore_reverse_bundle(
    bundle_bytes: &[u8],
    workspace: &Path,
    baseline: &LocalBaseline,
    policy: &PackagePolicy,
) -> Result<ReverseRestoreOutcome, ReverseError> {
    let bundle = ReverseBundle::parse(bundle_bytes, policy)?;
    restore_verified_bundle(bundle, workspace, baseline)
}

/// Applies an already verified bundle (parsed by `ReverseBundle::parse`) to a
/// workspace under the same three-way conflict rules as
/// `restore_reverse_bundle`. Used by the multi-task coordinator so bundle
/// verification can gate scheduling before any local write.
pub fn restore_verified_bundle(
    bundle: ReverseBundle,
    workspace: &Path,
    baseline: &LocalBaseline,
) -> Result<ReverseRestoreOutcome, ReverseError> {
    baseline.validate_files()?;

    match std::fs::symlink_metadata(workspace) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(ReverseError::new(
                    "workspace_unsafe",
                    format!(
                        "restore workspace {} is not a real directory",
                        workspace.display()
                    ),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(workspace).map_err(|error| {
                ReverseError::new(
                    "io",
                    format!("create workspace {}: {error}", workspace.display()),
                )
            })?;
        }
        Err(error) => {
            return Err(ReverseError::new(
                "io",
                format!("stat workspace {}: {error}", workspace.display()),
            ));
        }
    }

    let canonical_local_workspace = std::fs::canonicalize(workspace).map_err(|error| {
        ReverseError::new(
            "io",
            format!("canonicalize workspace {}: {error}", workspace.display()),
        )
    })?;
    let local_workspace = canonical_local_workspace
        .to_str()
        .ok_or_else(|| {
            ReverseError::new(
                "workspace_unsafe",
                format!(
                    "restore workspace {} is not valid UTF-8",
                    workspace.display()
                ),
            )
        })?
        .to_owned();
    let expected_scope = BaselineScope {
        migration_id: bundle.migration_id.clone(),
        attempt_id: bundle.attempt_id.clone(),
        execution_epoch: bundle.execution_epoch,
        session_id: bundle.session_id.clone(),
        session_package_path: bundle.session_package_path.clone(),
        remote_workspace: bundle.workspace.clone(),
        local_workspace,
    };
    expected_scope.validate()?;
    match &baseline.scope {
        None if baseline.files.is_empty() => {}
        None => {
            return Err(ReverseError::new(
                "baseline_scope_missing",
                "baseline tracks files but has no handback scope binding",
            ));
        }
        Some(scope) => {
            scope.validate()?;
            if scope != &expected_scope {
                return Err(ReverseError::new(
                    "baseline_scope_mismatch",
                    format!(
                        "baseline scope migration={} attempt={} epoch={} session={} workspace={} local={} does not match handback migration={} attempt={} epoch={} session={} workspace={} local={}",
                        scope.migration_id,
                        scope.attempt_id,
                        scope.execution_epoch,
                        scope.session_id,
                        scope.remote_workspace,
                        scope.local_workspace,
                        expected_scope.migration_id,
                        expected_scope.attempt_id,
                        expected_scope.execution_epoch,
                        expected_scope.session_id,
                        expected_scope.remote_workspace,
                        expected_scope.local_workspace,
                    ),
                ));
            }
        }
    }

    enum Plan {
        Create,
        Update,
        Unchanged,
        KeptLocal {
            local_sha256: String,
            baseline_sha256: String,
            reason: &'static str,
        },
        Conflict {
            kind: &'static str,
            local_sha256: Option<String>,
            baseline_sha256: Option<String>,
            message: String,
        },
    }

    let mut plans: Vec<(String, Plan)> = Vec::new();
    for (path, content) in &bundle.files {
        let remote_sha256 = bundle
            .artifacts
            .get(path)
            .expect("verified bundle has an artifact for every file")
            .clone();
        let baseline_sha256 = baseline.files.get(path).cloned();
        let plan = match inspect_local(workspace, path)? {
            LocalEntry::Unsupported(reason) => Plan::Conflict {
                kind: "local_entry_unsupported",
                local_sha256: None,
                baseline_sha256: baseline_sha256.clone(),
                message: format!("{path}: {reason}; local entry left untouched"),
            },
            LocalEntry::Missing => match baseline_sha256.clone() {
                None => Plan::Create,
                Some(baseline) => Plan::Conflict {
                    kind: "local_deleted_remote_present",
                    local_sha256: None,
                    baseline_sha256: Some(baseline),
                    message: format!(
                        "{path}: local file was deleted or moved since the baseline while the remote bundle still contains it"
                    ),
                },
            },
            LocalEntry::File(local_sha256) => {
                if local_sha256 == remote_sha256 {
                    Plan::Unchanged
                } else {
                    match baseline_sha256.clone() {
                        None => Plan::Conflict {
                            kind: "local_untracked_differs",
                            local_sha256: Some(local_sha256),
                            baseline_sha256: None,
                            message: format!(
                                "{path}: local uncommitted content differs from the incoming remote version and has no baseline"
                            ),
                        },
                        Some(baseline) => {
                            if local_sha256 == baseline {
                                Plan::Update
                            } else if remote_sha256 == baseline {
                                Plan::KeptLocal {
                                    local_sha256,
                                    baseline_sha256: baseline,
                                    reason: "local_modified_remote_unchanged",
                                }
                            } else {
                                Plan::Conflict {
                                    kind: "local_modified_remote_modified",
                                    local_sha256: Some(local_sha256),
                                    baseline_sha256: Some(baseline),
                                    message: format!(
                                        "{path}: local and remote both changed since the baseline"
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        };
        let _ = content;
        plans.push((path.clone(), plan));
    }

    let mut updated_baseline = LocalBaseline {
        schema_version: LOCAL_BASELINE_SCHEMA_VERSION,
        scope: Some(expected_scope),
        files: baseline.files.clone(),
    };
    let mut applied = Vec::new();
    let mut kept_local = Vec::new();
    let mut conflicts = Vec::new();
    let verified_files = bundle.files.len();

    for (path, plan) in plans {
        let content = &bundle.files[&path];
        let bytes = content.as_bytes();
        let remote_sha256 = bundle.artifacts[&path].clone();
        match plan {
            Plan::Create => {
                write_contained(workspace, &path, bytes).map_err(|error| {
                    ReverseError::new("write_failed", format!("write {path}: {error}"))
                })?;
                let written = std::fs::read(workspace.join(&path)).map_err(|error| {
                    ReverseError::new("io", format!("verify {path} after write: {error}"))
                })?;
                let actual = prefixed_sha256(&written);
                if actual != remote_sha256 {
                    return Err(ReverseError::new(
                        "write_verification_failed",
                        format!("post-write hash for {path} is {actual}, expected {remote_sha256}"),
                    ));
                }
                updated_baseline
                    .files
                    .insert(path.clone(), remote_sha256.clone());
                applied.push(AppliedFile {
                    path,
                    action: AppliedAction::Created,
                    sha256: remote_sha256,
                    bytes: bytes.len() as u64,
                });
            }
            Plan::Update => {
                write_contained(workspace, &path, bytes).map_err(|error| {
                    ReverseError::new("write_failed", format!("write {path}: {error}"))
                })?;
                let written = std::fs::read(workspace.join(&path)).map_err(|error| {
                    ReverseError::new("io", format!("verify {path} after write: {error}"))
                })?;
                let actual = prefixed_sha256(&written);
                if actual != remote_sha256 {
                    return Err(ReverseError::new(
                        "write_verification_failed",
                        format!("post-write hash for {path} is {actual}, expected {remote_sha256}"),
                    ));
                }
                updated_baseline
                    .files
                    .insert(path.clone(), remote_sha256.clone());
                applied.push(AppliedFile {
                    path,
                    action: AppliedAction::Updated,
                    sha256: remote_sha256,
                    bytes: bytes.len() as u64,
                });
            }
            Plan::Unchanged => {
                updated_baseline
                    .files
                    .insert(path.clone(), remote_sha256.clone());
                applied.push(AppliedFile {
                    path,
                    action: AppliedAction::Unchanged,
                    sha256: remote_sha256,
                    bytes: bytes.len() as u64,
                });
            }
            Plan::KeptLocal {
                local_sha256,
                baseline_sha256,
                reason,
            } => {
                kept_local.push(KeptLocalFile {
                    path,
                    local_sha256,
                    baseline_sha256,
                    remote_sha256,
                    reason,
                });
            }
            Plan::Conflict {
                kind,
                local_sha256,
                baseline_sha256,
                message,
            } => {
                conflicts.push(RestoreConflict {
                    path,
                    kind,
                    local_sha256,
                    remote_sha256,
                    baseline_sha256,
                    local_preserved: true,
                    message,
                });
            }
        }
    }

    let conflict_prompt = if conflicts.is_empty() {
        None
    } else {
        Some(prompt_for_conflicts(&conflicts))
    };
    let status = if conflicts.is_empty() {
        RestoreStatus::Clean
    } else {
        RestoreStatus::ConflictsPresent
    };
    let report = ReverseRestoreReport {
        status,
        workspace: workspace.to_string_lossy().into_owned(),
        bundle_workspace_digest: bundle.workspace_digest.clone(),
        verified_files,
        applied,
        kept_local,
        conflicts,
        conflict_prompt,
    };
    Ok(ReverseRestoreOutcome {
        report,
        baseline: updated_baseline,
        bundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "evoremote-reverse-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bundle_value(files: &[(&str, &str)]) -> Value {
        let mut files_map = serde_json::Map::new();
        let mut artifacts = BTreeMap::new();
        for (path, content) in files {
            files_map.insert((*path).to_owned(), json!(content));
            artifacts.insert((*path).to_owned(), prefixed_sha256(content.as_bytes()));
        }
        json!({
            "schema_version": 1,
            "attempt_id": "att-1",
            "migration_id": "mig-1",
            "execution_epoch": 2,
            "session_id": "ses-1",
            "session_package_path": "/remote/state/session.json",
            "workspace": "/remote/workspace",
            "workspace_digest": canonical_artifacts_digest(&artifacts),
            "artifacts": artifacts,
            "files": Value::Object(files_map),
            "quiescent": true,
            "zero_increment_claim": false
        })
    }

    fn encode(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn test_scope(workspace: &Path) -> BaselineScope {
        BaselineScope {
            migration_id: "mig-1".into(),
            attempt_id: "att-1".into(),
            execution_epoch: 2,
            session_id: "ses-1".into(),
            session_package_path: Some("/remote/state/session.json".into()),
            remote_workspace: "/remote/workspace".into(),
            local_workspace: std::fs::canonicalize(workspace)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        }
    }

    #[test]
    fn reverse_bundle_restore_verifies_hashes_and_writes_clean_workspace() {
        let tmp = TempDir::new("clean");
        let workspace = tmp.path().join("laptop-workspace");
        let state_dir = tmp.path().join("state");
        let value = bundle_value(&[
            ("result.txt", "result-payload\nterminal-line\n"),
            ("notes.txt", "handoff notes\n"),
        ]);
        let bytes = encode(&value);
        let policy = PackagePolicy::default();
        let outcome =
            restore_reverse_bundle(&bytes, &workspace, &LocalBaseline::new(), &policy).unwrap();
        let report = &outcome.report;
        assert_eq!(report.status, RestoreStatus::Clean);
        assert_eq!(report.verified_files, 2);
        assert!(!report.has_conflicts());
        assert!(report.conflict_prompt.is_none());
        assert_eq!(report.applied.len(), 2);
        assert!(
            report
                .applied
                .iter()
                .all(|entry| entry.action == AppliedAction::Created)
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "result-payload\nterminal-line\n"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
            "handoff notes\n"
        );
        assert_eq!(
            outcome.baseline.files["result.txt"],
            value["artifacts"]["result.txt"].as_str().unwrap()
        );
        outcome.baseline.save(&state_dir).unwrap();
        let loaded = LocalBaseline::load(&state_dir).unwrap().unwrap();
        assert_eq!(loaded, outcome.baseline);

        // Every mutation of the bundle is rejected before any local write.
        let mut tampered_content = value.clone();
        tampered_content["files"]["result.txt"] = json!("tampered");
        let error = ReverseBundle::parse(&encode(&tampered_content), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_artifact_hash_mismatch");

        let mut tampered_digest = value.clone();
        tampered_digest["workspace_digest"] = json!(prefixed_sha256(b"other"));
        let error = ReverseBundle::parse(&encode(&tampered_digest), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_workspace_digest_mismatch");

        let mut unknown_field = value.clone();
        unknown_field["future_field"] = json!(true);
        let error = ReverseBundle::parse(&encode(&unknown_field), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_invalid");

        let mut non_quiescent = value.clone();
        non_quiescent["quiescent"] = json!(false);
        let error = ReverseBundle::parse(&encode(&non_quiescent), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_not_quiescent");

        let mut claiming = value.clone();
        claiming["zero_increment_claim"] = json!(true);
        let error = ReverseBundle::parse(&encode(&claiming), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_claim_rejected");

        let mut missing_artifact = value.clone();
        missing_artifact["artifacts"]
            .as_object_mut()
            .unwrap()
            .remove("notes.txt");
        let error = ReverseBundle::parse(&encode(&missing_artifact), &policy).unwrap_err();
        assert_eq!(error.code(), "bundle_files_artifacts_mismatch");
    }

    #[test]
    fn reverse_restore_conflict_keeps_local_changes_and_emits_prompt() {
        let tmp = TempDir::new("conflict");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("result.txt"), "local uncommitted edit\n").unwrap();
        std::fs::write(workspace.join("notes.txt"), "same notes\n").unwrap();
        let value = bundle_value(&[
            ("result.txt", "remote result\n"),
            ("notes.txt", "same notes\n"),
            ("added.txt", "new remote file\n"),
        ]);
        let outcome = restore_reverse_bundle(
            &encode(&value),
            &workspace,
            &LocalBaseline::new(),
            &PackagePolicy::default(),
        )
        .unwrap();
        let report = &outcome.report;
        assert_eq!(report.status, RestoreStatus::ConflictsPresent);
        assert_eq!(report.conflicts.len(), 1);
        let conflict = &report.conflicts[0];
        assert_eq!(conflict.path, "result.txt");
        assert_eq!(conflict.kind, "local_untracked_differs");
        assert!(conflict.local_preserved);
        assert_eq!(
            conflict.local_sha256.as_deref(),
            Some(prefixed_sha256(b"local uncommitted edit\n").as_str())
        );
        assert_eq!(conflict.remote_sha256, prefixed_sha256(b"remote result\n"));
        let prompt = report.conflict_prompt.as_deref().expect("conflict prompt");
        assert!(prompt.contains("result.txt"), "prompt={prompt}");
        assert!(prompt.contains("未被覆盖"), "prompt={prompt}");
        let structured: Value = serde_json::from_str(&report.to_json()).unwrap();
        assert_eq!(structured["status"], "conflicts_present");
        assert_eq!(structured["conflicts"][0]["path"], "result.txt");
        assert_eq!(structured["conflicts"][0]["local_preserved"], true);
        assert_eq!(
            structured["conflict_prompt"]
                .as_str()
                .unwrap()
                .contains("result.txt"),
            true
        );

        // Local change is byte-identical and non-conflicting files restore.
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "local uncommitted edit\n"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("added.txt")).unwrap(),
            "new remote file\n"
        );
        assert!(outcome.baseline.files.contains_key("added.txt"));
        assert!(!outcome.baseline.files.contains_key("result.txt"));
    }

    #[test]
    fn reverse_restore_three_way_applies_safe_changes_and_flags_both_modified() {
        let tmp = TempDir::new("threeway");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("fast.txt"), "base fast\n").unwrap();
        std::fs::write(workspace.join("local.txt"), "local edit\n").unwrap();
        std::fs::write(workspace.join("both.txt"), "local edit both\n").unwrap();
        let mut baseline = LocalBaseline::with_scope(test_scope(&workspace));
        baseline
            .files
            .insert("fast.txt".into(), prefixed_sha256(b"base fast\n"));
        baseline
            .files
            .insert("local.txt".into(), prefixed_sha256(b"base local\n"));
        baseline
            .files
            .insert("both.txt".into(), prefixed_sha256(b"base both\n"));
        let value = bundle_value(&[
            ("fast.txt", "remote fast\n"),
            ("local.txt", "base local\n"),
            ("both.txt", "remote both\n"),
        ]);
        let outcome = restore_reverse_bundle(
            &encode(&value),
            &workspace,
            &baseline,
            &PackagePolicy::default(),
        )
        .unwrap();
        let report = &outcome.report;
        assert_eq!(report.status, RestoreStatus::ConflictsPresent);
        // fast.txt changed only remotely -> updated.
        assert_eq!(
            std::fs::read_to_string(workspace.join("fast.txt")).unwrap(),
            "remote fast\n"
        );
        assert!(
            report.applied.iter().any(|entry| {
                entry.path == "fast.txt" && entry.action == AppliedAction::Updated
            })
        );
        // local.txt changed only locally -> kept.
        assert_eq!(
            std::fs::read_to_string(workspace.join("local.txt")).unwrap(),
            "local edit\n"
        );
        assert_eq!(report.kept_local.len(), 1);
        assert_eq!(report.kept_local[0].path, "local.txt");
        assert_eq!(
            report.kept_local[0].reason,
            "local_modified_remote_unchanged"
        );
        // both.txt changed on both sides -> conflict, local preserved.
        assert_eq!(
            std::fs::read_to_string(workspace.join("both.txt")).unwrap(),
            "local edit both\n"
        );
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].path, "both.txt");
        assert_eq!(report.conflicts[0].kind, "local_modified_remote_modified");
        assert_eq!(
            outcome.baseline.files["fast.txt"],
            prefixed_sha256(b"remote fast\n")
        );
        assert_eq!(
            outcome.baseline.files["both.txt"],
            prefixed_sha256(b"base both\n")
        );
        assert_eq!(
            outcome.baseline.files["local.txt"],
            prefixed_sha256(b"base local\n")
        );
    }

    #[test]
    fn reverse_restore_rejects_tampered_and_unsafe_bundles_without_writing() {
        let tmp = TempDir::new("reject");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let policy = PackagePolicy::default();

        let mut tampered = bundle_value(&[("result.txt", "remote\n")]);
        tampered["files"]["result.txt"] = json!("evil\n");
        let error = restore_reverse_bundle(
            &encode(&tampered),
            &workspace,
            &LocalBaseline::new(),
            &policy,
        )
        .unwrap_err();
        assert_eq!(error.code(), "bundle_artifact_hash_mismatch");
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);

        let traversal = bundle_value(&[("../escape.txt", "escape\n")]);
        let error = restore_reverse_bundle(
            &encode(&traversal),
            &workspace,
            &LocalBaseline::new(),
            &policy,
        )
        .unwrap_err();
        assert_eq!(error.code(), "bundle_path_unsafe");
        assert_eq!(std::fs::read_dir(&workspace).unwrap().count(), 0);

        let denylisted = bundle_value(&[("opencode.db", "db\n")]);
        let error = restore_reverse_bundle(
            &encode(&denylisted),
            &workspace,
            &LocalBaseline::new(),
            &policy,
        )
        .unwrap_err();
        assert_eq!(error.code(), "bundle_path_unsafe");

        let missing_file = bundle_value(&[("result.txt", "remote\n")]);
        let mut deleted_local = LocalBaseline::with_scope(test_scope(&workspace));
        deleted_local
            .files
            .insert("result.txt".into(), prefixed_sha256(b"remote\n"));
        let outcome =
            restore_reverse_bundle(&encode(&missing_file), &workspace, &deleted_local, &policy)
                .unwrap();
        assert_eq!(outcome.report.status, RestoreStatus::ConflictsPresent);
        assert_eq!(
            outcome.report.conflicts[0].kind,
            "local_deleted_remote_present"
        );
        assert!(!workspace.join("result.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn reverse_restore_refuses_symlink_destination_and_preserves_target() {
        let tmp = TempDir::new("symlink");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "outside content\n").unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("link.txt")).unwrap();
        let value = bundle_value(&[("link.txt", "remote\n")]);
        let outcome = restore_reverse_bundle(
            &encode(&value),
            &workspace,
            &LocalBaseline::new(),
            &PackagePolicy::default(),
        )
        .unwrap();
        assert_eq!(outcome.report.status, RestoreStatus::ConflictsPresent);
        assert_eq!(outcome.report.conflicts[0].kind, "local_entry_unsupported");
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            "outside content\n"
        );
        assert!(
            outcome
                .report
                .conflict_prompt
                .as_deref()
                .unwrap()
                .contains("link.txt")
        );
    }
    #[test]
    fn baseline_save_failure_before_rename_preserves_previous_and_cleans_temp() {
        let tmp = TempDir::new("baseline-failure");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let state_dir = tmp.path().join("state");
        let mut previous = LocalBaseline::with_scope(test_scope(&workspace));
        previous
            .files
            .insert("result.txt".into(), prefixed_sha256(b"old remote\n"));
        previous.save(&state_dir).unwrap();
        let loaded_before = LocalBaseline::load(&state_dir).unwrap().unwrap();
        assert_eq!(loaded_before, previous);

        let mut candidate = previous.clone();
        candidate
            .files
            .insert("result.txt".into(), prefixed_sha256(b"new remote\n"));
        candidate
            .files
            .insert("partial.txt".into(), prefixed_sha256(b"failed candidate\n"));
        let error = candidate
            .save_with(
                &state_dir,
                || Err(ReverseError::new("io", "injected pre-rename failure")),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(error.code(), "io");
        assert!(error.message.contains("injected pre-rename failure"));

        let after = LocalBaseline::load(&state_dir).unwrap().unwrap();
        assert_eq!(after, previous);
        assert!(after.files.contains_key("result.txt"));
        assert_eq!(after.files["result.txt"], prefixed_sha256(b"old remote\n"));
        assert!(!after.files.contains_key("partial.txt"));

        let dir = state_dir.join(LOCAL_BASELINE_DIR);
        let entries = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![LOCAL_BASELINE_FILE.to_owned()]);
        assert!(entries.iter().all(|name| !name.ends_with(".tmp")));
    }

    #[test]
    fn baseline_save_propagates_directory_sync_failure() {
        let tmp = TempDir::new("baseline-dir-sync");
        let workspace = tmp.path().join("laptop-workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let mut baseline = LocalBaseline::with_scope(test_scope(&workspace));
        baseline
            .files
            .insert("result.txt".into(), prefixed_sha256(b"remote\n"));
        let state_dir = tmp.path().join("state");
        let error = baseline
            .save_with(
                &state_dir,
                || Ok(()),
                |_| Err(ReverseError::new("io", "injected directory fsync failure")),
            )
            .unwrap_err();
        assert_eq!(error.code(), "io");
        assert!(error.message.contains("injected directory fsync failure"));
        let dir = state_dir.join(LOCAL_BASELINE_DIR);
        let entries = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![LOCAL_BASELINE_FILE.to_owned()]);
    }

    #[test]
    fn reverse_restore_rejects_baseline_scope_mismatch() {
        let tmp = TempDir::new("scope");
        let workspace_a = tmp.path().join("laptop-a");
        let workspace_b = tmp.path().join("laptop-b");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let value = bundle_value(&[("result.txt", "remote\n")]);
        let outcome = restore_reverse_bundle(
            &encode(&value),
            &workspace_a,
            &LocalBaseline::new(),
            &policy,
        )
        .unwrap();
        outcome.baseline.save(&state_dir).unwrap();
        let loaded = LocalBaseline::load(&state_dir).unwrap().unwrap();
        let scope = loaded.scope.as_ref().expect("persisted baseline has scope");
        assert_eq!(scope.migration_id, "mig-1");
        assert_eq!(scope.attempt_id, "att-1");
        assert_eq!(scope.execution_epoch, 2);
        assert_eq!(scope.session_id, "ses-1");
        assert_eq!(scope.remote_workspace, "/remote/workspace");
        assert_eq!(
            scope.local_workspace,
            std::fs::canonicalize(&workspace_a)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        );

        for (field, replacement) in [
            ("migration_id", json!("mig-2")),
            ("attempt_id", json!("att-2")),
            ("execution_epoch", json!(3)),
            ("session_id", json!("ses-2")),
            (
                "session_package_path",
                json!("/remote/state/other-session.json"),
            ),
            ("workspace", json!("/remote/other-workspace")),
        ] {
            let mut other_bundle = value.clone();
            other_bundle[field] = replacement;
            let error =
                restore_reverse_bundle(&encode(&other_bundle), &workspace_a, &loaded, &policy)
                    .unwrap_err();
            assert_eq!(error.code(), "baseline_scope_mismatch", "field={field}");
            assert_eq!(
                std::fs::read_to_string(workspace_a.join("result.txt")).unwrap(),
                "remote\n"
            );
        }

        let error =
            restore_reverse_bundle(&encode(&value), &workspace_b, &loaded, &policy).unwrap_err();
        assert_eq!(error.code(), "baseline_scope_mismatch");
        assert!(!workspace_b.join("result.txt").exists());

        let mut unscoped_nonempty = LocalBaseline::new();
        unscoped_nonempty
            .files
            .insert("result.txt".into(), prefixed_sha256(b"remote\n"));
        let error =
            restore_reverse_bundle(&encode(&value), &workspace_a, &unscoped_nonempty, &policy)
                .unwrap_err();
        assert_eq!(error.code(), "baseline_scope_missing");

        let unscoped_dir = tmp.path().join("unscoped-state");
        let unscoped_path = LocalBaseline::baseline_path(&unscoped_dir);
        std::fs::create_dir_all(unscoped_path.parent().unwrap()).unwrap();
        std::fs::write(
            &unscoped_path,
            serde_json::to_vec(&json!({
                "schema_version": LOCAL_BASELINE_SCHEMA_VERSION,
                "files": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let error = LocalBaseline::load(&unscoped_dir).unwrap_err();
        assert_eq!(error.code(), "baseline_scope_missing");
    }
    #[test]
    fn local_baseline_per_task_store_isolates_tasks_and_preserves_previous_on_failure() {
        let tmp = TempDir::new("baseline-task-store");
        let workspace_a = tmp.path().join("workspace-a");
        let workspace_b = tmp.path().join("workspace-b");
        std::fs::create_dir_all(&workspace_a).unwrap();
        std::fs::create_dir_all(&workspace_b).unwrap();
        let state_dir = tmp.path().join("state");

        let mut baseline_a = LocalBaseline::with_scope(test_scope(&workspace_a));
        baseline_a
            .files
            .insert("a.txt".into(), prefixed_sha256(b"remote-a\n"));
        let mut baseline_b = LocalBaseline::with_scope(test_scope(&workspace_b));
        baseline_b
            .files
            .insert("b.txt".into(), prefixed_sha256(b"remote-b\n"));

        let path_a = LocalBaseline::baseline_path_for_task(&state_dir, "task-a").unwrap();
        let path_b = LocalBaseline::baseline_path_for_task(&state_dir, "task-b").unwrap();
        assert_ne!(path_a, path_b);
        assert!(path_a.starts_with(state_dir.join(LOCAL_BASELINE_DIR).join(LOCAL_BASELINE_TASKS_DIR)));
        assert!(LocalBaseline::load_for_task(&state_dir, "task-a").unwrap().is_none());
        assert!(LocalBaseline::load(&state_dir).unwrap().is_none());

        baseline_a.save_for_task(&state_dir, "task-a").unwrap();
        baseline_b.save_for_task(&state_dir, "task-b").unwrap();
        assert_eq!(
            LocalBaseline::load_for_task(&state_dir, "task-a")
                .unwrap()
                .unwrap(),
            baseline_a
        );
        assert_eq!(
            LocalBaseline::load_for_task(&state_dir, "task-b")
                .unwrap()
                .unwrap(),
            baseline_b
        );
        assert!(LocalBaseline::load(&state_dir).unwrap().is_none());

        let mut candidate = baseline_a.clone();
        candidate
            .files
            .insert("a.txt".into(), prefixed_sha256(b"partial-candidate\n"));
        let error = candidate
            .save_to_with(
                &path_a,
                || Err(ReverseError::new("io", "injected per-task pre-rename failure")),
                |_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(error.code(), "io");
        assert!(error.message.contains("injected per-task pre-rename failure"));
        assert_eq!(
            LocalBaseline::load_for_task(&state_dir, "task-a")
                .unwrap()
                .unwrap(),
            baseline_a
        );
        assert_eq!(
            LocalBaseline::load_for_task(&state_dir, "task-b")
                .unwrap()
                .unwrap(),
            baseline_b
        );
        let dir = state_dir.join(LOCAL_BASELINE_DIR).join(LOCAL_BASELINE_TASKS_DIR);
        let entries = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|name| name.ends_with(".json")));
        assert!(entries.iter().all(|name| !name.ends_with(".tmp")));

        let empty_error = LocalBaseline::baseline_path_for_task(&state_dir, "").unwrap_err();
        assert_eq!(empty_error.code(), "baseline_invalid");
        let long_task = "t".repeat(257);
        let long_error =
            LocalBaseline::baseline_path_for_task(&state_dir, &long_task).unwrap_err();
        assert_eq!(long_error.code(), "baseline_invalid");
    }

}
