use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use evoremote_controller::package::validate_package_bytes;
use evoremote_controller::session_portability::{
    ARTIFACT_MANIFEST_SCHEMA_VERSION, AdapterError, ArtifactManifest, PackagePolicy, PathMapping,
    RebuildOutcome, ensure_session_is_new, migrate_path_references, package_session_id,
    parse_package, rebuild_artifacts, validate_package_subpath,
};
use evoremote_protocol::e2::PACKAGE_SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::RunnerError;
use crate::fsutil::{
    create_private_dir_new, ensure_private_dir, normalize_relative_path, sha256_hex,
    sha256_prefixed, write_private_atomic, write_workspace_file,
};

pub const HANDOFF_PAYLOAD_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshotFile {
    pub path: String,
    pub content: String,
}

/// Runner-local handoff payload carrying the concrete bytes referenced by the
/// `HandoffPackageV1` digests. The package itself remains the wire/authority
/// document; this payload supplies the materialized workspace snapshot and
/// portable session state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffPayloadV1 {
    pub schema_version: u32,
    pub source_root: String,
    pub goal: String,
    pub workspace_files: Vec<WorkspaceSnapshotFile>,
    pub session_state: Value,
    pub artifact_manifest: Option<Value>,
}

/// Digest over the snapshot files only (sorted path + content hash), matching
/// the `workspace` category barrier for the materialized handoff payload.
pub fn workspace_files_digest(files: &[WorkspaceSnapshotFile]) -> String {
    let mut entries: BTreeMap<&str, String> = BTreeMap::new();
    for file in files {
        entries.insert(file.path.as_str(), sha256_hex(file.content.as_bytes()));
    }
    let mut canonical = Vec::new();
    for (path, digest) in entries {
        canonical.extend_from_slice(path.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(digest.as_bytes());
        canonical.push(b'\n');
    }
    sha256_prefixed(&canonical)
}

/// Deterministic digest over the canonical JSON encoding of session state.
pub fn session_state_digest(session_state: &Value) -> Result<String, RunnerError> {
    let bytes = serde_json::to_vec(session_state)
        .map_err(|e| RunnerError::Restore {
            code: "session_encode_failed".to_string(),
            message: e.to_string(),
        })?;
    Ok(sha256_prefixed(&bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReport {
    pub session_id: String,
    pub session_package_path: String,
    pub target_workspace: String,
    pub source_root: String,
    pub snapshot_files: Vec<String>,
    pub rebuilt: usize,
    pub missing: usize,
    pub artifact_hashes: BTreeMap<String, String>,
    pub path_migration_summary: Value,
    pub rebuild_entries: Vec<Value>,
    pub session_digest: String,
    pub workspace_digest: String,
    pub restore_mode: String,
}

fn restore_error(code: &str, message: impl Into<String>) -> RunnerError {
    RunnerError::Restore {
        code: code.to_string(),
        message: message.into(),
    }
}

fn adapter_error(err: AdapterError) -> RunnerError {
    restore_error(err.code(), err.to_string())
}

/// Validates the handoff package + payload binding, restores snapshot files
/// and rebuilt artifacts into `target_workspace`, migrates path references,
/// and persists the migrated session state package into `sessions_dir`.
///
/// This is a local import step, not a new side-effect dispatch: it happens
/// before `ack_start(confirmed_resumed=true)` so a rejected package never
/// produces an acknowledged resumed execution.
pub fn restore_handoff(
    package_bytes: &[u8],
    payload: &HandoffPayloadV1,
    expected_manifest_digest: &str,
    expected_policy_version: u64,
    target_workspace: &Path,
    existing_session_ids: &[String],
    sessions_dir: &Path,
    policy: &PackagePolicy,
) -> Result<RestoreReport, RunnerError> {
    if payload.schema_version != HANDOFF_PAYLOAD_SCHEMA_VERSION {
        return Err(restore_error(
            "payload_schema_unsupported",
            format!(
                "payload schema_version {} is not supported ({HANDOFF_PAYLOAD_SCHEMA_VERSION})",
                payload.schema_version
            ),
        ));
    }
    let actual_manifest_digest = sha256_prefixed(package_bytes);
    if actual_manifest_digest != expected_manifest_digest {
        return Err(restore_error(
            "manifest_digest_mismatch",
            format!(
                "package bytes digest {actual_manifest_digest} does not match assignment {expected_manifest_digest}"
            ),
        ));
    }
    let validation = validate_package_bytes(package_bytes).map_err(|rejection| {
        RunnerError::PackageRejected {
            code: rejection.kind.as_str().to_string(),
            message: format!(
                "{} {}",
                rejection
                    .category
                    .map(|c| format!("[{c}]"))
                    .unwrap_or_default(),
                rejection.message
            ),
        }
    })?;
    if validation.needs_review {
        return Err(restore_error(
            "package_needs_review",
            format!(
                "package contains {} tool call(s) with effect_confirmed=false; executable restore refused",
                validation.non_retryable_tool_calls
            ),
        ));
    }
    let package = validation.package;
    if package.schema_version != PACKAGE_SCHEMA_VERSION {
        return Err(restore_error(
            "package_schema_unsupported",
            format!("package schema_version {}", package.schema_version),
        ));
    }
    if package.policy.policy_version != expected_policy_version {
        return Err(restore_error(
            "policy_version_mismatch",
            format!(
                "package policy_version {} does not match assignment {}",
                package.policy.policy_version, expected_policy_version
            ),
        ));
    }
    let provider_digest = session_state_digest(&payload.session_state)?;
    if package.provider_state.digest != provider_digest {
        return Err(restore_error(
            "provider_digest_mismatch",
            format!(
                "payload session_state digest {provider_digest} does not match package provider_state {}",
                package.provider_state.digest
            ),
        ));
    }
    let workspace_digest = workspace_files_digest(&payload.workspace_files);
    if package.workspace.digest != workspace_digest {
        return Err(restore_error(
            "workspace_digest_mismatch",
            format!(
                "payload workspace digest {workspace_digest} does not match package workspace {}",
                package.workspace.digest
            ),
        ));
    }

    ensure_private_dir(target_workspace)?;
    let mut normalized_paths: BTreeSet<String> = BTreeSet::new();
    let mut snapshot_files = Vec::new();
    for file in &payload.workspace_files {
        let normalized = normalize_relative_path(&file.path).map_err(|code| {
            restore_error("workspace_path_invalid", format!("{}: {code}", file.path))
        })?;
        // Snapshot paths are still checked against the shared subpath policy
        // so absolute/traversal/overlong locations are rejected consistently.
        evoremote_controller::session_portability::validate_subpath(
            target_workspace,
            &normalized,
            policy,
        )
        .map_err(adapter_error)?;
        if !normalized_paths.insert(normalized.clone()) {
            return Err(restore_error(
                "duplicate_workspace_path",
                format!("duplicate snapshot path {normalized}"),
            ));
        }
        write_workspace_file(target_workspace, &normalized, file.content.as_bytes()).map_err(|e| {
            restore_error("workspace_write_failed", format!("{normalized}: {e}"))
        })?;
        snapshot_files.push(normalized);
    }

    let session_bytes = serde_json::to_vec(&payload.session_state).map_err(|e| {
        restore_error("session_encode_failed", e.to_string())
    })?;
    let mut session_package = parse_package(&session_bytes, policy).map_err(adapter_error)?;
    ensure_session_is_new(&session_package, existing_session_ids).map_err(adapter_error)?;
    validate_package_subpath(&session_package, target_workspace, policy)
        .map_err(adapter_error)?;
    let session_id = package_session_id(&session_package)
        .ok_or_else(|| restore_error("session_id_missing", "session package has no info.id"))?
        .to_string();

    let manifest = match payload.artifact_manifest.as_ref() {
        Some(value) => {
            let bytes = serde_json::to_vec(value).map_err(|e| {
                restore_error("artifact_manifest_invalid", e.to_string())
            })?;
            ArtifactManifest::parse(&bytes, policy).map_err(adapter_error)?
        }
        None => ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION,
            source_root: payload.source_root.clone(),
            entries: Vec::new(),
            skipped: Vec::new(),
        },
    };

    let mapping = PathMapping {
        source_root: PathBuf::from(&payload.source_root),
        target_root: target_workspace.to_path_buf(),
    };
    let path_report = migrate_path_references(&mut session_package, &mapping, &manifest)
        .map_err(adapter_error)?;
    let path_migration_summary = serde_json::to_value(&path_report).map_err(|e| {
        restore_error("path_report_encode_failed", e.to_string())
    })?;

    let rebuild_report = rebuild_artifacts(&session_package, &manifest, target_workspace, policy)
        .map_err(adapter_error)?;
    let mut artifact_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut missing_paths = Vec::new();
    let mut rebuild_entries = Vec::new();
    for entry in &rebuild_report.entries {
        match entry {
            RebuildOutcome::Rebuilt { path, sha256, .. } => {
                artifact_hashes.insert(path.clone(), format!("sha256:{sha256}"));
            }
            RebuildOutcome::Missing { path, .. } => {
                missing_paths.push(path.clone());
            }
        }
        rebuild_entries.push(serde_json::to_value(entry).map_err(|e| {
            restore_error("rebuild_entry_encode_failed", e.to_string())
        })?);
    }
    if !missing_paths.is_empty() {
        return Err(RunnerError::ArtifactMissing(missing_paths));
    }

    ensure_private_dir(sessions_dir)?;
    let session_file_name = format!("session-{}.json", sha256_hex(session_id.as_bytes()));
    let session_bytes_migrated = serde_json::to_vec(&session_package).map_err(|e| {
        restore_error("session_encode_failed", e.to_string())
    })?;
    write_private_atomic(sessions_dir, &session_file_name, &session_bytes_migrated)
        .map_err(|e| restore_error("session_persist_failed", e.to_string()))?;
    let session_package_path = sessions_dir.join(&session_file_name);
    // Sanity: after migration + rebuild, every manifest artifact listed must
    // exist with matching bytes inside the target workspace.
    for entry in &manifest.entries {
        let normalized = normalize_relative_path(&entry.path).map_err(|code| {
            restore_error("artifact_path_invalid", format!("{}: {code}", entry.path))
        })?;
        let target = target_workspace.join(&normalized);
        let bytes = std::fs::read(&target).map_err(|e| {
            restore_error(
                "artifact_read_failed",
                format!("{}: {e}", target.display()),
            )
        })?;
        let actual = sha256_hex(&bytes);
        if actual != entry.sha256 {
            return Err(restore_error(
                "artifact_hash_mismatch",
                format!(
                    "artifact {} expected {} got {}",
                    entry.path, entry.sha256, actual
                ),
            ));
        }
    }

    Ok(RestoreReport {
        session_id,
        session_package_path: session_package_path.to_string_lossy().into_owned(),
        target_workspace: target_workspace.to_string_lossy().into_owned(),
        source_root: payload.source_root.clone(),
        snapshot_files,
        rebuilt: rebuild_report.rebuilt,
        missing: rebuild_report.missing,
        artifact_hashes,
        path_migration_summary,
        rebuild_entries,
        session_digest: provider_digest,
        workspace_digest,
        restore_mode: "package_import_plus_session_load".to_string(),
    })
}

/// Creates a fresh per-attempt workspace directory under `workspaces_dir`.
/// Directory names are hashes of the attempt id so untrusted IDs can never
/// influence path layout.
pub fn prepare_attempt_workspace(
    workspaces_dir: &Path,
    attempt_id: &str,
) -> Result<PathBuf, RunnerError> {
    ensure_private_dir(workspaces_dir)?;
    let dir_name = format!("ws-{}", &sha256_hex(attempt_id.as_bytes())[..16]);
    let workspace = workspaces_dir.join(dir_name);
    if workspace.exists() {
        let mut entries = std::fs::read_dir(&workspace).map_err(|e| {
            restore_error("workspace_inspect_failed", e.to_string())
        })?;
        if entries.next().is_some() {
            return Err(restore_error(
                "workspace_exists",
                format!("workspace {} is not empty", workspace.display()),
            ));
        }
    } else {
        create_private_dir_new(&workspace).map_err(|e| {
            restore_error("workspace_create_failed", e.to_string())
        })?;
    }
    Ok(workspace)
}
