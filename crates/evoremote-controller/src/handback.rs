//! Local execution-right reclaim after a committed reverse migration
//! (E7-min / E6-min).
//!
//! The Controller's execution-right transaction is authoritative: a reverse
//! `source-release` persistently fences the remote epoch, and `commit`
//! atomically moves ownership to `local_runner` at `old_epoch + 1` while
//! keeping the old epoch fenced. This module is the local (desktop) side of
//! that transaction:
//!
//! - It accepts ownership only from a fully consistent authoritative
//!   migration + task view (reverse direction, committed phase, local_runner
//!   owner, `new_epoch = old_epoch + 1`, old remote epoch present in
//!   `active_fenced_epochs`, and no fence on the new epoch).
//! - It persists the local ownership record atomically (private directory,
//!   0600 file, fsync + rename) so a restart re-loads the same owner epoch.
//! - It mirrors the fence boundary locally: local writes are admitted only at
//!   the new local owner epoch and attempt, while old-epoch remote writes and
//!   replayed/consumed remote credentials are rejected with `epoch_fenced` /
//!   `credential_replayed` — the dual direction of the E2 fence mechanism.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};

pub const LOCAL_OWNERSHIP_SCHEMA_VERSION: u32 = 1;
pub const LOCAL_OWNERSHIP_DIR: &str = "reverse-handback";
pub const LOCAL_OWNERSHIP_FILE: &str = "local-ownership.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackError {
    pub code: &'static str,
    pub message: String,
}

impl HandbackError {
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

impl fmt::Display for HandbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HandbackError {}

/// Locally persisted record of execution ownership restored from a committed
/// reverse migration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOwnership {
    pub schema_version: u32,
    pub task_id: String,
    pub migration_id: String,
    pub owner_kind: String,
    pub runner_id: String,
    pub attempt_id: String,
    pub owner_epoch: u64,
    pub previous_remote_runner_id: String,
    pub previous_remote_attempt_id: String,
    pub previous_remote_epoch: u64,
    pub active_fenced_epochs: Vec<u64>,
    pub committed_at_unix_ms: u64,
}

fn malformed(message: impl Into<String>) -> HandbackError {
    HandbackError::new("handback_malformed", message)
}

fn obj<'a>(value: &'a Value, field: &str) -> Result<&'a Value, HandbackError> {
    value
        .get(field)
        .filter(|v| v.is_object())
        .ok_or_else(|| malformed(format!("missing object field {field}")))
}

fn str_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, HandbackError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| malformed(format!("missing string field {field}")))
}

fn u64_field(value: &Value, field: &str) -> Result<u64, HandbackError> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed(format!("missing integer field {field}")))
}

impl LocalOwnership {
    pub fn ownership_path(state_dir: &Path) -> PathBuf {
        state_dir
            .join(LOCAL_OWNERSHIP_DIR)
            .join(LOCAL_OWNERSHIP_FILE)
    }

    /// Derives local ownership from the authoritative reverse migration view
    /// and task view returned by the Controller (commit response / GET).
    pub fn acquire_from_authoritative_views(
        migration_response: &Value,
        task_response: &Value,
    ) -> Result<Self, HandbackError> {
        let migration = migration_response
            .get("migration")
            .ok_or_else(|| malformed("migration response is missing the migration object"))?;
        if !migration.is_object() {
            return Err(malformed("migration object is not an object"));
        }
        let task = task_response
            .get("task")
            .ok_or_else(|| malformed("task response is missing the task object"))?;
        if !task.is_object() {
            return Err(malformed("task object is not an object"));
        }

        let direction = str_field(migration, "direction")?;
        if direction != "reverse" {
            return Err(HandbackError::new(
                "handback_wrong_direction",
                format!("migration direction {direction:?} is not reverse"),
            ));
        }
        let phase = str_field(migration, "phase")?;
        if phase != "committed" {
            return Err(HandbackError::new(
                "handback_not_committed",
                format!("reverse migration phase {phase:?} is not committed"),
            ));
        }

        let migration_id = str_field(migration, "migration_id")?.to_owned();
        let task_id = str_field(migration, "task_id")?.to_owned();
        let target_runner_id = str_field(migration, "target_runner_id")?;
        let target_attempt_id = str_field(migration, "target_attempt_id")?;

        let owner = obj(migration, "owner")?;
        let owner_kind = str_field(owner, "kind")?;
        if owner_kind != "local_runner" {
            return Err(HandbackError::new(
                "handback_owner_not_local",
                format!("reverse commit owner kind {owner_kind:?} is not local_runner"),
            ));
        }
        let runner_id = str_field(owner, "runner_id")?;
        let attempt_id = str_field(owner, "attempt_id")?;
        let owner_epoch = u64_field(owner, "execution_epoch")?;
        if runner_id != target_runner_id || attempt_id != target_attempt_id {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "owner runner/attempt does not match the reverse migration target binding",
            ));
        }
        if u64_field(migration, "owner_epoch")? != owner_epoch {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "owner_epoch and owner.execution_epoch disagree",
            ));
        }

        let source_owner = obj(migration, "source_owner")?;
        let source_kind = str_field(source_owner, "kind")?;
        if source_kind != "remote_runner" {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                format!("reverse source owner kind {source_kind:?} is not remote_runner"),
            ));
        }
        let previous_remote_runner_id = str_field(source_owner, "runner_id")?.to_owned();
        let previous_remote_attempt_id = str_field(source_owner, "attempt_id")?.to_owned();
        let previous_remote_epoch = u64_field(source_owner, "execution_epoch")?;

        let source_release = obj(migration, "source_release")?;
        if str_field(source_release, "source_runner_id")? != previous_remote_runner_id
            || u64_field(source_release, "source_epoch")? != previous_remote_epoch
        {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "source-release evidence does not bind the fenced remote owner and epoch",
            ));
        }

        let commit = obj(migration, "commit")?;
        let commit_old_epoch = u64_field(commit, "old_epoch")?;
        let commit_new_epoch = u64_field(commit, "new_epoch")?;
        if commit_old_epoch != previous_remote_epoch
            || commit_new_epoch != owner_epoch
            || commit_new_epoch != commit_old_epoch.saturating_add(1)
        {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                format!(
                    "commit epochs old={commit_old_epoch} new={commit_new_epoch} do not match source epoch {previous_remote_epoch} and owner epoch {owner_epoch}"
                ),
            ));
        }
        let commit_old_owner = obj(commit, "old_owner")?;
        if str_field(commit_old_owner, "kind")? != "remote_runner"
            || str_field(commit_old_owner, "runner_id")? != previous_remote_runner_id
            || str_field(commit_old_owner, "attempt_id")? != previous_remote_attempt_id
            || u64_field(commit_old_owner, "execution_epoch")? != previous_remote_epoch
        {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "commit old_owner binding does not match the migration source_owner",
            ));
        }
        let commit_new_owner = obj(commit, "new_owner")?;
        if str_field(commit_new_owner, "kind")? != "local_runner"
            || str_field(commit_new_owner, "runner_id")? != runner_id
            || str_field(commit_new_owner, "attempt_id")? != attempt_id
            || u64_field(commit_new_owner, "execution_epoch")? != owner_epoch
        {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "commit new_owner binding does not match the migration owner",
            ));
        }
        let committed_at_unix_ms = u64_field(commit, "committed_at_unix_ms")?;

        let active_fenced_epochs = task
            .get("active_fenced_epochs")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("task active_fenced_epochs is missing"))?
            .iter()
            .map(|value| {
                value
                    .as_u64()
                    .ok_or_else(|| malformed("active_fenced_epochs contains a non-integer"))
            })
            .collect::<Result<Vec<u64>, HandbackError>>()?;
        let mut active_fenced_epochs = active_fenced_epochs;
        active_fenced_epochs.sort_unstable();
        active_fenced_epochs.dedup();
        if !active_fenced_epochs.contains(&previous_remote_epoch) {
            return Err(HandbackError::new(
                "handback_remote_epoch_not_fenced",
                format!(
                    "task active_fenced_epochs {active_fenced_epochs:?} does not include the previous remote epoch {previous_remote_epoch}"
                ),
            ));
        }
        if active_fenced_epochs.contains(&owner_epoch) {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                format!("local owner epoch {owner_epoch} must not be fenced"),
            ));
        }

        if str_field(migration, "execution_id")?.is_empty() {
            return Err(malformed("migration execution_id is empty"));
        }
        if !task_response
            .get("task")
            .is_some_and(|task| task.get("phase").and_then(Value::as_str) == Some("committed"))
        {
            return Err(HandbackError::new(
                "handback_not_committed",
                "task phase is not committed after reverse handback",
            ));
        }
        if str_field(task, "task_id")? != task_id
            || str_field(task, "latest_migration_id")? != migration_id
        {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "task does not reference the committed reverse migration as latest",
            ));
        }
        if u64_field(task, "execution_epoch")? != owner_epoch {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "task execution_epoch does not match the committed local owner epoch",
            ));
        }
        let task_owner = obj(task, "owner")?;
        if str_field(task_owner, "kind")? != "local_runner"
            || str_field(task_owner, "runner_id")? != runner_id
            || str_field(task_owner, "attempt_id")? != attempt_id
            || u64_field(task_owner, "execution_epoch")? != owner_epoch
        {
            return Err(HandbackError::new(
                "handback_owner_not_local",
                "task owner is not the committed local_runner binding",
            ));
        }

        Ok(Self {
            schema_version: LOCAL_OWNERSHIP_SCHEMA_VERSION,
            task_id,
            migration_id,
            owner_kind: owner_kind.to_owned(),
            runner_id: runner_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            owner_epoch,
            previous_remote_runner_id,
            previous_remote_attempt_id,
            previous_remote_epoch,
            active_fenced_epochs,
            committed_at_unix_ms,
        })
    }

    pub fn validate(&self) -> Result<(), HandbackError> {
        if self.schema_version != LOCAL_OWNERSHIP_SCHEMA_VERSION {
            return Err(HandbackError::new(
                "handback_malformed",
                format!(
                    "local ownership schema_version {} is not supported ({LOCAL_OWNERSHIP_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        if self.owner_kind != "local_runner"
            || self.task_id.is_empty()
            || self.migration_id.is_empty()
            || self.runner_id.is_empty()
            || self.attempt_id.is_empty()
        {
            return Err(malformed("local ownership record is incomplete"));
        }
        if self.owner_epoch != self.previous_remote_epoch.saturating_add(1) {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "local owner epoch must be exactly previous remote epoch + 1",
            ));
        }
        if !self
            .active_fenced_epochs
            .contains(&self.previous_remote_epoch)
        {
            return Err(HandbackError::new(
                "handback_remote_epoch_not_fenced",
                "local ownership record must keep the previous remote epoch fenced",
            ));
        }
        if self.active_fenced_epochs.contains(&self.owner_epoch) {
            return Err(HandbackError::new(
                "handback_epoch_mismatch",
                "local owner epoch must not be fenced",
            ));
        }
        Ok(())
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), HandbackError> {
        self.save_with(state_dir, sync_directory)
    }

    fn save_with<S>(&self, state_dir: &Path, sync_dir: S) -> Result<(), HandbackError>
    where
        S: FnOnce(&Path) -> Result<(), HandbackError>,
    {
        self.validate()?;
        let dir = state_dir.join(LOCAL_OWNERSHIP_DIR);
        crate::create_private_dir(&dir).map_err(|error| {
            HandbackError::new("io", format!("create {}: {error}", dir.display()))
        })?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| malformed(format!("encode local ownership: {error}")))?;
        let tmp = dir.join(format!(
            ".{LOCAL_OWNERSHIP_FILE}.{}.tmp",
            crate::random_token("ownership")
        ));
        let result = (|| {
            use std::io::Write;
            let mut file = crate::private_file_options()
                .create_new(true)
                .open(&tmp)
                .map_err(|error| {
                    HandbackError::new("io", format!("create {}: {error}", tmp.display()))
                })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            file.write_all(&bytes)
                .map_err(|error| HandbackError::new("io", format!("write ownership: {error}")))?;
            file.sync_all()
                .map_err(|error| HandbackError::new("io", format!("sync ownership: {error}")))?;
            std::fs::rename(&tmp, Self::ownership_path(state_dir))
                .map_err(|error| HandbackError::new("io", format!("rename ownership: {error}")))?;
            sync_dir(&dir)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    pub fn load(state_dir: &Path) -> Result<Option<Self>, HandbackError> {
        let path = Self::ownership_path(state_dir);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(HandbackError::new(
                    "io",
                    format!("read {}: {error}", path.display()),
                ));
            }
        };
        let ownership: Self = serde_json::from_slice(&bytes).map_err(|error| {
            HandbackError::new(
                "local_ownership_corrupt",
                format!("local ownership {} is malformed: {error}", path.display()),
            )
        })?;
        ownership.validate()?;
        Ok(Some(ownership))
    }

    pub fn is_epoch_fenced(&self, epoch: u64) -> bool {
        self.active_fenced_epochs.contains(&epoch) || epoch <= self.previous_remote_epoch
    }

    /// Admits a local write only at the restored local owner epoch and
    /// attempt. Older or fenced epochs are refused.
    pub fn admit_local_write(
        &self,
        runner_id: &str,
        attempt_id: &str,
        epoch: u64,
    ) -> Result<(), HandbackError> {
        if self.is_epoch_fenced(epoch) || epoch != self.owner_epoch {
            return Err(HandbackError::new(
                "epoch_fenced",
                format!(
                    "epoch {epoch} is not the active local owner epoch {}",
                    self.owner_epoch
                ),
            ));
        }
        if runner_id != self.runner_id || attempt_id != self.attempt_id {
            return Err(HandbackError::new(
                "attempt_mismatch",
                "local write does not match the restored local runner/attempt binding",
            ));
        }
        Ok(())
    }

    /// Rejects any write from the previous remote owner or an older epoch —
    /// the local mirror of the Controller's persistent fence.
    pub fn admit_remote_write(
        &self,
        runner_id: &str,
        attempt_id: &str,
        epoch: u64,
    ) -> Result<(), HandbackError> {
        if self.is_epoch_fenced(epoch)
            || runner_id == self.previous_remote_runner_id
            || attempt_id == self.previous_remote_attempt_id
        {
            return Err(HandbackError::new(
                "epoch_fenced",
                format!(
                    "remote write at epoch {epoch} from {runner_id}/{attempt_id} is fenced; local owner epoch is {}",
                    self.owner_epoch
                ),
            ));
        }
        Err(HandbackError::new(
            "remote_write_denied",
            "execution ownership is local; remote writes are rejected",
        ))
    }

    /// Rejects replayed or old-epoch remote credentials.
    pub fn admit_remote_credential(
        &self,
        credential: &RemoteCredentialReplay<'_>,
    ) -> Result<(), HandbackError> {
        if credential.consumed {
            return Err(HandbackError::new(
                "credential_replayed",
                format!(
                    "remote credential {} was already consumed and cannot be replayed",
                    credential.credential_id
                ),
            ));
        }
        if self.is_epoch_fenced(credential.issued_epoch)
            || credential.target_runner_id == self.previous_remote_runner_id
            || credential.migration_id == self.migration_id
        {
            return Err(HandbackError::new(
                "epoch_fenced",
                format!(
                    "remote credential {} (issued_epoch {}) is bound to a fenced epoch or runner",
                    credential.credential_id, credential.issued_epoch
                ),
            ));
        }
        Err(HandbackError::new(
            "remote_write_denied",
            "execution ownership is local; remote credentials are rejected",
        ))
    }
}

fn sync_directory(dir: &Path) -> Result<(), HandbackError> {
    let dir_file = std::fs::File::open(dir).map_err(|error| {
        HandbackError::new(
            "io",
            format!("open directory {} for sync: {error}", dir.display()),
        )
    })?;
    dir_file.sync_all().map_err(|error| {
        HandbackError::new("io", format!("sync directory {}: {error}", dir.display()))
    })
}

/// Subset of a remote credential relevant to the local fence boundary.
pub struct RemoteCredentialReplay<'a> {
    pub credential_id: &'a str,
    pub migration_id: &'a str,
    pub target_runner_id: &'a str,
    pub issued_epoch: u64,
    pub consumed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "evoremote-handback-{label}-{}-{id}",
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

    fn migration_view() -> Value {
        json!({
            "migration": {
                "tenant_id": "tenant-a",
                "task_id": "task-1",
                "execution_id": "exec-1",
                "migration_id": "rv-mig",
                "direction": "reverse",
                "phase": "committed",
                "owner": {
                    "kind": "local_runner",
                    "runner_id": "desk-runner",
                    "attempt_id": "desk-attempt",
                    "execution_epoch": 3
                },
                "owner_epoch": 3,
                "source_owner": {
                    "kind": "remote_runner",
                    "runner_id": "srv-runner",
                    "attempt_id": "srv-attempt",
                    "execution_epoch": 2
                },
                "target_kind": "local_runner",
                "target_runner_id": "desk-runner",
                "target_attempt_id": "desk-attempt",
                "source_release": {
                    "source_runner_id": "srv-runner",
                    "source_epoch": 2,
                    "manifest_digest": "sha256:aa",
                    "stop_proof_digest": "sha256:bb",
                    "released_at_unix_ms": 100
                },
                "commit": {
                    "old_epoch": 2,
                    "new_epoch": 3,
                    "old_owner": {
                        "kind": "remote_runner",
                        "runner_id": "srv-runner",
                        "attempt_id": "srv-attempt",
                        "execution_epoch": 2
                    },
                    "new_owner": {
                        "kind": "local_runner",
                        "runner_id": "desk-runner",
                        "attempt_id": "desk-attempt",
                        "execution_epoch": 3
                    },
                    "committed_at_unix_ms": 200,
                    "credential_id": "cred-1",
                    "start_intent_id": "intent-1",
                    "manifest_digest": "sha256:cc"
                }
            }
        })
    }

    fn task_view() -> Value {
        json!({
            "task": {
                "tenant_id": "tenant-a",
                "task_id": "task-1",
                "execution_id": "exec-1",
                "latest_migration_id": "rv-mig",
                "phase": "committed",
                "state_version": 9,
                "owner": {
                    "kind": "local_runner",
                    "runner_id": "desk-runner",
                    "attempt_id": "desk-attempt",
                    "execution_epoch": 3
                },
                "execution_epoch": 3,
                "current_attempt": "desk-attempt",
                "active_fenced_epochs": [1, 2],
                "stream_epoch": "stream-1"
            }
        })
    }

    #[test]
    fn handback_acquires_local_ownership_and_rejects_old_remote_replays() {
        let ownership =
            LocalOwnership::acquire_from_authoritative_views(&migration_view(), &task_view())
                .unwrap();
        assert_eq!(ownership.owner_kind, "local_runner");
        assert_eq!(ownership.owner_epoch, 3);
        assert_eq!(ownership.previous_remote_epoch, 2);
        assert_eq!(ownership.active_fenced_epochs, vec![1, 2]);
        assert_eq!(ownership.migration_id, "rv-mig");
        assert_eq!(ownership.committed_at_unix_ms, 200);

        // Local owner writes are admitted at epoch 3 only.
        ownership
            .admit_local_write("desk-runner", "desk-attempt", 3)
            .unwrap();
        let error = ownership
            .admit_local_write("desk-runner", "desk-attempt", 2)
            .unwrap_err();
        assert_eq!(error.code(), "epoch_fenced");
        let error = ownership
            .admit_local_write("other-runner", "desk-attempt", 3)
            .unwrap_err();
        assert_eq!(error.code(), "attempt_mismatch");

        // Old remote writes and credentials are fenced in the local mirror.
        let error = ownership
            .admit_remote_write("srv-runner", "srv-attempt", 2)
            .unwrap_err();
        assert_eq!(error.code(), "epoch_fenced");
        let error = ownership
            .admit_remote_write("srv-runner", "srv-attempt", 1)
            .unwrap_err();
        assert_eq!(error.code(), "epoch_fenced");
        let replay = RemoteCredentialReplay {
            credential_id: "cred-1",
            migration_id: "fwd-mig",
            target_runner_id: "srv-runner",
            issued_epoch: 2,
            consumed: true,
        };
        assert_eq!(
            ownership
                .admit_remote_credential(&replay)
                .unwrap_err()
                .code(),
            "credential_replayed"
        );
        let stale = RemoteCredentialReplay {
            credential_id: "cred-2",
            migration_id: "fwd-mig",
            target_runner_id: "srv-runner",
            issued_epoch: 2,
            consumed: false,
        };
        assert_eq!(
            ownership
                .admit_remote_credential(&stale)
                .unwrap_err()
                .code(),
            "epoch_fenced"
        );

        // Ownership persists atomically and survives a reopen.
        let tmp = TempDir::new("persist");
        let state_dir = tmp.path().join("local-state");
        ownership.save(&state_dir).unwrap();
        let loaded = LocalOwnership::load(&state_dir).unwrap().unwrap();
        assert_eq!(loaded, ownership);
        assert_eq!(
            loaded
                .admit_remote_write("srv-runner", "srv-attempt", 2)
                .unwrap_err()
                .code(),
            "epoch_fenced"
        );
        assert!(
            LocalOwnership::load(&tmp.path().join("empty-state"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn handback_rejects_inconsistent_authoritative_views() {
        // Wrong direction.
        let mut wrong_direction = migration_view();
        wrong_direction["migration"]["direction"] = json!("forward");
        let error =
            LocalOwnership::acquire_from_authoritative_views(&wrong_direction, &task_view())
                .unwrap_err();
        assert_eq!(error.code(), "handback_wrong_direction");

        // Not committed.
        let mut not_committed = migration_view();
        not_committed["migration"]["phase"] = json!("source_released");
        let error = LocalOwnership::acquire_from_authoritative_views(&not_committed, &task_view())
            .unwrap_err();
        assert_eq!(error.code(), "handback_not_committed");

        // Owner not local.
        let mut remote_owner = migration_view();
        remote_owner["migration"]["owner"]["kind"] = json!("remote_runner");
        let error = LocalOwnership::acquire_from_authoritative_views(&remote_owner, &task_view())
            .unwrap_err();
        assert_eq!(error.code(), "handback_owner_not_local");

        // Epoch gap (not exactly old + 1).
        let mut epoch_gap = migration_view();
        epoch_gap["migration"]["owner"]["execution_epoch"] = json!(4);
        epoch_gap["migration"]["owner_epoch"] = json!(4);
        epoch_gap["migration"]["commit"]["new_epoch"] = json!(4);
        epoch_gap["migration"]["commit"]["new_owner"]["execution_epoch"] = json!(4);
        let error =
            LocalOwnership::acquire_from_authoritative_views(&epoch_gap, &task_view()).unwrap_err();
        assert_eq!(error.code(), "handback_epoch_mismatch");

        // Old remote epoch missing from persistent fences.
        let mut unfenced = task_view();
        unfenced["task"]["active_fenced_epochs"] = json!([1]);
        let error = LocalOwnership::acquire_from_authoritative_views(&migration_view(), &unfenced)
            .unwrap_err();
        assert_eq!(error.code(), "handback_remote_epoch_not_fenced");

        // commit.old_owner must match migration source_owner field-for-field.
        for (field, value) in [
            ("kind", json!("local_runner")),
            ("runner_id", json!("other-runner")),
            ("attempt_id", json!("other-attempt")),
            ("execution_epoch", json!(1)),
        ] {
            let mut old_owner_mismatch = migration_view();
            old_owner_mismatch["migration"]["commit"]["old_owner"][field] = value;
            let error =
                LocalOwnership::acquire_from_authoritative_views(&old_owner_mismatch, &task_view())
                    .unwrap_err();
            assert_eq!(error.code(), "handback_epoch_mismatch", "field={field}");
        }

        // Task still reports remote owner.
        let mut task_remote = task_view();
        task_remote["task"]["owner"]["kind"] = json!("remote_runner");
        let error =
            LocalOwnership::acquire_from_authoritative_views(&migration_view(), &task_remote)
                .unwrap_err();
        assert_eq!(error.code(), "handback_owner_not_local");
    }
    #[test]
    fn handback_save_propagates_directory_sync_failure() {
        let ownership =
            LocalOwnership::acquire_from_authoritative_views(&migration_view(), &task_view())
                .unwrap();
        let tmp = TempDir::new("ownership-sync");
        let state_dir = tmp.path().join("state");
        let error = ownership
            .save_with(&state_dir, |_| {
                Err(HandbackError::new("io", "injected directory fsync failure"))
            })
            .unwrap_err();
        assert_eq!(error.code(), "io");
        assert!(error.message.contains("injected directory fsync failure"));
        let dir = state_dir.join(LOCAL_OWNERSHIP_DIR);
        let entries = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![LOCAL_OWNERSHIP_FILE.to_owned()]);
    }
}
