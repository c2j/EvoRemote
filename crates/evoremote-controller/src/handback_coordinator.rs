//! Multi-task reverse-handback coordinator (E7-hardening / M3).
//!
//! Each handback job is gated before any local write:
//! - the reverse bundle must pass full schema/hash/digest verification;
//! - local ownership must be derivable from the authoritative reverse
//!   migration + task views, and its fenced remote epoch/attempt must match
//!   the bundle being restored;
//! - any already persisted ownership for the task must be identical (a stale
//!   or conflicting handback cannot overwrite a newer local owner).
//!
//! Admitted jobs run under per-task and per-workspace `flock` guards (held for
//! the whole restore + persistence), persist baseline and ownership into
//! per-task stores keyed under the state directory, and are admitted by a
//! strict-priority, non-preemptive scheduler bounded by a concurrent-job,
//! inflight-bytes and inflight-entry budget. A job that individually exceeds
//! the budget is rejected with `resource_budget_exceeded`; a queued job that
//! does not fit alongside active jobs waits without blocking later completions.

use crate::handback::{HandbackError, HandbackLock, LocalOwnership, acquire_lock};
use crate::reverse::{
    LocalBaseline, ReverseBundle, ReverseError, ReverseRestoreReport, restore_verified_bundle,
};
use crate::session_portability::PackagePolicy;
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;

pub const MAX_BATCH_JOBS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandbackBudget {
    pub max_concurrent: usize,
    pub max_inflight_bytes: u64,
    pub max_inflight_entries: usize,
}

impl HandbackBudget {
    pub fn new(max_concurrent: usize, max_inflight_bytes: u64, max_inflight_entries: usize) -> Self {
        Self {
            max_concurrent,
            max_inflight_bytes,
            max_inflight_entries,
        }
    }

    fn validate(&self) -> Result<(), HandbackError> {
        if self.max_concurrent == 0
            || self.max_inflight_bytes == 0
            || self.max_inflight_entries == 0
        {
            return Err(HandbackError::new(
                "handback_budget_invalid",
                "handback budget limits must all be at least 1",
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct HandbackJob {
    pub job_id: String,
    pub task_id: String,
    pub migration_id: String,
    pub priority: i64,
    pub workspace: PathBuf,
    pub bundle_bytes: Vec<u8>,
    pub migration_response: Value,
    pub task_response: Value,
    /// Optional hook invoked inside the worker after both exclusive guards are
    /// held and before any restore. Production callers leave it `None`. Tests
    /// use it to hold a dispatched job so priority and budget admission can be
    /// observed rather than inferred from an empty critical section.
    pub on_dispatched: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

#[derive(Clone, Debug)]
pub struct HandbackJobSuccess {
    pub job_id: String,
    pub task_id: String,
    pub migration_id: String,
    pub priority: i64,
    pub dispatch_index: usize,
    pub finish_index: usize,
    pub footprint_bytes: u64,
    pub footprint_entries: usize,
    pub restore: ReverseRestoreReport,
    pub ownership: LocalOwnership,
}

#[derive(Clone, Debug)]
pub struct HandbackJobFailure {
    pub job_id: String,
    pub task_id: String,
    pub migration_id: String,
    pub priority: i64,
    pub dispatch_index: Option<usize>,
    pub finish_index: Option<usize>,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub enum HandbackJobResult {
    Succeeded(HandbackJobSuccess),
    Failed(HandbackJobFailure),
}

impl HandbackJobResult {
    pub fn job_id(&self) -> &str {
        match self {
            Self::Succeeded(success) => &success.job_id,
            Self::Failed(failure) => &failure.job_id,
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Succeeded(_))
    }

    pub fn failure_code(&self) -> Option<&str> {
        match self {
            Self::Succeeded(_) => None,
            Self::Failed(failure) => Some(&failure.code),
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandbackBatchReport {
    pub results: Vec<HandbackJobResult>,
    pub dispatch_order: Vec<String>,
    pub completion_order: Vec<String>,
    pub peak_concurrent: usize,
    pub peak_inflight_bytes: u64,
    pub peak_inflight_entries: usize,
    pub peak_queued: usize,
    pub contention_waits: usize,
    pub over_budget_rejections: usize,
}

impl HandbackBatchReport {
    pub fn result(&self, job_id: &str) -> Option<&HandbackJobResult> {
        self.results.iter().find(|result| result.job_id() == job_id)
    }

    pub fn success(&self, job_id: &str) -> Option<&HandbackJobSuccess> {
        match self.result(job_id) {
            Some(HandbackJobResult::Succeeded(success)) => Some(success),
            _ => None,
        }
    }

    pub fn failure(&self, job_id: &str) -> Option<&HandbackJobFailure> {
        match self.result(job_id) {
            Some(HandbackJobResult::Failed(failure)) => Some(failure),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct JobMeta {
    job_id: String,
    task_id: String,
    migration_id: String,
    priority: i64,
    footprint_bytes: u64,
    footprint_entries: usize,
}

#[derive(Clone)]
struct PreparedJob {
    input_index: usize,
    seq: usize,
    meta: JobMeta,
    workspace: PathBuf,
    bundle: ReverseBundle,
    ownership: LocalOwnership,
    on_dispatched: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

struct RunSuccess {
    restore: ReverseRestoreReport,
    ownership: LocalOwnership,
}

struct WorkerDone {
    input_index: usize,
    dispatch_index: usize,
    meta: JobMeta,
    outcome: Result<RunSuccess, HandbackError>,
}

fn reverse_error(error: ReverseError) -> HandbackError {
    HandbackError::new(error.code(), error.message)
}

fn validate_job_id(label: &str, value: &str) -> Result<(), HandbackError> {
    if value.is_empty() || value.len() > 256 || value.contains('\0') {
        return Err(HandbackError::new(
            "handback_malformed",
            format!("{label} is empty, above 256 bytes, or contains NUL"),
        ));
    }
    Ok(())
}

/// Fail closed on workspaces whose textual form is not normalized. Accepting
/// `.` or `..` components here would let two textual aliases of the same
/// directory (for example `<root>/ws` and `<root>/missing/../ws`, with
/// `missing` absent) reach `workspace_lock_key` with different unresolved
/// prefixes and acquire different workspace locks. Lexical `..` folding is not
/// a safe substitute because `..` after a symlinked ancestor resolves against
/// the link target, not the textual parent.
fn validate_workspace_path(workspace: &Path) -> Result<(), HandbackError> {
    if workspace.as_os_str().is_empty() {
        return Err(HandbackError::new(
            "handback_malformed",
            "handback job workspace is empty",
        ));
    }
    if workspace
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(HandbackError::new(
            "handback_malformed",
            format!(
                "handback job workspace {} contains '.' or '..' components; pass a normalized workspace path",
                workspace.display()
            ),
        ));
    }
    Ok(())
}

fn workspace_lock_key(workspace: &Path) -> String {
    let absolute = if workspace.is_absolute() {
        workspace.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(workspace))
            .unwrap_or_else(|_| workspace.to_path_buf())
    };
    let mut ancestor = absolute.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(ancestor) {
            let mut resolved = canonical;
            for component in suffix.iter().rev() {
                resolved.push(component);
            }
            return format!("workspace:{}", resolved.to_string_lossy());
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                ancestor = parent;
            }
            _ => break,
        }
    }
    format!("workspace:{}", absolute.to_string_lossy())
}

fn task_lock_key(task_id: &str) -> String {
    format!("task:{task_id}")
}

fn prepare_job(
    job: &HandbackJob,
    input_index: usize,
    policy: &PackagePolicy,
    state_dir: &Path,
) -> Result<PreparedJob, HandbackError> {
    validate_job_id("job_id", &job.job_id)?;
    validate_job_id("task_id", &job.task_id)?;
    validate_job_id("migration_id", &job.migration_id)?;
    validate_workspace_path(&job.workspace)?;

    let bundle = ReverseBundle::parse(&job.bundle_bytes, policy).map_err(reverse_error)?;
    let ownership =
        LocalOwnership::acquire_from_authoritative_views(&job.migration_response, &job.task_response)?;
    if ownership.task_id != job.task_id {
        return Err(HandbackError::new(
            "handback_identity_mismatch",
            format!(
                "authoritative ownership task {:?} does not match job task {:?}",
                ownership.task_id, job.task_id
            ),
        ));
    }
    if ownership.migration_id != job.migration_id {
        return Err(HandbackError::new(
            "handback_identity_mismatch",
            format!(
                "authoritative ownership migration {:?} does not match job migration {:?}",
                ownership.migration_id, job.migration_id
            ),
        ));
    }
    if bundle.execution_epoch != ownership.previous_remote_epoch
        || bundle.attempt_id != ownership.previous_remote_attempt_id
    {
        return Err(HandbackError::new(
            "handback_bundle_binding_mismatch",
            format!(
                "bundle epoch/attempt {}/{:?} does not match the fenced remote owner {}/{:?}",
                bundle.execution_epoch,
                bundle.attempt_id,
                ownership.previous_remote_epoch,
                ownership.previous_remote_attempt_id
            ),
        ));
    }
    if let Some(existing) = LocalOwnership::load_for_task(state_dir, &job.task_id)? {
        if existing != ownership {
            return Err(HandbackError::new(
                "handback_ownership_conflict",
                format!(
                    "task {:?} already has local ownership at migration {:?} epoch {}; refusing to overwrite with migration {:?} epoch {}",
                    job.task_id,
                    existing.migration_id,
                    existing.owner_epoch,
                    ownership.migration_id,
                    ownership.owner_epoch
                ),
            ));
        }
    }
    // Surface a corrupt or scope-invalid persisted baseline before scheduling.
    if let Some(baseline) =
        LocalBaseline::load_for_task(state_dir, &job.task_id).map_err(reverse_error)?
    {
        baseline.validate().map_err(reverse_error)?;
    }

    let footprint_entries = bundle.files.len();
    let footprint_bytes = bundle
        .files
        .values()
        .fold(0u64, |total, content| total.saturating_add(content.len() as u64));
    Ok(PreparedJob {
        input_index,
        seq: input_index,
        meta: JobMeta {
            job_id: job.job_id.clone(),
            task_id: job.task_id.clone(),
            migration_id: job.migration_id.clone(),
            priority: job.priority,
            footprint_bytes,
            footprint_entries,
        },
        workspace: job.workspace.clone(),
        bundle,
        ownership,
        on_dispatched: job.on_dispatched.clone(),
    })
}

fn run_job(state_dir: &Path, prepared: PreparedJob) -> Result<RunSuccess, HandbackError> {
    let PreparedJob {
        meta,
        workspace,
        bundle,
        ownership,
        on_dispatched,
        ..
    } = prepared;
    let task_id = meta.task_id;
    let _task_lock: HandbackLock = acquire_lock(state_dir, &task_lock_key(&task_id))?;
    let _workspace_lock: HandbackLock = acquire_lock(state_dir, &workspace_lock_key(&workspace))?;
    if let Some(hook) = on_dispatched.as_ref() {
        hook(&meta.job_id);
    }

    if let Some(existing) = LocalOwnership::load_for_task(state_dir, &task_id)? {
        if existing != ownership {
            return Err(HandbackError::new(
                "handback_ownership_conflict",
                format!(
                    "task {:?} owns epoch {} at migration {:?}; concurrent handback for migration {:?} epoch {} was refused",
                    task_id,
                    existing.owner_epoch,
                    existing.migration_id,
                    ownership.migration_id,
                    ownership.owner_epoch
                ),
            ));
        }
    }
    let baseline = LocalBaseline::load_for_task(state_dir, &task_id)
        .map_err(reverse_error)?
        .unwrap_or_default();
    let outcome = restore_verified_bundle(bundle, &workspace, &baseline).map_err(reverse_error)?;
    outcome
        .baseline
        .save_for_task(state_dir, &task_id)
        .map_err(reverse_error)?;
    ownership.save_for_task(state_dir)?;
    Ok(RunSuccess {
        restore: outcome.report,
        ownership,
    })
}

fn pick_next(pending: &[PreparedJob]) -> Option<usize> {
    pending
        .iter()
        .enumerate()
        .max_by(|(_, left), (_, right)| {
            left.meta
                .priority
                .cmp(&right.meta.priority)
                .then_with(|| right.seq.cmp(&left.seq))
        })
        .map(|(index, _)| index)
}

fn failed_result(meta: JobMeta, error: HandbackError) -> HandbackJobResult {
    HandbackJobResult::Failed(HandbackJobFailure {
        job_id: meta.job_id,
        task_id: meta.task_id,
        migration_id: meta.migration_id,
        priority: meta.priority,
        dispatch_index: None,
        finish_index: None,
        code: error.code().to_owned(),
        message: error.message,
    })
}

pub fn execute_handback_batch(
    state_dir: &Path,
    jobs: Vec<HandbackJob>,
    budget: HandbackBudget,
    policy: &PackagePolicy,
) -> Result<HandbackBatchReport, HandbackError> {
    budget.validate()?;
    if jobs.len() > MAX_BATCH_JOBS {
        return Err(HandbackError::new(
            "handback_malformed",
            format!(
                "handback batch has {} jobs, above the {MAX_BATCH_JOBS} job cap",
                jobs.len()
            ),
        ));
    }
    let mut seen = HashSet::new();
    for job in &jobs {
        validate_job_id("job_id", &job.job_id)?;
        if !seen.insert(job.job_id.clone()) {
            return Err(HandbackError::new(
                "handback_malformed",
                format!("duplicate handback job_id {:?}", job.job_id),
            ));
        }
    }

    let job_count = jobs.len();
    let mut slots: Vec<Option<HandbackJobResult>> = vec![None; job_count];
    let mut pending: Vec<PreparedJob> = Vec::new();
    for (input_index, job) in jobs.iter().enumerate() {
        match prepare_job(job, input_index, policy, state_dir) {
            Ok(prepared) => pending.push(prepared),
            Err(error) => {
                let meta = JobMeta {
                    job_id: job.job_id.clone(),
                    task_id: job.task_id.clone(),
                    migration_id: job.migration_id.clone(),
                    priority: job.priority,
                    footprint_bytes: 0,
                    footprint_entries: 0,
                };
                slots[input_index] = Some(failed_result(meta, error));
            }
        }
    }

    let mut dispatch_order = Vec::new();
    let mut completion_order = Vec::new();
    let mut peak_concurrent = 0usize;
    let mut peak_inflight_bytes = 0u64;
    let mut peak_inflight_entries = 0usize;
    let mut peak_queued = pending.len();
    let mut contention_waits = 0usize;
    let mut over_budget_rejections = 0usize;
    let mut active = 0usize;
    let mut inflight_bytes = 0u64;
    let mut inflight_entries = 0usize;

    let (tx, rx) = mpsc::channel::<WorkerDone>();
    while !pending.is_empty() || active > 0 {
        loop {
            let Some(index) = pick_next(&pending) else {
                break;
            };
            let over_budget = {
                let meta = &pending[index].meta;
                meta.footprint_bytes > budget.max_inflight_bytes
                    || meta.footprint_entries > budget.max_inflight_entries
            };
            if over_budget {
                let prepared = pending.remove(index);
                over_budget_rejections += 1;
                let message = format!(
                    "handback job footprint {} bytes / {} entries exceeds the budget of {} bytes / {} entries",
                    prepared.meta.footprint_bytes,
                    prepared.meta.footprint_entries,
                    budget.max_inflight_bytes,
                    budget.max_inflight_entries
                );
                slots[prepared.input_index] = Some(failed_result(
                    prepared.meta,
                    HandbackError::new("resource_budget_exceeded", message),
                ));
                continue;
            }
            let fits = active < budget.max_concurrent
                && inflight_bytes.saturating_add(pending[index].meta.footprint_bytes)
                    <= budget.max_inflight_bytes
                && inflight_entries.saturating_add(pending[index].meta.footprint_entries)
                    <= budget.max_inflight_entries;
            if !fits {
                contention_waits += 1;
                break;
            }
            let prepared = pending.remove(index);
            peak_queued = peak_queued.max(pending.len() + 1);
            let dispatch_index = dispatch_order.len();
            dispatch_order.push(prepared.meta.job_id.clone());
            active += 1;
            inflight_bytes = inflight_bytes.saturating_add(prepared.meta.footprint_bytes);
            inflight_entries =
                inflight_entries.saturating_add(prepared.meta.footprint_entries);
            peak_concurrent = peak_concurrent.max(active);
            peak_inflight_bytes = peak_inflight_bytes.max(inflight_bytes);
            peak_inflight_entries = peak_inflight_entries.max(inflight_entries);

            let meta_for_worker = prepared.meta.clone();
            let meta_for_failure = prepared.meta.clone();
            let footprint_bytes = prepared.meta.footprint_bytes;
            let footprint_entries = prepared.meta.footprint_entries;
            let input_index = prepared.input_index;
            let state_dir_owned = state_dir.to_path_buf();
            let tx_worker = tx.clone();
            let spawn = thread::Builder::new()
                .name(format!("handback-{}", prepared.meta.job_id))
                .spawn(move || {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_job(&state_dir_owned, prepared)
                    }))
                    .unwrap_or_else(|_| {
                        Err(HandbackError::new(
                            "handback_worker_panicked",
                            "handback worker panicked before completing the job",
                        ))
                    });
                    let _ = tx_worker.send(WorkerDone {
                        input_index,
                        dispatch_index,
                        meta: meta_for_worker,
                        outcome,
                    });
                });
            if let Err(error) = spawn {
                active -= 1;
                inflight_bytes = inflight_bytes.saturating_sub(footprint_bytes);
                inflight_entries = inflight_entries.saturating_sub(footprint_entries);
                dispatch_order.pop();
                slots[input_index] = Some(failed_result(
                    meta_for_failure,
                    HandbackError::new(
                        "handback_worker_unavailable",
                        format!("spawn handback worker failed: {error}"),
                    ),
                ));
                continue;
            }
        }
        if active == 0 {
            break;
        }
        let done = rx.recv().map_err(|_| {
            HandbackError::new(
                "handback_worker_lost",
                "all handback worker channels closed with jobs still active",
            )
        })?;
        active -= 1;
        inflight_bytes = inflight_bytes.saturating_sub(done.meta.footprint_bytes);
        inflight_entries = inflight_entries.saturating_sub(done.meta.footprint_entries);
        completion_order.push(done.meta.job_id.clone());
        let finish_index = completion_order.len() - 1;
        let result = match done.outcome {
            Ok(success) => HandbackJobResult::Succeeded(HandbackJobSuccess {
                job_id: done.meta.job_id,
                task_id: done.meta.task_id,
                migration_id: done.meta.migration_id,
                priority: done.meta.priority,
                dispatch_index: done.dispatch_index,
                finish_index,
                footprint_bytes: done.meta.footprint_bytes,
                footprint_entries: done.meta.footprint_entries,
                restore: success.restore,
                ownership: success.ownership,
            }),
            Err(error) => HandbackJobResult::Failed(HandbackJobFailure {
                job_id: done.meta.job_id,
                task_id: done.meta.task_id,
                migration_id: done.meta.migration_id,
                priority: done.meta.priority,
                dispatch_index: Some(done.dispatch_index),
                finish_index: Some(finish_index),
                code: error.code().to_owned(),
                message: error.message,
            }),
        };
        slots[done.input_index] = Some(result);
    }

    let results = slots
        .into_iter()
        .map(|slot| slot.expect("every handback job has a result"))
        .collect();
    Ok(HandbackBatchReport {
        results,
        dispatch_order,
        completion_order,
        peak_concurrent,
        peak_inflight_bytes,
        peak_inflight_entries,
        peak_queued,
        contention_waits,
        over_budget_rejections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reverse::{canonical_artifacts_digest, RestoreStatus};
    use crate::session_portability::sha256_hex;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "evoremote-coordinator-{label}-{}-{id}",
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

    fn views(task_id: &str, migration_id: &str) -> (Value, Value) {
        let remote_attempt = format!("srv-attempt-{task_id}");
        let desk_attempt = format!("desk-attempt-{task_id}");
        let execution_id = format!("exec-{task_id}");
        let migration = json!({
            "migration": {
                "tenant_id": "tenant-a",
                "task_id": task_id,
                "execution_id": execution_id.clone(),
                "migration_id": migration_id,
                "direction": "reverse",
                "phase": "committed",
                "owner": {
                    "kind": "local_runner",
                    "runner_id": "desk-runner",
                    "attempt_id": desk_attempt.clone(),
                    "execution_epoch": 3
                },
                "owner_epoch": 3,
                "source_owner": {
                    "kind": "remote_runner",
                    "runner_id": "srv-runner",
                    "attempt_id": remote_attempt.clone(),
                    "execution_epoch": 2
                },
                "target_kind": "local_runner",
                "target_runner_id": "desk-runner",
                "target_attempt_id": desk_attempt.clone(),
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
                        "attempt_id": remote_attempt,
                        "execution_epoch": 2
                    },
                    "new_owner": {
                        "kind": "local_runner",
                        "runner_id": "desk-runner",
                        "attempt_id": desk_attempt,
                        "execution_epoch": 3
                    },
                    "committed_at_unix_ms": 200,
                    "credential_id": "cred-1",
                    "start_intent_id": "intent-1",
                    "manifest_digest": "sha256:cc"
                }
            }
        });
        let task = json!({
            "task": {
                "tenant_id": "tenant-a",
                "task_id": task_id,
                "execution_id": execution_id,
                "latest_migration_id": migration_id,
                "phase": "committed",
                "state_version": 9,
                "owner": {
                    "kind": "local_runner",
                    "runner_id": "desk-runner",
                    "attempt_id": desk_attempt,
                    "execution_epoch": 3
                },
                "execution_epoch": 3,
                "current_attempt": desk_attempt,
                "active_fenced_epochs": [1, 2],
                "stream_epoch": "stream-1"
            }
        });
        (migration, task)
    }

    fn files(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(path, content)| ((*path).to_owned(), (*content).to_owned()))
            .collect()
    }

    fn bundle_json(
        attempt_id: &str,
        migration_id: &str,
        epoch: u64,
        workspace: &str,
        files: &[(String, String)],
    ) -> Value {
        let mut artifacts = BTreeMap::new();
        let mut file_map = serde_json::Map::new();
        for (path, content) in files {
            artifacts.insert(
                path.clone(),
                format!("sha256:{}", sha256_hex(content.as_bytes())),
            );
            file_map.insert(path.clone(), Value::String(content.clone()));
        }
        json!({
            "schema_version": 1,
            "attempt_id": attempt_id,
            "migration_id": migration_id,
            "execution_epoch": epoch,
            "session_id": "ses-1",
            "session_package_path": "/remote/state/session.json",
            "workspace": workspace,
            "workspace_digest": canonical_artifacts_digest(&artifacts),
            "artifacts": artifacts,
            "files": Value::Object(file_map),
            "quiescent": true,
            "zero_increment_claim": false
        })
    }

    fn make_job_at(
        job_id: &str,
        task_id: &str,
        migration_id: &str,
        priority: i64,
        workspace: PathBuf,
        file_contents: &[(String, String)],
    ) -> HandbackJob {
        let (migration_response, task_response) = views(task_id, migration_id);
        let remote_attempt = format!("srv-attempt-{task_id}");
        let bundle = bundle_json(
            &remote_attempt,
            &format!("fwd-{task_id}"),
            2,
            &format!("/remote/workspace/{task_id}"),
            file_contents,
        );
        HandbackJob {
            job_id: job_id.to_owned(),
            task_id: task_id.to_owned(),
            migration_id: migration_id.to_owned(),
            priority,
            workspace,
            bundle_bytes: serde_json::to_vec(&bundle).unwrap(),
            migration_response,
            task_response,
            on_dispatched: None,
        }
    }

    fn make_job(
        tmp: &TempDir,
        job_id: &str,
        task_id: &str,
        migration_id: &str,
        priority: i64,
        file_contents: &[(String, String)],
    ) -> HandbackJob {
        make_job_at(
            job_id,
            task_id,
            migration_id,
            priority,
            tmp.path().join("workspaces").join(job_id),
            file_contents,
        )
    }

    fn job_bundle(job: &HandbackJob) -> Value {
        serde_json::from_slice(&job.bundle_bytes).unwrap()
    }

    fn set_job_bundle(job: &mut HandbackJob, value: Value) {
        job.bundle_bytes = serde_json::to_vec(&value).unwrap();
    }

    fn generous_budget() -> HandbackBudget {
        HandbackBudget::new(4, 64 * 1024 * 1024, 4096)
    }

    fn assert_no_tmp(dir: &Path) {
        if !dir.exists() {
            return;
        }
        let names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|name| !name.ends_with(".tmp")),
            "unexpected temp files in {}: {names:?}",
            dir.display()
        );
    }

    #[test]
    fn coordinator_dispatches_strict_priority_and_isolates_per_task_state() {
        let tmp = TempDir::new("priority-isolation");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let jobs = vec![
            make_job(
                &tmp,
                "job-low",
                "task-low",
                "rv-low",
                1,
                &files(&[("result.txt", "low-content")]),
            ),
            make_job(
                &tmp,
                "job-mid",
                "task-mid",
                "rv-mid",
                5,
                &files(&[("result.txt", "mid-content")]),
            ),
            make_job(
                &tmp,
                "job-high",
                "task-high",
                "rv-high",
                10,
                &files(&[("result.txt", "high-content")]),
            ),
        ];
        let report = execute_handback_batch(
            &state_dir,
            jobs,
            HandbackBudget::new(1, 1_000_000, 1000),
            &policy,
        )
        .unwrap();
        assert_eq!(
            report.results.iter().map(|r| r.job_id()).collect::<Vec<_>>(),
            vec!["job-low", "job-mid", "job-high"],
            "results stay in input order"
        );
        assert_eq!(
            report.dispatch_order,
            vec!["job-high", "job-mid", "job-low"],
            "highest priority dispatches first"
        );
        assert_eq!(
            report.completion_order,
            vec!["job-high", "job-mid", "job-low"]
        );
        assert_eq!(report.peak_concurrent, 1);
        assert_eq!(report.peak_queued, 3);
        assert_eq!(report.contention_waits, 2);
        assert_eq!(report.over_budget_rejections, 0);

        let mut ownership_paths = Vec::new();
        let mut baseline_paths = Vec::new();
        for (job_id, task_id, migration_id, expected) in [
            ("job-low", "task-low", "rv-low", "low-content"),
            ("job-mid", "task-mid", "rv-mid", "mid-content"),
            ("job-high", "task-high", "rv-high", "high-content"),
        ] {
            let success = report.success(job_id).expect("job succeeded");
            assert_eq!(success.task_id, task_id);
            assert_eq!(success.migration_id, migration_id);
            assert_eq!(success.restore.status, RestoreStatus::Clean);
            assert_eq!(success.restore.verified_files, 1);
            assert_eq!(success.restore.applied.len(), 1);
            assert_eq!(success.ownership.task_id, task_id);
            assert_eq!(success.ownership.migration_id, migration_id);
            let workspace = tmp.path().join("workspaces").join(job_id);
            assert_eq!(
                std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
                expected
            );
            let loaded_ownership = LocalOwnership::load_for_task(&state_dir, task_id)
                .unwrap()
                .expect("per-task ownership persisted");
            assert_eq!(loaded_ownership, success.ownership);
            loaded_ownership
                .admit_local_write("desk-runner", &format!("desk-attempt-{task_id}"), 3)
                .unwrap();
            assert_eq!(
                loaded_ownership
                    .admit_remote_write("srv-runner", &format!("srv-attempt-{task_id}"), 2)
                    .unwrap_err()
                    .code(),
                "epoch_fenced"
            );
            let loaded_baseline = LocalBaseline::load_for_task(&state_dir, task_id)
                .unwrap()
                .expect("per-task baseline persisted");
            assert_eq!(
                loaded_baseline.scope.as_ref().unwrap().migration_id,
                format!("fwd-{task_id}")
            );
            assert_eq!(
                std::fs::read(&workspace.join("result.txt")).unwrap(),
                expected.as_bytes()
            );
            ownership_paths.push(
                LocalOwnership::ownership_path_for_task(&state_dir, task_id).unwrap(),
            );
            baseline_paths.push(
                LocalBaseline::baseline_path_for_task(&state_dir, task_id).unwrap(),
            );
        }
        ownership_paths.sort();
        ownership_paths.dedup();
        baseline_paths.sort();
        baseline_paths.dedup();
        assert_eq!(ownership_paths.len(), 3);
        assert_eq!(baseline_paths.len(), 3);
        assert_eq!(
            LocalOwnership::list_task_ownerships(&state_dir)
                .unwrap()
                .len(),
            3
        );
        assert_no_tmp(&LocalOwnership::ownership_tasks_dir(&state_dir));
        assert_no_tmp(&state_dir.join("reverse-handback").join("baselines"));
    }

    #[test]
    fn coordinator_enforces_budget_and_serializes_resource_contention() {
        let tmp = TempDir::new("budget");
        let policy = PackagePolicy::default();

        // Footprint above either cap is rejected before dispatch with no write.
        let over_state = tmp.path().join("state-over");
        let mut jobs = vec![
            make_job(
                &tmp,
                "job-bytes-over",
                "task-bytes-over",
                "rv-bytes-over",
                5,
                &files(&[("big.bin", "x".repeat(100).as_str())]),
            ),
            make_job(
                &tmp,
                "job-entries-over",
                "task-entries-over",
                "rv-entries-over",
                4,
                &files(&[("a.txt", "a"), ("b.txt", "b")]),
            ),
            make_job(
                &tmp,
                "job-ok",
                "task-ok",
                "rv-ok",
                1,
                &files(&[("ok.txt", "ok")]),
            ),
        ];
        let ok_workspace = jobs[2].workspace.clone();
        let report =
            execute_handback_batch(&over_state, std::mem::take(&mut jobs), HandbackBudget::new(2, 50, 1), &policy)
                .unwrap();
        assert_eq!(report.over_budget_rejections, 2);
        assert_eq!(report.dispatch_order, vec!["job-ok"]);
        let bytes_over = report.failure("job-bytes-over").unwrap();
        assert_eq!(bytes_over.code, "resource_budget_exceeded");
        assert!(bytes_over.dispatch_index.is_none());
        let entries_over = report.failure("job-entries-over").unwrap();
        assert_eq!(entries_over.code, "resource_budget_exceeded");
        assert!(entries_over.dispatch_index.is_none());
        assert!(report.success("job-ok").is_some());
        assert_eq!(
            std::fs::read_to_string(ok_workspace.join("ok.txt")).unwrap(),
            "ok"
        );

        // Shared budget caps concurrency; dispatch order stays strict priority.
        let contention_state = tmp.path().join("state-contention");
        let content = "c".repeat(40);
        let contention_jobs = vec![
            make_job(
                &tmp,
                "job-p1",
                "task-p1",
                "rv-p1",
                1,
                &files(&[("data.txt", content.as_str())]),
            ),
            make_job(
                &tmp,
                "job-p4",
                "task-p4",
                "rv-p4",
                4,
                &files(&[("data.txt", content.as_str())]),
            ),
            make_job(
                &tmp,
                "job-p3",
                "task-p3",
                "rv-p3",
                3,
                &files(&[("data.txt", content.as_str())]),
            ),
            make_job(
                &tmp,
                "job-p2",
                "task-p2",
                "rv-p2",
                2,
                &files(&[("data.txt", content.as_str())]),
            ),
        ];
        let report = execute_handback_batch(
            &contention_state,
            contention_jobs,
            HandbackBudget::new(2, 100, 100),
            &policy,
        )
        .unwrap();
        assert_eq!(report.over_budget_rejections, 0);
        assert_eq!(
            report.dispatch_order,
            vec!["job-p4", "job-p3", "job-p2", "job-p1"]
        );
        assert_eq!(report.peak_concurrent, 2);
        assert_eq!(report.peak_inflight_bytes, 80);
        assert!(report.peak_inflight_bytes <= 100);
        assert!(report.peak_inflight_entries <= 100);
        assert!(report.contention_waits >= 2);
        assert_eq!(report.peak_queued, 4);
        assert!(report.results.iter().all(|result| result.is_success()));
        for job_id in ["job-p1", "job-p2", "job-p3", "job-p4"] {
            assert!(report.success(job_id).is_some());
        }

        // Strict priority: a small low-priority job does not jump ahead of a
        // higher-priority job waiting for budget, even though it would fit.
        let hol_state = tmp.path().join("state-hol");
        let hol_jobs = vec![
            make_job(
                &tmp,
                "job-high-50",
                "task-high-50",
                "rv-high-50",
                10,
                &files(&[("data.txt", "a".repeat(50).as_str())]),
            ),
            make_job(
                &tmp,
                "job-low-10",
                "task-low-10",
                "rv-low-10",
                1,
                &files(&[("data.txt", "b".repeat(10).as_str())]),
            ),
            make_job(
                &tmp,
                "job-mid-70",
                "task-mid-70",
                "rv-mid-70",
                5,
                &files(&[("data.txt", "c".repeat(70).as_str())]),
            ),
        ];
        let report = execute_handback_batch(
            &hol_state,
            hol_jobs,
            HandbackBudget::new(2, 100, 100),
            &policy,
        )
        .unwrap();
        assert_eq!(
            report.dispatch_order,
            vec!["job-high-50", "job-mid-70", "job-low-10"]
        );
        assert!(report.contention_waits >= 1);
        assert!(report.results.iter().all(|result| result.is_success()));
    }

    #[test]
    fn coordinator_fails_closed_before_any_write_on_bad_views_bundle_and_stale_ownership() {
        let tmp = TempDir::new("fail-closed");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "remote-content")]);

        let mut uncommitted = make_job(
            &tmp,
            "job-uncommitted",
            "task-uncommitted",
            "rv-uncommitted",
            1,
            &base_files,
        );
        uncommitted.migration_response["migration"]["phase"] = json!("source_released");

        let mut epoch_mismatch = make_job(
            &tmp,
            "job-epoch-mismatch",
            "task-epoch-mismatch",
            "rv-epoch-mismatch",
            1,
            &base_files,
        );
        let mut bundle = job_bundle(&epoch_mismatch);
        bundle["execution_epoch"] = json!(1);
        set_job_bundle(&mut epoch_mismatch, bundle);

        let mut attempt_mismatch = make_job(
            &tmp,
            "job-attempt-mismatch",
            "task-attempt-mismatch",
            "rv-attempt-mismatch",
            1,
            &base_files,
        );
        let mut bundle = job_bundle(&attempt_mismatch);
        bundle["attempt_id"] = json!("srv-attempt-other");
        set_job_bundle(&mut attempt_mismatch, bundle);

        let mut tampered = make_job(
            &tmp,
            "job-tampered",
            "task-tampered",
            "rv-tampered",
            1,
            &base_files,
        );
        let mut bundle = job_bundle(&tampered);
        bundle["files"]["result.txt"] = json!("tampered");
        set_job_bundle(&mut tampered, bundle);

        let mut identity_mismatch = make_job(
            &tmp,
            "job-identity-mismatch",
            "task-identity-mismatch",
            "rv-identity-mismatch",
            1,
            &base_files,
        );
        identity_mismatch.task_id = "task-other".to_owned();

        let mut migration_mismatch = make_job(
            &tmp,
            "job-migration-mismatch",
            "task-migration-mismatch",
            "rv-migration-mismatch",
            1,
            &base_files,
        );
        migration_mismatch.migration_id = "rv-other".to_owned();

        let mut wrong_direction = make_job(
            &tmp,
            "job-wrong-direction",
            "task-wrong-direction",
            "rv-wrong-direction",
            1,
            &base_files,
        );
        wrong_direction.migration_response["migration"]["direction"] = json!("forward");

        let mut unknown_field = make_job(
            &tmp,
            "job-unknown-field",
            "task-unknown-field",
            "rv-unknown-field",
            1,
            &base_files,
        );
        let mut bundle = job_bundle(&unknown_field);
        bundle["future_field"] = json!(true);
        set_job_bundle(&mut unknown_field, bundle);

        let mut workspaces = Vec::new();
        let jobs = vec![
            uncommitted,
            epoch_mismatch,
            attempt_mismatch,
            tampered,
            identity_mismatch,
            migration_mismatch,
            wrong_direction,
            unknown_field,
        ];
        for job in &jobs {
            workspaces.push((job.job_id.clone(), job.workspace.clone()));
        }
        let report =
            execute_handback_batch(&state_dir, jobs, generous_budget(), &policy).unwrap();
        assert!(report.dispatch_order.is_empty());
        assert!(report.completion_order.is_empty());
        assert_eq!(report.peak_concurrent, 0);
        for (job_id, code) in [
            ("job-uncommitted", "handback_not_committed"),
            ("job-epoch-mismatch", "handback_bundle_binding_mismatch"),
            ("job-attempt-mismatch", "handback_bundle_binding_mismatch"),
            ("job-tampered", "bundle_artifact_hash_mismatch"),
            ("job-identity-mismatch", "handback_identity_mismatch"),
            ("job-migration-mismatch", "handback_identity_mismatch"),
            ("job-wrong-direction", "handback_wrong_direction"),
            ("job-unknown-field", "bundle_invalid"),
        ] {
            let failure = report.failure(job_id).unwrap_or_else(|| panic!("missing {job_id}"));
            assert_eq!(failure.code, code, "job_id={job_id}");
            assert!(failure.dispatch_index.is_none());
            assert!(failure.finish_index.is_none());
        }
        for (_, workspace) in &workspaces {
            assert!(!workspace.exists(), "no write for rejected job");
        }
        assert_eq!(
            LocalOwnership::list_task_ownerships(&state_dir)
                .unwrap()
                .len(),
            0
        );

        // Duplicate job ids, invalid budgets and oversized batches are
        // rejected as whole-batch configuration errors.
        let duplicate = vec![
            make_job(&tmp, "dup", "task-dup-a", "rv-dup-a", 1, &base_files),
            make_job(&tmp, "dup", "task-dup-b", "rv-dup-b", 1, &base_files),
        ];
        assert_eq!(
            execute_handback_batch(&state_dir, duplicate, generous_budget(), &policy)
                .unwrap_err()
                .code(),
            "handback_malformed"
        );
        let zero_budget = HandbackBudget::new(0, 100, 100);
        assert_eq!(
            execute_handback_batch(&state_dir, Vec::new(), zero_budget, &policy)
                .unwrap_err()
                .code(),
            "handback_budget_invalid"
        );
        let mut oversized = Vec::with_capacity(MAX_BATCH_JOBS + 1);
        for index in 0..=MAX_BATCH_JOBS {
            oversized.push(HandbackJob {
                job_id: format!("job-{index}"),
                task_id: String::new(),
                migration_id: String::new(),
                priority: 0,
                workspace: PathBuf::new(),
                bundle_bytes: Vec::new(),
                migration_response: Value::Null,
                task_response: Value::Null,
                on_dispatched: None,
            });
        }
        assert_eq!(
            execute_handback_batch(&state_dir, oversized, generous_budget(), &policy)
                .unwrap_err()
                .code(),
            "handback_malformed"
        );

        // A stale handback for a task that already owns a newer migration
        // cannot overwrite the persisted ownership.
        let first = make_job(
            &tmp,
            "job-first",
            "task-stale",
            "rv-first",
            1,
            &base_files,
        );
        let report = execute_handback_batch(
            &state_dir,
            vec![first],
            generous_budget(),
            &policy,
        )
        .unwrap();
        let first_ownership = report.success("job-first").unwrap().ownership.clone();
        assert_eq!(first_ownership.migration_id, "rv-first");

        let stale = make_job(
            &tmp,
            "job-stale",
            "task-stale",
            "rv-second",
            1,
            &base_files,
        );
        let stale_workspace = stale.workspace.clone();
        let report =
            execute_handback_batch(&state_dir, vec![stale], generous_budget(), &policy).unwrap();
        let failure = report.failure("job-stale").unwrap();
        assert_eq!(failure.code, "handback_ownership_conflict");
        assert!(failure.dispatch_index.is_none());
        assert!(!stale_workspace.exists());
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-stale")
                .unwrap()
                .unwrap(),
            first_ownership
        );
    }

    #[test]
    fn coordinator_external_flock_guards_fail_closed_and_recover() {
        let tmp = TempDir::new("locks");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "guarded-content")]);

        let job = make_job(
            &tmp,
            "job-task-locked",
            "task-locked",
            "rv-locked",
            1,
            &base_files,
        );
        let workspace = job.workspace.clone();
        let task_guard = acquire_lock(&state_dir, "task:task-locked").unwrap();
        let report =
            execute_handback_batch(&state_dir, vec![job.clone()], generous_budget(), &policy)
                .unwrap();
        let failure = report.failure("job-task-locked").unwrap();
        assert_eq!(failure.code, "handback_busy");
        assert_eq!(failure.dispatch_index, Some(0));
        assert_eq!(failure.finish_index, Some(0));
        assert!(!workspace.exists());
        assert!(LocalOwnership::load_for_task(&state_dir, "task-locked")
            .unwrap()
            .is_none());
        drop(task_guard);

        let report =
            execute_handback_batch(&state_dir, vec![job], generous_budget(), &policy).unwrap();
        assert!(report.success("job-task-locked").is_some());
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "guarded-content"
        );

        // A different task targeting the same workspace is refused while the
        // workspace guard is held, then succeeds after release.
        let workspace_job = make_job_at(
            "job-workspace-locked",
            "task-workspace-locked",
            "rv-workspace-locked",
            1,
            workspace.clone(),
            &base_files,
        );
        let workspace_guard = acquire_lock(&state_dir, &workspace_lock_key(&workspace)).unwrap();
        let report = execute_handback_batch(
            &state_dir,
            vec![workspace_job.clone()],
            generous_budget(),
            &policy,
        )
        .unwrap();
        let failure = report.failure("job-workspace-locked").unwrap();
        assert_eq!(failure.code, "handback_busy");
        assert_eq!(failure.dispatch_index, Some(0));
        assert!(LocalOwnership::load_for_task(&state_dir, "task-workspace-locked")
            .unwrap()
            .is_none());
        assert_eq!(
            std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
            "guarded-content"
        );
        drop(workspace_guard);

        let report = execute_handback_batch(
            &state_dir,
            vec![workspace_job],
            generous_budget(),
            &policy,
        )
        .unwrap();
        assert!(report.success("job-workspace-locked").is_some());
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-workspace-locked")
                .unwrap()
                .unwrap()
                .owner_epoch,
            3
        );

        let lock_dir = state_dir
            .join("reverse-handback")
            .join("locks");
        let lock_files: Vec<String> = std::fs::read_dir(&lock_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(lock_files.len() >= 3, "lock files must be retained: {lock_files:?}");
        let _reacquired = acquire_lock(&state_dir, "task:task-locked").unwrap();
    }

    #[test]
    fn coordinator_held_locks_block_conflicting_jobs_until_dispatch_completes() {
        let tmp = TempDir::new("lock-lifetime");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "lock-lifetime-content")]);
        let workspace_a = tmp.path().join("workspaces").join("job-a");
        let workspace_b = tmp.path().join("workspaces").join("job-b");

        // Job A blocks inside the dispatch hook after acquiring both guards.
        let (started_tx, started_rx) = std::sync::mpsc::channel::<String>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let mut job_a = make_job_at(
            "job-a",
            "task-a",
            "rv-a",
            1,
            workspace_a.clone(),
            &base_files,
        );
        job_a.on_dispatched = Some(Arc::new(move |job_id: &str| {
            let _ = started_tx.send(job_id.to_owned());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5));
        }));
        let state_for_a = state_dir.clone();
        let policy_for_a = policy.clone();
        let worker_a = thread::spawn(move || {
            execute_handback_batch(
                &state_for_a,
                vec![job_a],
                generous_budget(),
                &policy_for_a,
            )
        });
        let dispatched = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("job A must reach the dispatch hook");
        assert_eq!(dispatched, "job-a");

        // Same task, different workspace: the task guard held by A refuses it.
        let same_task = make_job_at(
            "job-same-task",
            "task-a",
            "rv-a",
            1,
            workspace_b.clone(),
            &base_files,
        );
        let report =
            execute_handback_batch(&state_dir, vec![same_task], generous_budget(), &policy).unwrap();
        let failure = report
            .failure("job-same-task")
            .expect("same-task job must fail while A holds the task guard");
        assert_eq!(failure.code, "handback_busy");
        assert_eq!(failure.dispatch_index, Some(0));
        assert_eq!(failure.finish_index, Some(0));
        assert!(!workspace_b.exists(), "blocked job must not write");
        assert!(
            LocalOwnership::load_for_task(&state_dir, "task-a")
                .unwrap()
                .is_none(),
            "blocked job must not persist ownership"
        );

        // Different task, same workspace: the workspace guard held by A refuses it.
        let same_workspace = make_job_at(
            "job-same-workspace",
            "task-b",
            "rv-b",
            1,
            workspace_a.clone(),
            &base_files,
        );
        let report = execute_handback_batch(
            &state_dir,
            vec![same_workspace.clone()],
            generous_budget(),
            &policy,
        )
        .unwrap();
        let failure = report
            .failure("job-same-workspace")
            .expect("same-workspace job must fail while A holds the workspace guard");
        assert_eq!(failure.code, "handback_busy");
        assert_eq!(failure.dispatch_index, Some(0));
        assert_eq!(failure.finish_index, Some(0));
        assert!(!workspace_a.exists(), "blocked job must not write");
        assert!(
            LocalOwnership::load_for_task(&state_dir, "task-b")
                .unwrap()
                .is_none(),
            "blocked job must not persist ownership"
        );

        // Release A: it restores cleanly under the guards it acquired.
        release_tx.send(()).unwrap();
        let report = worker_a.join().unwrap().unwrap();
        let success = report.success("job-a").expect("job A succeeds after release");
        assert_eq!(success.restore.status, RestoreStatus::Clean);
        assert_eq!(
            std::fs::read_to_string(workspace_a.join("result.txt")).unwrap(),
            "lock-lifetime-content"
        );
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-a")
                .unwrap()
                .unwrap(),
            success.ownership
        );

        // Once A drops both guards, an idempotent retry of the same job succeeds.
        let retry = make_job_at(
            "job-a-retry",
            "task-a",
            "rv-a",
            1,
            workspace_a.clone(),
            &base_files,
        );
        let report =
            execute_handback_batch(&state_dir, vec![retry], generous_budget(), &policy).unwrap();
        assert!(report.success("job-a-retry").is_some());

        // And the previously blocked same-workspace job is admitted.
        let report = execute_handback_batch(
            &state_dir,
            vec![same_workspace],
            generous_budget(),
            &policy,
        )
        .unwrap();
        let success = report
            .success("job-same-workspace")
            .expect("same-workspace job succeeds after A releases the guard");
        assert_eq!(success.ownership.task_id, "task-b");
        assert_eq!(
            std::fs::read_to_string(workspace_a.join("result.txt")).unwrap(),
            "lock-lifetime-content"
        );
    }

    #[test]
    fn coordinator_rejects_non_canonical_workspace_components_before_dispatch() {
        let tmp = TempDir::new("ws-normalized");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "normalized-content")]);
        let root = tmp.path().join("workspaces");
        let parent_alias = root.join("missing").join("..").join("ws");
        // `Path::components` drops interior `.` segments, so only a leading
        // `.` survives as `Component::CurDir` for the validator to reject.
        let cur_alias = PathBuf::from(".").join("ws");

        for (index, (job_id, task_id, alias)) in [
            ("job-parent-alias", "task-parent-alias", parent_alias.clone()),
            ("job-cur-alias", "task-cur-alias", cur_alias),
        ]
        .into_iter()
        .enumerate()
        {
            let job = make_job_at(job_id, task_id, &format!("rv-{index}"), 1, alias, &base_files);
            let report =
                execute_handback_batch(&state_dir, vec![job], generous_budget(), &policy).unwrap();
            let failure = report
                .failure(job_id)
                .unwrap_or_else(|| panic!("non-canonical workspace job {job_id} must fail"));
            assert_eq!(failure.code, "handback_malformed");
            assert!(failure.message.contains("normalized workspace path"));
            assert!(failure.dispatch_index.is_none());
            assert!(failure.finish_index.is_none());
            assert!(report.dispatch_order.is_empty());
            assert!(report.completion_order.is_empty());
            assert_eq!(report.peak_concurrent, 0);
            assert!(
                LocalOwnership::load_for_task(&state_dir, task_id)
                    .unwrap()
                    .is_none(),
                "rejected job must not persist ownership"
            );
        }
        assert!(!root.join("missing").exists(), "alias prefix must not be created");
        assert!(!root.join("ws").exists(), "no workspace may be created");
        assert!(
            !state_dir
                .join("reverse-handback")
                .join("locks")
                .exists()
                || std::fs::read_dir(state_dir.join("reverse-handback").join("locks"))
                    .unwrap()
                    .next()
                    .is_none(),
            "rejected jobs must not acquire or create locks"
        );
    }

    #[test]
    fn coordinator_held_workspace_lock_refuses_parent_dir_alias_of_same_workspace() {
        let tmp = TempDir::new("lock-alias");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "alias-lock-content")]);
        let root = tmp.path().join("workspaces");
        let workspace_a = root.join("ws");
        let alias = root.join("missing").join("..").join("ws");

        let (started_tx, started_rx) = std::sync::mpsc::channel::<String>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let mut job_a = make_job_at(
            "job-a",
            "task-a",
            "rv-a",
            1,
            workspace_a.clone(),
            &base_files,
        );
        job_a.on_dispatched = Some(Arc::new(move |job_id: &str| {
            let _ = started_tx.send(job_id.to_owned());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5));
        }));
        let state_for_a = state_dir.clone();
        let policy_for_a = policy.clone();
        let worker_a = thread::spawn(move || {
            execute_handback_batch(
                &state_for_a,
                vec![job_a],
                generous_budget(),
                &policy_for_a,
            )
        });
        let dispatched = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("job A must reach the dispatch hook while holding the workspace lock");
        assert_eq!(dispatched, "job-a");

        // Different task, textual `..` alias of A's workspace: must be refused
        // instead of resolving to a second lock key for the same directory.
        let alias_job = make_job_at(
            "job-alias",
            "task-b",
            "rv-b",
            1,
            alias,
            &base_files,
        );
        let report = execute_handback_batch(
            &state_dir,
            vec![alias_job],
            generous_budget(),
            &policy,
        )
        .unwrap();
        let failure = report
            .failure("job-alias")
            .expect("alias workspace job must fail while A holds the workspace guard");
        assert_eq!(failure.code, "handback_malformed");
        assert!(failure.dispatch_index.is_none());
        assert!(failure.finish_index.is_none());
        assert!(report.dispatch_order.is_empty());
        assert!(!root.join("missing").exists(), "alias prefix must not be created");
        assert!(!workspace_a.exists(), "blocked alias job must not write");
        assert!(
            LocalOwnership::load_for_task(&state_dir, "task-b")
                .unwrap()
                .is_none(),
            "blocked alias job must not persist ownership"
        );

        // Release A: it restores cleanly into the shared directory.
        release_tx.send(()).unwrap();
        let report = worker_a.join().unwrap().unwrap();
        let success = report.success("job-a").expect("job A succeeds after release");
        assert_eq!(success.restore.status, RestoreStatus::Clean);
        assert_eq!(
            std::fs::read_to_string(workspace_a.join("result.txt")).unwrap(),
            "alias-lock-content"
        );
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-a")
                .unwrap()
                .unwrap(),
            success.ownership
        );
    }

    #[cfg(unix)]
    #[test]
    fn coordinator_local_persistence_failure_keeps_ownership_unclaimed_and_recovers() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new("persist-failure");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let base_files = files(&[("result.txt", "persist-content")]);
        let handback_dir = state_dir.join("reverse-handback");
        let baselines_dir = handback_dir.join("baselines");
        let ownership_dir = handback_dir.join("ownership");
        std::fs::create_dir_all(&baselines_dir).unwrap();
        std::fs::create_dir_all(&ownership_dir).unwrap();

        // Baseline persistence failure: workspace was restored, but neither
        // baseline nor local ownership is committed for the task.
        std::fs::set_permissions(&baselines_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let baseline_job = make_job(
            &tmp,
            "job-baseline-fail",
            "task-persist-a",
            "rv-persist-a",
            1,
            &base_files,
        );
        let baseline_workspace = baseline_job.workspace.clone();
        let report = execute_handback_batch(
            &state_dir,
            vec![baseline_job.clone()],
            generous_budget(),
            &policy,
        )
        .unwrap();
        std::fs::set_permissions(&baselines_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let failure = report.failure("job-baseline-fail").unwrap();
        assert_eq!(failure.code, "io");
        assert_eq!(failure.dispatch_index, Some(0));
        assert!(!failure.message.is_empty());
        assert!(LocalBaseline::load_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .is_none());
        assert!(LocalOwnership::load_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .is_none());
        assert!(!LocalOwnership::ownership_path_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .exists());
        assert_eq!(
            std::fs::read_to_string(baseline_workspace.join("result.txt")).unwrap(),
            "persist-content"
        );
        assert_no_tmp(&baselines_dir);

        // Retry after the storage fault clears succeeds idempotently.
        let report = execute_handback_batch(
            &state_dir,
            vec![baseline_job],
            generous_budget(),
            &policy,
        )
        .unwrap();
        assert!(report.success("job-baseline-fail").is_some());
        assert!(LocalBaseline::load_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .is_some());
        assert!(LocalOwnership::load_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .is_some());

        // Ownership persistence failure: baseline is saved, but ownership stays
        // unclaimed until a retry persists it.
        std::fs::set_permissions(&ownership_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let ownership_job = make_job(
            &tmp,
            "job-ownership-fail",
            "task-persist-b",
            "rv-persist-b",
            1,
            &base_files,
        );
        let report = execute_handback_batch(
            &state_dir,
            vec![ownership_job.clone()],
            generous_budget(),
            &policy,
        )
        .unwrap();
        std::fs::set_permissions(&ownership_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let failure = report.failure("job-ownership-fail").unwrap();
        assert_eq!(failure.code, "io");
        assert_eq!(failure.dispatch_index, Some(0));
        assert!(LocalBaseline::load_for_task(&state_dir, "task-persist-b")
            .unwrap()
            .is_some());
        assert!(LocalOwnership::load_for_task(&state_dir, "task-persist-b")
            .unwrap()
            .is_none());
        assert_no_tmp(&ownership_dir);

        let report = execute_handback_batch(
            &state_dir,
            vec![ownership_job],
            generous_budget(),
            &policy,
        )
        .unwrap();
        assert!(report.success("job-ownership-fail").is_some());
        assert!(LocalOwnership::load_for_task(&state_dir, "task-persist-b")
            .unwrap()
            .is_some());
        // The earlier task remains intact.
        assert!(LocalOwnership::load_for_task(&state_dir, "task-persist-a")
            .unwrap()
            .is_some());
        assert_no_tmp(&baselines_dir);
        assert_no_tmp(&ownership_dir);
    }

    #[test]
    fn coordinator_large_artifact_batch_restores_all_verified_files_and_caps_entries() {
        let tmp = TempDir::new("large-batch");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let file_total = 256usize;
        let mut large_files = Vec::with_capacity(file_total);
        for index in 0..file_total {
            let content = format!("file-{index:03}-{}", "p".repeat(4000));
            large_files.push((format!("nested-{}/file-{index:03}.bin", index % 8), content));
        }
        let expected_bytes: u64 = large_files
            .iter()
            .map(|(_, content)| content.len() as u64)
            .sum();
        let job = make_job(
            &tmp,
            "job-large",
            "task-large",
            "rv-large",
            7,
            &large_files,
        );
        let workspace = job.workspace.clone();
        let report =
            execute_handback_batch(&state_dir, vec![job], generous_budget(), &policy).unwrap();
        let success = report.success("job-large").expect("large batch success");
        assert_eq!(success.footprint_entries, file_total);
        assert_eq!(success.footprint_bytes, expected_bytes);
        assert_eq!(success.restore.verified_files, file_total);
        assert_eq!(success.restore.applied.len(), file_total);
        assert_eq!(success.restore.conflicts.len(), 0);
        assert_eq!(report.peak_inflight_bytes, expected_bytes);
        assert_eq!(report.peak_inflight_entries, file_total);
        for (path, content) in &large_files {
            let actual = std::fs::read_to_string(workspace.join(path)).unwrap();
            assert_eq!(&actual, content, "path={path}");
        }
        let baseline = LocalBaseline::load_for_task(&state_dir, "task-large")
            .unwrap()
            .unwrap();
        assert_eq!(baseline.files.len(), file_total);
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-large")
                .unwrap()
                .unwrap()
                .owner_epoch,
            3
        );
        assert_no_tmp(&state_dir.join("reverse-handback").join("baselines"));

        // Above the configured entry cap the bundle is rejected pre-dispatch.
        let capped_policy = PackagePolicy {
            max_artifact_entries: 8,
            ..PackagePolicy::default()
        };
        let too_many: Vec<(String, String)> = (0..9)
            .map(|index| (format!("f{index}.txt"), format!("content-{index}")))
            .collect();
        let capped_job = make_job(
            &tmp,
            "job-over-entry-cap",
            "task-over-entry-cap",
            "rv-over-entry-cap",
            1,
            &too_many,
        );
        let capped_workspace = capped_job.workspace.clone();
        let report = execute_handback_batch(
            &state_dir,
            vec![capped_job],
            generous_budget(),
            &capped_policy,
        )
        .unwrap();
        let failure = report.failure("job-over-entry-cap").unwrap();
        assert_eq!(failure.code, "bundle_invalid");
        assert!(failure.dispatch_index.is_none());
        assert!(!capped_workspace.exists());
        assert!(report.dispatch_order.is_empty());
    }

    #[test]
    fn coordinator_three_way_conflict_preserves_local_edits_and_applies_the_rest() {
        let tmp = TempDir::new("three-way");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let workspace = tmp.path().join("workspaces").join("job-conflict");

        let first = make_job_at(
            "job-baseline",
            "task-conflict",
            "rv-baseline",
            1,
            workspace.clone(),
            &files(&[
                ("shared.txt", "remote-v1"),
                ("only-remote-then.txt", "kept"),
            ]),
        );
        let first_report =
            execute_handback_batch(&state_dir, vec![first], generous_budget(), &policy).unwrap();
        assert_eq!(
            first_report
                .success("job-baseline")
                .unwrap()
                .restore
                .status,
            RestoreStatus::Clean
        );

        // Local uncommitted edits after the settled baseline: one file both
        // sides changed, one file only the local side changed, one file only
        // the remote side changed, and one file neither side changed.
        std::fs::write(workspace.join("shared.txt"), "local-edit").unwrap();
        std::fs::write(workspace.join("only-remote-then.txt"), "local-only").unwrap();

        let second = make_job_at(
            "job-conflict",
            "task-conflict",
            "rv-baseline",
            1,
            workspace.clone(),
            &files(&[
                ("shared.txt", "remote-v2"),
                ("only-remote-then.txt", "kept"),
                ("fresh.txt", "created"),
            ]),
        );
        let report =
            execute_handback_batch(&state_dir, vec![second], generous_budget(), &policy).unwrap();
        let success = report.success("job-conflict").expect("conflict job succeeds");
        assert_eq!(success.restore.status, RestoreStatus::ConflictsPresent);
        assert_eq!(success.restore.conflicts.len(), 1);
        assert_eq!(success.restore.conflicts[0].path, "shared.txt");
        assert!(success.restore.conflicts[0].local_preserved);
        assert_eq!(success.restore.kept_local.len(), 1);
        assert_eq!(success.restore.kept_local[0].path, "only-remote-then.txt");
        assert_eq!(success.restore.kept_local[0].reason, "local_modified_remote_unchanged");
        let applied: Vec<&str> = success
            .restore
            .applied
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(applied, vec!["fresh.txt"]);
        assert!(success
            .restore
            .conflict_prompt
            .as_deref()
            .unwrap()
            .contains("shared.txt"));
        // Local edits stay on disk; the non-conflicting remote file is written.
        assert_eq!(
            std::fs::read_to_string(workspace.join("shared.txt")).unwrap(),
            "local-edit"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("only-remote-then.txt")).unwrap(),
            "local-only"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.join("fresh.txt")).unwrap(),
            "created"
        );
        // Baseline advances only for the applied file. The conflicted and
        // locally-kept files stay at the previous settled hash.
        let baseline = LocalBaseline::load_for_task(&state_dir, "task-conflict")
            .unwrap()
            .unwrap();
        assert_eq!(baseline.files.len(), 3);
        assert_eq!(
            baseline.files.get("shared.txt").map(String::as_str),
            Some(format!("sha256:{}", sha256_hex(b"remote-v1")).as_str())
        );
        assert_eq!(
            baseline.files.get("fresh.txt").map(String::as_str),
            Some(format!("sha256:{}", sha256_hex(b"created")).as_str())
        );
        assert_eq!(
            LocalOwnership::load_for_task(&state_dir, "task-conflict")
                .unwrap()
                .unwrap()
                .migration_id,
            "rv-baseline"
        );
    }

    #[test]
    fn coordinator_priority_holds_the_budget_until_the_higher_job_releases() {
        let tmp = TempDir::new("priority-hold");
        let state_dir = tmp.path().join("state");
        let policy = PackagePolicy::default();
        let content = "c".repeat(40);
        let (started_tx, started_rx) = std::sync::mpsc::channel::<String>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let jobs = ["job-p1", "job-p4", "job-p3", "job-p2"]
            .into_iter()
            .zip([1i64, 4, 3, 2])
            .map(|(job_id, priority)| {
                let mut job = make_job(
                    &tmp,
                    job_id,
                    &format!("task-{job_id}"),
                    &format!("rv-{job_id}"),
                    priority,
                    &files(&[("data.txt", content.as_str())]),
                );
                let started_tx = started_tx.clone();
                let release_rx = Arc::clone(&release_rx);
                job.on_dispatched = Some(Arc::new(move |id: &str| {
                    started_tx.send(id.to_owned()).unwrap();
                    let _ = release_rx.lock().unwrap().recv();
                }));
                job
            })
            .collect();
        drop(started_tx);

        let state_for_worker = state_dir.clone();
        let worker = thread::spawn(move || {
            execute_handback_batch(
                &state_for_worker,
                jobs,
                HandbackBudget::new(2, 100, 100),
                &policy,
            )
        });

        let first = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("first dispatch");
        let second = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("second dispatch");
        let mut held = [first, second];
        held.sort();
        assert_eq!(
            held,
            ["job-p3".to_owned(), "job-p4".to_owned()],
            "the two budget slots go to the highest priorities and stay held"
        );
        assert!(
            started_rx.try_recv().is_err(),
            "a lower-priority job must not start while both slots are held"
        );
        // Releasing one slot admits the next highest waiting job, not the
        // earliest input.
        release_tx.send(()).unwrap();
        let third = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("third dispatch");
        assert_eq!(third, "job-p2");
        release_tx.send(()).unwrap();
        let fourth = started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("fourth dispatch");
        assert_eq!(fourth, "job-p1");
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        drop(release_tx);

        let report = worker.join().unwrap().unwrap();
        assert_eq!(
            report.dispatch_order,
            vec!["job-p4", "job-p3", "job-p2", "job-p1"]
        );
        assert_eq!(report.peak_concurrent, 2);
        assert_eq!(report.peak_inflight_bytes, 80);
        assert!(report.contention_waits >= 2);
        assert!(report.results.iter().all(|result| result.is_success()));
    }

    #[test]
    fn workspace_lock_key_is_stable_across_creation_and_symlinked_ancestors() {
        let tmp = TempDir::new("ws-key");
        let workspace = tmp.path().join("workspaces").join("task-ws");
        let before = workspace_lock_key(&workspace);
        std::fs::create_dir_all(&workspace).unwrap();
        let after = workspace_lock_key(&workspace);
        assert_eq!(before, after, "key must not change once the workspace exists");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = tmp.path().join("real-root");
            std::fs::create_dir_all(&real).unwrap();
            let alias = tmp.path().join("alias-root");
            symlink(&real, &alias).unwrap();
            let via_alias = alias.join("new-workspace");
            let via_real = real.join("new-workspace");
            assert_eq!(workspace_lock_key(&via_alias), workspace_lock_key(&via_real));
            std::fs::create_dir_all(&via_real).unwrap();
            assert_eq!(workspace_lock_key(&via_alias), workspace_lock_key(&via_real));
        }
    }
}
