mod common;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier, Mutex};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use evoremote_runner::{
    AttemptRecord, RunnerError, RunnerState, RuntimeState, RunnerStore, check_transition,
};
use serde_json::Value;

fn new_attempt(runner_label: &str) -> AttemptRecord {
    AttemptRecord {
        task_id: common::id(&format!("{runner_label}-task")),
        execution_id: common::id(&format!("{runner_label}-exec")),
        migration_id: common::id(&format!("{runner_label}-mig")),
        attempt_id: common::id(&format!("{runner_label}-attempt")),
        execution_epoch: 2,
        platform_instance_id: common::id(&format!("{runner_label}-platform")),
        expected_manifest_digest: common::digest("manifest"),
        policy_version: 7,
        state: RuntimeState::Running,
        intent_id: None,
        goal: "goal".to_string(),
        workspace: format!("/tmp/{runner_label}-workspace"),
        session_id: None,
        session_package_path: None,
        restore_summary: None,
        execution_result: None,
        created_at_unix_ms: 0,
        updated_at_unix_ms: 0,
        last_error: None,
    }
}

fn state_value(state: &RunnerState) -> Value {
    serde_json::to_value(state).unwrap()
}

#[test]
fn runtime_transition_table_is_exhaustive_and_strict() {
    use RuntimeState::*;
    let states = [Running, WaitingApproval, Blocked, Stopping, Stopped];
    let expected = [
        (Running, WaitingApproval, true),
        (Running, Blocked, true),
        (Running, Stopping, true),
        (Running, Running, false),
        (Running, Stopped, false),
        (WaitingApproval, Running, true),
        (WaitingApproval, Blocked, true),
        (WaitingApproval, Stopping, true),
        (WaitingApproval, WaitingApproval, false),
        (WaitingApproval, Stopped, false),
        (Blocked, Running, true),
        (Blocked, Stopping, true),
        (Blocked, WaitingApproval, false),
        (Blocked, Blocked, false),
        (Blocked, Stopped, false),
        (Stopping, Stopped, true),
        (Stopping, Running, false),
        (Stopping, WaitingApproval, false),
        (Stopping, Blocked, false),
        (Stopping, Stopping, false),
        (Stopped, Running, false),
        (Stopped, WaitingApproval, false),
        (Stopped, Blocked, false),
        (Stopped, Stopping, false),
        (Stopped, Stopped, false),
    ];
    let mut checked = BTreeSet::new();
    for (from, to, allowed) in expected {
        assert_eq!(
            from.allows(to),
            allowed,
            "allows({from}, {to}) mismatch"
        );
        assert_eq!(
            check_transition(from, to).is_ok(),
            allowed,
            "check_transition({from}, {to}) mismatch"
        );
        if !allowed {
            let error = check_transition(from, to).unwrap_err();
            assert_eq!(error.from, from);
            assert_eq!(error.to, to);
            assert!(error.to_string().contains("runtime_transition_denied"));
        }
        checked.insert((from, to));
    }
    for from in states {
        for to in states {
            assert!(checked.contains(&(from, to)), "missing pair {from}->{to}");
        }
        let allowed_next = from.allowed_next();
        for to in states {
            assert_eq!(allowed_next.contains(&to), from.allows(to));
        }
    }
    assert!(Stopped.is_terminal());
    assert!(Stopped.allowed_next().is_empty());
    assert_eq!(std::iter::once(Stopped).chain([Running]).count(), 2);
    for state in states {
        assert_eq!(RuntimeState::parse(state.as_str()), Some(state));
    }
    assert_eq!(RuntimeState::parse("committed"), None);
}

#[test]
fn transitions_are_persisted_audited_and_illegal_transitions_leave_state_unchanged() {
    let env = common::TestEnv::new("runtime-store");
    let dir = env.dir.join("runner-state");
    let store = RunnerStore::open_with_clock(
        &dir,
        common::id("runner-runtime"),
        env.runner_clock(),
    )
    .expect("open store");
    let attempt = store.create_attempt(new_attempt("runtime")).unwrap();
    let attempt_id = attempt.attempt_id.clone();

    let err = store
        .transition_attempt(&attempt_id, RuntimeState::Stopped)
        .expect_err("running -> stopped must be rejected");
    match err {
        RunnerError::IllegalTransition { from, to } => {
            assert_eq!(from, RuntimeState::Running);
            assert_eq!(to, RuntimeState::Stopped);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    let rejected = store
        .audits()
        .into_iter()
        .filter(|audit| {
            audit.operation == "runtime_transition"
                && audit.outcome == "rejected:runtime_transition_denied"
        })
        .collect::<Vec<_>>();
    assert_eq!(rejected.len(), 1, "rejected transition must be audited");
    assert_eq!(rejected[0].detail, "running -> stopped");
    assert_eq!(rejected[0].attempt_id.as_ref(), Some(&attempt_id));

    let disk: RunnerState =
        serde_json::from_slice(&std::fs::read(dir.join("state.json")).unwrap()).unwrap();
    assert_eq!(disk.attempt.as_ref().unwrap().state, RuntimeState::Running);
    assert!(disk.audits.iter().any(|audit| {
        audit.outcome == "rejected:runtime_transition_denied" && audit.detail == "running -> stopped"
    }));

    let legal = [
        RuntimeState::WaitingApproval,
        RuntimeState::Running,
        RuntimeState::Stopping,
        RuntimeState::Stopped,
    ];
    for next in legal {
        let updated = store.transition_attempt(&attempt_id, next).unwrap();
        assert_eq!(updated.state, next);
    }
    let err = store
        .transition_attempt(&attempt_id, RuntimeState::Running)
        .expect_err("stopped is terminal");
    assert!(matches!(
        err,
        RunnerError::IllegalTransition {
            from: RuntimeState::Stopped,
            to: RuntimeState::Running
        }
    ));
    let err = store
        .transition_attempt(&attempt_id, RuntimeState::Stopping)
        .expect_err("stopped -> stopping must be rejected");
    assert!(matches!(
        err,
        RunnerError::IllegalTransition {
            from: RuntimeState::Stopped,
            to: RuntimeState::Stopping
        }
    ));
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Stopped);
    let denied = store
        .audits()
        .into_iter()
        .filter(|audit| audit.outcome == "rejected:runtime_transition_denied")
        .count();
    assert_eq!(denied, 3);
    let audited_applied = store
        .audits()
        .into_iter()
        .filter(|audit| audit.operation == "runtime_transition" && audit.outcome == "applied")
        .map(|audit| audit.detail)
        .collect::<Vec<_>>();
    assert_eq!(
        audited_applied,
        vec![
            "running -> waiting_approval",
            "waiting_approval -> running",
            "running -> stopping",
            "stopping -> stopped",
        ]
    );
    let events = store
        .events()
        .into_iter()
        .filter(|event| event.event_type == "runtime_state_changed")
        .map(|event| event.payload)
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 4);
    assert_eq!(events[3]["to"], "stopped");
}

#[test]
fn persist_failure_latches_store_blocked_and_leaves_memory_and_disk_unchanged() {
    let env = common::TestEnv::new("runtime-persist");
    std::fs::create_dir_all(&env.dir).unwrap();
    let dir: PathBuf = env.dir.join("runner-state");
    let backup = env.dir.join("runner-state-backup");
    let store = RunnerStore::open_with_clock(
        &dir,
        common::id("runner-persist"),
        env.runner_clock(),
    )
    .expect("open store");
    let attempt = store.create_attempt(new_attempt("persist")).unwrap();
    let before = state_value(&store.snapshot());
    assert!(!store.blocked());
    assert!(
        std::fs::read_dir(&dir)
            .unwrap()
            .all(|entry| !entry.unwrap().file_name().to_string_lossy().starts_with(".tmp-")),
        "atomic temp directory must be cleaned up"
    );

    std::fs::rename(&dir, &backup).expect("move state dir aside");
    std::fs::write(&dir, b"a regular file blocks the state directory").unwrap();

    let err = store
        .record_audit(None, "persist_probe", "applied", "must fail".to_string())
        .expect_err("persist must fail when state dir is replaced by a file");
    assert_eq!(err.code(), "persistence_failed", "{err:?}");
    assert!(store.blocked(), "store must latch blocked after persist failure");
    assert_eq!(
        state_value(&store.snapshot()),
        before,
        "failed persist must leave in-memory state unchanged"
    );
    let backup_value: Value =
        serde_json::from_slice(&std::fs::read(backup.join("state.json")).unwrap()).unwrap();
    assert_eq!(
        backup_value, before,
        "failed persist must not modify persisted state"
    );

    let err = store
        .transition_attempt(&attempt.attempt_id, RuntimeState::WaitingApproval)
        .expect_err("blocked store must refuse further mutations");
    assert_eq!(err.code(), "persistence_blocked", "{err:?}");
    assert_eq!(state_value(&store.snapshot()), before);
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    let err = store
        .record_audit(None, "persist_probe", "applied", "still blocked".to_string())
        .expect_err("blocked store must refuse audit writes");
    assert_eq!(err.code(), "persistence_blocked", "{err:?}");
    assert_eq!(state_value(&store.snapshot()), before);

    drop(store);
    std::fs::remove_file(&dir).expect("remove blocking file");
    std::fs::rename(&backup, &dir).expect("restore state dir");
    assert!(dir.join("owner.lock").exists(), "lock file must never be unlinked");
    let reopened =
        RunnerStore::open_with_clock(&dir, common::id("runner-persist"), env.runner_clock())
            .expect("reopen after restoring dir");
    assert_eq!(state_value(&reopened.snapshot()), before);
    assert!(!reopened.blocked());
}

#[test]
fn owner_lock_allows_at_most_one_writer_under_high_concurrency() {
    let env = common::TestEnv::new("runtime-lock");
    std::fs::create_dir_all(&env.dir).unwrap();
    let dir = env.dir.join("runner-state");
    let seed = RunnerStore::open(&dir, common::id("runner-lock")).expect("seed store");
    let expected_incarnation = seed.incarnation();
    drop(seed);

    const THREADS: usize = 16;
    const ROUNDS: usize = 1200;
    let barrier = Arc::new(Barrier::new(THREADS));
    let active = Arc::new(AtomicUsize::new(0));
    let violations = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicU64::new(0));
    let incarnations = Arc::new(Mutex::new(BTreeSet::new()));
    let unexpected = Arc::new(Mutex::new(Vec::<String>::new()));

    let mut handles = Vec::new();
    for _ in 0..THREADS {
        let barrier = Arc::clone(&barrier);
        let active = Arc::clone(&active);
        let violations = Arc::clone(&violations);
        let successes = Arc::clone(&successes);
        let incarnations = Arc::clone(&incarnations);
        let unexpected = Arc::clone(&unexpected);
        let dir = dir.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..ROUNDS {
                barrier.wait();
                match RunnerStore::open(&dir, common::id("runner-lock")) {
                    Ok(store) => {
                        let overlap = active.fetch_add(1, Ordering::SeqCst);
                        if overlap != 0 {
                            violations.fetch_add(1, Ordering::SeqCst);
                        }
                        let incarnation = store.incarnation();
                        incarnations.lock().unwrap().insert(incarnation);
                        for _ in 0..16 {
                            std::hint::black_box(store.is_frozen());
                        }
                        successes.fetch_add(1, Ordering::SeqCst);
                        active.fetch_sub(1, Ordering::SeqCst);
                        drop(store);
                    }
                    Err(RunnerError::OwnerConflict { .. }) => {}
                    Err(err) => {
                        unexpected.lock().unwrap().push(format!("{}", err));
                    }
                }
                barrier.wait();
            }
        }));
    }
    for handle in handles {
        handle.join().expect("lock worker must not panic");
    }
    assert_eq!(violations.load(Ordering::SeqCst), 0, "two writers held the lock simultaneously");
    assert!(successes.load(Ordering::SeqCst) >= ROUNDS as u64);
    assert!(unexpected.lock().unwrap().is_empty(), "{:?}", unexpected.lock().unwrap());
    let observed = incarnations.lock().unwrap();
    assert_eq!(observed.len(), 1, "state incarnation changed: {:?}", *observed);
    assert_eq!(
        observed.iter().next().unwrap(),
        &expected_incarnation
    );
    drop(observed);
    assert!(dir.join("owner.lock").exists(), "lock file must not be unlinked");
    let store = RunnerStore::open(&dir, common::id("runner-lock")).expect("lock free after threads");
    assert_eq!(store.incarnation(), expected_incarnation);
}

#[test]
fn flock_is_released_by_kernel_on_owner_death_and_lock_file_is_retained() {
    let env = common::TestEnv::new("runtime-probe");
    std::fs::create_dir_all(&env.dir).unwrap();
    let dir = env.dir.join("runner-state");
    let probe = env!("CARGO_BIN_EXE_evoremote-runner-lock-probe");
    let mut child = Command::new(probe)
        .arg(&dir)
        .arg("runner-probe")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lock probe");
    let stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read probe line");
    assert!(line.starts_with("LOCKED "), "unexpected probe output: {line:?}");
    let incarnation = line.trim().trim_start_matches("LOCKED ").to_string();
    assert!(!incarnation.is_empty());

    let lock_path = dir.join("owner.lock");
    assert!(lock_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "lock file must be private");
        let state_mode = std::fs::metadata(dir.join("state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o600, "state file must be private");
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state dir must be private");
    }
    let conflict = match RunnerStore::open(&dir, common::id("runner-probe")) {
        Ok(_) => panic!("second owner must be rejected while probe is alive"),
        Err(err) => err,
    };
    assert!(matches!(conflict, RunnerError::OwnerConflict { .. }), "{conflict:?}");

    child.kill().expect("SIGKILL lock probe");
    let status = child.wait().expect("wait probe");
    assert!(!status.success());
    assert!(lock_path.exists(), "killed holder must not unlink lock file");

    let store = RunnerStore::open(&dir, common::id("runner-probe"))
        .expect("kernel releases flock when owner dies");
    assert_eq!(store.incarnation(), incarnation, "reopen must reuse persisted state");
    assert!(lock_path.exists());
    let conflict = match RunnerStore::open(&dir, common::id("runner-probe")) {
        Ok(_) => panic!("lock must remain exclusive after reopen"),
        Err(err) => err,
    };
    assert!(matches!(conflict, RunnerError::OwnerConflict { .. }));
    drop(store);
    assert!(lock_path.exists(), "holder must not unlink lock file on drop");
}

#[cfg(unix)]
#[test]
fn transient_inherited_lock_from_forked_child_is_waited_out() {
    let env = common::TestEnv::new("runtime-fork-lock");
    std::fs::create_dir_all(&env.dir).unwrap();
    let dir = env.dir.join("runner-state");
    let store = RunnerStore::open(&dir, common::id("runner-fork-lock")).expect("seed store");
    let incarnation = store.incarnation();

    // Fork while the lock is held: the child inherits the locked open file
    // description. FD_CLOEXEC only closes it at exec, which this child never
    // does, mirroring a forked-but-not-yet-execed agent spawn.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe {
            libc::usleep(10_000);
            libc::_exit(0);
        }
    }
    drop(store);

    let started = std::time::Instant::now();
    let reopened = RunnerStore::open(&dir, common::id("runner-fork-lock"))
        .expect("transient inherited lock must be waited out, not reported as live owner");
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(5),
        "open must have waited for the inherited lock to clear"
    );
    assert_eq!(reopened.incarnation(), incarnation);
    drop(reopened);
    assert!(
        dir.join("owner.lock").exists(),
        "lock file must remain after transient owner exits"
    );

    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "forked child must be reaped");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child exit status={status}"
    );
}
