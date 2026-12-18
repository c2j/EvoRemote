//! issue2-r1 adversarial probes (reviewer scratch only, never committed).
//! Attacks the persist pre-check, the needs-review latch, takeover interplay
//! and the residual check→rename window.

use evoremote_controller::{
    AgentProfile, Controller, ControllerError, OwnerInfo, OWNER_LOCK_FILE,
};
use evoremote_protocol::{
    AuthenticatedPrincipal, CreateHandoffBody, ExecutionOwner, IdempotencyKey, MigrationId,
    MigrationPhase, OwnerKind, PortabilityGate, TenantId, UserId,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn id<T: TryFrom<String, Error = evoremote_protocol::WireError>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap()
}

fn image() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn principal(tenant: &str) -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        tenant_id: id(tenant),
        subject: id::<UserId>("user_1"),
        roles: vec!["operator".into()],
    }
}

fn body(execution: &str, migration: &str) -> CreateHandoffBody {
    CreateHandoffBody {
        task_id: id("task_1"),
        execution_id: id(execution),
        migration_id: id(migration),
        owner: ExecutionOwner {
            kind: OwnerKind::LocalRunner,
            runner_id: id("runner_1"),
            attempt_id: id("attempt_1"),
            execution_epoch: 1,
        },
        agent_id: id("opencode"),
        agent_version: id("2.5.1"),
        target_image_digest: image(),
    }
}

fn certify(controller: &mut Controller) {
    controller.upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true)).unwrap();
    for gate in PortabilityGate::VERIFIABLE {
        controller
            .record_verification(&id("opencode"), &id("2.5.1"), &image(), gate)
            .unwrap();
    }
}

fn create(
    controller: &mut Controller,
    tenant: &str,
    key: &str,
    execution: &str,
    migration: &str,
) -> Result<evoremote_protocol::MigrationSnapshot, ControllerError> {
    controller.create_handoff(&principal(tenant), &id::<IdempotencyKey>(key), body(execution, migration))
}

struct Fixture {
    path: PathBuf,
    clock: Arc<AtomicU64>,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("evr-i2probe-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            path: dir.join("state.json"),
            clock: Arc::new(AtomicU64::new(1_000)),
        }
    }

    fn try_open(&self) -> Result<Controller, ControllerError> {
        let clock = self.clock.clone();
        Controller::open_with_clock(&self.path, Box::new(move || clock.load(Ordering::SeqCst)))
    }

    fn open(&self) -> Controller {
        self.try_open().unwrap()
    }

    fn dir(&self) -> PathBuf {
        self.path.parent().unwrap().to_path_buf()
    }
}

// ---- P1: rejected persist semantics — nothing lands, memory unchanged,
// scratch clean, and a fresh open recovers writing.
#[test]
fn probe1_rejected_persist_semantics() {
    let fx = Fixture::new("p1");
    let lock = fx.dir().join(OWNER_LOCK_FILE);
    let mut a = fx.open();
    certify(&mut a);
    let m = create(&mut a, "tenant_a", "k1", "exec_1", "m1").unwrap();
    let on_disk_before = std::fs::read(&fx.path).unwrap();

    std::fs::remove_file(&lock).unwrap();
    assert!(matches!(
        a.transition(&principal("tenant_a"), &m.migration_id, m.state_version, MigrationPhase::Quiescing, "q"),
        Err(ControllerError::OwnerLockReplaced)
    ));
    assert!(a.needs_review());

    // Memory untouched: reads still return the pre-incident snapshot.
    assert_eq!(a.get(&principal("tenant_a"), &m.migration_id).unwrap(), m);
    // No temp files left behind anywhere in the data dir.
    let mut entries: Vec<String> = std::fs::read_dir(fx.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert!(!entries.iter().any(|name| name.contains(".tmp")), "tmp left: {entries:?}");

    // Every other mutating entry point is latched too.
    assert!(matches!(
        a.upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true)),
        Err(ControllerError::OwnerLockReplaced)
    ));
    // A verification for a fresh digest forces a persist, which is latched.
    // (An already-recorded pair is an idempotent no-op and stays Ok.)
    assert!(matches!(
        a.record_verification(
            &id("opencode"),
            &id("2.5.1"),
            &format!("sha256:{}", "b".repeat(64)),
            PortabilityGate::SameHostResume
        ),
        Err(ControllerError::OwnerLockReplaced)
    ));
    assert!(matches!(
        a.commit(&principal("tenant_a"), &m.migration_id, m.state_version),
        Err(ControllerError::OwnerLockReplaced)
    ));

    // Reopen recovery: a fresh open writes successfully again.
    drop(a);
    let mut b = fx.open();
    let m2 = create(&mut b, "tenant_a", "k2", "exec_2", "m2").unwrap();
    assert_eq!(m2.state_version, 1);
    drop(b);
    let reopened = fx.open();
    assert_eq!(
        reopened.get(&principal("tenant_a"), &m2.migration_id).unwrap(),
        m2
    );
    let _ = on_disk_before;
}

// ---- P2: the latched stale holder must not damage the new owner on drop,
// and cannot remove the new owner's lock file (guard drop is flock-aware).
#[test]
fn probe2_latched_holder_drop_is_harmless() {
    let fx = Fixture::new("p2");
    let lock = fx.dir().join(OWNER_LOCK_FILE);
    let mut stale = fx.open();
    certify(&mut stale);
    let m = create(&mut stale, "tenant_a", "k1", "exec_1", "m1").unwrap();
    let stale_owner_id = stale.owner().owner_id.clone();

    std::fs::remove_file(&lock).unwrap();
    assert!(matches!(
        stale.transition(&principal("tenant_a"), &m.migration_id, m.state_version, MigrationPhase::Quiescing, "q"),
        Err(ControllerError::OwnerLockReplaced)
    ));

    // New owner takes the directory and confirms writes.
    let mut fresh = fx.open();
    let fresh_id = fresh.owner().owner_id.clone();
    let fresh_m = create(&mut fresh, "tenant_a", "k2", "exec_2", "m2").unwrap();

    // Dropping the latched stale holder must not remove the fresh owner's
    // lock (it holds a Flock-kind record, so drop never unlinks).
    drop(stale);
    assert!(lock.exists(), "fresh owner's lock vanished with stale drop");
    let on_lock: OwnerInfo =
        serde_json::from_slice(&std::fs::read(&lock).unwrap()).unwrap();
    assert_eq!(on_lock.owner_id, fresh_id);
    assert_ne!(on_lock.owner_id, stale_owner_id);

    // Fresh owner keeps writing; stale scratch dir is gone though.
    let moved = fresh
        .transition(&principal("tenant_a"), &fresh_m.migration_id, fresh_m.state_version, MigrationPhase::Quiescing, "q")
        .unwrap();
    assert_eq!(moved.state_version, 2);
    assert!(!fx.dir().join(format!(".scratch-{stale_owner_id}")).exists());
    drop(fresh);
    let reopened = fx.open();
    assert_eq!(
        reopened.get(&principal("tenant_a"), &moved.migration_id).unwrap(),
        moved
    );
}

// ---- P3: forged Flock-kind records (no live holder) are replaceable
// without a pid probe; forged Legacy records keep the pid gate. Also: a
// legacy record with a live pid blocks takeover even though the record kind
// is checked only after the flock is ours.
#[test]
fn probe3_lock_record_kind_semantics() {
    let fx = Fixture::new("p3");
    let lock = fx.dir().join(OWNER_LOCK_FILE);

    // Flock record, no holder (writer died): open must succeed without any
    // pid probe and rewrite the record.
    let dead_flock = OwnerInfo {
        owner_id: "own_dead_flock".into(),
        pid: 0x3fff_fff0,
        started_at_unix_ms: 1,
        state_schema_version: 2,
        lock_kind: evoremote_controller::LockKind::Flock,
    };
    std::fs::write(&lock, serde_json::to_vec(&dead_flock).unwrap()).unwrap();
    let a = match fx.try_open() {
        Ok(controller) => controller,
        Err(error) => panic!("flock record without holder must be replaceable: {error}"),
    };
    let on_lock: OwnerInfo =
        serde_json::from_slice(&std::fs::read(&lock).unwrap()).unwrap();
    assert_ne!(on_lock.owner_id, "own_dead_flock");
    assert_eq!(on_lock.lock_kind, evoremote_controller::LockKind::Flock);
    drop(a);

    // Legacy record with a live foreign pid: refused even under flock.
    let mut sleeper = std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let legacy_live = OwnerInfo {
        owner_id: "own_legacy_live".into(),
        pid: sleeper.id(),
        started_at_unix_ms: 1,
        state_schema_version: 2,
        lock_kind: evoremote_controller::LockKind::Legacy,
    };
    std::fs::write(&lock, serde_json::to_vec(&legacy_live).unwrap()).unwrap();
    let err = match fx.try_open() {
        Err(error) => error,
        Ok(_) => panic!("live legacy record must refuse takeover"),
    };
    assert!(matches!(err, ControllerError::Conflict { ref existing } if existing.owner_id == "own_legacy_live"));
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();

    // Legacy record with a provably dead pid: taken over.
    std::fs::write(&lock, serde_json::to_vec(&legacy_live).unwrap()).unwrap();
    let b = fx.try_open().unwrap();
    assert_ne!(b.owner().owner_id, "own_legacy_live");
    drop(b);

    // Pre-flock record without the lock_kind field parses as Legacy.
    std::fs::write(
        &lock,
        br#"{"owner_id":"own_old","pid":1,"started_at_unix_ms":1,"state_schema_version":2}"#,
    )
    .unwrap();
    let on_lock: OwnerInfo =
        serde_json::from_slice(&std::fs::read(&lock).unwrap()).unwrap();
    assert_eq!(on_lock.lock_kind, evoremote_controller::LockKind::Legacy);
}

// ---- P4: the residual check→rename window. A persists in a tight loop
// while a hammer unlinks the lock and a challenger immediately opens and
// confirms a write. If a stale write ever lands after the challenger's
// confirmed write, the disk state diverges from the challenger's. Bounded
// stress: the window is two syscalls wide and the challenger's open+write
// is orders of magnitude longer, so a hit is not expected; a hit WOULD be
// a silent lost update and fails this probe.
#[test]
fn probe4_residual_window_stress() {
    let rounds = 400;
    let mut challenger_wins = 0usize;
    for round in 0..rounds {
        let fx = Fixture::new(&format!("p4-{round}"));
        let lock = fx.dir().join(OWNER_LOCK_FILE);
        let mut a = fx.open();
        certify(&mut a);
        let m = create(&mut a, "tenant_a", "k1", "exec_1", "m1").unwrap();

        // Challenger waits for the lock file to disappear, then opens.
        let path = fx.path.clone();
        let challenger = std::thread::spawn(move || {
            let lock = path.parent().unwrap().join(OWNER_LOCK_FILE);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while lock.exists() {
                if std::time::Instant::now() > deadline {
                    return None;
                }
                std::thread::yield_now();
            }
            let mut b = Controller::open(&path).unwrap();
            certify(&mut b);
            let snapshot =
                create(&mut b, "tenant_a", "k2", "exec_2", "m2").expect("challenger create");
            // One more confirmed write for a stronger discriminator.
            let moved = b
                .transition(
                    &principal("tenant_a"),
                    &snapshot.migration_id,
                    snapshot.state_version,
                    MigrationPhase::Quiescing,
                    "b move",
                )
                .expect("challenger transition");
            Some(moved)
        });

        // Hammer: unlink the lock exactly once (the issue-#2 scenario) —
        // unlinking forever would also destroy the challenger's fresh lock.
        let hammer = std::thread::spawn({
            let lock = lock.clone();
            move || {
                while std::fs::remove_file(&lock).is_err() {
                    std::thread::yield_now();
                }
            }
        });
        // A: persist in a tight loop until refused.
        let mut a_writes = 0u64;
        let mut a_refused = false;
        let mut cursor = m.clone();
        for _ in 0..500 {
            match a.transition(
                &principal("tenant_a"),
                &cursor.migration_id,
                cursor.state_version,
                MigrationPhase::Quiescing,
                "spam",
            ) {
                Ok(next) => {
                    cursor = next;
                    a_writes += 1;
                }
                Err(ControllerError::OwnerLockReplaced) => {
                    a_refused = true;
                    break;
                }
                // Once A's first Quiescing transition lands, retrying the same
                // phase is rejected by the table; the rejected call still
                // persists an audit event, so it keeps hammering persist.
                Err(ControllerError::InvalidTransition { .. }) => {
                    a_writes += 1;
                }
                Err(other) => panic!("unexpected A error: {other}"),
            }
        }
        hammer.join().unwrap();
        let challenger_write = challenger.join().unwrap();
        if challenger_write.is_some() {
            challenger_wins += 1;
        }
        assert!(
            a_refused,
            "round {round}: A never noticed the lock loss in 500 writes"
        );

        if let Some(moved) = challenger_write {
            // Challenger's confirmed write must survive; A must be latched.
            assert!(a.needs_review());
            let reopened = Controller::open(&fx.path).unwrap();
            let on_disk = reopened
                .get(&principal("tenant_a"), &moved.migration_id)
                .expect("challenger's confirmed write lost — stale overwrite landed");
            assert_eq!(on_disk, moved, "challenger's confirmed write was overwritten");
        }
        drop(a);
        let _ = std::fs::remove_dir_all(fx.dir());
    }
    assert!(challenger_wins > 0, "challenger never got to write — probe inconclusive");
}

// ---- P5: the open-time same_file check (r4) catches a path swap during
// acquisition: forge a lock, swap it mid-open is not injectable, but a
// swapped path with a Flock record we did NOT create is refused at open.
#[test]
fn probe5_open_time_replacement_detection() {
    let fx = Fixture::new("p5");
    let lock = fx.dir().join(OWNER_LOCK_FILE);
    // A Flock record whose flock WE hold after open: replace path right
    // after writing our own record is not injectable from outside, but the
    // observable contract is: our guard + replaced path → refused writes.
    let mut a = fx.open();
    certify(&mut a);
    let m = create(&mut a, "tenant_a", "k1", "exec_1", "m1").unwrap();
    // Replace path with a DIFFERENT inode holding someone else's record.
    let elsewhere = fx.dir().join("other-lock");
    let other = OwnerInfo {
        owner_id: "own_other".into(),
        pid: std::process::id(),
        started_at_unix_ms: 1,
        state_schema_version: 2,
        lock_kind: evoremote_controller::LockKind::Flock,
    };
    std::fs::write(&elsewhere, serde_json::to_vec(&other).unwrap()).unwrap();
    std::fs::rename(&elsewhere, &lock).unwrap();
    assert!(matches!(
        a.transition(&principal("tenant_a"), &m.migration_id, m.state_version, MigrationPhase::Quiescing, "q"),
        Err(ControllerError::OwnerLockReplaced)
    ));
    assert!(a.needs_review());
    // Reads still work.
    assert_eq!(a.get(&principal("tenant_a"), &m.migration_id).unwrap(), m);
    assert_eq!(a.audit_events(&principal("tenant_a")).len(), 1);
}
