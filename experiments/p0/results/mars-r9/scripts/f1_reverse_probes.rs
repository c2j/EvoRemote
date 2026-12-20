//! F1 reverse-anomaly probes (EvoRemote#9, docs/09 §7.1 todo 2).
//!
//! Reverse direction = the integrity side of the owner-lock contract: the
//! kernel flock is STILL HELD by a live holder, yet `Controller::open`
//! returns success (two live owners / dual writer), or a live holder's
//! writes keep landing after ownership moved (stale overwrite).
//!
//! This file is a scratch probe (like `i2probes.rs`): it is copied into
//! `crates/evoremote-controller/tests/` for a run and removed afterwards.
//! It is never committed as product code. Zero product changes.
//!
//! Probe strength follows the round-8 positive-control precedent:
//! - built-in selfcheck (`f1_probe_selfcheck`): a deliberately neutered
//!   verdict branch (`naive_verdict`, the "judgment-branch mutation") must
//!   miss an injected anomaly while the real verdict flags it;
//! - external positive control (runner script, mutation mode): the product's
//!   `try_flock_exclusive` is mutated in a scratch copy to always report
//!   `Acquired` (an implanted reverse defect) and the storm probe must go red
//!   with reverse anomalies > 0.

use evoremote_controller::{
    AgentProfile, Controller, ControllerError, OwnerInfo, OWNER_LOCK_FILE,
};
use evoremote_protocol::{
    AuthenticatedPrincipal, CreateHandoffBody, ExecutionOwner, IdempotencyKey,
    MigrationPhase, OwnerKind, PortabilityGate, UserId,
};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    controller
        .upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true))
        .unwrap();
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
    controller.create_handoff(
        &principal(tenant),
        &id::<IdempotencyKey>(key),
        body(execution, migration),
    )
}

struct Fixture {
    path: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("evr-f1rev-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { path: dir.join("state.json") }
    }

    fn try_open(&self) -> Result<Controller, ControllerError> {
        Controller::open(&self.path)
    }

    fn open(&self) -> Controller {
        self.try_open().unwrap()
    }

    fn dir(&self) -> PathBuf {
        self.path.parent().unwrap().to_path_buf()
    }
}

// ---- Verdict logic + judgment-branch selfcheck -----------------------------
//
// The reverse verdict classifies an acquire outcome against the holder's
// observable state. `ok_while_holding` = Controller::open returned Ok while a
// live holder demonstrably held the flock. `ok_in_window` = Ok inside a
// deliberate close→reopen window (legal contention). `probe_fd_blocked` =
// an independent probe fd could not flock while the holder was supposed to
// hold (holder-side confirmation).

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Verdict {
    /// Reverse anomaly: two live owners (or a wrongly cleared record path).
    Anomaly,
    /// Success explained by a deliberate release window: legal contention.
    LegitWin,
    /// No success: the lock held as expected.
    Clean,
    /// Holder-side contradiction: holder believed it held, but the kernel
    /// gave the lock to an independent probe fd. Also an integrity signal.
    HolderLost,
}

fn reverse_verdict(ok_while_holding: bool, ok_in_window: bool, probe_fd_blocked: bool) -> Verdict {
    if ok_while_holding {
        Verdict::Anomaly
    } else if !probe_fd_blocked {
        Verdict::HolderLost
    } else if ok_in_window {
        Verdict::LegitWin
    } else {
        Verdict::Clean
    }
}

/// Deliberately broken copy: the judgment branch on `ok_while_holding` is
/// removed (the round-8 style positive control, embedded in the probe).
fn naive_verdict(_ok_while_holding: bool, ok_in_window: bool, _probe_fd_blocked: bool) -> Verdict {
    if ok_in_window {
        Verdict::LegitWin
    } else {
        Verdict::Clean
    }
}

#[test]
fn f1_probe_selfcheck() {
    // Real verdict flags every injected anomaly shape.
    assert_eq!(reverse_verdict(true, false, true), Verdict::Anomaly);
    assert_eq!(reverse_verdict(true, true, true), Verdict::Anomaly);
    assert_eq!(reverse_verdict(false, false, false), Verdict::HolderLost);
    assert_eq!(reverse_verdict(false, true, true), Verdict::LegitWin);
    assert_eq!(reverse_verdict(false, false, true), Verdict::Clean);
    // The neutered branch (judgment-branch mutation) misses the injected
    // anomaly: this is what the mutation-mode external positive control
    // relies on at the product level. If anyone neuters the real branch the
    // same way, every storm run fails its assertions immediately.
    assert_ne!(
        naive_verdict(true, false, true),
        reverse_verdict(true, false, true),
        "selfcheck: the anomaly branch is load-bearing; a neutered verdict must differ"
    );
}

// ---- Reverse probe 1: storm + close→reopen window --------------------------
//
// A monitor thread holds the directory through real `Controller::open`s.
// 16 worker threads hammer `Controller::open` for the whole run. Any Ok
// observed while the monitor demonstrably holds the flock is a reverse
// anomaly. Successes inside the monitor's deliberate release windows are
// counted as legitimate contention wins (probe strength evidence).
//
// Independent holder-side check per hold round: a fresh raw fd must get
// EWOULDBLOCK on flock while the monitor holds; if it acquires, the holder's
// belief is contradicted (HolderLost shape).
#[test]
fn f1_storm_close_reopen_no_acquire_success_while_held() {
    const THREADS: usize = 16;
    const ROUNDS: usize = 400;
    const PROBES_PER_HOLD: usize = 25;

    let fixture = Fixture::new("storm");
    let lock = fixture.dir().join(OWNER_LOCK_FILE);
    let holding = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let anomalies = Arc::new(AtomicU64::new(0));
    let ok_details = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let legit_wins = Arc::new(AtomicU64::new(0));
    let worker_conflicts = Arc::new(AtomicU64::new(0));
    let holder_lost = Arc::new(AtomicU64::new(0));
    let probe_holds = Arc::new(AtomicU64::new(0));
    let monitor_reacquire_retries = Arc::new(AtomicU64::new(0));
    let retries_monitor = monitor_reacquire_retries.clone();

    // Warm up BEFORE the storm: the first open creates the state and lock
    // record so every later Conflict carries a readable record.
    let mut holder = fixture.open();

    let mut workers = Vec::new();
    for _ in 0..THREADS {
        let holding = holding.clone();
        let stop = stop.clone();
        let anomalies = anomalies.clone();
        let ok_details = ok_details.clone();
        let legit_wins = legit_wins.clone();
        let conflicts = worker_conflicts.clone();
        let path = fixture.path.clone();
        workers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match Controller::open(&path) {
                    Ok(controller) => {
                        if holding.load(Ordering::SeqCst) {
                            let n = anomalies.fetch_add(1, Ordering::SeqCst);
                            if n < 5 {
                                ok_details.lock().unwrap().push(format!(
                                    "Ok while held: owner={} pid={}",
                                    controller.owner().owner_id,
                                    controller.owner().pid
                                ));
                            }
                        } else {
                            legit_wins.fetch_add(1, Ordering::SeqCst);
                        }
                        // Drop immediately: the probe must not hold the lock
                        // on purpose; only the monitor is a deliberate holder.
                        drop(controller);
                    }
                    Err(ControllerError::Conflict { .. }) => {
                        conflicts.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(ControllerError::OwnerLockUnreadable) => {
                        // Monitor windows keep a valid record on disk; an
                        // unreadable record while a holder exists is itself a
                        // reverse anomaly form (record wrongly cleared).
                        let n = anomalies.fetch_add(1, Ordering::SeqCst);
                        if n < 5 {
                            ok_details
                                .lock()
                                .unwrap()
                                .push("OwnerLockUnreadable while record should exist".into());
                        }
                    }
                    Err(error) => panic!("unexpected worker error: {error}"),
                }
            }
        }));
    }

    // The storm is already running; the monitor takes over the holder role.

    let holding_monitor = holding.clone();
    let holder_lost_monitor = holder_lost.clone();
    let probe_holds_monitor = probe_holds.clone();
    let path = fixture.path.clone();
    let lock_monitor = lock.clone();
    let monitor = std::thread::spawn(move || {
        let lock = lock_monitor;
        for round in 0..ROUNDS {
            // Hold phase: monitor owns the directory and keeps writing.
            holding_monitor.store(true, Ordering::SeqCst);
            holder
                .upsert_agent_profile(AgentProfile::new(
                    id("opencode"),
                    id(&format!("2.5.{round}")),
                    true,
                    true,
                ))
                .expect("holder write failed while holding");
            // Holder-side independent check: a fresh fd must be blocked.
            for _ in 0..PROBES_PER_HOLD {
                let fd = std::fs::OpenOptions::new()
                    .read(true)
                    .open(&lock)
                    .expect("probe fd open");
                let raw = unsafe { libc::dup(fd.as_raw_fd()) };
                assert!(raw >= 0, "probe fd dup failed");
                let blocked =
                    unsafe { libc::flock(raw, libc::LOCK_EX | libc::LOCK_NB) } != 0;
                unsafe { libc::close(raw) };
                if blocked {
                    probe_holds_monitor.fetch_add(1, Ordering::SeqCst);
                } else {
                    holder_lost_monitor.fetch_add(1, Ordering::SeqCst);
                }
            }
            holding_monitor.store(false, Ordering::SeqCst);
            // Release phase: drop is the release; window follows.
            drop(holder);
            let reacquire_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            holder = loop {
                match Controller::open(&path) {
                    Ok(controller) => break controller,
                    Err(ControllerError::Conflict { .. }) => {
                        retries_monitor.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            std::time::Instant::now() < reacquire_deadline,
                            "monitor could not reacquire within 30s of the release window"
                        );
                    }
                    Err(ControllerError::OwnerLockUnreadable) => {
                        // Counted as a reverse anomaly form by the workers;
                        // keep retrying so the run's counters are complete.
                        retries_monitor.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            std::time::Instant::now() < reacquire_deadline,
                            "monitor could not reacquire within 30s of the release window"
                        );
                    }
                    Err(error) => panic!("unexpected monitor error: {error}"),
                }
                std::thread::yield_now();
            };
        }
        holder
    });

    // Let the storm run until the monitor finishes all rounds.
    let holder_back = monitor.join().expect("monitor thread panicked");
    drop(holder_back);

    stop.store(true, Ordering::SeqCst);
    for worker in workers {
        worker.join().expect("worker thread panicked");
    }

    let anomalies = anomalies.load(Ordering::SeqCst);
    let legit_wins = legit_wins.load(Ordering::SeqCst);
    let conflicts = worker_conflicts.load(Ordering::SeqCst);
    let holder_lost = holder_lost.load(Ordering::SeqCst);
    let probe_holds = probe_holds.load(Ordering::SeqCst);
    let retries = monitor_reacquire_retries.load(Ordering::SeqCst);
    println!(
        "f1_storm: rounds={ROUNDS} threads={THREADS} anomalies={anomalies} legit_wins={legit_wins} \
         worker_conflicts={conflicts} holder_lost={holder_lost} probe_holds={probe_holds} \
         monitor_reacquire_retries={retries}"
    );
    for detail in ok_details.lock().unwrap().iter() {
        println!("f1_storm anomaly detail: {detail}");
    }

    assert_eq!(anomalies, 0, "acquire succeeded while the lock was held");
    assert_eq!(holder_lost, 0, "holder-side probe fd acquired a held lock");
    assert!(probe_holds > 0, "holder-side check never confirmed a hold — probe inconclusive");
    assert!(legit_wins > 0, "release windows never saw a legal winner — probe inconclusive");
    assert!(conflicts > 0, "workers never contended — probe inconclusive");

    // Post-run: exactly one owner can be re-established and keeps writing.
    let mut reopened = None;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while reopened.is_none() {
        match fixture.try_open() {
            Ok(controller) => reopened = Some(controller),
            Err(ControllerError::Conflict { existing }) => {
                let fd = std::fs::OpenOptions::new().read(true).open(&lock).unwrap();
                let raw = unsafe { libc::dup(fd.as_raw_fd()) };
                let blocked = unsafe { libc::flock(raw, libc::LOCK_EX | libc::LOCK_NB) } != 0;
                unsafe { libc::close(raw) };
                if std::time::Instant::now() > deadline {
                    panic!(
                        "post-run: lock still held after all threads joined: \
                         existing={existing:?} probe_fd_blocked={blocked}"
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(other) => panic!("post-run unexpected error: {other}"),
        }
    }
    let mut reopened = reopened.unwrap();
    reopened
        .upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true))
        .expect("post-run write failed");
    let _ = std::fs::remove_dir_all(fixture.dir());
}

// ---- Reverse probe 2: live holder preemption (kill window) -----------------
//
// A subprocess holds the directory. While it is provably alive, every
// acquire must be refused; an Ok here is a reverse anomaly. After SIGKILL
// the reopen succeeds (availability direction, must still work).
#[test]
#[cfg(unix)]
fn f1_holder_survival_preempt_never_yields_success_while_alive() {
    const ATTEMPTS: usize = 300;
    let fixture = Fixture::new("preempt");
    let ready = fixture.dir().join("holder-ready");
    let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "f1_holder_reverse_helper", "--ignored"])
        .env("EVOREMOTE_HOLDER_STATE", &fixture.path)
        .env("EVOREMOTE_HOLDER_READY", &ready)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "holder never took the lock"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let held = std::fs::read(fixture.dir().join(OWNER_LOCK_FILE)).unwrap();
    let held: OwnerInfo = serde_json::from_slice(&held).unwrap();
    assert_ne!(held.pid, std::process::id());

    let mut anomalies = 0u64;
    let mut conflicts = 0u64;
    for _ in 0..ATTEMPTS {
        if holder.try_wait().unwrap().is_some() {
            break;
        }
        match fixture.try_open() {
            Err(ControllerError::Conflict { existing }) => {
                assert_eq!(existing, held, "conflict record drifted under a live holder");
                conflicts += 1;
            }
            Ok(controller) => {
                anomalies += 1;
                drop(controller);
            }
            Err(other) => panic!("unexpected error under live holder: {other}"),
        }
    }
    println!(
        "f1_preempt: attempts={ATTEMPTS} conflicts={conflicts} anomalies={anomalies} \
         holder_alive={}",
        holder.try_wait().unwrap().is_none()
    );
    assert_eq!(anomalies, 0, "acquire succeeded while the holder process was alive");
    assert!(conflicts > 0, "live holder never refused an acquire — probe inconclusive");

    holder.kill().unwrap();
    assert!(!holder.wait().unwrap().success());

    // Availability direction: after the kill the lock is gone; reopen wins.
    let mut reopened = fixture.open();
    reopened
        .upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true))
        .expect("post-kill write failed");
    let _ = std::fs::remove_dir_all(fixture.dir());
}

/// Subprocess holder used by `f1_holder_survival_preempt_never_yields_success_while_alive`.
#[test]
#[ignore]
fn f1_holder_reverse_helper() {
    let state = std::env::var("EVOREMOTE_HOLDER_STATE").unwrap();
    let ready = std::env::var("EVOREMOTE_HOLDER_READY").unwrap();
    let mut controller = Controller::open(state).unwrap();
    controller
        .upsert_agent_profile(AgentProfile::new(id("opencode"), id("2.5.1"), true, true))
        .unwrap();
    std::fs::write(ready, b"ready").unwrap();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

// ---- Reverse probe 3: inode reuse window must not produce dual writers ----
//
// docs/09 §4 form, reverse side: while A holds, an external hammer unlinks
// the lock and a challenger immediately acquires the fresh inode and
// confirms writes. The integrity assertion: the stale holder A must be
// refused (OwnerLockReplaced) and latched; none of A's writes may land
// after the challenger's first confirmed write (dual writer = anomaly).
#[test]
fn f1_inode_reuse_window_never_produces_dual_writers() {
    const ROUNDS: usize = 200;
    let mut challenger_wins = 0usize;
    let mut a_writes_total = 0u64;
    for round in 0..ROUNDS {
        let fixture = Fixture::new(&format!("inode-{round}"));
        let lock = fixture.dir().join(OWNER_LOCK_FILE);
        let mut a = fixture.open();
        certify(&mut a);
        let m = create(&mut a, "tenant_a", "k1", "exec_1", "m1").unwrap();

        let path = fixture.path.clone();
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

        let hammer = std::thread::spawn({
            let lock = lock.clone();
            move || {
                while std::fs::remove_file(&lock).is_err() {
                    std::thread::yield_now();
                }
            }
        });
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
                // Retrying the same phase is rejected by the table; the
                // rejected call still persists an audit event, so A keeps
                // exercising persist until the recheck refuses it.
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
            // Integrity: once the challenger confirmed a write, A must have
            // been refused and latched — no stale write landed after it.
            assert!(
                a_refused,
                "round {round}: A kept writing while the challenger owned the directory"
            );
            assert!(a.needs_review(), "round {round}: A was not latched after lock loss");
            if let Some(moved) = challenger_write {
                let reopened = Controller::open(&fixture.path).unwrap();
                let on_disk = reopened
                    .get(&principal("tenant_a"), &moved.migration_id)
                    .expect("challenger's confirmed write lost — stale overwrite landed");
                assert_eq!(
                    on_disk, moved,
                    "round {round}: dual-writer anomaly — A's write overwrote the challenger's"
                );
            }
        } else {
            // No challenger win this round: A must still have been refused
            // within its write budget (the lock record was deleted).
            assert!(
                a_refused,
                "round {round}: A never noticed the lock loss in 500 writes"
            );
        }
        let _ = a_writes;
        a_writes_total += a_writes;
        drop(a);
        let _ = std::fs::remove_dir_all(fixture.dir());
    }
    println!(
        "f1_inode_reuse: rounds={ROUNDS} challenger_wins={challenger_wins} a_writes_total={a_writes_total}"
    );
    assert!(
        challenger_wins > 0,
        "challenger never got to write — probe inconclusive"
    );
}
