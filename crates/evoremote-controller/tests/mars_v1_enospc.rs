//! Mars V1 real-ENOSPC verification (docs/26-mars-v1-verification.md).
//!
//! Runs ONLY when `EVOREMOTE_MARS_ENOSPC_DATA_DIR` points at a small,
//! fill-able filesystem mounted for this test (e.g. a docker-managed tmpfs
//! `--tmpfs /mnt/enospc-test:rw,size=8m`, or a small loopback ext4 inside a
//! privileged container). The test is `#[ignore]`d by default so the normal
//! workspace suite is unchanged.
//!
//! Verified sequence (all against REAL kernel ENOSPC, no mocks):
//!  1. healthy daemon on the small fs; several successful state persists;
//!  2. fill the filesystem to 100%;
//!  3. a persist-requiring write => HTTP 503 `persistence_failed`
//!     (fail-closed), `blocked` latched;
//!  4. further writes => 503 `service_blocked` (no false success);
//!  5. GET /v1/alerts readable while blocked: in-memory alert with
//!     reason=state_persist_failed; on-disk state file unchanged (the failed
//!     candidate was never applied);
//!  6. capacity restored (filler removed) => writes STILL 503 (latch survives
//!     recovery; reopen is the only way out);
//!  7. alert ack (idempotent) writes the Ack line to `failure-audit.jsonl`
//!     (0600) once space exists; the Alert line itself is best-effort and is
//!     dropped when the fs was 100% full at failure time (docs/23 §4
//!     predicted exactly this; this probe confirms it with real ENOSPC);
//!  8. reopen on the same data dir => blocked reset, state intact, failed
//!     writes absent, and a new write succeeds (real success only after
//!     reopen).
//!
//! Evidence: each step prints a `[MARS-V1-ENOSPC] ...` line (run with
//! --nocapture); the orchestrating script archives stdout with timestamps.
//!
//! Environment knobs (see docs/26 §4):
//! * `EVOREMOTE_MARS_ENOSPC_DATA_DIR` — the small fill-able mount (required).
//! * `EVOREMOTE_MARS_ENOSPC_RUN_ID` — label stamped into the evidence lines.
//! * `EVOREMOTE_MARS_ENOSPC_HEALTHY_ROUNDS` — migration creates before the
//!   fill (default 12; use ~300 on ext4 so the state exceeds ext4's small
//!   post-fill floor of journal/metadata-reserved blocks).
//! * `EVOREMOTE_MARS_ENOSPC_DROP_TMP` — set (any value) to remove the staged
//!   `.scratch-*/authority.json.tmp` before the trigger write. On ext4 the
//!   persist's truncate of a previously written tmp would refund enough space
//!   to complete; a stale/absent tmp (the post-crash reality) defeats that
//!   refund so the ENOSPC hits the state write itself.

use evoremote_controller::daemon::{DaemonConfig, RunningDaemon};
use evoremote_controller::production::{ProductionLimits, ProductionPolicy};
use evoremote_controller::session_portability::sha256_hex;
use evoremote_protocol::{TenantId, WireError};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const POLICY_VERSION: u64 = 7;
const IMAGE_DIGEST_SEED: &str = "evoremote-mars-v1-enospc-image";

fn id<T: TryFrom<String, Error = WireError>>(value: &str) -> T {
    T::try_from(value.to_owned()).unwrap_or_else(|error| panic!("invalid id {value}: {error}"))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn note(step: &str, detail: &str) {
    println!("[MARS-V1-ENOSPC] ts_ms={} step={} {}", now_ms(), step, detail);
}

struct Resp {
    status: u16,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|err| panic!("response not json ({}): {err}: {}", self.status, self.body))
    }
}

fn http(addr: SocketAddr, method: &str, target: &str, token: Option<&str>, body: &[u8]) -> Resp {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, rest) = text.split_once("\r\n\r\n").expect("http response framing");
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    Resp { status, body: rest.to_owned() }
}

fn post_json(addr: SocketAddr, target: &str, token: &str, body: Value) -> Resp {
    let bytes = serde_json::to_vec(&body).unwrap();
    http(addr, "POST", target, Some(token), &bytes)
}

fn envelope(
    serial: u64,
    task_id: Option<&str>,
    migration_id: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> Value {
    json!({
        "protocol_version": 1,
        "request_id": format!("enospc-req-{serial}"),
        "task_id": task_id,
        "migration_id": migration_id,
        "idempotency_key": key,
        "body": body,
    })
}

/// One migration-create POST; `label` is embedded consistently in the
/// envelope (task/migration/key) and the body so ids line up.
fn migration_post(addr: SocketAddr, token: &str, serial: u64, label: &str) -> Resp {
    let body = json!({
        "task_id": format!("{label}-task"),
        "execution_id": format!("{label}-exec"),
        "migration_id": format!("{label}-mig"),
        "source_runner_id": format!("{label}-src"),
        "source_attempt_id": format!("{label}-src-a"),
        "source_epoch": 1,
        "target_runner_id": format!("{label}-tgt"),
        "target_attempt_id": format!("{label}-tgt-a"),
        "platform_instance_id": "mars-v1-plat",
        "image_digest": format!(
            "sha256:{}",
            sha256_hex(format!("{IMAGE_DIGEST_SEED}-{serial}").as_bytes())
        ),
        "policy_version": POLICY_VERSION,
    });
    post_json(
        addr,
        "/v1/migrations",
        token,
        envelope(
            serial,
            Some(&format!("{label}-task")),
            Some(&format!("{label}-mig")),
            Some(&format!("{label}-create")),
            body,
        ),
    )
}

fn fill_until_enospc(dir: &Path) -> u64 {
    // 64 KiB chunks until the filesystem refuses; returns bytes written.
    let filler = dir.join("mars-v1-filler.bin");
    let mut file = std::fs::File::create(&filler).expect("create filler");
    let chunk = vec![0u8; 64 * 1024];
    let mut written: u64 = 0;
    loop {
        match file.write(&chunk) {
            Ok(n) if n > 0 => written += n as u64,
            Ok(_) => break,
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::StorageFull,
                    "expected ENOSPC while filling, got {error}"
                );
                break;
            }
        }
    }
    let _ = file.sync_all();
    written
}

fn fs_free_bytes(dir: &Path) -> u64 {
    // statvfs(2) via libc (the controller crate already links libc).
    let mut path_bytes = dir.as_os_str().as_encoded_bytes().to_vec();
    path_bytes.push(0);
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(path_bytes.as_ptr() as *const libc::c_char, &mut stat) };
    assert_eq!(rc, 0, "statvfs({}) failed", dir.display());
    (stat.f_bfree as u64) * (stat.f_frsize as u64)
}

#[test]
#[ignore = "requires a small fill-able fs: set EVOREMOTE_MARS_ENOSPC_DATA_DIR (see docs/26)"]
fn real_enospc_persist_failure_is_fail_closed_latches_and_recovers() {
    let root = std::env::var("EVOREMOTE_MARS_ENOSPC_DATA_DIR")
        .expect("EVOREMOTE_MARS_ENOSPC_DATA_DIR must point at a small fill-able mount");
    let root = PathBuf::from(root);
    let data_dir = root.join("enospc-data");
    let state_path = data_dir.join("authority.json");
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir).expect("create data dir");
    let run_id = std::env::var("EVOREMOTE_MARS_ENOSPC_RUN_ID").unwrap_or_else(|_| "run".to_owned());
    note(
        "start",
        &format!(
            "run_id={} data_dir={} initial_free_bytes={}",
            run_id,
            data_dir.display(),
            fs_free_bytes(&root)
        ),
    );

    // 2. Grow authoritative state with successful persists. When more than
    // the default per-tenant active-migration quota (64) is requested, raise
    // the quota via the supported production-policy knob (validated: 1..
    // MAX_TENANT_LIMIT) so the growth phase is product-legal.
    let healthy_rounds: u64 = std::env::var("EVOREMOTE_MARS_ENOSPC_HEALTHY_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let policy = ProductionPolicy {
        limits: ProductionLimits {
            max_active_migrations_per_tenant: healthy_rounds as usize + 8,
            max_active_tasks_per_tenant: healthy_rounds as usize + 8,
        },
        ..ProductionPolicy::default()
    };
    let token = "mars-enospc-token".to_owned();
    let tenant: TenantId = id("tenant-a");
    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let mut config = DaemonConfig::loopback(&state_path)
        .with_production_policy(policy)
        .expect("production policy valid");
    config.add_device_token(&token, tenant.clone(), id("device-a"), id("user-a"));
    {
        let clock = clock.clone();
        config = config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)));
    }
    let daemon = RunningDaemon::start(config).expect("start daemon");
    let addr = daemon.addr();
    note("daemon-started", &format!("addr={addr} state={}", state_path.display()));

    // 1. Baseline: not blocked, empty alerts.
    let initial = http(addr, "GET", "/v1/alerts", Some(&token), &[]);
    assert_eq!(initial.status, 200);
    assert_eq!(initial.json()["blocked"], false);
    assert_eq!(initial.json()["total"], 0);
    note("baseline", "GET /v1/alerts 200 blocked=false total=0");

    // 2. Grow authoritative state with successful persists.
    let healthy_rounds: u64 = std::env::var("EVOREMOTE_MARS_ENOSPC_HEALTHY_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    for serial in 1..=healthy_rounds {
        let label = format!("healthy-{serial}");
        let resp = migration_post(addr, &token, serial, &label);
        assert_eq!(resp.status, 200, "healthy create {serial}: {}", resp.body);
    }
    let state_bytes_before = std::fs::metadata(&state_path).expect("state file exists").len();
    let state_text_before = std::fs::read_to_string(&state_path).unwrap();
    assert!(state_text_before.contains("healthy-1-mig"));
    note(
        "healthy-persists",
        &format!("rounds={healthy_rounds} state_bytes={state_bytes_before}"),
    );

    // 3. Fill the filesystem until the kernel refuses (real ENOSPC from here
    // on). tmpfs reaches exactly 0 free bytes; ext4 keeps a small floor
    // (journal/metadata reserve) even for root. The invariant that matters is
    // that the remaining space cannot hold the state file, so the next
    // persist cannot complete.
    let filler_bytes = fill_until_enospc(&root);
    let free_when_full = fs_free_bytes(&root);
    assert!(
        free_when_full < state_bytes_before,
        "free bytes after filling ({free_when_full}) must be below the state size \
         ({state_bytes_before}) so the next persist cannot fit"
    );
    // 3b. Optionally drop the staged tmp file from the scratch dir (a stale
    // tmp after a crash/cleanup no longer exists; this also removes the
    // truncate refund that persist would otherwise grant itself). Only used
    // for filesystems with a nonzero post-fill floor (ext4).
    let drop_tmp = std::env::var("EVOREMOTE_MARS_ENOSPC_DROP_TMP").is_ok();
    let mut dropped_tmps = 0u32;
    if drop_tmp {
        if let Ok(scratch_entries) = std::fs::read_dir(&data_dir) {
            for entry in scratch_entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(".scratch-") {
                    if let Ok(files) = std::fs::read_dir(entry.path()) {
                        for file in files.flatten() {
                            if file.file_name().to_string_lossy().ends_with(".tmp") {
                                if std::fs::remove_file(file.path()).is_ok() {
                                    dropped_tmps += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    note(
        "filled",
        &format!(
            "filler_bytes={filler_bytes} free_bytes={free_when_full} state_bytes={state_bytes_before} drop_tmp={drop_tmp} dropped_tmps={dropped_tmps}"
        ),
    );

    // 4. Persist-requiring write => 503 persistence_failed, blocked latched.
    let fail_label = format!("fail-{}", healthy_rounds + 1);
    let failed = migration_post(addr, &token, healthy_rounds + 1, &fail_label);
    assert_eq!(failed.status, 503, "expected 503, got: {}", failed.body);
    let failed_json = failed.json();
    assert_eq!(failed_json["code"], "persistence_failed");
    assert_eq!(failed_json["details"]["blocked"], true);
    note(
        "enospc-persist-failed",
        &format!(
            "http=503 code={} message_snip={:?} details.blocked=true",
            failed_json["code"],
            failed_json["message"].as_str().unwrap().chars().take(90).collect::<String>()
        ),
    );

    // 5. Further writes => 503 service_blocked (fail-closed latch).
    let latch_label = format!("latch-{}", healthy_rounds + 2);
    let latched = migration_post(addr, &token, healthy_rounds + 2, &latch_label);
    assert_eq!(latched.status, 503, "latched write: {}", latched.body);
    assert_eq!(latched.json()["code"], "service_blocked");
    assert_eq!(latched.json()["details"]["blocked"], true);
    note("enospc-latched", "http=503 code=service_blocked details.blocked=true");

    // 6. Read path stays available while blocked (in-memory alert queue).
    let alerts = http(addr, "GET", "/v1/alerts", Some(&token), &[]);
    assert_eq!(alerts.status, 200, "alerts while blocked: {}", alerts.body);
    let alerts_json = alerts.json();
    assert_eq!(alerts_json["blocked"], true);
    assert_eq!(alerts_json["total"], 1);
    assert_eq!(alerts_json["unacknowledged"], 1);
    assert_eq!(alerts_json["alerts"][0]["reason"], "state_persist_failed");
    let alert_id = alerts_json["alerts"][0]["alert_id"].as_str().unwrap().to_owned();
    let alert_occurred = alerts_json["alerts"][0]["occurred_at_unix_ms"].as_u64().unwrap();
    note(
        "alert-visible",
        &format!(
            "blocked=true total=1 unack=1 reason=state_persist_failed alert_id={alert_id} occurred_at={alert_occurred}"
        ),
    );

    // 7. On-disk state is unchanged by the failed write (no partial apply).
    let state_bytes_after = std::fs::metadata(&state_path).expect("state file still exists").len();
    let state_text_after = std::fs::read_to_string(&state_path).unwrap();
    assert_eq!(state_bytes_after, state_bytes_before, "state file size changed");
    assert!(!state_text_after.contains(&format!("{fail_label}-mig")), "failed migration leaked into state");
    assert!(!state_text_after.contains(&format!("{latch_label}-mig")), "latched migration leaked into state");
    note(
        "state-unchanged",
        &format!("state_bytes={state_bytes_after} failed_writes_absent=true"),
    );

    // 8. Best-effort audit channel: with the fs 100% full the Alert line is
    // dropped by design (`let _ =` in record_persistence_failure). Confirm and
    // record honestly.
    let audit_path = data_dir.join("failure-audit.jsonl");
    let audit_at_failure = std::fs::read_to_string(&audit_path).unwrap_or_default();
    let alert_line_written = audit_at_failure.contains("\"event\":\"alert\"");
    note(
        "audit-at-failure",
        &format!(
            "audit_file_exists={} alert_line_written={alert_line_written} (best-effort channel; docs/23 §4 prediction)",
            audit_path.exists()
        ),
    );

    // 9. Recover capacity: remove the filler. Writes must STILL fail closed
    // (the latch survives recovery; no false success after space returns).
    std::fs::remove_file(root.join("mars-v1-filler.bin")).expect("remove filler");
    let free_after_recovery = fs_free_bytes(&root);
    assert!(free_after_recovery > 0, "filler removal should free space");
    let recovery_label = format!("recovery-{}", healthy_rounds + 3);
    let still_blocked = migration_post(addr, &token, healthy_rounds + 3, &recovery_label);
    assert_eq!(still_blocked.status, 503, "post-recovery write: {}", still_blocked.body);
    assert_eq!(still_blocked.json()["code"], "service_blocked");
    note(
        "recovery-still-blocked",
        &format!(
            "free_bytes_restored={free_after_recovery} http=503 code=service_blocked (latch requires reopen)"
        ),
    );

    // 10. Ack the alert now that space exists (idempotent); blocked stays true.
    let ack1 = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        &token,
        envelope(9001, None, None, None, json!({})),
    );
    assert_eq!(ack1.status, 200, "ack1: {}", ack1.body);
    assert_eq!(ack1.json()["replayed"], false);
    assert_eq!(ack1.json()["blocked"], true);
    assert_eq!(ack1.json()["alert"]["acknowledged"], true);
    let ack2 = post_json(
        addr,
        &format!("/v1/alerts/{alert_id}/ack"),
        &token,
        envelope(9002, None, None, None, json!({})),
    );
    assert_eq!(ack2.status, 200, "ack2: {}", ack2.body);
    assert_eq!(ack2.json()["replayed"], true);
    note("alert-ack", "ack1=200 replayed=false ack2=200 replayed=true blocked=true (idempotent)");

    // 11. The Ack line lands in failure-audit.jsonl (0600) once space exists.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap_or_default();
    assert!(audit_text.contains(&alert_id), "ack line missing: {audit_text}");
    let mode = std::fs::metadata(&audit_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "failure-audit.jsonl should be 0600, got {mode:o}");
    let ack_line_count = audit_text.lines().filter(|l| l.contains("\"event\":\"ack\"")).count();
    note(
        "audit-after-recovery",
        &format!(
            "ack_lines={ack_line_count} mode=0600 alert_line_written_earlier={alert_line_written}"
        ),
    );

    // 12. Drop the daemon and reopen the same data dir.
    drop(daemon);
    let mut reopen_config = DaemonConfig::loopback(&state_path)
        .with_production_policy(ProductionPolicy {
            limits: ProductionLimits {
                max_active_migrations_per_tenant: healthy_rounds as usize + 8,
                max_active_tasks_per_tenant: healthy_rounds as usize + 8,
            },
            ..ProductionPolicy::default()
        })
        .expect("production policy valid");
    reopen_config.add_device_token(&token, tenant.clone(), id("device-a"), id("user-a"));
    {
        let clock = clock.clone();
        reopen_config = reopen_config.with_clock(Box::new(move || clock.load(Ordering::SeqCst)));
    }
    let daemon2 = RunningDaemon::start(reopen_config).expect("reopen daemon");
    let addr2 = daemon2.addr();

    // 12a. Blocked is reset by reopen, failed writes never applied.
    let reopened = http(addr2, "GET", "/v1/alerts", Some(&token), &[]);
    assert_eq!(reopened.status, 200, "reopen alerts: {}", reopened.body);
    let reopened_json = reopened.json();
    assert_eq!(reopened_json["blocked"], false, "blocked must reset on reopen");
    note(
        "reopen-alerts",
        &format!(
            "blocked=false total={} (alerts reloaded from failure-audit.jsonl; alert_line_written_earlier={alert_line_written})",
            reopened_json["total"]
        ),
    );
    let state_text_reopened = std::fs::read_to_string(&state_path).unwrap();
    assert!(!state_text_reopened.contains(&format!("{fail_label}-mig")));
    assert!(!state_text_reopened.contains(&format!("{latch_label}-mig")));
    assert!(!state_text_reopened.contains(&format!("{recovery_label}-mig")));
    assert!(state_text_reopened.contains("healthy-1-mig"));
    note(
        "reopen-state",
        "failed/latched/recovery migrations absent; pre-failure healthy state intact",
    );

    // 12b. Real success after reopen: a fresh write persists.
    let after_label = format!("after-{}", healthy_rounds + 4);
    let ok = migration_post(addr2, &token, healthy_rounds + 4, &after_label);
    assert_eq!(ok.status, 200, "post-reopen create: {}", ok.body);
    let state_text_final = std::fs::read_to_string(&state_path).unwrap();
    assert!(state_text_final.contains(&format!("{after_label}-mig")));
    note(
        "reopen-write-succeeds",
        &format!(
            "http=200 new_migration_persisted=true state_bytes={}",
            state_text_final.len()
        ),
    );
    note("done", "real-ENOSPC fail-closed/latch/recovery sequence complete");
    drop(daemon2);
    let _ = std::fs::remove_dir_all(&data_dir);
}
