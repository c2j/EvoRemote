mod common;

use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use evoremote_controller::daemon::{DaemonConfig, RunningDaemon};
use evoremote_protocol::TenantId;
use evoremote_runner::{AttemptStart, Runner, RunnerError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProbeSetup {
    flow: Flow,
    workspace: String,
    state_dir: String,
    reverse_migration_id: String,
    reverse_credential: Value,
    forward_intent_id: String,
    runner_effects_count: usize,
    runner_attempt_state: String,
    pre_restart_audit: Value,
    authority_sha256_after_reverse: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RunnerChildResult {
    runner_pid: u32,
    rejected_code: Option<String>,
    other_error: Option<String>,
    frozen: bool,
    freeze_reason: Option<String>,
    attempt_state: Option<String>,
    effects: usize,
    audits: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReplayReport {
    old_token_freeze_report_status: u16,
    old_token_freeze_report_code: String,
    old_token_dispatch_status: u16,
    old_token_dispatch_code: String,
    new_token_changed: bool,
    claim_status: u16,
    claim_code: String,
    ack_status: u16,
    ack_code: String,
    dispatch_status: u16,
    dispatch_code: String,
    event_status: u16,
    event_code: String,
    cancel_status_status: u16,
    cancel_status_code: String,
    reconcile_status: u16,
    reconcile_code: String,
    forward_credential_status: u16,
    forward_credential_code: String,
    reverse_credential_status: u16,
    reverse_credential_code: String,
    task_execution_epoch: u64,
    active_fenced_epochs: Value,
    pre_restart_audit_persisted: bool,
    old_epoch_event_absent: bool,
    runner_child: Option<RunnerChildResult>,
}

fn setup_reverse_committed(
    addr: SocketAddr,
    env: &TestEnv,
    state_dir: &Path,
    prefix: &str,
) -> ProbeSetup {
    let flow = create_flow(addr, prefix, "one", true);
    let mut runner = open_runner(addr, &flow, env, state_dir.to_path_buf());
    let info = match runner
        .begin_attempt(begin_request(&flow))
        .expect("begin attempt")
    {
        AttemptStart::Running(info) => info,
        other => panic!("expected running attempt, got {other:?}"),
    };
    let workspace = PathBuf::from(&info.workspace);
    let prompt = runner.run_prompt().expect("run prompt");
    assert_eq!(prompt.stop_reason.as_deref(), Some("end_turn"));
    let result = runner.finish_attempt().expect("finish attempt");
    assert_eq!(result.execution_epoch, 2);
    let bundle = runner.export_reverse_bundle().expect("export reverse bundle");
    assert_eq!(bundle["quiescent"], true);
    let effects_count = runner.store().effects().len();
    let attempt_state = runner
        .store()
        .attempt()
        .map(|attempt| format!("{:?}", attempt.state))
        .unwrap_or_else(|| "none".to_string());

    let reverse_package = reverse_package_from_bundle(prefix, &bundle);
    let rv_migration_id = format!("rv-{prefix}-mig");
    let rv_runner_id = format!("rv-{prefix}-desk-runner");
    let rv_attempt_id = format!("rv-{prefix}-desk-attempt");
    let rv_platform_id = format!("rv-{prefix}-desk-platform");
    let reverse = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/reverse-migrations", flow.task_id),
        control_envelope(
            json!({
                "migration_id": rv_migration_id,
                "target_runner_id": rv_runner_id,
                "target_attempt_id": rv_attempt_id,
                "platform_instance_id": rv_platform_id,
                "image_digest": digest("image-v1"),
                "policy_version": POLICY_VERSION,
            }),
            Some(&format!("reverse-create-{prefix}")),
            Some(&flow.task_id),
            Some(&rv_migration_id),
            Some(&flow.execution_id),
        ),
    );
    reverse.assert_ok();
    let rv_manifest_digest = upload_package(addr, &rv_migration_id, &reverse_package);
    let validate = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{rv_migration_id}/validate"),
        control(json!({}), None),
    );
    validate.assert_ok();
    let reverse_credential = validate.json["ready_credential"].clone();
    assert!(reverse_credential.is_object(), "{}", validate.text);
    let (grant_id, grant_version) = issue_grant_req(
        addr,
        &flow.task_id,
        &rv_migration_id,
        &format!("{prefix}-rv"),
    );
    let release = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{rv_migration_id}/source-release"),
        control(
            json!({
                "source_runner_id": flow.target_runner_id,
                "source_epoch": 2,
                "manifest_digest": rv_manifest_digest,
                "stop_proof_digest": proof(&format!("{prefix}-rv-stop")),
            }),
            Some(&format!("reverse-release-{prefix}")),
        ),
    );
    release.assert_ok();
    let commit = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{rv_migration_id}/commit"),
        control_envelope(
            json!({
                "ready_credential": reverse_credential,
                "grant_id": grant_id,
                "grant_version": grant_version
            }),
            Some(&format!("reverse-commit-{prefix}")),
            None,
            None,
            None,
        ),
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    assert_eq!(commit.json["migration"]["owner"]["kind"], "local_runner");
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["execution_epoch"], 3);
    assert_eq!(
        task.json["task"]["active_fenced_epochs"],
        json!([1, 2])
    );
    let forward_view = get_migration(addr, &flow.migration_id);
    forward_view.assert_ok();
    let forward_intent_id = forward_view.json["migration"]["start_intent"]["intent_id"]
        .as_str()
        .expect("forward start intent")
        .to_owned();
    let audit = get_audit(addr);
    let pre_restart_audit = audit
        .iter()
        .rev()
        .find(|record| record["operation"] == "commit" && record["outcome"] == "applied")
        .cloned()
        .expect("commit applied audit record");
    let authority_bytes = fs::read(env.data_path()).expect("read authority.json");
    let authority_sha256_after_reverse = sha256_prefixed(&authority_bytes);
    drop(runner);

    ProbeSetup {
        flow,
        workspace: workspace.to_string_lossy().into_owned(),
        state_dir: state_dir.to_string_lossy().into_owned(),
        reverse_migration_id: rv_migration_id,
        reverse_credential,
        forward_intent_id,
        runner_effects_count: effects_count,
        runner_attempt_state: attempt_state,
        pre_restart_audit,
        authority_sha256_after_reverse,
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_rejections(
    addr: SocketAddr,
    flow: &Flow,
    setup: &ProbeSetup,
    old_token: &str,
    active_token: &str,
    new_token_changed: bool,
    tag: &str,
) -> ReplayReport {
    let old_freeze = internal_get(
        addr,
        old_token,
        &format!("/internal/runners/{}/freeze-report", flow.target_runner_id),
    );
    old_freeze.assert_error(401, "runner_credential_rejected");
    let old_dispatch = dispatch_req(
        addr,
        old_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        &format!("op-old-token-{tag}"),
        "terminal_command",
    );
    old_dispatch.assert_error(401, "runner_credential_rejected");

    let claim = claim_start_req(
        addr,
        active_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    claim.assert_error(409, "epoch_fenced");
    let ack = ack_start_req(
        addr,
        active_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &setup.forward_intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    );
    ack.assert_error(409, "epoch_fenced");
    let dispatch = dispatch_req(
        addr,
        active_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        &format!("op-old-epoch-{tag}"),
        "terminal_command",
    );
    dispatch.assert_error(409, "epoch_fenced");
    let event_type = format!("old_epoch_after_restart_{tag}");
    let event = internal_post(
        addr,
        active_token,
        &format!("/internal/runners/{}/events", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_id": flow.execution_id,
            "attempt_id": flow.target_attempt_id,
            "execution_epoch": 2,
            "event_type": event_type,
            "payload": {"late": true},
        }),
    );
    event.assert_error(409, "epoch_fenced");
    let cancel = internal_post(
        addr,
        active_token,
        &format!("/internal/runners/{}/cancel-status", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "status": "acknowledged",
        }),
    );
    cancel.assert_error(409, "epoch_fenced");
    let reconcile = reconcile_req(
        addr,
        active_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
    );
    reconcile.assert_error(409, "epoch_fenced");

    let forward_replay = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({"ready_credential": flow.ready_credential}),
            Some(&format!("replay-forward-{tag}")),
            None,
            None,
            None,
        ),
    );
    forward_replay.assert_error(409, "credential_replayed");
    let reverse_replay = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", setup.reverse_migration_id),
        control_envelope(
            json!({"ready_credential": setup.reverse_credential}),
            Some(&format!("replay-reverse-{tag}")),
            None,
            None,
            None,
        ),
    );
    reverse_replay.assert_error(409, "credential_replayed");

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    let task_execution_epoch = task.json["task"]["execution_epoch"]
        .as_u64()
        .expect("task epoch");
    let active_fenced_epochs = task.json["task"]["active_fenced_epochs"].clone();
    assert_eq!(task_execution_epoch, 3);
    assert_eq!(active_fenced_epochs, json!([1, 2]));
    let audit = get_audit(addr);
    let pre_restart_audit_persisted = audit
        .iter()
        .any(|record| record == &setup.pre_restart_audit);
    assert!(
        pre_restart_audit_persisted,
        "pre-restart commit audit must survive restart"
    );
    for (operation, outcome) in [
        ("claim_start", "rejected:epoch_fenced"),
        ("ack_start", "rejected:epoch_fenced"),
        ("dispatch", "rejected:epoch_fenced"),
        ("report_event", "rejected:epoch_fenced"),
        ("report_cancel_status", "rejected:epoch_fenced"),
        ("reconcile", "rejected:epoch_fenced"),
    ] {
        assert!(
            audit_has(addr, operation, outcome),
            "missing post-restart audit {operation} {outcome}"
        );
    }
    let events = task_events(addr, &flow.task_id);
    let old_epoch_event_absent = !events
        .iter()
        .any(|record| record["type"] == event_type || record.to_string().contains(&event_type));
    assert!(old_epoch_event_absent, "old epoch event must not enter task stream");

    ReplayReport {
        old_token_freeze_report_status: old_freeze.status,
        old_token_freeze_report_code: old_freeze.code().to_owned(),
        old_token_dispatch_status: old_dispatch.status,
        old_token_dispatch_code: old_dispatch.code().to_owned(),
        new_token_changed,
        claim_status: claim.status,
        claim_code: claim.code().to_owned(),
        ack_status: ack.status,
        ack_code: ack.code().to_owned(),
        dispatch_status: dispatch.status,
        dispatch_code: dispatch.code().to_owned(),
        event_status: event.status,
        event_code: event.code().to_owned(),
        cancel_status_status: cancel.status,
        cancel_status_code: cancel.code().to_owned(),
        reconcile_status: reconcile.status,
        reconcile_code: reconcile.code().to_owned(),
        forward_credential_status: forward_replay.status,
        forward_credential_code: forward_replay.code().to_owned(),
        reverse_credential_status: reverse_replay.status,
        reverse_credential_code: reverse_replay.code().to_owned(),
        task_execution_epoch,
        active_fenced_epochs,
        pre_restart_audit_persisted,
        old_epoch_event_absent,
        runner_child: None,
    }
}

fn evidence_dir() -> Option<String> {
    env_var("EV_M1_PROBE_EVIDENCE_DIR")
}

fn write_evidence_file(dir: &Path, name: &str, bytes: &[u8]) {
    let tmp = dir.join(format!("{name}.tmp"));
    fs::write(&tmp, bytes).expect("write evidence tmp");
    fs::rename(&tmp, dir.join(name)).expect("publish evidence");
}

/// Dump one probe phase to `EV_M1_PROBE_EVIDENCE_DIR` so real-machine runs
/// keep raw rejection evidence on disk: the replay report (response codes),
/// the full audit trail, the task view, the task event stream, the persisted
/// authority hash, and wall-clock metadata. No-op without the env var, so
/// normal `cargo test` behavior is unchanged.
fn dump_probe_evidence(
    evidence_root: &str,
    tag: &str,
    addr: SocketAddr,
    flow: &Flow,
    data_path: &Path,
    report: &Value,
) {
    let dir = PathBuf::from(evidence_root);
    fs::create_dir_all(&dir).expect("create evidence dir");
    let wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_millis();
    write_evidence_file(
        &dir,
        &format!("{tag}-replay-report.json"),
        &serde_json::to_vec_pretty(report).expect("serialize replay report"),
    );
    write_evidence_file(
        &dir,
        &format!("{tag}-audit.json"),
        &serde_json::to_vec_pretty(&get_audit(addr)).expect("serialize audit"),
    );
    let task = get_task(addr, &flow.task_id);
    write_evidence_file(
        &dir,
        &format!("{tag}-task.json"),
        &serde_json::to_vec_pretty(&task.json).expect("serialize task"),
    );
    write_evidence_file(
        &dir,
        &format!("{tag}-task-events.json"),
        &serde_json::to_vec_pretty(&task_events(addr, &flow.task_id)).expect("serialize events"),
    );
    if let Ok(bytes) = fs::read(data_path) {
        write_evidence_file(
            &dir,
            &format!("{tag}-authority-sha256.txt"),
            format!("{}\n", sha256_prefixed(&bytes)).as_bytes(),
        );
    }
    let meta = json!({
        "tag": tag,
        "wall_clock_unix_ms": wall_ms,
        "controller_addr": addr.to_string(),
        "test_pid": std::process::id(),
    });
    write_evidence_file(
        &dir,
        &format!("{tag}-meta.json"),
        &serde_json::to_vec_pretty(&meta).expect("serialize meta"),
    );
    println!(
        "M1_RESTART_PROBE_EVIDENCE tag={tag} dir={}",
        dir.display()
    );
}

fn dump_setup_summary(
    evidence_root: &str,
    tag: &str,
    addr: SocketAddr,
    setup: &ProbeSetup,
    data_path: &Path,
) {
    let summary = json!({
        "task_id": setup.flow.task_id,
        "migration_id": setup.flow.migration_id,
        "reverse_migration_id": setup.reverse_migration_id,
        "forward_intent_id": setup.forward_intent_id,
        "runner_effects_count": setup.runner_effects_count,
        "runner_attempt_state": setup.runner_attempt_state,
        "pre_restart_audit": setup.pre_restart_audit,
        "authority_sha256_after_reverse": setup.authority_sha256_after_reverse,
    });
    dump_probe_evidence(evidence_root, tag, addr, &setup.flow, data_path, &summary);
}

fn run_runner_child(
    addr: SocketAddr,
    flow: &Flow,
    state_dir: &Path,
    token: &str,
    clock_ms: u64,
    work_dir: &Path,
    tag: &str,
) -> RunnerChildResult {
    let flow_path = work_dir.join(format!("flow-{tag}.json"));
    let result_path = work_dir.join(format!("runner-result-{tag}.json"));
    let _ = fs::remove_file(&result_path);
    fs::write(&flow_path, serde_json::to_vec_pretty(flow).expect("serialize flow"))
        .expect("write flow file");
    let exe = std::env::current_exe().expect("current exe");
    let output = Command::new(exe)
        .args(["--exact", "m1_restart_probe_child_runner", "--nocapture"])
        .env_remove("EV_M1_PROBE_MODE")
        .env("EV_M1_PROBE_CHILD", "runner")
        .env("EV_M1_PROBE_FLOW", &flow_path)
        .env("EV_M1_PROBE_RESULT", &result_path)
        .env("EV_M1_PROBE_ADDR", addr.to_string())
        .env("EV_M1_PROBE_TOKEN", token)
        .env("EV_M1_PROBE_RUNNER_STATE", state_dir)
        .env("EV_M1_PROBE_CLOCK", clock_ms.to_string())
        .output()
        .expect("spawn runner child");
    assert!(
        output.status.success(),
        "runner child failed: status={:?} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = fs::read_to_string(&result_path).unwrap_or_else(|error| {
        panic!(
            "read runner child result {}: {error}; stdout={}",
            result_path.display(),
            String::from_utf8_lossy(&output.stdout)
        )
    });
    serde_json::from_str(&text).expect("parse runner child result")
}

struct ControllerChild {
    child: Option<Child>,
}

impl ControllerChild {
    fn spawn(data_path: &Path, port_file: &Path, clock_ms: u64) -> (Self, SocketAddr) {
        let _ = fs::remove_file(port_file);
        let exe = std::env::current_exe().expect("current exe");
        let child = Command::new(exe)
            .args([
                "--exact",
                "m1_restart_probe_child_controller",
                "--nocapture",
            ])
            .env_remove("EV_M1_PROBE_MODE")
            .env("EV_M1_PROBE_CHILD", "controller")
            .env("EV_M1_PROBE_DATA", data_path)
            .env("EV_M1_PROBE_PORT_FILE", port_file)
            .env("EV_M1_PROBE_CLOCK", clock_ms.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn controller child");
        let addr = wait_for_port_file(port_file);
        (Self { child: Some(child) }, addr)
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("controller child alive").id()
    }

    fn kill9_and_wait(&mut self) -> ExitStatus {
        let mut child = self.child.take().expect("controller child alive");
        child.kill().expect("kill controller child");
        let status = child.wait().expect("wait controller child");
        assert_eq!(
            status.signal(),
            Some(9),
            "controller child must be killed by SIGKILL, status={status:?}"
        );
        status
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ControllerChild {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_for_port_file(path: &Path) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(port) = text.trim().parse::<u16>() {
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                    return addr;
                }
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "controller child did not become ready (port file {})",
                path.display()
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn m1_restart_probe_child_controller() {
    if env_var("EV_M1_PROBE_CHILD").as_deref() != Some("controller") {
        return;
    }
    let data_path = PathBuf::from(env_var("EV_M1_PROBE_DATA").expect("probe data path"));
    let port_file = PathBuf::from(env_var("EV_M1_PROBE_PORT_FILE").expect("probe port file"));
    let clock_ms: u64 = env_var("EV_M1_PROBE_CLOCK")
        .expect("probe clock")
        .parse()
        .expect("probe clock u64");
    let mut config = DaemonConfig::loopback(data_path);
    config.add_device_token(
        DEVICE_TOKEN,
        id::<TenantId>(TENANT),
        id("device-a"),
        id("user-a"),
    );
    config.add_pairing_token(PAIRING_TOKEN, id::<TenantId>(TENANT));
    let clock = Arc::new(AtomicU64::new(clock_ms));
    let clock_for_config = Arc::clone(&clock);
    let config = config.with_clock(Box::new(move || clock_for_config.load(Ordering::SeqCst)));
    let daemon = RunningDaemon::start(config).expect("start child controller");
    fs::write(&port_file, daemon.addr().port().to_string()).expect("write port file");
    let _daemon = daemon;
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

#[test]
fn m1_restart_probe_child_runner() {
    if env_var("EV_M1_PROBE_CHILD").as_deref() != Some("runner") {
        return;
    }
    let result_path = PathBuf::from(env_var("EV_M1_PROBE_RESULT").expect("probe result path"));
    let flow_path = PathBuf::from(env_var("EV_M1_PROBE_FLOW").expect("probe flow path"));
    let addr: SocketAddr = env_var("EV_M1_PROBE_ADDR")
        .expect("probe addr")
        .parse()
        .expect("probe addr socket");
    let token = env_var("EV_M1_PROBE_TOKEN").expect("probe token");
    let state_dir = PathBuf::from(env_var("EV_M1_PROBE_RUNNER_STATE").expect("probe runner state"));
    let clock_ms: u64 = env_var("EV_M1_PROBE_CLOCK")
        .expect("probe clock")
        .parse()
        .expect("probe clock u64");
    let flow: Flow = serde_json::from_str(
        &fs::read_to_string(&flow_path).expect("read probe flow file"),
    )
    .expect("parse probe flow");
    let clock_state = Arc::new(AtomicU64::new(clock_ms));
    let clock: evoremote_runner::state::Clock = {
        let clock_state = Arc::clone(&clock_state);
        Arc::new(move || clock_state.load(Ordering::SeqCst))
    };
    let mut config = runner_config(addr, &flow, state_dir, clock);
    config.runner_token = token;
    let mut runner = Runner::open(config).expect("open runner child");
    let outcome = runner.begin_attempt(begin_request(&flow));
    let (rejected_code, other_error) = match outcome {
        Ok(other) => (None, Some(format!("unexpected success: {other:?}"))),
        Err(RunnerError::Controller(error)) => (Some(error.code()), None),
        Err(other) => (None, Some(format!("{other:?}"))),
    };
    let store = runner.store();
    let result = RunnerChildResult {
        runner_pid: std::process::id(),
        rejected_code,
        other_error,
        frozen: store.is_frozen(),
        freeze_reason: store.freeze_reason(),
        attempt_state: store
            .attempt()
            .map(|attempt| format!("{:?}", attempt.state)),
        effects: store.effects().len(),
        audits: store.audits().len(),
    };
    fs::write(
        &result_path,
        serde_json::to_vec_pretty(&result).expect("serialize runner child result"),
    )
    .expect("write runner child result");
    assert_eq!(
        result.rejected_code.as_deref(),
        Some("epoch_fenced"),
        "runner child result={result:?}"
    );
    assert!(result.frozen, "runner child must latch frozen: {result:?}");
}

#[test]
fn m1_restart_probe_controller_kill9_and_runner_process_restart() {
    let env = TestEnv::new("restart-probe");
    fs::create_dir_all(&env.dir).expect("create test dir");
    let clock_ms = env.now();
    let port_file_1 = env.dir.join("controller-port-1.txt");
    let (mut first, addr) = ControllerChild::spawn(&env.data_path(), &port_file_1, clock_ms);
    let first_pid = first.pid();
    let state_dir = env.dir.join("runner-state");
    let setup = setup_reverse_committed(addr, &env, &state_dir, "rst");
    if let Some(root) = evidence_dir() {
        dump_setup_summary(&root, "setup", addr, &setup, &env.data_path());
    }

    // Form 1: controller daemon killed with SIGKILL and restarted on the same
    // persisted authority path; old process id and all old memory are gone.
    first.kill9_and_wait();
    let port_file_2 = env.dir.join("controller-port-2.txt");
    let (mut second, addr_after_restart) =
        ControllerChild::spawn(&env.data_path(), &port_file_2, clock_ms);
    assert_ne!(
        first_pid,
        second.pid(),
        "controller restart must use a new process"
    );
    let old_token = setup.flow.target_token.clone();
    let new_token = register_runner(addr_after_restart, &setup.flow.target_runner_id);
    assert_ne!(new_token, old_token);
    let form1 = replay_rejections(
        addr_after_restart,
        &setup.flow,
        &setup,
        &old_token,
        &new_token,
        true,
        "form1",
    );
    assert_eq!(form1.task_execution_epoch, 3);
    assert_eq!(form1.active_fenced_epochs, json!([1, 2]));
    assert!(form1.pre_restart_audit_persisted);
    assert!(form1.old_epoch_event_absent);
    if let Some(root) = evidence_dir() {
        dump_probe_evidence(
            &root,
            "form1",
            addr_after_restart,
            &setup.flow,
            &env.data_path(),
            &serde_json::to_value(&form1).expect("serialize form1 report"),
        );
    }

    // Form 2: Runner process restart from the persistent state directory.
    let child = run_runner_child(
        addr_after_restart,
        &setup.flow,
        Path::new(&setup.state_dir),
        &new_token,
        clock_ms,
        &env.dir,
        "form2",
    );
    assert_eq!(
        child.rejected_code.as_deref(),
        Some("epoch_fenced"),
        "runner child result={child:?}"
    );
    assert!(child.frozen, "runner child must latch frozen: {child:?}");
    assert_eq!(child.effects, setup.runner_effects_count, "{child:?}");
    assert_eq!(
        child.attempt_state.as_deref(),
        Some(setup.runner_attempt_state.as_str()),
        "{child:?}"
    );
    assert_eq!(
        child.freeze_reason.as_deref(),
        Some("controller_epoch_fenced"),
        "{child:?}"
    );
    let form2 = replay_rejections(
        addr_after_restart,
        &setup.flow,
        &setup,
        &old_token,
        &new_token,
        false,
        "form2",
    );
    assert_eq!(form2.task_execution_epoch, 3);
    assert_eq!(form2.active_fenced_epochs, json!([1, 2]));
    assert!(form2.pre_restart_audit_persisted);
    assert!(form2.old_epoch_event_absent);
    if let Some(root) = evidence_dir() {
        write_evidence_file(
            &PathBuf::from(&root),
            "form2-runner-child.json",
            &serde_json::to_vec_pretty(&child).expect("serialize form2 runner child"),
        );
        dump_probe_evidence(
            &root,
            "form2",
            addr_after_restart,
            &setup.flow,
            &env.data_path(),
            &serde_json::to_value(&form2).expect("serialize form2 report"),
        );
    }
    second.stop();
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AliveTokenReplayReport {
    old_token_freeze_report_status: u16,
    old_token_freeze_report_code: String,
    claim_status: u16,
    claim_code: String,
    ack_status: u16,
    ack_code: String,
    dispatch_status: u16,
    dispatch_code: String,
    event_status: u16,
    event_code: String,
    cancel_status_status: u16,
    cancel_status_code: String,
    reconcile_status: u16,
    reconcile_code: String,
    forward_credential_status: u16,
    forward_credential_code: String,
    reverse_credential_status: u16,
    reverse_credential_code: String,
    task_execution_epoch: u64,
    active_fenced_epochs: Value,
    pre_restart_audit_persisted: bool,
    old_epoch_event_absent: bool,
}

/// Mixed-order phase A: the controller was never restarted, so the original
/// runner credential is still valid (incarnation unchanged). Old-epoch start
/// messages and write requests must still be rejected by the persistent epoch
/// fence, and consumed credentials must stay consumed. Anchors that the
/// rejection authority is the fence, not credential invalidity.
fn alive_token_epoch_rejections(
    addr: SocketAddr,
    flow: &Flow,
    setup: &ProbeSetup,
    tag: &str,
) -> AliveTokenReplayReport {
    let old_token = flow.target_token.clone();
    // The old credential itself is alive: freeze report stays readable.
    let old_freeze = internal_get(
        addr,
        &old_token,
        &format!("/internal/runners/{}/freeze-report", flow.target_runner_id),
    );
    old_freeze.assert_ok();

    let claim = claim_start_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    claim.assert_error(409, "epoch_fenced");
    let ack = ack_start_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &setup.forward_intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    );
    ack.assert_error(409, "epoch_fenced");
    let dispatch = dispatch_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        &format!("op-alive-token-{tag}"),
        "terminal_command",
    );
    dispatch.assert_error(409, "epoch_fenced");
    let event_type = format!("old_epoch_alive_token_{tag}");
    let event = internal_post(
        addr,
        &old_token,
        &format!("/internal/runners/{}/events", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_id": flow.execution_id,
            "attempt_id": flow.target_attempt_id,
            "execution_epoch": 2,
            "event_type": event_type,
            "payload": {"late": true},
        }),
    );
    event.assert_error(409, "epoch_fenced");
    let cancel = internal_post(
        addr,
        &old_token,
        &format!("/internal/runners/{}/cancel-status", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "status": "acknowledged",
        }),
    );
    cancel.assert_error(409, "epoch_fenced");
    let reconcile = reconcile_req(
        addr,
        &old_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
    );
    reconcile.assert_error(409, "epoch_fenced");

    let forward_replay = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({"ready_credential": flow.ready_credential}),
            Some(&format!("replay-forward-alive-{tag}")),
            None,
            None,
            None,
        ),
    );
    forward_replay.assert_error(409, "credential_replayed");
    let reverse_replay = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", setup.reverse_migration_id),
        control_envelope(
            json!({"ready_credential": setup.reverse_credential}),
            Some(&format!("replay-reverse-alive-{tag}")),
            None,
            None,
            None,
        ),
    );
    reverse_replay.assert_error(409, "credential_replayed");

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    let task_execution_epoch = task.json["task"]["execution_epoch"]
        .as_u64()
        .expect("task epoch");
    let active_fenced_epochs = task.json["task"]["active_fenced_epochs"].clone();
    assert_eq!(task_execution_epoch, 3);
    assert_eq!(active_fenced_epochs, json!([1, 2]));
    let audit = get_audit(addr);
    let pre_restart_audit_persisted = audit
        .iter()
        .any(|record| record == &setup.pre_restart_audit);
    assert!(
        pre_restart_audit_persisted,
        "pre-restart commit audit must be present without any restart"
    );
    for (operation, outcome) in [
        ("claim_start", "rejected:epoch_fenced"),
        ("ack_start", "rejected:epoch_fenced"),
        ("dispatch", "rejected:epoch_fenced"),
        ("report_event", "rejected:epoch_fenced"),
        ("report_cancel_status", "rejected:epoch_fenced"),
        ("reconcile", "rejected:epoch_fenced"),
    ] {
        assert!(
            audit_has(addr, operation, outcome),
            "missing alive-token audit {operation} {outcome}"
        );
    }
    let events = task_events(addr, &flow.task_id);
    let old_epoch_event_absent = !events
        .iter()
        .any(|record| record["type"] == event_type || record.to_string().contains(&event_type));
    assert!(
        old_epoch_event_absent,
        "old epoch event must not enter task stream while the controller is up"
    );

    AliveTokenReplayReport {
        old_token_freeze_report_status: old_freeze.status,
        old_token_freeze_report_code: old_freeze.code().to_owned(),
        claim_status: claim.status,
        claim_code: claim.code().to_owned(),
        ack_status: ack.status,
        ack_code: ack.code().to_owned(),
        dispatch_status: dispatch.status,
        dispatch_code: dispatch.code().to_owned(),
        event_status: event.status,
        event_code: event.code().to_owned(),
        cancel_status_status: cancel.status,
        cancel_status_code: cancel.code().to_owned(),
        reconcile_status: reconcile.status,
        reconcile_code: reconcile.code().to_owned(),
        forward_credential_status: forward_replay.status,
        forward_credential_code: forward_replay.code().to_owned(),
        reverse_credential_status: reverse_replay.status,
        reverse_credential_code: reverse_replay.code().to_owned(),
        task_execution_epoch,
        active_fenced_epochs,
        pre_restart_audit_persisted,
        old_epoch_event_absent,
    }
}

/// Mixed restart order for the persistent fence probe: the Runner process
/// restarts from its persisted state directory and replays the old epoch
/// start while the original controller is still alive (form 2 first); only
/// afterwards is the controller daemon SIGKILLed and restarted (form 1).
/// Old-epoch traffic must be rejected at both points, the old runner
/// credential must be rejected only after the incarnation rotates, and the
/// authoritative state must stay unchanged across both phases.
#[test]
fn m1_restart_probe_mixed_order_form2_then_form1() {
    let env = TestEnv::new("restart-probe-mixed");
    fs::create_dir_all(&env.dir).expect("create test dir");
    let clock_ms = env.now();
    let port_file_1 = env.dir.join("controller-port-1.txt");
    let (mut first, addr) = ControllerChild::spawn(&env.data_path(), &port_file_1, clock_ms);
    let first_pid = first.pid();
    let state_dir = env.dir.join("runner-state");
    let setup = setup_reverse_committed(addr, &env, &state_dir, "mxo");
    if let Some(root) = evidence_dir() {
        dump_setup_summary(&root, "mixed-setup", addr, &setup, &env.data_path());
    }

    // Phase A (form 2 first): runner process restart against the live
    // controller, replaying the old epoch start with the original token.
    let original_token = setup.flow.target_token.clone();
    let child = run_runner_child(
        addr,
        &setup.flow,
        Path::new(&setup.state_dir),
        &original_token,
        clock_ms,
        &env.dir,
        "mixed-a",
    );
    assert_eq!(
        child.rejected_code.as_deref(),
        Some("epoch_fenced"),
        "runner child result={child:?}"
    );
    assert!(child.frozen, "runner child must latch frozen: {child:?}");
    assert_eq!(child.effects, setup.runner_effects_count, "{child:?}");
    assert_eq!(
        child.attempt_state.as_deref(),
        Some(setup.runner_attempt_state.as_str()),
        "{child:?}"
    );
    assert_eq!(
        child.freeze_reason.as_deref(),
        Some("controller_epoch_fenced"),
        "{child:?}"
    );
    let phase_a = alive_token_epoch_rejections(addr, &setup.flow, &setup, "mixed-a");
    if let Some(root) = evidence_dir() {
        write_evidence_file(
            &PathBuf::from(&root),
            "mixed-a-runner-child.json",
            &serde_json::to_vec_pretty(&child).expect("serialize mixed runner child"),
        );
        dump_probe_evidence(
            &root,
            "mixed-a",
            addr,
            &setup.flow,
            &env.data_path(),
            &serde_json::to_value(&phase_a).expect("serialize phase a"),
        );
    }

    // Phase B (form 1 after): SIGKILL the controller daemon, restart it on
    // the same persisted authority path, and replay with the rotated token.
    first.kill9_and_wait();
    let port_file_2 = env.dir.join("controller-port-2.txt");
    let (mut second, addr_after_restart) =
        ControllerChild::spawn(&env.data_path(), &port_file_2, clock_ms);
    assert_ne!(
        first_pid,
        second.pid(),
        "controller restart must use a new process"
    );
    let old_token = setup.flow.target_token.clone();
    let new_token = register_runner(addr_after_restart, &setup.flow.target_runner_id);
    assert_ne!(new_token, old_token);
    let phase_b = replay_rejections(
        addr_after_restart,
        &setup.flow,
        &setup,
        &old_token,
        &new_token,
        true,
        "mixed-b",
    );
    assert_eq!(phase_b.task_execution_epoch, 3);
    assert_eq!(phase_b.active_fenced_epochs, json!([1, 2]));
    assert!(phase_b.pre_restart_audit_persisted);
    assert!(phase_b.old_epoch_event_absent);
    if let Some(root) = evidence_dir() {
        dump_probe_evidence(
            &root,
            "mixed-b",
            addr_after_restart,
            &setup.flow,
            &env.data_path(),
            &serde_json::to_value(&phase_b).expect("serialize phase b"),
        );
    }
    second.stop();
}

#[test]
fn m1_restart_probe_container_setup() {
    if env_var("EV_M1_PROBE_MODE").as_deref() != Some("container_setup") {
        return;
    }
    let root = PathBuf::from(env_var("EV_M1_PROBE_ROOT").expect("probe root"));
    fs::create_dir_all(&root).expect("create probe root");
    let clock_ms: u64 = env_var("EV_M1_PROBE_CLOCK")
        .map(|value| value.parse().expect("probe clock u64"))
        .unwrap_or(1_700_000_000_000);
    let env = TestEnv {
        dir: root.clone(),
        clock: Arc::new(AtomicU64::new(clock_ms)),
        keep_dir: true,
    };
    let daemon = env.start();
    let addr = daemon.addr();
    let state_dir = root.join("runner-state");
    let setup = setup_reverse_committed(addr, &env, &state_dir, "rcp");

    fs::write(
        root.join("flow.json"),
        serde_json::to_vec_pretty(&setup.flow).expect("serialize flow"),
    )
    .expect("write flow.json");
    let state_json = serde_json::to_vec_pretty(&setup).expect("serialize setup");
    {
        let mut file = fs::File::create(root.join("state.json.tmp")).expect("create state tmp");
        file.write_all(&state_json).expect("write state tmp");
        file.sync_all().expect("sync state tmp");
    }
    fs::rename(root.join("state.json.tmp"), root.join("state.json")).expect("rename state.json");
    fs::copy(env.data_path(), root.join("authority-after-reverse.json"))
        .expect("copy authority snapshot");
    let ready = json!({
        "pid": std::process::id(),
        "port": addr.port(),
        "authority_sha256": setup.authority_sha256_after_reverse,
        "state_sha256": sha256_prefixed(&state_json),
    });
    let ready_bytes = serde_json::to_vec_pretty(&ready).expect("serialize ready");
    {
        let mut file = fs::File::create(root.join("ready.tmp")).expect("create ready tmp");
        file.write_all(&ready_bytes).expect("write ready tmp");
        file.sync_all().expect("sync ready tmp");
    }
    fs::rename(root.join("ready.tmp"), root.join("ready")).expect("rename ready");
    if let Ok(dir) = fs::File::open(&root) {
        let _ = dir.sync_all();
    }
    println!(
        "M1_CONTAINER_SETUP_READY pid={} port={}",
        std::process::id(),
        addr.port()
    );
    let _ = std::io::stdout().flush();
    let _daemon = daemon;
    let _env = env;
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

#[test]
fn m1_restart_probe_container_replay() {
    if env_var("EV_M1_PROBE_MODE").as_deref() != Some("container_replay") {
        return;
    }
    let root = PathBuf::from(env_var("EV_M1_PROBE_ROOT").expect("probe root"));
    let state_bytes = fs::read(root.join("state.json")).expect("read persisted state.json");
    let setup: ProbeSetup = serde_json::from_slice(&state_bytes).expect("parse persisted state");
    let authority_copy =
        fs::read(root.join("authority-after-reverse.json")).expect("read authority snapshot");
    assert_eq!(
        sha256_prefixed(&authority_copy),
        setup.authority_sha256_after_reverse,
        "authority snapshot hash must match setup evidence"
    );
    let clock_ms: u64 = env_var("EV_M1_PROBE_CLOCK")
        .map(|value| value.parse().expect("probe clock u64"))
        .unwrap_or(1_700_000_000_000);
    let env = TestEnv {
        dir: root.clone(),
        clock: Arc::new(AtomicU64::new(clock_ms)),
        keep_dir: true,
    };
    let daemon = env.start();
    let addr = daemon.addr();
    let old_token = setup.flow.target_token.clone();
    let new_token = register_runner(addr, &setup.flow.target_runner_id);
    assert_ne!(new_token, old_token);
    let mut replay = replay_rejections(
        addr,
        &setup.flow,
        &setup,
        &old_token,
        &new_token,
        true,
        "container",
    );

    // Runner process restart inside the recovered container, then replay the
    // old epoch/credentials again with the new controller identity.
    let child = run_runner_child(
        addr,
        &setup.flow,
        Path::new(&setup.state_dir),
        &new_token,
        clock_ms,
        &root,
        "container",
    );
    assert_eq!(
        child.rejected_code.as_deref(),
        Some("epoch_fenced"),
        "runner child result={child:?}"
    );
    assert!(child.frozen, "runner child must latch frozen: {child:?}");
    assert_eq!(child.effects, setup.runner_effects_count, "{child:?}");
    assert_eq!(
        child.attempt_state.as_deref(),
        Some(setup.runner_attempt_state.as_str()),
        "{child:?}"
    );
    assert_eq!(
        child.freeze_reason.as_deref(),
        Some("controller_epoch_fenced"),
        "{child:?}"
    );
    replay.runner_child = Some(child);
    let replay_after_runner = replay_rejections(
        addr,
        &setup.flow,
        &setup,
        &old_token,
        &new_token,
        false,
        "container_after_runner",
    );

    let output = json!({
        "mode": "container_whole_machine_restart_replay",
        "root": root.to_string_lossy(),
        "pre_restart": {
            "authority_sha256_after_reverse": setup.authority_sha256_after_reverse,
            "runner_effects_count": setup.runner_effects_count,
            "runner_attempt_state": setup.runner_attempt_state,
            "pre_restart_audit": setup.pre_restart_audit,
        },
        "controller_restart_replay": replay,
        "runner_process_restart_replay": replay_after_runner,
    });
    fs::write(
        root.join("replay-result.json"),
        serde_json::to_vec_pretty(&output).expect("serialize replay result"),
    )
    .expect("write replay-result.json");
    println!(
        "M1_CONTAINER_REPLAY_OK path={}",
        root.join("replay-result.json").display()
    );
    let _ = std::io::stdout().flush();
    let _daemon = daemon;
    let _env = env;
}
