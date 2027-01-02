mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::*;
use evoremote_protocol::{AttemptId, RunnerId};
use evoremote_runner::acp::{MAX_ACP_JSON_DEPTH, MAX_ACP_LINE_BYTES, MAX_ACP_UPDATES};
use evoremote_runner::state::{
    LocalEvent, MAX_AUDIT_DETAIL_BYTES, MAX_EVENT_PAYLOAD_BYTES, MAX_STATE_BYTES,
    MAX_STATE_JSON_DEPTH, RUNNER_STATE_SCHEMA_VERSION, RunnerState, STATE_FILE,
};
use evoremote_runner::{
    AttemptRecord, AttemptStart, ControllerClient, PermissionMode, Runner, RunnerConfig,
    RunnerError, RuntimeState,
};
use serde_json::{Value, json};

fn start_forged_server(responses: Vec<Value>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind forged server");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for response_body in responses {
            let (mut stream, _) = listener.accept().expect("accept forged request");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        request.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                            }
                        }
                        if let Some(end) = header_end {
                            let headers = String::from_utf8_lossy(&request[..end]);
                            let content_length = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    if name.eq_ignore_ascii_case("content-length") {
                                        value.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if request.len() >= end + content_length {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let body = serde_json::to_vec(&response_body).expect("encode forged body");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    (addr, handle)
}

#[test]
fn controller_client_and_runner_require_loopback_unless_explicit_opt_in() {
    let env = TestEnv::new("loopback-policy");
    let non_loopback: SocketAddr = "192.0.2.1:4100".parse().unwrap();
    let runner_id: RunnerId = id("loopback-runner");

    let denied_dir = env.dir.join("denied-state");
    let mut denied_config = RunnerConfig::new(
        non_loopback,
        runner_id.clone(),
        "runner-token".to_string(),
        denied_dir.clone(),
    );
    denied_config.http_timeout_ms = 100;
    let err = match Runner::open(denied_config) {
        Ok(_) => panic!("non-loopback runner must be denied"),
        Err(err) => err,
    };
    match err {
        RunnerError::InvalidConfig(message) => {
            assert!(message.contains("not loopback"), "message={message}");
            assert!(message.contains("allow_non_loopback"), "message={message}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(
        !denied_dir.exists(),
        "rejected runner must not create or lock its state dir"
    );

    let client = ControllerClient::new(non_loopback, runner_id.clone(), "token".to_string(), 100);
    let report = client
        .freeze_report()
        .expect_err("strict client must reject non-loopback before network I/O");
    assert_eq!(report.code, "non_loopback_controller_denied");
    assert!(!report.is_transport());
    let register = ControllerClient::register(non_loopback, "pairing", &runner_id, 100)
        .expect_err("strict register must reject non-loopback");
    assert_eq!(register.code, "non_loopback_controller_denied");
    assert!(!register.is_transport());

    let opt_in_client = ControllerClient::new_with_loopback_opt_in(
        non_loopback,
        runner_id.clone(),
        "token".to_string(),
        100,
        true,
    );
    let opt_in_result = opt_in_client
        .freeze_report()
        .expect_err("no server listens at TEST-NET address");
    assert_ne!(
        opt_in_result.code, "non_loopback_controller_denied",
        "explicit opt-in must pass the loopback guard"
    );
    assert!(opt_in_result.is_transport());

    let allowed_dir = env.dir.join("allowed-state");
    let mut allowed_config = RunnerConfig::new(
        non_loopback,
        runner_id,
        "runner-token".to_string(),
        allowed_dir.clone(),
    );
    allowed_config.allow_non_loopback = true;
    allowed_config.http_timeout_ms = 100;
    let allowed = Runner::open(allowed_config).expect("explicit opt-in opens runner");
    assert!(allowed.store().attempt().is_none());
    assert!(allowed_dir.join("owner.lock").exists());
}

#[test]
fn reconcile_validates_response_binding_before_clearing_local_freeze() {
    let env = TestEnv::new("reconcile-forged");
    let attempt_id: AttemptId = id("forge-attempt-0001");
    let responses = vec![
        json!({
            "reconciled": false,
            "frozen": false,
            "was_frozen": true,
            "authoritative_epoch": 2,
            "attempt_id": attempt_id.as_str(),
        }),
        json!({
            "reconciled": true,
            "frozen": true,
            "was_frozen": true,
            "authoritative_epoch": 2,
            "attempt_id": attempt_id.as_str(),
        }),
        json!({
            "reconciled": true,
            "frozen": false,
            "was_frozen": true,
            "authoritative_epoch": 3,
            "attempt_id": attempt_id.as_str(),
        }),
        json!({
            "reconciled": true,
            "frozen": false,
            "was_frozen": true,
            "authoritative_epoch": 2,
            "attempt_id": "forge-attempt-other",
        }),
        json!({
            "reconciled": true,
            "frozen": false,
            "was_frozen": true,
            "authoritative_epoch": 2,
            "attempt_id": attempt_id.as_str(),
        }),
    ];
    let (addr, server) = start_forged_server(responses);
    let state_dir = env.dir.join("runner-state");
    let mut config = RunnerConfig::new(
        addr,
        id("forge-runner"),
        "runner-token".to_string(),
        state_dir,
    );
    config.agent_program = env!("CARGO_BIN_EXE_evoremote-fake-acp-agent").to_string();
    config.http_timeout_ms = 2_000;
    config.clock = env.runner_clock();
    let runner = Runner::open(config).expect("open runner");
    let record = AttemptRecord {
        task_id: id("forge-task-0001"),
        execution_id: id("forge-exec-0001"),
        migration_id: id("forge-migration-0001"),
        attempt_id: attempt_id.clone(),
        execution_epoch: 2,
        platform_instance_id: id("forge-platform-0001"),
        expected_manifest_digest: digest("forge-manifest"),
        policy_version: 1,
        state: RuntimeState::Running,
        intent_id: None,
        goal: String::new(),
        workspace: env.dir.join("workspace").to_string_lossy().into_owned(),
        session_id: None,
        session_package_path: None,
        restore_summary: None,
        execution_result: None,
        created_at_unix_ms: 0,
        updated_at_unix_ms: 0,
        last_error: None,
    };
    runner
        .store()
        .create_attempt(record)
        .expect("create local attempt");
    runner
        .store()
        .freeze_locally("test_freeze")
        .expect("freeze locally");
    assert!(runner.store().is_frozen());

    let expectations = [
        "reconcile response reconciled=false",
        "reconcile response still frozen=true",
        "authoritative_epoch 3 does not match",
        "attempt_id forge-attempt-other does not match",
    ];
    for expected in expectations {
        let err = runner
            .reconcile()
            .expect_err("mismatched reconcile response must be rejected");
        match err {
            RunnerError::Protocol(message) => {
                assert!(message.contains(expected), "message={message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(
            runner.store().is_frozen(),
            "mismatch must not clear local freeze: {expected}"
        );
        assert_eq!(
            runner.store().attempt().unwrap().state,
            RuntimeState::Running
        );
    }
    let rejected_audits = runner
        .store()
        .audits()
        .into_iter()
        .filter(|audit| {
            audit.operation == "reconcile"
                && audit.outcome == "rejected:reconcile_response_mismatch"
        })
        .count();
    assert_eq!(rejected_audits, 4);

    let view = runner
        .reconcile()
        .expect("matching reconcile response clears freeze");
    assert_eq!(view.authoritative_epoch, 2);
    assert_eq!(view.attempt_id, attempt_id);
    assert!(!view.frozen);
    assert!(!runner.store().is_frozen());
    assert!(
        runner
            .store()
            .audits()
            .iter()
            .any(|audit| { audit.operation == "reconcile" && audit.outcome == "applied" })
    );
    server.join().expect("forged server finished");
}

#[test]
fn auto_approve_uses_explicit_permission_kind_and_rejects_spoof_or_unknown_kinds() {
    let env = TestEnv::new("permission-kinds");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "perm-kinds", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut config = runner_config(addr, &flow, state_dir, env.runner_clock());
    config.permission_mode = PermissionMode::AutoApprove;
    config.controller_approval =
        Some(evoremote_runner::ControllerApprovalConfig::legacy_local_auto_approve_for_tests());
    let mut runner = Runner::open(config).expect("open auto-approve runner");
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = PathBuf::from(&info.workspace);

    let spoof = runner
        .run_prompt_text("ASK_PERMISSION_SPOOF_NAME write result.txt")
        .expect("spoofed option name is cancelled but prompt completes");
    assert_eq!(spoof.stop_reason.as_deref(), Some("end_turn"));
    assert!(
        !workspace.join("result.txt").exists(),
        "option name 'Allow once' with kind reject_once must not auto-approve"
    );
    assert!(runner.store().effects().is_empty());
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Running
    );
    let events = task_events(addr, &flow.task_id);
    let resolved = events
        .iter()
        .rev()
        .find(|event| event["type"] == "approval_resolved")
        .expect("approval_resolved event");
    assert_eq!(resolved["payload"]["decision"], "cancelled");
    assert!(resolved["payload"].get("option_id").is_none());
    assert!(!events.iter().any(|event| event["type"] == "fs_write"));

    let unknown = runner
        .run_prompt_text("ASK_PERMISSION_UNKNOWN_KIND write result.txt")
        .expect("unknown kind is cancelled but prompt completes");
    assert_eq!(unknown.stop_reason.as_deref(), Some("end_turn"));
    assert!(!workspace.join("result.txt").exists());
    assert!(runner.store().effects().is_empty());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "permission"
            && audit.outcome == "rejected:unknown_permission_kind"
            && audit.detail.contains("allow_everything")
    }));
    let events = task_events(addr, &flow.task_id);
    let resolved = events
        .iter()
        .rev()
        .find(|event| event["type"] == "approval_resolved")
        .expect("approval_resolved event");
    assert_eq!(resolved["payload"]["decision"], "cancelled");
    assert_eq!(resolved["payload"]["reason"], "unknown_permission_kind");
    assert!(!events.iter().any(|event| event["type"] == "fs_write"));

    let normal = runner
        .run_prompt_text("ASK_PERMISSION write result.txt")
        .expect("valid allow_once kind is auto-approved");
    assert_eq!(normal.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(
        std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
        "result-payload\nterminal-line\n"
    );
    let events = task_events(addr, &flow.task_id);
    let resolved = events
        .iter()
        .rev()
        .find(|event| event["type"] == "approval_resolved")
        .expect("approval_resolved event");
    assert_eq!(resolved["payload"]["decision"], "selected");
    assert_eq!(resolved["payload"]["option_id"], "allow_once");
    assert!(events.iter().any(|event| event["type"] == "fs_write"));
    runner.finish_attempt().expect("finish auto-approved run");
}

fn run_agent_bound_case(
    env: &TestEnv,
    addr: SocketAddr,
    tag: &str,
    prompt: &str,
    expected_error: &str,
) -> (Runner, Vec<Value>) {
    let flow = create_flow(addr, tag, "one", true);
    let state_dir = env.dir.join(format!("state-{tag}"));
    let mut config = runner_config(addr, &flow, state_dir, env.runner_clock());
    config.acp_timeout_ms = 30_000;
    let mut runner = Runner::open(config).expect("open runner");
    match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(_) => {}
        other => panic!("expected running, got {other:?}"),
    }
    let err = runner
        .run_prompt_text(prompt)
        .expect_err("oversized or flooding agent input must fail the prompt");
    match &err {
        RunnerError::BlockedForReview(reason) => {
            assert!(
                reason.contains(expected_error),
                "reason={reason:?} missing {expected_error:?}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let attempt = runner.store().attempt().expect("attempt");
    assert_eq!(attempt.state, RuntimeState::Blocked);
    let last_error = attempt.last_error.as_deref().unwrap_or("");
    assert!(
        last_error.contains(expected_error),
        "last_error={last_error:?} missing {expected_error:?}"
    );
    assert_eq!(runner.session_id(), None);
    assert_eq!(runner.active_context(), None);
    assert!(matches!(
        runner.finish_attempt(),
        Err(RunnerError::BlockedForReview(_))
    ));
    let update_events = runner
        .store()
        .events()
        .into_iter()
        .filter(|event| event.event_type == "session_update")
        .map(|event| event.payload)
        .collect();
    (runner, update_events)
}

#[test]
fn acp_bounds_reject_oversized_line_deep_message_and_oversized_update() {
    let env = TestEnv::new("bounds-acp-single");
    let daemon = env.start();
    let addr = daemon.addr();

    let (_runner, updates) = run_agent_bound_case(
        &env,
        addr,
        "bounds-line",
        "OVERSIZED_LINE",
        &format!("acp line exceeded {MAX_ACP_LINE_BYTES} bytes"),
    );
    assert!(
        updates
            .iter()
            .all(|payload| { payload["update"]["sessionUpdate"] == "session_replayed" })
    );

    let (_runner, updates) = run_agent_bound_case(
        &env,
        addr,
        "bounds-depth",
        "DEEP_MESSAGE",
        &format!("depth limit exceeded ({MAX_ACP_JSON_DEPTH})"),
    );
    assert!(
        updates
            .iter()
            .all(|payload| { payload["update"]["sessionUpdate"] == "session_replayed" })
    );

    let (_runner, updates) = run_agent_bound_case(
        &env,
        addr,
        "bounds-update",
        "OVERSIZED_UPDATE",
        "acp event byte limit exceeded",
    );
    assert!(
        updates
            .iter()
            .all(|payload| { payload["update"]["sessionUpdate"] == "session_replayed" })
    );
}

#[test]
fn acp_bounds_reject_update_and_notification_floods() {
    let env = TestEnv::new("bounds-acp-flood");
    let daemon = env.start();
    let addr = daemon.addr();

    let (_runner, updates) = run_agent_bound_case(
        &env,
        addr,
        "bounds-flood-updates",
        "FLOOD_UPDATES",
        &format!("acp event count limit exceeded ({MAX_ACP_UPDATES})"),
    );
    assert_eq!(updates.len(), MAX_ACP_UPDATES);
    assert!(
        updates
            .iter()
            .any(|payload| { payload["update"]["sessionUpdate"] == "agent_message_chunk" })
    );

    let (_runner, updates) = run_agent_bound_case(
        &env,
        addr,
        "bounds-flood-notifications",
        "FLOOD_NOTIFICATIONS",
        &format!("acp event count limit exceeded ({MAX_ACP_UPDATES})"),
    );
    assert!(
        updates
            .iter()
            .all(|payload| { payload["update"]["sessionUpdate"] == "session_replayed" })
    );
}

#[test]
fn state_and_event_limits_reject_oversized_or_deep_payloads_without_mutation() {
    let env = TestEnv::new("bounds-state");
    let store = open_store(&env.dir.join("small-state"), "bounds-runner").expect("open store");

    let oversized = json!({"blob": "x".repeat(MAX_EVENT_PAYLOAD_BYTES + 1)});
    let err = store
        .record_event(None, "oversized", oversized)
        .expect_err("oversized event payload must be rejected");
    match err {
        RunnerError::Protocol(reason) => {
            assert!(reason.contains("size limit exceeded"), "reason={reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut deep = json!(0);
    for _ in 0..40 {
        deep = json!([deep]);
    }
    let err = store
        .record_event(None, "deep", json!({"deep": deep}))
        .expect_err("deep event payload must be rejected");
    match err {
        RunnerError::Protocol(reason) => {
            assert!(reason.contains("depth limit exceeded"), "reason={reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(
        store.events().is_empty(),
        "rejected events must not mutate state"
    );

    let huge_detail = "z".repeat(MAX_AUDIT_DETAIL_BYTES + 512);
    store
        .record_audit(None, "test", "applied", huge_detail)
        .expect("audit detail is truncated");
    let audits = store.audits();
    let last = audits.last().expect("audit");
    assert_eq!(last.detail.len(), MAX_AUDIT_DETAIL_BYTES);

    store
        .record_event(None, "valid", json!({"ok": true}))
        .expect("valid event persists");
    assert_eq!(store.events().len(), 1);

    let oversized_dir = env.dir.join("oversized-state");
    std::fs::create_dir_all(&oversized_dir).unwrap();
    std::fs::write(
        oversized_dir.join(STATE_FILE),
        vec![b' '; MAX_STATE_BYTES + 1],
    )
    .unwrap();
    let err = match open_store(&oversized_dir, "bounds-runner") {
        Ok(_) => panic!("oversized state file must be rejected"),
        Err(err) => err,
    };
    match err {
        RunnerError::StateCorrupt(reason) => {
            assert!(reason.contains("exceeds limit"), "reason={reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let deep_dir = env.dir.join("deep-state");
    std::fs::create_dir_all(&deep_dir).unwrap();
    let mut deep_state = json!(0);
    for _ in 0..(MAX_STATE_JSON_DEPTH + 5) {
        deep_state = json!({"a": deep_state});
    }
    std::fs::write(
        deep_dir.join(STATE_FILE),
        serde_json::to_vec(&deep_state).unwrap(),
    )
    .unwrap();
    let err = match open_store(&deep_dir, "bounds-runner") {
        Ok(_) => panic!("deep state json must be rejected"),
        Err(err) => err,
    };
    match err {
        RunnerError::StateCorrupt(reason) => {
            assert!(reason.contains("depth limit exceeded"), "reason={reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn state_total_size_limit_rejects_growth_before_disk_or_memory_mutation() {
    let env = TestEnv::new("bounds-state-total");
    let state_dir = env.dir.join("large-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let runner_id: RunnerId = id("bounds-total-runner");
    let mut events = Vec::new();
    for index in 0..32u64 {
        events.push(LocalEvent {
            sequence: index + 1,
            attempt_id: None,
            event_type: "fill".to_string(),
            payload: json!({"blob": "x".repeat(255_000)}),
            occurred_at_unix_ms: 1,
        });
    }
    let state = RunnerState {
        schema_version: RUNNER_STATE_SCHEMA_VERSION,
        runner_id: runner_id.clone(),
        incarnation: "test-incarnation".to_string(),
        attempt: None,
        imported_sessions: Vec::new(),
        effects: Vec::new(),
        audits: Vec::new(),
        events,
        approvals: Vec::new(),
        leases: Vec::new(),
        barriers: Vec::new(),
        next_effect_sequence: 0,
        next_audit_sequence: 0,
        next_event_sequence: 32,
        next_approval_sequence: 0,
        frozen: false,
        freeze_since_unix_ms: None,
        freeze_reason: None,
        last_reconcile_at_unix_ms: None,
    };
    let initial = serde_json::to_vec(&state).unwrap();
    assert!(
        initial.len() < MAX_STATE_BYTES,
        "initial state {} must fit under {}",
        initial.len(),
        MAX_STATE_BYTES
    );
    std::fs::write(state_dir.join(STATE_FILE), &initial).unwrap();

    let store = open_store(&state_dir, "bounds-total-runner").expect("open near-limit store");
    let before_len = std::fs::metadata(state_dir.join(STATE_FILE)).unwrap().len();
    let err = store
        .record_event(None, "overflow", json!({"blob": "y".repeat(255_000)}))
        .expect_err("state growth beyond total limit must be rejected");
    match err {
        RunnerError::Persistence(reason) => {
            assert!(reason.contains("exceeds limit"), "reason={reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(store.events().len(), 32);
    assert_eq!(
        std::fs::metadata(state_dir.join(STATE_FILE)).unwrap().len(),
        before_len,
        "rejected state growth must not touch disk"
    );
}
