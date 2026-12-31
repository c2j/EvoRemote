mod common;

use std::time::Duration;

use common::*;
use evoremote_protocol::RunnerId;
use evoremote_runner::{
    AttemptStart, ControllerClient, PermissionMode, Runner, RunnerError, RuntimeState,
    TerminalSpec,
};

#[test]
fn completed_attempt_replays_already_completed_without_new_effects_or_events() {
    let env = TestEnv::new("lifecycle-complete");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "lc-done", "one", true);
    let state_dir = env.dir.join("runner-state");

    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    match runner.begin_attempt(begin_request(&flow)).expect("begin attempt") {
        AttemptStart::Running(info) => {
            assert_eq!(info.execution_epoch, 2);
        }
        other => panic!("expected running attempt, got {other:?}"),
    }
    runner.run_prompt().expect("run prompt");
    let saved = runner.finish_attempt().expect("finish attempt");
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Stopped);

    let effects_before = runner.store().effects().len();
    let local_events_before = runner.store().events().len();
    let local_audits_before = runner.store().audits().len();
    let task_events_before = task_events(addr, &flow.task_id).len();
    let audit_before = get_audit(addr);
    let start_audits_before = audit_before
        .iter()
        .filter(|record| {
            (record["operation"] == "claim_start" || record["operation"] == "ack_start")
                && record["outcome"] == "applied"
        })
        .count();
    assert!(start_audits_before >= 2);
    drop(runner);

    let mut reopened = open_runner(addr, &flow, &env, state_dir.clone());
    let replayed = match reopened
        .begin_attempt(begin_request(&flow))
        .expect("replayed begin")
    {
        AttemptStart::AlreadyCompleted(result) => result,
        other => panic!("expected already completed, got {other:?}"),
    };
    assert_eq!(replayed.attempt_id, saved.attempt_id);
    assert_eq!(replayed.execution_epoch, saved.execution_epoch);
    assert_eq!(replayed.session_id, saved.session_id);
    assert_eq!(replayed.workspace, saved.workspace);
    assert_eq!(replayed.artifacts, saved.artifacts);
    assert_eq!(replayed.workspace_digest, saved.workspace_digest);
    assert_eq!(replayed.completed_at_unix_ms, saved.completed_at_unix_ms);
    assert_eq!(reopened.session_id(), None);
    assert_eq!(reopened.active_context(), None);
    assert_eq!(reopened.store().attempt().unwrap().state, RuntimeState::Stopped);

    assert_eq!(reopened.store().effects().len(), effects_before);
    assert_eq!(reopened.store().events().len(), local_events_before);
    assert_eq!(reopened.store().audits().len(), local_audits_before);
    assert_eq!(task_events(addr, &flow.task_id).len(), task_events_before);
    let audit_after = get_audit(addr);
    assert_eq!(audit_after.len(), audit_before.len());
    let start_audits_after = audit_after
        .iter()
        .filter(|record| {
            (record["operation"] == "claim_start" || record["operation"] == "ack_start")
                && record["outcome"] == "applied"
        })
        .count();
    assert_eq!(
        start_audits_after, start_audits_before,
        "replay must not add claim/ack audits"
    );

    let workspace = std::path::PathBuf::from(&saved.workspace);
    assert_eq!(
        std::fs::read_to_string(workspace.join("result.txt")).unwrap(),
        "result-payload\nterminal-line\n"
    );
}

#[test]
fn second_live_runner_on_same_state_dir_is_owner_conflict_and_lock_survives() {
    let env = TestEnv::new("lifecycle-owner");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "lc-owner", "one", true);
    let state_dir = env.dir.join("runner-state");

    let first = open_runner(addr, &flow, &env, state_dir.clone());
    let second = match Runner::open(runner_config(
        addr,
        &flow,
        state_dir.clone(),
        env.runner_clock(),
    )) {
        Ok(_) => panic!("second runner must not acquire the same state dir"),
        Err(err) => err,
    };
    match second {
        RunnerError::OwnerConflict { dir } => {
            assert!(dir.contains("runner-state"), "dir={dir}");
        }
        other => panic!("expected owner conflict, got {other:?}"),
    }
    assert!(state_dir.join("owner.lock").exists());
    drop(first);
    assert!(
        state_dir.join("owner.lock").exists(),
        "lock file must remain after owner drop"
    );

    let reopened = open_runner(addr, &flow, &env, state_dir.clone());
    drop(reopened);
    assert!(state_dir.join("owner.lock").exists());
}

#[test]
fn wrong_identity_manifest_or_policy_is_rejected_and_audited() {
    let env = TestEnv::new("lifecycle-identity");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "lc-id", "one", true);
    let state_dir = env.dir.join("runner-state");

    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin attempt") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let attempt_before = runner.store().attempt().unwrap();
    let events_before = runner.store().events().len();
    let effects_before = runner.store().effects().len();
    drop(runner);

    let mut reopened = open_runner(addr, &flow, &env, state_dir.clone());
    let mut wrong_attempt = begin_request(&flow);
    wrong_attempt.assignment.attempt_id = id("lc-id-other-attempt");
    let err = reopened
        .begin_attempt(wrong_attempt)
        .expect_err("wrong attempt must conflict");
    match err {
        RunnerError::AttemptConflict(detail) => {
            assert!(detail.contains(&flow.target_attempt_id), "detail={detail}");
        }
        other => panic!("expected attempt conflict, got {other:?}"),
    }

    let mut wrong_platform = begin_request(&flow);
    wrong_platform.assignment.platform_instance_id = id("lc-id-other-platform");
    let err = reopened
        .begin_attempt(wrong_platform)
        .expect_err("wrong platform must conflict");
    assert!(
        matches!(err, RunnerError::AttemptConflict(_)),
        "unexpected error {err:?}"
    );

    let mut wrong_manifest = begin_request(&flow);
    wrong_manifest.assignment.expected_manifest_digest = digest("other-manifest");
    let err = reopened
        .begin_attempt(wrong_manifest)
        .expect_err("wrong manifest must conflict");
    assert!(
        matches!(err, RunnerError::AttemptConflict(_)),
        "unexpected error {err:?}"
    );

    let mut wrong_policy = begin_request(&flow);
    wrong_policy.assignment.policy_version = flow.policy_version + 1;
    let err = reopened
        .begin_attempt(wrong_policy)
        .expect_err("wrong policy must conflict");
    assert!(
        matches!(err, RunnerError::AttemptConflict(_)),
        "unexpected error {err:?}"
    );

    let conflict_audits = reopened
        .store()
        .audits()
        .into_iter()
        .filter(|audit| {
            audit.operation == "start" && audit.outcome == "rejected:attempt_conflict"
        })
        .count();
    assert_eq!(conflict_audits, 4);
    assert_eq!(reopened.session_id(), None);
    assert_eq!(reopened.active_context(), None);
    assert_eq!(reopened.store().events().len(), events_before);
    assert_eq!(reopened.store().effects().len(), effects_before);
    let attempt_after = reopened.store().attempt().unwrap();
    assert_eq!(attempt_after.attempt_id, attempt_before.attempt_id);
    assert_eq!(attempt_after.state, RuntimeState::Running);
    assert_eq!(attempt_after.workspace, info.workspace);

    // The original assignment still resumes cleanly after the rejected starts.
    match reopened
        .begin_attempt(begin_request(&flow))
        .expect("valid resume")
    {
        AttemptStart::Running(resumed) => {
            assert_eq!(resumed.workspace, info.workspace);
            assert_eq!(resumed.session_id, flow.session_id);
        }
        other => panic!("expected resumed running attempt, got {other:?}"),
    }
}

#[test]
fn permission_modes_auto_approve_and_fail_closed_are_audited_and_enforced() {
    let env = TestEnv::new("lifecycle-perm");
    let daemon = env.start();
    let addr = daemon.addr();

    let allow_flow = create_flow(addr, "lc-allow", "one", true);
    let allow_dir = env.dir.join("runner-allow");
    let mut allow_config = runner_config(addr, &allow_flow, allow_dir, env.runner_clock());
    allow_config.permission_mode = PermissionMode::AutoApprove;
    allow_config.controller_approval =
        Some(evoremote_runner::ControllerApprovalConfig::legacy_local_auto_approve_for_tests());
    let mut allow_runner = Runner::open(allow_config).expect("open auto-approve runner");
    let allow_info = match allow_runner
        .begin_attempt(begin_request(&allow_flow))
        .expect("begin allow attempt")
    {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let allow_prompt = allow_runner
        .run_prompt_text("ASK_PERMISSION write result.txt")
        .expect("prompt with auto approval");
    assert_eq!(allow_prompt.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(
        allow_runner.store().attempt().unwrap().state,
        RuntimeState::Running
    );
    let allow_workspace = std::path::PathBuf::from(&allow_info.workspace);
    assert_eq!(
        std::fs::read_to_string(allow_workspace.join("result.txt")).unwrap(),
        "result-payload\nterminal-line\n"
    );
    let allow_audits = allow_runner.store().audits();
    assert!(allow_audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit.detail == "running -> waiting_approval"
    }));
    assert!(allow_audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit.detail == "waiting_approval -> running"
    }));
    let allow_events = task_events(addr, &allow_flow.task_id);
    let waiting = allow_events
        .iter()
        .find(|event| event["type"] == "approval_waiting")
        .expect("approval_waiting event");
    assert_eq!(waiting["payload"]["policy_mode"], "AutoApprove");
    let resolved = allow_events
        .iter()
        .find(|event| event["type"] == "approval_resolved")
        .expect("approval_resolved event");
    assert_eq!(resolved["payload"]["decision"], "selected");
    assert_eq!(resolved["payload"]["option_id"], "allow_once");
    assert!(allow_events.iter().any(|event| event["type"] == "fs_write"));
    assert!(allow_events.iter().any(|event| event["type"] == "terminal_exit"));
    let allow_result = allow_runner.finish_attempt().expect("finish allow");
    assert!(allow_result.artifacts.contains_key("result.txt"));
    assert_eq!(
        allow_result.artifacts["result.txt"],
        sha256_prefixed(b"result-payload\nterminal-line\n")
    );
    drop(allow_runner);

    let deny_flow = create_flow(addr, "lc-deny", "one", true);
    let deny_dir = env.dir.join("runner-deny");
    let mut deny_config = runner_config(addr, &deny_flow, deny_dir, env.runner_clock());
    deny_config.permission_mode = PermissionMode::FailClosed;
    let mut deny_runner = Runner::open(deny_config).expect("open fail-closed runner");
    let deny_info = match deny_runner
        .begin_attempt(begin_request(&deny_flow))
        .expect("begin deny attempt")
    {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let deny_prompt = deny_runner
        .run_prompt_text("ASK_PERMISSION write result.txt")
        .expect("prompt with fail-closed permission");
    assert_eq!(deny_prompt.stop_reason.as_deref(), Some("end_turn"));
    assert!(
        deny_prompt
            .updates
            .iter()
            .any(|update| update.to_string().contains("permission-denied")),
        "updates={deny_prompt:?}"
    );
    let deny_workspace = std::path::PathBuf::from(&deny_info.workspace);
    assert!(!deny_workspace.join("result.txt").exists());
    assert!(deny_runner.store().effects().is_empty());
    let deny_audits = deny_runner.store().audits();
    assert!(deny_audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit.detail == "running -> waiting_approval"
    }));
    assert!(deny_audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit.detail == "waiting_approval -> running"
    }));
    let deny_events = task_events(addr, &deny_flow.task_id);
    let deny_waiting = deny_events
        .iter()
        .find(|event| event["type"] == "approval_waiting")
        .expect("approval_waiting event");
    assert_eq!(deny_waiting["payload"]["policy_mode"], "FailClosed");
    let deny_resolved = deny_events
        .iter()
        .find(|event| event["type"] == "approval_resolved")
        .expect("approval_resolved event");
    assert_eq!(deny_resolved["payload"]["decision"], "cancelled");
    assert!(deny_resolved["payload"].get("option_id").is_none());
    assert!(!deny_events.iter().any(|event| event["type"] == "fs_write"));
    assert!(!deny_events.iter().any(|event| event["type"] == "terminal_spawned"));
    assert_eq!(
        deny_runner.store().attempt().unwrap().state,
        RuntimeState::Running
    );
    let deny_result = deny_runner.finish_attempt().expect("finish deny");
    assert!(!deny_result.artifacts.contains_key("result.txt"));
    assert_eq!(
        std::fs::read_to_string(deny_workspace.join("notes.txt")).unwrap(),
        "handoff notes for lc-deny one\n"
    );
}

#[test]
fn controller_cancel_request_is_acknowledged_and_exit_confirmed_by_runner() {
    let env = TestEnv::new("lifecycle-cancel");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "lc-cancel", "one", true);
    let state_dir = env.dir.join("runner-state");

    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin attempt") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let mut spec = TerminalSpec::new("sh");
    spec.args = vec!["-c".to_string(), "sleep 300".to_string()];
    let terminal = runner
        .terminals()
        .spawn(spec)
        .expect("spawn long terminal");
    assert!(evoremote_runner::process_alive(terminal.pid));
    assert_eq!(runner.terminals().active_terminals().len(), 1);

    let cancel_request = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/cancel", flow.task_id),
        control(serde_json::json!({"reason": "operator cancel"}), Some("cancel-lc")),
    );
    cancel_request.assert_ok();
    assert_eq!(cancel_request.json["cancel_state"], "requested");
    assert_eq!(cancel_request.json["acknowledged"], false);
    assert_eq!(cancel_request.json["exit_confirmed"], false);
    assert_eq!(
        get_task(addr, &flow.task_id).json["task"]["cancel_state"],
        "requested"
    );

    let outcome = runner
        .cancel_attempt("operator cancel", true)
        .expect("cancel attempt");
    assert_eq!(
        outcome.attempt_id,
        id::<evoremote_protocol::AttemptId>(&flow.target_attempt_id)
    );
    assert_eq!(
        outcome.exit_status,
        Some(evoremote_protocol::e2::CancelStatusReport::ExitConfirmed)
    );
    assert!(outcome.pending_reviews.is_empty());
    assert_eq!(outcome.stop_evidences.len(), 1);
    let evidence = &outcome.stop_evidences[0];
    assert_eq!(evidence.root_pid, terminal.pid);
    assert_eq!(evidence.pgid, terminal.pgid);
    assert!(evidence.stop_confirmed);
    assert!(evidence.alive_after.is_empty());
    assert!(evidence.tracked_pids.contains(&terminal.pid));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!evoremote_runner::process_alive(terminal.pid));
    assert!(runner.terminals().active_terminals().is_empty());
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Stopped
    );
    assert_eq!(runner.session_id(), None);
    assert_eq!(runner.active_context(), None);

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["cancel_state"], "exit_confirmed");
    let events = task_events(addr, &flow.task_id);
    let statuses: Vec<&str> = events
        .iter()
        .filter(|event| event["type"] == "cancel_status")
        .filter_map(|event| event["payload"]["status"].as_str())
        .collect();
    assert_eq!(statuses, vec!["acknowledged", "exit_confirmed"]);
    assert!(events.iter().any(|event| event["type"] == "cancel_requested"));
    let cancelled = events
        .iter()
        .find(|event| event["type"] == "attempt_cancelled")
        .expect("attempt_cancelled event");
    assert_eq!(cancelled["payload"]["status"], "exit_confirmed");
    assert_eq!(cancelled["payload"]["reason"], "operator cancel");
    assert_eq!(cancelled["payload"]["stop_evidences"][0]["stop_confirmed"], true);
    assert!(audit_has(addr, "cancel_task", "applied"));
    assert!(audit_has(addr, "report_cancel_status", "applied"));

    let workspace = std::path::PathBuf::from(&info.workspace);
    assert!(!workspace.join("result.txt").exists());
    drop(runner);
    let _reopened = open_runner(addr, &flow, &env, state_dir);
}

#[test]
fn controller_client_register_issues_credential_and_rejects_bad_pairing() {
    let env = TestEnv::new("lifecycle-register");
    let daemon = env.start();
    let addr = daemon.addr();
    let runner_id: RunnerId = id("lc-register-runner");

    let registration = ControllerClient::register(addr, PAIRING_TOKEN, &runner_id, 2_000)
        .expect("register runner");
    assert_eq!(registration.tenant_id.as_str(), TENANT);
    assert_eq!(registration.runner_id, runner_id);
    assert!(!registration.incarnation.is_empty());
    assert!(
        registration.runner_credential.starts_with("rt"),
        "credential={}",
        registration.runner_credential
    );
    let beat = runner_heartbeat(addr, &registration.runner_credential, runner_id.as_str());
    beat.assert_ok();
    assert_eq!(beat.json["runner_id"], runner_id.as_str());

    let other_id: RunnerId = id("lc-register-other");
    let err = ControllerClient::register(addr, "wrong-pairing-token", &other_id, 2_000)
        .expect_err("bad pairing must fail");
    assert_eq!(err.status, Some(401));
    assert_eq!(err.code, "unauthenticated");
    assert!(!err.transport);
}
