mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use evoremote_protocol::e2::CancelStatusReport;
use evoremote_protocol::e2::SideEffectClass;
use evoremote_runner::{
    AttemptStart, EffectState, Runner, RunnerError, RuntimeState, process_alive,
};
use serde_json::json;

fn wait_for_pid_file(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed.parse().expect("terminal.pid is a u32");
            }
        }
        assert!(
            Instant::now() < deadline,
            "pid file never appeared: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_until_dead(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while process_alive(pid) {
        assert!(Instant::now() < deadline, "process {pid} still alive");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_until_terminals_quiescent(runner: &Runner) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !runner.terminals().active_terminals().is_empty() {
        assert!(Instant::now() < deadline, "terminals never became inactive");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn begin_running(runner: &mut Runner, flow: &Flow) -> std::path::PathBuf {
    match runner.begin_attempt(begin_request(flow)).expect("begin") {
        AttemptStart::Running(info) => std::path::PathBuf::from(info.workspace),
        other => panic!("expected running, got {other:?}"),
    }
}

#[test]
fn finish_with_inflight_terminal_marks_unknown_blocks_and_never_completes() {
    let env = TestEnv::new("stop-finish-terminal");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "stop-finish-terminal", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let workspace = begin_running(&mut runner, &flow);
    let prompt = runner
        .run_prompt_text("LONG_TERMINAL_NO_WAIT")
        .expect("prompt with background terminal");
    assert_eq!(prompt.stop_reason.as_deref(), Some("end_turn"));

    let in_flight = runner.store().effects();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].state, EffectState::Applying);
    let pid = in_flight[0].root_pid.expect("root pid");
    assert_eq!(pid, wait_for_pid_file(&workspace.join("terminal.pid")));
    assert!(process_alive(pid));

    let err = runner
        .finish_attempt()
        .expect_err("finish must stop in-flight terminal and block for review");
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("require operator review")),
        "unexpected error: {err:?}"
    );

    let attempt = runner.store().attempt().expect("attempt");
    assert_eq!(attempt.state, RuntimeState::Blocked);
    assert!(attempt.execution_result.is_none());
    let reviews = runner.store().pending_reviews();
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review.class, SideEffectClass::TerminalCommand);
    assert_eq!(review.operation, "terminal:sh");
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim);
    let review_evidence = review.stop_evidence.as_ref().expect("review stop evidence");
    assert_eq!(
        review_evidence["stop_confirmed"], true,
        "evidence={review_evidence}"
    );

    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::UnknownRequiresReview);
    assert_eq!(effects[0].effect_status, "unknown_requires_review");
    assert_eq!(
        effects[0].error_code.as_deref(),
        Some("unknown_effect_requires_review")
    );
    let evidence = effects[0]
        .stop_evidence
        .as_ref()
        .expect("effect stop evidence");
    assert_eq!(evidence["stop_confirmed"], true, "evidence={evidence}");
    assert_eq!(evidence["root_pid"], pid);
    assert_eq!(evidence["alive_after"], json!([]));
    wait_until_dead(pid);
    wait_until_terminals_quiescent(&runner);

    let audits = runner.store().audits();
    assert!(audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit
                .detail
                .contains("running -> blocked (stop_boundary:finish)")
    }));
    assert!(audits.iter().any(|audit| {
        audit.operation == "stop_boundary"
            && audit.outcome == "applied"
            && audit.detail == "finish: finish_requested"
    }));
    assert!(audits.iter().any(|audit| {
        audit.operation == "effect_review" && audit.outcome == "rejected:unknown_requires_review"
    }));

    let events = runner.store().events();
    let blocked = events
        .iter()
        .find(|event| event.event_type == "attempt_blocked")
        .expect("attempt_blocked event");
    assert_eq!(
        blocked.payload["reason"],
        "finish_boundary_unknown_effect_review"
    );
    assert_eq!(blocked.payload["zero_increment_claim"], false);
    assert_eq!(blocked.payload["unknown_effects"], 1);
    assert_eq!(blocked.payload["reviews"], 1);
    assert_eq!(blocked.payload["stop_evidences"][0]["stop_confirmed"], true);
    assert_eq!(blocked.payload["requests_quiescent"], true);
    assert_eq!(blocked.payload["session_shutdown_confirmed"], true);
    assert!(
        !events
            .iter()
            .any(|event| event.event_type == "attempt_completed")
    );

    let task = task_events(addr, &flow.task_id);
    assert!(task.iter().any(|event| event["type"] == "attempt_blocked"));
    assert!(
        !task
            .iter()
            .any(|event| event["type"] == "attempt_completed")
    );

    let again = runner
        .finish_attempt()
        .expect_err("blocked attempt cannot finish");
    assert!(matches!(again, RunnerError::BlockedForReview(_)));
    let cont = runner
        .run_prompt_text("still blocked")
        .expect_err("blocked attempt cannot continue");
    assert!(matches!(cont, RunnerError::AttemptConflict(_)));
    assert!(runner.store().attempt().unwrap().execution_result.is_none());
    assert_eq!(runner.store().effects().len(), 1);
}

#[test]
fn cancel_with_inflight_terminal_marks_unknown_and_reports_exit_unconfirmed() {
    let env = TestEnv::new("stop-cancel-terminal");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "stop-cancel-terminal", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let workspace = begin_running(&mut runner, &flow);
    runner
        .run_prompt_text("LONG_TERMINAL_NO_WAIT")
        .expect("prompt with background terminal");
    let pid = runner.store().effects()[0].root_pid.expect("root pid");
    assert_eq!(pid, wait_for_pid_file(&workspace.join("terminal.pid")));
    assert!(process_alive(pid));

    let cancel_request = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/cancel", flow.task_id),
        control(
            json!({"reason": "operator cancel"}),
            Some("cancel-stop-boundary"),
        ),
    );
    cancel_request.assert_ok();

    let outcome = runner
        .cancel_attempt("operator cancel", true)
        .expect("cancel attempt");
    assert_eq!(
        outcome.exit_status,
        Some(CancelStatusReport::ExitUnconfirmed),
        "pending unknown effect must not report exit_confirmed"
    );
    assert_eq!(outcome.stop_evidences.len(), 1);
    let evidence = &outcome.stop_evidences[0];
    assert_eq!(evidence.root_pid, pid);
    assert!(evidence.stop_confirmed);
    assert!(evidence.alive_after.is_empty());
    assert_eq!(outcome.pending_reviews.len(), 1);
    let review = &outcome.pending_reviews[0];
    assert_eq!(review.class, SideEffectClass::TerminalCommand);
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim);
    let review_evidence = review.stop_evidence.as_ref().expect("review stop evidence");
    assert_eq!(review_evidence["stop_confirmed"], true);

    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::UnknownRequiresReview);
    assert!(effects[0].stop_evidence.as_ref().is_some());
    assert_eq!(
        effects[0].error_message.as_deref(),
        Some("runner_cancel_attempt: operator cancel")
    );
    wait_until_dead(pid);
    wait_until_terminals_quiescent(&runner);
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Stopped
    );
    assert!(runner.store().attempt().unwrap().execution_result.is_none());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit
                .detail
                .contains("running -> stopping (stop_boundary:cancel)")
    }));

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["cancel_state"], "exit_unconfirmed");
    let events = task_events(addr, &flow.task_id);
    let cancelled = events
        .iter()
        .find(|event| event["type"] == "attempt_cancelled")
        .expect("attempt_cancelled event");
    assert_eq!(cancelled["payload"]["status"], "exit_unconfirmed");
    assert_eq!(cancelled["payload"]["pending_reviews"], 1);
    assert_eq!(cancelled["payload"]["unknown_effects"], 1);
    assert_eq!(cancelled["payload"]["requests_quiescent"], true);
    assert_eq!(cancelled["payload"]["session_shutdown_confirmed"], true);
    assert_eq!(
        cancelled["payload"]["stop_evidences"][0]["stop_confirmed"],
        true
    );
    let statuses: Vec<&str> = events
        .iter()
        .filter(|event| event["type"] == "cancel_status")
        .filter_map(|event| event["payload"]["status"].as_str())
        .collect();
    assert_eq!(statuses, vec!["acknowledged", "exit_unconfirmed"]);

    let finish = runner
        .finish_attempt()
        .expect_err("cancelled attempt with unknown effect cannot finish");
    assert!(matches!(finish, RunnerError::BlockedForReview(_)));
}

#[cfg(unix)]
#[test]
fn finish_rejects_symlink_in_workspace_and_succeeds_after_removal() {
    let env = TestEnv::new("stop-finish-symlink");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "stop-finish-symlink", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let workspace = begin_running(&mut runner, &flow);
    runner
        .run_prompt_text("CREATE_SYMLINK")
        .expect("prompt creates workspace symlink");
    let link = workspace.join("evil-link");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let err = runner
        .finish_attempt()
        .expect_err("symlink in workspace must be rejected");
    let message = err.to_string();
    assert!(
        message.contains("workspace_symlink_denied"),
        "unexpected error: {err:?}"
    );
    let attempt = runner.store().attempt().unwrap();
    assert_eq!(attempt.state, RuntimeState::Stopping);
    assert!(attempt.execution_result.is_none());
    assert!(runner.store().pending_reviews().is_empty());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "stop_boundary" && audit.outcome == "rejected:workspace_symlink_denied"
    }));
    assert!(
        !runner
            .store()
            .events()
            .iter()
            .any(|event| { event.event_type == "attempt_completed" })
    );

    std::fs::remove_file(&link).expect("remove symlink");
    let result = runner
        .finish_attempt()
        .expect("finish succeeds after workspace is clean");
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Stopped
    );
    assert!(result.artifacts.contains_key("notes.txt"));
    assert!(!result.artifacts.contains_key("evil-link"));
    assert!(
        runner
            .store()
            .events()
            .iter()
            .any(|event| { event.event_type == "attempt_completed" })
    );
    let task = task_events(addr, &flow.task_id);
    assert!(
        task.iter()
            .any(|event| event["type"] == "attempt_completed")
    );
}

#[cfg(unix)]
#[test]
fn finish_rejects_external_workspace_writer_and_succeeds_after_writer_stops() {
    let env = TestEnv::new("stop-finish-writer");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "stop-finish-writer", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let workspace = begin_running(&mut runner, &flow);
    runner.run_prompt_text("normal run").expect("normal prompt");

    let mut writer = Command::new("sleep")
        .arg("30")
        .current_dir(&workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn external workspace writer");
    std::thread::sleep(Duration::from_millis(100));

    let err = runner
        .finish_attempt()
        .expect_err("external writer in workspace must be rejected");
    let message = err.to_string();
    assert!(
        message.contains("workspace_writer_denied"),
        "unexpected error: {err:?}"
    );
    assert!(
        message.contains(&writer.id().to_string()),
        "message={message}"
    );
    let attempt = runner.store().attempt().unwrap();
    assert_eq!(attempt.state, RuntimeState::Stopping);
    assert!(attempt.execution_result.is_none());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "stop_boundary" && audit.outcome == "rejected:workspace_writer_denied"
    }));
    assert!(
        !runner
            .store()
            .events()
            .iter()
            .any(|event| { event.event_type == "attempt_completed" })
    );

    writer.kill().expect("kill external writer");
    writer.wait().expect("reap external writer");
    let result = runner
        .finish_attempt()
        .expect("finish succeeds after writer is gone");
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Stopped
    );
    assert!(result.artifacts.contains_key("result.txt"));
}
