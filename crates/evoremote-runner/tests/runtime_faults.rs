mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use evoremote_protocol::e2::SideEffectClass;
use evoremote_runner::{
    AttemptStart, EffectError, EffectState, Runner, RunnerError, RuntimeState, process_alive,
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

fn assert_blocked_unknown_terminal(
    runner: &Runner,
    workspace: &Path,
    reason_fragment: &str,
    new_unknown_effects: usize,
) -> u32 {
    let attempt = runner.store().attempt().expect("attempt");
    assert_eq!(attempt.state, RuntimeState::Blocked);
    let last_error = attempt.last_error.as_deref().unwrap_or("");
    assert!(
        last_error.contains(reason_fragment),
        "last_error={last_error:?} missing {reason_fragment:?}"
    );

    let reviews = runner.store().pending_reviews();
    assert_eq!(reviews.len(), 1, "reviews={reviews:?}");
    let review = &reviews[0];
    assert_eq!(review.class, SideEffectClass::TerminalCommand);
    assert_eq!(review.operation, "terminal:sh");
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(review.effect_status, "unknown_requires_review");
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim);
    assert!(!review.replayed);
    let review_evidence = review.stop_evidence.as_ref().expect("review stop evidence");
    assert_eq!(
        review_evidence["stop_confirmed"], true,
        "evidence={review_evidence}"
    );

    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1, "effects={effects:?}");
    let effect = &effects[0];
    assert_eq!(effect.state, EffectState::UnknownRequiresReview);
    assert_eq!(effect.effect_status, "unknown_requires_review");
    assert_eq!(
        effect.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert_eq!(
        effect.error_code.as_deref(),
        Some("unknown_effect_requires_review")
    );
    assert!(!effect.zero_increment_claim);
    let pid = effect.root_pid.expect("effect root pid");
    assert_eq!(pid, wait_for_pid_file(&workspace.join("terminal.pid")));
    let evidence = effect.stop_evidence.as_ref().expect("effect stop evidence");
    assert_eq!(evidence["stop_confirmed"], true, "evidence={evidence}");
    assert_eq!(evidence["root_pid"], pid);
    assert_eq!(evidence["alive_after"], json!([]));
    wait_until_dead(pid);
    wait_until_terminals_quiescent(runner);

    let audits = runner.store().audits();
    assert!(
        audits.iter().any(|audit| {
            audit.operation == "stop_boundary"
                && audit.outcome == "applied"
                && audit.detail.starts_with("fault:")
        }),
        "missing stop_boundary fault audit: {audits:?}"
    );
    assert!(audits.iter().any(|audit| {
        audit.operation == "runtime_transition"
            && audit.outcome == "applied"
            && audit.detail.contains("(stop_boundary:fault)")
            && audit.detail.contains("blocked")
    }));
    assert!(audits.iter().any(|audit| {
        audit.operation == "effect_review" && audit.outcome == "rejected:unknown_requires_review"
    }));

    let events = runner.store().events();
    assert!(events.iter().any(|event| {
        event.event_type == "runtime_state_changed"
            && event.payload["reason"] == "stop_boundary:fault"
    }));
    let blocked = events
        .iter()
        .find(|event| event.event_type == "attempt_blocked")
        .expect("local attempt_blocked event");
    assert_eq!(blocked.payload["zero_increment_claim"], false);
    assert_eq!(blocked.payload["unknown_effects"], new_unknown_effects);
    assert_eq!(blocked.payload["reviews"], 1);
    if new_unknown_effects > 0 {
        assert_eq!(blocked.payload["stop_evidences"][0]["stop_confirmed"], true);
    } else {
        assert!(events.iter().any(|event| {
            event.event_type == "terminal_stop_evidence"
                && event.payload["evidence"]["stop_confirmed"] == true
        }));
    }
    assert_eq!(blocked.payload["requests_quiescent"], true);
    assert_eq!(blocked.payload["session_shutdown_confirmed"], true);
    assert_eq!(blocked.payload["runtime_state"], "blocked");
    assert!(
        !events
            .iter()
            .any(|event| event.event_type == "attempt_completed"),
        "blocked attempt must never emit attempt_completed"
    );
    pid
}

fn assert_attempt_blocked_rejects_finish_and_continue(
    runner: &mut Runner,
    workspace: &Path,
    addr: std::net::SocketAddr,
    flow: &Flow,
) {
    let effects_before = runner.store().effects().len();
    let finish = runner
        .finish_attempt()
        .expect_err("finish must be forbidden");
    assert!(
        matches!(finish, RunnerError::BlockedForReview(_)),
        "unexpected finish error: {finish:?}"
    );
    let continue_error = runner
        .run_prompt_text("must not continue")
        .expect_err("continue must be forbidden");
    assert!(
        matches!(continue_error, RunnerError::AttemptConflict(_)),
        "unexpected continue error: {continue_error:?}"
    );
    let second = runner
        .fs_write_effect("blocked.txt", "must not write\n")
        .expect_err("effect dispatch must be forbidden");
    match second {
        EffectError::Rejected { code, .. } => assert_eq!(code, "no_active_attempt"),
        other => panic!("unexpected effect error: {other:?}"),
    }
    assert!(!workspace.join("blocked.txt").exists());
    assert_eq!(runner.store().effects().len(), effects_before);
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Blocked
    );

    let events = task_events(addr, &flow.task_id);
    assert!(
        events
            .iter()
            .any(|event| event["type"] == "attempt_blocked")
    );
    assert!(
        !events
            .iter()
            .any(|event| event["type"] == "attempt_completed")
    );
}

#[test]
fn acp_timeout_before_30s_terminal_wait_blocks_attempt_and_marks_effect_unknown() {
    let env = TestEnv::new("fault-timeout");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "fault-timeout", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut config = runner_config(addr, &flow, state_dir, env.runner_clock());
    // Reproduces the window conflict: terminal/wait_for_exit waits 30s while
    // the ACP request deadline is 10s.
    config.acp_timeout_ms = 10_000;
    let mut runner = Runner::open(config).expect("open runner");
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let started = Instant::now();
    let err = runner
        .run_prompt_text("LONG_TERMINAL_WAIT")
        .expect_err("long terminal wait must time out the ACP request");
    let elapsed = started.elapsed();
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("timed out")),
        "unexpected error: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "timeout cleanup took too long: {elapsed:?}"
    );

    assert_blocked_unknown_terminal(&runner, &workspace, "acp runtime fault", 1);
    assert_eq!(runner.session_id(), None);
    assert_eq!(runner.active_context(), None);
    assert_attempt_blocked_rejects_finish_and_continue(&mut runner, &workspace, addr, &flow);
}

#[test]
fn lost_agent_stdout_blocks_and_marks_inflight_terminal_unknown() {
    let env = TestEnv::new("fault-lost-stdout");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "fault-lost-stdout", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let err = runner
        .run_prompt_text("LOST_STDOUT")
        .expect_err("lost agent stdout must fail the prompt");
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("acp runtime fault")),
        "unexpected error: {err:?}"
    );
    assert_blocked_unknown_terminal(&runner, &workspace, "acp runtime fault", 1);
    assert_attempt_blocked_rejects_finish_and_continue(&mut runner, &workspace, addr, &flow);
}

#[test]
fn prompt_error_with_inflight_terminal_blocks_and_marks_unknown() {
    let env = TestEnv::new("fault-prompt-error");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "fault-prompt-error", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let err = runner
        .run_prompt_text("PROMPT_ERROR")
        .expect_err("prompt error must fail the run");
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("injected prompt failure")),
        "unexpected error: {err:?}"
    );
    assert_blocked_unknown_terminal(&runner, &workspace, "injected prompt failure", 1);
    assert_attempt_blocked_rejects_finish_and_continue(&mut runner, &workspace, addr, &flow);
}

#[test]
fn agent_killed_terminal_requires_review_and_is_never_completed() {
    let env = TestEnv::new("fault-kill-terminal");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "fault-kill-terminal", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let err = runner
        .run_prompt_text("KILL_LONG_TERMINAL")
        .expect_err("killed terminal must block the attempt for review");
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("requiring review")),
        "unexpected error: {err:?}"
    );
    let pid = assert_blocked_unknown_terminal(
        &runner,
        &workspace,
        "agent completed prompt with 1 effect(s) requiring review",
        0,
    );
    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::UnknownRequiresReview);
    assert_eq!(
        effects[0].error_message.as_deref(),
        Some("terminal killed by agent; outcome requires review")
    );
    assert!(effects[0].stop_evidence.is_some());
    assert!(
        task_events(addr, &flow.task_id)
            .iter()
            .all(|event| { event["type"] != "terminal_exit" })
    );
    wait_until_dead(pid);
    assert_attempt_blocked_rejects_finish_and_continue(&mut runner, &workspace, addr, &flow);
}

#[test]
fn agent_released_terminal_requires_review_and_is_never_completed() {
    let env = TestEnv::new("fault-release-terminal");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "fault-release-terminal", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let err = runner
        .run_prompt_text("RELEASE_LONG_TERMINAL")
        .expect_err("released running terminal must block for review");
    assert!(
        matches!(&err, RunnerError::BlockedForReview(reason) if reason.contains("requiring review")),
        "unexpected error: {err:?}"
    );
    let pid = assert_blocked_unknown_terminal(
        &runner,
        &workspace,
        "agent completed prompt with 1 effect(s) requiring review",
        0,
    );
    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::UnknownRequiresReview);
    assert_eq!(
        effects[0].error_message.as_deref(),
        Some("terminal killed by release; outcome requires review")
    );
    wait_until_dead(pid);
    assert_attempt_blocked_rejects_finish_and_continue(&mut runner, &workspace, addr, &flow);
}
