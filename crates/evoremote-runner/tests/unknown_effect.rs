mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use evoremote_protocol::e2::SideEffectClass;
use evoremote_runner::effects::ApplyError;
use evoremote_runner::{
    AttemptStart, EffectError, EffectState, FaultTarget, RunnerError, RuntimeState, StopEvidence,
    TerminalSpec, process_alive,
};
use serde_json::Value;

fn wait_for_file(path: &std::path::Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        assert!(Instant::now() < deadline, "file never appeared: {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_until_dead(pids: &[u32]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if pids.iter().all(|pid| !process_alive(*pid)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "processes still alive: {:?}",
            pids.iter()
                .filter(|pid| process_alive(**pid))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn fs_unknown_effect_after_restart_requires_review_and_is_never_replayed() {
    let env = TestEnv::new("unknown-fs");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "unkfs", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);

    runner.effects().arm_crash_after_apply(FaultTarget::FsWrite);
    let err = runner
        .fs_write_effect("effect.txt", "applied-before-crash\n")
        .expect_err("fault injection must simulate crash after apply");
    let operation_id = match &err {
        EffectError::SimulatedCrash {
            operation_id,
            class,
        } => {
            assert_eq!(class, "file_or_network");
            operation_id.clone()
        }
        other => panic!("unexpected error: {other:?}"),
    };
    assert_eq!(
        std::fs::read_to_string(workspace.join("effect.txt")).unwrap(),
        "applied-before-crash\n",
        "the effect landed on disk before the simulated crash"
    );
    let in_flight = runner.store().effects();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].state, EffectState::Applying);
    assert_eq!(in_flight[0].effect_status, "accepted_in_flight");
    assert!(!in_flight[0].zero_increment_claim);
    assert_eq!(in_flight[0].operation_id.to_string(), operation_id);

    // Overwrite the file after the crash: if recovery replayed the effect the
    // sentinel would be clobbered. It must stay untouched.
    std::fs::write(workspace.join("effect.txt"), "operator-sentinel\n").unwrap();
    drop(runner);

    let mut recovered = open_runner(addr, &flow, &env, state_dir);
    let start = recovered
        .begin_attempt(begin_request(&flow))
        .expect("begin after restart");
    let reviews = match start {
        AttemptStart::BlockedForReview { attempt_id, reviews } => {
            assert_eq!(attempt_id.to_string(), flow.target_attempt_id);
            reviews
        }
        other => panic!("expected blocked for review, got {other:?}"),
    };
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review.operation_id.to_string(), operation_id);
    assert_eq!(review.attempt_id.to_string(), flow.target_attempt_id);
    assert_eq!(review.execution_epoch, 2);
    assert_eq!(review.class, SideEffectClass::FileOrNetwork);
    assert_eq!(review.operation, "fs_write:effect.txt");
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(review.effect_status, "unknown_requires_review");
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim, "no zero-increment claim allowed");
    assert!(!review.replayed, "unknown effects are never replayed");
    assert!(review.stop_evidence.is_none());
    assert!(!review.reason.is_empty());

    assert_eq!(recovered.store().attempt().unwrap().state, RuntimeState::Blocked);
    assert_eq!(recovered.store().pending_reviews().len(), 1);
    let record = &recovered.store().effects()[0];
    assert_eq!(record.state, EffectState::UnknownRequiresReview);
    assert_eq!(record.effect_status, "unknown_requires_review");
    assert_eq!(
        record.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!record.zero_increment_claim);
    assert_eq!(
        std::fs::read_to_string(workspace.join("effect.txt")).unwrap(),
        "operator-sentinel\n",
        "recovery must not replay the fs effect"
    );
    assert!(
        recovered.store().audits().iter().any(|audit| {
            audit.operation == "effect_review"
                && audit.outcome == "rejected:unknown_requires_review"
                && audit.detail.contains(&operation_id)
        }),
        "recovery must audit unknown effect review"
    );

    let events = task_events(addr, &flow.task_id);
    let unknown_event = events
        .iter()
        .find(|event| event["type"] == "effect_unknown_requires_review")
        .expect("controller accepted effect_unknown_requires_review event");
    assert_eq!(unknown_event["payload"]["effect_status"], "unknown_requires_review");
    assert_eq!(
        unknown_event["payload"]["review_decision"],
        "pending_operator_review"
    );
    assert_eq!(unknown_event["payload"]["zero_increment_claim"], false);
    assert_eq!(unknown_event["payload"]["replayed"], false);
    assert_eq!(unknown_event["payload"]["review"]["operation_id"], operation_id.as_str());
    assert_eq!(unknown_event["payload"]["review"]["replayed"], false);
    assert_eq!(
        unknown_event["payload"]["review"]["zero_increment_claim"],
        false
    );
    let blocked_event = events
        .iter()
        .find(|event| event["type"] == "attempt_blocked")
        .expect("controller accepted attempt_blocked event");
    assert_eq!(blocked_event["payload"]["reason"], "unknown_effect_review");
    assert_eq!(blocked_event["payload"]["zero_increment_claim"], false);

    // A blocked attempt cannot dispatch further effects or run prompts.
    let second = recovered
        .fs_write_effect("second.txt", "must not be written\n")
        .expect_err("no active host while blocked");
    match second {
        EffectError::Rejected { code, .. } => assert_eq!(code, "no_active_attempt"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!workspace.join("second.txt").exists());
    assert!(matches!(
        recovered.run_prompt(),
        Err(RunnerError::AttemptConflict(_))
    ));
    assert_eq!(recovered.store().effects().len(), 1);

    // Repeated restart/recovery reports the same pending review without
    // duplicating recovery events.
    let event_count = recovered
        .store()
        .events()
        .iter()
        .filter(|event| event.event_type == "effect_unknown_requires_review")
        .count();
    let again = recovered
        .begin_attempt(begin_request(&flow))
        .expect("begin again");
    match again {
        AttemptStart::BlockedForReview { reviews, .. } => {
            assert_eq!(reviews.len(), 1);
            assert_eq!(reviews[0].operation_id.to_string(), operation_id);
        }
        other => panic!("expected blocked again, got {other:?}"),
    }
    let event_count_after = recovered
        .store()
        .events()
        .iter()
        .filter(|event| event.event_type == "effect_unknown_requires_review")
        .count();
    assert_eq!(event_count_after, event_count);
    assert_eq!(recovered.store().attempt().unwrap().state, RuntimeState::Blocked);
}

#[test]
fn network_unknown_effect_after_restart_requires_review_and_is_never_replayed() {
    let env = TestEnv::new("unknown-net");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "unknet", "one", true);
    let server = TcpCountingServer::start();
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);

    let payload = b"network-effect-payload";
    runner.effects().arm_crash_after_apply(FaultTarget::Network);
    let err = runner
        .network_effect(server.addr, payload)
        .expect_err("fault injection must simulate crash after network apply");
    let operation_id = match &err {
        EffectError::SimulatedCrash {
            operation_id,
            class,
        } => {
            assert_eq!(class, "file_or_network");
            operation_id.clone()
        }
        other => panic!("unexpected error: {other:?}"),
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.total_bytes.load(std::sync::atomic::Ordering::SeqCst) < payload.len() {
        assert!(Instant::now() < deadline, "server did not receive payload");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        server.total_bytes.load(std::sync::atomic::Ordering::SeqCst),
        payload.len()
    );
    let in_flight = runner.store().effects();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].state, EffectState::Applying);
    assert_eq!(in_flight[0].effect_status, "accepted_in_flight");
    assert_eq!(in_flight[0].class, SideEffectClass::FileOrNetwork);
    drop(runner);

    let mut recovered = open_runner(addr, &flow, &env, state_dir);
    let reviews = match recovered
        .begin_attempt(begin_request(&flow))
        .expect("begin after restart")
    {
        AttemptStart::BlockedForReview { reviews, .. } => reviews,
        other => panic!("expected blocked for review, got {other:?}"),
    };
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review.operation_id.to_string(), operation_id);
    assert_eq!(review.class, SideEffectClass::FileOrNetwork);
    assert!(review.operation.starts_with("network_request:"));
    assert!(review.operation.contains(&server.addr.to_string()));
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(review.effect_status, "unknown_requires_review");
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim);
    assert!(!review.replayed);
    assert!(review.stop_evidence.is_none());
    assert_eq!(recovered.store().attempt().unwrap().state, RuntimeState::Blocked);
    assert!(!workspace.join("result.txt").exists());

    // No network replay: connection and byte counters are unchanged.
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "recovery must not reconnect to the endpoint"
    );
    assert_eq!(
        server.total_bytes.load(std::sync::atomic::Ordering::SeqCst),
        payload.len(),
        "recovery must not resend the payload"
    );

    let events = task_events(addr, &flow.task_id);
    let unknown_event = events
        .iter()
        .find(|event| event["type"] == "effect_unknown_requires_review")
        .expect("controller accepted unknown-effect event");
    assert_eq!(unknown_event["payload"]["zero_increment_claim"], false);
    assert_eq!(unknown_event["payload"]["replayed"], false);
    assert_eq!(
        unknown_event["payload"]["review"]["operation_id"],
        operation_id.as_str()
    );
    assert_eq!(
        unknown_event["payload"]["review"]["operation"],
        review.operation
    );
    assert!(events.iter().any(|event| event["type"] == "attempt_blocked"));
}

#[test]
fn terminal_unknown_effect_recovery_kills_orphaned_tree_and_records_stop_evidence() {
    let env = TestEnv::new("unknown-term");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "unkterm", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = std::path::PathBuf::from(&info.workspace);
    let ctx = runner.active_context().expect("active context");
    let group_file = env.dir.join("group.pid");
    let escaped_file = env.dir.join("escaped.pid");
    let ready_file = env.dir.join("ready");
    let fixture_bin = env!("CARGO_BIN_EXE_evoremote-process-tree-fixture");
    let terminals = runner.terminals();
    let effects = runner.effects();
    let store = runner.store();
    let store_for_closure = Arc::clone(&store);
    let captured = Arc::new(Mutex::new(None));
    let captured_in = Arc::clone(&captured);
    let group_for_closure = group_file.clone();
    let escaped_for_closure = escaped_file.clone();
    let ready_for_closure = ready_file.clone();
    let workspace_for_closure = workspace.clone();
    effects.arm_crash_after_apply(FaultTarget::TerminalCommand);
    let err = effects
        .terminal_execute(&ctx, "terminal_tree_recovery", move |record| {
            let mut spec = TerminalSpec::new(fixture_bin);
            spec.args = vec![
                group_for_closure.to_string_lossy().into_owned(),
                escaped_for_closure.to_string_lossy().into_owned(),
                ready_for_closure.to_string_lossy().into_owned(),
            ];
            spec.cwd = Some(workspace_for_closure.to_string_lossy().into_owned());
            let handle = terminals
                .spawn(spec)
                .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
            store_for_closure
                .set_effect_process(
                    &record.operation_id,
                    handle.pid,
                    handle.pgid,
                    Some(handle.terminal_id.clone()),
                )
                .map_err(|e| ApplyError::NotApplied(e.to_string()))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready_for_closure.exists() {
                if Instant::now() >= deadline {
                    return Err(ApplyError::NotApplied("fixture not ready".to_string()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            *captured_in.lock().unwrap() = Some(handle.clone());
            let terminal_id = handle.terminal_id.clone();
            Ok((handle, serde_json::json!({"terminal_id": terminal_id})))
        })
        .expect_err("fault injection must simulate crash after terminal spawn");
    match &err {
        EffectError::SimulatedCrash { class, .. } => assert_eq!(class, "terminal_command"),
        other => panic!("unexpected error: {other:?}"),
    }
    let handle = captured.lock().unwrap().clone().expect("captured terminal handle");
    let group_pid: u32 = wait_for_file(&group_file).parse().unwrap();
    let escaped_pid: u32 = wait_for_file(&escaped_file).parse().unwrap();
    let _ = wait_for_file(&ready_file);
    assert!(process_alive(handle.pid));
    assert!(process_alive(group_pid));
    assert!(process_alive(escaped_pid));
    let record = &store.effects()[0];
    assert_eq!(record.state, EffectState::Applying);
    assert_eq!(record.root_pid, Some(handle.pid));
    assert_eq!(record.pgid, Some(handle.pgid));
    assert_eq!(
        record.terminal_id.as_deref(),
        Some(handle.terminal_id.as_str())
    );
    drop(effects);
    drop(store);
    drop(runner);

    // Restart recovery must discover and kill the orphaned process tree from
    // the persisted root pid/pgid and attach stop evidence to the review.
    let mut recovered = open_runner(addr, &flow, &env, state_dir);
    let reviews = match recovered
        .begin_attempt(begin_request(&flow))
        .expect("begin after restart")
    {
        AttemptStart::BlockedForReview { reviews, .. } => reviews,
        other => panic!("expected blocked for review, got {other:?}"),
    };
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review.class, SideEffectClass::TerminalCommand);
    assert_eq!(review.state, EffectState::UnknownRequiresReview);
    assert_eq!(review.effect_status, "unknown_requires_review");
    assert_eq!(
        review.review_decision.as_deref(),
        Some("pending_operator_review")
    );
    assert!(!review.zero_increment_claim);
    assert!(!review.replayed);
    let evidence_value = review
        .stop_evidence
        .clone()
        .expect("terminal recovery attaches stop evidence");
    let evidence: StopEvidence =
        serde_json::from_value(evidence_value.clone()).expect("valid stop evidence");
    assert_eq!(evidence.root_pid, handle.pid);
    assert_eq!(evidence.pgid, handle.pgid);
    assert_eq!(evidence.method, "setpgid+killpg+proc_tree");
    assert!(evidence.stop_confirmed, "evidence={evidence_value}");
    assert!(evidence.alive_after.is_empty(), "evidence={evidence_value}");
    for pid in [handle.pid, group_pid, escaped_pid] {
        assert!(
            evidence.tracked_pids.contains(&pid),
            "tracked_pids missing {pid}: {evidence_value}"
        );
    }
    wait_until_dead(&[handle.pid, group_pid, escaped_pid]);

    let stored = &recovered.store().effects()[0];
    assert_eq!(stored.state, EffectState::UnknownRequiresReview);
    assert_eq!(stored.stop_evidence, Some(evidence_value.clone()));
    assert_eq!(recovered.store().attempt().unwrap().state, RuntimeState::Blocked);
    let events = task_events(addr, &flow.task_id);
    let unknown_event = events
        .iter()
        .find(|event| event["type"] == "effect_unknown_requires_review")
        .expect("unknown-effect event");
    let payload: &Value = &unknown_event["payload"];
    assert_eq!(payload["review"]["stop_evidence"]["stop_confirmed"], true);
    assert_eq!(payload["review"]["stop_evidence"]["root_pid"], handle.pid);
    assert_eq!(payload["review"]["zero_increment_claim"], false);
    assert_eq!(payload["review"]["replayed"], false);
}
