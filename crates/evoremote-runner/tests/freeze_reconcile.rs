mod common;

use std::path::PathBuf;

use common::*;
use evoremote_runner::{AttemptStart, EffectError, EffectState, Runner, RunnerError, RuntimeState};

#[test]
fn local_freeze_lease_blocks_dispatch_and_reconcile_requires_authoritative_epoch() {
    let env = TestEnv::new("freeze-reconcile");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "freeze", "one", true);
    let proxy = ToggleProxy::start(addr);
    let state_dir = env.dir.join("runner-state");
    let config = runner_config(proxy.addr, &flow, state_dir, env.runner_clock());
    let mut runner = Runner::open(config).expect("open runner via proxy");
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = PathBuf::from(&info.workspace);
    assert!(!runner.store().is_frozen());

    let healthy = runner.heartbeat_tick().expect("heartbeat through proxy");
    assert!(!healthy.frozen);
    assert!(!healthy.requires_reconcile);

    // Controller becomes unreachable: freeze only after the lease elapses.
    proxy.set_target(None);
    env.advance(4_999);
    let err = runner
        .heartbeat_tick()
        .expect_err("heartbeat must fail while unreachable");
    match &err {
        RunnerError::Controller(client_err) => assert!(client_err.is_transport()),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(
        !runner.store().is_frozen(),
        "lease not expired yet at 4999ms"
    );

    env.advance(5_001);
    let err = runner
        .heartbeat_tick()
        .expect_err("heartbeat must fail after lease");
    match &err {
        RunnerError::Controller(client_err) => assert!(client_err.is_transport()),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(runner.store().is_frozen());
    assert_eq!(
        runner.store().freeze_reason().as_deref(),
        Some("controller_unreachable_freeze_lease_expired:10000ms")
    );
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "freeze"
            && audit.outcome == "applied"
            && audit.detail == "controller_unreachable_freeze_lease_expired:10000ms"
    }));
    assert!(runner
        .store()
        .events()
        .iter()
        .any(|event| event.event_type == "runner_frozen"));

    // Frozen runner rejects effects locally, persists a Rejected record and
    // never reaches the controller dispatch endpoint.
    let err = runner
        .fs_write_effect("blocked.txt", "must not land\n")
        .expect_err("local freeze must block effect");
    match &err {
        EffectError::LocalFrozen { operation_id } => {
            assert!(operation_id.starts_with("op-2-"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!workspace.join("blocked.txt").exists());
    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::Rejected);
    assert_eq!(effects[0].effect_status, "rejected_local_freeze");
    assert_eq!(effects[0].error_code.as_deref(), Some("runner_locally_frozen"));
    assert!(!effects[0].zero_increment_claim);
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "effect" && audit.outcome == "rejected:runner_locally_frozen"
    }));
    assert!(
        !get_audit(addr).iter().any(|record| record["operation"] == "dispatch"),
        "local freeze must not dispatch to controller"
    );

    // Restore connectivity. A wrong-epoch reconcile is rejected by the
    // controller and audited locally; the runner stays frozen.
    proxy.set_target(Some(addr));
    let err = runner
        .reconcile_epoch(1)
        .expect_err("wrong epoch reconcile must be rejected");
    match &err {
        RunnerError::Controller(client_err) => assert_eq!(client_err.code(), "epoch_fenced"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(runner.store().is_frozen());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "reconcile" && audit.outcome == "rejected:epoch_fenced"
    }));
    assert!(audit_has(addr, "reconcile", "rejected:epoch_fenced"));

    // Authoritative reconcile clears the local freeze and re-enables writes.
    let reconcile = runner.reconcile().expect("correct epoch reconcile");
    assert!(reconcile.reconciled);
    assert!(!reconcile.frozen);
    assert_eq!(reconcile.authoritative_epoch, 2);
    assert!(!runner.store().is_frozen());
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "reconcile" && audit.outcome == "applied"
    }));
    assert!(audit_has(addr, "reconcile", "applied"));
    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    assert_eq!(report["frozen"], false);
    assert_eq!(report["requires_reconcile"], false);

    let outcome = runner
        .fs_write_effect("after_reconcile.txt", "reconciled\n")
        .expect("effect succeeds after reconcile");
    assert_eq!(outcome.path, "after_reconcile.txt");
    assert_eq!(
        std::fs::read_to_string(workspace.join("after_reconcile.txt")).unwrap(),
        "reconciled\n"
    );
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Running);
}

#[test]
fn controller_lease_freeze_rejects_dispatch_latches_freeze_and_clears_on_reconcile() {
    let env = TestEnv::new("freeze-lease-controller");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "lease", "one", true);
    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir);
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    let workspace = PathBuf::from(&info.workspace);
    let healthy = runner.heartbeat_tick().expect("heartbeat");
    assert!(!healthy.frozen);

    // Controller observes the runner heartbeat lease expired when the next
    // dispatch arrives after >10s without heartbeat.
    env.advance(10_001);
    let err = runner
        .fs_write_effect("stale.txt", "must not land\n")
        .expect_err("controller lease freeze must reject dispatch");
    match &err {
        EffectError::Rejected { code, .. } => assert_eq!(code, "runner_frozen"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!workspace.join("stale.txt").exists());
    assert!(runner.store().is_frozen());
    assert_eq!(
        runner.store().freeze_reason().as_deref(),
        Some("controller_runner_frozen")
    );
    let effects = runner.store().effects();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].state, EffectState::Rejected);
    assert_eq!(effects[0].error_code.as_deref(), Some("runner_frozen"));
    assert!(!effects[0].zero_increment_claim);
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "effect" && audit.outcome == "rejected:runner_frozen"
    }));
    assert!(audit_has(addr, "dispatch", "rejected:runner_frozen"));

    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    assert_eq!(report["frozen"], true);
    assert_eq!(report["new_dispatch_frozen"], true);
    assert_eq!(report["requires_reconcile"], true);
    assert_eq!(report["zero_increment_claim"], false);
    assert!(
        report["in_flight"].as_array().is_some_and(|items| items.is_empty()),
        "rejected dispatch must not be recorded as in-flight: {report}"
    );

    let reconcile = runner.reconcile().expect("reconcile clears freeze");
    assert!(reconcile.reconciled);
    assert!(!reconcile.frozen);
    assert!(reconcile.was_frozen, "controller freeze must have been latched");
    assert_eq!(reconcile.authoritative_epoch, 2);
    assert!(!runner.store().is_frozen());
    let report = freeze_report(addr, &flow.target_token, &flow.target_runner_id);
    assert_eq!(report["frozen"], false);
    assert_eq!(report["requires_reconcile"], false);

    let outcome = runner
        .fs_write_effect("retry.txt", "after reconcile\n")
        .expect("retry succeeds after reconcile");
    assert_eq!(outcome.path, "retry.txt");
    assert_eq!(
        std::fs::read_to_string(workspace.join("retry.txt")).unwrap(),
        "after reconcile\n"
    );
    assert!(audit_has(addr, "dispatch", "applied"));
    let retry_event = task_events(addr, &flow.task_id)
        .into_iter()
        .find(|event| {
            event["type"] == "fs_write" && event["payload"]["path"] == "retry.txt"
        })
        .expect("accepted retry dispatch observed as fs_write event");
    assert_eq!(
        retry_event["payload"]["sha256"],
        sha256_prefixed(b"after reconcile\n")
    );
}
