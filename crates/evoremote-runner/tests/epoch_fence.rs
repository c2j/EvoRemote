mod common;

use std::path::Path;

use common::*;
use evoremote_runner::{AttemptStart, EffectError, RunnerError, RuntimeState};
use serde_json::{Value, json};

fn release_and_commit(addr: std::net::SocketAddr, flow: &Flow) {
    let (grant_id, grant_version) = issue_grant_req(addr, &flow.task_id, &flow.migration_id, &flow.prefix);
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/source-release", flow.migration_id),
        control(
            json!({
                "source_runner_id": flow.source_runner_id,
                "source_epoch": 1,
                "manifest_digest": flow.manifest_digest,
                "stop_proof_digest": proof(&flow.prefix),
            }),
            Some(&format!("release-{}", flow.prefix)),
        ),
    )
    .assert_ok();
    let commit = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({
                "ready_credential": flow.ready_credential,
                "grant_id": grant_id,
                "grant_version": grant_version
            }),
            Some(&format!("commit-{}", flow.prefix)),
            None,
            None,
            None,
        ),
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
}

fn reverse_commit(
    addr: std::net::SocketAddr,
    flow: &Flow,
    workspace: &Path,
) -> (String, String, String, String) {
    let snapshot = evoremote_runner::read_workspace_snapshot(workspace).expect("workspace snapshot");
    let artifacts = evoremote_runner::snapshot_artifacts(&snapshot);
    let workspace_digest = evoremote_runner::artifacts_digest(&artifacts);
    let mut files = serde_json::Map::new();
    for (path, bytes) in snapshot {
        files.insert(
            path,
            Value::String(String::from_utf8(bytes).expect("utf8 workspace export")),
        );
    }
    let bundle = json!({
        "attempt_id": flow.target_attempt_id,
        "migration_id": flow.migration_id,
        "execution_epoch": 2,
        "files": Value::Object(files),
        "artifacts": artifacts,
        "workspace_digest": workspace_digest,
    });
    let reverse_package = reverse_package_from_bundle(&flow.prefix, &bundle);

    let rv_migration_id = format!("rv-{}-mig", flow.prefix);
    let rv_runner_id = format!("rv-{}-desk-runner", flow.prefix);
    let rv_attempt_id = format!("rv-{}-desk-attempt", flow.prefix);
    let rv_platform_id = format!("rv-{}-desk-platform", flow.prefix);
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
            Some(&format!("reverse-create-{}", flow.prefix)),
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
    let rv_credential = validate.json["ready_credential"].clone();
    assert!(rv_credential.is_object(), "{}", validate.text);
    let (rv_grant_id, rv_grant_version) =
        issue_grant_req(addr, &flow.task_id, &rv_migration_id, &format!("{}-rv", flow.prefix));
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{rv_migration_id}/source-release"),
        control(
            json!({
                "source_runner_id": flow.target_runner_id,
                "source_epoch": 2,
                "manifest_digest": rv_manifest_digest,
                "stop_proof_digest": proof(&format!("{}-rv-stop", flow.prefix)),
            }),
            Some(&format!("reverse-release-{}", flow.prefix)),
        ),
    )
    .assert_ok();
    let commit = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{rv_migration_id}/commit"),
        control_envelope(
            json!({
                "ready_credential": rv_credential,
                "grant_id": rv_grant_id,
                "grant_version": rv_grant_version
            }),
            Some(&format!("reverse-commit-{}", flow.prefix)),
            None,
            None,
            None,
        ),
    );
    commit.assert_ok();
    assert_eq!(commit.json["migration"]["phase"], "committed");
    assert_eq!(commit.json["migration"]["owner"]["kind"], "local_runner");
    assert_eq!(commit.json["migration"]["owner_epoch"], 3);
    (
        rv_migration_id,
        rv_runner_id,
        rv_attempt_id,
        rv_platform_id,
    )
}

#[test]
fn start_intent_epoch_fence_checks_are_enforced_directly_and_by_runner() {
    let env = TestEnv::new("epoch-fence");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "epoch", "one", false);

    // Runner cannot bind before commit: controller rejects not_committed and
    // the runner persists a rejected audit without creating an attempt/effect.
    let pre_state_dir = env.dir.join("runner-precommit");
    let mut pre_runner = open_runner(addr, &flow, &env, pre_state_dir);
    let err = pre_runner
        .begin_attempt(begin_request(&flow))
        .expect_err("begin before commit must fail");
    match &err {
        RunnerError::Controller(client_err) => assert_eq!(client_err.code(), "not_committed"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(pre_runner.store().attempt().is_none());
    assert!(pre_runner.store().effects().is_empty());
    assert!(pre_runner.store().audits().iter().any(|audit| {
        audit.operation == "start_claim" && audit.outcome == "rejected:not_committed"
    }));
    assert!(audit_has(addr, "claim_start", "rejected:not_committed"));
    drop(pre_runner);

    release_and_commit(addr, &flow);
    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["phase"], "committed");
    assert_eq!(task.json["task"]["execution_epoch"], 2);
    assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1]));
    let migration = get_migration(addr, &flow.migration_id);
    migration.assert_ok();
    assert_eq!(migration.json["migration"]["start_intent"]["start_state"], "issued");
    let intent_id = migration.json["migration"]["start_intent"]["intent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!intent_id.is_empty());

    // Dispatch is frozen while the start intent is still unclaimed.
    dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-before-claim",
        "terminal_command",
    )
    .assert_error(423, "start_unknown_frozen");

    // Ack before claim is rejected with start_not_claimed and audited.
    ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    )
    .assert_error(409, "start_not_claimed");

    // Wrong attempt/platform identity cannot claim the bound start intent.
    claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        "intruder-attempt",
        &flow.platform_instance_id,
    )
    .assert_error(409, "second_writer_denied");
    claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        "intruder-platform",
    )
    .assert_error(409, "second_writer_denied");

    // Claim by the recognized identity transitions issued -> claimed_unknown.
    let claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    claim.assert_ok();
    assert_eq!(claim.json["start_state"], "claimed_unknown");
    assert_eq!(claim.json["replayed"], false);
    assert_eq!(claim.json["intent_id"], intent_id.as_str());
    let replay = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    replay.assert_ok();
    assert_eq!(replay.json["replayed"], true);
    assert_eq!(replay.json["start_state"], "claimed_unknown");

    // Still frozen between claim and ack.
    dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-before-ack",
        "terminal_command",
    )
    .assert_error(423, "start_unknown_frozen");

    // Ack identity mismatches and refused confirmation are rejected and audited.
    ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        "intruder-intent",
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    )
    .assert_error(409, "second_writer_denied");
    ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        "intruder-platform",
        true,
    )
    .assert_error(409, "second_writer_denied");
    internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/start/ack", flow.target_runner_id),
        json!({
            "migration_id": flow.migration_id,
            "intent_id": intent_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "platform_instance_id": flow.platform_instance_id,
            "confirmed_resumed": false,
        }),
    )
    .assert_error(409, "start_not_resumed");

    let ack = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    );
    ack.assert_ok();
    assert_eq!(ack.json["start_state"], "confirmed");
    assert_eq!(ack.json["phase"], "resumed");
    assert_eq!(ack.json["replayed"], false);
    let ack_replay = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    );
    ack_replay.assert_ok();
    assert_eq!(ack_replay.json["replayed"], true);
    assert_eq!(ack_replay.json["start_state"], "confirmed");

    // Dispatch is accepted only after ack confirms the start.
    let accepted = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-after-ack",
        "terminal_command",
    );
    accepted.assert_ok();
    assert_eq!(accepted.json["accepted"], true);

    for (operation, outcome) in [
        ("dispatch", "rejected:start_unknown_frozen"),
        ("ack_start", "rejected:start_not_claimed"),
        ("claim_start", "rejected:second_writer_denied"),
        ("ack_start", "rejected:second_writer_denied"),
        ("ack_start", "rejected:start_not_resumed"),
        ("claim_start", "applied"),
        ("ack_start", "applied"),
    ] {
        assert!(
            audit_has(addr, operation, outcome),
            "missing controller audit {operation} {outcome}"
        );
    }

    // The runner consumes the already-confirmed intent (claim/ack replay) and
    // becomes the single active writer for epoch 2.
    let state_dir = env.dir.join("runner-active");
    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());
    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin attempt") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running, got {other:?}"),
    };
    assert_eq!(info.execution_epoch, 2);
    assert_eq!(info.intent_id.to_string(), intent_id);
    let attempt = runner.store().attempt().unwrap();
    assert_eq!(attempt.state, RuntimeState::Running);
    assert_eq!(attempt.execution_epoch, 2);
    assert_eq!(attempt.intent_id.as_ref().unwrap().to_string(), intent_id);
    let workspace = std::path::PathBuf::from(&info.workspace);
    let _ = runner
        .fs_write_effect("before-reverse.txt", "epoch2\n")
        .expect("epoch 2 effect accepted");
    assert_eq!(
        std::fs::read_to_string(workspace.join("before-reverse.txt")).unwrap(),
        "epoch2\n"
    );

    // Simulate the back-migration commit: task owner moves to epoch 3 while
    // the epoch-2 runner is still alive and holds an active host.
    let (rv_migration_id, _rv_runner_id, rv_attempt_id, rv_platform_id) =
        reverse_commit(addr, &flow, &workspace);
    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["execution_epoch"], 3);
    assert_eq!(task.json["task"]["active_fenced_epochs"], json!([1, 2]));

    // Direct old-epoch messages are rejected by the persistent fence and audited.
    claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    )
    .assert_error(409, "epoch_fenced");
    claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &rv_migration_id,
        2,
        &rv_attempt_id,
        &rv_platform_id,
    )
    .assert_error(409, "epoch_fenced");
    internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/start/ack", flow.target_runner_id),
        json!({
            "migration_id": rv_migration_id,
            "intent_id": "old-epoch-intent",
            "execution_epoch": 2,
            "attempt_id": rv_attempt_id,
            "platform_instance_id": rv_platform_id,
            "confirmed_resumed": true,
        }),
    )
    .assert_error(409, "epoch_fenced");
    dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-old-epoch",
        "terminal_command",
    )
    .assert_error(409, "epoch_fenced");
    internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/events", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_id": flow.execution_id,
            "attempt_id": flow.target_attempt_id,
            "execution_epoch": 2,
            "event_type": "old_epoch_probe",
            "payload": {"late": true},
        }),
    )
    .assert_error(409, "epoch_fenced");
    internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/cancel-status", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "status": "acknowledged",
        }),
    )
    .assert_error(409, "epoch_fenced");
    reconcile_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
    )
    .assert_error(409, "epoch_fenced");

    // The live runner's next effect is rejected epoch_fenced: no file lands,
    // the effect record is Rejected, and the runner latches locally frozen.
    let effect_err = runner
        .fs_write_effect("after-reverse.txt", "must not land\n")
        .expect_err("old epoch effect must be rejected");
    match &effect_err {
        EffectError::Rejected { code, .. } => assert_eq!(code, "epoch_fenced"),
        other => panic!("unexpected effect error: {other:?}"),
    }
    assert!(!workspace.join("after-reverse.txt").exists());
    assert!(runner.store().is_frozen());
    assert_eq!(
        runner.store().freeze_reason().as_deref(),
        Some("controller_epoch_fenced")
    );
    let rejected = runner
        .store()
        .effects()
        .into_iter()
        .find(|record| record.state == evoremote_runner::EffectState::Rejected)
        .expect("rejected effect record");
    assert_eq!(rejected.error_code.as_deref(), Some("epoch_fenced"));
    assert!(!rejected.zero_increment_claim);
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "effect" && audit.outcome == "rejected:epoch_fenced"
    }));
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "freeze"
            && audit.outcome == "applied"
            && audit.detail == "controller_epoch_fenced"
    }));

    for (operation, outcome) in [
        ("claim_start", "rejected:epoch_fenced"),
        ("ack_start", "rejected:epoch_fenced"),
        ("dispatch", "rejected:epoch_fenced"),
        ("report_event", "rejected:epoch_fenced"),
        ("report_cancel_status", "rejected:epoch_fenced"),
        ("reconcile", "rejected:epoch_fenced"),
        ("commit", "applied"),
    ] {
        assert!(
            audit_has(addr, operation, outcome),
            "missing controller audit {operation} {outcome}"
        );
    }
    drop(runner);

    // Restarting the runner and replaying epoch 2 is rejected and audited;
    // no new effects or attempt are created.
    let mut replay_runner = open_runner(addr, &flow, &env, state_dir);
    let audits_before = replay_runner.store().audits().len();
    let effects_before = replay_runner.store().effects().len();
    let err = replay_runner
        .begin_attempt(begin_request(&flow))
        .expect_err("old epoch replay must be rejected");
    match &err {
        RunnerError::Controller(client_err) => assert_eq!(client_err.code(), "epoch_fenced"),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(replay_runner.store().audits().iter().any(|audit| {
        audit.operation == "start_claim" && audit.outcome == "rejected:epoch_fenced"
    }));
    assert!(replay_runner.store().audits().len() > audits_before);
    assert_eq!(replay_runner.store().effects().len(), effects_before);
    assert_eq!(replay_runner.store().attempt().unwrap().state, RuntimeState::Running);
    assert!(replay_runner.store().is_frozen());
}
