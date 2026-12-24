mod common;

use common::*;
use evoremote_controller::handback::{LocalOwnership, RemoteCredentialReplay};
use evoremote_controller::reverse::{
    LocalBaseline, RestoreStatus, restore_reverse_bundle,
};
use evoremote_controller::session_portability::PackagePolicy;
use evoremote_runner::{AttemptStart, RuntimeState};
use serde_json::{Value, json};

#[test]
fn container_e2e_controller_handoff_runner_resume_execute_reverse_bundle() {
    let env = TestEnv::new("e2e");
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "e2e", "one", true);

    let state_dir = env.dir.join("runner-state");
    let mut runner = open_runner(addr, &flow, &env, state_dir.clone());

    let info = match runner.begin_attempt(begin_request(&flow)).expect("begin attempt") {
        AttemptStart::Running(info) => info,
        other => panic!("expected running attempt, got {other:?}"),
    };
    assert_eq!(info.session_id, flow.session_id);
    assert_eq!(info.execution_epoch, 2);
    assert_eq!(runner.session_id().as_deref(), Some(flow.session_id.as_str()));
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Running);

    let workspace = std::path::PathBuf::from(&info.workspace);
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        format!("handoff notes for e2e one\n")
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("prebuilt.txt")).unwrap(),
        flow.prebuilt_content
    );
    let restore = info.restore_report.as_ref().expect("restore report");
    assert_eq!(restore["session_id"], flow.session_id.as_str());
    assert_eq!(restore["restore_mode"], "package_import_plus_session_load");
    assert_eq!(restore["rebuilt"], 1);
    assert_eq!(restore["missing"], 0);
    let path_summary = &restore["path_migration_summary"];
    let rewritten = path_summary["summary"]["rewritten"]
        .as_u64()
        .or_else(|| path_summary["rewritten"].as_u64())
        .expect("path rewrite count");
    assert!(rewritten >= 1, "path summary={path_summary}");
    let recovered_session: Value = serde_json::from_slice(
        &std::fs::read(restore["session_package_path"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let migrated_messages = &recovered_session["messages"];
    assert!(
        !migrated_messages.to_string().contains(&flow.source_root),
        "message path references must be migrated: {migrated_messages}"
    );
    assert!(
        migrated_messages.to_string().contains(info.workspace.as_str()),
        "message references must point at the target workspace"
    );

    let task = get_task(addr, &flow.task_id);
    task.assert_ok();
    assert_eq!(task.json["task"]["phase"], "resumed");
    assert_eq!(task.json["task"]["execution_epoch"], 2);
    assert_eq!(task.json["task"]["active_fenced_epochs"], serde_json::json!([1]));
    let migration = get_migration(addr, &flow.migration_id);
    migration.assert_ok();
    assert_eq!(migration.json["migration"]["phase"], "resumed");
    assert_eq!(
        migration.json["migration"]["start_intent"]["start_state"],
        "confirmed"
    );

    let prompt = runner.run_prompt().expect("run prompt");
    assert_eq!(prompt.stop_reason.as_deref(), Some("end_turn"));
    assert!(
        prompt
            .updates
            .iter()
            .any(|update| update.to_string().contains("terminal_output=terminal-ok")),
        "updates={prompt:?}"
    );
    let result_file = std::fs::read_to_string(workspace.join("result.txt")).unwrap();
    assert_eq!(result_file, "result-payload\nterminal-line\n");
    let session_updates = runner.session_updates();
    assert!(session_updates.iter().any(|u| u["update"]["sessionUpdate"] == "session_replayed"));

    let result = runner.finish_attempt().expect("finish attempt");
    assert_eq!(result.attempt_id, id::<evoremote_protocol::AttemptId>(&flow.target_attempt_id));
    assert_eq!(result.execution_epoch, 2);
    assert_eq!(result.session_id, flow.session_id);
    assert_eq!(result.artifacts["result.txt"], sha256_prefixed(result_file.as_bytes()));
    assert_eq!(result.artifacts["notes.txt"], sha256_prefixed(b"handoff notes for e2e one\n"));
    assert_eq!(result.artifacts["prebuilt.txt"], sha256_prefixed(flow.prebuilt_content.as_bytes()));
    assert!(result.workspace_digest.starts_with("sha256:"));
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Stopped);

    let events = task_events(addr, &flow.task_id);
    let kinds: Vec<&str> = events
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    for expected in [
        "attempt_started",
        "session_resumed",
        "restore_completed",
        "fs_write",
        "terminal_spawned",
        "terminal_exit",
        "session_prompt_completed",
        "attempt_completed",
    ] {
        assert!(kinds.contains(&expected), "missing event {expected}; events={events:?}");
    }
    let fs_event = events
        .iter()
        .find(|event| event["type"] == "fs_write")
        .unwrap();
    assert_eq!(fs_event["payload"]["path"], "result.txt");
    assert_eq!(
        fs_event["payload"]["sha256"],
        sha256_prefixed(b"result-payload\n")
    );
    let terminal_exit = events
        .iter()
        .find(|event| event["type"] == "terminal_exit")
        .unwrap();
    assert_eq!(terminal_exit["payload"]["exit"]["exit_code"], 0);
    assert_eq!(terminal_exit["payload"]["operation_id"], "op-2-2");

    // Simulated reverse-handoff data exported from the runner workspace.
    let bundle = runner.export_reverse_bundle().expect("export reverse bundle");
    assert_eq!(bundle["quiescent"], true);
    assert_eq!(bundle["zero_increment_claim"], false);
    assert_eq!(bundle["execution_epoch"], 2);
    assert_eq!(bundle["files"]["result.txt"], "result-payload\nterminal-line\n");
    assert_eq!(bundle["artifacts"]["result.txt"], result.artifacts["result.txt"]);

    // Feed the exported data into the controller's reverse migration flow.
    let reverse_package = reverse_package_from_bundle("e2e", &bundle);
    let reverse = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/reverse-migrations", flow.task_id),
        control_envelope(
            serde_json::json!({
                "migration_id": "rv-e2e-mig",
                "target_runner_id": "rv-e2e-desk-runner",
                "target_attempt_id": "rv-e2e-desk-attempt",
                "platform_instance_id": "rv-e2e-desk-platform",
                "image_digest": digest("image-v1"),
                "policy_version": POLICY_VERSION,
            }),
            Some("reverse-rv-e2e-mig"),
            Some(&flow.task_id),
            Some("rv-e2e-mig"),
            Some(&flow.execution_id),
        ),
    );
    reverse.assert_ok();
    assert_eq!(reverse.json["migration"]["phase"], "preparing");
    let reverse_manifest_digest = upload_package(addr, "rv-e2e-mig", &reverse_package);
    let reverse_validated = get_migration(addr, "rv-e2e-mig");
    reverse_validated.assert_ok();
    let reverse_credential = reverse_validated.json["migration"]["ready_credential"].clone();
    // Validate exposes the ready credential in the validate response; fetch the
    // same flow explicitly to stay aligned with controller API semantics.
    let reverse_validate = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/rv-e2e-mig/validate"),
        control(serde_json::json!({}), None),
    );
    reverse_validate.assert_ok();
    let reverse_credential = if reverse_credential.is_object() {
        reverse_credential
    } else {
        reverse_validate.json["ready_credential"].clone()
    };
    let (reverse_grant_id, reverse_grant_version) =
        issue_grant_req(addr, &flow.task_id, "rv-e2e-mig", "rv-e2e");
    let release = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/rv-e2e-mig/source-release"),
        control(
            serde_json::json!({
                "source_runner_id": flow.target_runner_id,
                "source_epoch": 2,
                "manifest_digest": reverse_manifest_digest,
                "stop_proof_digest": proof("rv-e2e-stop"),
            }),
            Some("release-rv-e2e"),
        ),
    );
    release.assert_ok();
    assert_eq!(release.json["migration"]["phase"], "source_released");
    let reverse_commit = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/rv-e2e-mig/commit"),
        control_envelope(
            serde_json::json!({
                "ready_credential": reverse_credential,
                "grant_id": reverse_grant_id,
                "grant_version": reverse_grant_version
            }),
            Some("commit-rv-e2e"),
            None,
            None,
            None,
        ),
    );
    reverse_commit.assert_ok();
    assert_eq!(reverse_commit.json["migration"]["phase"], "committed");
    assert_eq!(reverse_commit.json["migration"]["owner"]["kind"], "local_runner");
    assert_eq!(reverse_commit.json["migration"]["owner_epoch"], 3);

    let task_after_reverse = get_task(addr, &flow.task_id);
    task_after_reverse.assert_ok();
    assert_eq!(task_after_reverse.json["task"]["execution_epoch"], 3);
    assert_eq!(
        task_after_reverse.json["task"]["active_fenced_epochs"],
        serde_json::json!([1, 2])
    );

    // Old epoch 2 is fenced on the runner-facing endpoints.
    let old_dispatch = dispatch_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-after-reverse",
        "terminal_command",
    );
    old_dispatch.assert_error(409, "epoch_fenced");
    let old_claim = claim_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        "rv-e2e-mig",
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    old_claim.assert_error(409, "epoch_fenced");

    // Every remaining old-epoch write path is rejected by the persistent
    // fence, and the old epoch event never enters the task stream.
    let forward_view = get_migration(addr, &flow.migration_id);
    forward_view.assert_ok();
    let forward_intent_id = forward_view.json["migration"]["start_intent"]["intent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_ack = ack_start_req(
        addr,
        &flow.target_token,
        &flow.target_runner_id,
        &flow.migration_id,
        &forward_intent_id,
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        true,
    );
    old_ack.assert_error(409, "epoch_fenced");
    let old_event = internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/events", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_id": flow.execution_id,
            "attempt_id": flow.target_attempt_id,
            "execution_epoch": 2,
            "event_type": "old_epoch_remote_event",
            "payload": {"late": true}
        }),
    );
    old_event.assert_error(409, "epoch_fenced");
    let old_cancel = internal_post(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/cancel-status", flow.target_runner_id),
        json!({
            "task_id": flow.task_id,
            "execution_epoch": 2,
            "attempt_id": flow.target_attempt_id,
            "status": "acknowledged"
        }),
    );
    old_cancel.assert_error(409, "epoch_fenced");
    let remote_events = task_events(addr, &flow.task_id);
    assert!(!remote_events
        .iter()
        .any(|event| event["type"] == "old_epoch_remote_event"));
    assert!(audit_has(addr, "dispatch", "rejected:epoch_fenced"));
    assert!(audit_has(addr, "claim_start", "rejected:epoch_fenced"));
    assert!(audit_has(addr, "ack_start", "rejected:epoch_fenced"));
    assert!(audit_has(addr, "report_event", "rejected:epoch_fenced"));
    assert!(audit_has(addr, "report_cancel_status", "rejected:epoch_fenced"));

    // Consumed forward and reverse credentials cannot be replayed, even with
    // a fresh idempotency key.
    let forward_credential_replay = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({"ready_credential": flow.ready_credential}),
            Some("commit-forward-replay-after-reverse"),
            None,
            None,
            None,
        ),
    );
    forward_credential_replay.assert_error(409, "credential_replayed");
    let reverse_credential_replay = post_control(
        addr,
        DEVICE_TOKEN,
        "/v1/migrations/rv-e2e-mig/commit",
        control_envelope(
            json!({"ready_credential": reverse_credential}),
            Some("commit-reverse-replay"),
            None,
            None,
            None,
        ),
    );
    reverse_credential_replay.assert_error(409, "credential_replayed");

    // Local (laptop) consumption of the reverse bundle: hash verification,
    // conflict detection that never overwrites local uncommitted changes, and
    // a structured + textual prompt.
    let laptop_workspace = env.dir.join("laptop-workspace");
    let laptop_state = env.dir.join("laptop-state");
    std::fs::create_dir_all(&laptop_workspace).unwrap();
    std::fs::write(
        laptop_workspace.join("result.txt"),
        "local uncommitted laptop edit\n",
    )
    .unwrap();
    let policy = PackagePolicy::default();
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let mut tampered = bundle.clone();
    tampered["files"]["result.txt"] = json!("tampered remote content\n");
    let tampered_error = restore_reverse_bundle(
        &serde_json::to_vec(&tampered).unwrap(),
        &laptop_workspace,
        &LocalBaseline::new(),
        &policy,
    )
    .expect_err("tampered bundle must be rejected");
    assert_eq!(tampered_error.code(), "bundle_artifact_hash_mismatch");
    assert_eq!(
        std::fs::read_to_string(laptop_workspace.join("result.txt")).unwrap(),
        "local uncommitted laptop edit\n"
    );
    assert!(!laptop_workspace.join("prebuilt.txt").exists());
    let conflicting = restore_reverse_bundle(
        &bundle_bytes,
        &laptop_workspace,
        &LocalBaseline::new(),
        &policy,
    )
    .expect("restore conflicting reverse bundle");
    assert_eq!(conflicting.report.status, RestoreStatus::ConflictsPresent);
    assert_eq!(conflicting.report.verified_files, 3);
    assert_eq!(conflicting.report.conflicts.len(), 1);
    assert_eq!(conflicting.report.conflicts[0].path, "result.txt");
    assert_eq!(
        conflicting.report.conflicts[0].kind,
        "local_untracked_differs"
    );
    assert!(conflicting.report.conflicts[0].local_preserved);
    let prompt = conflicting
        .report
        .conflict_prompt
        .as_deref()
        .expect("conflict prompt");
    assert!(prompt.contains("result.txt"), "prompt={prompt}");
    assert!(prompt.contains("未被覆盖"), "prompt={prompt}");
    assert_eq!(
        std::fs::read_to_string(laptop_workspace.join("result.txt")).unwrap(),
        "local uncommitted laptop edit\n"
    );
    assert_eq!(
        std::fs::read_to_string(laptop_workspace.join("prebuilt.txt")).unwrap(),
        flow.prebuilt_content
    );

    // After the user resolves the conflict, a clean restore brings every file
    // to the exact remote artifact hash.
    std::fs::remove_file(laptop_workspace.join("result.txt")).unwrap();
    let clean = restore_reverse_bundle(
        &bundle_bytes,
        &laptop_workspace,
        &LocalBaseline::new(),
        &policy,
    )
    .expect("clean reverse restore");
    assert_eq!(clean.report.status, RestoreStatus::Clean);
    assert!(clean.report.conflicts.is_empty());
    assert!(clean.report.conflict_prompt.is_none());
    let artifact_map = bundle["artifacts"].as_object().unwrap();
    assert_eq!(artifact_map.len(), 3);
    for (path, expected_hash) in artifact_map {
        let bytes = std::fs::read(laptop_workspace.join(path)).unwrap();
        assert_eq!(sha256_prefixed(&bytes), expected_hash.as_str().unwrap());
    }
    assert_eq!(
        std::fs::read_to_string(laptop_workspace.join("result.txt")).unwrap(),
        "result-payload\nterminal-line\n"
    );
    clean.baseline.save(&laptop_state).unwrap();
    let loaded_baseline = LocalBaseline::load(&laptop_state).unwrap().unwrap();
    assert_eq!(loaded_baseline, clean.baseline);
    let mut other_handback = bundle.clone();
    other_handback["migration_id"] = json!("rv-e2e-other-migration");
    let stale_scope_error = restore_reverse_bundle(
        &serde_json::to_vec(&other_handback).unwrap(),
        &laptop_workspace,
        &loaded_baseline,
        &policy,
    )
    .expect_err("baseline from another handback scope must be rejected");
    assert_eq!(stale_scope_error.code(), "baseline_scope_mismatch");
    assert_eq!(
        std::fs::read_to_string(laptop_workspace.join("result.txt")).unwrap(),
        "result-payload\nterminal-line\n"
    );

    // Local execution-right reclaim: authoritative reverse commit restores
    // local ownership at epoch 3 and keeps the remote epoch 2 fenced.
    let reverse_migration_view = get_migration(addr, "rv-e2e-mig");
    reverse_migration_view.assert_ok();
    let ownership = LocalOwnership::acquire_from_authoritative_views(
        &reverse_migration_view.json,
        &task_after_reverse.json,
    )
    .expect("acquire local ownership");
    assert_eq!(ownership.owner_kind, "local_runner");
    assert_eq!(ownership.owner_epoch, 3);
    assert_eq!(ownership.previous_remote_epoch, 2);
    assert_eq!(ownership.active_fenced_epochs, vec![1, 2]);
    ownership.save(&laptop_state).unwrap();
    let reloaded = LocalOwnership::load(&laptop_state)
        .unwrap()
        .expect("persisted local ownership");
    assert_eq!(reloaded, ownership);
    reloaded
        .admit_local_write("rv-e2e-desk-runner", "rv-e2e-desk-attempt", 3)
        .expect("local owner write admitted");
    assert_eq!(
        reloaded
            .admit_remote_write(&flow.target_runner_id, &flow.target_attempt_id, 2)
            .unwrap_err()
            .code(),
        "epoch_fenced"
    );
    let forward_credential_id = forward_view.json["migration"]["ready_credential_id"]
        .as_str()
        .unwrap_or("fwd-ready-credential");
    let replay = RemoteCredentialReplay {
        credential_id: forward_credential_id,
        migration_id: &flow.migration_id,
        target_runner_id: &flow.target_runner_id,
        issued_epoch: 2,
        consumed: true,
    };
    assert_eq!(
        reloaded.admit_remote_credential(&replay).unwrap_err().code(),
        "credential_replayed"
    );

    let audit = get_audit(addr);
    assert!(audit.iter().any(|record| record["operation"] == "commit" && record["outcome"] == "applied"));
    assert!(audit.iter().any(|record| record["operation"] == "claim_start" && record["outcome"] == "applied"));
    assert!(audit.iter().any(|record| record["operation"] == "ack_start" && record["outcome"] == "applied"));

    // Controller restart (durable volume) preserves the fence and ownership:
    // old remote credentials/writes stay rejected across the restart.
    drop(runner);
    drop(daemon);
    let daemon = env.start();
    let addr = daemon.addr();
    let old_identity_rejected = internal_get(
        addr,
        &flow.target_token,
        &format!("/internal/runners/{}/freeze-report", flow.target_runner_id),
    );
    old_identity_rejected.assert_error(401, "runner_credential_rejected");
    let restarted_token = register_runner(addr, &flow.target_runner_id);
    assert_ne!(restarted_token, flow.target_token);
    let restarted_dispatch = dispatch_req(
        addr,
        &restarted_token,
        &flow.target_runner_id,
        &flow.task_id,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
        2,
        "op-after-restart-old-epoch",
        "terminal_command",
    );
    restarted_dispatch.assert_error(409, "epoch_fenced");
    let restarted_claim = claim_start_req(
        addr,
        &restarted_token,
        &flow.target_runner_id,
        "rv-e2e-mig",
        2,
        &flow.target_attempt_id,
        &flow.platform_instance_id,
    );
    restarted_claim.assert_error(409, "epoch_fenced");
    let task_after_restart = get_task(addr, &flow.task_id);
    task_after_restart.assert_ok();
    assert_eq!(task_after_restart.json["task"]["execution_epoch"], 3);
    assert_eq!(
        task_after_restart.json["task"]["active_fenced_epochs"],
        serde_json::json!([1, 2])
    );
    let reverse_credential_replay_after_restart = post_control(
        addr,
        DEVICE_TOKEN,
        "/v1/migrations/rv-e2e-mig/commit",
        control_envelope(
            json!({"ready_credential": reverse_credential}),
            Some("commit-reverse-replay-after-restart"),
            None,
            None,
            None,
        ),
    );
    reverse_credential_replay_after_restart.assert_error(409, "credential_replayed");
    let forward_credential_replay_after_restart = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/commit", flow.migration_id),
        control_envelope(
            json!({"ready_credential": flow.ready_credential}),
            Some("commit-forward-replay-after-restart"),
            None,
            None,
            None,
        ),
    );
    forward_credential_replay_after_restart.assert_error(409, "credential_replayed");
    let reloaded_after_restart = LocalOwnership::load(&laptop_state)
        .unwrap()
        .expect("local ownership survives restart");
    assert_eq!(
        reloaded_after_restart
            .admit_remote_write(&flow.target_runner_id, &flow.target_attempt_id, 2)
            .unwrap_err()
            .code(),
        "epoch_fenced"
    );
    reloaded_after_restart
        .admit_local_write("rv-e2e-desk-runner", "rv-e2e-desk-attempt", 3)
        .expect("local owner write still admitted after restart");
}
