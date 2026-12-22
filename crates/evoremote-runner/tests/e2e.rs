mod common;

use common::*;
use evoremote_runner::{AttemptStart, RuntimeState};
use serde_json::Value;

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
            serde_json::json!({"ready_credential": reverse_credential}),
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
    assert!(audit_has(addr, "dispatch", "rejected:epoch_fenced"));
    assert!(audit_has(addr, "claim_start", "rejected:epoch_fenced"));
    let audit = get_audit(addr);
    assert!(audit.iter().any(|record| record["operation"] == "commit" && record["outcome"] == "applied"));
    assert!(audit.iter().any(|record| record["operation"] == "claim_start" && record["outcome"] == "applied"));
    assert!(audit.iter().any(|record| record["operation"] == "ack_start" && record["outcome"] == "applied"));
}
