mod common;

use std::sync::Arc;

use common::{
    DEVICE_TOKEN, POLICY_VERSION, TestEnv, control, create_flow, id, post_control,
    test_approval_policy_digest,
};
use evoremote_protocol::{ApprovalId, ApprovalOption, ApprovalScope, ToolClass};
use evoremote_runner::client::{ControllerClient, LeaseView};
use evoremote_runner::effects::EffectGate;
use evoremote_runner::runner::{Runner, RunnerConfig};
use evoremote_runner::state::{
    ApprovalTrackingRecord, AttemptRecord, BarrierTrackingRecord, LeaseTrackingRecord, RunnerStore,
};
use evoremote_runner::terminal::TerminalManager;
use evoremote_runner::{
    ApprovalAnswerDelivery, ConsumedApproval, ControllerApprovalConfig, LeaseSettlement,
    PermissionMode, RunnerError, RuntimeState, ToolHost,
};
use serde_json::json;

const M1_EGRESS_PROFILE: &str = "opencode-v1-m1-isolated";
const M1_EGRESS_DIGEST: &str =
    "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871";

fn start_with_lease_support(env: &TestEnv) -> evoremote_controller::daemon::RunningDaemon {
    let mut cfg = env.config();
    cfg.add_egress_profile(M1_EGRESS_PROFILE, M1_EGRESS_DIGEST, "test-adapter", true);
    evoremote_controller::daemon::RunningDaemon::start(cfg).expect("start daemon with lease gate")
}

const TARGET_EPOCH: u64 = 2;

fn make_toolhost(
    env: &TestEnv,
    addr: std::net::SocketAddr,
    flow: &common::Flow,
    label: &str,
    mode: PermissionMode,
    approval_cfg: Option<ControllerApprovalConfig>,
) -> (Arc<RunnerStore>, ToolHost, std::path::PathBuf) {
    let state_dir = env.dir.join(format!("runner-{label}"));
    let workspace = state_dir.join("workspace");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    let store = RunnerStore::open_with_clock(
        &state_dir,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .expect("open runner store");
    let attempt = AttemptRecord {
        task_id: id(&flow.task_id),
        execution_id: id(&flow.execution_id),
        migration_id: id(&flow.migration_id),
        attempt_id: id(&flow.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        platform_instance_id: id(&flow.platform_instance_id),
        expected_manifest_digest: "sha256:0000".to_string(),
        policy_version: POLICY_VERSION,
        state: RuntimeState::Running,
        intent_id: None,
        goal: "m2 runner approval test".to_string(),
        workspace: workspace.to_string_lossy().into_owned(),
        session_id: Some("sess-m2".to_string()),
        session_package_path: None,
        restore_summary: None,
        execution_result: None,
        created_at_unix_ms: env.now(),
        updated_at_unix_ms: env.now(),
        last_error: None,
    };
    store.create_attempt(attempt.clone()).expect("create attempt");
    let client = Arc::new(ControllerClient::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        5_000,
    ));
    let claim = client
        .claim_start(&evoremote_protocol::e2::StartClaimBody {
            migration_id: id(&flow.migration_id),
            execution_epoch: TARGET_EPOCH,
            attempt_id: id(&flow.target_attempt_id),
            platform_instance_id: id(&flow.platform_instance_id),
        })
        .expect("claim start");
    client
        .ack_start(&evoremote_protocol::e2::StartAckBody {
            migration_id: id(&flow.migration_id),
            intent_id: claim.intent_id,
            execution_epoch: TARGET_EPOCH,
            attempt_id: id(&flow.target_attempt_id),
            platform_instance_id: id(&flow.platform_instance_id),
            confirmed_resumed: true,
        })
        .expect("ack start");
    let effects = Arc::new(EffectGate::new(Arc::clone(&store), Arc::clone(&client)));
    let terminals = Arc::new(TerminalManager::new());
    let mut host = ToolHost::new(
        workspace.clone(),
        attempt.context(),
        Arc::clone(&store),
        client,
        effects,
        terminals,
        mode,
    );
    if let Some(cfg) = approval_cfg {
        host = host.with_controller_approval(cfg);
    }
    (store, host, workspace)
}

fn default_m2_cfg(env: &TestEnv) -> ControllerApprovalConfig {
    let mut cfg =
        ControllerApprovalConfig::m2_default(1, POLICY_VERSION, test_approval_policy_digest());
    cfg.approval_ttl_ms = 60_000;
    let _ = env;
    cfg
}

fn std_options() -> serde_json::Value {
    json!([
        {"optionId": "allow-1", "name": "Allow once", "kind": "allow_once"},
        {"optionId": "allow-always", "name": "Allow always", "kind": "allow_always"},
        {"optionId": "reject-1", "name": "Reject once", "kind": "reject_once"}
    ])
}

#[test]
fn controller_enforced_auto_approval_runs_lease_begin_and_settle_with_exact_allow_once() {
    let env = TestEnv::new("m2-auto-lease");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-auto", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "auto",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    let result = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-1", "kind": "terminal", "title": "run ls"},
                "options": std_options()
            }),
        )
        .expect("permission handled");
    let outcome = &result["outcome"];
    assert_eq!(outcome["outcome"], "selected", "result={result}");
    assert_eq!(outcome["optionId"], "allow-1");
    let lease_id = outcome["leaseId"].as_str().expect("leaseId").to_string();
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);

    let tracked_lease = store.lease(&lease_id).expect("lease persisted");
    assert_eq!(tracked_lease.state, "active");
    assert_eq!(tracked_lease.option_id, "allow-1");
    assert!(tracked_lease.fence_token >= 1);

    let settled = host
        .settle_active_lease(&lease_id, LeaseSettlement::Applied)
        .expect("settle active lease");
    assert_eq!(settled.status, "settled");
    assert_eq!(settled.settlement, "applied");
    let persisted = store.lease(&lease_id).expect("lease after settle");
    assert_eq!(persisted.state, "settled");
    assert_eq!(persisted.settlement.as_deref(), Some("applied"));

    // Idempotent duplicate settle replays the exact persisted settled response.
    let replayed = host
        .settle_active_lease(&lease_id, LeaseSettlement::Applied)
        .expect("idempotent settle replay");
    assert_eq!(replayed.status, "settled");
    assert_eq!(replayed.settlement, "applied");
    assert_eq!(replayed.lease.lease_id, settled.lease.lease_id);
    assert_eq!(
        replayed.lease.settled_at_unix_ms,
        settled.lease.settled_at_unix_ms
    );
}

#[test]
fn controller_enforced_pending_freezes_side_effects_until_human_answer_and_lease_begin() {
    let env = TestEnv::new("m2-pending-freeze");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-pend", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "pending",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // browser is `requires_approval`, so Controller returns pending.
    let result = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-browser", "kind": "browser", "title": "open page"},
                "options": std_options()
            }),
        )
        .expect("permission queued pending");
    assert_eq!(result["outcome"]["outcome"], "cancelled");
    assert_eq!(result["outcome"]["pending"], true);
    let approval_id = result["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::WaitingApproval,
        "attempt must remain in WaitingApproval while approval is pending"
    );

    // While WaitingApproval, both fs_write and terminal_create must be frozen.
    let write_err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "blocked.txt", "content": "must-not-write"}),
        )
        .expect_err("fs_write must be frozen in WaitingApproval");
    assert!(
        write_err.message.contains("approval_waiting_frozen"),
        "unexpected error: {}",
        write_err.message
    );
    assert!(!ws.join("blocked.txt").exists());
    let term_err = host
        .handle_request(
            "terminal/create",
            json!({"command": "echo", "args": ["nope"]}),
        )
        .expect_err("terminal_create must be frozen in WaitingApproval");
    assert!(
        term_err.message.contains("approval_waiting_frozen"),
        "unexpected error: {}",
        term_err.message
    );
    assert!(store.effects().is_empty());

    // Human answers via Controller external API.
    let answer_resp = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/approvals/{}/answer", flow.task_id, approval_id),
        control(
            json!({
                "option_id": "allow-1",
                "execution_epoch": TARGET_EPOCH,
                "attempt_id": flow.target_attempt_id,
                "grant_version": 1
            }),
            Some("ans-m2-pend-1"),
        ),
    );
    answer_resp.assert_ok();
    let lease: LeaseView =
        serde_json::from_value(answer_resp.json["lease"].clone()).expect("lease from answer");
    assert_eq!(lease.state, "issued");

    // Runner consumes the delivered answer, performs lease.begin, and resumes Running.
    let consumed = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&approval_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: Some(lease.clone()),
        })
        .expect("consume human answer");
    match consumed {
        ConsumedApproval::ApprovedWithActiveLease {
            option_id, lease, ..
        } => {
            assert_eq!(option_id, "allow-1");
            assert_eq!(lease.status, "active");
        }
        other => panic!("expected ApprovedWithActiveLease, got {other:?}"),
    }
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);

    // After lease.begin succeeded and attempt resumed, fs_write is allowed.
    host.handle_request(
        "fs/write_text_file",
        json!({"path": "ok.txt", "content": "allowed"}),
    )
    .expect("fs_write allowed after lease.begin");
    assert_eq!(
        std::fs::read_to_string(ws.join("ok.txt")).unwrap(),
        "allowed"
    );

    host.settle_active_lease(&lease.lease_id, LeaseSettlement::Applied)
        .expect("settle human lease");
}

#[test]
fn controller_enforced_rejects_ambiguous_or_unknown_provider_kinds_and_stays_pending() {
    let env = TestEnv::new("m2-kinds");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-kind", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "kinds",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Multiple allow_once options on pre-granted terminal must NOT auto-approve.
    let amb = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-amb", "kind": "terminal", "title": "ambiguous"},
                "options": [
                    {"optionId": "a1", "name": "Allow once A", "kind": "allow_once"},
                    {"optionId": "a2", "name": "Allow once B", "kind": "allow_once"}
                ]
            }),
        )
        .expect("ambiguous queued pending");
    assert_eq!(amb["outcome"]["outcome"], "cancelled");
    assert_eq!(amb["outcome"]["pending"], true);
    assert_eq!(store.attempt().unwrap().state, RuntimeState::WaitingApproval);
    assert!(store.leases().is_empty());

    // Transition back for second probe.
    store
        .transition_attempt(&id(&flow.target_attempt_id), RuntimeState::Running)
        .expect("resume for unknown kind probe");

    // Unknown kind must NOT auto-approve.
    let unk = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-unk", "kind": "terminal", "title": "unknown kind"},
                "options": [
                    {"optionId": "a1", "name": "Allow sometimes", "kind": "allow_sometimes"}
                ]
            }),
        )
        .expect("unknown kind queued pending");
    assert_eq!(unk["outcome"]["outcome"], "cancelled");
    assert_eq!(unk["outcome"]["pending"], true);
    assert_eq!(store.attempt().unwrap().state, RuntimeState::WaitingApproval);
    assert!(store.leases().is_empty());
}

#[test]
fn local_auto_approve_is_forbidden_for_m1_m2_profiles() {
    let env = TestEnv::new("m2-no-auto");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-noauto", "one", true);

    let mut cfg = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        env.dir.join("runner-noauto"),
    );
    cfg.permission_mode = PermissionMode::AutoApprove;
    cfg.controller_approval = Some(default_m2_cfg(&env));
    match Runner::open(cfg) {
        Err(RunnerError::InvalidConfig(msg)) => {
            assert!(msg.contains("AutoApprove"), "unexpected message: {msg}");
        }
        Ok(_) => panic!("Runner::open must reject local AutoApprove on M1/M2 profile"),
        Err(other) => panic!("expected InvalidConfig, got {other:?}"),
    }

    // Also verify `controller_approval = None` fails closed (M6).
    let mut cfg_none = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        env.dir.join("runner-noauto-none"),
    );
    cfg_none.permission_mode = PermissionMode::AutoApprove;
    cfg_none.controller_approval = None;
    match Runner::open(cfg_none) {
        Err(RunnerError::InvalidConfig(msg)) => {
            assert!(msg.contains("AutoApprove"), "unexpected message: {msg}");
        }
        Ok(_) => panic!("Runner::open must reject local AutoApprove when controller_approval is None"),
        Err(other) => panic!("expected InvalidConfig, got {other:?}"),
    }

    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "host-noauto",
        PermissionMode::AutoApprove,
        Some(default_m2_cfg(&env)),
    );
    let res = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-noauto", "kind": "terminal", "title": "denied"},
                "options": std_options()
            }),
        )
        .expect("permission returns cancelled");
    assert_eq!(res["outcome"]["outcome"], "cancelled");
    assert_eq!(res["outcome"]["reason"], "local_auto_approve_forbidden");
    assert!(store.audits().iter().any(|a| {
        a.operation == "permission" && a.outcome == "rejected:local_auto_approve_forbidden"
    }));

    let (store_none, host_none, _ws_none) = make_toolhost(
        &env,
        addr,
        &flow,
        "host-noauto-none",
        PermissionMode::AutoApprove,
        None,
    );
    let res_none = host_none
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-noauto-none", "kind": "terminal", "title": "denied"},
                "options": std_options()
            }),
        )
        .expect("permission returns cancelled when controller_approval is None");
    assert_eq!(res_none["outcome"]["outcome"], "cancelled");
    assert_eq!(
        res_none["outcome"]["reason"],
        "local_auto_approve_forbidden"
    );
    assert!(store_none.audits().iter().any(|a| {
        a.operation == "permission" && a.outcome == "rejected:local_auto_approve_forbidden"
    }));
}

#[test]
fn controller_enforced_denied_policy_and_default_profile_fail_closed() {
    let env = TestEnv::new("m2-fail-closed");
    // Default daemon: egress profile lease_begin_supported = false!
    let daemon = env.start();
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-fc", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "fc",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. Pre-granted terminal on default profile (no lease.begin support) must NOT auto-approve.
    let res = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-nolease", "kind": "terminal", "title": "ls"},
                "options": std_options()
            }),
        )
        .expect("queued pending on unsupported profile");
    assert_eq!(res["outcome"]["outcome"], "cancelled");
    assert_eq!(res["outcome"]["pending"], true);
    assert_eq!(store.attempt().unwrap().state, RuntimeState::WaitingApproval);
    assert!(store.leases().is_empty());

    store
        .transition_attempt(&id(&flow.target_attempt_id), RuntimeState::Running)
        .expect("resume for denied tool probe");

    // 2. Explicitly denied `network` tool must be rejected by Controller.
    let denied = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-net", "kind": "network", "title": "curl"},
                "options": std_options()
            }),
        )
        .expect("denied tool rejected cleanly");
    assert_eq!(denied["outcome"]["outcome"], "cancelled");
    assert_ne!(denied["outcome"]["pending"], true);
    assert_eq!(denied["outcome"]["reason"], "disabled");
    assert!(store.audits().iter().any(|a| {
        a.operation == "approval_create" && a.outcome == "rejected:disabled"
    }));
}

#[test]
fn controller_enforced_revoke_blocks_new_begin_and_allows_active_settle_exception() {
    let env = TestEnv::new("m2-settle-exc");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-rev", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "rev",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Begin an active lease first.
    let first = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-first", "kind": "terminal", "title": "first"},
                "options": std_options()
            }),
        )
        .expect("first approval");
    let lease_id = first["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let initial_fence = store.lease(&lease_id).unwrap().fence_token;

    // Now revoke the grant on Controller -> increments current_fence and opens a draining barrier.
    let revoke = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/grant/revoke", flow.migration_id),
        control(json!({"reason": "operator_revoke"}), Some("rev-grant-1")),
    );
    revoke.assert_ok();

    // Verify barrier is draining while the active lease is unsettled.
    let barrier_before = common::http_request(
        addr,
        "GET",
        &format!(
            "/v1/tasks/{}/attempts/{}/barrier",
            flow.task_id, flow.target_attempt_id
        ),
        Some(DEVICE_TOKEN),
        &[],
        &[],
    );
    barrier_before.assert_ok();
    assert!(
        barrier_before.json["current_fence"].as_u64().unwrap() > initial_fence,
        "current_fence must have advanced on revoke"
    );

    // Settle exception (docs/17 §4.6): active lease settles with immutable fence_token!
    let settled = host
        .settle_active_lease(&lease_id, LeaseSettlement::Applied)
        .expect("active lease settle exception must succeed after fence advance");
    assert_eq!(settled.status, "settled");
    assert!(settled.drained, "barrier must drain after settle");
    assert!(!settled.revocation_pending);

    // New attempt to begin a stale issued lease after revoke must fail closed.
    let stale_lease = LeaseView {
        lease_id: "lease-stale-after-revoke".to_string(),
        tenant_id: id("tenant-a"),
        task_id: id(&flow.task_id),
        migration_id: id(&flow.migration_id),
        attempt_id: id(&flow.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        approval_id: id("appr-stale"),
        decision_kind: "auto_approved".to_string(),
        grant_id: None,
        grant_version: 1,
        policy_version: POLICY_VERSION,
        policy_digest: test_approval_policy_digest(),
        option_id: "allow-1".to_string(),
        option_fingerprint: "sha256:00".to_string(),
        lease_scope: ApprovalScope {
            tool_class: ToolClass::new("terminal").unwrap(),
            logical_path_prefix: None,
        },
        fence_token: initial_fence,
        state: "issued".to_string(),
        issued_at_unix_ms: env.now(),
        expires_at_unix_ms: env.now() + 60_000,
        begun_at_unix_ms: None,
        settled_at_unix_ms: None,
        settlement: None,
        revoke_requested_at_unix_ms: None,
        outstanding_timeout_at_unix_ms: None,
        unknown_effect_review_id: None,
    };
    let begin_err = host
        .begin_tracked_lease(&stale_lease)
        .expect_err("stale lease begin must fail closed");
    assert!(
        matches!(
            begin_err.message.as_str(),
            "lease_not_found"
                | "stale_fence"
                | "fence_mismatch"
                | "lease_revoked"
                | "revoked"
                | "stale_grant_version"
        ),
        "expected specific fail-closed rejection code, got: {}",
        begin_err.message
    );
}

#[test]
fn controller_enforced_unreachable_controller_freezes_locally_without_auto_approve() {
    let env = TestEnv::new("m2-unreach");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-unr", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "unreach",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Stop the Controller daemon to simulate loss of control plane.
    daemon.shutdown();

    let res = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-unr", "kind": "terminal", "title": "ls"},
                "options": std_options()
            }),
        )
        .expect("transport failure handled fail-closed");
    assert_eq!(res["outcome"]["outcome"], "cancelled");
    assert_eq!(res["outcome"]["frozen"], true);
    assert!(store.is_frozen(), "store must freeze locally on unreachable controller");
    assert!(store.leases().is_empty());
}

#[test]
fn runner_restart_reconciles_pending_expired_stale_epoch_and_active_lease() {
    let env = TestEnv::new("m2-restart-rec");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-rst", "one", true);
    let state_dir = env.dir.join("runner-rst");

    // 1. Create an active lease on Controller via ToolHost, then drop store to simulate crash.
    let active_lease_id = {
        let (store, host, _ws) = make_toolhost(
            &env,
            addr,
            &flow,
            "rst-init",
            PermissionMode::ControllerEnforced,
            Some(default_m2_cfg(&env)),
        );
        let first = host
            .handle_request(
                "session/request_permission",
                json!({
                    "toolCall": {"toolCallId": "tc-crash", "kind": "terminal", "title": "cmd"},
                    "options": std_options()
                }),
            )
            .expect("first auto approval");
        let lease_id = first["outcome"]["leaseId"].as_str().unwrap().to_string();
        assert_eq!(store.lease(&lease_id).unwrap().state, "active");

        // Copy persisted state dir to `state_dir` for clean restart.
        let src_dir = env.dir.join("runner-rst-init");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::copy(src_dir.join("state.json"), state_dir.join("state.json")).unwrap();
        lease_id
    };

    // 2. Open store after restart and inject valid pending, expired pending, stale-epoch pending,
    //    and expired issued lease.
    let now = env.now();
    {
        let store = RunnerStore::open_with_clock(
            &state_dir,
            id(&flow.target_runner_id),
            env.runner_clock(),
        )
        .expect("reopen store");
        let base_opts = vec![ApprovalOption {
            option_id: "allow-1".to_string(),
            label: "Allow once".to_string(),
            kind: Some("allow_once".to_string()),
        }];
        let scope = ApprovalScope {
            tool_class: ToolClass::new("browser").unwrap(),
            logical_path_prefix: None,
        };
        store
            .upsert_approval(ApprovalTrackingRecord {
                approval_id: id("appr-valid-pending"),
                task_id: id(&flow.task_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_version: 1,
                policy_version: Some(POLICY_VERSION),
                policy_digest: Some(test_approval_policy_digest()),
                scope: scope.clone(),
                description: "valid pending".to_string(),
                options: base_opts.clone(),
                expires_at_unix_ms: now + 60_000,
                state: "pending".to_string(),
                decision_kind: None,
                selected_option_id: None,
                idempotency_key: "k-valid".to_string(),
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                last_error: None,
            })
            .unwrap();
        store
            .upsert_approval(ApprovalTrackingRecord {
                approval_id: id("appr-expired-pending"),
                task_id: id(&flow.task_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_version: 1,
                policy_version: Some(POLICY_VERSION),
                policy_digest: Some(test_approval_policy_digest()),
                scope: scope.clone(),
                description: "expired pending".to_string(),
                options: base_opts.clone(),
                expires_at_unix_ms: now - 1,
                state: "pending".to_string(),
                decision_kind: None,
                selected_option_id: None,
                idempotency_key: "k-exp".to_string(),
                created_at_unix_ms: now - 10_000,
                updated_at_unix_ms: now - 10_000,
                last_error: None,
            })
            .unwrap();
        store
            .upsert_approval(ApprovalTrackingRecord {
                approval_id: id("appr-stale-epoch"),
                task_id: id(&flow.task_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH.saturating_sub(1),
                grant_version: 1,
                policy_version: Some(POLICY_VERSION),
                policy_digest: Some(test_approval_policy_digest()),
                scope,
                description: "stale epoch".to_string(),
                options: base_opts,
                expires_at_unix_ms: now + 60_000,
                state: "pending".to_string(),
                decision_kind: None,
                selected_option_id: None,
                idempotency_key: "k-stale".to_string(),
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                last_error: None,
            })
            .unwrap();
        store
            .upsert_lease(LeaseTrackingRecord {
                lease_id: "lease-issued-expired".to_string(),
                approval_id: id("appr-issued-exp"),
                task_id: id(&flow.task_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_id: None,
                grant_version: 1,
                policy_version: POLICY_VERSION,
                policy_digest: test_approval_policy_digest(),
                option_id: "allow-1".to_string(),
                option_fingerprint: "sha256:00".to_string(),
                fence_token: 1,
                state: "issued".to_string(),
                settlement: None,
                expires_at_unix_ms: now - 1,
                begun_at_unix_ms: None,
                settled_at_unix_ms: None,
                revoke_requested_at_unix_ms: None,
                unknown_effect_review_id: None,
                begin_idempotency_key: None,
                settle_idempotency_key: None,
            })
            .unwrap();
        store
            .upsert_lease(LeaseTrackingRecord {
                lease_id: "lease-issued-stale-epoch".to_string(),
                approval_id: id("appr-issued-stale"),
                task_id: id(&flow.task_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH.saturating_sub(1),
                grant_id: None,
                grant_version: 1,
                policy_version: POLICY_VERSION,
                policy_digest: test_approval_policy_digest(),
                option_id: "allow-1".to_string(),
                option_fingerprint: "sha256:00".to_string(),
                fence_token: 1,
                state: "issued".to_string(),
                settlement: None,
                expires_at_unix_ms: now + 60_000,
                begun_at_unix_ms: None,
                settled_at_unix_ms: None,
                revoke_requested_at_unix_ms: None,
                unknown_effect_review_id: None,
                begin_idempotency_key: None,
                settle_idempotency_key: None,
            })
            .unwrap();
        store
            .transition_attempt(&id(&flow.target_attempt_id), RuntimeState::WaitingApproval)
            .unwrap();
    }

    // 3. Reopen as Runner and run restart reconciliation.
    let mut runner_cfg = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        state_dir.clone(),
    );
    runner_cfg.permission_mode = PermissionMode::ControllerEnforced;
    runner_cfg.controller_approval = Some(default_m2_cfg(&env));
    runner_cfg.clock = env.runner_clock();
    let runner = Runner::open(runner_cfg).expect("reopen runner");
    let report = runner
        .reconcile_approvals_on_restart()
        .expect("reconcile approvals on restart");

    assert_eq!(
        report.kept_pending_approvals,
        vec![id::<ApprovalId>("appr-valid-pending")]
    );
    assert_eq!(
        runner.store().approval(&id("appr-valid-pending")).unwrap().state,
        "pending"
    );
    assert_eq!(
        runner
            .store()
            .approval(&id("appr-expired-pending"))
            .unwrap()
            .state,
        "expired"
    );
    assert_eq!(
        runner.store().approval(&id("appr-stale-epoch")).unwrap().state,
        "invalid"
    );
    assert_eq!(
        runner.store().lease("lease-issued-expired").unwrap().state,
        "expired"
    );
    assert_eq!(
        runner
            .store()
            .lease("lease-issued-stale-epoch")
            .unwrap()
            .state,
        "invalid"
    );
    // Active lease left across crash must be settled as `unknown` (never replayed/not_applied).
    let recovered_active = runner.store().lease(&active_lease_id).unwrap();
    assert_eq!(recovered_active.state, "settled");
    assert_eq!(recovered_active.settlement.as_deref(), Some("unknown"));
    // Valid pending approval keeps WaitingApproval intact.
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::WaitingApproval
    );
}

#[test]
fn g3_revocation_barrier_restart_recovery_wait_drain_and_timeout_escalation() {
    let env = TestEnv::new("m2-g3-barrier");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-bar", "one", true);
    let now = env.now();

    // Helper closure to create a fresh runner state dir with a single draining barrier.
    let seed_barrier = |label: &str, lease_state: &str, deadline: u64| -> std::path::PathBuf {
        let state_dir = env.dir.join(format!("runner-{label}"));
        let store = RunnerStore::open_with_clock(
            &state_dir,
            id(&flow.target_runner_id),
            env.runner_clock(),
        )
        .unwrap();
        store
            .create_attempt(AttemptRecord {
                task_id: id(&flow.task_id),
                execution_id: id(&flow.execution_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                platform_instance_id: id(&flow.platform_instance_id),
                expected_manifest_digest: "sha256:0000".to_string(),
                policy_version: POLICY_VERSION,
                state: RuntimeState::WaitingApproval,
                intent_id: None,
                goal: "barrier test".to_string(),
                workspace: state_dir.join("ws").to_string_lossy().into_owned(),
                session_id: None,
                session_package_path: None,
                restore_summary: None,
                execution_result: None,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                last_error: None,
            })
            .unwrap();
        store
            .upsert_lease(LeaseTrackingRecord {
                lease_id: "lease-b1".to_string(),
                approval_id: id("appr-b1"),
                task_id: id(&flow.task_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_id: None,
                grant_version: 1,
                policy_version: POLICY_VERSION,
                policy_digest: test_approval_policy_digest(),
                option_id: "allow-1".to_string(),
                option_fingerprint: "sha256:00".to_string(),
                fence_token: 1,
                state: lease_state.to_string(),
                settlement: if lease_state == "settled" {
                    Some("applied".to_string())
                } else {
                    None
                },
                expires_at_unix_ms: now + 120_000,
                begun_at_unix_ms: Some(now),
                settled_at_unix_ms: if lease_state == "settled" {
                    Some(now)
                } else {
                    None
                },
                revoke_requested_at_unix_ms: Some(now),
                unknown_effect_review_id: None,
                begin_idempotency_key: None,
                settle_idempotency_key: None,
            })
            .unwrap();
        store
            .upsert_barrier(BarrierTrackingRecord {
                barrier_id: "barrier-1".to_string(),
                task_id: id(&flow.task_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                triggered_by: "grant_revoke".to_string(),
                fence_at_trigger: 2,
                state: "draining".to_string(),
                pending_lease_ids: vec!["lease-b1".to_string()],
                started_at_unix_ms: now,
                deadline_unix_ms: deadline,
                unknown_effect_review_ids: Vec::new(),
            })
            .unwrap();
        state_dir
    };

    // Case A: before deadline, unsettled lease -> barrier stays `draining`.
    let dir_a = seed_barrier("bar-wait", "active", now + 30_000);
    let store_a = RunnerStore::open_with_clock(
        &dir_a,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .unwrap();
    let rep_a = store_a.reconcile_approvals_and_barriers_on_restart().unwrap();
    assert_eq!(rep_a.draining_barriers, vec!["barrier-1".to_string()]);
    assert_eq!(store_a.barriers()[0].state, "draining");
    assert_eq!(store_a.attempt().unwrap().state, RuntimeState::WaitingApproval);
    drop(store_a);

    // Case B: lease already settled -> barrier drains and is NEVER escalated even past deadline.
    let dir_b = seed_barrier("bar-drain", "settled", now - 1);
    let store_b = RunnerStore::open_with_clock(
        &dir_b,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .unwrap();
    let rep_b = store_b.reconcile_approvals_and_barriers_on_restart().unwrap();
    assert_eq!(rep_b.drained_barriers, vec!["barrier-1".to_string()]);
    assert!(rep_b.escalated_barriers.is_empty());
    assert_eq!(store_b.barriers()[0].state, "drained");
    assert!(store_b.barriers()[0].pending_lease_ids.is_empty());
    assert_eq!(store_b.lease("lease-b1").unwrap().state, "settled");
    drop(store_b);

    // Case C: past deadline, unsettled lease -> escalates to unknown_effect_escalated and blocks attempt.
    let dir_c = seed_barrier("bar-esc", "active", now - 1);
    let store_c = RunnerStore::open_with_clock(
        &dir_c,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .unwrap();
    let rep_c = store_c.reconcile_approvals_and_barriers_on_restart().unwrap();
    assert_eq!(rep_c.escalated_barriers.len(), 1);
    assert_eq!(store_c.barriers()[0].state, "unknown_effect_escalated");
    assert!(!store_c.barriers()[0].unknown_effect_review_ids.is_empty());
    assert!(
        store_c
            .lease("lease-b1")
            .unwrap()
            .unknown_effect_review_id
            .is_some()
    );
    assert_eq!(store_c.attempt().unwrap().state, RuntimeState::Blocked);
    assert!(store_c.audits().iter().any(|a| {
        a.operation == "lease_reconcile"
            && a.outcome == "escalated:expired"
            && a.detail.contains("lease-b1")
    }));
    assert!(store_c
        .events()
        .iter()
        .any(|e| e.event_type == "lease_unknown_effect_escalated"));
}

#[test]
fn b1_agent_supplied_scope_cannot_bypass_approval_or_policy() {
    let env = TestEnv::new("m2-b1-scope-bypass");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-b1", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "b1",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. browser (requires approval) with injected terminal scope must be rejected.
    let browser = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-b1-browser", "kind": "browser", "title": "open"},
                "scope": {"tool_class": "terminal", "logical_path_prefix": null},
                "options": std_options()
            }),
        )
        .expect("browser scope override rejected");
    assert_eq!(browser["outcome"]["outcome"], "cancelled");
    assert_eq!(browser["outcome"]["reason"], "scope_override_rejected");
    assert!(store.leases().is_empty());
    assert!(store.approvals().is_empty());

    // 2. network (denied by policy) with injected terminal scope must be rejected.
    let network = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-b1-net", "kind": "network", "title": "curl"},
                "scope": {"tool_class": "terminal", "logical_path_prefix": null},
                "options": std_options()
            }),
        )
        .expect("network scope override rejected");
    assert_eq!(network["outcome"]["outcome"], "cancelled");
    assert_eq!(network["outcome"]["reason"], "scope_override_rejected");
    assert!(store.leases().is_empty());
    assert!(store.approvals().is_empty());

    // 3. Missing toolClass/kind must fail closed (never default to fs_write).
    let missing = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-b1-missing", "title": "mystery"},
                "options": std_options()
            }),
        )
        .expect("missing tool class rejected");
    assert_eq!(missing["outcome"]["outcome"], "cancelled");
    assert_eq!(missing["outcome"]["reason"], "missing_tool_class");
    assert!(store.leases().is_empty());

    // 4. Unknown toolClass/kind must fail closed.
    let unknown = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-b1-unk", "kind": "teleport", "title": "warp"},
                "options": std_options()
            }),
        )
        .expect("unknown tool class rejected");
    assert_eq!(unknown["outcome"]["outcome"], "cancelled");
    assert_eq!(unknown["outcome"]["reason"], "unknown_tool_class");
    assert!(store.leases().is_empty());
}

#[test]
fn m2_production_effects_automatically_settle_leases_for_sequential_calls() {
    let env = TestEnv::new("m2-auto-settle");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-aset", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "autosettle",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. Pre-granted terminal permission -> terminal/create auto-settles lease as applied.
    let p1 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-s1", "kind": "terminal", "title": "echo"},
                "options": std_options()
            }),
        )
        .expect("permission 1");
    assert_eq!(p1["outcome"]["outcome"], "selected", "p1={p1}");
    let lease_1 = p1["outcome"]["leaseId"].as_str().unwrap().to_string();
    assert_eq!(store.lease(&lease_1).unwrap().state, "active");

    let t1 = host
        .handle_request(
            "terminal/create",
            json!({"command": "echo", "args": ["hello"]}),
        )
        .expect("terminal/create 1");
    let term_id = t1["terminalId"].as_str().unwrap().to_string();
    let _ = host.handle_request("terminal/wait_for_exit", json!({"terminalId": term_id}));
    let settled_1 = store.lease(&lease_1).unwrap();
    assert_eq!(settled_1.state, "settled");
    assert_eq!(settled_1.settlement.as_deref(), Some("applied"));

    // 2. Second permission succeeds (no lease_conflict!) and fs/write_text_file auto-settles.
    let p2 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-s2", "kind": "terminal", "title": "second"},
                "options": std_options()
            }),
        )
        .expect("permission 2");
    assert_eq!(p2["outcome"]["outcome"], "selected", "p2={p2}");
    let lease_2 = p2["outcome"]["leaseId"].as_str().unwrap().to_string();
    assert_ne!(lease_1, lease_2);

    host.handle_request(
        "fs/write_text_file",
        json!({"path": "auto.txt", "content": "settled-automatically"}),
    )
    .expect("fs/write_text_file 2");
    assert_eq!(
        std::fs::read_to_string(ws.join("auto.txt")).unwrap(),
        "settled-automatically"
    );
    let settled_2 = store.lease(&lease_2).unwrap();
    assert_eq!(settled_2.state, "settled");
    assert_eq!(settled_2.settlement.as_deref(), Some("applied"));
}

#[test]
fn m3_runner_open_and_begin_attempt_reconcile_approvals_without_manual_call() {
    let env = TestEnv::new("m3-open-resume-rec");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m3-rst", "one", true);
    let state_dir = env.dir.join("runner-m3");
    let now = env.now();

    // Seed an active lease on Controller using a temporary ToolHost, copy state.json.
    let active_lease_id = {
        let (_store, host, _ws) = make_toolhost(
            &env,
            addr,
            &flow,
            "m3-init",
            PermissionMode::ControllerEnforced,
            Some(default_m2_cfg(&env)),
        );
        let first = host
            .handle_request(
                "session/request_permission",
                json!({
                    "toolCall": {"toolCallId": "tc-m3-crash", "kind": "terminal", "title": "cmd"},
                    "options": std_options()
                }),
            )
            .expect("auto approval");
        let lease_id = first["outcome"]["leaseId"].as_str().unwrap().to_string();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::copy(
            env.dir.join("runner-m3-init").join("state.json"),
            state_dir.join("state.json"),
        )
        .unwrap();
        lease_id
    };

    // Inject expired pending approval and expired issued lease.
    {
        let store = RunnerStore::open_with_clock(
            &state_dir,
            id(&flow.target_runner_id),
            env.runner_clock(),
        )
        .expect("reopen store");
        store
            .upsert_approval(ApprovalTrackingRecord {
                approval_id: id("appr-m3-expired"),
                task_id: id(&flow.task_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_version: 1,
                policy_version: Some(POLICY_VERSION),
                policy_digest: Some(test_approval_policy_digest()),
                scope: ApprovalScope {
                    tool_class: ToolClass::new("browser").unwrap(),
                    logical_path_prefix: None,
                },
                description: "expired on restart".to_string(),
                options: vec![ApprovalOption {
                    option_id: "allow-1".to_string(),
                    label: "Allow once".to_string(),
                    kind: Some("allow_once".to_string()),
                }],
                expires_at_unix_ms: now - 1,
                state: "pending".to_string(),
                decision_kind: None,
                selected_option_id: None,
                idempotency_key: "k-m3-exp".to_string(),
                created_at_unix_ms: now - 10_000,
                updated_at_unix_ms: now - 10_000,
                last_error: None,
            })
            .unwrap();
        store
            .upsert_lease(LeaseTrackingRecord {
                lease_id: "lease-m3-issued-expired".to_string(),
                approval_id: id("appr-m3-issued"),
                task_id: id(&flow.task_id),
                migration_id: id(&flow.migration_id),
                attempt_id: id(&flow.target_attempt_id),
                execution_epoch: TARGET_EPOCH,
                grant_id: None,
                grant_version: 1,
                policy_version: POLICY_VERSION,
                policy_digest: test_approval_policy_digest(),
                option_id: "allow-1".to_string(),
                option_fingerprint: "sha256:00".to_string(),
                fence_token: 1,
                state: "issued".to_string(),
                settlement: None,
                expires_at_unix_ms: now - 1,
                begun_at_unix_ms: None,
                settled_at_unix_ms: None,
                revoke_requested_at_unix_ms: None,
                unknown_effect_review_id: None,
                begin_idempotency_key: None,
                settle_idempotency_key: None,
            })
            .unwrap();
    }

    // Reopen ONLY via Runner::open + begin_attempt (NO manual reconcile_approvals_on_restart call!).
    let mut cfg = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        state_dir.clone(),
    );
    cfg.permission_mode = PermissionMode::ControllerEnforced;
    cfg.controller_approval = Some(default_m2_cfg(&env));
    cfg.clock = env.runner_clock();
    let mut runner = Runner::open(cfg).expect("open runner");
    let req = evoremote_runner::runner::BeginRequest {
        assignment: evoremote_runner::runner::StartAssignment {
            task_id: id(&flow.task_id),
            execution_id: id(&flow.execution_id),
            migration_id: id(&flow.migration_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            platform_instance_id: id(&flow.platform_instance_id),
            expected_manifest_digest: "sha256:0000".to_string(),
            policy_version: POLICY_VERSION,
        },
        package_bytes: Vec::new(),
        payload: evoremote_runner::HandoffPayloadV1 {
            schema_version: evoremote_runner::HANDOFF_PAYLOAD_SCHEMA_VERSION,
            source_root: ".".to_string(),
            goal: "m3".to_string(),
            workspace_files: Vec::new(),
            session_state: json!({"session_id": "sess-m2"}),
            artifact_manifest: None,
        },
        goal: None,
    };
    let _ = runner.begin_attempt(req);

    // Reconciliation MUST have executed automatically on resume_existing!
    assert_eq!(
        runner.store().approval(&id("appr-m3-expired")).unwrap().state,
        "expired"
    );
    assert_eq!(
        runner
            .store()
            .lease("lease-m3-issued-expired")
            .unwrap()
            .state,
        "expired"
    );
    let active_after = runner.store().lease(&active_lease_id).unwrap();
    assert_eq!(active_after.state, "settled");
    assert_eq!(active_after.settlement.as_deref(), Some("unknown"));
}

#[test]
fn m4_persist_first_failure_propagates_and_blocks_store() {
    let env = TestEnv::new("m4-persist-fail");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m4-pf", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "pf",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Replace state.json with a non-empty directory so atomic rename fails with EISDIR.
    let state_json = env.dir.join("runner-pf").join("state.json");
    std::fs::remove_file(&state_json).unwrap();
    std::fs::create_dir_all(state_json.join("blocker")).unwrap();

    let err = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-m4-fail", "kind": "terminal", "title": "fail"},
                "options": std_options()
            }),
        )
        .expect_err("persistence failure must propagate");
    assert!(
        err.message.contains("persist") || err.message.contains("EISDIR") || err.message.contains("directory"),
        "unexpected error: {}",
        err.message
    );
    assert!(store.blocked(), "store must latch blocked on persist failure");

    let effect_err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "nope.txt", "content": "blocked"}),
        )
        .expect_err("effects must be rejected while store is persistence_blocked");
    assert!(
        effect_err.message.contains("persistence_blocked"),
        "unexpected effect error: {}",
        effect_err.message
    );
}

#[test]
fn m5_redelivered_answer_after_begin_and_settle_unknown_does_not_resurrect_lease() {
    let env = TestEnv::new("m5-redelivery");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m5-rd", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "rd",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. Queue pending browser approval.
    let result = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-m5-b", "kind": "browser", "title": "open"},
                "options": std_options()
            }),
        )
        .expect("queued pending");
    let approval_id = result["outcome"]["approvalId"].as_str().unwrap().to_string();

    // 2. Human answers on Controller -> lease issued.
    let answer_resp = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/approvals/{}/answer", flow.task_id, approval_id),
        control(
            json!({
                "option_id": "allow-1",
                "execution_epoch": TARGET_EPOCH,
                "attempt_id": flow.target_attempt_id,
                "grant_version": 1
            }),
            Some("ans-m5-1"),
        ),
    );
    answer_resp.assert_ok();
    let lease: LeaseView =
        serde_json::from_value(answer_resp.json["lease"].clone()).expect("lease from answer");

    // 3. Simulate crash window: lease.begin succeeds, then lease.settle(unknown) succeeds,
    //    while local approval is still `pending`.
    host.begin_tracked_lease(&lease).expect("begin lease");
    host.settle_active_lease(&lease.lease_id, LeaseSettlement::Unknown)
        .expect("settle unknown");
    assert_eq!(store.lease(&lease.lease_id).unwrap().state, "settled");
    assert_eq!(
        store.lease(&lease.lease_id).unwrap().settlement.as_deref(),
        Some("unknown")
    );
    assert_eq!(store.approval(&id(&approval_id)).unwrap().state, "pending");

    // 4. Redelivering the exact same human answer MUST be rejected and MUST NOT resurrect the lease.
    let replay_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&approval_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: Some(lease.clone()),
        })
        .expect_err("redelivered answer must be rejected after settle(unknown)");
    assert_eq!(replay_err.message, "lease_already_settled");
    assert_eq!(store.lease(&lease.lease_id).unwrap().state, "settled");
    assert_eq!(
        store.lease(&lease.lease_id).unwrap().settlement.as_deref(),
        Some("unknown")
    );
    assert_eq!(
        store.approval(&id(&approval_id)).unwrap().state,
        "pending",
        "approval must not be marked approved after lease settled unknown"
    );
}

#[test]
fn answer_validation_priority_decision_kind_and_v1_state_compat() {
    let env = TestEnv::new("m2-minor-compat");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m2-min", "one", true);

    // 1. v1 state.json backward-compatibility: missing approvals/leases/barriers fields deserialize cleanly.
    let v1_dir = env.dir.join("runner-v1-compat");
    std::fs::create_dir_all(&v1_dir).unwrap();
    let v1_json = json!({
        "schema_version": 1,
        "runner_id": flow.target_runner_id,
        "incarnation": "inc-v1",
        "attempt": null,
        "imported_sessions": [],
        "effects": [],
        "audits": [],
        "events": [],
        "next_effect_sequence": 1,
        "next_audit_sequence": 1,
        "next_event_sequence": 1,
        "frozen": false,
        "freeze_since_unix_ms": null,
        "freeze_reason": null,
        "last_reconcile_at_unix_ms": null
    });
    std::fs::write(v1_dir.join("state.json"), serde_json::to_vec(&v1_json).unwrap()).unwrap();
    let v1_store = RunnerStore::open_with_clock(
        &v1_dir,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .expect("v1 state.json must open with default empty M2 collections");
    assert!(v1_store.approvals().is_empty());
    assert!(v1_store.leases().is_empty());
    assert!(v1_store.barriers().is_empty());

    // 2. Answer validation reason priority (`expired`, `already_answered`) & `invalid_decision_kind`.
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "minor-ans",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let now = env.now();
    let base_opts = vec![ApprovalOption {
        option_id: "allow-1".to_string(),
        label: "Allow once".to_string(),
        kind: Some("allow_once".to_string()),
    }];
    let scope = ApprovalScope {
        tool_class: ToolClass::new("browser").unwrap(),
        logical_path_prefix: None,
    };
    store
        .upsert_approval(ApprovalTrackingRecord {
            approval_id: id("appr-already-exp"),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            scope: scope.clone(),
            description: "already expired".to_string(),
            options: base_opts.clone(),
            expires_at_unix_ms: now - 1,
            state: "expired".to_string(),
            decision_kind: Some("expired".to_string()),
            selected_option_id: None,
            idempotency_key: "k-aexp".to_string(),
            created_at_unix_ms: now - 10_000,
            updated_at_unix_ms: now,
            last_error: None,
        })
        .unwrap();
    store
        .upsert_approval(ApprovalTrackingRecord {
            approval_id: id("appr-already-ans"),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            scope: scope.clone(),
            description: "already approved".to_string(),
            options: base_opts.clone(),
            expires_at_unix_ms: now + 60_000,
            state: "approved".to_string(),
            decision_kind: Some("human_answered".to_string()),
            selected_option_id: Some("allow-1".to_string()),
            idempotency_key: "k-aans".to_string(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            last_error: None,
        })
        .unwrap();
    store
        .upsert_approval(ApprovalTrackingRecord {
            approval_id: id("appr-bad-dk"),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            scope,
            description: "bad decision_kind".to_string(),
            options: base_opts,
            expires_at_unix_ms: now + 60_000,
            state: "pending".to_string(),
            decision_kind: None,
            selected_option_id: None,
            idempotency_key: "k-dk".to_string(),
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
            last_error: None,
        })
        .unwrap();

    let mk_ans = |appr: &str, dk: &str| ApprovalAnswerDelivery {
        approval_id: id(appr),
        task_id: id(&flow.task_id),
        attempt_id: id(&flow.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        grant_version: 1,
        policy_version: Some(POLICY_VERSION),
        policy_digest: Some(test_approval_policy_digest()),
        option_id: "allow-1".to_string(),
        decision_kind: dk.to_string(),
        lease: None,
    };
    assert_eq!(
        host.consume_approval_answer(&mk_ans("appr-already-exp", "human_answered"))
            .unwrap_err()
            .message,
        "expired"
    );
    assert_eq!(
        host.consume_approval_answer(&mk_ans("appr-already-ans", "human_answered"))
            .unwrap_err()
            .message,
        "already_answered"
    );
    assert_eq!(
        host.consume_approval_answer(&mk_ans("appr-bad-dk", "auto_approved"))
            .unwrap_err()
            .message,
        "invalid_decision_kind"
    );
}
