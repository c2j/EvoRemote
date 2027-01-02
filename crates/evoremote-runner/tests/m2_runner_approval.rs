mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    DEVICE_TOKEN, POLICY_VERSION, Resp, TestEnv, control, create_flow, id, post_control,
    test_approval_policy_digest,
};
use evoremote_protocol::{ApprovalId, ApprovalOption, ApprovalScope, ToolClass};
use evoremote_runner::client::{ControllerClient, LeaseView};
use evoremote_runner::effects::EffectGate;
use evoremote_runner::runner::{Runner, RunnerConfig};
use evoremote_runner::state::{
    ApprovalTrackingRecord, AttemptRecord, BarrierTrackingRecord, EffectState, LeaseTrackingRecord,
    RunnerStore,
};
use evoremote_runner::terminal::{TerminalManager, TerminalSpec};
use evoremote_runner::{
    ApprovalAnswerDelivery, ConsumedApproval, ControllerApprovalConfig, LeaseSettlement,
    PermissionMode, RpcError, RunnerError, RuntimeState, ToolHost,
};
use serde_json::{Value, json};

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
    make_toolhost_through(env, addr, flow, label, mode, approval_cfg, addr)
}

/// `make_toolhost` with the ToolHost's own Controller client pointed at
/// `client_addr` (e.g. a proxy); the start claim/ack always go to the real
/// daemon at `addr`.
#[allow(clippy::too_many_arguments)]
fn make_toolhost_through(
    env: &TestEnv,
    addr: std::net::SocketAddr,
    flow: &common::Flow,
    label: &str,
    mode: PermissionMode,
    approval_cfg: Option<ControllerApprovalConfig>,
    client_addr: std::net::SocketAddr,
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
    let claim_client = ControllerClient::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        5_000,
    );
    let claim = claim_client
        .claim_start(&evoremote_protocol::e2::StartClaimBody {
            migration_id: id(&flow.migration_id),
            execution_epoch: TARGET_EPOCH,
            attempt_id: id(&flow.target_attempt_id),
            platform_instance_id: id(&flow.platform_instance_id),
        })
        .expect("claim start");
    claim_client
        .ack_start(&evoremote_protocol::e2::StartAckBody {
            migration_id: id(&flow.migration_id),
            intent_id: claim.intent_id,
            execution_epoch: TARGET_EPOCH,
            attempt_id: id(&flow.target_attempt_id),
            platform_instance_id: id(&flow.platform_instance_id),
            confirmed_resumed: true,
        })
        .expect("ack start");
    let client = Arc::new(ControllerClient::new(
        client_addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        5_000,
    ));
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

    // fs_write is declared `requires_approval` in test_approval_policy(), so Controller returns pending.
    let result = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-fs-pend", "kind": "fs_write", "path": "ok.txt", "title": "write ok"},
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

    // Cross-class terminal/create must be rejected and must NOT settle the fs_write lease.
    let cross_err = host
        .handle_request(
            "terminal/create",
            json!({"command": "echo", "args": ["cross-class"]}),
        )
        .expect_err("terminal/create must be rejected under fs_write lease");
    assert!(
        cross_err.message.contains("lease_scope_mismatch"),
        "unexpected error: {}",
        cross_err.message
    );
    assert_eq!(store.lease(&lease.lease_id).unwrap().state, "active");

    // After lease.begin succeeded and attempt resumed, matching fs_write is allowed
    // and auto-settles the lease as applied.
    host.handle_request(
        "fs/write_text_file",
        json!({"path": "ok.txt", "content": "allowed"}),
    )
    .expect("fs_write allowed after lease.begin");
    assert_eq!(
        std::fs::read_to_string(ws.join("ok.txt")).unwrap(),
        "allowed"
    );
    let settled = store.lease(&lease.lease_id).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(settled.settlement.as_deref(), Some("applied"));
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
                scope: None,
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
                scope: None,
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
                scope: None,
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
    // N2: terminal lease stays active until exit is observed.
    assert_eq!(store.lease(&lease_1).unwrap().state, "active");
    let _ = host
        .handle_request("terminal/wait_for_exit", json!({"terminalId": term_id}))
        .expect("wait_for_exit 1");
    let settled_1 = store.lease(&lease_1).unwrap();
    assert_eq!(settled_1.state, "settled");
    assert_eq!(settled_1.settlement.as_deref(), Some("applied"));

    // 2. Second matching fs_write permission -> human answer -> fs/write_text_file auto-settles.
    let p2 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-s2", "kind": "fs_write", "path": "auto.txt", "title": "second"},
                "options": std_options()
            }),
        )
        .expect("permission 2");
    assert_eq!(p2["outcome"]["outcome"], "cancelled", "p2={p2}");
    assert_eq!(p2["outcome"]["pending"], true, "p2={p2}");
    let approval_2 = p2["outcome"]["approvalId"].as_str().unwrap().to_string();
    let ans_2 = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/approvals/{}/answer", flow.task_id, approval_2),
        control(
            json!({
                "option_id": "allow-1",
                "execution_epoch": TARGET_EPOCH,
                "attempt_id": flow.target_attempt_id,
                "grant_version": 1
            }),
            Some("ans-aset-2"),
        ),
    );
    ans_2.assert_ok();
    let lease_2_view: LeaseView =
        serde_json::from_value(ans_2.json["lease"].clone()).expect("lease 2");
    let lease_2 = lease_2_view.lease_id.clone();
    assert_ne!(lease_1, lease_2);
    host.consume_approval_answer(&ApprovalAnswerDelivery {
        approval_id: id(&approval_2),
        task_id: id(&flow.task_id),
        attempt_id: id(&flow.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        grant_version: 1,
        policy_version: Some(POLICY_VERSION),
        policy_digest: Some(test_approval_policy_digest()),
        option_id: "allow-1".to_string(),
        decision_kind: "human_answered".to_string(),
        lease: Some(lease_2_view),
    })
    .expect("consume fs_write answer");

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
                scope: None,
            })
            .unwrap();
    }

    // Reopen ONLY via Runner::open + begin_attempt (NO manual reconcile_approvals_on_restart call!).
    let mut cfg = common::runner_config(addr, &flow, state_dir.clone(), env.runner_clock());
    cfg.permission_mode = PermissionMode::ControllerEnforced;
    cfg.controller_approval = Some(default_m2_cfg(&env));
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
    let start = runner.begin_attempt(req).expect("begin_attempt succeeds");
    assert!(
        matches!(start, evoremote_runner::AttemptStart::Running(_)),
        "expected AttemptStart::Running after restart reconcile, got {start:?}"
    );
    assert_eq!(
        runner.store().attempt().unwrap().state,
        RuntimeState::Running
    );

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
    // N4: Unrecoverable rejection closes local approval as `invalid` (not stuck pending/approved)
    // and unfreezes attempt back to Running so agent can issue a new request.
    assert_eq!(
        store.approval(&id(&approval_id)).unwrap().state,
        "invalid",
        "approval must be closed invalid (not approved or stuck pending) after lease settled unknown"
    );
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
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

fn request_and_approve_human(
    addr: std::net::SocketAddr,
    flow: &common::Flow,
    host: &ToolHost,
    tool_call: serde_json::Value,
    idem: &str,
) -> (String, LeaseView) {
    let p = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": tool_call,
                "options": std_options()
            }),
        )
        .expect("permission queued pending");
    assert_eq!(p["outcome"]["pending"], true, "p={p}");
    let approval_id = p["outcome"]["approvalId"].as_str().unwrap().to_string();
    let ans = post_control(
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
            Some(idem),
        ),
    );
    ans.assert_ok();
    let lease: LeaseView = serde_json::from_value(ans.json["lease"].clone()).expect("lease");
    host.consume_approval_answer(&ApprovalAnswerDelivery {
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
    (approval_id, lease)
}

#[test]
fn n1_controller_enforced_rejects_effects_without_active_lease_or_mismatched_scope() {
    let env = TestEnv::new("n1-lease-gate");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "n1-gate", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n1",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. No request_permission -> both fs/write_text_file and terminal/create are rejected and audited.
    let fs_err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "bypass.txt", "content": "nope"}),
        )
        .expect_err("fs_write without lease must fail");
    assert!(fs_err.message.contains("lease_required"), "err={}", fs_err.message);
    assert!(!ws.join("bypass.txt").exists());
    let term_err = host
        .handle_request(
            "terminal/create",
            json!({"command": "sh", "args": ["-c", "echo bypass > bypass.txt"]}),
        )
        .expect_err("terminal/create without lease must fail");
    assert!(
        term_err.message.contains("lease_required"),
        "err={}",
        term_err.message
    );
    assert!(!ws.join("bypass.txt").exists());
    assert!(store.effects().is_empty());
    assert!(store
        .audits()
        .iter()
        .any(|a| a.operation == "lease_gate" && a.outcome == "rejected:lease_required"));

    // 2. Human approves `browser` -> cross-class terminal/create and fs/write_text_file are rejected
    //    and the browser lease is NOT settled.
    let (_b_appr, b_lease) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-n1-b", "kind": "browser", "title": "open"}),
        "ans-n1-b",
    );
    let cross_term = host
        .handle_request("terminal/create", json!({"command": "echo", "args": ["no"]}))
        .expect_err("terminal/create under browser lease must fail");
    assert!(
        cross_term.message.contains("lease_scope_mismatch"),
        "err={}",
        cross_term.message
    );
    let cross_fs = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "x.txt", "content": "no"}),
        )
        .expect_err("fs_write under browser lease must fail");
    assert!(
        cross_fs.message.contains("lease_scope_mismatch"),
        "err={}",
        cross_fs.message
    );
    assert_eq!(store.lease(&b_lease.lease_id).unwrap().state, "active");
    assert!(store
        .audits()
        .iter()
        .any(|a| a.operation == "lease_gate" && a.outcome == "rejected:lease_scope_mismatch"));
    host.settle_active_lease(&b_lease.lease_id, LeaseSettlement::NotApplied)
        .expect("settle browser lease");

    // 3. fs_write prefix matching: `allowed` rejects `allowed_evil/x.txt` and `other.txt`, accepts `allowed/ok.txt`.
    let (_f_appr, f_lease) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-n1-f", "kind": "fs_write", "path": "allowed", "title": "write"}),
        "ans-n1-f",
    );
    let evil = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "allowed_evil/x.txt", "content": "nope"}),
        )
        .expect_err("prefix boundary must not match allowed_evil");
    assert!(evil.message.contains("lease_scope_mismatch"));
    let other = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "other.txt", "content": "nope"}),
        )
        .expect_err("outside prefix must fail");
    assert!(other.message.contains("lease_scope_mismatch"));
    host.handle_request(
        "fs/write_text_file",
        json!({"path": "allowed/ok.txt", "content": "yes"}),
    )
    .expect("inside prefix must succeed");
    assert_eq!(store.lease(&f_lease.lease_id).unwrap().state, "settled");
    assert_eq!(
        std::fs::read_to_string(ws.join("allowed/ok.txt")).unwrap(),
        "yes"
    );

    // 4. After lease is settled, subsequent effect is rejected with lease_required.
    let after_err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "allowed/ok2.txt", "content": "no"}),
        )
        .expect_err("effect after lease settled must fail");
    assert!(after_err.message.contains("lease_required"));
}

#[test]
fn n2_terminal_lease_stays_active_until_exit_or_kill_and_keeps_g3_barrier_draining() {
    let env = TestEnv::new("n2-term-barrier");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "n2-tb", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n2",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. Long-running terminal keeps lease `active` after spawn, so G3 barrier is `draining`.
    let p1 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-n2-1", "kind": "terminal", "title": "sleep"},
                "options": std_options()
            }),
        )
        .expect("terminal permission");
    let lease_1 = p1["outcome"]["leaseId"].as_str().unwrap().to_string();
    let t1 = host
        .handle_request(
            "terminal/create",
            json!({"command": "sleep", "args": ["30"]}),
        )
        .expect("spawn sleep");
    let term_1 = t1["terminalId"].as_str().unwrap().to_string();
    assert_eq!(store.lease(&lease_1).unwrap().state, "active");

    let rev = post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/grant/revoke", flow.migration_id),
        control(json!({"reason": "n2 barrier check"}), Some("rev-n2-1")),
    );
    rev.assert_ok();
    let barrier = common::http_request(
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
    barrier.assert_ok();
    assert_eq!(
        barrier.json["barriers"][0]["state"], "draining",
        "barrier must stay draining while process is alive: {}",
        barrier.text
    );
    let pending = barrier.json["barriers"][0]["pending_lease_ids"]
        .as_array()
        .expect("pending_lease_ids");
    assert!(pending.iter().any(|v| v.as_str() == Some(&lease_1)));

    // Kill settles the lease as `unknown` and drains the barrier.
    host.handle_request("terminal/kill", json!({"terminalId": term_1}))
        .expect("kill sleep");
    let after_kill = store.lease(&lease_1).unwrap();
    assert_eq!(after_kill.state, "settled");
    assert_eq!(after_kill.settlement.as_deref(), Some("unknown"));
    let barrier_after = common::http_request(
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
    barrier_after.assert_ok();
    assert_eq!(barrier_after.json["barriers"][0]["state"], "drained");
}

#[test]
fn n3_applied_effect_settle_rejection_and_expired_lease_precheck_fail_closed() {
    let env = TestEnv::new("n3-fail-closed");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "n3-fc", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n3",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Part A: Pre-check rejects expired lease BEFORE writing to disk.
    let (_appr_a, lease_a) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-n3-a", "kind": "fs_write", "path": "a.txt", "title": "write a"}),
        "ans-n3-a",
    );
    env.advance(61_000);
    let precheck_err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "a.txt", "content": "must-not-write"}),
        )
        .expect_err("expired lease must be rejected before effect");
    assert!(
        precheck_err.message.contains("lease_expired"),
        "err={}",
        precheck_err.message
    );
    assert!(!ws.join("a.txt").exists());
    // R4: the expired lease is closed locally at the gate (audited), so it can
    // neither authorize a later effect nor shadow a fresher lease.
    assert_eq!(store.lease(&lease_a.lease_id).unwrap().state, "expired");
    assert!(store.audits().iter().any(|a| {
        a.operation == "lease_gate"
            && a.outcome == "closed:expired"
            && a.detail.contains(&lease_a.lease_id)
    }));
    // Manually mark lease_a expired locally so we can run Part B on a fresh lease.
    let mut rec_a = store.lease(&lease_a.lease_id).unwrap();
    rec_a.state = "expired".to_string();
    store.upsert_lease(rec_a).unwrap();

    // Part B: On a fresh attempt, Controller rejects settlement AFTER fs_write landed on disk
    // (local lease expires_at is in future, but Controller rejects with lease_not_found).
    let flow_b = create_flow(addr, "n3-fcb", "one", true);
    let (store_b, host_b, ws_b) = make_toolhost(
        &env,
        addr,
        &flow_b,
        "n3-b",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let (_appr_b, lease_b) = request_and_approve_human(
        addr,
        &flow_b,
        &host_b,
        json!({"toolCallId": "tc-n3-b", "kind": "fs_write", "path": "b.txt", "title": "write b"}),
        "ans-n3-b",
    );
    let mut rec_b = store_b.lease(&lease_b.lease_id).unwrap();
    rec_b.state = "settled".to_string();
    store_b.upsert_lease(rec_b).unwrap();
    let mut ghost = store_b.lease(&lease_b.lease_id).unwrap();
    ghost.lease_id = "lease-ghost-rejected".to_string();
    ghost.state = "active".to_string();
    ghost.expires_at_unix_ms = env.now() + 60_000;
    store_b.upsert_lease(ghost).unwrap();

    let settle_err = host_b
        .handle_request(
            "fs/write_text_file",
            json!({"path": "b.txt", "content": "landed"}),
        )
        .expect_err("applied effect with rejected settle must fail closed");
    assert!(
        settle_err
            .message
            .contains("effect_applied_but_lease_settle_failed"),
        "err={}",
        settle_err.message
    );
    assert!(ws_b.join("b.txt").exists(), "effect landed before settle rejection");
    assert!(store_b.is_frozen(), "runner must freeze locally after settle rejection");
    assert_eq!(store_b.attempt().unwrap().state, RuntimeState::Blocked);
    // The already-applied effect is flagged for review (audit trail), so the
    // operator can reconcile it instead of the agent retrying the write.
    let effects_b = store_b.effects();
    let landed = effects_b
        .iter()
        .find(|record| record.state == EffectState::Completed)
        .expect("landed fs_write effect record");
    assert!(store_b.audits().iter().any(|a| {
        a.operation == "effect_review"
            && a.outcome == "rejected:applied_effect_lease_settle_failed"
            && a.detail.contains(landed.operation_id.as_str())
    }));
    assert!(store_b.audits().iter().any(|a| {
        a.operation == "freeze"
            && a.detail.contains("lease_settle_failed_after_apply")
            && a.detail.contains("lease-ghost-rejected")
    }));
}

#[test]
fn n4_late_answer_with_expired_lease_closes_approval_and_unfreezes_attempt() {
    let env = TestEnv::new("n4-late-answer");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "n4-late", "one", true);
    let mut cfg = default_m2_cfg(&env);
    cfg.approval_ttl_ms = 300_000;
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n4",
        PermissionMode::ControllerEnforced,
        Some(cfg),
    );

    let p = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-n4-1", "kind": "browser", "title": "late"},
                "options": std_options()
            }),
        )
        .expect("pending approval");
    let approval_id = p["outcome"]["approvalId"].as_str().unwrap().to_string();
    let ans = post_control(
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
            Some("ans-n4-1"),
        ),
    );
    ans.assert_ok();
    let lease: LeaseView = serde_json::from_value(ans.json["lease"].clone()).expect("lease");

    // Advance clock past Controller's 60s lease TTL (still inside 300s approval TTL).
    env.advance(61_000);
    let err = host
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
            lease: Some(lease),
        })
        .expect_err("expired lease must be rejected");
    assert_eq!(err.message, "lease_expired");
    assert_eq!(store.approval(&id(&approval_id)).unwrap().state, "expired");
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::Running,
        "attempt must unfreeze so agent can re-request approval"
    );

    // Agent can now issue a fresh permission request cleanly.
    let p2 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-n4-2", "kind": "browser", "title": "retry"},
                "options": std_options()
            }),
        )
        .expect("fresh permission after unfreeze");
    assert_eq!(p2["outcome"]["pending"], true);
}

#[test]
fn n5_settlement_classification_not_applied_and_unknown_via_toolhost() {
    let env = TestEnv::new("n5-classify");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "n5-cls", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n5",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // 1. NotApplied: invalid command spawn failure settles lease as `not_applied`.
    let p1 = host
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-n5-1", "kind": "terminal", "title": "bad cmd"},
                "options": std_options()
            }),
        )
        .expect("perm 1");
    let lease_1 = p1["outcome"]["leaseId"].as_str().unwrap().to_string();
    let _ = host
        .handle_request(
            "terminal/create",
            json!({"command": "/nonexistent/evoremote-definitely-missing-bin"}),
        )
        .expect_err("spawn failure");
    let s1 = store.lease(&lease_1).unwrap();
    assert_eq!(s1.state, "settled");
    assert_eq!(
        s1.settlement.as_deref(),
        Some("not_applied"),
        "not-applied error must settle not_applied"
    );

    // 2. Unknown: SimulatedCrash via fault-injection settles lease as `unknown`.
    #[cfg(feature = "fault-injection")]
    {
        let (_appr_2, lease_2) = request_and_approve_human(
            addr,
            &flow,
            &host,
            json!({"toolCallId": "tc-n5-2", "kind": "fs_write", "path": "crash.txt", "title": "crash"}),
            "ans-n5-2",
        );
        host.effects
            .arm_crash_after_apply(evoremote_runner::effects::FaultTarget::FsWrite);
        let crash_err = host
            .handle_request(
                "fs/write_text_file",
                json!({"path": "crash.txt", "content": "boom"}),
            )
            .expect_err("simulated crash");
        assert!(crash_err.message.contains("simulated_crash"), "err={}", crash_err.message);
        let s2 = store.lease(&lease_2.lease_id).unwrap();
        assert_eq!(s2.state, "settled");
        assert_eq!(
            s2.settlement.as_deref(),
            Some("unknown"),
            "SimulatedCrash must settle unknown, not not_applied or applied"
        );
    }
}

#[test]
fn m1_m2_m3_m7_agent_fields_untrusted_audit_gaps_and_invalid_config() {
    let env = TestEnv::new("m-minor-sec");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m-sec", "one", true);

    // m7: Runner::open rejects ControllerEnforced + controller_approval = None.
    let mut bad_cfg = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        env.dir.join("runner-m7"),
    );
    bad_cfg.permission_mode = PermissionMode::ControllerEnforced;
    bad_cfg.controller_approval = None;
    match Runner::open(bad_cfg) {
        Err(RunnerError::InvalidConfig(msg)) => {
            assert!(msg.contains("ControllerEnforced"), "msg={msg}");
        }
        Ok(_) => panic!("expected InvalidConfig, got Ok"),
        Err(other) => panic!("expected InvalidConfig, got {other:?}"),
    }

    // m3: controller_approval_config_missing is audited on ToolHost.
    let (store_no_cfg, host_no_cfg, _ws_no_cfg) = make_toolhost(
        &env,
        addr,
        &flow,
        "m3-nocfg",
        PermissionMode::ControllerEnforced,
        None,
    );
    let err = host_no_cfg
        .handle_request(
            "session/request_permission",
            json!({
                "toolCall": {"toolCallId": "tc-nocfg", "kind": "terminal", "title": "x"},
                "options": std_options()
            }),
        )
        .expect_err("missing config");
    assert_eq!(err.message, "controller_approval_config_missing");
    assert!(store_no_cfg.audits().iter().any(|a| {
        a.operation == "approval_create"
            && a.outcome == "rejected:controller_approval_config_missing"
    }));

    // m2: Agent-supplied approvalId/idempotencyKey/10-year expiresAtUnixMs are ignored/clamped.
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "m2-fields",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let ten_years_ms = env.now() + 10 * 365 * 24 * 3600 * 1000;
    let p = host
        .handle_request(
            "session/request_permission",
            json!({
                "approvalId": "attacker-chosen-id",
                "idempotencyKey": "attacker-chosen-key",
                "expiresAtUnixMs": ten_years_ms,
                "toolCall": {"toolCallId": "tc-m2-f", "kind": "browser", "title": "clamp"},
                "options": std_options()
            }),
        )
        .expect("permission queued");
    let created_id = p["outcome"]["approvalId"].as_str().unwrap().to_string();
    assert_ne!(created_id, "attacker-chosen-id");
    let rec = store.approval(&id(&created_id)).unwrap();
    assert_ne!(rec.idempotency_key, "attacker-chosen-key");
    assert!(
        rec.expires_at_unix_ms <= env.now() + 60_000,
        "expiry must be clamped to cfg.approval_ttl_ms, got {}",
        rec.expires_at_unix_ms
    );

    // m3: missing_execution_lease is audited in consume_approval_answer. (Probed
    // first: it leaves the approval `pending`, whereas the fingerprint probe
    // below now closes it — see the R2 note.)
    let missing_lease_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&created_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: None,
        })
        .expect_err("missing_execution_lease");
    assert_eq!(missing_lease_err.message, "missing_execution_lease");
    assert!(store.audits().iter().any(|a| {
        a.operation == "approval_answer" && a.outcome == "rejected:missing_execution_lease"
    }));

    // m3: fingerprint_changed is audited in consume_approval_answer.
    let fp_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&created_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION + 1),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: None,
        })
        .expect_err("fingerprint_changed");
    assert_eq!(fp_err.message, "fingerprint_changed");
    assert!(store
        .audits()
        .iter()
        .any(|a| a.operation == "approval_answer" && a.outcome == "rejected:fingerprint_changed"));
    // R2: the rejection is unrecoverable (the policy fingerprint never moves
    // back), so the approval is closed and the attempt is not left frozen.
    assert_eq!(store.approval(&id(&created_id)).unwrap().state, "invalid");
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
}

#[test]
fn m4_m5_transport_freeze_and_binding_validation_regressions() {
    let env = TestEnv::new("m4-m5-reg");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m45", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "m45",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // m5: binding checks (stale_epoch, stale_grant_version, lease_option_mismatch).
    let (appr_id, lease) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-m45-1", "kind": "browser", "title": "bind"}),
        "ans-m45-1",
    );
    // Reset approval to pending so we can test each binding rejection individually.
    let mut appr_rec = store.approval(&id(&appr_id)).unwrap();
    appr_rec.state = "pending".to_string();
    store.upsert_approval(appr_rec).unwrap();
    let mut lease_rec = store.lease(&lease.lease_id).unwrap();
    lease_rec.state = "issued".to_string();
    store.upsert_lease(lease_rec).unwrap();

    let ep_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&appr_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH + 1,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: Some(lease.clone()),
        })
        .expect_err("stale_epoch");
    assert_eq!(ep_err.message, "stale_epoch");

    let gv_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&appr_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 99,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: Some(lease.clone()),
        })
        .expect_err("stale_grant_version");
    assert_eq!(gv_err.message, "stale_grant_version");
    // R2: a grant-version mismatch is unrecoverable, so the approval is closed
    // and the attempt unfrozen instead of being left in WaitingApproval.
    assert_eq!(store.approval(&id(&appr_id)).unwrap().state, "invalid");
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    // Re-open the approval so the lease binding probe below still runs against
    // a `pending` record (same precondition the probe had before R2).
    let mut appr_rec = store.approval(&id(&appr_id)).unwrap();
    appr_rec.state = "pending".to_string();
    store.upsert_approval(appr_rec).unwrap();

    let mut wrong_opt_lease = lease.clone();
    wrong_opt_lease.option_id = "allow-always".to_string();
    let opt_err = host
        .consume_approval_answer(&ApprovalAnswerDelivery {
            approval_id: id(&appr_id),
            task_id: id(&flow.task_id),
            attempt_id: id(&flow.target_attempt_id),
            execution_epoch: TARGET_EPOCH,
            grant_version: 1,
            policy_version: Some(POLICY_VERSION),
            policy_digest: Some(test_approval_policy_digest()),
            option_id: "allow-1".to_string(),
            decision_kind: "human_answered".to_string(),
            lease: Some(wrong_opt_lease),
        })
        .expect_err("lease_option_mismatch");
    assert_eq!(opt_err.message, "lease_option_mismatch");

    // m4: transport failure on begin_tracked_lease freezes locally.
    let dead_addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let dead_client = Arc::new(ControllerClient::new(
        dead_addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        300,
    ));
    let dead_host = ToolHost::new(
        env.dir.join("dead-ws"),
        store.attempt().unwrap().context(),
        Arc::clone(&store),
        dead_client,
        Arc::new(EffectGate::new(
            Arc::clone(&store),
            Arc::new(ControllerClient::new(
                dead_addr,
                id(&flow.target_runner_id),
                flow.target_token.clone(),
                300,
            )),
        )),
        Arc::new(TerminalManager::new()),
        PermissionMode::ControllerEnforced,
    )
    .with_controller_approval(default_m2_cfg(&env));
    let _ = dead_host
        .begin_tracked_lease(&lease)
        .expect_err("unreachable begin");
    assert!(store.is_frozen(), "begin transport failure must freeze locally");
}

// ---------------------------------------------------------------------------
// PR#25 r3 review (r3c) regressions.
//
// R1  one terminal lease drives at most one process (Blocking)
// R2  N4 unfreeze covers approval-TTL / fingerprint / grant-version rejections
//     and unanswered approvals that expire in-process
// R3  approval_id / idempotency key never collide across a restart
// R4  an expired lease is closed locally and does not shadow a fresh lease
// R5  terminal/release on an exited process completes the effect record
// R7  settlement / freeze coverage gaps (M12 M13 M14 M16 M17 M18 M24 M27 M45 M62)
// ---------------------------------------------------------------------------

fn host_state_dir(env: &TestEnv, label: &str) -> PathBuf {
    env.dir.join(format!("runner-{label}"))
}

/// Fresh ToolHost over an already persisted runner state. Same store, brand-new
/// in-memory maps: this is what `Runner::resume_existing` reconstructs.
fn reopen_toolhost(
    env: &TestEnv,
    addr: SocketAddr,
    flow: &common::Flow,
    label: &str,
    approval_cfg: Option<ControllerApprovalConfig>,
) -> (Arc<RunnerStore>, ToolHost, PathBuf) {
    let state_dir = host_state_dir(env, label);
    let ws = state_dir.join("workspace");
    let store = RunnerStore::open_with_clock(
        &state_dir,
        id(&flow.target_runner_id),
        env.runner_clock(),
    )
    .expect("reopen runner store");
    let attempt = store.attempt().expect("persisted attempt");
    let client = Arc::new(ControllerClient::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        5_000,
    ));
    let effects = Arc::new(EffectGate::new(Arc::clone(&store), Arc::clone(&client)));
    let mut host = ToolHost::new(
        ws.clone(),
        attempt.context(),
        Arc::clone(&store),
        client,
        effects,
        Arc::new(TerminalManager::new()),
        PermissionMode::ControllerEnforced,
    );
    if let Some(cfg) = approval_cfg {
        host = host.with_controller_approval(cfg);
    }
    (store, host, ws)
}

/// ToolHost over an existing store whose Controller client is unreachable.
fn dead_host(
    store: &Arc<RunnerStore>,
    ws: &Path,
    flow: &common::Flow,
    cfg: ControllerApprovalConfig,
) -> ToolHost {
    let dead_addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let dead_client = || {
        Arc::new(ControllerClient::new(
            dead_addr,
            id(&flow.target_runner_id),
            flow.target_token.clone(),
            300,
        ))
    };
    ToolHost::new(
        ws.to_path_buf(),
        store.attempt().unwrap().context(),
        Arc::clone(store),
        dead_client(),
        Arc::new(EffectGate::new(Arc::clone(store), dead_client())),
        Arc::new(TerminalManager::new()),
        PermissionMode::ControllerEnforced,
    )
    .with_controller_approval(cfg)
}

fn permission_params(kind: &str, tool_call_id: &str) -> Value {
    json!({
        "toolCall": {"toolCallId": tool_call_id, "kind": kind, "title": tool_call_id},
        "options": std_options()
    })
}

fn permission_params_path(kind: &str, tool_call_id: &str, path: &str) -> Value {
    json!({
        "toolCall": {"toolCallId": tool_call_id, "kind": kind, "path": path, "title": format!("{kind}:{path}")},
        "options": std_options()
    })
}

fn spawn_cmd(host: &ToolHost, command: &str, args: &[&str]) -> Result<String, RpcError> {
    host.handle_request("terminal/create", json!({"command": command, "args": args}))
        .map(|value| value["terminalId"].as_str().expect("terminalId").to_string())
}

const GATED_COMMAND: &str = "while [ ! -f ./.evoremote-test-release ]; do sleep 0.02; done";

/// Spawns a process that blocks until `release_gated_process` is called, so a
/// test controls exactly when a bound process ends without killing it.
fn spawn_gated(host: &ToolHost) -> String {
    spawn_cmd(host, "sh", &["-c", GATED_COMMAND]).expect("spawn gated process")
}

fn release_gated_process(ws: &Path) {
    std::fs::write(ws.join(".evoremote-test-release"), b"go").expect("release gated process");
}

fn wait_gated(host: &ToolHost, terminal_id: &str) {
    host.handle_request(
        "terminal/wait_for_exit",
        json!({"terminalId": terminal_id, "timeoutMs": 15_000}),
    )
    .expect("gated process exits after release");
}

/// Polls the terminal manager directly (NOT through the ToolHost), so the exit
/// happens without being observed by the lease bookkeeping.
fn wait_until_exited(host: &ToolHost, terminal_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let exited = host
            .terminals
            .output(terminal_id)
            .map(|output| output.exit.is_some())
            .unwrap_or(false);
        if exited {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "terminal {terminal_id} did not exit in time"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn first_barrier(addr: SocketAddr, flow: &common::Flow) -> Value {
    let response = common::http_request(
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
    response.assert_ok();
    response.json["barriers"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .next()
        .unwrap_or(Value::Null)
}

fn revoke_grant(addr: SocketAddr, flow: &common::Flow, key: &str) -> Resp {
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/migrations/{}/grant/revoke", flow.migration_id),
        control(json!({"reason": key}), Some(key)),
    )
}

fn lease_timeout_sweep(addr: SocketAddr, flow: &common::Flow, key: &str) -> Resp {
    post_control(
        addr,
        DEVICE_TOKEN,
        &format!("/v1/tasks/{}/lease-timeout-sweep", flow.task_id),
        control(json!({}), Some(key)),
    )
}

/// Human answers `approval_id` with `allow-1` on the Controller; returns the
/// issued lease (not yet consumed by the Runner).
fn human_answer(
    addr: SocketAddr,
    flow: &common::Flow,
    approval_id: &str,
    idempotency_key: &str,
) -> LeaseView {
    let answer = post_control(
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
            Some(idempotency_key),
        ),
    );
    answer.assert_ok();
    serde_json::from_value(answer.json["lease"].clone()).expect("lease from answer")
}

fn answer_delivery(
    flow: &common::Flow,
    approval_id: &str,
    lease: Option<LeaseView>,
    grant_version: u64,
    policy_version: u64,
) -> ApprovalAnswerDelivery {
    ApprovalAnswerDelivery {
        approval_id: id(approval_id),
        task_id: id(&flow.task_id),
        attempt_id: id(&flow.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        grant_version,
        policy_version: Some(policy_version),
        policy_digest: Some(test_approval_policy_digest()),
        option_id: "allow-1".to_string(),
        decision_kind: "human_answered".to_string(),
        lease,
    }
}

fn audit_count(store: &RunnerStore, operation: &str, outcome_prefix: &str) -> usize {
    store
        .audits()
        .iter()
        .filter(|audit| {
            audit.operation == operation && audit.outcome.starts_with(outcome_prefix)
        })
        .count()
}

fn kill_all(host: &ToolHost) {
    for handle in host.terminals.active_terminals() {
        let _ = host.terminals.kill(&handle.terminal_id);
    }
}

// R1: one lease drives at most one process; allow_once stays allow-once.
#[test]
fn r1_terminal_lease_is_bound_to_one_process_and_rejects_further_spawns() {
    let env = TestEnv::new("r3-bound");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3b", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3b",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // One terminal approval -> one lease -> one process.
    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3b"),
        )
        .expect("terminal permission");
    assert_eq!(permission["outcome"]["outcome"], "selected", "p={permission}");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let first = spawn_gated(&host);
    let bound = store.lease(&lease).expect("lease persisted");
    assert_eq!(bound.state, "active");
    assert_eq!(store.effects().len(), 1);

    // allow_once: every further terminal/create under the same live lease is
    // rejected before any effect record or process exists.
    for round in 0..3 {
        let err = spawn_cmd(
            &host,
            "sh",
            &["-c", &format!("echo spawn{round} >> spawns.txt")],
        )
        .expect_err("a second spawn under the same lease must be rejected");
        assert!(
            err.message.contains("lease_bound"),
            "round {round}: err={}",
            err.message
        );
    }
    assert!(!ws.join("spawns.txt").exists(), "no second process ran");
    assert_eq!(store.effects().len(), 1, "no effect record for rejected spawns");
    assert_eq!(host.terminals.active_terminals().len(), 1);
    assert_eq!(
        store.lease(&lease).unwrap().state,
        "active",
        "a rejected spawn neither consumes nor settles the lease"
    );
    assert!(!store.is_frozen());
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    assert_eq!(audit_count(&store, "lease_gate", "rejected:lease_bound"), 3);
    // N1 semantics are unchanged for other classes.
    let cross = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "x.txt", "content": "x"}),
        )
        .expect_err("fs_write under a terminal lease");
    assert!(cross.message.contains("lease_scope_mismatch"));

    // Once the bound process has exited on its own the lease is terminal:
    // another command needs a NEW approval, it can never reuse the old one.
    release_gated_process(&ws);
    wait_gated(&host, &first);
    let after_exit = store.lease(&lease).unwrap();
    assert_eq!(after_exit.state, "settled");
    assert_eq!(after_exit.settlement.as_deref(), Some("applied"));
    assert_eq!(store.effects()[0].state, EffectState::Completed);
    let orphan = spawn_cmd(&host, "echo", &["orphan"]).expect_err("no lease left");
    assert!(orphan.message.contains("lease_required"), "{}", orphan.message);

    // New approval -> new lease -> again exactly one process.
    let permission2 = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3b-2"),
        )
        .expect("second terminal permission");
    assert_eq!(permission2["outcome"]["outcome"], "selected", "p={permission2}");
    let lease2 = permission2["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    assert_ne!(lease2, lease);
    let second = spawn_cmd(&host, "sleep", &["30"]).expect("spawn under new lease");
    assert_eq!(store.lease(&lease2).unwrap().state, "active");
    let third = spawn_cmd(&host, "echo", &["again"]).expect_err("bound again");
    assert!(third.message.contains("lease_bound"), "{}", third.message);
    host.handle_request("terminal/kill", json!({"terminalId": second}))
        .expect("kill second");
    assert_eq!(
        store.lease(&lease2).unwrap().settlement.as_deref(),
        Some("unknown")
    );
}

// R1: a revoked-but-still-active lease bound to a live process authorizes no
// new process, and the G3 barrier only drains once that process has ended.
#[test]
fn r1_revoked_lease_cannot_spawn_and_barrier_drains_only_after_the_bound_process_ends() {
    let env = TestEnv::new("r3-revoke-bound");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3rev", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3rev",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3rev"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let bound = spawn_cmd(&host, "sleep", &["30"]).expect("spawn");
    revoke_grant(addr, &flow, "rev-r3rev").assert_ok();
    let draining = first_barrier(addr, &flow);
    assert_eq!(draining["state"], "draining", "{draining}");
    let pending = draining["pending_lease_ids"]
        .as_array()
        .expect("pending_lease_ids")
        .clone();
    assert!(pending.iter().any(|id| id.as_str() == Some(&lease)));

    // The lease is still `active` locally (bound to the live process): it must
    // not authorize a new process after the revoke.
    let after_revoke = spawn_cmd(
        &host,
        "sh",
        &["-c", "echo after-revoke > after_revoke.txt"],
    )
    .expect_err("no new process under a revoked, bound lease");
    assert!(after_revoke.message.contains("lease_bound"), "{}", after_revoke.message);
    assert!(!ws.join("after_revoke.txt").exists());
    assert_eq!(host.terminals.active_terminals().len(), 1);
    let still_draining = first_barrier(addr, &flow);
    assert_eq!(still_draining["state"], "draining", "{still_draining}");
    assert_eq!(still_draining["pending_lease_ids"], json!(pending));

    // The bound process ends -> the lease settles -> the barrier drains.
    host.handle_request("terminal/kill", json!({"terminalId": bound}))
        .expect("kill bound process");
    let settled = store.lease(&lease).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(settled.settlement.as_deref(), Some("unknown"));
    let drained = first_barrier(addr, &flow);
    assert_eq!(drained["state"], "drained", "{drained}");
    assert!(drained["pending_lease_ids"]
        .as_array()
        .expect("pending_lease_ids")
        .is_empty());
    assert!(!store.is_frozen());

    // After the revoke no new lease can appear for this attempt either.
    let after = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3rev-2"),
        )
        .expect("permission after revoke is answered, not an RPC error");
    assert_ne!(after["outcome"]["outcome"], "selected", "{after}");
    assert!(store.leases().iter().all(|lease| lease.state != "active"));
    assert!(!ws.join("after_revoke.txt").exists());
    kill_all(&host);
}

// R1: "one approval, two commands, then terminate_all" is a benign flow and
// must not end in frozen/Blocked.
#[test]
fn r1_one_approval_two_commands_then_terminate_all_does_not_freeze() {
    let env = TestEnv::new("r3-two-commands");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3two", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3two",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3two"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    spawn_cmd(&host, "sleep", &["30"]).expect("first command");
    let second = spawn_cmd(&host, "sh", &["-c", "echo two >> two.txt"])
        .expect_err("second command is not covered by the first approval");
    assert!(second.message.contains("lease_bound"), "{}", second.message);
    assert!(!ws.join("two.txt").exists());

    // Stop boundary with the single bound process alive.
    host.mark_stop_boundary();
    let evidences = host.terminate_all_terminals("cancel");
    assert_eq!(evidences.len(), 1);
    assert!(!store.is_frozen(), "benign stop must not freeze the runner");
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    let settled = store.lease(&lease).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(settled.settlement.as_deref(), Some("unknown"));
    assert_eq!(
        audit_count(&store, "lease_settle", "applied:settled"),
        1,
        "exactly one settlement of the lease"
    );
    assert_eq!(
        audit_count(&store, "lease_settle", "rejected"),
        0,
        "no second settlement -> no idempotency_conflict"
    );
    assert_eq!(audit_count(&store, "freeze", "applied"), 0);
    let effect = &store.effects()[0];
    assert_eq!(effect.state, EffectState::UnknownRequiresReview);
    assert!(effect.stop_evidence.is_some());
}

// R1: a lease that is already settled is never settled again with a different
// result; the rejection is local (no Controller round trip, no freeze).
#[test]
fn r1_settled_lease_is_never_settled_a_second_time_with_another_result() {
    let env = TestEnv::new("r3-resettle");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3res", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3res",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3res"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    host.settle_active_lease(&lease, LeaseSettlement::Applied)
        .expect("settle applied");
    assert_eq!(audit_count(&store, "lease_settle", "applied:settled"), 1);

    let err = host
        .settle_active_lease(&lease, LeaseSettlement::Unknown)
        .expect_err("a different result for a settled lease is rejected");
    assert_eq!(err.message, "lease_already_settled");
    assert!(!store.is_frozen(), "a local no-op must not freeze the runner");
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    let settled = store.lease(&lease).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(settled.settlement.as_deref(), Some("applied"));
    assert_eq!(
        audit_count(&store, "lease_settle", "applied:settled"),
        1,
        "the rejected request did not reach a settlement"
    );
    // The rejection is local: the Controller was never asked, so it had no
    // chance to answer `idempotency_conflict`.
    assert!(
        !store
            .audits()
            .iter()
            .any(|audit| { audit.operation == "lease_settle" && audit.detail.contains("idempotency_conflict") }),
        "no Controller round trip for a settled lease"
    );
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "lease_settle" && audit.outcome == "rejected:lease_already_settled"
    }));

    // The same result is still an idempotent replay through the Controller.
    let replay = host
        .settle_active_lease(&lease, LeaseSettlement::Applied)
        .expect("idempotent replay");
    assert_eq!(replay.settlement, "applied");
    assert_eq!(store.lease(&lease).unwrap().settlement.as_deref(), Some("applied"));
}

// R1 defence in depth: a terminal that is (for whatever reason) still bound to
// a lease which is already settled only gets its effect bookkeeping; the lease
// is not settled a second time and the runner is not frozen.
#[cfg(feature = "fault-injection")]
#[test]
fn r1_terminal_bound_to_a_settled_lease_gets_effect_bookkeeping_only() {
    let env = TestEnv::new("r3-sibling");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3sib", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3sib",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-r3sib"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    host.settle_active_lease(&lease, LeaseSettlement::Applied)
        .expect("settle applied");
    let spawn_sleeper = |host: &ToolHost| {
        host.terminals
            .spawn(TerminalSpec {
                command: "sleep".to_string(),
                args: vec!["30".to_string()],
                cwd: None,
                env: Vec::new(),
                output_byte_limit: None,
            })
            .expect("spawn sleeper")
            .terminal_id
    };

    // terminal/kill
    let killed = spawn_sleeper(&host);
    host.inject_terminal_lease_binding(&killed, &lease);
    host.handle_request("terminal/kill", json!({"terminalId": killed}))
        .expect("kill sibling");
    assert!(!store.is_frozen());
    assert_eq!(store.lease(&lease).unwrap().settlement.as_deref(), Some("applied"));
    assert_eq!(audit_count(&store, "lease_settle", "skipped:lease_already_settled"), 1);

    // terminal/release while the process is alive (would settle `unknown`)
    let released = spawn_sleeper(&host);
    host.inject_terminal_lease_binding(&released, &lease);
    host.handle_request("terminal/release", json!({"terminalId": released}))
        .expect("release sibling");
    assert!(!store.is_frozen());
    assert_eq!(store.lease(&lease).unwrap().settlement.as_deref(), Some("applied"));
    assert_eq!(audit_count(&store, "lease_settle", "skipped:lease_already_settled"), 2);

    // stop boundary (terminate_all_terminals)
    let stopped = spawn_sleeper(&host);
    host.inject_terminal_lease_binding(&stopped, &lease);
    host.mark_stop_boundary();
    assert_eq!(host.terminate_all_terminals("cancel").len(), 1);
    assert!(!store.is_frozen());
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    assert_eq!(store.lease(&lease).unwrap().settlement.as_deref(), Some("applied"));
    assert_eq!(audit_count(&store, "lease_settle", "skipped:lease_already_settled"), 3);
    assert_eq!(audit_count(&store, "lease_settle", "applied:settled"), 1);
    assert_eq!(audit_count(&store, "lease_settle", "rejected"), 0);
}

// R2: every unrecoverable answer rejection closes the approval and unfreezes.
#[test]
fn r2_unrecoverable_answer_rejections_close_the_approval_and_unfreeze_the_attempt() {
    let env = TestEnv::new("r2-n4-coverage");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r2n4", "one", true);
    let mut cfg = default_m2_cfg(&env);
    cfg.approval_ttl_ms = 300_000;
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r2n4",
        PermissionMode::ControllerEnforced,
        Some(cfg),
    );

    // (a) answered in time, but consumed after the approval TTL: `expired`.
    let pending_a = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2a"),
        )
        .expect("pending a");
    let a = pending_a["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    let lease_a = human_answer(addr, &flow, &a, "ans-r2a");
    env.advance(301_000);
    let err = host
        .consume_approval_answer(&answer_delivery(&flow, &a, Some(lease_a), 1, POLICY_VERSION))
        .expect_err("expired");
    assert_eq!(err.message, "expired");
    assert_eq!(store.approval(&id(&a)).unwrap().state, "expired");
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::Running,
        "approval TTL expiry must unfreeze the attempt"
    );
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "approval_answer"
            && audit.outcome == "closed:expired"
            && audit.detail.contains(&a)
    }));

    // (b) policy fingerprint moved on: `fingerprint_changed`.
    let pending_b = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2b"),
        )
        .expect("pending b");
    let b = pending_b["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    let lease_b = human_answer(addr, &flow, &b, "ans-r2b");
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::WaitingApproval
    );
    let err = host
        .consume_approval_answer(&answer_delivery(
            &flow,
            &b,
            Some(lease_b),
            1,
            POLICY_VERSION + 1,
        ))
        .expect_err("fingerprint_changed");
    assert_eq!(err.message, "fingerprint_changed");
    assert_eq!(store.approval(&id(&b)).unwrap().state, "invalid");
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::Running,
        "fingerprint mismatch must not leave the attempt frozen"
    );
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "approval_answer"
            && audit.outcome == "rejected:fingerprint_changed"
    }));
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "approval_answer"
            && audit.outcome == "closed:invalid"
            && audit.detail.contains(&b)
    }));

    // (c) grant generation moved on: `stale_grant_version`.
    let pending_c = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2c"),
        )
        .expect("pending c");
    let c = pending_c["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    let lease_c = human_answer(addr, &flow, &c, "ans-r2c");
    let err = host
        .consume_approval_answer(&answer_delivery(&flow, &c, Some(lease_c), 2, POLICY_VERSION))
        .expect_err("stale_grant_version");
    assert_eq!(err.message, "stale_grant_version");
    assert_eq!(store.approval(&id(&c)).unwrap().state, "invalid");
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::Running,
        "grant version mismatch must not leave the attempt frozen"
    );
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "approval_answer"
            && audit.outcome == "closed:invalid"
            && audit.detail.contains(&c)
    }));

    // (d) The agent can simply ask again: a fresh pending approval, not
    // `waiting_approval_transition_denied`.
    let fresh = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2d"),
        )
        .expect("fresh request");
    assert_eq!(fresh["outcome"]["pending"], true, "{fresh}");
    assert!(!store.is_frozen());
}

// R2: an approval that expires unanswered no longer pins the attempt.
#[test]
fn r2_unanswered_approval_that_expired_unfreezes_the_attempt_in_process() {
    let env = TestEnv::new("r2-expired-pending");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r2exp", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r2exp",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let pending = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2exp"),
        )
        .expect("pending");
    let approval = pending["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();

    // Before the TTL the freeze holds.
    let frozen = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "z.txt", "content": "x"}),
        )
        .expect_err("frozen while the approval is pending");
    assert!(frozen.message.contains("approval_waiting_frozen"), "{}", frozen.message);
    let denied = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2exp-early"),
        )
        .expect("handled");
    assert_eq!(denied["outcome"]["reason"], "waiting_approval_transition_denied");
    assert_eq!(store.approval(&id(&approval)).unwrap().state, "pending");

    // After the TTL nothing is pending any more: the next side-effect request
    // closes the expired approval, returns the attempt to Running and is then
    // rejected for the real reason (no lease).
    env.advance(60_001);
    let err = host
        .handle_request(
            "fs/write_text_file",
            json!({"path": "z.txt", "content": "x"}),
        )
        .expect_err("still no lease");
    assert!(err.message.contains("lease_required"), "err={}", err.message);
    assert!(!ws.join("z.txt").exists());
    assert_eq!(store.approval(&id(&approval)).unwrap().state, "expired");
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "approval_reconcile"
            && audit.outcome == "closed:expired"
            && audit.detail.contains(&approval)
    }));

    // And a fresh permission request is accepted as a new pending approval.
    let fresh = host
        .handle_request(
            "session/request_permission",
            permission_params("browser", "tc-r2exp-late"),
        )
        .expect("fresh request after expiry");
    assert_eq!(fresh["outcome"]["pending"], true, "{fresh}");
    assert_ne!(fresh["outcome"]["approvalId"], approval);
}

// R3: approval ids / idempotency keys are unique across restarts, so an
// earlier local approval record can never be overwritten by a later request
// that happens to reuse the same agent toolCallId.
#[test]
fn r3_approval_ids_never_collide_across_a_restart() {
    let env = TestEnv::new("r3-approval-id");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3id", "one", true);
    let cfg = default_m2_cfg(&env);

    // Before the restart: one auto-approved terminal request with toolCallId `k`.
    let id_before = {
        let (store, host, _ws) = make_toolhost(
            &env,
            addr,
            &flow,
            "r3id",
            PermissionMode::ControllerEnforced,
            Some(cfg.clone()),
        );
        let permission = host
            .handle_request("session/request_permission", permission_params("terminal", "k"))
            .expect("permission before restart");
        assert_eq!(permission["outcome"]["outcome"], "selected", "{permission}");
        let approval_id = permission["outcome"]["approvalId"]
            .as_str()
            .expect("approvalId")
            .to_string();
        assert!(approval_id.ends_with("-k-1"), "first sequence number: {approval_id}");
        assert_eq!(store.snapshot().next_approval_sequence, 1);
        approval_id
    };

    // Restart: fresh ToolHost (empty in-memory state), same persisted store.
    let (store, host, _ws) = reopen_toolhost(&env, addr, &flow, "r3id", Some(cfg.clone()));
    assert_eq!(
        store.snapshot().next_approval_sequence,
        1,
        "the sequence counter is persisted"
    );
    // Same toolCallId, DIFFERENT request: a new id must be issued...
    let after = host
        .handle_request(
            "session/request_permission",
            permission_params_path("fs_write", "k", "anywhere"),
        )
        .expect("permission after restart");
    let id_after = after["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    assert_ne!(
        id_after, id_before,
        "a restart must not regenerate an id an earlier incarnation used"
    );
    assert!(id_after.ends_with("-k-2"), "monotonic sequence continues: {id_after}");
    assert_eq!(after["outcome"]["pending"], true, "{after}");
    // ...so the earlier record is untouched and nothing conflicts.
    let before = store.approval(&id(&id_before)).unwrap();
    assert_eq!(before.state, "approved");
    assert_eq!(before.scope.tool_class.as_str(), "terminal");
    assert_eq!(before.description, "k");
    assert_eq!(store.snapshot().next_approval_sequence, 2);
    assert!(
        !store
            .audits()
            .iter()
            .any(|audit| audit.outcome.contains("idempotency_conflict"))
    );

    // State written before the counter existed (legacy): the id is still
    // checked against the existing records before it is used.
    let existing: Vec<String> = store
        .approvals()
        .iter()
        .map(|record| record.approval_id.as_str().to_string())
        .collect();
    let mut stale = store.approval(&id(&id_after)).unwrap();
    stale.state = "invalid".to_string();
    store.upsert_approval(stale).unwrap();
    store
        .transition_attempt(&id(&flow.target_attempt_id), RuntimeState::Running)
        .unwrap();
    drop(host);
    drop(store);
    let state_json = host_state_dir(&env, "r3id").join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&state_json).unwrap()).unwrap();
    assert!(state.as_object_mut().unwrap().remove("next_approval_sequence").is_some());
    std::fs::write(&state_json, serde_json::to_vec(&state).unwrap()).unwrap();
    let (store, host, _ws) = reopen_toolhost(&env, addr, &flow, "r3id", Some(cfg.clone()));
    assert_eq!(store.snapshot().next_approval_sequence, 0, "legacy state without a counter");
    let legacy = host
        .handle_request(
            "session/request_permission",
            permission_params_path("fs_write", "k", "legacy"),
        )
        .expect("permission on legacy state");
    let id_legacy = legacy["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    assert!(id_legacy.ends_with("-k-3"), "taken numbers are skipped: {id_legacy}");
    assert!(!existing.contains(&id_legacy));
    for approval_id in &existing {
        assert!(
            store.approval(&id(approval_id)).is_some(),
            "existing record {approval_id} must be preserved"
        );
    }
}

// R4: an expired lease is closed locally and no longer shadows a fresh one.
#[test]
fn r4_expired_lease_is_closed_locally_and_does_not_shadow_a_fresh_lease() {
    let env = TestEnv::new("r4-shadow");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r4sh", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r4sh",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // Lease #1 passes its TTL; the Controller sweep retires it there so the
    // attempt may hold a new lease. Locally it is still `active`.
    let (_a1, lease_1) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-r4-1", "kind": "fs_write", "title": "first"}),
        "ans-r4-1",
    );
    env.advance(61_000);
    lease_timeout_sweep(addr, &flow, "sweep-r4").assert_ok();
    assert_eq!(store.lease(&lease_1.lease_id).unwrap().state, "active");

    // A fresh human approval for the same effect class.
    let (_a2, lease_2) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-r4-2", "kind": "fs_write", "title": "second"}),
        "ans-r4-2",
    );
    assert_ne!(lease_1.lease_id, lease_2.lease_id);
    assert_eq!(
        store
            .active_leases_for_attempt(&id(&flow.target_attempt_id))
            .len(),
        2,
        "expired #1 and fresh #2 are both locally active"
    );

    // The write must run under the FRESH lease instead of being rejected
    // because the expired lease happens to sit in front of it.
    host.handle_request(
        "fs/write_text_file",
        json!({"path": "fresh.txt", "content": "via fresh lease"}),
    )
    .expect("a fresh lease must not be shadowed by an expired one");
    assert_eq!(
        std::fs::read_to_string(ws.join("fresh.txt")).unwrap(),
        "via fresh lease"
    );
    let closed = store.lease(&lease_1.lease_id).unwrap();
    assert_eq!(closed.state, "expired", "expired lease closed locally");
    let applied = store.lease(&lease_2.lease_id).unwrap();
    assert_eq!(applied.state, "settled");
    assert_eq!(applied.settlement.as_deref(), Some("applied"));
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "lease_gate"
            && audit.outcome == "closed:expired"
            && audit.detail.contains(&lease_1.lease_id)
    }));
    assert!(!store.is_frozen());
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
}

// R5: terminal/release on a process that already exited is an observed natural
// exit: the effect is completed (not left `applying`), so a restart does not
// turn it into an unknown-effect review.
#[test]
fn r5_release_after_a_natural_exit_completes_the_effect_and_survives_restart() {
    let env = TestEnv::new("r5-release-exit");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r5rel", "one", true);
    let cfg = default_m2_cfg(&env);
    let lease_id = {
        let (store, host, _ws) = make_toolhost(
            &env,
            addr,
            &flow,
            "r5rel",
            PermissionMode::ControllerEnforced,
            Some(cfg.clone()),
        );
        let permission = host
            .handle_request(
                "session/request_permission",
                permission_params("terminal", "tc-r5"),
            )
            .expect("terminal permission");
        let lease = permission["outcome"]["leaseId"]
            .as_str()
            .expect("leaseId")
            .to_string();
        let terminal = spawn_cmd(&host, "sh", &["-c", "echo done"]).expect("spawn");
        // The process exits on its own; the ToolHost has not observed it yet.
        wait_until_exited(&host, &terminal);
        host.handle_request("terminal/release", json!({"terminalId": terminal}))
            .expect("release after natural exit");

        let effect = &store.effects()[0];
        assert_eq!(effect.state, EffectState::Completed, "a released, already-exited process is a completed effect");
        assert_eq!(effect.outcome["killed"], false);
        assert_eq!(effect.outcome["exit"]["exit_code"], 0);
        let settled = store.lease(&lease).unwrap();
        assert_eq!(settled.state, "settled");
        assert_eq!(settled.settlement.as_deref(), Some("applied"));
        assert_eq!(store.effects_with_state(EffectState::Applying).len(), 0);
        lease
    };

    // Restart: nothing is in flight, so no review and no Blocked attempt.
    let mut runner_cfg = RunnerConfig::new(
        addr,
        id(&flow.target_runner_id),
        flow.target_token.clone(),
        host_state_dir(&env, "r5rel"),
    );
    runner_cfg.permission_mode = PermissionMode::ControllerEnforced;
    runner_cfg.controller_approval = Some(cfg.clone());
    runner_cfg.clock = env.runner_clock();
    let runner = Runner::open(runner_cfg).expect("open runner after release");
    let recovery = runner.recover_in_flight().expect("recover in flight");
    assert!(recovery.report.newly_flagged.is_empty());
    assert!(recovery.report.reviews.is_empty());
    assert!(recovery.report.attempts_blocked.is_empty());
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Running);
    assert_eq!(runner.store().lease(&lease_id).unwrap().settlement.as_deref(), Some("applied"));
}

// N2 observation surfaces: exit seen through terminal/output settles `applied`
// exactly once; release of a live process kills it and settles `unknown`.
#[test]
fn n2_output_and_release_observation_surfaces_settle_the_bound_lease_consistently() {
    let env = TestEnv::new("r3-observe");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "r3obs", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "r3obs",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );

    // (1) exit observed through terminal/output: applied + completed, once.
    let permission_1 = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-obs-1"),
        )
        .expect("terminal permission 1");
    let lease_1 = permission_1["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let short = spawn_cmd(&host, "sh", &["-c", "echo only-output"]).expect("spawn short");
    wait_until_exited(&host, &short);
    let output = host
        .handle_request("terminal/output", json!({"terminalId": short}))
        .expect("output observes exit");
    assert_eq!(output["exitStatus"]["exitCode"], 0, "{output}");
    let applied = store.lease(&lease_1).unwrap();
    assert_eq!(applied.state, "settled");
    assert_eq!(
        applied.settlement.as_deref(),
        Some("applied"),
        "an exit observed via terminal/output must settle the lease"
    );
    assert_eq!(store.effects()[0].state, EffectState::Completed);
    let again = host
        .handle_request("terminal/output", json!({"terminalId": short}))
        .expect("second output");
    assert_eq!(again["exitStatus"]["exitCode"], 0);
    assert_eq!(
        audit_count(&store, "lease_settle", "applied:settled"),
        1,
        "the lease is settled exactly once"
    );
    assert!(!store.is_frozen());

    // (2) release while alive: the process is killed -> unknown (last, since
    // an unknown effect stops further dispatch in the attempt).
    let permission_2 = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-obs-2"),
        )
        .expect("terminal permission 2");
    let lease_2 = permission_2["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let live = spawn_cmd(&host, "sleep", &["30"]).expect("spawn live");
    host.handle_request("terminal/release", json!({"terminalId": live}))
        .expect("release live process");
    let killed = store.lease(&lease_2).unwrap();
    assert_eq!(killed.state, "settled");
    assert_eq!(
        killed.settlement.as_deref(),
        Some("unknown"),
        "a process killed by release is unknown, never applied"
    );
    assert_eq!(store.effects()[1].state, EffectState::UnknownRequiresReview);
    assert!(host.terminals.active_terminals().is_empty());
    assert!(!store.is_frozen());
}

/// Loopback proxy that forwards the first `budget` connections after `arm`
/// and then accepts-and-drops every further connection (the client sees a
/// transport error) until armed again.
struct BlackholeAfterProxy {
    addr: SocketAddr,
    budget: Arc<AtomicIsize>,
    stop: Arc<AtomicBool>,
    _handle: thread::JoinHandle<()>,
}

impl BlackholeAfterProxy {
    fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let budget = Arc::new(AtomicIsize::new(isize::MAX));
        let stop = Arc::new(AtomicBool::new(false));
        let budget_clone = Arc::clone(&budget);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        if budget_clone.fetch_sub(1, Ordering::SeqCst) <= 0 {
                            // Black hole: close without answering.
                            drop(client);
                            continue;
                        }
                        thread::spawn(move || {
                            let Ok(mut upstream) = TcpStream::connect(target) else {
                                return;
                            };
                            let _ = client.set_nonblocking(false);
                            let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                            let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
                            let Ok(mut c_read) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut u_write) = upstream.try_clone() else {
                                return;
                            };
                            let pump = thread::spawn(move || {
                                let _ = std::io::copy(&mut c_read, &mut u_write);
                                let _ = u_write.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut upstream, &mut client);
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = pump.join();
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            budget,
            stop,
            _handle: handle,
        }
    }

    fn arm(&self, forwarded_requests: isize) {
        self.budget.store(forwarded_requests, Ordering::SeqCst);
    }
}

impl Drop for BlackholeAfterProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

// Minor-1 (M12): when lease.begin fails inside the auto-approve branch the
// approval is closed and the attempt never stays in WaitingApproval.
#[test]
fn m12_auto_approve_begin_failure_closes_approval_and_never_deadlocks() {
    let env = TestEnv::new("m12-autoapprove-begin");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m12", "one", true);
    let proxy = BlackholeAfterProxy::start(addr);
    let (store, host, _ws) = make_toolhost_through(
        &env,
        addr,
        &flow,
        "m12",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
        proxy.addr,
    );

    // create_approval is forwarded (the Controller answers approved + lease);
    // the following lease.begin is black-holed -> transport failure exactly
    // between the two calls of the auto-approve branch.
    proxy.arm(1);
    let result = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-m12"),
        )
        .expect("begin failure is handled inside the permission request");
    assert_eq!(result["outcome"]["outcome"], "cancelled", "{result}");
    assert_eq!(result["outcome"]["reason"], "controller_unreachable", "{result}");
    let approval_id = result["outcome"]["approvalId"]
        .as_str()
        .expect("approvalId")
        .to_string();
    let lease_id = result["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    // The create really reached the Controller: the issued lease was persisted
    // locally before lease.begin was attempted.
    let lease = store.lease(&lease_id).expect("issued lease persisted before begin");
    assert_eq!(lease.approval_id, id(&approval_id));
    assert!(store.is_frozen(), "begin transport failure freezes locally");
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "lease_begin" && audit.outcome == "rejected:controller_unreachable"
    }));

    // Minor-1: the approval is closed and the attempt is moved out of
    // WaitingApproval (to Blocked, because the runner is frozen).
    let approval = store.approval(&id(&approval_id)).unwrap();
    assert_eq!(approval.state, "invalid");
    assert_eq!(approval.decision_kind.as_deref(), Some("rejected"));
    assert_eq!(
        store.attempt().unwrap().state,
        RuntimeState::Blocked,
        "the attempt must not be left in WaitingApproval after a failed begin"
    );
}

// Minor-4 (M13 / M14): a settlement that cannot be delivered to the
// Controller, in-flight or during restart reconciliation, freezes locally.
#[test]
fn m13_m14_settle_transport_failures_freeze_locally() {
    let env = TestEnv::new("m13-m14-settle-transport");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();

    // M13: the effect never started (dispatch rejected) and the resulting
    // not_applied settlement hits an unreachable Controller.
    let flow = create_flow(addr, "m13", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "m13",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-m13"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();
    let unreachable = dead_host(&store, &ws, &flow, default_m2_cfg(&env));
    let err = unreachable
        .handle_request(
            "terminal/create",
            json!({"command": "/nonexistent/evoremote-definitely-missing-bin"}),
        )
        .expect_err("effect with unreachable controller");
    assert!(
        err.message.contains("controller_unreachable"),
        "err={}",
        err.message
    );
    assert!(store.is_frozen(), "settle transport failure must freeze locally (M13)");
    assert!(store.audits().iter().any(|audit| {
        audit.operation == "freeze"
            && audit.detail.contains("controller_lease_settle_failed")
    }));
    let unsettled = store.lease(&lease).unwrap();
    assert_eq!(unsettled.state, "active", "the settlement was never confirmed");
    assert_eq!(unsettled.settlement, None);
    assert!(store.effects().iter().all(|effect| effect.state == EffectState::Rejected));
    assert_eq!(store.attempt().unwrap().state, RuntimeState::Running);
    drop(host);
    drop(store);

    // M14: restart reconciliation finds an active lease and cannot settle it
    // as unknown: the runner freezes and the attempt is Blocked.
    let flow_2 = create_flow(addr, "m14", "one", true);
    let lease_2 = {
        let (store, host, _ws) = make_toolhost(
            &env,
            addr,
            &flow_2,
            "m14",
            PermissionMode::ControllerEnforced,
            Some(default_m2_cfg(&env)),
        );
        let permission = host
            .handle_request(
                "session/request_permission",
                permission_params("terminal", "tc-m14"),
            )
            .expect("terminal permission");
        let lease = permission["outcome"]["leaseId"]
            .as_str()
            .expect("leaseId")
            .to_string();
        assert_eq!(store.lease(&lease).unwrap().state, "active");
        drop(host);
        lease
    };
    let dead_addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut runner_cfg = RunnerConfig::new(
        dead_addr,
        id(&flow_2.target_runner_id),
        flow_2.target_token.clone(),
        host_state_dir(&env, "m14"),
    );
    runner_cfg.permission_mode = PermissionMode::ControllerEnforced;
    runner_cfg.controller_approval = Some(default_m2_cfg(&env));
    runner_cfg.http_timeout_ms = 300;
    runner_cfg.clock = env.runner_clock();
    let runner = Runner::open(runner_cfg).expect("open runner against an unreachable controller");
    let report = runner
        .reconcile_approvals_on_restart()
        .expect("reconcile reports the failure instead of erroring");
    assert_eq!(report.active_leases_needing_settle, vec![lease_2.clone()]);
    assert!(
        runner.store().is_frozen(),
        "restart settle transport failure must freeze locally (M14)"
    );
    assert_eq!(runner.store().attempt().unwrap().state, RuntimeState::Blocked);
    let unsettled = runner.store().lease(&lease_2).unwrap();
    assert_eq!(unsettled.state, "active", "unknown was never confirmed");
    assert_eq!(unsettled.settlement, None);
    assert!(runner.store().audits().iter().any(|audit| {
        audit.operation == "lease_reconcile"
            && audit.outcome == "rejected:controller_unreachable"
    }));
}

// N5 (M16): an effect whose apply outcome is uncertain settles `unknown`,
// never `applied` / `not_applied`.
#[cfg(feature = "fault-injection")]
#[test]
fn m16_apply_outcome_unknown_settles_the_lease_as_unknown() {
    let env = TestEnv::new("m16-outcome-unknown");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();
    let flow = create_flow(addr, "m16", "one", true);
    let (store, host, _ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "m16",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let permission = host
        .handle_request(
            "session/request_permission",
            permission_params("terminal", "tc-m16"),
        )
        .expect("terminal permission");
    let lease = permission["outcome"]["leaseId"]
        .as_str()
        .expect("leaseId")
        .to_string();

    // The process is spawned, then the process binding fails to persist: the
    // real `apply_outcome_unknown` path.
    host.effects.arm_fail_terminal_process_bind();
    let err = host
        .handle_request("terminal/create", json!({"command": "sleep", "args": ["30"]}))
        .expect_err("injected binding failure");
    assert!(
        err.message.contains("apply_outcome_unknown"),
        "err={}",
        err.message
    );
    let settled = store.lease(&lease).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(
        settled.settlement.as_deref(),
        Some("unknown"),
        "an uncertain apply must be reported as unknown"
    );
    assert_eq!(store.effects()[0].state, EffectState::UnknownRequiresReview);
    assert!(host.terminals.active_terminals().is_empty(), "spawned process is killed");
    assert!(!store.is_frozen(), "the unknown settlement itself succeeded");
    assert_eq!(audit_count(&store, "lease_settle", "applied:settled"), 1);
}

/// Minimal stand-in for the Controller's internal runner routes. `dispatch` is
/// answered with a configurable rejection and `settle` with a settled lease
/// view echoing the requested settlement, so a test can observe exactly which
/// settlement the Runner sends.
struct MockController {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    lease_view: Arc<Mutex<Option<Value>>>,
    stop: Arc<AtomicBool>,
    _handle: thread::JoinHandle<()>,
}

impl MockController {
    fn start(dispatch_status: u16, dispatch_code: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock controller");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let lease_view = Arc::new(Mutex::<Option<Value>>::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let seen_clone = Arc::clone(&seen);
        let lease_view_clone = Arc::clone(&lease_view);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let seen = Arc::clone(&seen_clone);
                        let lease_view = Arc::clone(&lease_view_clone);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let Some((path, body)) = read_request(&mut stream) else {
                                return;
                            };
                            seen.lock().unwrap().push((path.clone(), body.clone()));
                            let (status, payload) = if path.ends_with("/dispatch") {
                                (
                                    dispatch_status,
                                    json!({
                                        "code": dispatch_code,
                                        "message": "dispatch does not match the single recognized execution instance",
                                    }),
                                )
                            } else if path.ends_with("/settle") {
                                let settlement = body["settlement"]
                                    .as_str()
                                    .unwrap_or("unknown")
                                    .to_string();
                                let Some(mut lease) = lease_view.lock().unwrap().clone() else {
                                    return;
                                };
                                lease["state"] = json!("settled");
                                lease["settlement"] = json!(settlement);
                                lease["settled_at_unix_ms"] = json!(1);
                                (
                                    200,
                                    json!({
                                        "lease": lease,
                                        "status": "settled",
                                        "settlement": settlement,
                                        "barriers": [],
                                        "drained": false,
                                        "revocation_pending": false,
                                        "replayed": false,
                                    }),
                                )
                            } else if path.ends_with("/events") {
                                (200, json!({"sequence": 1, "stream_epoch": 1, "accepted": true}))
                            } else {
                                (404, json!({"code": "not_found", "message": path}))
                            };
                            let bytes = serde_json::to_vec(&payload).unwrap();
                            let head = format!(
                                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&bytes);
                            let _ = stream.flush();
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            seen,
            lease_view,
            stop,
            _handle: handle,
        }
    }

    /// Lease view the mock echoes back as the settled lease.
    fn set_lease_view(&self, view: Value) {
        *self.lease_view.lock().unwrap() = Some(view);
    }

    fn request_on(&self, suffix: &str) -> Option<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find(|(path, _)| path.ends_with(suffix))
            .map(|(_, body)| body.clone())
    }
}

impl Drop for MockController {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, Value)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break index;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_default()
        .to_string();
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Some((path, body))
}

/// Wire view of a settled lease as the mock Controller echoes it back.
fn mock_lease_view(
    flow: &common::Flow,
    lease_id: &str,
    approval_id: &str,
    expires_at_unix_ms: u64,
) -> Value {
    json!({
        "lease_id": lease_id,
        "tenant_id": common::TENANT,
        "task_id": flow.task_id,
        "migration_id": flow.migration_id,
        "attempt_id": flow.target_attempt_id,
        "execution_epoch": TARGET_EPOCH,
        "approval_id": approval_id,
        "decision_kind": "human_answered",
        "grant_version": 1,
        "policy_version": POLICY_VERSION,
        "policy_digest": test_approval_policy_digest(),
        "option_id": "allow-1",
        "option_fingerprint": "sha256:00",
        "lease_scope": {"tool_class": "fs_write", "logical_path_prefix": null},
        "fence_token": 1,
        "state": "active",
        "issued_at_unix_ms": 1,
        "expires_at_unix_ms": expires_at_unix_ms,
        "begun_at_unix_ms": 1,
        "settled_at_unix_ms": null,
        "settlement": null,
        "revoke_requested_at_unix_ms": null,
        "outstanding_timeout_at_unix_ms": null,
        "unknown_effect_review_id": null
    })
}

// N5: an effect the Controller refused to dispatch (and one the frozen local
// store refused) is `not_applied`; nothing was applied, so it is never unknown.
#[test]
fn n5_dispatch_rejection_and_local_freeze_settle_not_applied() {
    let env = TestEnv::new("n5-not-applied-variants");
    let daemon = start_with_lease_support(&env);
    let addr = daemon.addr();

    // (1) LocalFrozen: the store is frozen before dispatch; the real
    // Controller accepts the not_applied settlement.
    let flow = create_flow(addr, "n5lf", "one", true);
    let (store, host, ws) = make_toolhost(
        &env,
        addr,
        &flow,
        "n5lf",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let (_approval, lease) = request_and_approve_human(
        addr,
        &flow,
        &host,
        json!({"toolCallId": "tc-n5-lf", "kind": "fs_write", "path": "lf.txt", "title": "lf"}),
        "ans-n5-lf",
    );
    store
        .freeze_locally("r3c local freeze before dispatch")
        .expect("freeze");
    let err = host
        .handle_request("fs/write_text_file", json!({"path": "lf.txt", "content": "x"}))
        .expect_err("a frozen store rejects before dispatch");
    assert!(
        err.message.contains("runner_locally_frozen"),
        "err={}",
        err.message
    );
    assert!(!ws.join("lf.txt").exists());
    let settled = store.lease(&lease.lease_id).unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(
        settled.settlement.as_deref(),
        Some("not_applied"),
        "an effect that never started is not_applied, never unknown"
    );
    drop(host);
    drop(store);

    // (2) The Controller rejects the dispatch (409 second_writer_denied): the
    // mock records the settlement the Runner sends back.
    let flow_2 = create_flow(addr, "n5mock", "one", true);
    let (store, _seed_host, ws) = make_toolhost(
        &env,
        addr,
        &flow_2,
        "n5mock",
        PermissionMode::ControllerEnforced,
        Some(default_m2_cfg(&env)),
    );
    let ghost_expires_at = env.now() + 60_000;
    let ghost = LeaseTrackingRecord {
        lease_id: "lease-mock-rejected".to_string(),
        approval_id: id("appr-mock-rejected"),
        task_id: id(&flow_2.task_id),
        migration_id: id(&flow_2.migration_id),
        attempt_id: id(&flow_2.target_attempt_id),
        execution_epoch: TARGET_EPOCH,
        grant_id: None,
        grant_version: 1,
        policy_version: POLICY_VERSION,
        policy_digest: test_approval_policy_digest(),
        option_id: "allow-1".to_string(),
        option_fingerprint: "sha256:00".to_string(),
        fence_token: 1,
        state: "active".to_string(),
        settlement: None,
        expires_at_unix_ms: ghost_expires_at,
        begun_at_unix_ms: Some(env.now()),
        settled_at_unix_ms: None,
        revoke_requested_at_unix_ms: None,
        unknown_effect_review_id: None,
        begin_idempotency_key: None,
        settle_idempotency_key: None,
        scope: Some(ApprovalScope {
            tool_class: ToolClass::new("fs_write").unwrap(),
            logical_path_prefix: None,
        }),
    };
    store.upsert_lease(ghost).unwrap();

    let mock = MockController::start(409, "second_writer_denied");
    mock.set_lease_view(mock_lease_view(
        &flow_2,
        "lease-mock-rejected",
        "appr-mock-rejected",
        ghost_expires_at,
    ));
    let mock_client = Arc::new(ControllerClient::new(
        mock.addr,
        id(&flow_2.target_runner_id),
        flow_2.target_token.clone(),
        2_000,
    ));
    let mock_host = ToolHost::new(
        ws.clone(),
        store.attempt().unwrap().context(),
        Arc::clone(&store),
        Arc::clone(&mock_client),
        Arc::new(EffectGate::new(Arc::clone(&store), mock_client)),
        Arc::new(TerminalManager::new()),
        PermissionMode::ControllerEnforced,
    )
    .with_controller_approval(default_m2_cfg(&env));
    let err = mock_host
        .handle_request("fs/write_text_file", json!({"path": "rej.txt", "content": "x"}))
        .expect_err("dispatch rejected by the controller");
    assert!(
        err.message.contains("second_writer_denied"),
        "err={}",
        err.message
    );
    assert!(!ws.join("rej.txt").exists());
    let settle_body = mock.request_on("/settle").expect("the lease was settled");
    assert_eq!(settle_body["settlement"], "not_applied");
    assert_eq!(settle_body["fence_token"], 1);
    let settled = store.lease("lease-mock-rejected").unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(settled.settlement.as_deref(), Some("not_applied"));
    assert!(!store.is_frozen(), "a 409 is not a frozen response");
    assert!(store.effects().iter().all(|effect| effect.state == EffectState::Rejected));
}
