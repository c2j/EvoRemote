//! M1 approval semantics (docs/17): policy digest, pre-commit grants,
//! execution leases with fencing, revocation barriers and deterministic
//! state->reason decisions.
//!
//! All state transitions in this module go through `transition_grant`,
//! `transition_lease` or `transition_barrier`; illegal transitions are
//! rejected and reported to callers for audit.

use evoremote_protocol::{
    ApprovalId, ApprovalOption, ApprovalScope, AttemptId, MigrationId, TaskId, TenantId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const M1_MAX_GRANT_TTL_SECONDS: u64 = 28800;
pub const LEASE_DEFAULT_TTL_MS: u64 = 60_000;
pub const BARRIER_DEFAULT_TIMEOUT_MS: u64 = 60_000;
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;
pub const MAX_POLICY_DEPTH: usize = 32;
pub const MAX_POLICY_NODES: usize = 50_000;
pub const POLICY_DIGEST_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const M1_EGRESS_PROFILE_ID: &str = "opencode-v1-m1-isolated";
pub const M1_EGRESS_POLICY_DIGEST: &str =
    "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871";

pub const KNOWN_PERMISSION_KINDS: &[&str] = &[
    "allow_once",
    "allow_always",
    "reject_once",
    "reject_always",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicy {
    pub schema_version: u32,
    pub default_decision: DefaultDecision,
    pub tools: Vec<PolicyTool>,
    pub network: NetworkBinding,
    pub grant_policy: GrantPolicy,
    pub resources: Resources,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultDecision {
    RequireApproval,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTool {
    pub tool_class: String,
    pub logical_path_prefix: Option<String>,
    pub decision: ToolDecision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDecision {
    PreGrantable,
    RequiresApproval,
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkBinding {
    pub egress_profile_id: String,
    pub egress_policy_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPolicy {
    pub max_ttl_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub max_wall_clock_seconds: u64,
    pub max_tool_calls: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    pub code: &'static str,
    pub detail: &'static str,
    pub message: String,
}

impl PolicyError {
    fn new(code: &'static str, detail: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            detail,
            message: message.into(),
        }
    }
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::session_portability::sha256_hex(bytes))
}

pub fn is_sha256_prefixed(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].chars().all(|c| c.is_ascii_hexdigit())
}

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(true) => "true".to_owned(),
        Value::Bool(false) => "false".to_owned(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into()),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into()));
                out.push(':');
                out.push_str(&canonical_json(&map[*key]));
            }
            out.push('}');
            out
        }
    }
}

/// Compute the canonical approval_policy digest (docs/17 §3.2). Tools are
/// sorted by (tool_class, logical_path_prefix) before canonical encoding.
pub fn policy_digest(policy: &ApprovalPolicy) -> Result<String, PolicyError> {
    let mut sorted = policy.clone();
    sorted.tools.sort_by(|a, b| {
        (a.tool_class.as_str(), a.logical_path_prefix.as_deref())
            .cmp(&(b.tool_class.as_str(), b.logical_path_prefix.as_deref()))
    });
    let value = serde_json::to_value(&sorted)
        .map_err(|error| PolicyError::new("invalid_category_content", "malformed_package", error.to_string()))?;
    Ok(sha256_prefixed(canonical_json(&value).as_bytes()))
}

fn validate_logical_prefix(prefix: &str) -> bool {
    if prefix.is_empty()
        || prefix.starts_with('/')
        || prefix.contains("..")
        || prefix.split('/').any(|segment| segment.is_empty() && !prefix.ends_with('/'))
        || prefix.contains('\0')
    {
        return false;
    }
    true
}

fn validate_tool_class(tool_class: &str) -> bool {
    !tool_class.is_empty()
        && tool_class.len() <= 128
        && tool_class
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub fn validate_policy(policy: &ApprovalPolicy) -> Result<(), PolicyError> {
    if policy.schema_version != 1 {
        return Err(PolicyError::new(
            "invalid_category_content",
            "unsupported_schema_version",
            format!("unsupported approval_policy schema_version {}", policy.schema_version),
        ));
    }
    if !(1..=M1_MAX_GRANT_TTL_SECONDS).contains(&policy.grant_policy.max_ttl_seconds) {
        return Err(PolicyError::new(
            "invalid_category_content",
            "grant_policy_invalid",
            "grant_policy.max_ttl_seconds must be an integer in 1..=28800",
        ));
    }
    if policy.network.egress_profile_id.trim().is_empty()
        || !is_sha256_prefixed(&policy.network.egress_policy_digest)
    {
        return Err(PolicyError::new(
            "invalid_category_content",
            "network_binding_invalid",
            "network binding requires profile id and sha256 digest",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for tool in &policy.tools {
        if !validate_tool_class(&tool.tool_class) {
            return Err(PolicyError::new(
                "invalid_category_content",
                "invalid_tool_class",
                format!("invalid tool_class {:?}", tool.tool_class),
            ));
        }
        if let Some(prefix) = &tool.logical_path_prefix {
            if !validate_logical_prefix(prefix) {
                return Err(PolicyError::new(
                    "invalid_category_content",
                    "invalid_logical_path_prefix",
                    format!("invalid logical_path_prefix {:?}", prefix),
                ));
            }
        }
        if !seen.insert((tool.tool_class.clone(), tool.logical_path_prefix.clone())) {
            return Err(PolicyError::new(
                "invalid_category_content",
                "duplicate_tool_rule",
                "duplicate (tool_class, logical_path_prefix) rule",
            ));
        }
    }
    if policy.resources.max_wall_clock_seconds == 0 || policy.resources.max_tool_calls == 0 {
        return Err(PolicyError::new(
            "invalid_category_content",
            "resources_invalid",
            "resource limits must be positive",
        ));
    }
    Ok(())
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> serde::de::Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
                Ok(Value::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
                Ok(Value::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
                Ok(Value::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Value, E> {
                Ok(Value::String(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Value, E> {
                Ok(Value::String(value))
            }

            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<StrictValue>()? {
                    items.push(item.0);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<StrictValue>()?;
                    if object.insert(key.clone(), value.0).is_some() {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate object key {key:?}"
                        )));
                    }
                }
                Ok(Value::Object(object))
            }
        }

        deserializer.deserialize_any(StrictVisitor).map(StrictValue)
    }
}

/// Parse JSON rejecting duplicate object keys at every nesting level.
pub fn parse_strict_value(bytes: &[u8]) -> Result<Value, PolicyError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut deserializer).map(|strict| strict.0).map_err(|error| {
        PolicyError::new(
            "malformed_package",
            "malformed_package",
            format!("JSON is invalid: {error}"),
        )
    })?;
    deserializer.end().map_err(|error| {
        PolicyError::new(
            "malformed_package",
            "malformed_package",
            format!("JSON is invalid: {error}"),
        )
    })?;
    Ok(value)
}

/// Validate a raw approval_policy JSON input with byte/depth/node bounds.
pub fn parse_bounded_policy(bytes: &[u8]) -> Result<ApprovalPolicy, PolicyError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::new(
            "invalid_category_content",
            "bounds_exceeded",
            "approval_policy exceeds 1 MiB",
        ));
    }
    let value = parse_strict_value(bytes).map_err(|error| {
        PolicyError::new(
            "invalid_category_content",
            "malformed_package",
            format!("approval_policy is not valid JSON: {}", error.message),
        )
    })?;
    let mut nodes = 0usize;
    fn walk(value: &Value, depth: usize, nodes: &mut usize) -> Result<(), PolicyError> {
        if depth > MAX_POLICY_DEPTH {
            return Err(PolicyError::new(
                "invalid_category_content",
                "bounds_exceeded",
                "approval_policy nesting exceeds 32",
            ));
        }
        *nodes += 1;
        if *nodes > MAX_POLICY_NODES {
            return Err(PolicyError::new(
                "invalid_category_content",
                "bounds_exceeded",
                "approval_policy nodes exceed 50000",
            ));
        }
        match value {
            Value::Array(items) => {
                for item in items {
                    walk(item, depth + 1, nodes)?;
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    walk(item, depth + 1, nodes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(&value, 0, &mut nodes)?;
    let ttl_ok = value
        .get("grant_policy")
        .and_then(|grant_policy| grant_policy.get("max_ttl_seconds"))
        .and_then(Value::as_u64)
        .is_some_and(|ttl| (1..=M1_MAX_GRANT_TTL_SECONDS).contains(&ttl));
    if !ttl_ok {
        return Err(PolicyError::new(
            "invalid_category_content",
            "grant_policy_invalid",
            "grant_policy.max_ttl_seconds must be an integer in 1..=28800",
        ));
    }
    let policy: ApprovalPolicy = serde_json::from_value(value).map_err(|error| {
        PolicyError::new(
            "invalid_category_content",
            "malformed_package",
            format!("approval_policy schema error: {error}"),
        )
    })?;
    validate_policy(&policy)?;
    Ok(policy)
}

fn prefix_covers(rule: Option<&str>, request: Option<&str>) -> bool {
    match (rule, request) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(rule), Some(request)) => {
            if request == rule {
                true
            } else if rule.ends_with('/') {
                request.starts_with(rule)
            } else {
                request
                    .strip_prefix(rule)
                    .is_some_and(|rest| rest.starts_with('/'))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeDecision {
    PreGrantable,
    RequiresApproval,
    Denied,
    Undeclared,
}

pub fn classify_scope(policy: &ApprovalPolicy, scope: &ApprovalScope) -> ScopeDecision {
    classify_parts(policy, scope.tool_class.as_str(), scope.logical_path_prefix.as_deref())
}

/// Same decision rule as [`classify_scope`] over raw rule coordinates, so a
/// ceiling rule can be classified against a declared policy without
/// constructing a wire [`ApprovalScope`].
fn classify_parts(
    policy: &ApprovalPolicy,
    tool_class: &str,
    logical_path_prefix: Option<&str>,
) -> ScopeDecision {
    let mut matched = false;
    let mut best: Option<(usize, ScopeDecision)> = None;
    for tool in &policy.tools {
        if tool.tool_class == tool_class
            && prefix_covers(tool.logical_path_prefix.as_deref(), logical_path_prefix)
        {
            matched = true;
            let specificity = tool.logical_path_prefix.as_ref().map_or(0, |p| p.len());
            let decision = match tool.decision {
                ToolDecision::PreGrantable => ScopeDecision::PreGrantable,
                ToolDecision::RequiresApproval => ScopeDecision::RequiresApproval,
                ToolDecision::Denied => ScopeDecision::Denied,
            };
            best = match best {
                None => Some((specificity, decision)),
                Some((old_spec, old_decision)) => {
                    // Denied always wins; otherwise the most specific rule wins.
                    if old_decision == ScopeDecision::Denied || decision == ScopeDecision::Denied {
                        Some((specificity, ScopeDecision::Denied))
                    } else if specificity >= old_spec {
                        Some((specificity, decision))
                    } else {
                        Some((old_spec, old_decision))
                    }
                }
            };
        }
    }
    match (matched, best) {
        (false, _) => match policy.default_decision {
            DefaultDecision::Deny => ScopeDecision::Denied,
            DefaultDecision::RequireApproval => ScopeDecision::Undeclared,
        },
        (true, Some((_, decision))) => decision,
        (true, None) => ScopeDecision::Undeclared,
    }
}

/// Checks that a new policy does not widen an older policy (docs/17 §3.3).
pub fn check_policy_widening(old: &ApprovalPolicy, new: &ApprovalPolicy) -> Result<(), PolicyError> {
    if old.default_decision == DefaultDecision::Deny
        && new.default_decision == DefaultDecision::RequireApproval
    {
        return Err(PolicyError::new(
            "invalid_category_content",
            "policy_widening",
            "new policy widens default_decision",
        ));
    }
    for old_tool in &old.tools {
        if old_tool.decision == ToolDecision::Denied {
            let preserved = new.tools.iter().any(|new_tool| {
                new_tool.tool_class == old_tool.tool_class
                    && new_tool.logical_path_prefix == old_tool.logical_path_prefix
                    && new_tool.decision == ToolDecision::Denied
            });
            if !preserved {
                return Err(PolicyError::new(
                    "invalid_category_content",
                    "policy_widening",
                    "new policy relaxes a denied rule",
                ));
            }
        }
    }
    for new_tool in &new.tools {
        if new_tool.decision != ToolDecision::PreGrantable {
            continue;
        }
        let covered = old.tools.iter().any(|old_tool| {
            old_tool.tool_class == new_tool.tool_class
                && old_tool.decision == ToolDecision::PreGrantable
                && prefix_covers(
                    old_tool.logical_path_prefix.as_deref(),
                    new_tool.logical_path_prefix.as_deref(),
                )
        });
        if !covered {
            return Err(PolicyError::new(
                "invalid_category_content",
                "policy_widening",
                "new policy expands pre_grantable scope",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Server-side policy ceilings (docs/17 §2 "policy ceiling", §3.3 step 5,
// docs/02 §11.1 "lower layers must not relax upper-layer prohibitions")
// ---------------------------------------------------------------------------

/// Upper bound on persisted ceilings: one tenant-scope ceiling plus task-scope
/// ceilings per tenant, bounded so operator configuration cannot grow the
/// authoritative state without limit.
pub const MAX_POLICY_CEILINGS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CeilingScope {
    /// Organization-wide bound for every task of the tenant.
    Tenant,
    /// Task-level bound stacked on top of the tenant ceiling.
    Task(TaskId),
}

impl CeilingScope {
    pub fn describe(&self) -> String {
        match self {
            Self::Tenant => "tenant".to_owned(),
            Self::Task(task_id) => format!("task:{task_id}"),
        }
    }
}

/// A server-side upper policy bound registered by the operator (never by a
/// package). A declared approval policy may only equal or tighten it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCeiling {
    pub ceiling_id: String,
    pub tenant_id: TenantId,
    pub scope: CeilingScope,
    pub policy: ApprovalPolicy,
    pub policy_digest: String,
    pub registered_at_unix_ms: u64,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingSource {
    pub ceiling_id: String,
    pub scope: CeilingScope,
    pub policy_digest: String,
}

/// The most restrictive combination of every ceiling that applies to one
/// tenant + task: the tenant-scope ceiling and, when registered, the
/// task-scope ceiling. `None` means the operator registered no upper bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldedCeiling {
    pub policy: ApprovalPolicy,
    pub sources: Vec<CeilingSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CeilingApplication {
    pub effective_policy: ApprovalPolicy,
    pub effective_digest: String,
    /// Human-readable list of the dimensions the ceiling tightened.
    pub tightened_by: Vec<String>,
}

fn restrictiveness(decision: ToolDecision) -> u8 {
    match decision {
        ToolDecision::PreGrantable => 0,
        ToolDecision::RequiresApproval => 1,
        ToolDecision::Denied => 2,
    }
}

fn default_as_tool_decision(decision: DefaultDecision) -> ToolDecision {
    match decision {
        DefaultDecision::Deny => ToolDecision::Denied,
        DefaultDecision::RequireApproval => ToolDecision::RequiresApproval,
    }
}

fn decision_name(decision: ToolDecision) -> &'static str {
    match decision {
        ToolDecision::PreGrantable => "pre_grantable",
        ToolDecision::RequiresApproval => "requires_approval",
        ToolDecision::Denied => "denied",
    }
}

fn rule_name(rule: &PolicyTool) -> String {
    match &rule.logical_path_prefix {
        Some(prefix) => format!("{}:{prefix}", rule.tool_class),
        None => rule.tool_class.clone(),
    }
}

fn scopes_overlap(a: &PolicyTool, b: &PolicyTool) -> bool {
    a.tool_class == b.tool_class
        && (prefix_covers(a.logical_path_prefix.as_deref(), b.logical_path_prefix.as_deref())
            || prefix_covers(b.logical_path_prefix.as_deref(), a.logical_path_prefix.as_deref()))
}

fn same_rule_key(a: &PolicyTool, b: &PolicyTool) -> bool {
    a.tool_class == b.tool_class && a.logical_path_prefix == b.logical_path_prefix
}

/// Intersects `declared` with `bound` and returns the effective policy.
///
/// Rejected (fail-closed, never silently clipped) when the declaration
/// *explicitly* relaxes the bound: a tool rule overlapping a stricter bound
/// rule, or a tool rule not covered by any bound rule but looser than the
/// bound's `default_decision`, or a network binding other than the bound's.
/// How numeric caps (`max_ttl_seconds`, `max_wall_clock_seconds`,
/// `max_tool_calls`) are enforced when a declared policy exceeds a ceiling.
///
/// Defaults to [`NumericCapMode::StrictReject`] (fail-closed): declaring a
/// higher numeric cap than the ceiling is rejected with
/// `policy_ceiling_violation` rather than silently clamped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericCapMode {
    #[default]
    StrictReject,
    IntersectMin,
}

/// Silence is not relaxation: a scope the declaration does not mention
/// inherits the stricter bound decision in the effective policy. Under
/// [`NumericCapMode::StrictReject`] (the default), a declared numeric cap
/// exceeding the bound is rejected fail-closed. Under
/// [`NumericCapMode::IntersectMin`], numeric caps are clamped with `min`.
/// `error_detail` distinguishes a package violating a ceiling
/// (`policy_ceiling_violation`) from two ceilings that are inconsistent with
/// each other (`policy_ceiling_conflict`).
fn intersect_with_bound(
    declared: &ApprovalPolicy,
    bound: &ApprovalPolicy,
    sources: &[CeilingSource],
    error_detail: &'static str,
    numeric_cap_mode: NumericCapMode,
) -> Result<CeilingApplication, PolicyError> {
    let source_ids = sources
        .iter()
        .map(|source| source.ceiling_id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let reject = |message: String| {
        PolicyError::new(
            "invalid_category_content",
            error_detail,
            format!("{message} [ceiling: {source_ids}]"),
        )
    };
    if declared.network != bound.network {
        return Err(reject(format!(
            "network binding {} differs from the policy ceiling network {}",
            declared.network.egress_profile_id, bound.network.egress_profile_id
        )));
    }
    let bound_default = default_as_tool_decision(bound.default_decision);
    for rule in &declared.tools {
        for bound_rule in &bound.tools {
            if scopes_overlap(rule, bound_rule)
                && restrictiveness(rule.decision) < restrictiveness(bound_rule.decision)
            {
                return Err(reject(format!(
                    "tool rule {} decision {} relaxes ceiling rule {} ({})",
                    rule_name(rule),
                    decision_name(rule.decision),
                    rule_name(bound_rule),
                    decision_name(bound_rule.decision)
                )));
            }
        }
        // The part of the rule's region no bound rule covers is governed by
        // the bound default; a rule whose root is uncovered relaxes it when
        // it is looser than that default.
        let covered = bound.tools.iter().any(|bound_rule| {
            bound_rule.tool_class == rule.tool_class
                && prefix_covers(bound_rule.logical_path_prefix.as_deref(), rule.logical_path_prefix.as_deref())
        });
        if !covered && restrictiveness(rule.decision) < restrictiveness(bound_default) {
            return Err(reject(format!(
                "tool rule {} decision {} relaxes ceiling default_decision {}",
                rule_name(rule),
                decision_name(rule.decision),
                decision_name(bound_default)
            )));
        }
    }
    let mut effective = declared.clone();
    let mut tightened_by = Vec::new();
    if restrictiveness(default_as_tool_decision(bound.default_decision))
        > restrictiveness(default_as_tool_decision(declared.default_decision))
    {
        effective.default_decision = bound.default_decision;
        tightened_by.push(format!(
            "default_decision={}",
            match bound.default_decision {
                DefaultDecision::Deny => "deny",
                DefaultDecision::RequireApproval => "require_approval",
            }
        ));
    }
    if bound.grant_policy.max_ttl_seconds < declared.grant_policy.max_ttl_seconds {
        if numeric_cap_mode == NumericCapMode::StrictReject {
            return Err(reject(format!(
                "grant_policy.max_ttl_seconds {} relaxes ceiling limit {}",
                declared.grant_policy.max_ttl_seconds, bound.grant_policy.max_ttl_seconds
            )));
        }
        effective.grant_policy.max_ttl_seconds = bound.grant_policy.max_ttl_seconds;
        tightened_by.push(format!(
            "grant_policy.max_ttl_seconds={}",
            bound.grant_policy.max_ttl_seconds
        ));
    }
    if bound.resources.max_wall_clock_seconds < declared.resources.max_wall_clock_seconds {
        if numeric_cap_mode == NumericCapMode::StrictReject {
            return Err(reject(format!(
                "resources.max_wall_clock_seconds {} relaxes ceiling limit {}",
                declared.resources.max_wall_clock_seconds, bound.resources.max_wall_clock_seconds
            )));
        }
        effective.resources.max_wall_clock_seconds = bound.resources.max_wall_clock_seconds;
        tightened_by.push(format!(
            "resources.max_wall_clock_seconds={}",
            bound.resources.max_wall_clock_seconds
        ));
    }
    if bound.resources.max_tool_calls < declared.resources.max_tool_calls {
        if numeric_cap_mode == NumericCapMode::StrictReject {
            return Err(reject(format!(
                "resources.max_tool_calls {} relaxes ceiling limit {}",
                declared.resources.max_tool_calls, bound.resources.max_tool_calls
            )));
        }
        effective.resources.max_tool_calls = bound.resources.max_tool_calls;
        tightened_by.push(format!(
            "resources.max_tool_calls={}",
            bound.resources.max_tool_calls
        ));
    }
    // Bound rules the declaration leaves more permissive at their scope
    // (because it is silent there or decides by default) are inherited into
    // the effective policy. A rule with the identical (tool_class, prefix)
    // key is already at least as strict after the checks above.
    for bound_rule in &bound.tools {
        if declared.tools.iter().any(|rule| same_rule_key(rule, bound_rule)) {
            continue;
        }
        let declared_here = match classify_parts(
            declared,
            &bound_rule.tool_class,
            bound_rule.logical_path_prefix.as_deref(),
        ) {
            ScopeDecision::PreGrantable => ToolDecision::PreGrantable,
            ScopeDecision::RequiresApproval => ToolDecision::RequiresApproval,
            ScopeDecision::Denied => ToolDecision::Denied,
            ScopeDecision::Undeclared => default_as_tool_decision(declared.default_decision),
        };
        if restrictiveness(bound_rule.decision) > restrictiveness(declared_here) {
            tightened_by.push(format!(
                "{}={}",
                rule_name(bound_rule),
                decision_name(bound_rule.decision)
            ));
            effective.tools.push(bound_rule.clone());
        }
    }
    effective.tools.sort_by(|a, b| {
        (a.tool_class.as_str(), a.logical_path_prefix.as_deref())
            .cmp(&(b.tool_class.as_str(), b.logical_path_prefix.as_deref()))
    });
    let effective_digest = policy_digest(&effective)?;
    Ok(CeilingApplication {
        effective_policy: effective,
        effective_digest,
        tightened_by,
    })
}

/// Applies the folded server-side ceilings to a package's declared approval
/// policy (docs/17 §3.3 step 5) using the default fail-closed
/// [`NumericCapMode::StrictReject`] policy.
pub fn apply_policy_ceiling(
    declared: &ApprovalPolicy,
    ceiling: &FoldedCeiling,
) -> Result<CeilingApplication, PolicyError> {
    apply_policy_ceiling_with_mode(declared, ceiling, NumericCapMode::StrictReject)
}

/// Applies the folded server-side ceilings with an explicit [`NumericCapMode`].
pub fn apply_policy_ceiling_with_mode(
    declared: &ApprovalPolicy,
    ceiling: &FoldedCeiling,
    numeric_cap_mode: NumericCapMode,
) -> Result<CeilingApplication, PolicyError> {
    intersect_with_bound(
        declared,
        &ceiling.policy,
        &ceiling.sources,
        "policy_ceiling_violation",
        numeric_cap_mode,
    )
}

/// Folds a lower (task-scope) ceiling under an upper (tenant-scope) one.
/// Fails when the lower ceiling would relax the upper one: operator
/// configuration may only stack further restrictions.
pub fn intersect_ceilings(
    upper: &PolicyCeiling,
    lower: &PolicyCeiling,
) -> Result<CeilingApplication, PolicyError> {
    if upper.tenant_id != lower.tenant_id {
        return Err(PolicyError::new(
            "invalid_category_content",
            "policy_ceiling_conflict",
            "task-scope ceiling belongs to a different tenant than the tenant-scope ceiling",
        ));
    }
    intersect_with_bound(
        &lower.policy,
        &upper.policy,
        &[CeilingSource {
            ceiling_id: upper.ceiling_id.clone(),
            scope: upper.scope.clone(),
            policy_digest: upper.policy_digest.clone(),
        }],
        "policy_ceiling_conflict",
        NumericCapMode::StrictReject,
    )
}

fn ceiling_source(ceiling: &PolicyCeiling) -> CeilingSource {
    CeilingSource {
        ceiling_id: ceiling.ceiling_id.clone(),
        scope: ceiling.scope.clone(),
        policy_digest: ceiling.policy_digest.clone(),
    }
}

/// Checks that every requested scope is pre_grantable in the policy.
pub fn validate_grant_scope(
    policy: &ApprovalPolicy,
    scope: &[ApprovalScope],
) -> Result<(), PolicyError> {
    if scope.is_empty() {
        return Err(PolicyError::new(
            "grant_scope_invalid",
            "undeclared",
            "grant scope must not be empty",
        ));
    }
    for item in scope {
        match classify_scope(policy, item) {
            ScopeDecision::PreGrantable => {}
            ScopeDecision::RequiresApproval | ScopeDecision::Undeclared => {
                return Err(PolicyError::new(
                    "grant_scope_rejected",
                    "undeclared",
                    "grant scope contains a rule not pre_grantable/undeclared",
                ));
            }
            ScopeDecision::Denied => {
                return Err(PolicyError::new(
                    "grant_scope_rejected",
                    "disabled",
                    "grant scope contains a denied rule",
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Issued,
    Redeemed,
    Expired,
    Revoked,
}

impl GrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Redeemed => "redeemed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Expired | Self::Revoked)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    pub grant_id: String,
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub policy_version: u64,
    pub policy_digest: String,
    pub grant_version: u64,
    pub scope: Vec<ApprovalScope>,
    pub issued_by: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub state: GrantState,
    pub redeemed_attempt_id: Option<AttemptId>,
    pub redeemed_epoch: Option<u64>,
    pub redeemed_at_unix_ms: Option<u64>,
    pub terminal_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalError {
    pub code: &'static str,
    pub reason: &'static str,
    pub message: String,
}

impl ApprovalError {
    pub fn new(code: &'static str, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
        }
    }
}

pub fn transition_grant(
    grant: &mut GrantRecord,
    to: GrantState,
    reason: Option<&str>,
) -> Result<(), ApprovalError> {
    let allowed = match grant.state {
        GrantState::Issued => matches!(to, GrantState::Redeemed | GrantState::Expired | GrantState::Revoked),
        GrantState::Redeemed => matches!(to, GrantState::Expired | GrantState::Revoked),
        GrantState::Expired | GrantState::Revoked => false,
    };
    if !allowed {
        return Err(ApprovalError::new(
            "illegal_grant_transition",
            "illegal_transition",
            format!("grant transition {} -> {} rejected", grant.state.as_str(), to.as_str()),
        ));
    }
    grant.state = to;
    if let Some(reason) = reason {
        grant.terminal_reason = Some(reason.to_owned());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Issued,
    Active,
    Settled,
    Cancelled,
    Revoked,
    Expired,
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Active => "active",
            Self::Settled => "settled",
            Self::Cancelled => "cancelled",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Settled | Self::Cancelled | Self::Revoked | Self::Expired)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    AutoApproved,
    HumanAnswered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Settlement {
    Applied,
    NotApplied,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLeaseRecord {
    pub lease_id: String,
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub approval_id: ApprovalId,
    pub decision_kind: DecisionKind,
    pub grant_id: Option<String>,
    pub grant_version: u64,
    pub policy_version: u64,
    pub policy_digest: String,
    pub option_id: String,
    pub option_fingerprint: String,
    pub lease_scope: ApprovalScope,
    pub fence_token: u64,
    pub state: LeaseState,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub begun_at_unix_ms: Option<u64>,
    pub settled_at_unix_ms: Option<u64>,
    pub settlement: Option<Settlement>,
    pub revoke_requested_at_unix_ms: Option<u64>,
    pub outstanding_timeout_at_unix_ms: Option<u64>,
    pub unknown_effect_review_id: Option<String>,
}

pub fn transition_lease(
    lease: &mut ExecutionLeaseRecord,
    to: LeaseState,
) -> Result<(), ApprovalError> {
    let allowed = match lease.state {
        LeaseState::Issued => matches!(
            to,
            LeaseState::Active | LeaseState::Revoked | LeaseState::Expired | LeaseState::Cancelled
        ),
        LeaseState::Active => matches!(to, LeaseState::Settled | LeaseState::Expired),
        LeaseState::Settled
        | LeaseState::Cancelled
        | LeaseState::Revoked
        | LeaseState::Expired => false,
    };
    if !allowed {
        return Err(ApprovalError::new(
            "illegal_lease_transition",
            "illegal_transition",
            format!("lease transition {} -> {} rejected", lease.state.as_str(), to.as_str()),
        ));
    }
    lease.state = to;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BarrierState {
    Draining,
    Drained,
    UnknownEffectEscalated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationBarrier {
    pub barrier_id: String,
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub triggered_by: String,
    pub fence_at_trigger: u64,
    pub state: BarrierState,
    pub pending_lease_ids: Vec<String>,
    pub started_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub unknown_effect_review_ids: Vec<String>,
}

pub fn transition_barrier(
    barrier: &mut RevocationBarrier,
    to: BarrierState,
) -> Result<(), ApprovalError> {
    let allowed = match barrier.state {
        BarrierState::Draining => matches!(
            to,
            BarrierState::Drained | BarrierState::UnknownEffectEscalated
        ),
        BarrierState::Drained | BarrierState::UnknownEffectEscalated => false,
    };
    if !allowed {
        return Err(ApprovalError::new(
            "illegal_barrier_transition",
            "illegal_transition",
            format!("barrier transition {:?} -> {:?} rejected", barrier.state, to),
        ));
    }
    barrier.state = to;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptFence {
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub attempt_id: AttemptId,
    pub execution_epoch: u64,
    pub current_fence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredApprovalPolicy {
    pub tenant_id: TenantId,
    pub task_id: TaskId,
    pub migration_id: MigrationId,
    pub policy_version: u64,
    pub policy_digest: String,
    /// The package's declared policy exactly as validated (digest-bound; the
    /// baseline for tighten/widening comparisons).
    pub policy: ApprovalPolicy,
    /// Declared policy intersected with the server-side ceilings in force at
    /// validate/tighten time (docs/17 §3.3 step 5). Every runtime decision
    /// and grant check reads this. `None` only for records persisted before
    /// ceilings existed; such records fall back to `policy`.
    #[serde(default)]
    pub effective_policy: Option<ApprovalPolicy>,
    #[serde(default)]
    pub effective_policy_digest: Option<String>,
    /// Ceilings the effective policy was intersected with (source annotation
    /// required by docs/17 §3.3 step 5). Empty when no ceiling applied.
    #[serde(default)]
    pub ceiling_sources: Vec<CeilingSource>,
    pub profile_supports_lease_begin: bool,
    pub registered_at_unix_ms: u64,
}

impl StoredApprovalPolicy {
    /// The policy decisions are made against: declared ∩ ceiling.
    pub fn effective(&self) -> &ApprovalPolicy {
        self.effective_policy.as_ref().unwrap_or(&self.policy)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalIdempotencyRecord {
    pub tenant_id: TenantId,
    pub principal_id: String,
    pub operation: String,
    pub resource_scope: String,
    pub key: String,
    pub request_fingerprint: String,
    pub status: u16,
    pub code: Option<String>,
    pub body: Value,
    pub created_at_unix_ms: u64,
    /// Migration the recorded operation targeted, when known. The 30-day
    /// retention clock only starts once this migration is terminal; records
    /// persisted before this field existed have `None` and are only released
    /// once the whole tenant is quiescent (conservative fallback).
    #[serde(default)]
    pub migration_id: Option<MigrationId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressProfileRecord {
    pub profile_id: String,
    pub policy_digest: String,
    pub adapter: String,
    pub lease_begin_supported: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalDomain {
    pub policies: Vec<StoredApprovalPolicy>,
    pub grants: Vec<GrantRecord>,
    pub leases: Vec<ExecutionLeaseRecord>,
    pub attempt_fences: Vec<AttemptFence>,
    pub barriers: Vec<RevocationBarrier>,
    pub idempotency: Vec<ApprovalIdempotencyRecord>,
    pub egress_profiles: Vec<EgressProfileRecord>,
    /// Server-side policy ceilings registered by the operator (docs/17 §3.3
    /// step 5). At most one tenant-scope and one task-scope ceiling per
    /// (tenant, task); persisted with the authority state.
    pub policy_ceilings: Vec<PolicyCeiling>,
}

impl ApprovalDomain {
    pub fn ceiling_for(&self, tenant_id: &TenantId, scope: &CeilingScope) -> Option<&PolicyCeiling> {
        self.policy_ceilings
            .iter()
            .find(|ceiling| ceiling.tenant_id == *tenant_id && &ceiling.scope == scope)
    }

    /// Folds every ceiling that applies to `tenant_id` + `task_id` into the
    /// most restrictive bound. `Err` when a registered task-scope ceiling
    /// would relax its tenant-scope ceiling (inconsistent operator
    /// configuration): callers must fail closed.
    pub fn folded_ceiling(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
    ) -> Result<Option<FoldedCeiling>, PolicyError> {
        let tenant_scope = self.ceiling_for(tenant_id, &CeilingScope::Tenant).cloned();
        let task_scope = self
            .ceiling_for(tenant_id, &CeilingScope::Task(task_id.clone()))
            .cloned();
        match (tenant_scope, task_scope) {
            (None, None) => Ok(None),
            (Some(only), None) | (None, Some(only)) => Ok(Some(FoldedCeiling {
                policy: only.policy.clone(),
                sources: vec![ceiling_source(&only)],
            })),
            (Some(upper), Some(lower)) => {
                let folded = intersect_ceilings(&upper, &lower)?;
                Ok(Some(FoldedCeiling {
                    policy: folded.effective_policy,
                    sources: vec![ceiling_source(&upper), ceiling_source(&lower)],
                }))
            }
        }
    }

    pub fn register_egress_profile(
        &mut self,
        profile_id: &str,
        policy_digest: &str,
        adapter: &str,
        lease_begin_supported: bool,
    ) {
        if let Some(existing) = self
            .egress_profiles
            .iter_mut()
            .find(|profile| profile.profile_id == profile_id)
        {
            existing.policy_digest = policy_digest.to_owned();
            existing.adapter = adapter.to_owned();
            existing.lease_begin_supported = lease_begin_supported;
        } else {
            self.egress_profiles.push(EgressProfileRecord {
                profile_id: profile_id.to_owned(),
                policy_digest: policy_digest.to_owned(),
                adapter: adapter.to_owned(),
                lease_begin_supported,
            });
        }
    }

    pub fn egress_profile(&self, profile_id: &str) -> Option<EgressProfileRecord> {
        if let Some(profile) = self
            .egress_profiles
            .iter()
            .find(|profile| profile.profile_id == profile_id)
        {
            return Some(profile.clone());
        }
        if profile_id == M1_EGRESS_PROFILE_ID {
            return Some(EgressProfileRecord {
                profile_id: M1_EGRESS_PROFILE_ID.to_owned(),
                policy_digest: M1_EGRESS_POLICY_DIGEST.to_owned(),
                adapter: "evoremote-controller-lease-v1".to_owned(),
                lease_begin_supported: false,
            });
        }
        None
    }

    pub fn policy_for(
        &self,
        tenant_id: &TenantId,
        migration_id: &MigrationId,
    ) -> Option<&StoredApprovalPolicy> {
        self.policies
            .iter()
            .filter(|policy| policy.tenant_id == *tenant_id && policy.migration_id == *migration_id)
            .max_by_key(|policy| policy.policy_version)
    }

    pub fn grants_for(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        migration_id: &MigrationId,
    ) -> Vec<&GrantRecord> {
        self.grants
            .iter()
            .filter(|grant| {
                grant.tenant_id == *tenant_id
                    && grant.task_id == *task_id
                    && grant.migration_id == *migration_id
            })
            .collect()
    }

    pub fn current_grant_version(&self, tenant_id: &TenantId, migration_id: &MigrationId) -> u64 {
        self.grants
            .iter()
            .filter(|grant| grant.tenant_id == *tenant_id && grant.migration_id == *migration_id)
            .map(|grant| grant.grant_version)
            .max()
            .unwrap_or(1)
    }

    pub fn current_fence(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        attempt_id: &AttemptId,
    ) -> u64 {
        self.attempt_fences
            .iter()
            .find(|fence| {
                fence.tenant_id == *tenant_id
                    && fence.task_id == *task_id
                    && fence.attempt_id == *attempt_id
            })
            .map(|fence| fence.current_fence)
            .unwrap_or(1)
    }

    fn ensure_fence(
        &mut self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        migration_id: &MigrationId,
        attempt_id: &AttemptId,
        execution_epoch: u64,
    ) -> &mut AttemptFence {
        let position = self.attempt_fences.iter().position(|fence| {
            fence.tenant_id == *tenant_id
                && fence.task_id == *task_id
                && fence.attempt_id == *attempt_id
        });
        let index = match position {
            Some(index) => index,
            None => {
                self.attempt_fences.push(AttemptFence {
                    tenant_id: tenant_id.clone(),
                    task_id: task_id.clone(),
                    migration_id: migration_id.clone(),
                    attempt_id: attempt_id.clone(),
                    execution_epoch,
                    current_fence: 1,
                });
                self.attempt_fences.len() - 1
            }
        };
        let fence = &mut self.attempt_fences[index];
        fence.migration_id = migration_id.clone();
        fence.execution_epoch = execution_epoch;
        fence
    }

    pub fn bump_fence(
        &mut self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        migration_id: &MigrationId,
        attempt_id: &AttemptId,
        execution_epoch: u64,
    ) -> u64 {
        let fence = self.ensure_fence(
            tenant_id,
            task_id,
            migration_id,
            attempt_id,
            execution_epoch,
        );
        fence.current_fence = fence.current_fence.saturating_add(1);
        fence.current_fence
    }

    pub fn idempotency_lookup(
        &self,
        tenant_id: &TenantId,
        principal_id: &str,
        operation: &str,
        resource_scope: &str,
        key: &str,
        fingerprint: &str,
    ) -> Result<Option<ApprovalIdempotencyRecord>, ApprovalError> {
        if let Some(existing) = self.idempotency.iter().find(|record| {
            record.tenant_id == *tenant_id
                && record.principal_id == principal_id
                && record.operation == operation
                && record.resource_scope == resource_scope
                && record.key == key
        }) {
            if existing.request_fingerprint != fingerprint {
                return Err(ApprovalError::new(
                    "idempotency_conflict",
                    "idempotency_conflict",
                    "idempotency key conflicts with a different request",
                ));
            }
            return Ok(Some(existing.clone()));
        }
        Ok(None)
    }

    pub fn remember_idempotency(&mut self, record: ApprovalIdempotencyRecord) {
        if !self.idempotency.iter().any(|existing| {
            existing.tenant_id == record.tenant_id
                && existing.principal_id == record.principal_id
                && existing.operation == record.operation
                && existing.resource_scope == record.resource_scope
                && existing.key == record.key
        }) {
            self.idempotency.push(record);
        }
    }

    pub fn cleanup_idempotency(&mut self, now: u64, migration_terminal: bool) {
        if !migration_terminal {
            return;
        }
        self.idempotency
            .retain(|record| now.saturating_sub(record.created_at_unix_ms) < POLICY_DIGEST_RETENTION_MS);
    }

    /// Scoped form of [`Self::cleanup_idempotency`] for wiring into the
    /// authority: removes exactly the records the caller declares
    /// `releasable` (retention elapsed AND the target migration terminal
    /// with no pending approval / live lease) and returns them so the
    /// cleanup can be audited. Records are never removed by age alone.
    pub fn release_idempotency(
        &mut self,
        releasable: impl Fn(&ApprovalIdempotencyRecord) -> bool,
    ) -> Vec<ApprovalIdempotencyRecord> {
        let mut removed = Vec::new();
        self.idempotency.retain(|record| {
            if releasable(record) {
                removed.push(record.clone());
                false
            } else {
                true
            }
        });
        removed
    }

    pub fn active_lease_for_attempt(
        &self,
        tenant_id: &TenantId,
        task_id: &TaskId,
        attempt_id: &AttemptId,
    ) -> Option<&ExecutionLeaseRecord> {
        self.leases.iter().find(|lease| {
            lease.tenant_id == *tenant_id
                && lease.task_id == *task_id
                && lease.attempt_id == *attempt_id
                && lease.state == LeaseState::Active
        })
    }
}

pub fn approval_fingerprint(operation: &str, resource_scope: &str, body: &Value) -> String {
    let envelope = json!({
        "operation": operation,
        "resource_scope": resource_scope,
        "semantic_request_body": body,
    });
    sha256_prefixed(canonical_json(&envelope).as_bytes())
}

pub fn option_fingerprint(option: &ApprovalOption) -> String {
    let value = serde_json::to_value(option).unwrap_or(Value::Null);
    sha256_prefixed(canonical_json(&value).as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionSelection {
    AllowOnce(String),
    NotAutoApproved(&'static str),
}

pub fn evaluate_approval_options(options: &[ApprovalOption]) -> OptionSelection {
    let mut seen = std::collections::BTreeSet::new();
    for option in options {
        if option.option_id.trim().is_empty() || !seen.insert(option.option_id.clone()) {
            return OptionSelection::NotAutoApproved("duplicate_option_id");
        }
    }
    for option in options {
        match option.kind.as_deref() {
            Some(kind) if KNOWN_PERMISSION_KINDS.contains(&kind) => {}
            _ => return OptionSelection::NotAutoApproved("unknown_permission_kind"),
        }
    }
    let allow_once: Vec<&ApprovalOption> = options
        .iter()
        .filter(|option| option.kind.as_deref() == Some("allow_once"))
        .collect();
    match allow_once.len() {
        0 => OptionSelection::NotAutoApproved("auto_grant_no_allow_once"),
        1 => OptionSelection::AllowOnce(allow_once[0].option_id.clone()),
        _ => OptionSelection::NotAutoApproved("multiple_allow_once"),
    }
}

pub fn option_is_allow(options: &[ApprovalOption], option_id: &str) -> bool {
    options.iter().any(|option| {
        option.option_id == option_id
            && matches!(option.kind.as_deref(), Some("allow_once") | Some("allow_always"))
    })
}

pub fn scope_covered_by_grant(scope: &ApprovalScope, grant_scope: &[ApprovalScope]) -> bool {
    grant_scope.iter().any(|allowed| {
        allowed.tool_class == scope.tool_class
            && prefix_covers(
                allowed.logical_path_prefix.as_deref(),
                scope.logical_path_prefix.as_deref(),
            )
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateDecision {
    pub state: &'static str,
    pub reason: Option<&'static str>,
    pub details: Value,
}

impl GateDecision {
    fn approved(option_id: &str) -> Self {
        Self {
            state: "approved",
            reason: None,
            details: json!({"option_id": option_id}),
        }
    }

    fn pending(reason: &'static str, extra: Value) -> Self {
        Self {
            state: "pending",
            reason: Some("not_approved"),
            details: merged(json!({"gate_state": "pending", "gate_reason": reason}), extra),
        }
    }

    fn rejected(state: &'static str, reason: &'static str, details: Value) -> Self {
        Self {
            state,
            reason: Some(reason),
            details: merged(
                json!({"gate_state": state, "gate_reason": reason}),
                details,
            ),
        }
    }
}

fn merged(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    base
}

pub struct RuntimeRequest<'a> {
    pub tenant_id: &'a TenantId,
    pub task_id: &'a TaskId,
    pub migration_id: &'a MigrationId,
    pub attempt_id: &'a AttemptId,
    pub execution_epoch: u64,
    pub grant_version: u64,
    pub policy_version: u64,
    pub policy_digest: &'a str,
    pub scope: &'a ApprovalScope,
    pub options: &'a [ApprovalOption],
    pub now: u64,
}

/// Runtime decision matrix (docs/17 §5.2). Returns gate state/reason and
/// details; does not mutate authoritative state.
pub fn evaluate_runtime_request(
    domain: &ApprovalDomain,
    policy: &StoredApprovalPolicy,
    request: &RuntimeRequest<'_>,
    task_disabled: bool,
    options_changed_after_binding: bool,
) -> GateDecision {
    if task_disabled {
        return GateDecision::rejected(
            "disabled",
            "disabled",
            json!({"policy_denied": false, "denial_kind": "disabled"}),
        );
    }
    // Decisions read the effective policy (declared ∩ ceiling) so a scope the
    // package is silent about still inherits a ceiling's denial/restriction.
    let effective = policy.effective();
    let scope_decision = classify_scope(effective, request.scope);
    if scope_decision == ScopeDecision::Denied {
        let matched_rule = matching_rule(effective, request.scope);
        return GateDecision::rejected(
            "disabled",
            "disabled",
            json!({
                "policy_denied": true,
                "denial_kind": "policy_denied",
                "matched_rule": matched_rule,
                "policy_version": policy.policy_version,
                "policy_digest": policy.policy_digest,
            }),
        );
    }
    if scope_decision == ScopeDecision::Undeclared {
        return GateDecision::rejected(
            "undeclared",
            "undeclared",
            json!({"policy_denied": false, "denial_kind": "undeclared"}),
        );
    }
    let grants = domain.grants_for(
        request.tenant_id,
        request.task_id,
        request.migration_id,
    );
    // Explicit revocation must win over the pending/no-grant classification.
    if let Some(grant) = grants.iter().find(|grant| grant.grant_version == request.grant_version) {
        if grant.state == GrantState::Revoked {
            return GateDecision::rejected("revoked", "revoked", json!({}));
        }
    }
    if options_changed_after_binding {
        return GateDecision::rejected(
            "invalid",
            "fingerprint_changed",
            json!({}),
        );
    }
    if request.policy_version != policy.policy_version
        || request.policy_digest != policy.policy_digest
    {
        return GateDecision::rejected("invalid", "fingerprint_changed", json!({}));
    }
    let Some(grant) = grants.iter().find(|grant| {
        grant.state == GrantState::Redeemed
            && grant.redeemed_attempt_id.as_ref() == Some(request.attempt_id)
            && grant.redeemed_epoch == Some(request.execution_epoch)
    }) else {
        return GateDecision::pending("not_approved", json!({}));
    };
    if grant.tenant_id != *request.tenant_id
        || grant.task_id != *request.task_id
        || grant.migration_id != *request.migration_id
        || grant.policy_version != request.policy_version
        || grant.policy_digest != request.policy_digest
        || grant.grant_version != request.grant_version
        || grant.grant_version != domain.current_grant_version(request.tenant_id, request.migration_id)
        || request.now > grant.expires_at_unix_ms
        || !scope_covered_by_grant(request.scope, &grant.scope)
    {
        if request.now > grant.expires_at_unix_ms {
            return GateDecision::pending("not_approved", json!({"grant_expired": true}));
        }
        if grant.grant_version != domain.current_grant_version(request.tenant_id, request.migration_id)
            || grant.grant_version != request.grant_version
        {
            return GateDecision::rejected("invalid", "fingerprint_changed", json!({}));
        }
        return GateDecision::pending("not_approved", json!({}));
    }
    if !policy.profile_supports_lease_begin {
        return GateDecision::pending(
            "not_approved",
            json!({"audit_reason": "lease_begin_unsupported"}),
        );
    }
    match evaluate_approval_options(request.options) {
        OptionSelection::AllowOnce(option_id) => GateDecision::approved(&option_id),
        OptionSelection::NotAutoApproved(reason) => {
            GateDecision::pending("not_approved", json!({"audit_reason": reason}))
        }
    }
}

fn matching_rule(policy: &ApprovalPolicy, scope: &ApprovalScope) -> Option<Value> {
    policy
        .tools
        .iter()
        .filter(|tool| {
            tool.tool_class == scope.tool_class.as_str()
                && prefix_covers(tool.logical_path_prefix.as_deref(), scope.logical_path_prefix.as_deref())
        })
        .max_by_key(|tool| tool.logical_path_prefix.as_ref().map_or(0, |prefix| prefix.len()))
        .map(|tool| {
            json!({
                "tool_class": tool.tool_class,
                "logical_path_prefix": tool.logical_path_prefix,
            })
        })
}

// ---------------------------------------------------------------------------
// Grant redemption and lease transitions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantReject {
    GrantMissing,
    GrantRevoked,
    GrantExpired,
    GrantNotIssued,
    PolicyDigestMismatch,
    StaleGrantVersion,
    GrantConflict,
}

impl GrantReject {
    pub fn reason(self) -> &'static str {
        match self {
            Self::GrantMissing => "grant_missing",
            Self::GrantRevoked => "grant_revoked",
            Self::GrantExpired => "grant_expired",
            Self::GrantNotIssued => "grant_not_issued",
            Self::PolicyDigestMismatch => "policy_digest_mismatch",
            Self::StaleGrantVersion => "stale_grant_version",
            Self::GrantConflict => "grant_conflict",
        }
    }
}

/// G1-G7 fixed-priority redemption check (docs/17 §4.3/§5.4). On G3 the
/// issued->expired transition is applied to the candidate domain.
pub fn check_grant_redemption(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    migration_id: &MigrationId,
    migration_aborted: bool,
    policy_version: u64,
    policy_digest: &str,
    now: u64,
) -> Result<usize, GrantReject> {
    let indices: Vec<usize> = domain
        .grants
        .iter()
        .enumerate()
        .filter(|(_, grant)| {
            grant.tenant_id == *tenant_id
                && grant.task_id == *task_id
                && grant.migration_id == *migration_id
        })
        .map(|(index, _)| index)
        .collect();
    if indices.is_empty() {
        return Err(GrantReject::GrantMissing);
    }
    let max_version = indices
        .iter()
        .map(|index| domain.grants[*index].grant_version)
        .max()
        .unwrap_or(1);
    // Pick the unique current-generation grant candidate.
    let candidate_indices: Vec<usize> = indices
        .iter()
        .copied()
        .filter(|index| domain.grants[*index].grant_version == max_version)
        .collect();
    if candidate_indices.len() > 1 {
        return Err(GrantReject::GrantConflict);
    }
    let index = candidate_indices[0];
    let grant = &domain.grants[index];
    if migration_aborted || grant.state == GrantState::Revoked {
        return Err(GrantReject::GrantRevoked);
    }
    if grant.state == GrantState::Expired || now > grant.expires_at_unix_ms {
        if grant.state == GrantState::Issued {
            let grant = &mut domain.grants[index];
            let _ = transition_grant(grant, GrantState::Expired, Some("expired"));
        }
        return Err(GrantReject::GrantExpired);
    }
    if grant.state != GrantState::Issued {
        return Err(GrantReject::GrantNotIssued);
    }
    if grant.policy_version != policy_version || grant.policy_digest != policy_digest {
        return Err(GrantReject::PolicyDigestMismatch);
    }
    let current_version = domain.current_grant_version(tenant_id, migration_id);
    if grant.grant_version != current_version {
        return Err(GrantReject::StaleGrantVersion);
    }
    let non_terminal = indices
        .iter()
        .filter(|index| !domain.grants[**index].state.is_terminal())
        .count();
    if non_terminal > 1 {
        return Err(GrantReject::GrantConflict);
    }
    Ok(index)
}

pub fn redeem_grant(
    domain: &mut ApprovalDomain,
    index: usize,
    attempt_id: &AttemptId,
    epoch: u64,
    now: u64,
) -> Result<(), ApprovalError> {
    let grant = &mut domain.grants[index];
    transition_grant(grant, GrantState::Redeemed, None)?;
    grant.redeemed_attempt_id = Some(attempt_id.clone());
    grant.redeemed_epoch = Some(epoch);
    grant.redeemed_at_unix_ms = Some(now);
    Ok(())
}

#[derive(Clone, Debug)]
pub struct LeaseIssueInput<'a> {
    pub lease_id: String,
    pub tenant_id: &'a TenantId,
    pub task_id: &'a TaskId,
    pub migration_id: &'a MigrationId,
    pub attempt_id: &'a AttemptId,
    pub execution_epoch: u64,
    pub approval_id: &'a ApprovalId,
    pub decision_kind: DecisionKind,
    pub grant_id: Option<String>,
    pub grant_version: u64,
    pub policy_version: u64,
    pub policy_digest: &'a str,
    pub option: &'a ApprovalOption,
    pub lease_scope: &'a ApprovalScope,
    pub now: u64,
    pub ttl_ms: u64,
}

pub fn issue_lease(
    domain: &mut ApprovalDomain,
    input: LeaseIssueInput<'_>,
) -> Result<ExecutionLeaseRecord, ApprovalError> {
    if let Some(active) = domain.active_lease_for_attempt(
        input.tenant_id,
        input.task_id,
        input.attempt_id,
    ) {
        return Err(ApprovalError::new(
            "lease_conflict",
            "lease_conflict",
            format!("attempt already has active lease {}", active.lease_id),
        ));
    }
    let fence_token = domain
        .ensure_fence(
            input.tenant_id,
            input.task_id,
            input.migration_id,
            input.attempt_id,
            input.execution_epoch,
        )
        .current_fence;
    let lease = ExecutionLeaseRecord {
        lease_id: input.lease_id,
        tenant_id: input.tenant_id.clone(),
        task_id: input.task_id.clone(),
        migration_id: input.migration_id.clone(),
        attempt_id: input.attempt_id.clone(),
        execution_epoch: input.execution_epoch,
        approval_id: input.approval_id.clone(),
        decision_kind: input.decision_kind,
        grant_id: input.grant_id,
        grant_version: input.grant_version,
        policy_version: input.policy_version,
        policy_digest: input.policy_digest.to_owned(),
        option_id: input.option.option_id.clone(),
        option_fingerprint: option_fingerprint(input.option),
        lease_scope: input.lease_scope.clone(),
        fence_token,
        state: LeaseState::Issued,
        issued_at_unix_ms: input.now,
        expires_at_unix_ms: input.now.saturating_add(input.ttl_ms),
        begun_at_unix_ms: None,
        settled_at_unix_ms: None,
        settlement: None,
        revoke_requested_at_unix_ms: None,
        outstanding_timeout_at_unix_ms: None,
        unknown_effect_review_id: None,
    };
    domain.leases.push(lease.clone());
    Ok(lease)
}

#[derive(Clone, Debug)]
pub struct BeginLeaseInput<'a> {
    pub tenant_id: &'a TenantId,
    pub task_id: &'a TaskId,
    pub attempt_id: &'a AttemptId,
    pub execution_epoch: u64,
    pub lease_id: &'a str,
    pub fence_token: u64,
    pub now: u64,
    pub profile_supports_lease_begin: bool,
}

pub fn begin_lease(
    domain: &mut ApprovalDomain,
    input: BeginLeaseInput<'_>,
) -> Result<ExecutionLeaseRecord, ApprovalError> {
    let Some(index) = domain.leases.iter().position(|lease| {
        lease.tenant_id == *input.tenant_id
            && lease.task_id == *input.task_id
            && lease.attempt_id == *input.attempt_id
            && lease.execution_epoch == input.execution_epoch
            && lease.lease_id == input.lease_id
    }) else {
        return Err(ApprovalError::new(
            "lease_not_found",
            "lease_not_found",
            "execution lease not found for current owner",
        ));
    };
    if !input.profile_supports_lease_begin {
        return Err(ApprovalError::new(
            "lease_begin_unsupported",
            "lease_begin_unsupported",
            "profile does not support pre-effect lease.begin",
        ));
    }
    let lease_state = domain.leases[index].state;
    if lease_state == LeaseState::Revoked {
        return Err(ApprovalError::new(
            "lease_revoked",
            "lease_revoked",
            "execution lease was revoked",
        ));
    }
    if lease_state == LeaseState::Expired {
        return Err(ApprovalError::new(
            "lease_expired",
            "lease_expired",
            "execution lease expired",
        ));
    }
    if lease_state != LeaseState::Issued {
        return Err(ApprovalError::new(
            "lease_not_issued",
            "lease_not_issued",
            format!("execution lease is {}", lease_state.as_str()),
        ));
    }
    if input.now > domain.leases[index].expires_at_unix_ms {
        let lease = &mut domain.leases[index];
        transition_lease(lease, LeaseState::Expired)?;
        return Err(ApprovalError::new(
            "lease_expired",
            "lease_expired",
            "execution lease expired before begin",
        ));
    }
    let lease_fence = domain.leases[index].fence_token;
    let current_fence = domain.current_fence(
        input.tenant_id,
        input.task_id,
        input.attempt_id,
    );
    if input.fence_token != lease_fence || lease_fence != current_fence {
        return Err(ApprovalError::new(
            "fence_mismatch",
            "fence_mismatch",
            format!(
                "execution lease fence {lease_fence} / request {} does not match current fence {current_fence}",
                input.fence_token
            ),
        ));
    }
    // Verify the bound grant is still valid for this attempt (explicit runtime binding).
    let (grant_id, grant_version, policy_version, policy_digest) = {
        let lease = &domain.leases[index];
        (
            lease.grant_id.clone(),
            lease.grant_version,
            lease.policy_version,
            lease.policy_digest.clone(),
        )
    };
    if let Some(grant_id) = &grant_id {
        let Some(grant) = domain
            .grants
            .iter()
            .find(|grant| {
                grant.grant_id == *grant_id
                    && grant.tenant_id == *input.tenant_id
                    && grant.task_id == *input.task_id
            })
            .cloned()
        else {
            return Err(ApprovalError::new(
                "grant_missing",
                "grant_missing",
                "bound grant not found",
            ));
        };
        if grant.state == GrantState::Revoked {
            return Err(ApprovalError::new(
                "lease_revoked",
                "grant_revoked",
                "bound grant was revoked",
            ));
        }
        if grant.state != GrantState::Redeemed
            || grant.redeemed_attempt_id.as_ref() != Some(input.attempt_id)
            || grant.redeemed_epoch != Some(input.execution_epoch)
            || grant.policy_version != policy_version
            || grant.policy_digest != policy_digest
            || grant.grant_version != grant_version
            || grant.grant_version
                != domain.current_grant_version(input.tenant_id, &domain.leases[index].migration_id)
        {
            return Err(ApprovalError::new(
                "fence_mismatch",
                "fingerprint_changed",
                "bound grant binding does not match lease attempt/epoch/policy/generation",
            ));
        }
        if input.now > grant.expires_at_unix_ms {
            return Err(ApprovalError::new(
                "lease_expired",
                "grant_expired",
                "bound grant expired before lease begin",
            ));
        }
    }
    if let Some(active) = domain
        .active_lease_for_attempt(input.tenant_id, input.task_id, input.attempt_id)
        .filter(|active| active.lease_id != input.lease_id)
        .cloned()
    {
        return Err(ApprovalError::new(
            "lease_conflict",
            "lease_conflict",
            format!("attempt already has active lease {}", active.lease_id),
        ));
    }
    let lease = &mut domain.leases[index];
    transition_lease(lease, LeaseState::Active)?;
    lease.begun_at_unix_ms = Some(input.now);
    Ok(lease.clone())
}

pub fn settle_lease(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    attempt_id: &AttemptId,
    execution_epoch: u64,
    lease_id: &str,
    fence_token: u64,
    settlement: Settlement,
    now: u64,
) -> Result<ExecutionLeaseRecord, ApprovalError> {
    let Some(index) = domain.leases.iter().position(|lease| {
        lease.tenant_id == *tenant_id
            && lease.task_id == *task_id
            && lease.attempt_id == *attempt_id
            && lease.execution_epoch == execution_epoch
            && lease.lease_id == lease_id
    }) else {
        return Err(ApprovalError::new(
            "lease_not_found",
            "lease_not_found",
            "execution lease not found for current owner",
        ));
    };
    if domain.leases[index].fence_token != fence_token {
        return Err(ApprovalError::new(
            "fence_mismatch",
            "fence_mismatch",
            "settle fence_token does not match immutable lease fence_token",
        ));
    }
    match domain.leases[index].state {
        LeaseState::Active => {}
        LeaseState::Settled => {
            if domain.leases[index].settlement == Some(settlement) {
                return Ok(domain.leases[index].clone());
            }
            return Err(ApprovalError::new(
                "settlement_conflict",
                "settlement_conflict",
                "lease already settled with a different result",
            ));
        }
        other => {
            return Err(ApprovalError::new(
                "lease_not_active",
                "lease_not_active",
                format!("lease is {}", other.as_str()),
            ));
        }
    }
    let lease = &mut domain.leases[index];
    transition_lease(lease, LeaseState::Settled)?;
    lease.settlement = Some(settlement);
    lease.settled_at_unix_ms = Some(now);
    // Settle exception: the active lease is settled with its immutable
    // fence_token even if current_fence advanced (revocation/expiry).
    let barrier_ids: Vec<usize> = domain
        .barriers
        .iter()
        .enumerate()
        .filter(|(_, barrier)| {
            barrier.tenant_id == *tenant_id
                && barrier.task_id == *task_id
                && barrier.attempt_id == *attempt_id
                && barrier.pending_lease_ids.iter().any(|id| id == lease_id)
        })
        .map(|(index, _)| index)
        .collect();
    for barrier_index in barrier_ids {
        let barrier = &mut domain.barriers[barrier_index];
        barrier.pending_lease_ids.retain(|id| id != lease_id);
        if barrier.state == BarrierState::Draining && barrier.pending_lease_ids.is_empty() {
            transition_barrier(barrier, BarrierState::Drained)?;
        }
    }
    Ok(domain.leases[index].clone())
}

pub fn effective_barriers(
    domain: &ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    attempt_id: &AttemptId,
) -> Vec<RevocationBarrier> {
    domain
        .barriers
        .iter()
        .filter(|barrier| {
            barrier.tenant_id == *tenant_id
                && barrier.task_id == *task_id
                && barrier.attempt_id == *attempt_id
        })
        .cloned()
        .collect()
}

pub struct RevokeAttemptInput<'a> {
    pub tenant_id: &'a TenantId,
    pub task_id: &'a TaskId,
    pub migration_id: &'a MigrationId,
    pub attempt_id: &'a AttemptId,
    pub execution_epoch: u64,
    pub triggered_by: String,
    pub issued_target: LeaseState,
    pub barrier_id: String,
    pub now: u64,
    pub barrier_timeout_ms: u64,
}

/// Atomically advances the attempt fence, revokes/expires issued leases and
/// records active leases as outstanding decisions on a revocation barrier.
pub fn revoke_attempt_authority(
    domain: &mut ApprovalDomain,
    input: RevokeAttemptInput<'_>,
) -> Result<Vec<RevocationBarrier>, ApprovalError> {
    let new_fence = domain.bump_fence(
        input.tenant_id,
        input.task_id,
        input.migration_id,
        input.attempt_id,
        input.execution_epoch,
    );
    let mut active_ids = Vec::new();
    let lease_indices: Vec<usize> = domain
        .leases
        .iter()
        .enumerate()
        .filter(|(_, lease)| {
            lease.tenant_id == *input.tenant_id
                && lease.task_id == *input.task_id
                && lease.attempt_id == *input.attempt_id
        })
        .map(|(index, _)| index)
        .collect();
    for index in lease_indices {
        let state = domain.leases[index].state;
        match state {
            LeaseState::Issued => {
                let target = if input.issued_target == LeaseState::Revoked {
                    LeaseState::Revoked
                } else {
                    LeaseState::Expired
                };
                transition_lease(&mut domain.leases[index], target)?;
                domain.leases[index].revoke_requested_at_unix_ms = Some(input.now);
            }
            LeaseState::Active => {
                if domain.leases[index].revoke_requested_at_unix_ms.is_none() {
                    domain.leases[index].revoke_requested_at_unix_ms = Some(input.now);
                }
                if domain.leases[index].outstanding_timeout_at_unix_ms.is_none() {
                    domain.leases[index].outstanding_timeout_at_unix_ms =
                        Some(input.now.saturating_add(input.barrier_timeout_ms));
                }
                active_ids.push(domain.leases[index].lease_id.clone());
            }
            _ => {}
        }
    }
    let barrier = RevocationBarrier {
        barrier_id: input.barrier_id,
        tenant_id: input.tenant_id.clone(),
        task_id: input.task_id.clone(),
        migration_id: input.migration_id.clone(),
        attempt_id: input.attempt_id.clone(),
        triggered_by: input.triggered_by,
        fence_at_trigger: new_fence,
        state: if active_ids.is_empty() {
            BarrierState::Drained
        } else {
            BarrierState::Draining
        },
        pending_lease_ids: active_ids,
        started_at_unix_ms: input.now,
        deadline_unix_ms: input.now.saturating_add(input.barrier_timeout_ms),
        unknown_effect_review_ids: Vec::new(),
    };
    domain.barriers.push(barrier.clone());
    Ok(vec![barrier])
}

/// Escalate timed-out active leases to unknown-effect review and roll any
/// draining barriers to drained / unknown_effect_escalated. Scoped to one
/// tenant/task so one tenant's sweep never mutates or reveals another's state.
pub fn escalate_lease_timeouts(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    now: u64,
) -> Vec<String> {
    let mut review_ids = Vec::new();
    let lease_count = domain.leases.len();
    for index in 0..lease_count {
        if domain.leases[index].tenant_id != *tenant_id
            || domain.leases[index].task_id != *task_id
            || domain.leases[index].state != LeaseState::Active
        {
            continue;
        }
        let timed_out = now > domain.leases[index].expires_at_unix_ms
            || domain.leases[index]
                .outstanding_timeout_at_unix_ms
                .is_some_and(|deadline| now >= deadline);
        if !timed_out {
            continue;
        }
        let review_id = format!("uer_{}", domain.leases[index].lease_id);
        if transition_lease(&mut domain.leases[index], LeaseState::Expired).is_ok() {
            domain.leases[index].unknown_effect_review_id = Some(review_id.clone());
            review_ids.push(review_id);
        }
    }
    for barrier_index in 0..domain.barriers.len() {
        if domain.barriers[barrier_index].tenant_id != *tenant_id
            || domain.barriers[barrier_index].task_id != *task_id
            || domain.barriers[barrier_index].state != BarrierState::Draining
        {
            continue;
        }
        let pending = domain.barriers[barrier_index].pending_lease_ids.clone();
        let mut escalated = false;
        let mut remaining = Vec::new();
        for lease_id in pending {
            let lease = domain
                .leases
                .iter()
                .find(|lease| lease.lease_id == lease_id);
            match lease {
                Some(lease) if lease.state == LeaseState::Settled => {}
                Some(lease) if lease.state == LeaseState::Active => {
                    if now >= domain.barriers[barrier_index].deadline_unix_ms {
                        let review_id = format!("uer_{lease_id}");
                        let lease_index = domain
                            .leases
                            .iter()
                            .position(|candidate| candidate.lease_id == lease_id)
                            .unwrap();
                        if transition_lease(&mut domain.leases[lease_index], LeaseState::Expired).is_ok() {
                            domain.leases[lease_index].unknown_effect_review_id = Some(review_id.clone());
                            if !review_ids.contains(&review_id) {
                                review_ids.push(review_id.clone());
                            }
                            domain.barriers[barrier_index]
                                .unknown_effect_review_ids
                                .push(review_id);
                        }
                        escalated = true;
                    } else {
                        remaining.push(lease_id);
                    }
                }
                Some(lease)
                    if lease.state == LeaseState::Expired
                        && lease.unknown_effect_review_id.is_some() =>
                {
                    let review_id = lease.unknown_effect_review_id.clone().unwrap();
                    if !domain.barriers[barrier_index]
                        .unknown_effect_review_ids
                        .contains(&review_id)
                    {
                        domain.barriers[barrier_index]
                            .unknown_effect_review_ids
                            .push(review_id);
                    }
                    escalated = true;
                }
                _ => {}
            }
        }
        domain.barriers[barrier_index].pending_lease_ids = remaining;
        if escalated {
            let _ = transition_barrier(
                &mut domain.barriers[barrier_index],
                BarrierState::UnknownEffectEscalated,
            );
        } else if domain.barriers[barrier_index].pending_lease_ids.is_empty() {
            let _ = transition_barrier(
                &mut domain.barriers[barrier_index],
                BarrierState::Drained,
            );
        }
    }
    review_ids
}

pub struct GrantExpiryResult {
    pub expired_grants: Vec<String>,
    pub barriers: Vec<RevocationBarrier>,
}

/// Apply "now > expires_at" to all non-terminal grants of a migration.
/// Issued -> expired directly; redeemed -> expired with fence advance and
/// issued lease revocation. All transitions go through transition_grant and
/// transition_lease.
pub fn expire_due_grants(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    migration_id: &MigrationId,
    now: u64,
    barrier_id: &str,
) -> Result<GrantExpiryResult, ApprovalError> {
    let indices: Vec<usize> = domain
        .grants
        .iter()
        .enumerate()
        .filter(|(_, grant)| {
            grant.tenant_id == *tenant_id
                && grant.task_id == *task_id
                && grant.migration_id == *migration_id
                && !grant.state.is_terminal()
                && now > grant.expires_at_unix_ms
        })
        .map(|(index, _)| index)
        .collect();
    let mut expired_grants = Vec::new();
    let mut redeemed: Option<(AttemptId, u64)> = None;
    for index in indices {
        let state = domain.grants[index].state;
        if state == GrantState::Redeemed {
            redeemed = Some((
                domain.grants[index]
                    .redeemed_attempt_id
                    .clone()
                    .unwrap_or_else(|| AttemptId::try_from("unknown".to_owned()).unwrap()),
                domain.grants[index].redeemed_epoch.unwrap_or(0),
            ));
        }
        transition_grant(&mut domain.grants[index], GrantState::Expired, Some("expired"))?;
        expired_grants.push(domain.grants[index].grant_id.clone());
    }
    let mut barriers = Vec::new();
    if let Some((attempt_id, execution_epoch)) = redeemed {
        barriers = revoke_attempt_authority(
            domain,
            RevokeAttemptInput {
                tenant_id,
                task_id,
                migration_id,
                attempt_id: &attempt_id,
                execution_epoch,
                triggered_by: "grant_expired".to_owned(),
                issued_target: LeaseState::Expired,
                barrier_id: barrier_id.to_owned(),
                now,
                barrier_timeout_ms: BARRIER_DEFAULT_TIMEOUT_MS,
            },
        )?;
    }
    Ok(GrantExpiryResult {
        expired_grants,
        barriers,
    })
}

/// Expire issued leases whose TTL elapsed. Active leases are handled by
/// escalate_lease_timeouts (unknown-effect semantics, never silently dropped).
pub fn expire_due_issued_leases(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    now: u64,
) -> Vec<String> {
    let mut expired = Vec::new();
    for lease in domain.leases.iter_mut() {
        if lease.tenant_id == *tenant_id
            && lease.task_id == *task_id
            && lease.state == LeaseState::Issued
            && now > lease.expires_at_unix_ms
        {
            if transition_lease(lease, LeaseState::Expired).is_ok() {
                expired.push(lease.lease_id.clone());
            }
        }
    }
    expired
}

/// Apply grant revocation / policy tightening / expiry to all grants and to
/// any redeemed attempt (incrementing fence and handling issued/active leases).
pub fn revoke_grants_for_migration(
    domain: &mut ApprovalDomain,
    tenant_id: &TenantId,
    task_id: &TaskId,
    migration_id: &MigrationId,
    current_attempt_id: Option<&AttemptId>,
    current_epoch: Option<u64>,
    triggered_by: &str,
    target_grant_state: GrantState,
    reason: &str,
    now: u64,
    barrier_id: &str,
) -> Result<Vec<RevocationBarrier>, ApprovalError> {
    let mut barriers = Vec::new();
    let indices: Vec<usize> = domain
        .grants
        .iter()
        .enumerate()
        .filter(|(_, grant)| {
            grant.tenant_id == *tenant_id && grant.migration_id == *migration_id
        })
        .map(|(index, _)| index)
        .collect();
    let mut redeemed_attempt: Option<(AttemptId, u64)> = None;
    for index in indices {
        let state = domain.grants[index].state;
        if state.is_terminal() {
            continue;
        }
        if state == GrantState::Redeemed && target_grant_state == GrantState::Expired {
            transition_grant(&mut domain.grants[index], GrantState::Expired, Some(reason))?;
            if let (Some(attempt), Some(epoch)) = (
                domain.grants[index].redeemed_attempt_id.clone(),
                domain.grants[index].redeemed_epoch,
            ) {
                redeemed_attempt = Some((attempt, epoch));
            }
        } else if matches!(state, GrantState::Issued | GrantState::Redeemed) {
            transition_grant(&mut domain.grants[index], target_grant_state.clone(), Some(reason))?;
            if state == GrantState::Redeemed {
                if let (Some(attempt), Some(epoch)) = (
                    domain.grants[index].redeemed_attempt_id.clone(),
                    domain.grants[index].redeemed_epoch,
                ) {
                    redeemed_attempt = Some((attempt, epoch));
                }
            }
        }
    }
    let attempt = current_attempt_id
        .cloned()
        .or_else(|| redeemed_attempt.as_ref().map(|(attempt, _)| attempt.clone()));
    let epoch = current_epoch.or_else(|| redeemed_attempt.as_ref().map(|(_, epoch)| *epoch));
    if let (Some(attempt), Some(epoch)) = (attempt, epoch) {
        let issued_target = if target_grant_state == GrantState::Expired {
            LeaseState::Expired
        } else {
            LeaseState::Revoked
        };
        barriers = revoke_attempt_authority(
            domain,
            RevokeAttemptInput {
                tenant_id,
                task_id,
                migration_id,
                attempt_id: &attempt,
                execution_epoch: epoch,
                triggered_by: triggered_by.to_owned(),
                issued_target,
                barrier_id: barrier_id.to_owned(),
                now,
                barrier_timeout_ms: BARRIER_DEFAULT_TIMEOUT_MS,
            },
        )?;
    }
    Ok(barriers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Barrier, Mutex};

    fn tenant() -> TenantId {
        TenantId::new("tenant-a").unwrap()
    }

    fn task() -> TaskId {
        TaskId::new("task-a").unwrap()
    }

    fn migration() -> MigrationId {
        MigrationId::new("mig-a").unwrap()
    }

    fn attempt() -> AttemptId {
        AttemptId::new("attempt-a").unwrap()
    }

    fn approval() -> ApprovalId {
        ApprovalId::new("approval-a").unwrap()
    }

    fn tool_class(value: &str) -> evoremote_protocol::ToolClass {
        evoremote_protocol::ToolClass::new(value).unwrap()
    }

    fn scope(tool: &str, prefix: Option<&str>) -> ApprovalScope {
        ApprovalScope {
            tool_class: tool_class(tool),
            logical_path_prefix: prefix.map(str::to_owned),
        }
    }

    fn sample_policy() -> ApprovalPolicy {
        let bytes = br#"{
            "schema_version": 1,
            "default_decision": "require_approval",
            "tools": [
                {"tool_class": "terminal", "logical_path_prefix": null, "decision": "pre_grantable"},
                {"tool_class": "browser", "logical_path_prefix": null, "decision": "requires_approval"},
                {"tool_class": "network", "logical_path_prefix": null, "decision": "denied"}
            ],
            "network": {
                "egress_profile_id": "opencode-v1-m1-isolated",
                "egress_policy_digest": "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871"
            },
            "grant_policy": {"max_ttl_seconds": 3600},
            "resources": {"max_wall_clock_seconds": 3600, "max_tool_calls": 100}
        }"#;
        parse_bounded_policy(bytes).expect("sample policy")
    }

    fn stored_policy(supports: bool) -> StoredApprovalPolicy {
        let policy = sample_policy();
        let digest = policy_digest(&policy).unwrap();
        StoredApprovalPolicy {
            tenant_id: tenant(),
            task_id: task(),
            migration_id: migration(),
            policy_version: 2,
            policy_digest: digest,
            policy,
            effective_policy: None,
            effective_policy_digest: None,
            ceiling_sources: Vec::new(),
            profile_supports_lease_begin: supports,
            registered_at_unix_ms: 1,
        }
    }

    fn grant_record(state: GrantState, version: u64) -> GrantRecord {
        GrantRecord {
            grant_id: "grant-a".to_owned(),
            tenant_id: tenant(),
            task_id: task(),
            migration_id: migration(),
            policy_version: 2,
            policy_digest: policy_digest(&sample_policy()).unwrap(),
            grant_version: version,
            scope: vec![scope("terminal", None)],
            issued_by: "device".to_owned(),
            issued_at_unix_ms: 1,
            expires_at_unix_ms: 100_000,
            state,
            redeemed_attempt_id: Some(attempt()),
            redeemed_epoch: Some(2),
            redeemed_at_unix_ms: Some(2),
            terminal_reason: None,
        }
    }

    fn option(id: &str, kind: Option<&str>) -> ApprovalOption {
        ApprovalOption {
            option_id: id.to_owned(),
            label: id.to_owned(),
            kind: kind.map(str::to_owned),
        }
    }

    fn lease_record(lease_id: &str, state: LeaseState, fence: u64) -> ExecutionLeaseRecord {
        ExecutionLeaseRecord {
            lease_id: lease_id.to_owned(),
            tenant_id: tenant(),
            task_id: task(),
            migration_id: migration(),
            attempt_id: attempt(),
            execution_epoch: 2,
            approval_id: approval(),
            decision_kind: DecisionKind::AutoApproved,
            grant_id: Some("grant-a".to_owned()),
            grant_version: 2,
            policy_version: 2,
            policy_digest: policy_digest(&sample_policy()).unwrap(),
            option_id: "approve".to_owned(),
            option_fingerprint: option_fingerprint(&option("approve", Some("allow_once"))),
            lease_scope: scope("terminal", None),
            fence_token: fence,
            state,
            issued_at_unix_ms: 1,
            expires_at_unix_ms: 100_000,
            begun_at_unix_ms: None,
            settled_at_unix_ms: None,
            settlement: None,
            revoke_requested_at_unix_ms: None,
            outstanding_timeout_at_unix_ms: None,
            unknown_effect_review_id: None,
        }
    }

    fn barrier_record(state: BarrierState, pending: Vec<&str>) -> RevocationBarrier {
        RevocationBarrier {
            barrier_id: "barrier-a".to_owned(),
            tenant_id: tenant(),
            task_id: task(),
            migration_id: migration(),
            attempt_id: attempt(),
            triggered_by: "test".to_owned(),
            fence_at_trigger: 2,
            state,
            pending_lease_ids: pending.into_iter().map(str::to_owned).collect(),
            started_at_unix_ms: 1,
            deadline_unix_ms: 10_000,
            unknown_effect_review_ids: Vec::new(),
        }
    }

    fn issue_input<'a>(
        lease_id: &'a str,
        approval_id: &'a ApprovalId,
        grant: &'a GrantRecord,
        option: &'a ApprovalOption,
        lease_scope: &'a ApprovalScope,
    ) -> LeaseIssueInput<'a> {
        LeaseIssueInput {
            lease_id: lease_id.to_owned(),
            tenant_id: &grant.tenant_id,
            task_id: &grant.task_id,
            migration_id: &grant.migration_id,
            attempt_id: grant.redeemed_attempt_id.as_ref().unwrap(),
            execution_epoch: grant.redeemed_epoch.unwrap(),
            approval_id,
            decision_kind: DecisionKind::AutoApproved,
            grant_id: Some(grant.grant_id.clone()),
            grant_version: grant.grant_version,
            policy_version: grant.policy_version,
            policy_digest: &grant.policy_digest,
            option,
            lease_scope,
            now: 1_000,
            ttl_ms: 1_000_000,
        }
    }

    #[test]
    fn state_transition_tables_reject_illegal_edges_without_mutation() {
        let mut grant = grant_record(GrantState::Issued, 2);
        assert!(transition_grant(&mut grant, GrantState::Redeemed, None).is_ok());
        assert!(transition_grant(&mut grant, GrantState::Redeemed, None).is_err());
        assert!(transition_grant(&mut grant, GrantState::Revoked, Some("policy_superseded")).is_ok());
        let terminal = grant.clone();
        for target in [GrantState::Issued, GrantState::Redeemed, GrantState::Expired, GrantState::Revoked] {
            assert!(transition_grant(&mut grant, target, Some("late")).is_err());
            assert_eq!(grant, terminal);
        }

        let mut lease = lease_record("lease-a", LeaseState::Issued, 1);
        assert!(transition_lease(&mut lease, LeaseState::Active).is_ok());
        assert!(transition_lease(&mut lease, LeaseState::Revoked).is_err());
        assert!(transition_lease(&mut lease, LeaseState::Settled).is_ok());
        let settled = lease.clone();
        for target in [
            LeaseState::Issued,
            LeaseState::Active,
            LeaseState::Cancelled,
            LeaseState::Revoked,
            LeaseState::Expired,
            LeaseState::Settled,
        ] {
            assert!(transition_lease(&mut lease, target).is_err());
            assert_eq!(lease, settled);
        }

        let mut barrier = barrier_record(BarrierState::Draining, vec!["lease-a"]);
        assert!(transition_barrier(&mut barrier, BarrierState::Drained).is_ok());
        let drained = barrier.clone();
        for target in [
            BarrierState::Draining,
            BarrierState::Drained,
            BarrierState::UnknownEffectEscalated,
        ] {
            assert!(transition_barrier(&mut barrier, target).is_err());
            assert_eq!(barrier, drained);
        }
    }

    #[test]
    fn runtime_decision_matrix_distinguishes_disabled_undeclared_denied_revoked_fingerprint_pending() {
        let policy = stored_policy(true);
        let domain = ApprovalDomain::default();
        let options = vec![option("approve", Some("allow_once")), option("reject", Some("reject_once"))];
        let terminal = scope("terminal", None);
        let base = RuntimeRequest {
            tenant_id: &tenant(),
            task_id: &task(),
            migration_id: &migration(),
            attempt_id: &attempt(),
            execution_epoch: 2,
            grant_version: 2,
            policy_version: policy.policy_version,
            policy_digest: &policy.policy_digest,
            scope: &terminal,
            options: &options,
            now: 2_000,
        };

        let disabled = evaluate_runtime_request(&domain, &policy, &base, true, false);
        assert_eq!((disabled.state, disabled.reason), ("disabled", Some("disabled")));
        assert_eq!(disabled.details["policy_denied"], false);
        assert_eq!(disabled.details["denial_kind"], "disabled");

        let network = scope("network", None);
        let denied = evaluate_runtime_request(
            &domain,
            &policy,
            &RuntimeRequest { scope: &network, ..base },
            false,
            false,
        );
        assert_eq!((denied.state, denied.reason), ("disabled", Some("disabled")));
        assert_eq!(denied.details["policy_denied"], true);
        assert_eq!(denied.details["denial_kind"], "policy_denied");
        assert_eq!(denied.details["matched_rule"]["tool_class"], "network");
        assert_eq!(denied.details["policy_version"], 2);
        assert_eq!(denied.details["policy_digest"], policy.policy_digest.as_str());

        let undeclared_scope = scope("unknown_tool", None);
        let undeclared = evaluate_runtime_request(
            &domain,
            &policy,
            &RuntimeRequest { scope: &undeclared_scope, ..base },
            false,
            false,
        );
        assert_eq!(
            (undeclared.state, undeclared.reason),
            ("undeclared", Some("undeclared"))
        );
        assert_eq!(undeclared.details["policy_denied"], false);
        assert_eq!(undeclared.details["denial_kind"], "undeclared");

        let no_grant = evaluate_runtime_request(&domain, &policy, &base, false, false);
        assert_eq!(no_grant.state, "pending");
        assert_eq!(no_grant.details["gate_reason"], "not_approved");

        let mut revoked_domain = ApprovalDomain::default();
        revoked_domain.grants.push(grant_record(GrantState::Revoked, 2));
        let revoked = evaluate_runtime_request(&revoked_domain, &policy, &base, false, true);
        assert_eq!((revoked.state, revoked.reason), ("revoked", Some("revoked")));

        let fingerprint = evaluate_runtime_request(&domain, &policy, &base, false, true);
        assert_eq!(
            (fingerprint.state, fingerprint.reason),
            ("invalid", Some("fingerprint_changed"))
        );
        let stale_digest = evaluate_runtime_request(
            &domain,
            &policy,
            &RuntimeRequest { policy_digest: "sha256:deadbeef", ..base },
            false,
            false,
        );
        assert_eq!(
            (stale_digest.state, stale_digest.reason),
            ("invalid", Some("fingerprint_changed"))
        );

        let mut redeemed = ApprovalDomain::default();
        redeemed.grants.push(grant_record(GrantState::Redeemed, 2));
        let wrong_attempt = AttemptId::new("attempt-other").unwrap();
        let pending_wrong_attempt = evaluate_runtime_request(
            &redeemed,
            &policy,
            &RuntimeRequest { attempt_id: &wrong_attempt, ..base },
            false,
            false,
        );
        assert_eq!(pending_wrong_attempt.state, "pending");
        assert_eq!(pending_wrong_attempt.details["gate_reason"], "not_approved");

        let expired = evaluate_runtime_request(
            &redeemed,
            &policy,
            &RuntimeRequest { now: 200_000, ..base },
            false,
            false,
        );
        assert_eq!(expired.state, "pending");
        assert_eq!(expired.details["gate_reason"], "not_approved");
        assert_eq!(expired.details["grant_expired"], true);

        let mut unsupported = redeemed.clone();
        let unsupported_policy = stored_policy(false);
        let unsupported_decision = evaluate_runtime_request(
            &unsupported,
            &unsupported_policy,
            &base,
            false,
            false,
        );
        assert_eq!(unsupported_decision.state, "pending");
        assert_eq!(unsupported_decision.details["audit_reason"], "lease_begin_unsupported");

        unsupported.grants[0].scope = vec![scope("terminal", None)];
        let browser = scope("browser", None);
        let out_of_grant = evaluate_runtime_request(
            &unsupported,
            &policy,
            &RuntimeRequest { scope: &browser, ..base },
            false,
            false,
        );
        assert_eq!(out_of_grant.state, "pending");

        let approved = evaluate_runtime_request(&redeemed, &policy, &base, false, false);
        assert_eq!(approved.state, "approved");
        assert_eq!(approved.details["option_id"], "approve");
    }

    #[test]
    fn option_selection_requires_exactly_one_known_allow_once_and_unique_ids() {
        assert_eq!(
            evaluate_approval_options(&[
                option("approve", Some("allow_once")),
                option("always", Some("allow_always")),
                option("reject", Some("reject_always")),
            ]),
            OptionSelection::AllowOnce("approve".to_owned())
        );
        assert_eq!(
            evaluate_approval_options(&[option("only", Some("allow_always"))]),
            OptionSelection::NotAutoApproved("auto_grant_no_allow_once")
        );
        assert_eq!(
            evaluate_approval_options(&[option("a", Some("allow_once")), option("b", Some("allow_once"))]),
            OptionSelection::NotAutoApproved("multiple_allow_once")
        );
        assert_eq!(
            evaluate_approval_options(&[option("a", Some("allow_once")), option("a", Some("reject_once"))]),
            OptionSelection::NotAutoApproved("duplicate_option_id")
        );
        assert_eq!(
            evaluate_approval_options(&[option("a", Some("allow_once")), option("b", None)]),
            OptionSelection::NotAutoApproved("unknown_permission_kind")
        );
        assert_eq!(
            evaluate_approval_options(&[option("", Some("allow_once"))]),
            OptionSelection::NotAutoApproved("duplicate_option_id")
        );
        assert!(option_is_allow(&[option("approve", Some("allow_once"))], "approve"));
        assert!(!option_is_allow(&[option("reject", Some("reject_once"))], "reject"));
    }

    #[test]
    fn grant_redemption_priority_transitions_expired_and_rejects_conflicts() {
        let digest = policy_digest(&sample_policy()).unwrap();
        let mut empty = ApprovalDomain::default();
        assert_eq!(
            check_grant_redemption(
                &mut empty,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantMissing
        );

        let mut aborted = ApprovalDomain::default();
        aborted.grants.push(grant_record(GrantState::Issued, 2));
        assert_eq!(
            check_grant_redemption(
                &mut aborted,
                &tenant(),
                &task(),
                &migration(),
                true,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantRevoked
        );
        assert_eq!(aborted.grants[0].state, GrantState::Issued);

        let mut domain = ApprovalDomain::default();
        domain.grants.push(grant_record(GrantState::Issued, 2));
        assert_eq!(
            check_grant_redemption(
                &mut domain,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                "sha256:deadbeef",
                2_000,
            )
            .unwrap_err(),
            GrantReject::PolicyDigestMismatch
        );
        let index = check_grant_redemption(
            &mut domain,
            &tenant(),
            &task(),
            &migration(),
            false,
            2,
            &digest,
            2_000,
        )
        .unwrap();
        redeem_grant(&mut domain, index, &attempt(), 2, 2_000).unwrap();
        assert_eq!(domain.grants[0].state, GrantState::Redeemed);
        assert_eq!(domain.grants[0].redeemed_attempt_id.as_ref(), Some(&attempt()));
        assert_eq!(domain.grants[0].redeemed_epoch, Some(2));
        assert_eq!(
            check_grant_redemption(
                &mut domain,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                3_000,
            )
            .unwrap_err(),
            GrantReject::GrantNotIssued
        );

        let mut revoked = ApprovalDomain::default();
        revoked.grants.push(grant_record(GrantState::Revoked, 2));
        assert_eq!(
            check_grant_redemption(
                &mut revoked,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantRevoked
        );

        let mut expired = ApprovalDomain::default();
        expired.grants.push(grant_record(GrantState::Issued, 2));
        assert_eq!(
            check_grant_redemption(
                &mut expired,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                200_000,
            )
            .unwrap_err(),
            GrantReject::GrantExpired
        );
        assert_eq!(expired.grants[0].state, GrantState::Expired);
        assert_eq!(
            check_grant_redemption(
                &mut expired,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantExpired
        );

        let mut conflict = ApprovalDomain::default();
        let first = grant_record(GrantState::Issued, 2);
        let mut second = grant_record(GrantState::Issued, 2);
        second.grant_id = "grant-b".to_owned();
        conflict.grants.push(first);
        conflict.grants.push(second);
        assert_eq!(
            check_grant_redemption(
                &mut conflict,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantConflict
        );

        let mut overlapping = ApprovalDomain::default();
        let mut old = grant_record(GrantState::Issued, 1);
        old.grant_id = "grant-old".to_owned();
        overlapping.grants.push(old);
        overlapping.grants.push(grant_record(GrantState::Issued, 2));
        assert_eq!(
            check_grant_redemption(
                &mut overlapping,
                &tenant(),
                &task(),
                &migration(),
                false,
                2,
                &digest,
                2_000,
            )
            .unwrap_err(),
            GrantReject::GrantConflict
        );
    }

    #[test]
    fn idempotency_domain_scopes_fingerprint_retention_and_no_overwrite() {
        let mut domain = ApprovalDomain::default();
        let tenant_a = TenantId::new("tenant-a").unwrap();
        let tenant_b = TenantId::new("tenant-b").unwrap();
        let response = json!({"ok": true, "marker": 1});
        domain.remember_idempotency(ApprovalIdempotencyRecord {
            tenant_id: tenant_a.clone(),
            principal_id: "device-a".to_owned(),
            operation: "grant_issue".to_owned(),
            resource_scope: "task:task-a".to_owned(),
            key: "key-1".to_owned(),
            request_fingerprint: "fp-1".to_owned(),
            status: 200,
            code: None,
            body: response.clone(),
            created_at_unix_ms: 100,
            migration_id: None,
        });
        let stored = domain
            .idempotency_lookup(
                &tenant_a,
                "device-a",
                "grant_issue",
                "task:task-a",
                "key-1",
                "fp-1",
            )
            .unwrap()
            .expect("record");
        assert_eq!(stored.status, 200);
        assert_eq!(stored.code, None);
        assert_eq!(stored.body, response);
        let conflict = domain
            .idempotency_lookup(
                &tenant_a,
                "device-a",
                "grant_issue",
                "task:task-a",
                "key-1",
                "fp-different",
            )
            .unwrap_err();
        assert_eq!(conflict.code, "idempotency_conflict");
        for (tenant, principal, operation, resource) in [
            (&tenant_b, "device-a", "grant_issue", "task:task-a"),
            (&tenant_a, "device-b", "grant_issue", "task:task-a"),
            (&tenant_a, "device-a", "policy_tighten", "task:task-a"),
            (&tenant_a, "device-a", "grant_issue", "task:task-b"),
        ] {
            assert_eq!(
                domain
                    .idempotency_lookup(tenant, principal, operation, resource, "key-1", "fp-1")
                    .unwrap(),
                None
            );
        }
        let rejection_body = json!({
            "code": "grant_conflict",
            "message": "existing grant",
            "operation_id": null,
            "authoritative_state_required": true,
            "details": {"reason": "grant_conflict"},
            "status": 409,
        });
        domain.remember_idempotency(ApprovalIdempotencyRecord {
            tenant_id: tenant_a.clone(),
            principal_id: "device-a".to_owned(),
            operation: "grant_issue".to_owned(),
            resource_scope: "task:task-a".to_owned(),
            key: "key-1".to_owned(),
            request_fingerprint: "fp-overwrite".to_owned(),
            status: 409,
            code: Some("grant_conflict".to_owned()),
            body: rejection_body,
            created_at_unix_ms: 200,
            migration_id: None,
        });
        assert_eq!(domain.idempotency.len(), 1);
        let stored = domain
            .idempotency_lookup(
                &tenant_a,
                "device-a",
                "grant_issue",
                "task:task-a",
                "key-1",
                "fp-1",
            )
            .unwrap()
            .expect("record");
        assert_eq!(stored.status, 200);
        assert_eq!(stored.code, None);
        assert_eq!(stored.body, response);

        let during_lifetime = POLICY_DIGEST_RETENTION_MS - 1;
        domain.cleanup_idempotency(during_lifetime, false);
        assert_eq!(domain.idempotency.len(), 1);
        domain.cleanup_idempotency(during_lifetime, true);
        assert_eq!(domain.idempotency.len(), 1);
        let at_boundary = 100 + POLICY_DIGEST_RETENTION_MS;
        domain.cleanup_idempotency(at_boundary, false);
        assert_eq!(domain.idempotency.len(), 1);
        domain.cleanup_idempotency(at_boundary, true);
        assert!(domain.idempotency.is_empty());
    }

    #[test]
    fn lease_begin_revoke_settle_exception_and_expiry_enforcement() {
        let mut domain = ApprovalDomain::default();
        let grant = grant_record(GrantState::Redeemed, 2);
        domain.grants.push(grant.clone());
        let approval_id = approval();
        let approve = option("approve", Some("allow_once"));
        let lease_scope = scope("terminal", None);
        let lease_a = issue_lease(
            &mut domain,
            issue_input("lease-a", &approval_id, &grant, &approve, &lease_scope),
        )
        .unwrap();
        assert_eq!(lease_a.fence_token, 1);
        let lease_b = issue_lease(
            &mut domain,
            issue_input("lease-b", &approval_id, &grant, &approve, &lease_scope),
        )
        .unwrap();
        assert_eq!(lease_b.fence_token, 1);
        domain.leases[1].expires_at_unix_ms = 500;

        let begin = |domain: &mut ApprovalDomain,
                     lease_id: &str,
                     attempt_id: &AttemptId,
                     epoch: u64,
                     fence: u64,
                     now: u64,
                     profile_supports_lease_begin: bool| {
            begin_lease(
                domain,
                BeginLeaseInput {
                    tenant_id: &tenant(),
                    task_id: &task(),
                    attempt_id,
                    execution_epoch: epoch,
                    lease_id,
                    fence_token: fence,
                    now,
                    profile_supports_lease_begin,
                },
            )
        };

        let unsupported = begin(&mut domain, "lease-a", &attempt(), 2, 1, 2_000, false).unwrap_err();
        assert_eq!(unsupported.code, "lease_begin_unsupported");
        assert_eq!(domain.leases[0].state, LeaseState::Issued);
        let wrong_fence = begin(&mut domain, "lease-a", &attempt(), 2, 2, 2_000, true).unwrap_err();
        assert_eq!(wrong_fence.code, "fence_mismatch");
        assert_eq!(domain.leases[0].state, LeaseState::Issued);
        let wrong_attempt = AttemptId::new("attempt-other").unwrap();
        assert_eq!(
            begin(&mut domain, "lease-a", &wrong_attempt, 2, 1, 2_000, true)
                .unwrap_err()
                .code,
            "lease_not_found"
        );
        assert_eq!(
            begin(&mut domain, "lease-a", &attempt(), 3, 1, 2_000, true)
                .unwrap_err()
                .code,
            "lease_not_found"
        );
        let expired = begin(&mut domain, "lease-b", &attempt(), 2, 1, 2_000, true).unwrap_err();
        assert_eq!(expired.code, "lease_expired");
        assert_eq!(domain.leases[1].state, LeaseState::Expired);

        let active = begin(&mut domain, "lease-a", &attempt(), 2, 1, 2_000, true).unwrap();
        assert_eq!(active.state, LeaseState::Active);
        assert_eq!(active.begun_at_unix_ms, Some(2_000));
        assert_eq!(
            begin(&mut domain, "lease-a", &attempt(), 2, 1, 2_000, true)
                .unwrap_err()
                .code,
            "lease_not_issued"
        );
        let conflict = issue_lease(
            &mut domain,
            issue_input("lease-c", &approval_id, &grant, &approve, &lease_scope),
        )
        .unwrap_err();
        assert_eq!(conflict.code, "lease_conflict");

        let barriers = revoke_grants_for_migration(
            &mut domain,
            &tenant(),
            &task(),
            &migration(),
            Some(&attempt()),
            Some(2),
            "policy_tightened",
            GrantState::Revoked,
            "policy_superseded",
            3_000,
            "barrier-tighten",
        )
        .unwrap();
        assert_eq!(barriers.len(), 1);
        assert_eq!(barriers[0].state, BarrierState::Draining);
        assert_eq!(barriers[0].pending_lease_ids, vec!["lease-a".to_owned()]);
        assert_eq!(barriers[0].fence_at_trigger, 2);
        assert_eq!(domain.grants[0].state, GrantState::Revoked);
        assert_eq!(domain.grants[0].terminal_reason.as_deref(), Some("policy_superseded"));
        assert_eq!(domain.current_fence(&tenant(), &task(), &attempt()), 2);

        let wrong_settle_fence = settle_lease(
            &mut domain,
            &tenant(),
            &task(),
            &attempt(),
            2,
            "lease-a",
            2,
            Settlement::Applied,
            4_000,
        )
        .unwrap_err();
        assert_eq!(wrong_settle_fence.code, "fence_mismatch");
        assert_eq!(domain.leases[0].state, LeaseState::Active);
        let settled = settle_lease(
            &mut domain,
            &tenant(),
            &task(),
            &attempt(),
            2,
            "lease-a",
            1,
            Settlement::Applied,
            4_000,
        )
        .unwrap();
        assert_eq!(settled.state, LeaseState::Settled);
        assert_eq!(settled.settlement, Some(Settlement::Applied));
        assert_eq!(domain.barriers[0].state, BarrierState::Drained);
        assert!(domain.barriers[0].pending_lease_ids.is_empty());
        assert_eq!(
            settle_lease(
                &mut domain,
                &tenant(),
                &task(),
                &attempt(),
                2,
                "lease-a",
                1,
                Settlement::Applied,
                5_000,
            )
            .unwrap()
            .settled_at_unix_ms,
            Some(4_000)
        );
        assert_eq!(
            settle_lease(
                &mut domain,
                &tenant(),
                &task(),
                &attempt(),
                2,
                "lease-a",
                1,
                Settlement::Unknown,
                5_000,
            )
            .unwrap_err()
            .code,
            "settlement_conflict"
        );
        assert_eq!(
            settle_lease(
                &mut domain,
                &tenant(),
                &task(),
                &attempt(),
                2,
                "lease-b",
                1,
                Settlement::Applied,
                5_000,
            )
            .unwrap_err()
            .code,
            "lease_not_active"
        );
        assert_eq!(
            settle_lease(
                &mut domain,
                &tenant(),
                &task(),
                &attempt(),
                2,
                "lease-missing",
                1,
                Settlement::Applied,
                5_000,
            )
            .unwrap_err()
            .code,
            "lease_not_found"
        );

        let lease_d = issue_lease(
            &mut domain,
            issue_input("lease-d", &approval_id, &grant, &approve, &lease_scope),
        )
        .unwrap();
        assert_eq!(lease_d.fence_token, 2);
        let revoked_grant = begin(&mut domain, "lease-d", &attempt(), 2, 2, 6_000, true).unwrap_err();
        assert_eq!(revoked_grant.code, "lease_revoked");
        assert_eq!(revoked_grant.reason, "grant_revoked");
        assert_eq!(domain.leases[2].state, LeaseState::Issued);
        let effective = effective_barriers(&domain, &tenant(), &task(), &attempt());
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].state, BarrierState::Drained);
    }

    #[test]
    fn timeout_escalation_creates_unknown_effect_review_and_settled_is_never_escalated() {
        let mut domain = ApprovalDomain::default();
        let mut timed_out = lease_record("lease-timeout", LeaseState::Active, 1);
        timed_out.expires_at_unix_ms = 1_000;
        let mut outstanding = lease_record("lease-outstanding", LeaseState::Active, 1);
        outstanding.expires_at_unix_ms = 100_000;
        outstanding.outstanding_timeout_at_unix_ms = Some(5_000);
        let mut settled = lease_record("lease-settled", LeaseState::Settled, 1);
        settled.settlement = Some(Settlement::Applied);
        settled.settled_at_unix_ms = Some(2_000);
        domain.leases.extend([timed_out, outstanding, settled]);
        domain.barriers.push(barrier_record(
            BarrierState::Draining,
            vec!["lease-timeout", "lease-outstanding", "lease-settled"],
        ));
        let reviews = escalate_lease_timeouts(&mut domain, &tenant(), &task(), 6_000);
        assert_eq!(
            reviews,
            vec![
                "uer_lease-timeout".to_owned(),
                "uer_lease-outstanding".to_owned()
            ]
        );
        assert_eq!(domain.leases[0].state, LeaseState::Expired);
        assert_eq!(
            domain.leases[0].unknown_effect_review_id.as_deref(),
            Some("uer_lease-timeout")
        );
        assert_eq!(domain.leases[1].state, LeaseState::Expired);
        assert_eq!(
            domain.leases[1].unknown_effect_review_id.as_deref(),
            Some("uer_lease-outstanding")
        );
        assert_eq!(domain.leases[2].state, LeaseState::Settled);
        assert_eq!(domain.leases[2].settlement, Some(Settlement::Applied));
        assert!(domain.leases[2].unknown_effect_review_id.is_none());
        assert_eq!(domain.barriers[0].state, BarrierState::UnknownEffectEscalated);
        assert!(domain.barriers[0].pending_lease_ids.is_empty());
        assert_eq!(
            domain.barriers[0].unknown_effect_review_ids,
            vec![
                "uer_lease-timeout".to_owned(),
                "uer_lease-outstanding".to_owned()
            ]
        );

        let mut drained_domain = ApprovalDomain::default();
        let mut settled = lease_record("lease-settled", LeaseState::Settled, 1);
        settled.settlement = Some(Settlement::Applied);
        settled.settled_at_unix_ms = Some(2_000);
        drained_domain.leases.push(settled);
        drained_domain.barriers.push(barrier_record(
            BarrierState::Draining,
            vec!["lease-settled"],
        ));
        assert!(escalate_lease_timeouts(&mut drained_domain, &tenant(), &task(), 6_000).is_empty());
        assert_eq!(
            drained_domain.barriers[0].state,
            BarrierState::Drained
        );
        assert!(drained_domain.barriers[0].pending_lease_ids.is_empty());
    }

    #[test]
    fn concurrent_begin_revoke_expire_settle_invariants_16_threads_1200_rounds() {
        const THREADS: usize = 16;
        const ROUNDS: usize = 1200;

        struct StressEvent {
            seq: u64,
            kind: &'static str,
            detail: String,
        }
        struct Shared {
            domain: ApprovalDomain,
            seq: u64,
            events: Vec<StressEvent>,
            violation: Option<String>,
        }

        fn fixture() -> ApprovalDomain {
            let mut domain = ApprovalDomain::default();
            let grant = grant_record(GrantState::Redeemed, 2);
            domain.grants.push(grant.clone());
            let approval_id = approval();
            let approve = option("approve", Some("allow_once"));
            let lease_scope = scope("terminal", None);
            for lease_id in ["stress-a", "stress-b"] {
                issue_lease(
                    &mut domain,
                    issue_input(lease_id, &approval_id, &grant, &approve, &lease_scope),
                )
                .unwrap();
            }
            domain
        }

        let shared = Arc::new(Mutex::new(Shared {
            domain: ApprovalDomain::default(),
            seq: 0,
            events: Vec::new(),
            violation: None,
        }));
        let start = Arc::new(Barrier::new(THREADS + 1));
        let end = Arc::new(Barrier::new(THREADS + 1));
        let mut handles = Vec::new();
        for index in 0..THREADS {
            let shared = shared.clone();
            let start = start.clone();
            let end = end.clone();
            handles.push(std::thread::spawn(move || {
                for round in 0..ROUNDS {
                    start.wait();
                    let pre_active_round = round % 100 == 99;
                    if pre_active_round && (10..=14).contains(&index) {
                        end.wait();
                        continue;
                    }
                    let mut guard = shared.lock().unwrap();
                    let seq = guard.seq;
                    guard.seq += 1;
                    let now = 5_000 + round as u64;
                    let (kind, detail) = match index {
                        0..=4 => match begin_lease(
                            &mut guard.domain,
                            BeginLeaseInput {
                                tenant_id: &tenant(),
                                task_id: &task(),
                                attempt_id: &attempt(),
                                execution_epoch: 2,
                                lease_id: "stress-a",
                                fence_token: 1,
                                now,
                                profile_supports_lease_begin: true,
                            },
                        ) {
                            Ok(lease) => ("begin_ok", format!("fence={}", lease.fence_token)),
                            Err(error) => ("begin_err", format!("{}:{}", error.code, error.reason)),
                        },
                        5..=9 => match begin_lease(
                            &mut guard.domain,
                            BeginLeaseInput {
                                tenant_id: &tenant(),
                                task_id: &task(),
                                attempt_id: &attempt(),
                                execution_epoch: 2,
                                lease_id: "stress-b",
                                fence_token: 1,
                                now,
                                profile_supports_lease_begin: true,
                            },
                        ) {
                            Ok(lease) => ("begin_ok", format!("fence={}", lease.fence_token)),
                            Err(error) => ("begin_err", format!("{}:{}", error.code, error.reason)),
                        },
                        10..=12 => match settle_lease(
                            &mut guard.domain,
                            &tenant(),
                            &task(),
                            &attempt(),
                            2,
                            "stress-a",
                            1,
                            Settlement::Applied,
                            now,
                        ) {
                            Ok(_) => ("settle_ok", "stress-a".to_owned()),
                            Err(error) => ("settle_err", format!("{}:{}", error.code, error.reason)),
                        },
                        13..=14 => match settle_lease(
                            &mut guard.domain,
                            &tenant(),
                            &task(),
                            &attempt(),
                            2,
                            "stress-b",
                            1,
                            Settlement::Applied,
                            now,
                        ) {
                            Ok(_) => ("settle_ok", "stress-b".to_owned()),
                            Err(error) => ("settle_err", format!("{}:{}", error.code, error.reason)),
                        },
                        _ => match round % 3 {
                            0 => revoke_grants_for_migration(
                                &mut guard.domain,
                                &tenant(),
                                &task(),
                                &migration(),
                                Some(&attempt()),
                                Some(2),
                                "policy_tightened",
                                GrantState::Revoked,
                                "policy_superseded",
                                now,
                                &format!("barrier-revoke-{round}"),
                            )
                            .map(|_| "revoked".to_owned())
                            .map_err(|error| format!("{}:{}", error.code, error.reason)),
                            1 => expire_due_grants(
                                &mut guard.domain,
                                &tenant(),
                                &task(),
                                &migration(),
                                200_000,
                                &format!("barrier-expire-{round}"),
                            )
                            .map(|result| format!("expired={}", result.expired_grants.len()))
                            .map_err(|error| format!("{}:{}", error.code, error.reason)),
                            _ => revoke_attempt_authority(
                                &mut guard.domain,
                                RevokeAttemptInput {
                                    tenant_id: &tenant(),
                                    task_id: &task(),
                                    migration_id: &migration(),
                                    attempt_id: &attempt(),
                                    execution_epoch: 2,
                                    triggered_by: "revoke".to_owned(),
                                    issued_target: LeaseState::Revoked,
                                    barrier_id: format!("barrier-revoke-attempt-{round}"),
                                    now,
                                    barrier_timeout_ms: BARRIER_DEFAULT_TIMEOUT_MS,
                                },
                            )
                            .map(|_| "revoked_attempt".to_owned())
                            .map_err(|error| format!("{}:{}", error.code, error.reason)),
                        }
                        .map_or_else(
                            |error| ("revoke_err", error),
                            |detail| ("revoke_ok", detail),
                        ),
                    };
                    let active = guard
                        .domain
                        .leases
                        .iter()
                        .filter(|lease| lease.state == LeaseState::Active)
                        .count();
                    if active > 1 {
                        guard.violation = Some(format!("round {round}: {active} active leases"));
                    }
                    guard.events.push(StressEvent { seq, kind, detail });
                    drop(guard);
                    end.wait();
                }
            }));
        }

        let mut begin_before_revoke = 0usize;
        let mut settle_after_revoke = 0usize;
        for round in 0..ROUNDS {
            {
                let mut guard = shared.lock().unwrap();
                guard.domain = fixture();
                guard.seq = 0;
                guard.events.clear();
                guard.violation = None;
                if round % 100 == 99 {
                    let begun = begin_lease(
                        &mut guard.domain,
                        BeginLeaseInput {
                            tenant_id: &tenant(),
                            task_id: &task(),
                            attempt_id: &attempt(),
                            execution_epoch: 2,
                            lease_id: "stress-a",
                            fence_token: 1,
                            now: 4_000,
                            profile_supports_lease_begin: true,
                        },
                    )
                    .expect("pre-active begin");
                    assert_eq!(begun.state, LeaseState::Active);
                    let seq = guard.seq;
                    guard.seq += 1;
                    guard.events.push(StressEvent {
                        seq,
                        kind: "begin_ok",
                        detail: "pre-active".to_owned(),
                    });
                }
            }
            start.wait();
            end.wait();
            let mut guard = shared.lock().unwrap();
            if let Some(violation) = guard.violation.take() {
                panic!("{violation}");
            }
            let events = std::mem::take(&mut guard.events);
            let revoke_seq = events
                .iter()
                .filter(|event| event.kind == "revoke_ok")
                .map(|event| event.seq)
                .min();
            assert!(
                revoke_seq.is_some(),
                "round {round}: revoker did not commit; events={:?}",
                events.iter().map(|event| (&event.kind, &event.detail)).collect::<Vec<_>>()
            );
            let revoke_seq = revoke_seq.unwrap();
            for event in &events {
                if event.kind == "begin_ok" {
                    assert!(
                        event.seq < revoke_seq,
                        "round {round}: begin succeeded after revoke (begin={}, revoke={}, detail={})",
                        event.seq,
                        revoke_seq,
                        event.detail
                    );
                    begin_before_revoke += 1;
                }
            }
            for event in &events {
                if event.kind == "settle_ok" && event.seq > revoke_seq {
                    settle_after_revoke += 1;
                }
            }
            let lease_indices: Vec<usize> = guard
                .domain
                .leases
                .iter()
                .enumerate()
                .filter(|(_, lease)| lease.state == LeaseState::Active)
                .map(|(index, _)| index)
                .collect();
            for index in lease_indices {
                let lease_id = guard.domain.leases[index].lease_id.clone();
                let fence = guard.domain.leases[index].fence_token;
                let current_fence =
                    guard.domain.current_fence(&tenant(), &task(), &attempt());
                assert!(
                    current_fence > fence,
                    "round {round}: active lease after revoke must have advanced current_fence"
                );
                let settled = settle_lease(
                    &mut guard.domain,
                    &tenant(),
                    &task(),
                    &attempt(),
                    2,
                    &lease_id,
                    fence,
                    Settlement::Applied,
                    50_000,
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "round {round}: immutable-fence settle after revoke failed for {lease_id}: {} {}",
                        error.code, error.reason
                    )
                });
                assert_eq!(settled.state, LeaseState::Settled);
                settle_after_revoke += 1;
            }
            let active_after = guard
                .domain
                .leases
                .iter()
                .filter(|lease| lease.state == LeaseState::Active)
                .count();
            assert_eq!(active_after, 0, "round {round}: active lease remained");
            for lease in &guard.domain.leases {
                assert!(
                    lease.unknown_effect_review_id.is_none(),
                    "round {round}: unexpected timeout escalation without timeout sweep"
                );
            }
            for barrier in &guard.domain.barriers {
                assert_eq!(
                    barrier.state,
                    BarrierState::Drained,
                    "round {round}: barrier not drained: {:?} pending={:?}",
                    barrier.state,
                    barrier.pending_lease_ids
                );
                assert!(barrier.pending_lease_ids.is_empty());
            }
            drop(guard);
        }
        for handle in handles {
            handle.join().expect("stress worker");
        }
        assert!(begin_before_revoke >= ROUNDS / 100);
        assert!(settle_after_revoke >= ROUNDS / 100);
    }

    // -- policy ceilings (docs/17 §3.3 step 5) -------------------------------

    fn policy_from(value: Value) -> ApprovalPolicy {
        parse_bounded_policy(&serde_json::to_vec(&value).unwrap()).expect("policy json")
    }

    fn ceiling_policy_json() -> Value {
        json!({
            "schema_version": 1,
            "default_decision": "require_approval",
            "tools": [
                {"tool_class": "terminal", "logical_path_prefix": null, "decision": "pre_grantable"},
                {"tool_class": "fs_write", "logical_path_prefix": "secret/", "decision": "denied"},
                {"tool_class": "network", "logical_path_prefix": null, "decision": "denied"}
            ],
            "network": {
                "egress_profile_id": "opencode-v1-m1-isolated",
                "egress_policy_digest": "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871"
            },
            "grant_policy": {"max_ttl_seconds": 1800},
            "resources": {"max_wall_clock_seconds": 3600, "max_tool_calls": 50}
        })
    }

    fn folded(policy: ApprovalPolicy, id: &str) -> FoldedCeiling {
        FoldedCeiling {
            policy,
            sources: vec![CeilingSource {
                ceiling_id: id.to_owned(),
                scope: CeilingScope::Tenant,
                policy_digest: policy_digest(&policy_from(ceiling_policy_json())).unwrap(),
            }],
        }
    }

    fn tool_decisions(policy: &ApprovalPolicy) -> BTreeMap<(String, Option<String>), ToolDecision> {
        policy
            .tools
            .iter()
            .map(|tool| {
                (
                    (tool.tool_class.clone(), tool.logical_path_prefix.clone()),
                    tool.decision,
                )
            })
            .collect()
    }

    #[test]
    fn policy_ceiling_rejects_explicit_relaxation_and_intersects_silence() {
        let ceiling = folded(policy_from(ceiling_policy_json()), "org-a");
        let violation = |result: &Result<CeilingApplication, PolicyError>| {
            match result {
                Err(error) => {
                    assert_eq!(error.code, "invalid_category_content");
                    assert_eq!(error.detail, "policy_ceiling_violation", "{error:?}");
                    assert!(error.message.contains("[ceiling: org-a]"), "{error:?}");
                }
                Ok(application) => panic!("expected ceiling violation, got {application:?}"),
            }
        };

        // Explicit relaxation of a ceiling-denied rule.
        let mut declared = ceiling_policy_json();
        declared["tools"][1]["decision"] = json!("requires_approval");
        violation(&apply_policy_ceiling(&policy_from(declared), &ceiling));
        let mut declared = ceiling_policy_json();
        declared["tools"][1]["decision"] = json!("pre_grantable");
        violation(&apply_policy_ceiling(&policy_from(declared), &ceiling));
        // A rule nested inside a denied region relaxes it.
        let mut declared = ceiling_policy_json();
        declared["tools"][1] = json!({"tool_class": "fs_write", "logical_path_prefix": "secret/keys/", "decision": "pre_grantable"});
        violation(&apply_policy_ceiling(&policy_from(declared), &ceiling));
        // A broader rule covering the denied region relaxes it.
        let mut declared = ceiling_policy_json();
        declared["tools"][1] = json!({"tool_class": "fs_write", "logical_path_prefix": null, "decision": "requires_approval"});
        violation(&apply_policy_ceiling(&policy_from(declared), &ceiling));
        // pre_grantable under a requires_approval ceiling rule.
        let mut req_ceiling = ceiling_policy_json();
        req_ceiling["tools"][0]["decision"] = json!("requires_approval");
        let req_ceiling = folded(policy_from(req_ceiling), "org-a");
        let mut declared = ceiling_policy_json();
        declared["tools"][0]["decision"] = json!("pre_grantable");
        violation(&apply_policy_ceiling(&policy_from(declared), &req_ceiling));
        // Network binding other than the ceiling's.
        let mut declared = ceiling_policy_json();
        declared["network"]["egress_policy_digest"] =
            json!(format!("sha256:{}", "b".repeat(64)));
        violation(&apply_policy_ceiling(&policy_from(declared), &ceiling));

        // Legitimate tightening passes: stricter decisions and lower caps.
        let mut declared = ceiling_policy_json();
        declared["tools"][0]["decision"] = json!("denied");
        declared["grant_policy"]["max_ttl_seconds"] = json!(600);
        let application =
            apply_policy_ceiling(&policy_from(declared), &ceiling).expect("tightening accepted");
        let decisions = tool_decisions(&application.effective_policy);
        assert_eq!(
            decisions[&("terminal".to_owned(), None)],
            ToolDecision::Denied
        );
        assert_eq!(application.effective_policy.grant_policy.max_ttl_seconds, 600);
        assert!(application.tightened_by.is_empty(), "{application:?}");

        // Default StrictReject refuses numeric cap relaxation fail-closed.
        let mut declared_high_cap = ceiling_policy_json();
        declared_high_cap["tools"].as_array_mut().unwrap().remove(1);
        declared_high_cap["grant_policy"]["max_ttl_seconds"] = json!(28800);
        declared_high_cap["resources"]["max_tool_calls"] = json!(500);
        violation(&apply_policy_ceiling(&policy_from(declared_high_cap.clone()), &ceiling));

        // Explicit opt-in IntersectMin clamps numeric caps and inherits silence.
        let declared = declared_high_cap;
        let application = apply_policy_ceiling_with_mode(
            &policy_from(declared.clone()),
            &ceiling,
            NumericCapMode::IntersectMin,
        )
        .expect("opt-in min intersection accepted");
        let decisions = tool_decisions(&application.effective_policy);
        assert_eq!(
            decisions[&("fs_write".to_owned(), Some("secret/".to_owned()))],
            ToolDecision::Denied,
            "ceiling denial must be inherited into the effective policy"
        );
        assert_eq!(application.effective_policy.grant_policy.max_ttl_seconds, 1800);
        assert_eq!(application.effective_policy.resources.max_tool_calls, 50);
        assert_eq!(application.effective_policy.resources.max_wall_clock_seconds, 3600);
        assert_eq!(
            application.tightened_by,
            vec![
                "grant_policy.max_ttl_seconds=1800".to_owned(),
                "resources.max_tool_calls=50".to_owned(),
                "fs_write:secret/=denied".to_owned(),
            ]
        );
        assert_ne!(
            application.effective_digest,
            policy_digest(&policy_from(declared.clone())).unwrap()
        );
        // The declaration itself is never mutated.
        assert!(!declared["tools"].as_array().unwrap().iter().any(|tool| tool["tool_class"] == "fs_write"));

        // A ceiling default of deny governs every rule the ceiling does not cover.
        let mut strict_ceiling = ceiling_policy_json();
        strict_ceiling["default_decision"] = json!("deny");
        let strict = folded(policy_from(strict_ceiling.clone()), "org-strict");
        let mut declared = strict_ceiling.clone();
        declared["default_decision"] = json!("require_approval");
        declared["tools"].as_array_mut().unwrap().push(json!({"tool_class": "browser", "logical_path_prefix": null, "decision": "requires_approval"}));
        let err = apply_policy_ceiling(&policy_from(declared), &strict).unwrap_err();
        assert_eq!(err.code, "invalid_category_content");
        assert_eq!(err.detail, "policy_ceiling_violation", "{err:?}");
        assert!(err.message.contains("[ceiling: org-strict]"), "{err:?}");
        // Same ceiling, declaration silent: effective default is deny.
        let mut declared = strict_ceiling.clone();
        declared["default_decision"] = json!("require_approval");
        declared["tools"].as_array_mut().unwrap().remove(1);
        let application = apply_policy_ceiling(&policy_from(declared), &strict).unwrap();
        assert_eq!(application.effective_policy.default_decision, DefaultDecision::Deny);
        assert_eq!(application.tightened_by, vec!["default_decision=deny".to_owned(), "fs_write:secret/=denied".to_owned()]);
    }

    #[test]
    fn policy_ceiling_folds_tenant_and_task_scopes_and_rejects_inconsistent_config() {
        let mut domain = ApprovalDomain::default();
        let tenant_id = tenant();
        let task_id = task();
        assert_eq!(domain.folded_ceiling(&tenant_id, &task_id).unwrap(), None);

        let org = policy_from(ceiling_policy_json());
        let org_ceiling = PolicyCeiling {
            ceiling_id: "org-a".to_owned(),
            tenant_id: tenant_id.clone(),
            scope: CeilingScope::Tenant,
            policy_digest: policy_digest(&org).unwrap(),
            policy: org.clone(),
            registered_at_unix_ms: 1,
            note: String::new(),
        };
        let mut stricter_task = ceiling_policy_json();
        stricter_task["tools"][0]["decision"] = json!("requires_approval");
        stricter_task["grant_policy"]["max_ttl_seconds"] = json!(900);
        let task_ceiling = PolicyCeiling {
            ceiling_id: "task-1".to_owned(),
            tenant_id: tenant_id.clone(),
            scope: CeilingScope::Task(task_id.clone()),
            policy_digest: policy_digest(&policy_from(stricter_task.clone())).unwrap(),
            policy: policy_from(stricter_task.clone()),
            registered_at_unix_ms: 2,
            note: String::new(),
        };
        intersect_ceilings(&org_ceiling, &task_ceiling).expect("stricter task ceiling stacks");
        domain.policy_ceilings.push(org_ceiling.clone());
        domain.policy_ceilings.push(task_ceiling.clone());
        let folded = domain
            .folded_ceiling(&tenant_id, &task_id)
            .unwrap()
            .expect("folded ceiling");
        assert_eq!(folded.sources.len(), 2);
        assert_eq!(
            tool_decisions(&folded.policy)[&("terminal".to_owned(), None)],
            ToolDecision::RequiresApproval
        );
        assert_eq!(folded.policy.grant_policy.max_ttl_seconds, 900);
        // Another task of the same tenant sees only the tenant ceiling.
        let other_task = TaskId::new("task-other").unwrap();
        let folded = domain.folded_ceiling(&tenant_id, &other_task).unwrap().unwrap();
        assert_eq!(folded.sources.len(), 1);
        assert_eq!(folded.policy.grant_policy.max_ttl_seconds, 1800);

        // A task ceiling that relaxes the tenant ceiling is rejected, and the
        // domain reports the inconsistency instead of silently widening.
        let mut relaxing = ceiling_policy_json();
        relaxing["tools"][1]["decision"] = json!("requires_approval");
        let relaxing = PolicyCeiling {
            ceiling_id: "task-bad".to_owned(),
            tenant_id: tenant_id.clone(),
            scope: CeilingScope::Task(task_id.clone()),
            policy_digest: policy_digest(&policy_from(relaxing.clone())).unwrap(),
            policy: policy_from(relaxing),
            registered_at_unix_ms: 3,
            note: String::new(),
        };
        let error = intersect_ceilings(&org_ceiling, &relaxing).unwrap_err();
        assert_eq!(error.detail, "policy_ceiling_conflict");
        domain.policy_ceilings[1] = relaxing;
        let error = domain.folded_ceiling(&tenant_id, &task_id).unwrap_err();
        assert_eq!(error.detail, "policy_ceiling_conflict");
    }

    #[test]
    fn scoped_idempotency_release_removes_only_releasable_records_and_reports_them() {
        let mut domain = ApprovalDomain::default();
        let tenant_id = tenant();
        let record = |key: &str, created: u64, migration_id: Option<MigrationId>| {
            ApprovalIdempotencyRecord {
                tenant_id: tenant_id.clone(),
                principal_id: "device-a".to_owned(),
                operation: "approval_answer".to_owned(),
                resource_scope: format!("task:{key}"),
                key: key.to_owned(),
                request_fingerprint: format!("fp-{key}"),
                status: 200,
                code: None,
                body: json!({"key": key}),
                created_at_unix_ms: created,
                migration_id,
            }
        };
        let terminal = Some(migration());
        let live = Some(MigrationId::new("mig-live").unwrap());
        domain.remember_idempotency(record("old-terminal", 100, terminal.clone()));
        domain.remember_idempotency(record("old-live", 100, live.clone()));
        domain.remember_idempotency(record("fresh-terminal", 101, terminal));
        domain.remember_idempotency(record("legacy", 100, None));
        let now = 100 + POLICY_DIGEST_RETENTION_MS;
        let removed = domain.release_idempotency(|entry| {
            entry.migration_id.as_ref() == Some(&migration())
                && now.saturating_sub(entry.created_at_unix_ms) >= POLICY_DIGEST_RETENTION_MS
        });
        assert_eq!(
            removed.iter().map(|entry| entry.key.as_str()).collect::<Vec<_>>(),
            vec!["old-terminal"]
        );
        let remaining: Vec<&str> = domain.idempotency.iter().map(|entry| entry.key.as_str()).collect();
        assert_eq!(remaining, vec!["old-live", "fresh-terminal", "legacy"]);
        // A release that matches nothing is a no-op.
        assert!(domain.release_idempotency(|_| false).is_empty());
        assert_eq!(domain.idempotency.len(), 3);
    }
}