//! `NativeExactAction` — wire contract for the resident exact-action identity op.
//!
//! A native review may carry a persistent "Always" decision only when the action
//! binds to a stable, content-addressed identity: the code a command would run,
//! the files it reads, the repository configuration git would consult, and the
//! Rust rules that judged it. The resident owns every one of those proofs and the
//! short-lived review binding that fences a retry. Python only transports the
//! request facts and the facts it alone holds (the verified policy binding, the
//! ambient environment and the extension-control digest). A transport failure is
//! "no identity" and the caller fails closed.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Schema discriminator for the request.
pub const NATIVE_EXACT_ACTION_REQUEST_SCHEMA: &str = "guard-native-exact-action-request.v1";
/// Schema discriminator for the result.
pub const NATIVE_EXACT_ACTION_RESULT_SCHEMA: &str = "guard-native-exact-action-result.v1";
/// Capability advertised by the runtime when this operation is available.
pub const NATIVE_EXACT_ACTION_FEATURE: &str = "native-exact-action-v6";
/// Same wire schema, before the resident derived a review's queries from the hook request.
pub const NATIVE_EXACT_ACTION_V5_FEATURE: &str = "native-exact-action-v5";
/// Same wire schema, before one query answered a review's binding and token together.
pub const NATIVE_EXACT_ACTION_V4_FEATURE: &str = "native-exact-action-v4";
/// Inventory alone did not establish bound script delivery.
pub const NATIVE_EXACT_ACTION_V3_FEATURE: &str = "native-exact-action-v3";
/// Same wire schema, before complete interpreter-resource identity.
pub const NATIVE_EXACT_ACTION_PREVIOUS_FEATURE: &str = "native-exact-action-v2";
/// Old clients retain the same wire schema; the stronger proof is compatible.
pub const NATIVE_EXACT_ACTION_LEGACY_FEATURE: &str = "native-exact-action-v1";
/// Largest canonical request serialization the op will accept.
pub const NATIVE_EXACT_ACTION_MAX_BYTES: usize = 256 * 1024;
/// Largest `HookReview` request: it carries the whole hook payload, which the
/// hook bridges cap at 1 MB, with room for JSON escapes and the verdict.
pub const NATIVE_EXACT_ACTION_HOOK_REVIEW_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Longest filesystem budget a request may ask for.
pub const NATIVE_EXACT_ACTION_MAX_BUDGET_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeExactActionRequestV1 {
    pub schema: String,
    pub request_id: String,
    pub query: NativeExactActionQueryV1,
}

/// The Rust-owned facts of one native review, each `None` when the verdict
/// carried no text for it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeReviewFactsV1 {
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub minimum_action: Option<String>,
    #[serde(default)]
    pub policy_action: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub action_type: Option<String>,
}

/// Outcome of Python's receipt validation for the review's policy binding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativePolicyBindingV1 {
    /// The receipt or verdict did not validate.
    Invalid,
    /// The verdict is not bound to extension policy.
    Unbound,
    /// The validated binding (`rule_digest`, `command_extensions`, ...).
    Bound { value: Value },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeExactActionQueryV1 {
    /// Non-authorizing code observations. The nested action must be an
    /// ExactAction or a HookReview, which is observed through its ExactAction.
    LaunchEvidence {
        action: Box<NativeExactActionQueryV1>,
    },
    /// Observe a bounded Bash graph. This never mints a permission token.
    BashSubject {
        capture: Box<crate::NativeBashCaptureV1>,
    },
    /// The persistent exact-action token of one review, or the reason it must
    /// stay a one-time allow.
    ExactAction {
        harness: String,
        tool_name: String,
        #[serde(default)]
        command: Option<String>,
        /// The tool input as `[key, value]` pairs in payload order.
        #[serde(default)]
        tool_input: Option<Vec<(String, Value)>>,
        /// The tool input as sent, when the payload carried one that is not
        /// an object, so that input still binds the command hash.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_tool_input: Option<Value>,
        /// The payload's own `cwd`, when it was non-blank text.
        #[serde(default)]
        payload_cwd: Option<String>,
        #[serde(default)]
        workspace: Option<String>,
        #[serde(default)]
        home_dir: Option<String>,
        /// The ambient environment the action would launch in.
        environment: BTreeMap<String, String>,
        facts: NativeReviewFactsV1,
        policy_binding: NativePolicyBindingV1,
        extension_control_digest: String,
        budget_ms: u64,
    },
    /// A review's retry binding and exact-action answer in one ask. `binding`
    /// must be a ReviewBinding and `action` an ExactAction; each is answered
    /// exactly as it would be on its own.
    ReviewEvidence {
        binding: Box<NativeExactActionQueryV1>,
        action: Box<NativeExactActionQueryV1>,
    },
    /// One reviewed `PreToolUse` as the hook sent it. The resident derives
    /// the ReviewBinding and ExactAction queries from the payload, the native
    /// verdict and its receipt, validates the receipt's policy binding once,
    /// and answers both halves as a ReviewEvidence query would.
    HookReview {
        harness: String,
        payload: Map<String, Value>,
        result: Map<String, Value>,
        #[serde(default)]
        receipt: Option<Map<String, Value>>,
        #[serde(default)]
        workspace: Option<String>,
        #[serde(default)]
        home_dir: Option<String>,
        /// The ambient environment the action would launch in.
        environment: BTreeMap<String, String>,
        extension_control_digest: String,
        budget_ms: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        review_payload_facts: bool,
    },
    /// The short-lived binding that fences a retry of one review.
    ReviewBinding {
        harness: String,
        #[serde(default)]
        command: Option<String>,
        /// The payload's own `cwd`, which resolves files fed on standard input.
        #[serde(default)]
        cwd: Option<String>,
        workspace_bound: bool,
        facts: NativeReviewFactsV1,
        /// The verified decision receipt as Python decoded it.
        #[serde(default)]
        receipt: Option<Value>,
        policy_binding: NativePolicyBindingV1,
        /// The workspace a `git push` approval is proved in.
        #[serde(default)]
        workspace: Option<String>,
        /// The hook's stamped `guard_execution_environment`: the agent's own
        /// `PATH`, `HOME` and variable names. Without it no launcher binds.
        #[serde(default)]
        execution_environment: Option<Value>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativeExactActionPayloadV1 {
    LaunchEvidence {
        evidence: Option<Box<NativeLaunchEvidenceV1>>,
        unavailable_reason: Option<String>,
    },
    BashSubject {
        subject: Option<Box<crate::NativeBashSubjectV1>>,
        unavailable_reason: Option<String>,
    },
    /// Exactly one of `token` and `once_only_reason` is set.
    ExactAction {
        token: Option<String>,
        once_only_reason: Option<String>,
    },
    ReviewBinding {
        binding: Option<String>,
    },
    /// The ReviewBinding and ExactAction answers of a ReviewEvidence query.
    ReviewEvidence {
        binding: Option<String>,
        token: Option<String>,
        once_only_reason: Option<String>,
    },
    /// The answers of a HookReview query. `policy_binding_valid` is false
    /// when the verdict or its receipt claims extension policy that the
    /// receipt does not prove; the review must not be offered then.
    HookReview {
        policy_binding_valid: bool,
        binding: Option<String>,
        token: Option<String>,
        once_only_reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_facts: Option<GuardHookReviewPayloadFactsV1>,
    },
}

/// A digest of observed code/configuration, never an approval context token.
/// This response has no execution owner and cannot grant any consent duration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeLaunchEvidenceV1 {
    pub schema: String,
    pub inventory_sha256: String,
    pub code_identity_complete: bool,
    pub unknown_edges: Vec<String>,
    pub risk_verdict: String,
    pub execution_binding: String,
    pub duration: String,
    pub scope: String,
    pub can_run_once: bool,
    pub can_persist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeExactActionResultV1 {
    pub schema: String,
    pub request_id: String,
    pub request_sha256: String,
    pub status: String,
    pub code: String,
    #[serde(default)]
    pub payload: Option<NativeExactActionPayloadV1>,
}

/// Capability advertised by the runtime when a reviewed `PreToolUse` edge
/// answer carries its review evidence.
pub const EDGE_REVIEW_EVIDENCE_FEATURE: &str = "edge-review-evidence-v1";
pub const EDGE_REVIEW_PAYLOAD_FACTS_FEATURE: &str = "edge-review-payload-facts-v1";

/// The launch identity used by saved decisions and approval retries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookReviewPayloadFactsV1 {
    /// A command is its own launch target, so even a large command travels once.
    pub is_command: bool,
    pub tool_name: String,
    pub launch_target: String,
    pub artifact_id: String,
    /// A setup lookup can use the caller's environment when this review queues.
    pub connector_candidate: bool,
    pub receipt_only: bool,
    /// A package review the registry evaluator may settle before the row is queued.
    pub package_review_reason: Option<String>,
}

/// The `HookReview` answers of one reviewed `PreToolUse`, returned in the
/// edge answer so the daemon does not ask for them in a second request.
/// A proof that fails carries its once-only reason; evidence the edge could
/// not derive carries `unproven_launch` and no token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuardHookReviewEvidenceV1 {
    pub policy_binding_valid: bool,
    pub binding: Option<String>,
    pub token: Option<String>,
    pub once_only_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_facts: Option<GuardHookReviewPayloadFactsV1>,
}
