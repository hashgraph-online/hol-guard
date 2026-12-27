//! Changed-identity local CLI re-allow contract.
//!
//! The resident validates the approval hint against the observed connector,
//! moves an existing allow to the observed identity under the local authority
//! revision fence, and selects the still-pending sibling requests. The daemon
//! keeps only the approval-gate and continuation presentation around that
//! native decision.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Schema discriminator for the request.
pub const LOCAL_CLI_REALLOW_REQUEST_SCHEMA: &str = "guard-local-cli-reallow-request.v1";
/// Schema discriminator for the result.
pub const LOCAL_CLI_REALLOW_RESULT_SCHEMA: &str = "guard-local-cli-reallow-result.v1";
/// Capability advertised by the runtime when this operation is available.
pub const LOCAL_CLI_REALLOW_FEATURE: &str = "local-cli-reallow-v1";
/// Largest canonical request serialization the op accepts.
pub const LOCAL_CLI_REALLOW_MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LocalCliReallowRequestV1 {
    pub schema: String,
    /// The approval request whose stored hint names the changed connector.
    pub request_id: String,
    /// Absolute path of `guard.db`; must sit directly under `guard_home`.
    pub store_path: String,
    /// Absolute path of the Guard home that owns the store.
    pub guard_home: String,
    /// SQLite busy timeout used by the atomic grant mutation.
    pub busy_timeout_ms: u64,
    /// `reallow` mutates the local grant; `siblings` returns pending siblings.
    pub phase: String,
    /// Caller-provided UTC timestamp used for the grant row.
    pub now: String,
    /// Required by `siblings`, and returned by `reallow` for the revision
    /// fence. It is absent for `reallow`, whose current revision is read in
    /// the same write transaction as the mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    /// The identity returned by `reallow`, echoed for `siblings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_id: Option<String>,
    /// The identity returned by `reallow`, echoed for `siblings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LocalCliReallowResultV1 {
    pub schema: String,
    pub request_id: String,
    /// SHA-256 of the canonical request, binding the reply to it.
    pub request_sha256: String,
    /// `ok` or `error`.
    pub status: String,
    /// `ok`, or a `native_local_cli_reallow_*` failure code.
    pub code: String,
    /// Phase-specific decision payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}
