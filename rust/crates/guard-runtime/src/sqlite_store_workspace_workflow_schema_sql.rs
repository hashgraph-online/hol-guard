//! Exact Bash operation and workspace assessment/fix schema declarations.

use crate::sqlite_schema_literals as shared;

pub(super) const BASH: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS guard_bash_operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL CHECK(length(payload)<=16384),
    integrity TEXT NOT NULL CHECK(length(integrity)<=4096)
)
"#,
    r#"CREATE TABLE IF NOT EXISTS guard_bash_reviews (
    operation_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL CHECK(length(payload)<=16384),
    integrity TEXT NOT NULL CHECK(length(integrity)<=4096)
)
"#,
    r#"CREATE TABLE IF NOT EXISTS guard_bash_invocations (
    base_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL,
    integrity TEXT NOT NULL
)
"#,
];

pub(super) const WORKSPACE: &[&str] = &[
    shared::WORKSPACE_WORKFLOW_WORKSPACE_0,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_1,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_2,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_3,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_4,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_5,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_6,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_7,
    shared::WORKSPACE_WORKFLOW_WORKSPACE_8,
];

pub(super) const FIX: &[&str] = &[
    shared::WORKSPACE_WORKFLOW_FIX_0,
    shared::WORKSPACE_WORKFLOW_FIX_1,
    shared::WORKSPACE_WORKFLOW_FIX_2,
];
