//! Exact historical local CLI schema SQL for the test-only bootstrap phase.

use crate::sqlite_schema_literals as shared;

pub(super) const MARKER: &str = shared::LOCAL_CLI_MARKER_0;

pub(super) const OBSERVATION: &str = shared::LOCAL_CLI_OBSERVATION_0;

pub(super) const GRANT: &str = shared::LOCAL_CLI_GRANT_0;

pub(super) const AUTHORITY: &str = shared::LOCAL_CLI_AUTHORITY_0;

#[cfg(test)]
pub(super) const OBSERVATION_V4: &str = shared::LOCAL_CLI_OBSERVATION_V4_0;

#[cfg(test)]
pub(super) const OBSERVATION_COPY: &str = r#"insert into local_cli_observation (
            cli_id, identity_hash, kind, name, interpreter_name, example_label,
            observed_count, last_seen_at, source_path, help_status, surface,
            server_identity_hash, server_command, server_args_hash
        )
        select
            cli_id, identity_hash, kind, name, interpreter_name, example_label,
            observed_count, last_seen_at, source_path, help_status, surface,
            server_identity_hash, server_command, server_args_hash
        from local_cli_observation_v3"#;

pub(super) const PROVIDER_ACTION: &str = shared::LOCAL_CLI_PROVIDER_ACTION_0;

pub(super) const PROVIDER_GRANT: &str = shared::LOCAL_CLI_PROVIDER_GRANT_0;

pub(super) const PROVIDER_AUTHORITY: &str = shared::LOCAL_CLI_PROVIDER_AUTHORITY_0;

pub(super) const MCP_CATALOG: &str = shared::LOCAL_CLI_MCP_CATALOG_0;

pub(super) const TOOL_AUTHORITY: &str = shared::LOCAL_CLI_TOOL_AUTHORITY_0;

pub(super) const WORKFLOW_PROPOSAL: &str = shared::LOCAL_CLI_WORKFLOW_PROPOSAL_0;

pub(super) const COMMAND: &str = shared::LOCAL_CLI_COMMAND_0;

pub(super) const COMMAND_GRANT: &str = shared::LOCAL_CLI_COMMAND_GRANT_0;

pub(super) const CAPABILITY: &str = r#"create table if not exists local_cli_grant_capability (
            cli_id text not null,
            capability text not null
                check (capability in ('loopback-network', 'state-dir-read', 'state-dir-write')),
            state text not null check (state in ('on', 'off')),
            revision integer not null check (revision >= 1),
            updated_at text not null,
            primary key (cli_id, capability)
        )"#;
