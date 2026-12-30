//! Exact historical local CLI schema SQL for the test-only bootstrap phase.

pub(super) const MARKER: &str = r#"create table if not exists local_cli_schema_migration (
            singleton integer primary key check (singleton = 1),
            version integer not null,
            checksum text not null
        )"#;

pub(super) const OBSERVATION: &str = r#"create table if not exists local_cli_observation (
            cli_id text primary key,
            identity_hash text not null,
            kind text not null check (kind in ('executable', 'script')),
            name text not null,
            interpreter_name text,
            example_label text not null,
            observed_count integer not null check (observed_count >= 1),
            last_seen_at text not null,
            source_path text,
            help_status text,
            surface text not null default 'cli' check (surface in ('cli', 'mcp', 'package-scripts')),
            server_identity_hash text,
            server_command text,
            server_args_hash text,
            source_label text,
            remote_origin text,
            declared_sources_json text
        )"#;

pub(super) const GRANT: &str = r#"create table if not exists local_cli_grant (
            cli_id text primary key,
            identity_hash text not null,
            state text not null check (state in ('allowed', 'blocked')),
            revision integer not null check (revision >= 1),
            updated_at text not null
        )"#;

pub(super) const AUTHORITY: &str = r#"create table if not exists local_cli_authority (
            singleton integer primary key check (singleton = 1),
            revision integer not null check (revision >= 0)
        )"#;

#[cfg(test)]
pub(super) const OBSERVATION_V4: &str = r#"create table local_cli_observation (
            cli_id text primary key,
            identity_hash text not null,
            kind text not null check (kind in ('executable', 'script')),
            name text not null,
            interpreter_name text,
            example_label text not null,
            observed_count integer not null check (observed_count >= 1),
            last_seen_at text not null,
            source_path text,
            help_status text,
            surface text not null default 'cli' check (surface in ('cli', 'mcp', 'package-scripts')),
            server_identity_hash text,
            server_command text,
            server_args_hash text
        )"#;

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

pub(super) const PROVIDER_ACTION: &str = r#"create table if not exists local_mcp_provider_action (
            cli_id text not null,
            identity_hash text not null,
            provider text not null check (provider = 'composio'),
            tool_slug text not null,
            toolkit text not null,
            description text not null,
            input_schema_json text not null,
            authority_hash text not null,
            full_schema integer not null check (full_schema in (0, 1)),
            source_tool text not null,
            revision integer not null check (revision >= 1),
            updated_at text not null,
            primary key (cli_id, identity_hash, provider, tool_slug)
        )"#;

pub(super) const PROVIDER_GRANT: &str = r#"create table if not exists local_mcp_provider_grant (
            cli_id text not null,
            identity_hash text not null,
            tool_slug text not null,
            state text not null check (state in ('review', 'block')),
            updated_at text not null,
            primary key (cli_id, identity_hash, tool_slug)
        )"#;

pub(super) const PROVIDER_AUTHORITY: &str = r#"create table if not exists local_mcp_provider_authority (
            cli_id text not null, identity_hash text not null, digest text not null,
            primary key (cli_id, identity_hash)
        )"#;

pub(super) const MCP_CATALOG: &str = r#"create table if not exists local_mcp_catalog (
            cli_id text primary key,
            identity_hash text not null,
            catalog_json text not null,
            revision integer not null check (revision >= 1),
            updated_at text not null,
            last_complete_at text
        )"#;

pub(super) const TOOL_AUTHORITY: &str = r#"create table if not exists local_mcp_tool_authority (
            cli_id text not null, identity_hash text not null, tool_name text not null,
            catalog_revision integer not null, authority_hash text not null,
            primary key (cli_id, identity_hash, tool_name)
        )"#;

pub(super) const WORKFLOW_PROPOSAL: &str = r#"create table if not exists local_mcp_workflow_proposal (
            cli_id text not null, identity_hash text not null, proposal_id text not null,
            proposal_json text not null, seen_at text not null,
            primary key (cli_id, identity_hash, proposal_id)
        )"#;

pub(super) const COMMAND: &str = r#"create table if not exists local_cli_command (
            cli_id text not null,
            command_id text not null,
            name text not null,
            usage text not null,
            description text not null,
            parent_id text,
            sort_index integer not null check (sort_index >= 0),
            primary key (cli_id, command_id)
        )"#;

pub(super) const COMMAND_GRANT: &str = r#"create table if not exists local_cli_command_grant (
            cli_id text not null,
            command_id text not null,
            state text not null check (state in ('inherit', 'allow', 'review', 'block')),
            primary key (cli_id, command_id)
        )"#;

pub(super) const CAPABILITY: &str = r#"create table if not exists local_cli_grant_capability (
            cli_id text not null,
            capability text not null
                check (capability in ('loopback-network', 'state-dir-read', 'state-dir-write')),
            state text not null check (state in ('on', 'off')),
            revision integer not null check (revision >= 1),
            updated_at text not null,
            primary key (cli_id, capability)
        )"#;
