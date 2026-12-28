//! A store-wide clock orders discovery admissions across writer restarts.
//! Allocate a ticket before enqueueing, outside the queue mutex. Holes from
//! refused submissions are harmless. Old executables write only the action
//! table, so their writes must participate in the same order via triggers.
use super::{exec, json, query_one, text, value_error, Connection, StoreResult, Value};

pub(super) fn ensure(connection: &Connection) -> StoreResult<()> {
    exec(
        connection,
        "create table if not exists local_mcp_discovery_order (
        cli_id text not null, identity_hash text not null, provider text not null,
        tool_slug text not null, writer text not null, sequence text not null,
        primary key (cli_id, identity_hash, provider, tool_slug),
        foreign key (cli_id, identity_hash, provider, tool_slug)
        references local_mcp_provider_action(cli_id, identity_hash, provider, tool_slug)
        on delete cascade) without rowid",
        &[],
    )?;
    exec(
        connection,
        "create table if not exists local_mcp_discovery_clock (
            id integer primary key check (id = 1), epoch text not null,
            tick integer not null check (typeof(tick) = 'integer' and tick >= 0))",
        &[],
    )?;
    let created = exec(
        connection,
        "insert into local_mcp_discovery_clock values (1, lower(hex(randomblob(16))), 0)
         on conflict(id) do nothing",
        &[],
    )?;
    if created != 0 {
        // Before the first ticket every existing action is a baseline.
        // In particular do not trust side rows from pre-trigger versions.
        exec(
            connection,
            "insert into local_mcp_discovery_order
             select cli_id, identity_hash, provider, tool_slug, epoch, '0000000000000000'
             from local_mcp_provider_action cross join local_mcp_discovery_clock
             where provider = 'composio'
             on conflict(cli_id, identity_hash, provider, tool_slug)
             do update set writer = excluded.writer, sequence = excluded.sequence",
            &[],
        )?;
    }
    for event in ["insert", "update"] {
        let sql = format!(
            "create trigger if not exists local_mcp_discovery_{event}
             after {event} on local_mcp_provider_action when new.provider = 'composio'
             begin
                update local_mcp_discovery_clock set tick = tick + 1 where id = 1;
                insert into local_mcp_discovery_order
                select new.cli_id, new.identity_hash, new.provider, new.tool_slug,
                       epoch, printf('%016x', tick) from local_mcp_discovery_clock where id = 1
                on conflict(cli_id, identity_hash, provider, tool_slug)
                do update set writer = excluded.writer, sequence = excluded.sequence;
             end"
        );
        exec(connection, &sql, &[])?;
    }
    Ok(())
}

pub(crate) fn reserve(connection: &Connection) -> StoreResult<Value> {
    ensure(connection)?;
    exec(
        connection,
        "update local_mcp_discovery_clock set tick = tick + 1 where id = 1",
        &[],
    )?;
    let row = query_one(
        connection,
        "select 'd1.' || epoch || '.' || printf('%016x', tick) as ticket
         from local_mcp_discovery_clock where id = 1",
        &[],
    )?;
    match row {
        Some(row) => Ok(json!(text(&row, "ticket"))),
        None => value_error("missing provider discovery clock"),
    }
}
