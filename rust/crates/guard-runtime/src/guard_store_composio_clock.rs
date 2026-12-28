//! Order discovery before admission. Store only a bounded record fingerprint,
//! never a second copy of the response. Legacy action writes advance the same clock.
use super::{
    dumps_sorted, exec, hex_sha256, json, query_one, text, value_error, Args, Connection,
    StoreResult, Value,
};

const CLOCK: &str = "CREATE TABLE local_mcp_discovery_clock (
    id integer primary key check (id = 1), epoch text not null,
    tick integer not null check (typeof(tick) = 'integer' and tick >= 0))";
const ORDERS: &str = "CREATE TABLE local_mcp_discovery_order (
    cli_id text not null, identity_hash text not null, provider text not null,
    tool_slug text not null, writer text not null, sequence text not null,
    primary key (cli_id, identity_hash, provider, tool_slug),
    foreign key (cli_id, identity_hash, provider, tool_slug)
    references local_mcp_provider_action(cli_id, identity_hash, provider, tool_slug)
    on delete cascade) without rowid";
const TICKETS: &str = "CREATE TABLE local_mcp_discovery_ticket (
    tick integer primary key, ticket text not null unique, identity_hash text not null,
    fingerprint text not null, settled integer not null default 0 check(settled in (0,1)))";
const DELETE_ACTION: &str = "CREATE TRIGGER local_mcp_discovery_delete
    after delete on local_mcp_provider_action when old.provider = 'composio'
    begin
        delete from local_mcp_discovery_order where cli_id = old.cli_id
            and identity_hash = old.identity_hash and provider = old.provider
            and tool_slug = old.tool_slug;
        delete from local_mcp_discovery_ticket where identity_hash = old.identity_hash and settled = 1;
    end";

// Forget writes a tombstone even when the connection has no catalog yet.
// Retention pruning does not, and must leave outstanding deliveries alone.
fn forget(event: &str) -> String {
    format!(
        "CREATE TRIGGER local_mcp_discovery_forget_{event}
        after {event} on local_cli_forgotten
        begin
            delete from local_mcp_discovery_ticket where identity_hash = new.identity_hash;
        end"
    )
}

fn stamp(event: &str) -> String {
    format!(
        "CREATE TRIGGER local_mcp_discovery_{event}
        after {event} on local_mcp_provider_action when new.provider = 'composio'
        begin
            update local_mcp_discovery_clock set tick = tick + 1 where id = 1;
            insert into local_mcp_discovery_order
            select new.cli_id, new.identity_hash, new.provider, new.tool_slug,
                   epoch, printf('%016x', tick) from local_mcp_discovery_clock where id = 1
            on conflict(cli_id, identity_hash, provider, tool_slug)
            do update set writer = excluded.writer, sequence = excluded.sequence;
        end"
    )
}

// The caller holds the store write transaction. Only derived ordering data is
// rebuilt. A missing trigger makes the previous epoch unreliable even when all
// its rows look current. Old tickets must then fail explicitly.
pub(super) fn ensure(connection: &Connection) -> StoreResult<()> {
    let insert = stamp("insert");
    let update = stamp("update");
    crate::guard_store_local_cli::ensure_retention_tables(connection)?;
    let forgotten = forget("insert");
    let refreshed = forget("update");
    let definitions = [
        CLOCK,
        ORDERS,
        TICKETS,
        &insert,
        &update,
        DELETE_ACTION,
        &forgotten,
        &refreshed,
    ];
    let mut current = true;
    for sql in definitions {
        let name = sql.split_whitespace().nth(2).expect("static schema name");
        let actual = query_one(
            connection,
            "select sql from sqlite_master where name = ?",
            &[json!(name)],
        )?;
        if actual.as_ref().is_none_or(|row| text(row, "sql") != sql) {
            current = false;
            break;
        }
    }
    if current
        && query_one(
            connection,
            "select 1 from local_mcp_discovery_clock where id = 1",
            &[],
        )?
        .is_some()
    {
        return Ok(());
    }
    for sql in [
        "drop trigger if exists local_mcp_discovery_insert",
        "drop trigger if exists local_mcp_discovery_update",
        "drop trigger if exists local_mcp_discovery_delete",
        "drop trigger if exists local_mcp_discovery_forget_insert",
        "drop trigger if exists local_mcp_discovery_forget_update",
        "drop table if exists local_mcp_discovery_order",
        "drop table if exists local_mcp_discovery_ticket",
        "drop table if exists local_mcp_discovery_clock",
    ] {
        exec(connection, sql, &[])?;
    }
    for sql in definitions {
        exec(connection, sql, &[])?;
    }
    exec(
        connection,
        "insert into local_mcp_discovery_clock values (1, lower(hex(randomblob(16))), 0)",
        &[],
    )?;
    exec(
        connection,
        "insert into local_mcp_discovery_order
        select cli_id, identity_hash, provider, tool_slug, epoch, '0000000000000000'
        from local_mcp_provider_action cross join local_mcp_discovery_clock
        where provider = 'composio'",
        &[],
    )?;
    Ok(())
}

fn fingerprint(args: &Args<'_>) -> StoreResult<String> {
    // Only transport flags and the CLI row resolved at delivery may vary.
    let value = json!([
        args.str("identity_hash")?,
        args.opt_str("server_command")?,
        args.str("source_tool")?,
        args.str("seen_at")?,
        args.raw("actions"),
        args.raw("proposals"),
        args.raw("observation")
    ]);
    match dumps_sorted(&value) {
        Some(s) => Ok(hex_sha256(s.as_bytes())),
        None => value_error("invalid provider discovery record"),
    }
}

pub(crate) fn reserve(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let digest = fingerprint(args)?;
    ensure(connection)?;
    exec(
        connection,
        "update local_mcp_discovery_clock set tick = tick + 1 where id = 1",
        &[],
    )?;
    // Only settled history ages out. Refuse new work at capacity instead
    // of invalidating a journal record that may still need its first write.
    exec(
        connection,
        "delete from local_mcp_discovery_ticket where settled = 1 and tick <=
        (select tick - 65536 from local_mcp_discovery_clock where id = 1)",
        &[],
    )?;
    if connection.query_row(
        "select count(*) from local_mcp_discovery_ticket",
        [],
        |row| row.get::<_, i64>(0),
    )? >= 65536
    {
        let removed = exec(
            connection,
            "delete from local_mcp_discovery_ticket where tick =
            (select min(tick) from local_mcp_discovery_ticket where settled = 1)",
            &[],
        )?;
        if removed == 0 {
            return value_error("provider discovery reservations full");
        }
    }
    exec(connection,"insert into local_mcp_discovery_ticket(tick, ticket, identity_hash, fingerprint)
        select tick, 'd2.' || epoch || '.' || printf('%016x',tick) || '.' || lower(hex(randomblob(16))), ?, ?
        from local_mcp_discovery_clock where id = 1", &[json!(args.str("identity_hash")?),json!(digest)])?;
    match query_one(
        connection,
        "select ticket from local_mcp_discovery_ticket
        where tick = (select tick from local_mcp_discovery_clock where id = 1)",
        &[],
    )? {
        Some(row) => Ok(json!(text(&row, "ticket"))),
        None => value_error("missing provider discovery clock"),
    }
}

pub(super) fn verify(
    connection: &Connection,
    args: &Args<'_>,
) -> StoreResult<Option<(String, String, bool)>> {
    let Some(ticket) = args.opt_str("discovery_id")? else {
        return Ok(None);
    };
    let row = query_one(
        connection,
        "select c.epoch, t.settled, printf('%016x',t.tick) as sequence
        from local_mcp_discovery_ticket t cross join local_mcp_discovery_clock c
        where c.id = 1 and t.tick between 1 and c.tick and t.ticket = ? and t.fingerprint = ?
        and substr(t.ticket,1,53) = 'd2.' || c.epoch || '.' || printf('%016x',t.tick) || '.'",
        &[json!(ticket), json!(fingerprint(args)?)],
    )?;
    match row {
        Some(row) => Ok(Some((
            text(&row, "epoch").to_owned(),
            text(&row, "sequence").to_owned(),
            super::int(&row, "settled") == 1,
        ))),
        None => value_error("provider discovery order unavailable"),
    }
}
