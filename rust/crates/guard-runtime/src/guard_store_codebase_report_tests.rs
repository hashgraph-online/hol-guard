use super::*;

const SCHEMA: &str = r#"
create table workspace_assessment_state (
    codebase_key text not null, worktree_key text not null, private_root text not null,
    dirty_generation integer not null default 0, last_completed_generation integer not null default 0,
    last_scan_at_ms integer, paused integer not null default 0, admitted_at_ms integer not null,
    primary key (codebase_key, worktree_key)
);
create table workspace_assessment_ended_admissions (
    codebase_key text not null, worktree_key text not null, ended_at_ms integer not null,
    primary key (codebase_key, worktree_key)
);
create table workspace_assessment_runs (
    run_id text not null primary key, codebase_key text not null, worktree_key text not null,
    state text not null, created_at_ms integer not null,
    coverage_json text not null default '{"fixture":"not a report field"}',
    findings_json text not null default '["not a report field"]'
);
create index workspace_assessment_recent on workspace_assessment_runs
    (codebase_key, worktree_key, created_at_ms desc);
"#;

fn admit(connection: &Connection, codebase: &str, worktree: &str, admitted: i64, paused: bool) {
    connection
        .execute(
            "insert into workspace_assessment_state
               (codebase_key, worktree_key, private_root, admitted_at_ms, paused)
             values (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                codebase,
                worktree,
                format!("/example/{codebase}/{worktree}"),
                admitted,
                paused
            ],
        )
        .expect("admit fixture");
}

fn run(
    connection: &Connection,
    codebase: &str,
    worktree: &str,
    id: &str,
    state: &str,
    created: i64,
) {
    connection
        .execute(
            "insert into workspace_assessment_runs (run_id, codebase_key, worktree_key, state, created_at_ms)
             values (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![id, codebase, worktree, state, created],
        )
        .expect("add fixture run");
}

fn read(
    connection: &Connection,
    format: &str,
    warning: bool,
    after: Value,
    budget: usize,
) -> StoreResult<Value> {
    let args = json!({"report_format":format,"checks_disabled":warning,"after":after});
    report_page(connection, &Args(args.as_object().expect("args")), budget)
}

#[test]
fn report_joins_by_identity_honors_time_and_id_tie_and_keeps_private_run_payload_out() {
    let db = Connection::open_in_memory().expect("store");
    db.execute_batch(SCHEMA).expect("schema");
    admit(&db, "alpha", "same", 1, false);
    admit(&db, "beta", "same", 1, false);
    admit(&db, "alpha", "paused", 2, true);
    // Newest selection is not insertion order, and identical worktree keys
    // in different codebases are distinct report rows.
    run(&db, "alpha", "same", "higher", "failed", 30);
    run(&db, "alpha", "same", "a-lower", "completed", 30);
    run(&db, "alpha", "same", "old", "queued", 20);
    run(&db, "beta", "same", "beta-run", "partial", 40);
    run(&db, "alpha", "paused", "pause-run", "running", 45);
    db.execute(
        "insert into workspace_assessment_ended_admissions values ('alpha', 'paused', 50)",
        [],
    )
    .expect("end admission");
    let answer = read(&db, "json", true, Value::Null, PAGE_BYTES).expect("report");
    assert_eq!(answer["warning"], WARNING);
    assert!(answer["next"].is_null());
    let rows = answer["items"].as_array().expect("items");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["root"], "/example/alpha/same");
    assert_eq!(rows[0]["check_state"], "last check failed");
    assert_eq!(rows[1]["check_state"], "partly checked");
    assert_eq!(rows[2]["paused"], true);
    assert_eq!(rows[2]["ended"], true);
    assert_eq!(rows[2]["check_state"], "paused");
    assert!(rows.iter().all(|row| {
        row.as_object().is_some_and(|fields| fields.len() == 11)
            && row.get("coverage_json").is_none()
            && row.get("findings_json").is_none()
            && row.get("run_id").is_none()
            && row.get("newest_state").is_none()
    }));
}

#[test]
fn paging_excludes_new_worktrees_and_runs_even_if_they_sort_after_the_cursor() {
    let root = tempfile::tempdir().expect("temporary fixture store");
    let file = root.path().join("workspace.db");
    let reader = Connection::open(&file).expect("reader");
    reader.execute_batch(SCHEMA).expect("schema");
    let writer = Connection::open(file).expect("writer");
    admit(&writer, "a", "first", 1, false);
    admit(&writer, "b", "second", 2, false);
    admit(&writer, "c", "third", 3, false);
    run(&writer, "b", "second", "before", "completed", 9);

    let first = read(&reader, "json", false, Value::Null, 1).expect("first page");
    let cursor = first["next"].clone();
    assert_eq!(first["items"][0]["worktree_key"], "first");
    assert_eq!(cursor, json!([1, "first", "a", 3, 1]));

    // Other connection may queue another run or admit another folder after
    // the first response. Neither may enter this cursor's listing.
    admit(&writer, "d", "out-of-cutoff", 4, false);
    run(&writer, "b", "second", "later", "queued", 10);
    // Previously selected rows remain live, just like the older paged reads:
    // a later dirty generation should appear without selecting a newer run.
    writer
        .execute(
            "update workspace_assessment_state set dirty_generation=1 where codebase_key='b'",
            [],
        )
        .expect("change a watched repo");

    let second = read(&reader, "json", false, cursor, 1).expect("second page");
    assert_eq!(
        second["items"][0]["check_state"],
        "changed since last check"
    );
    assert_eq!(second["next"], json!([2, "second", "b", 3, 1]));
    let third = read(&reader, "json", false, second["next"].clone(), 1).expect("third page");
    assert_eq!(third["items"][0]["worktree_key"], "third");
    assert_eq!(third["items"][0]["check_state"], "waiting to check");
    assert!(third["next"].is_null());
}

#[test]
fn terminal_pages_preserve_first_header_last_warning_and_empty_copy() {
    let db = Connection::open_in_memory().expect("store");
    db.execute_batch(SCHEMA).expect("schema");
    let empty = read(&db, "text", true, Value::Null, 1).expect("empty report");
    assert_eq!(empty["text"], format!("{EMPTY}\n{WARNING}\n"));
    admit(&db, "a", "first", 1, false);
    admit(&db, "b", "second", 2, false);
    run(&db, "a", "first", "run", "queued", 1);
    let first = read(&db, "text", true, Value::Null, 1).expect("first page");
    let last = read(&db, "text", true, first["next"].clone(), 1).expect("last page");
    assert_eq!(
        first["text"],
        format!("{HEADING}\n  /example/a/first  (checking)\n")
    );
    assert_eq!(
        last["text"],
        format!("  /example/b/second  (waiting to check)\n{WARNING}\n")
    );
    assert!(last["next"].is_null());
}

#[test]
fn invalid_report_requests_are_not_treated_as_legacy_reads() {
    let db = Connection::open_in_memory().expect("store");
    db.execute_batch(SCHEMA).expect("schema");
    assert!(read(&db, "other", false, Value::Null, 1).is_err());
    assert!(read(&db, "json", false, json!([1, "a", "b"]), 1).is_err());
    assert!(read(&db, "json", false, json!([1, "a", "b", 0, 2]), 1).is_err());
}

#[test]
fn multibyte_keys_in_both_cursor_fields_survive_a_page_boundary() {
    let db = Connection::open_in_memory().expect("store");
    db.execute_batch(SCHEMA).expect("schema");
    let codebase = "界".repeat(64);
    let worktree = "é".repeat(64);
    admit(&db, &codebase, &worktree, 1, false);
    admit(&db, "b", "last", 2, false);

    for format in ["json", "text"] {
        let first = read(&db, format, false, Value::Null, 1).expect("first page");
        assert_eq!(first["next"][1], worktree);
        assert_eq!(first["next"][2], codebase);
        let cursor = first["next"].clone();
        let last = read(&db, format, false, cursor, 1).expect("last page");
        assert!(last["next"].is_null());
        if format == "json" {
            assert_eq!(last["items"][0]["root"], "/example/b/last");
        } else {
            assert!(last["text"].as_str().unwrap().contains("/example/b/last"));
        }
    }
}

#[test]
fn the_public_route_bounds_short_rows_as_well_as_page_bytes() {
    let db = Connection::open_in_memory().expect("store");
    db.execute_batch(SCHEMA).expect("schema");
    for i in 0..MAX_PAGE_ROWS + 3 {
        admit(
            &db,
            "a",
            &format!("fixture-{i:04}"),
            i64::try_from(i).expect("index"),
            false,
        );
    }
    let first = read(&db, "json", false, Value::Null, PAGE_BYTES).expect("first report page");
    assert_eq!(
        first["items"].as_array().expect("items").len(),
        MAX_PAGE_ROWS
    );
    let last =
        read(&db, "json", false, first["next"].clone(), PAGE_BYTES).expect("last report page");
    assert_eq!(last["items"].as_array().expect("items").len(), 3);
    assert!(last["next"].is_null());
}
