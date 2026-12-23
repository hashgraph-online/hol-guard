use super::*;
use serde_json::json;

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "create table artifact_inventory (
           artifact_id text, harness text, artifact_name text, artifact_type text,
           source_scope text, config_path text, first_seen_at text, last_seen_at text,
           removed_at text, present integer, artifact_hash text, launch_command text
         );
         create table sync_state (state_key text primary key, payload_json text);",
    )
    .unwrap();
    db
}

fn request() -> Value {
    json!({
        "hash_key": "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk",
        "last": null,
        "now": "2026-11-02T12:00:00+00:00",
        "force_full": false,
        "detail": true,
        "max_payload_bytes": 65536,
        "client": {"version": "1"},
        "machine": {"hostHash": "h"},
        "policy": {"mode": "enforce"},
        "runtimes": null,
        "tools": []
    })
}

fn row(name: &str, present: bool, removed: Option<&str>) -> Value {
    json!({
        "harness":"codex",
        "artifact_name": name,
        "artifact_type":"skill",
        "source_scope":"workspace",
        "config_path":format!("/synthetic/{name}/SKILL.md"),
        "first_seen_at":"2026-10-01T00:00:00Z",
        "last_seen_at":"2026-10-02T00:00:00Z",
        "removed_at":removed,
        "present":present,
        "artifact_hash":""
    })
}

fn insert(db: &Connection, name: &str, present: bool, removed: Option<&str>) {
    db.execute(
        "insert into artifact_inventory values(
          ?1, 'codex', ?1, 'skill', 'workspace', ?2, '2026-10-01T00:00:00Z',
          '2026-10-02T00:00:00Z', ?3, ?4, '', 'never-project-this-value')",
        rusqlite::params![name, format!("/synthetic/{name}/SKILL.md"), removed, present],
    )
    .unwrap();
}

#[test]
fn database_snapshot_matches_legacy_ordered_union_and_projection() {
    let db = fixture();
    insert(&db, "unique", true, None);
    insert(&db, "removed", false, Some("2026-10-03T00:00:00Z"));
    insert(&db, "duplicate", true, None);
    let state = json!({"rows":[row("duplicate",true,None), false, row("removed",true,None), row("cached",true,None)]});
    db.execute("insert into sync_state values(?1, ?2)", (AIBOM, state.to_string())).unwrap();
    let args = request();
    let actual = build(&db, &Args(args.as_object().unwrap())).unwrap();
    let mut previous = args;
    previous["rows"] = json!([[
        row("duplicate", true, None),
        row("removed", false, Some("2026-10-03T00:00:00Z")),
        row("unique", true, None),
        row("removed", true, None),
        row("cached", true, None),
    ]]);
    let expected = crate::fleet_posture_inventory::dispatch("fleet_posture_build", &previous).unwrap();
    assert_eq!(actual, expected);
    assert!(!actual.to_string().contains("never-project-this-value"));
}

#[test]
fn read_does_not_stop_at_a_legacy_page_boundary() {
    let db = fixture();
    db.execute_batch(
        "with recursive seq(n) as (select 1 union all select n+1 from seq where n < 4100)
         insert into artifact_inventory
           select printf('%05d',n), 'codex', printf('%05d',n), 'skill', 'workspace',
             '/synthetic/SKILL.md','2026-10-01T00:00:00Z','2026-10-02T00:00:00Z',
             null, 1, '', 'never-project-this-value' from seq;",
    )
    .unwrap();
    let rows = table_rows(&db).unwrap();
    assert_eq!(rows.len(), 4100);
    assert_eq!(rows.last().unwrap()["artifact_name"], "04100");
    assert!(!rows[0].as_object().unwrap().contains_key("launch_command"));
}

#[test]
fn malformed_or_oversized_sources_never_return_a_partial_projection() {
    let db = fixture();
    insert(&db, "small", true, None);
    let args = request();
    db.execute("insert into sync_state values(?1, 'not-json')", [AIBOM]).unwrap();
    assert!(build(&db, &Args(args.as_object().unwrap())).is_err());
    db.execute("delete from sync_state", []).unwrap();
    db.execute("update artifact_inventory set config_path=cast(zeroblob(?1) as text)", [MAX_PROJECTED_BYTES as i64 + 1]).unwrap();
    assert!(build(&db, &Args(args.as_object().unwrap())).is_err());
}
