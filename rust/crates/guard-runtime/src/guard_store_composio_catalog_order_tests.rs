//! Timestamp and retry ordering of discovery metadata in the real store.

use super::*;

fn catalog_row(fixture: &Fixture, slug: &str) -> Value {
    let connection = Connection::open(fixture.home.join("guard.db")).unwrap();
    connection
        .query_row(
            "select toolkit, description, input_schema_json, authority_hash, full_schema, \
             source_tool, revision, updated_at from local_mcp_provider_action where tool_slug = ?",
            [slug],
            |row| {
                Ok(json!({
                    "toolkit": row.get::<_, String>(0)?,
                    "description": row.get::<_, String>(1)?,
                    "schema": row.get::<_, String>(2)?,
                    "authority_hash": row.get::<_, String>(3)?,
                    "full_schema": row.get::<_, i64>(4)?,
                    "source_tool": row.get::<_, String>(5)?,
                    "revision": row.get::<_, i64>(6)?,
                    "updated_at": row.get::<_, String>(7)?,
                }))
            },
        )
        .unwrap()
}

fn authority(fixture: &Fixture) -> String {
    Connection::open(fixture.home.join("guard.db"))
        .unwrap()
        .query_row(
            "select digest from local_mcp_provider_authority",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn dated_step(fixture: &Fixture, seen: &str, toolkit: &str, retrying: bool) -> Value {
    let mut step = fixture.step("first_discovery", 0);
    step["wire_args"]["seen_at"] = json!(seen);
    step["wire_args"]["actions"][0]["toolkit"] = json!(toolkit);
    if retrying {
        step["wire_args"]["retrying_discovery"] = json!(true);
    }
    step
}

#[test]
fn older_and_equal_ambiguous_retries_do_not_replace_catalog_authority() {
    const SLUG: &str = "SLACK_SEARCH_MESSAGES";
    let fixture = Fixture::new("composio-discovery-order");
    assert_eq!(
        fixture.run(&fixture.step("first_discovery", 0))["status"],
        "ok"
    );
    let seen = "2026-09-27T12:01:00.123456+00:00";
    let mut newer = dated_step(&fixture, seen, "newer", false);
    newer["wire_args"]["actions"][0]["description"] = json!("Newer display");
    newer["wire_args"]["actions"][0]["input_schema"] =
        json!({"type":"object","required":["query"]});
    newer["wire_args"]["actions"][0]["full_schema"] = json!(false);
    assert_eq!(
        fixture.run(&newer)["payload"],
        json!({"authority_changed":true})
    );
    let stored = catalog_row(&fixture, SLUG);
    let digest = authority(&fixture);
    assert_eq!(stored["revision"], 2);
    for (stamp, retrying) in [
        // The lexically later spelling is actually one microsecond older.
        ("2026-09-27T13:01:00.123455+01:00", false),
        ("2026-09-27T13:01:00.123455+01:00", true),
        ("2026-09-27T07:01:00.123456-05:00", true),
        ("2026-09-27T12:03:00Z", true),
    ] {
        let mut stale = dated_step(&fixture, stamp, "older", retrying);
        stale["wire_args"]
            .as_object_mut()
            .unwrap()
            .remove("barrier_closed");
        assert_eq!(
            fixture.run(&stale)["payload"],
            json!({"authority_changed":false})
        );
        assert_eq!(catalog_row(&fixture, SLUG), stored);
        assert_eq!(authority(&fixture), digest);
    }

    // A fresh/direct equal-time call is still a legitimate next observation.
    let mut equal = dated_step(&fixture, seen, "fresh-equal", false);
    equal["wire_args"]["discovery_id"] = reserve(&fixture, &equal);
    assert_eq!(
        fixture.run(&equal)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(catalog_row(&fixture, SLUG)["revision"], 3);
    let mut fresh_retry = dated_step(&fixture, "2026-09-27T12:01:00.123457Z", "newer-retry", true);
    fresh_retry["wire_args"]["discovery_id"] = reserve(&fixture, &fresh_retry);
    fresh_retry["wire_args"]
        .as_object_mut()
        .unwrap()
        .remove("barrier_closed");
    assert_eq!(
        fixture.run(&fresh_retry)["payload"],
        json!({"need_barrier":true})
    );
    assert_eq!(catalog_row(&fixture, SLUG)["revision"], 3);
    fresh_retry["wire_args"]["barrier_closed"] = json!(true);
    assert_eq!(
        fixture.run(&fresh_retry)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(catalog_row(&fixture, SLUG)["revision"], 4);
}

#[test]
fn stale_subsets_keep_new_slugs_and_distinct_proposals_without_refreshing_old_ones() {
    const FIRST: &str = "SLACK_SEARCH_MESSAGES";
    const NEW: &str = "SLACK_SEND_MESSAGE";
    let fixture = Fixture::new("composio-discovery-subsets");
    let now = "2026-09-27T12:02:00Z";
    let old = "2026-09-27T12:01:00Z";
    let proposal = json!({"primary":[FIRST],"supporting":[],"guidance_present":true});
    let distinct = json!({"primary":[NEW],"supporting":[FIRST],"guidance_present":false});
    let mut initial = dated_step(&fixture, now, "newer", false);
    initial["wire_args"]["proposals"] = json!([proposal.clone()]);
    assert_eq!(fixture.run(&initial)["status"], "ok");
    let stored = catalog_row(&fixture, FIRST);
    let mut delayed = dated_step(&fixture, old, "stale", true);
    let mut other = delayed["wire_args"]["actions"][0].clone();
    other["tool_slug"] = json!(NEW);
    let mut second = other.clone();
    second["toolkit"] = json!("second-in-batch");
    let stale = delayed["wire_args"]["actions"][0].clone();
    delayed["wire_args"]["actions"] = json!([stale, other, second]);
    delayed["wire_args"]["proposals"] = json!([proposal, distinct]);
    delayed["wire_args"]
        .as_object_mut()
        .unwrap()
        .remove("barrier_closed");
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"need_barrier":true})
    );
    assert_eq!(fixture.action_rows(), 1);
    delayed["wire_args"]["barrier_closed"] = json!(true);
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(catalog_row(&fixture, FIRST), stored);
    assert_eq!(catalog_row(&fixture, NEW)["revision"], 2);
    let connection = Connection::open(fixture.home.join("guard.db")).unwrap();
    let mut statement = connection
        .prepare(
            "select proposal_json, seen_at from local_mcp_workflow_proposal order by seen_at desc",
        )
        .unwrap();
    let rows: Vec<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, now);
    assert_eq!(rows[1].1, old);
    assert_eq!(
        serde_json::from_str::<Value>(&rows[1].0).unwrap()["primary"],
        json!([NEW])
    );
}

fn reserve(fixture: &Fixture, step: &Value) -> Value {
    let reply =
        fixture.run(&json!({"method":"reserve_composio_discovery","wire_args":step["wire_args"]}));
    assert_eq!(reply["status"], "ok", "{reply}");
    reply["payload"].clone()
}

#[test]
fn store_tickets_survive_restart_and_legacy_parent_upserts() {
    const SLUG: &str = "SLACK_SEARCH_MESSAGES";
    let fixture = Fixture::new("composio-discovery-restart");
    let mut delayed = dated_step(&fixture, "2026-09-27T12:03:00Z", "old", false);
    delayed["wire_args"]["discovery_id"] = reserve(&fixture, &delayed);
    delayed["wire_args"]["barrier_closed"] = json!(false);
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"need_barrier":true})
    );
    delayed["wire_args"]["retrying_discovery"] = json!(true);
    delayed["wire_args"]["barrier_closed"] = json!(true);
    let mut fresh = dated_step(&fixture, "2026-09-27T12:02:00Z", "replacement", false);
    fresh["wire_args"]["retrying_discovery"] = json!(false);
    fresh["wire_args"]["actions"][0]["input_schema"] =
        json!({"type":"object","required":["fresh"]});
    fresh["wire_args"]["discovery_id"] = reserve(&fixture, &fresh);
    assert_eq!(
        fixture.run(&fresh)["payload"],
        json!({"authority_changed":true})
    );
    let row = catalog_row(&fixture, SLUG);
    let digest = authority(&fixture);
    assert_eq!(row["updated_at"], "2026-09-27T12:02:00Z");
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"authority_changed":false})
    );
    assert_eq!(catalog_row(&fixture, SLUG), row);
    assert_eq!(authority(&fixture), digest);

    // Reserve a newer delivery, then let an older executable change the
    // action without touching any of the clock tables itself.
    delayed["wire_args"]["discovery_id"] = reserve(&fixture, &delayed);
    Connection::open(fixture.home.join("guard.db"))
        .unwrap()
        .execute(
            "update local_mcp_provider_action set toolkit = 'legacy', revision = revision + 1",
            [],
        )
        .unwrap();
    let legacy = catalog_row(&fixture, SLUG);
    assert_eq!(legacy["toolkit"], "legacy");
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"authority_changed":false})
    );
    assert_eq!(catalog_row(&fixture, SLUG), legacy);

    delayed["wire_args"]["discovery_id"] = json!("legacy-no-ticket");
    assert_eq!(
        fixture.run(&delayed)["payload"]["message"],
        "provider discovery order unavailable"
    );
    assert_eq!(catalog_row(&fixture, SLUG), legacy);

    // A genuinely later retry must go through the barrier and apply even
    // when its wall clock is earlier than the legacy update.
    delayed["wire_args"]["seen_at"] = json!("2026-09-27T12:00:00Z");
    delayed["wire_args"]["discovery_id"] = reserve(&fixture, &delayed);
    delayed["wire_args"]["barrier_closed"] = json!(false);
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"need_barrier":true})
    );
    delayed["wire_args"]["barrier_closed"] = json!(true);
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(
        catalog_row(&fixture, SLUG)["updated_at"],
        "2026-09-27T12:00:00Z"
    );
}

#[test]
fn migrations_invalidate_unprovable_tickets_and_forget_removes_order() {
    let fixture = Fixture::new("composio-ticket-upgrade");
    let db = Connection::open(fixture.home.join("guard.db")).unwrap();
    db.execute_batch("create table local_mcp_discovery_order(cli_id text,identity_hash text,provider text,tool_slug text,writer text,sequence text);
        create trigger local_mcp_discovery_update after update on local_mcp_provider_action begin select 1; end;").unwrap();
    let mut step = dated_step(&fixture, "2026-09-27T12:01:00Z", "one", false);
    let ticket = reserve(&fixture, &step);
    let foreign = Fixture::new("composio-ticket-foreign");
    let other = reserve(&foreign, &step);
    for invalid in [
        other,
        json!(format!("{}.unissued", ticket.as_str().unwrap())),
    ] {
        step["wire_args"]["discovery_id"] = invalid;
        assert_eq!(fixture.run(&step)["status"], "error");
        assert_eq!(fixture.action_rows(), 0);
    }
    step["wire_args"]["discovery_id"] = ticket;
    let mut different = step.clone();
    different["wire_args"]["actions"][0]["toolkit"] = json!("changed");
    assert_eq!(fixture.run(&different)["status"], "error");
    assert_eq!(fixture.run(&step)["status"], "ok");
    assert_eq!(db.query_row("select count(*) from pragma_foreign_key_list('local_mcp_discovery_order') where on_delete='CASCADE'", [], |r| r.get::<_,i64>(0)).unwrap(),4);
    db.execute("delete from local_mcp_provider_action", [])
        .unwrap();
    assert_eq!(
        db.query_row("select count(*) from local_mcp_discovery_order", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap(),
        0
    );
    assert_eq!(fixture.run(&step)["status"], "error");
    step["wire_args"]["discovery_id"] = reserve(&fixture, &step);
    assert_eq!(fixture.run(&step)["status"], "ok");
    assert_eq!(fixture.action_rows(), 1);
}

#[test]
fn pending_discovery_survives_clock_aging_and_prune_but_not_forget() {
    let fixture = Fixture::new("composio-discovery-retention");
    let db = Connection::open(fixture.home.join("guard.db")).unwrap();
    let mut step = dated_step(&fixture, "2026-09-27T12:01:00Z", "late", true);
    step["wire_args"]["discovery_id"] = reserve(&fixture, &step);
    db.execute("insert into local_cli_forgotten select identity_hash, last_seen_at from local_cli_observation", []).unwrap();
    assert_eq!(fixture.run(&step)["status"], "error");
    assert_eq!(fixture.action_rows(), 0);
    step["wire_args"]["discovery_id"] = reserve(&fixture, &step);
    db.execute(
        "update local_cli_forgotten set forgotten_at='2026-09-27T12:02:00Z'",
        [],
    )
    .unwrap();
    assert_eq!(fixture.run(&step)["status"], "error");
    step["wire_args"]["discovery_id"] = reserve(&fixture, &step);
    db.execute("update local_mcp_discovery_clock set tick=tick+65537", [])
        .unwrap();
    let next = reserve(&fixture, &step);
    assert_eq!(
        fixture.run(&step)["payload"],
        json!({"authority_changed":true})
    );
    db.execute("delete from local_mcp_provider_action", [])
        .unwrap();
    assert_eq!(fixture.run(&step)["status"], "error");
    step["wire_args"]["discovery_id"] = next;
    assert_eq!(
        fixture.run(&step)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(fixture.action_rows(), 1);
}

#[test]
fn deferred_pre_rollback_discovery_cannot_replace_a_later_admission() {
    const SLUG: &str = "SLACK_SEARCH_MESSAGES";
    let fixture = Fixture::new("composio-deferred-clock");
    let initial = dated_step(&fixture, "2026-09-27T12:01:00Z", "initial", false);
    assert_eq!(fixture.run(&initial)["status"], "ok");
    let mut deferred = dated_step(&fixture, "2026-09-27T12:03:00Z", "deferred", true);
    deferred["wire_args"]["discovery_id"] = reserve(&fixture, &deferred);
    deferred["wire_args"]["retrying_discovery"] = json!(false);
    deferred["wire_args"]["barrier_closed"] = json!(false);
    assert_eq!(
        fixture.run(&deferred)["payload"],
        json!({"need_barrier":true})
    );
    let mut fresh = dated_step(&fixture, "2026-09-27T12:02:00Z", "fresh", false);
    fresh["wire_args"]["retrying_discovery"] = json!(false);
    fresh["wire_args"]["actions"][0]["input_schema"] =
        json!({"type":"object","required":["query"]});
    fresh["wire_args"]["discovery_id"] = reserve(&fixture, &fresh);
    assert_eq!(
        fixture.run(&fresh)["payload"],
        json!({"authority_changed":true})
    );
    let stored = catalog_row(&fixture, SLUG);
    let digest = authority(&fixture);
    assert_eq!(stored["updated_at"], "2026-09-27T12:02:00Z");
    assert_eq!(stored["toolkit"], "fresh");
    deferred["wire_args"]["retrying_discovery"] = json!(true);
    deferred["wire_args"]["barrier_closed"] = json!(true);
    assert_eq!(
        fixture.run(&deferred)["payload"],
        json!({"authority_changed":false})
    );
    assert_eq!(catalog_row(&fixture, SLUG), stored);
    assert_eq!(authority(&fixture), digest);
    // A later admission with an earlier wall time must still be honored.
    deferred["wire_args"]["seen_at"] = json!("2026-09-27T12:00:00Z");
    deferred["wire_args"]["discovery_id"] = reserve(&fixture, &deferred);
    assert_eq!(
        fixture.run(&deferred)["payload"],
        json!({"authority_changed":true})
    );
    assert_eq!(
        catalog_row(&fixture, SLUG)["updated_at"],
        "2026-09-27T12:00:00Z"
    );
}

#[test]
fn first_delivery_after_clock_rollback_preserves_the_retry_cutoff() {
    const SLUG: &str = "SLACK_SEARCH_MESSAGES";
    let fixture = Fixture::new("composio-clock-rollback");
    let initial = dated_step(&fixture, "2026-09-27T12:03:00Z", "initial", false);
    assert_eq!(fixture.run(&initial)["status"], "ok");
    let before = catalog_row(&fixture, SLUG);
    let mut fresh = dated_step(&fixture, "2026-09-27T12:01:00Z", "fresh", false);
    fresh["wire_args"]["retrying_discovery"] = json!(false);
    fresh["wire_args"]["barrier_closed"] = json!(false);
    assert_eq!(fixture.run(&fresh)["payload"], json!({"need_barrier":true}));
    assert_eq!(catalog_row(&fixture, SLUG), before);
    fresh["wire_args"]["barrier_closed"] = json!(true);
    assert_eq!(
        fixture.run(&fresh)["payload"],
        json!({"authority_changed":true})
    );
    let after = catalog_row(&fixture, SLUG);
    assert_eq!(after["toolkit"], "fresh");
    assert_eq!(after["revision"], 2);
    assert_eq!(after["updated_at"], before["updated_at"]);
    let delayed = dated_step(&fixture, "2026-09-27T12:02:00Z", "delayed", true);
    assert_eq!(
        fixture.run(&delayed)["payload"],
        json!({"authority_changed":false})
    );
    assert_eq!(catalog_row(&fixture, SLUG), after);
}

#[test]
fn unknown_catalog_timestamps_do_not_authorize_replacement() {
    const SLUG: &str = "SLACK_SEARCH_MESSAGES";
    let fixture = Fixture::new("composio-discovery-invalid-time");
    fixture.run(&fixture.step("first_discovery", 0));
    let before = catalog_row(&fixture, SLUG);
    let invalid = dated_step(&fixture, "invalid+00:00", "invalid", true);
    let reply = fixture.run(&invalid);
    assert_eq!(reply["status"], "error");
    assert_eq!(
        reply["payload"]["message"],
        "invalid provider discovery timestamp"
    );
    assert_eq!(catalog_row(&fixture, SLUG), before);
    Connection::open(fixture.home.join("guard.db"))
        .unwrap()
        .execute(
            "update local_mcp_provider_action set updated_at = 'legacy-invalid'",
            [],
        )
        .unwrap();
    let stored = catalog_row(&fixture, SLUG);
    let digest = authority(&fixture);
    let candidate = dated_step(&fixture, "2026-09-27T12:03:00Z", "unknown-order", false);
    assert_eq!(
        fixture.run(&candidate)["payload"],
        json!({"authority_changed":false})
    );
    assert_eq!(catalog_row(&fixture, SLUG), stored);
    assert_eq!(authority(&fixture), digest);
}

#[test]
fn discovery_observation_keeps_its_latest_timestamp_without_replay_rules() {
    let fixture = Fixture::new("composio-observation-order");
    let first = fixture.step("first_discovery", 0);
    let identity = first["wire_args"]["identity_hash"].clone();
    let cli_id = first["wire_args"]["cli_id"].clone();
    let connection = Connection::open(fixture.home.join("guard.db")).unwrap();
    connection
        .execute_batch(
            "create table local_cli_grant (cli_id text primary key, identity_hash text, \
         state text, revision integer, updated_at text);",
        )
        .unwrap();
    let mut step = json!({"method":"ensure_local_mcp_observation","wire_args":{
        "cli_id":cli_id,"identity_hash":identity.clone(),"kind":"executable",
        "name":"codex_apps","example_label":"codex_apps",
        "server_identity_hash":identity,"server_command":first["wire_args"]["server_command"],
        "server_args_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "seen_at":"2026-09-27T12:02:00Z","clock":"2026-09-27T12:02:00Z",
        "preserve_seen_at":true,"replayed":false
    }});
    assert_eq!(fixture.run(&step)["status"], "ok");
    step["wire_args"]["seen_at"] = json!("2026-09-27T12:01:00Z");
    assert_eq!(fixture.run(&step)["status"], "ok");
    let stamp: String = connection
        .query_row(
            "select last_seen_at from local_cli_observation",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stamp, "2026-09-27T12:02:00Z");
}
