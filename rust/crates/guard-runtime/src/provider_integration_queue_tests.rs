use guard_contracts::ProviderCapabilityV1 as Cap;

use super::*;

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.otherwatch";
const NOW: u64 = 10_000_000;

fn queue() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_lookup_queue_schema(&connection).unwrap();
    connection
}

fn ask(connection: &Connection, provider_id: &str, origin: &str, now_ms: u64) -> bool {
    request_lookup(
        connection,
        provider_id,
        Cap::OriginReputation,
        origin,
        now_ms,
    )
    .unwrap()
}

fn count(connection: &Connection) -> i64 {
    connection
        .query_row("select count(*) from pending_provider_lookups", [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn a_public_origin_is_queued_once_in_its_canonical_spelling() {
    let connection = queue();
    assert!(ask(
        &connection,
        SHIELD,
        "HTTPS://Shop.Example.com:443/",
        NOW
    ));
    assert!(!ask(
        &connection,
        SHIELD,
        "https://shop.example.com",
        NOW + 1
    ));
    assert!(ask(&connection, OTHER, "https://shop.example.com", NOW + 2));
    let taken = take_lookups(&connection, NOW + 3, 8).unwrap();
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].provider_id, SHIELD);
    assert_eq!(taken[0].origin, "https://shop.example.com");
    assert_eq!(
        taken[0].subject,
        origin_subject("https://shop.example.com").unwrap().1
    );
    assert_eq!(count(&connection), 0, "taking removes the request");
}

#[test]
fn an_origin_that_may_not_be_shared_is_never_written() {
    let connection = queue();
    for origin in [
        "http://localhost:3000",
        "http://127.0.0.1",
        "https://intranet",
        "https://printer.local",
        "https://app.internal",
        "https://10.1.2.3",
    ] {
        assert!(!ask(&connection, SHIELD, origin, NOW), "{origin}");
    }
    assert_eq!(count(&connection), 0);
    assert!(request_lookup(
        &connection,
        "not a provider",
        Cap::OriginReputation,
        "https://shop.example.com",
        NOW
    )
    .is_err());
}

#[test]
fn old_requests_expire_and_the_queue_is_bounded() {
    let connection = queue();
    assert!(ask(&connection, SHIELD, "https://old.example.com", NOW));
    let later = NOW + QUEUED_LOOKUP_TTL_MS + 1;
    assert!(ask(&connection, SHIELD, "https://new.example.com", later));
    let taken = take_lookups(&connection, later, 8).unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].origin, "https://new.example.com");

    for index in 0..(MAX_QUEUED_LOOKUPS + 10) {
        let origin = format!("https://site{index}.example.com");
        ask(&connection, SHIELD, &origin, NOW + index as u64);
    }
    assert_eq!(count(&connection), MAX_QUEUED_LOOKUPS);
    let first = take_lookups(&connection, NOW + 400, 1).unwrap();
    assert_eq!(
        first[0].origin, "https://site10.example.com",
        "oldest go first"
    );
}

#[test]
fn a_tampered_row_is_dropped_not_returned() {
    let connection = queue();
    assert!(ask(&connection, SHIELD, "https://shop.example.com", NOW));
    connection
        .execute(
            "update pending_provider_lookups set origin = 'http://127.0.0.1'",
            [],
        )
        .unwrap();
    assert!(ask(&connection, SHIELD, "https://other.example.com", NOW));
    connection
        .execute(
            "update pending_provider_lookups set origin = 'https://elsewhere.example.com' \
             where origin = 'https://other.example.com'",
            [],
        )
        .unwrap();
    assert!(take_lookups(&connection, NOW, 8).unwrap().is_empty());
    assert_eq!(count(&connection), 0);
}

#[test]
fn an_expired_request_does_not_swallow_a_fresh_one() {
    let connection = queue();
    assert!(ask(&connection, SHIELD, "https://shop.example.com", NOW));
    let later = NOW + QUEUED_LOOKUP_TTL_MS + 1;
    assert!(
        ask(&connection, SHIELD, "https://shop.example.com", later),
        "the expired row is replaced"
    );
    assert!(!ask(
        &connection,
        SHIELD,
        "https://shop.example.com",
        later + 1
    ));
    let taken = take_lookups(&connection, later + 2, 8).unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].requested_at_ms, later);
}

#[test]
fn a_row_with_a_non_text_value_is_dropped_and_the_pass_goes_on() {
    let connection = queue();
    assert!(ask(&connection, SHIELD, "https://bad.example.com", NOW));
    connection
        .execute("update pending_provider_lookups set origin = x'00ff'", [])
        .unwrap();
    assert!(ask(
        &connection,
        SHIELD,
        "https://shop.example.com",
        NOW + 1
    ));
    let taken = take_lookups(&connection, NOW + 2, 8).unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].origin, "https://shop.example.com");
    assert_eq!(count(&connection), 0, "the malformed row is gone too");
}

#[test]
fn a_row_with_text_that_is_not_utf8_is_dropped_and_the_pass_goes_on() {
    let connection = queue();
    assert!(ask(&connection, SHIELD, "https://bad.example.com", NOW));
    connection
        .execute(
            "update pending_provider_lookups set origin = cast(x'ff' as text)",
            [],
        )
        .unwrap();
    assert!(ask(
        &connection,
        SHIELD,
        "https://shop.example.com",
        NOW + 1
    ));
    let taken = take_lookups(&connection, NOW + 2, 8).unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].origin, "https://shop.example.com");
    assert_eq!(count(&connection), 0, "the malformed row is gone too");
}

#[test]
fn disconnect_and_purge_drop_queued_requests() {
    let connection = queue();
    ask(&connection, SHIELD, "https://a.example.com", NOW);
    ask(&connection, OTHER, "https://a.example.com", NOW);
    assert_eq!(forget_queued_lookups(&connection, Some(SHIELD)).unwrap(), 1);
    assert_eq!(forget_queued_lookups(&connection, None).unwrap(), 1);
    let bare = Connection::open_in_memory().unwrap();
    assert_eq!(forget_queued_lookups(&bare, None).unwrap(), 0);
}

fn script(seed: usize) -> String {
    format!("{seed:064x}")
}

fn ask_scripts(connection: &Connection, origin: &str, hashes: &[String], now_ms: u64) -> bool {
    request_script_lookup(connection, SHIELD, origin, hashes, now_ms).unwrap()
}

#[test]
fn a_script_set_is_queued_with_its_canonical_hashes_and_taken_back_whole() {
    let connection = queue();
    let hashes = [script(2), script(1).to_ascii_uppercase(), script(2)];
    assert!(ask_scripts(
        &connection,
        "https://Docs.Example.com/",
        &hashes,
        NOW
    ));
    let canonical = [script(1), script(2)];
    assert!(!ask_scripts(
        &connection,
        "https://docs.example.com",
        &canonical,
        NOW + 1
    ));
    assert!(ask(
        &connection,
        SHIELD,
        "https://docs.example.com",
        NOW + 2
    ));
    let taken = take_lookups(&connection, NOW + 3, 8).unwrap();
    assert_eq!(taken.len(), 2);
    let set =
        crate::provider_script_set::script_set("https://docs.example.com", &canonical).unwrap();
    assert_eq!(taken[0].capability, Cap::ScriptIntegrity);
    assert_eq!(taken[0].subject, set.subject);
    assert_eq!(taken[0].origin, "https://docs.example.com");
    assert_eq!(taken[0].script_hashes, canonical);
    assert_eq!(taken[1].capability, Cap::OriginReputation);
    assert!(taken[1].script_hashes.is_empty());
}

#[test]
fn a_script_set_that_may_not_be_shared_is_never_written() {
    let connection = queue();
    for (origin, hashes) in [
        ("http://localhost:3000", vec![script(1)]),
        ("https://docs.example.com", Vec::new()),
        ("https://docs.example.com", vec!["not-a-hash".to_owned()]),
    ] {
        assert!(!ask_scripts(&connection, origin, &hashes, NOW), "{origin}");
    }
    assert_eq!(count(&connection), 0);
}

#[test]
fn a_script_row_whose_hashes_or_capability_were_changed_is_dropped() {
    let connection = queue();
    let tampers = [
        "update pending_provider_lookups set script_hashes = '[\"' || lower(hex(randomblob(32))) || '\"]'",
        "update pending_provider_lookups set script_hashes = 'not json'",
        "update pending_provider_lookups set script_hashes = x'ff'",
        "update pending_provider_lookups set capability = 'browser.origin-reputation'",
    ];
    for (index, tamper) in tampers.into_iter().enumerate() {
        let now = NOW + index as u64;
        assert!(ask_scripts(
            &connection,
            "https://docs.example.com",
            &[script(1)],
            now
        ));
        connection.execute(tamper, []).unwrap();
        assert!(
            take_lookups(&connection, now, 8).unwrap().is_empty(),
            "{tamper}"
        );
        assert_eq!(count(&connection), 0);
    }
    assert!(ask(&connection, SHIELD, "https://docs.example.com", NOW));
    connection
        .execute(
            "update pending_provider_lookups set script_hashes = '[]'",
            [],
        )
        .unwrap();
    assert!(
        take_lookups(&connection, NOW, 8).unwrap().is_empty(),
        "an origin request given a set"
    );
}

#[test]
fn a_queue_table_from_before_script_sets_gains_the_column() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(
            "create table pending_provider_lookups (provider_id text not null, \
             capability text not null, subject_digest text not null, origin text not null, \
             requested_at_ms integer not null, \
             primary key (provider_id, capability, subject_digest))",
        )
        .unwrap();
    connection
        .execute(
            "insert into pending_provider_lookups values (?1, ?2, ?3, ?4, ?5)",
            params![
                SHIELD,
                Cap::OriginReputation.as_str(),
                origin_subject("https://docs.example.com").unwrap().1.digest,
                "https://docs.example.com",
                NOW as i64
            ],
        )
        .unwrap();
    ensure_lookup_queue_schema(&connection).unwrap();
    ensure_lookup_queue_schema(&connection).unwrap();
    assert!(ask_scripts(
        &connection,
        "https://docs.example.com",
        &[script(1)],
        NOW
    ));
    assert_eq!(take_lookups(&connection, NOW, 8).unwrap().len(), 2);
}
