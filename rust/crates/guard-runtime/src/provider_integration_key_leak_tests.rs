//! The provider key stays in the secret store (BP-T120).
//!
//! One provider goes through every route the dashboard calls with a known key: connect (refused and
//! accepted), list, detail, a settings change, a test lookup for each verdict and failure, a key the
//! provider later refuses, and disconnect. No route answer, in its JSON or its `Debug` text, carries
//! the key, no row of the Guard store holds it, and no file under the Guard home holds it in clear.
//! Provider code writes no log line and no receipt, so these are the only places a key could leave.

use std::fs;
use std::path::Path;

use rusqlite::types::ValueRef;

use super::*;

fn post(fixture: &mut Fixture, path: &str, body: &Value) -> RouteAnswer {
    let providers = fixture.providers.clone();
    let context = RouteContext {
        enabled: true,
        providers: &providers,
        connection: &fixture.connection,
        managed: &fixture.managed,
        guard_home: fixture.home.path(),
        now_ms: NOW,
    };
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let method = if body.is_null() { "GET" } else { "POST" };
    answer(&mut fixture.ledger, &context, method, path, &bytes).unwrap()
}

/// Preview then apply one change, the way the dashboard does.
fn preview_and_apply(fixture: &mut Fixture, route: &str, change: Value) -> [RouteAnswer; 2] {
    let base = format!("{PREFIX}/{SHIELD}/{route}");
    let preview = post(fixture, &format!("{base}/preview"), &change);
    assert_eq!(preview.status, 200, "{route}: {}", preview.body);
    let mut apply = change;
    apply["proof"] = preview.body["challenge"].clone();
    let applied = post(fixture, &base, &apply);
    assert_eq!(applied.status, 200, "{route}: {}", applied.body);
    [preview, applied]
}

fn assert_no_key_in_answers(answers: &[RouteAnswer]) {
    let key = key();
    for answer in answers {
        assert!(
            !answer.body.to_string().contains(&key),
            "a route answered with the key ({})",
            answer.status
        );
        assert!(
            !format!("{answer:?}").contains(&key),
            "a route answer's Debug text carries the key ({})",
            answer.status
        );
    }
}

fn assert_no_key_in_store(fixture: &Fixture) {
    let key = key();
    let tables: Vec<String> = fixture
        .connection
        .prepare("select name from sqlite_master where type = 'table'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!tables.is_empty(), "the store has tables to check");
    for table in tables {
        let mut statement = fixture
            .connection
            .prepare(&format!("select * from \"{table}\""))
            .unwrap();
        let columns = statement.column_count();
        let mut rows = statement.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for column in 0..columns {
                let bytes = match row.get_ref(column).unwrap() {
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => bytes,
                    _ => continue,
                };
                assert!(
                    !contains(bytes, key.as_bytes()),
                    "store table {table} holds the key"
                );
            }
        }
    }
}

fn assert_no_key_in_files(root: &Path) {
    let key = key();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_no_key_in_files(&path);
        } else if let Ok(bytes) = fs::read(&path) {
            assert!(
                !contains(&bytes, key.as_bytes()),
                "{} holds the key in clear",
                path.display()
            );
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn the_key_never_leaves_the_secret_store_on_any_route() {
    let mut answers = Vec::new();

    // A key in the wrong format and a key the provider refuses are answered without echoing them.
    let mut refused = Fixture::new();
    refused.providers = vec![every_capability()];
    let proof = refused.proof();
    let fake = FakeProvider::new(&[HOST], &key());
    let misshapen = format!("{} {}", key(), key());
    let first = refused.connect(json!({"key": misshapen, "proof": proof}), &fake);
    assert_eq!(
        outcome(&first),
        (400, "provider_key_invalid"),
        "{}",
        first.body
    );
    answers.push(first);
    let proof = refused.proof();
    fake.script_json(VERIFY, 401, "{}");
    let second = refused.connect(json!({"key": key(), "proof": proof}), &fake);
    assert_eq!(
        outcome(&second),
        (400, "provider_key_invalid"),
        "{}",
        second.body
    );
    answers.push(second);
    assert_no_key_in_answers(&answers);
    assert_no_key_in_store(&refused);
    assert_no_key_in_files(refused.home.path());
    assert!(!refused.key_stored(), "a refused key is not stored");

    let mut fixture = connected();
    answers.push(post(&mut fixture, PREFIX, &Value::Null));
    answers.push(post(
        &mut fixture,
        &format!("{PREFIX}/{SHIELD}"),
        &Value::Null,
    ));
    let change = json!({
        "settings": [{"capability": "browser.origin-reputation", "effect": "observe",
                      "require_fresh_check": false, "quieted_reason_codes": []}],
        "enabled_opt_in_facts": [],
    });
    answers.extend(preview_and_apply(&mut fixture, "settings", change));

    let capability = Cap::OriginReputation;
    // Each lookup reaches the provider and ends where the test expects, so every path is exercised.
    let replies: [(u16, &str, (u16, &str)); 5] = [
        (200, r#"{"verdict":"clean"}"#, (200, "")),
        (200, r#"{"verdict":"malicious"}"#, (200, "")),
        (200, "not json", (502, "provider_answer_invalid")),
        (500, "{}", (502, "provider_status_failed")),
        (429, "{}", (429, "provider_rate_limited")),
    ];
    for (n, (status, reply, expected)) in replies.into_iter().enumerate() {
        let fake = FakeProvider::new(&[HOST], &key());
        fake.script_json(&path_of(capability), status, reply);
        let mut worker = ProviderWorker::new();
        let answer = ask(&fixture, &mut worker, &fake, capability, &origin(n as u64));
        assert_eq!(
            outcome(&answer),
            expected,
            "{status} {reply}: {}",
            answer.body
        );
        answers.push(answer);
    }
    assert_no_key_in_answers(&answers);
    assert_no_key_in_store(&fixture);
    assert_no_key_in_files(fixture.home.path());
    assert!(fixture.key_stored(), "the key is stored, only encrypted");

    // A key the provider stops accepting marks the connection, still without echoing it.
    let fake = FakeProvider::new(&[HOST], &key());
    fake.script_json(&path_of(capability), 401, "{}");
    let mut worker = ProviderWorker::new();
    let refused_key = ask(&fixture, &mut worker, &fake, capability, &origin(9));
    assert_eq!(
        outcome(&refused_key),
        (400, "provider_key_invalid"),
        "{}",
        refused_key.body
    );
    answers.push(refused_key);
    answers.push(post(
        &mut fixture,
        &format!("{PREFIX}/{SHIELD}"),
        &Value::Null,
    ));
    answers.push(fixture.disconnect());
    answers.push(post(&mut fixture, PREFIX, &Value::Null));

    assert_no_key_in_answers(&answers);
    assert_no_key_in_store(&fixture);
    assert_no_key_in_files(fixture.home.path());
    assert!(!fixture.key_stored());
}
