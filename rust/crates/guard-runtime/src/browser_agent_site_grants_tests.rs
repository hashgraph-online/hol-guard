use super::*;

const SITE: &str = "session:s1:site:o1";

fn store() -> Connection {
    let connection = Connection::open_in_memory().expect("store");
    connection
        .execute_batch(
            "create table policy_decisions (decision_id integer primary key, harness text, \
             scope text, artifact_id text, action text, source text, updated_at text, \
             expires_at text); \
             create table guard_browser_driver_ledgers (driver_key text primary key, \
             schema_epoch integer not null);",
        )
        .expect("schema");
    connection
}

fn save(connection: &Connection, harness: &str, selector: &str, action: &str, source: &str) {
    connection
        .execute(
            "insert into policy_decisions (harness, scope, artifact_id, action, source, updated_at) \
             values (?1, 'artifact', ?2, ?3, ?4, '2030-01-01T00:00:00+00:00')",
            params![harness, selector, action, source],
        )
        .expect("saved");
}

fn selector(driver: &str, part: &str) -> String {
    format!("{SITE_GRANT_PREFIX}{driver}:{part}")
}

/// A routine call's selectors on the relay route: its session grant, and beside it a site grant
/// no test saves.
fn routine() -> Vec<String> {
    vec![selector("relay", SITE), selector("relay", "site:o0")]
}

#[test]
fn a_call_in_the_users_own_browser_takes_no_grant_from_another_driver() {
    // Only session grants are offered to a call in a shared or remote-debugging profile.
    let connection = store();
    let allow = |part: &str| {
        save(
            &connection,
            "codex",
            &selector("isolated", part),
            "allow",
            "approval-gate",
        );
    };
    allow(SITE);
    assert!(elsewhere(&connection, "codex", &[selector("shared", SITE)]).is_empty());
    let read = "session:s1:read:o1";
    allow(read);
    assert!(elsewhere(&connection, "codex", &[selector("shared", read)]).is_empty());
    assert_eq!(elsewhere(&connection, "codex", &routine()).len(), 1);
}

#[test]
fn a_grant_saved_on_another_route_is_found_for_the_same_agent_and_site() {
    let connection = store();
    let hooked = selector("hook", SITE);
    save(&connection, "codex", &hooked, "allow", "approval-gate");
    let call = routine();
    assert_eq!(
        elsewhere(&connection, "codex", &call),
        std::slice::from_ref(&hooked)
    );
    let asked = need("codex", &call).expect("need");
    assert_eq!(
        answer(Some(&connection), None, &asked),
        Some(json!({"selectors": [hooked]}))
    );
    // The call's own grant is looked up as before, so it is not listed twice.
    save(&connection, "codex", &call[0], "allow", "approval-gate");
    assert_eq!(elsewhere(&connection, "codex", &call).len(), 1);
}

#[test]
fn only_an_equal_grant_of_this_agent_is_found() {
    let connection = store();
    let allow = |harness: &str, part: &str| {
        save(
            &connection,
            harness,
            &selector("hook", part),
            "allow",
            "approval-gate",
        );
    };
    allow("cursor", SITE);
    allow("*", SITE);
    allow("codex", "session:s2:site:o1");
    allow("codex", "session:s1:site:o2");
    allow("codex", "session:s1:read:o1");
    allow("codex", "site:o1");
    allow("codex", "site:o1:category:browser_interaction");
    save(
        &connection,
        "codex",
        &selector("hook", SITE),
        "block",
        "approval-gate",
    );
    save(
        &connection,
        "codex",
        &selector("other", SITE),
        "allow",
        "cloud-sync",
    );
    save(
        &connection,
        "codex",
        "browser-deny:v1:site:o1",
        "allow",
        "approval-gate",
    );
    assert!(elsewhere(&connection, "codex", &routine()).is_empty());
    assert!(elsewhere(&connection, "codex", &[]).is_empty());
    assert!(elsewhere(
        &connection,
        "codex",
        &["mcp-temporary-grant:v1:exact:ff".to_owned()]
    )
    .is_empty());
}

#[test]
fn a_grant_of_a_driver_whose_tools_changed_is_not_found() {
    let connection = store();
    let key = "driver-key";
    let epoch = |epoch: i64| selector(&driver_identity_hash(key, epoch), SITE);
    save(&connection, "codex", &epoch(0), "allow", "approval-gate");
    let call = routine();
    let changed = |to: i64| {
        connection
            .execute(
                "insert or replace into guard_browser_driver_ledgers values (?1, ?2)",
                params![key, to],
            )
            .expect("ledger");
    };
    changed(0);
    assert_eq!(elsewhere(&connection, "codex", &call), [epoch(0)]);
    changed(2);
    assert!(elsewhere(&connection, "codex", &call).is_empty());
    save(&connection, "codex", &epoch(2), "allow", "approval-gate");
    assert_eq!(elsewhere(&connection, "codex", &call), [epoch(2)]);
    // Too many changes to work out which identities ended: no grant is used.
    changed(MAX_EPOCHS + 1);
    assert!(elsewhere(&connection, "codex", &call).is_empty());
}

#[test]
fn a_store_that_cannot_be_read_finds_nothing() {
    let empty = Connection::open_in_memory().expect("store");
    let call = routine();
    assert!(elsewhere(&empty, "codex", &call).is_empty());
    let asked = need("codex", &call).expect("need");
    assert_eq!(answer(None, None, &asked), Some(json!({"selectors": []})));
    assert_eq!(answer(None, None, &json!({"kind": "grant_lookup"})), None);
    assert_eq!(need("codex", &[]), None);
}

#[test]
fn one_call_tries_a_bounded_number_of_grants() {
    let connection = store();
    for driver in 0..MAX_GRANTS + 3 {
        let saved = selector(&format!("driver-{driver}"), SITE);
        save(&connection, "codex", &saved, "allow", "approval-gate");
    }
    let found = elsewhere(&connection, "codex", &routine());
    assert_eq!(found.len(), MAX_GRANTS);
    assert_eq!(
        found[0],
        selector(&format!("driver-{}", MAX_GRANTS + 2), SITE)
    );
}

#[test]
fn expired_grants_do_not_push_out_a_live_one() {
    let connection = store();
    let live = selector("live", SITE);
    save(&connection, "codex", &live, "allow", "approval-gate");
    for driver in 0..MAX_GRANTS {
        let expired = selector(&format!("expired-{driver}"), SITE);
        save(&connection, "codex", &expired, "allow", "approval-gate");
        connection
            .execute(
                "update policy_decisions set expires_at = '2000-01-01T00:00:00+00:00' \
                 where artifact_id = ?1",
                params![expired],
            )
            .expect("expired");
    }
    assert_eq!(elsewhere(&connection, "codex", &routine()), [live]);
}

#[test]
fn newer_grants_for_other_sites_do_not_hide_a_matching_one() {
    let connection = store();
    let matching = selector("hook", SITE);
    save(&connection, "codex", &matching, "allow", "approval-gate");
    for site in 0..600 {
        let other = selector("hook", &format!("session:s1:site:other-{site}"));
        save(&connection, "codex", &other, "allow", "approval-gate");
    }
    assert_eq!(elsewhere(&connection, "codex", &routine()), [matching]);
}

/// The browser question was answered long ago, and hundreds of other grants are newer.
#[test]
fn an_old_browser_answer_is_found_behind_many_newer_grants() {
    let connection = store();
    let wanted = selector("relay", "own-browser");
    save(&connection, "codex", &wanted, "allow", "approval-gate");
    for site in 0..MAX_SCANNED_ROWS + 5 {
        let other = selector("relay", &format!("site:n{site}"));
        save(&connection, "codex", &other, "allow", "approval-gate");
    }
    let denied = selector("relay", "denied");
    save(&connection, "codex", &denied, "block", "approval-gate");
    let home = tempfile::tempdir().expect("home");
    let path = home.path().join(STORE_FILE_NAME);
    connection
        .execute("vacuum into ?1", [path.to_str().expect("path")])
        .expect("file store");
    let found = |harness, selector: &String| {
        any_saved(home.path(), harness, std::slice::from_ref(selector))
    };
    assert!(found("codex", &wanted));
    assert!(!found("cursor", &wanted));
    assert!(!found("codex", &denied));
}
