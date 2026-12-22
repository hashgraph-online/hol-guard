//! What a continue and a stop of every session reach: names a pair joined once, asks of the same
//! second, relays started in the same second, and the order the recorder writes in.

use super::*;

const PAUSE: Change<'static> = Change::Pause {
    cause: Cause::User,
    site: None,
};

#[test]
fn a_continue_after_the_pair_expired_still_releases_both_names() {
    let store = store();
    pair(&store, "hook");
    control::apply(&store, "hook", "codex", PAUSE, NOW).expect("pause");
    assert_eq!(refused(&store, &relay_key()), Some(control::PAUSED_REASON));
    let later = NOW + 24 * 60 * 60;
    let state = |key: &str| control::refusal(&store, key, later).expect("state");
    assert!(state("hook").is_some() && state(&relay_key()).is_some());
    control::apply(&store, "hook", "codex", Change::Continue, later).expect("continue");
    assert_eq!((state("hook"), state(&relay_key())), (None, None));
}

#[test]
fn asks_in_the_second_of_a_continue_still_count() {
    let store = store();
    for number in 0..5 {
        assert!(ask(&store, &open("s", number), NOW));
    }
    assert!(!ask(&store, &open("s", 5), NOW));
    control::apply(&store, "s", "codex", Change::Continue, NOW).expect("continue");
    for number in 10..15 {
        assert!(ask(&store, &open("s", number), NOW), "ask {number}");
    }
    assert!(!ask(&store, &open("s", 15), NOW));
}

#[test]
fn stop_all_reaches_only_relays_that_were_already_running() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let stopped = |stops| super::super::relay::stopped(home.path(), Some("other"), stops);
    let store = Connection::open(file).unwrap();
    prepare(&store).unwrap();
    let before = control::stops_of_all(&store).unwrap();
    assert!(!stopped(Some(before)));
    control::apply(&store, control::EVERY_SESSION, "", Change::Stop, NOW).unwrap();
    let after = control::stops_of_all(&store).unwrap();
    assert!(stopped(Some(before)));
    assert!(
        !stopped(Some(after)),
        "started in the same second, after it"
    );
    assert!(!stopped(None), "a relay that never read the count");
    control::apply(&store, control::EVERY_SESSION, "", Change::Stop, NOW).unwrap();
    assert!(stopped(Some(after)), "a second stop in the same second");
}

#[test]
fn the_recorder_writes_steps_in_the_order_they_were_let_through() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join(crate::local_store_read::STORE_FILE_NAME);
    let store = Connection::open(file).unwrap();
    prepare(&store).unwrap();
    for number in 0..12 {
        let url = format!("https://site-{number}.example.com/page");
        let intent = intent("browser.navigation", &url);
        Call::of(
            home.path(),
            "s".to_owned(),
            "codex",
            MCP_ROUTE,
            &intent,
            &Map::new(),
            None,
        )
        .expect("call")
        .acted_soon();
    }
    let sites = || {
        let rows = serde_json::to_value(strip::rows(&store, &[], super::super::now_unix()).ok()?)
            .expect("rows");
        let actions = rows[0]["actions"].as_array()?.clone();
        (actions.len() == 12).then(|| {
            let site = |action: &Value| action["site"].as_str().expect("site").to_owned();
            actions.iter().map(site).collect::<Vec<_>>()
        })
    };
    let listed = (0..200)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(25));
            sites()
        })
        .expect("every step is written");
    let newest_first: Vec<_> = (0..12)
        .rev()
        .map(|number| format!("https://site-{number}.example.com"))
        .collect();
    assert_eq!(listed, newest_first);
}
