//! `run_command`: what is decided before the daemon is loaded.

use super::tests::{command, prompt, FakeDaemon};
use super::{failure, run_command, Daemon, Failure, Reply};
use serde_json::{json, Map, Value};

#[test]
fn sites_allow_is_refused_before_any_daemon_is_loaded() {
    // With Guard stopped, or no Guard home at all, the refusal still points to the card.
    for words in [
        &["--guard-home", "/tmp/g", "sites", "allow", "example.test"][..],
        &["sites", "allow", "example.test"][..],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_command(
            &command(words),
            |_: &str| -> Result<FakeDaemon, Failure> { panic!("the daemon was loaded") },
            &mut prompt(true, "y"),
            &mut out,
            &mut err,
        );
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(String::from_utf8(err)
            .expect("utf8")
            .starts_with("site_allow_needs_approval_card: "));
    }
    // Every other command still needs the daemon.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_command(
        &command(&["--guard-home", "/tmp/g", "sites", "list"]),
        |_: &str| -> Result<FakeDaemon, Failure> {
            Err(failure(
                "daemon_unavailable",
                "Guard daemon authority is unavailable",
            ))
        },
        &mut prompt(true, "y"),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
    assert!(String::from_utf8(err)
        .expect("utf8")
        .starts_with("daemon_unavailable: "));
}

/// A Guard that answers `known` paths and has no route for any other.
struct Partial(Vec<(&'static str, Value)>);

impl Daemon for Partial {
    fn get(&mut self, path: &str) -> Reply {
        self.0
            .iter()
            .find(|(known, _)| *known == path)
            .and_then(|(_, answer)| answer.as_object().cloned())
            .ok_or_else(|| failure("not_found", "No such route"))
    }

    fn post(&mut self, _: &str, _: Value) -> Reply {
        panic!("a read wrote something")
    }
}

fn status_json(extra: Vec<(&'static str, Value)>) -> Map<String, Value> {
    let mut known = vec![
        ("/v1/browser/sessions", json!({"sessions": []})),
        ("/v1/browser/grants", json!({"grants": []})),
        ("/v1/browser/live", json!({"sessions": []})),
    ];
    known.extend(extra);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_command(
        &command(&["--guard-home", "/tmp/g", "status", "--json"]),
        |_: &str| Ok(Partial(known.clone())),
        &mut prompt(false, ""),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    serde_json::from_slice(&out).expect("a JSON object")
}

#[test]
fn the_json_status_carries_protection_and_the_weekly_note() {
    let protection = json!({"state": "on", "headline": "Browser protection is on.", "routes": []});
    let note = json!({"on": true, "note": null});
    let answer = status_json(vec![
        ("/v1/browser/routes", protection.clone()),
        ("/v1/browser/weekly-note", note.clone()),
    ]);
    assert_eq!(answer["protection"], protection);
    assert_eq!(answer["weekly_note"], note);
}

#[test]
fn a_status_guard_cannot_read_is_empty_and_never_good() {
    let answer = status_json(Vec::new());
    assert_eq!(answer["protection"], Value::Null);
    assert_eq!(answer["weekly_note"], Value::Null);
    assert_eq!(answer["live"], json!([]));
}

fn status_text(extra: Vec<(&'static str, Value)>) -> String {
    let mut known = vec![
        ("/v1/browser/sessions", json!({"sessions": []})),
        ("/v1/browser/grants", json!({"grants": []})),
        ("/v1/browser/live", json!({"sessions": []})),
    ];
    known.extend(extra);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_command(
        &command(&["--guard-home", "/tmp/g", "status"]),
        |_: &str| Ok(Partial(known.clone())),
        &mut prompt(false, ""),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    String::from_utf8(out).expect("utf8")
}

#[test]
fn the_plain_status_opens_with_protection_and_names_each_fix() {
    let route = |state: &str, name: &str, fix: Value| {
        json!({
            "harness_name": "Example Agent", "driver_name": name, "state": state, "fix": fix,
        })
    };
    let fix = json!({"label": "Set up Guard", "command": "hol-guard install example-agent"});
    let text = status_text(vec![(
        "/v1/browser/routes",
        json!({
            "state": "attention",
            "headline": "One browser is not protected.",
            "routes": [
                route("protected", "First browser", Value::Null),
                route("not_protected", "Second browser", fix),
            ],
        }),
    )]);
    assert!(
        text.starts_with(
            "One browser is not protected.\n  \
             Not protected: Second browser in Example Agent\n    \
             Set up Guard\n    \
             Run: hol-guard install example-agent\n"
        ),
        "{text}"
    );
    assert!(!text.contains("First browser"));
    // A Guard that cannot say is never shown as good.
    let unknown = status_text(Vec::new());
    assert!(
        unknown.starts_with("Browser protection: status not known."),
        "{unknown}"
    );
}

/// A Guard that repeats what it was sent.
struct Echo(std::rc::Rc<std::cell::RefCell<Vec<Value>>>);

impl Daemon for Echo {
    fn get(&mut self, _: &str) -> Reply {
        panic!("a change needs no read")
    }

    fn post(&mut self, path: &str, body: Value) -> Reply {
        assert_eq!(path, "/v1/browser/weekly-note");
        let on = body.get("on").and_then(Value::as_bool).unwrap_or(true);
        self.0.borrow_mut().push(body);
        Ok(Map::from_iter([("on".to_owned(), Value::Bool(on))]))
    }
}

#[test]
fn the_weekly_note_is_closed_and_turned_off_with_one_command() {
    for (word, sent, shown) in [
        ("seen", json!({"seen": true}), "The weekly note is on.\n"),
        ("off", json!({"on": false}), "The weekly note is off.\n"),
        ("on", json!({"on": true}), "The weekly note is on.\n"),
    ] {
        let posts = std::rc::Rc::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_command(
            &command(&["--guard-home", "/tmp/g", "weekly-note", word]),
            |_: &str| Ok(Echo(std::rc::Rc::clone(&posts))),
            &mut prompt(false, ""),
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        assert_eq!(*posts.borrow(), [sent]);
        assert_eq!(String::from_utf8(out).expect("utf8"), shown);
    }
}
