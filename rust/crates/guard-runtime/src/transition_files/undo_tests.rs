//! How a failed ordered publish puts earlier files back.

use super::super::faults::{left, plan, When};
use super::*;

#[test]
fn an_ordered_undo_stops_at_a_file_in_an_unknown_state() {
    let fixture = Fixture::new();
    let first = fixture.path("one.json");
    let second = fixture.path("two.json");
    for (when, second_bytes) in [
        (When::Changed, b"changed".as_slice()),
        (When::BeforeCompareChanged, b"changed".as_slice()),
        (When::BeforeCompareAfter, b"b".as_slice()),
    ] {
        for (ordered, refusal_keeps) in [(true, true), (true, false), (false, false)] {
            for file in [&first, &second] {
                fs::write(file, b"a").unwrap();
                set_mode(file, 0o600);
            }
            plan("two.json", &[when]);
            let answer = ask(&json!({
                "op": "publish",
                "rollback": true,
                "ordered": ordered,
                "refusal_keeps": refusal_keeps,
                "files": [
                    change(&first, Some(b"a"), Some(b"b"), false),
                    change(&second, Some(b"a"), Some(b"b"), false),
                ],
            }));
            // A failed write leaves the file in doubt; a refused one does not.
            let refused = when != When::Changed;
            let keeps = if refused { refusal_keeps } else { ordered };
            assert!(answer.get("error").is_some(), "{answer}");
            assert_eq!(answer.get("restore_error").is_some(), keeps, "{answer}");
            let kept: &[u8] = if keeps { b"b" } else { b"a" };
            assert_eq!(fs::read(&first).unwrap(), kept);
            assert_eq!(fs::read(&second).unwrap(), second_bytes);
            assert_eq!(left(), 0);
            if refused {
                assert_eq!(answer["error"], json!({"transition": "generation_changed"}));
            }
        }
    }
}

#[test]
fn a_refusal_keeps_only_files_another_writer_can_affect() {
    let fixture = Fixture::new();
    let first = fixture.path("one.json");
    let second = fixture.path("two.json");
    let publish = |files: Value| {
        ask(&json!({
            "op": "publish", "rollback": true, "ordered": true, "refusal_keeps": true,
            "files": files,
        }))
    };
    for file in [&first, &second] {
        fs::write(file, b"a").unwrap();
        set_mode(file, 0o600);
    }
    // The first file needs no write, so there is nothing to put back.
    plan("two.json", &[When::BeforeCompareChanged]);
    let answer = publish(json!([
        change(&first, Some(b"a"), Some(b"a"), false),
        change(&second, Some(b"a"), Some(b"b"), false),
    ]));
    assert!(answer.get("error").is_some(), "{answer}");
    assert_eq!(answer.get("restore_error"), None, "{answer}");
    assert_eq!(fs::read(&second).unwrap(), b"changed");
    // Guard's own first write is what the second entry finds.
    let answer = publish(json!([
        change(&first, Some(b"a"), Some(b"b"), false),
        change(&first, Some(b"a"), Some(b"b"), false),
    ]));
    assert!(answer.get("error").is_some(), "{answer}");
    assert_eq!(answer.get("restore_error"), None, "{answer}");
    assert_eq!(fs::read(&first).unwrap(), b"a");
}
