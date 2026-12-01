use super::{Constructs, Keyed};

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// Feeds `items` in order and returns each item's skip, `None` for a close,
/// or stops at the first refusal.
fn read(items: &[(&str, bool, bool)]) -> Option<(Vec<Option<usize>>, bool)> {
    let mut constructs = Constructs::default();
    let mut skips = Vec::new();
    for &(text, piped, assigns) in items {
        match constructs.item(&words(text), piped, assigns)? {
            Keyed::Command { skip } => skips.push(Some(skip)),
            Keyed::Close => skips.push(None),
        }
    }
    Some((skips, constructs.closed()))
}

#[test]
fn keywords_are_skipped_and_closers_close() {
    let (skips, closed) = read(&[
        ("until grep -q ok out.log", false, false),
        ("do sleep 5", false, false),
        ("done", false, false),
        ("tail -5 out.log", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(1), Some(1), None, Some(0)]);
    assert!(closed);

    let (skips, closed) = read(&[
        ("if ! grep -q ok out.log", false, false),
        ("then echo waiting", false, false),
        ("elif true", false, false),
        ("else tail out.log", false, false),
        ("fi", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(2), Some(1), Some(1), Some(1), None]);
    assert!(closed);

    let (skips, closed) = read(&[
        ("while true", false, false),
        ("do if grep -q ok out.log", false, false),
        ("then break", false, false),
        ("fi", false, false),
        ("done", false, false),
    ])
    .unwrap();
    assert_eq!(skips, vec![Some(1), Some(2), Some(1), None, None]);
    assert!(closed);
}

#[test]
fn an_assignment_outside_any_construct_is_still_read() {
    let (skips, closed) =
        read(&[("f=out.log", false, true), ("tail \"$f\"", false, false)]).unwrap();
    assert_eq!(skips, vec![Some(0), Some(0)]);
    assert!(closed);
}

#[test]
fn an_unclosed_construct_is_reported_open() {
    let (_, closed) = read(&[
        ("until grep -q ok out.log", false, false),
        ("do sleep 5", false, false),
    ])
    .unwrap();
    assert!(!closed);
}

#[test]
fn refused_shapes() {
    for items in [
        // An assignment inside a loop or a branch, whole or as a prefix.
        vec![
            ("while true", false, false),
            ("do f=other.log", false, true),
        ],
        vec![
            ("if true", false, false),
            ("then LC_ALL=C tail out.log", false, true),
        ],
        vec![("until f=x true", false, true)],
        // A closer with nothing open, piped, or a continuer with nothing open.
        vec![("done", false, false)],
        vec![("fi", false, false)],
        vec![("do sleep 5", false, false)],
        vec![("then echo hi", false, false)],
        vec![
            ("while true", false, false),
            ("do sleep 1", false, false),
            ("done", true, false),
        ],
        // A keyword with no command after it.
        vec![("while", false, false)],
        vec![("until !", false, false)],
        vec![("if true", false, false), ("then", false, false)],
    ] {
        assert!(read(&items).is_none(), "{items:?}");
    }
}
