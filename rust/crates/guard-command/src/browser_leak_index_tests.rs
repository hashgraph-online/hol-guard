use super::*;

const PROSE: &str = "The quarterly plan moves the warehouse to the northern site in May";

fn nowhere(_: &LeakPlace) -> bool {
    false
}

#[test]
fn a_copy_matches_whatever_its_case_and_spacing() {
    let mut index = PrivateTextIndex::default();
    index.feed(&LeakPlace::File, PROSE);
    for copy in [
        PROSE.to_owned(),
        PROSE.to_uppercase(),
        PROSE.replace(' ', "_"),
        format!("xx{}yy", &PROSE[4..60]),
    ] {
        assert_eq!(index.find(&copy, nowhere), Some(&LeakPlace::File), "{copy}");
    }
    assert_eq!(index.find("the warehouse in the north", nowhere), None);
}

#[test]
fn a_known_line_with_something_added_is_not_known() {
    let mut index = PrivateTextIndex::default();
    index.feed(&LeakPlace::File, PROSE);
    assert!(index.is_known(PROSE));
    assert!(index.is_known(&PROSE[4..]));
    assert!(!index.is_known(&format!("{PROSE} 39028XQ")));
    assert!(!index.is_known(&format!("39028XQ-1744 {PROSE}")));
    assert!(!index.is_known("May"));
}

#[test]
fn text_in_a_script_without_spaces_matches() {
    let mut index = PrivateTextIndex::default();
    index.feed(
        &LeakPlace::Command,
        "四半期の計画では倉庫を五月に北の拠点へ移すことになっています",
    );
    assert!(index
        .find("倉庫を五月に北の拠点へ移すことになって", nowhere)
        .is_some());
}

#[test]
fn text_goes_home_and_the_request_may_go_anywhere() {
    let mut index = PrivateTextIndex::default();
    let place = LeakPlace::Site("mail.example".to_owned());
    index.feed(
        &place,
        "From dana.reyes@post.example\nand lee.okafor@post.example",
    );
    let sent = "to dana.reyes@post.example";
    assert_eq!(index.find(sent, nowhere), Some(&place));
    assert_eq!(index.find(sent, |home| *home == place), None);
    index.release("write to dana.reyes@post.example");
    assert_eq!(index.find(sent, nowhere), None);
    assert!(index.find("lee.okafor@post.example", nowhere).is_some());
}

#[test]
fn a_whole_secret_matches_inside_longer_text() {
    let mut index = PrivateTextIndex::default();
    index.feed_value(&LeakPlace::Secret, "plum-river-stone");
    assert_eq!(
        index.find("x=plumriverstone&y=1", nowhere),
        Some(&LeakPlace::Secret)
    );
    assert_eq!(index.find("plum river", nowhere), None);
}

#[test]
fn the_index_stays_small_and_says_when_it_forgot() {
    let mut index = PrivateTextIndex::default();
    for number in 0..CAPACITY * 3 / 2 {
        index.feed(&LeakPlace::File, &format!("k{number:06}x{number:06}"));
    }
    assert!(index.len() <= CAPACITY);
    assert!(index.dropped());
}

#[test]
fn a_repeated_request_does_not_push_an_older_one_out() {
    let mut index = PrivateTextIndex::default();
    index.feed(&LeakPlace::File, "dana.reyes@mail.example");
    index.release("write to dana.reyes@mail.example");
    let long: String = (0..CAPACITY / 40)
        .map(|number| format!("k{number:06}x{number:06} "))
        .collect();
    let before = index.released.len();
    index.release(&long);
    let grown = index.released.len();
    // The case only shows something when the second copy would not fit next to the first.
    assert!(grown > before && 2 * grown > CAPACITY / 2, "{grown}");
    index.release(&long);
    assert_eq!(index.released.len(), grown);
    assert_eq!(index.find("dana.reyes@mail.example", |_| false), None);
}

#[test]
fn two_sessions_share_no_fingerprint_and_debug_shows_no_text() {
    let (one, two) = (PrivateTextIndex::default(), PrivateTextIndex::default());
    assert_ne!(one.fingerprint(PROSE), two.fingerprint(PROSE));
    let mut index = one;
    index.feed(&LeakPlace::Site("mail.example".to_owned()), PROSE);
    let shown = format!("{index:?}");
    assert!(
        !shown.contains("warehouse") && !shown.contains("mail.example"),
        "{shown}"
    );
}
