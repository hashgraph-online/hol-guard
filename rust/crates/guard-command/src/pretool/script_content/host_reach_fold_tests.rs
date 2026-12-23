use std::borrow::Cow;

use regex::Regex;

use super::ascii;

/// Each construct the host-reach screens are built from, alone and in the
/// shapes they combine it in.
const CONSTRUCTS: &[&str] = &[
    r"\b",
    r"\bos\b",
    r"\b(\w+)\s*\.\s*kill\b",
    r"(?m)(?:^|[^.\w])kill\s*\(",
    r"(?m)(?:^|[^\w])eval\b",
    r"(?m)(?:^|[;:])[ \t]*import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*os\b",
    r"(?m)(?:^|[;:])[ \t]*import[ \t]+([^\n;#]+)",
    r"\bfrom\s+os\s+import\s+(?:\([^)]*\bkill\b[^)]*\)|[\w, \t\\]*\bkill\b)",
    r"(?:\b(?P<owner>\w+)|[)\]])\s*\.\s*(?:os|signal)\b",
    r"\w+",
    r"\W+",
    r"\s+",
    r"[ \t]+",
    r"(?m)^\w",
    r"(?m)\w$",
];

/// ASCII text that the constructs react to, and characters past ASCII of
/// every kind: letters, a combining mark, digits that are not ASCII, a
/// connector, white space, symbols and an emoji.
const PIECES: &[&str] = &[
    "os",
    "kill",
    "eval",
    "import",
    "from",
    "as",
    "signal",
    ".",
    "(",
    ")",
    "]",
    ",",
    ";",
    ":",
    " ",
    "\t",
    "\n",
    "#",
    "_",
    "x",
    "9",
    "\u{e9}",
    "\u{ef}",
    "\u{df}",
    "\u{6f22}",
    "\u{301}",
    "\u{663}",
    "\u{203f}",
    "\u{a0}",
    "\u{2003}",
    "\u{2028}",
    "\u{a7}",
    "\u{2014}",
    "\u{201c}",
    "\u{1f600}",
];

fn spans(regex: &Regex, text: &str) -> Vec<Vec<Option<(usize, usize)>>> {
    let index = |byte: usize| text[..byte].chars().count();
    regex
        .captures_iter(text)
        .map(|captures| {
            captures
                .iter()
                .map(|group| group.map(|group| (index(group.start()), index(group.end()))))
                .collect()
        })
        .collect()
}

#[test]
fn every_construct_matches_the_folded_text_where_it_matches_the_original() {
    let regexes: Vec<Regex> = CONSTRUCTS
        .iter()
        .map(|pattern| Regex::new(pattern).unwrap())
        .collect();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..4000 {
        let mut text = String::new();
        for _ in 0..24 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            text.push_str(PIECES[(state >> 33) as usize % PIECES.len()]);
        }
        let folded = ascii(&text);
        assert!(folded.is_ascii());
        assert_eq!(folded.chars().count(), text.chars().count());
        for regex in &regexes {
            assert_eq!(
                spans(regex, &text),
                spans(regex, &folded),
                "{regex} on {text:?}"
            );
        }
    }
}

#[test]
fn ascii_text_is_not_copied() {
    assert!(matches!(
        ascii("import os\nos.kill(1, 9)\n"),
        Cow::Borrowed(_)
    ));
}

#[test]
fn the_screens_answer_the_same_past_ascii() {
    use super::super::signals::{names_a_signal, signals_processes};
    // An alias past ASCII still names the signal module.
    assert!(signals_processes(
        "import os as pr\u{f6}c\npr\u{f6}c.kill(1, 9)\n"
    ));
    // A receiver that only ends in `os` is another name.
    assert!(!signals_processes(
        "caf\u{e9}os = object()\ncaf\u{e9}os.kill(1, 9)\n"
    ));
    // Prose past ASCII around a plain module does not make it a signal.
    assert!(!signals_processes(
        "\"\"\"A na\u{ef}ve copy.\"\"\"\nimport os\nprint(os.getcwd())\n"
    ));
    assert!(names_a_signal("p = obj\u{e9}\np.kill()\n"));
    assert!(!names_a_signal("skill\u{e9} = 1\n"));
}
