use super::{apostrophe_value, spell, MARKER};

fn spelled(text: &str) -> Option<String> {
    spell(&text.replace("$m", &MARKER.to_string()), "it's")
}

#[test]
fn a_word_plain_apart_from_its_apostrophes_is_read() {
    for word in ["it's", "events'", "'", "a'b'c"] {
        assert!(apostrophe_value(word), "{word}");
    }
    for word in ["plain", "a' b", "a'*", "a'$x", "a'\"", ""] {
        assert!(!apostrophe_value(word), "{word}");
    }
}

#[test]
fn the_word_is_spelled_as_the_one_field_the_loop_passed() {
    for (text, expected) in [
        ("rg -l -F \"$m\" src", "rg -l -F \"it's\" src"),
        ("echo \"$n  $m\"", "echo \"$n  it's\""),
        ("echo \"it's $m\"", "echo \"it's it's\""),
        // Bare, the word gets double quotes of its own.
        ("rg -l -F $m src", "rg -l -F \"it's\" src"),
        ("cat $m.txt", "cat \"it's\".txt"),
        // A substitution the body opens outside double quotes holds its
        // reference bare once the quotes come off.
        (
            "n=$(rg -l -F $m src -g '*.ts' | wc -l | tr -d ' ')",
            "n=$(rg -l -F \"it's\" src -g '*.ts' | wc -l | tr -d ' ')",
        ),
        // Single quotes elsewhere in the item are passed over.
        ("rg -g '*.ts' \"$m\" src", "rg -g '*.ts' \"it's\" src"),
    ] {
        assert_eq!(spelled(text).as_deref(), Some(expected), "{text}");
    }
}

#[test]
fn quoting_this_reader_does_not_follow_keeps_the_review() {
    for text in [
        // A reference in single quotes is not one.
        "echo '$m'",
        // A double-quoted run that opens a substitution starts a new quoting
        // context inside it.
        "echo \"$(rg -l $m src)\"",
        "echo \"$m $(ls)\"",
        "echo \"$(echo \"$m\")\"",
        // An escape, a backtick or an ANSI-C string changes which quotes
        // hold the word.
        "echo \"\\\"$m\"",
        "echo \"`ls` $m\"",
        "echo $'\\'' $m",
        "echo $'x' $m",
        // An unclosed run.
        "echo \"$m",
        "echo '$m",
    ] {
        assert_eq!(spelled(text), None, "{text}");
    }
}
