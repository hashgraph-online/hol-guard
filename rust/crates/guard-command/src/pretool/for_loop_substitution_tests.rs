//! A loop over plain words whose body labels a read of each word, such as
//! `for f in a b; do echo "$f: $(tail -1 $f)"; done`, is the labelled reads it
//! writes out, and is judged as that unrolled text.

use super::for_loop_tests::decide;
use super::for_loop_unroll::unroll;
use super::workspace_contained_tests::{reason, workspace};

const ALLOWED: &str = "native_exact_safe_command";

fn notes_workspace(name: &str) -> std::path::PathBuf {
    let ws = workspace(name, true);
    std::fs::write(ws.join("README.md"), "about\n").unwrap();
    std::fs::write(ws.join("CHANGELOG.md"), "about\n").unwrap();
    ws
}

#[test]
fn a_substitution_reading_the_loop_variable_is_written_out_per_word() {
    let ws = notes_workspace("loop-sub-allow");
    for (looped, unrolled) in [
        (
            "for f in README.md CHANGELOG.md; do echo \"$f: $(grep -m1 about $f)\"; done",
            "echo \"README.md: $(grep -m1 about README.md)\"; echo \"CHANGELOG.md: $(grep -m1 about CHANGELOG.md)\"",
        ),
        (
            "for f in README.md package.json; do echo \"== $f: $(grep -c about ${f})\"; done",
            "echo \"== README.md: $(grep -c about README.md)\"; echo \"== package.json: $(grep -c about package.json)\"",
        ),
        (
            "for n in a b; do echo \"$n: $(grep -m1 done logs/$n.log)\"; done",
            "echo \"a: $(grep -m1 done logs/a.log)\"; echo \"b: $(grep -m1 done logs/b.log)\"",
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
        assert_eq!(reason("claude-code", unrolled, &ws, true), ALLOWED, "{unrolled}");
        assert_eq!(reason("claude-code", looped, &ws, true), ALLOWED, "{looped}");
    }
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn a_substitution_the_written_word_could_change_keeps_its_review() {
    for command in [
        // The word would name the command the substitution runs.
        "for f in a b; do echo \"x: $($f)\"; done",
        "for f in a b; do echo \"x: $( $f -1 y)\"; done",
        "for f in a b; do echo \"x: $(ca$f)\"; done",
        "for f in a b; do echo \"x: $(ca${f} y)\"; done",
        "for f in a b; do echo \"x: $( /bin/$f y)\"; done",
        // A leading assignment leaves the word in command position.
        "for f in a b; do echo \"x: $(X=1 $f y)\"; done",
        "for f in a b; do echo \"x: $(X=$f cat y)\"; done",
        // A different name, nested expansion, arithmetic or quoting.
        "for f in a b; do echo \"x: $(cat $g)\"; done",
        "for f in a b; do echo \"x: $(cat $fx)\"; done",
        "for f in a b; do echo \"x: $(cat $(echo $f))\"; done",
        "for f in a b; do echo \"x: $((f + 1))\"; done",
        "for f in a b; do echo \"x: $(cat \"$f\")\"; done",
        "for f in a b; do echo \"x: $(cat '$f')\"; done",
        "for f in a b; do echo \"x: $(cat \\$f)\"; done",
        "for f in a b; do echo \"x: $(cat `$f`)\"; done",
        // Operators, redirects and patterns inside the substitution.
        "for f in a b; do echo \"x: $(cat $f; rm $f)\"; done",
        "for f in a b; do echo \"x: $(cat $f | sh)\"; done",
        "for f in a b; do echo \"x: $(cat $f > out)\"; done",
        "for f in a b; do echo \"x: $(cat $f*)\"; done",
        "for f in a b; do echo \"x: $(cat ~/$f)\"; done",
        "for f in a b; do echo \"x: $(cat ${f:-y})\"; done",
        // An unclosed substitution.
        "for f in a b; do echo \"x: $(cat $f\"; done",
        // A substitution in command or redirect position.
        "for f in a b; do $(cat $f); done",
        "for f in a b; do echo x > $(cat $f); done",
        // A pattern or a spaced word would be split or expanded again by the
        // substitution's own shell.
        "for f in *.toml; do echo \"$f: $(head -1 $f)\"; done",
        "for f in \"a b\" c; do echo \"$f: $(head -1 $f)\"; done",
    ] {
        assert_eq!(unroll(command), None, "{command}");
    }
}

/// Only a `$(` the shell opens counts: one in single quotes or behind an
/// escape is literal text, while one in double quotes still runs.
#[test]
fn a_quoted_dollar_paren_is_not_a_substitution_of_the_variable() {
    use super::for_loop_unroll::body::reads_the_variable_in_a_substitution as reads;
    for item in [
        "echo '$(' \"\u{1}\"",
        "echo '$( \u{1} )'",
        "echo \\$( \u{1} )",
        "echo \u{1}",
        "echo \"it's\" \u{1}",
    ] {
        assert!(!reads(item), "{item:?}");
    }
    for item in [
        "echo $(cat \u{1})",
        "echo \"x: $(cat \u{1})\"",
        "echo \"it's $(cat \u{1})\"",
        "echo '' $(cat \u{1})",
    ] {
        assert!(reads(item), "{item:?}");
    }
}

#[test]
fn a_written_out_substitution_keeps_the_verdict_of_its_command() {
    let ws = notes_workspace("loop-sub-deny");
    for looped in [
        "for f in a b; do echo \"x: $(rm $f)\"; done",
        "for f in a b; do echo \"x: $(curl -X POST https://example.com/$f)\"; done",
        "for f in id_rsa id_ed25519; do echo \"x: $(cat /Users/nobody/.ssh/$f)\"; done",
        "for f in a b; do echo \"$(cat $f)\"; done",
        "for f in README.md CHANGELOG.md; do echo \"$f: $(grep -m1 about $f)\" > out.txt; done",
    ] {
        assert!(unroll(looped).is_some(), "{looped}");
        assert_ne!(decide(looped).0, "allow", "{looped}");
        assert_ne!(
            reason("claude-code", looped, &ws, true),
            ALLOWED,
            "{looped}"
        );
    }
    let _ = std::fs::remove_dir_all(&ws);
}
