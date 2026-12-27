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

/// The forms below read the same file once the word is written in. Their
/// verdicts depend on read proofs this test workspace cannot give (a real
/// checkout allows them; the benign gate and the input redirect tests check
/// that), so only the written text is checked here, and a discarded error
/// stream is judged as well.
#[test]
fn a_quoted_piped_or_redirected_read_is_written_out_per_word() {
    let ws = notes_workspace("loop-sub-forms");
    for (looped, unrolled) in [
        (
            "for f in README.md CHANGELOG.md; do echo \"$f: $(head -1 \"$f\")\"; done",
            "echo \"README.md: $(head -1 README.md)\"; echo \"CHANGELOG.md: $(head -1 CHANGELOG.md)\"",
        ),
        (
            "for f in README.md CHANGELOG.md; do echo \"$f: $(wc -l < $f)\"; done",
            "echo \"README.md: $(wc -l < README.md)\"; echo \"CHANGELOG.md: $(wc -l < CHANGELOG.md)\"",
        ),
        (
            "for f in README.md CHANGELOG.md; do echo \"$f: $(tail -1 $f | cut -c1-5)\"; done",
            "echo \"README.md: $(tail -1 README.md | cut -c1-5)\"; echo \"CHANGELOG.md: $(tail -1 CHANGELOG.md | cut -c1-5)\"",
        ),
        (
            "for f in README.md CHANGELOG.md; do printf \"%s %s\\n\" \"$f\" \"$(wc -l < \"$f\")\"; done",
            "printf \"%s %s\\n\" \"README.md\" \"$(wc -l < README.md)\"; printf \"%s %s\\n\" \"CHANGELOG.md\" \"$(wc -l < CHANGELOG.md)\"",
        ),
        // A redirection that opens the file the loop variable names.
        (
            "for f in README.md CHANGELOG.md; do wc -l < $f; done",
            "wc -l < README.md; wc -l < CHANGELOG.md",
        ),
        (
            "for f in README.md CHANGELOG.md; do wc -l <\"$f\"; done",
            "wc -l <\"README.md\"; wc -l <\"CHANGELOG.md\"",
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
    }
    let looped =
        "for f in README.md CHANGELOG.md; do echo \"$f: $(grep -c 'about' $f 2>/dev/null)\"; done";
    let unrolled = "echo \"README.md: $(grep -c 'about' README.md 2>/dev/null)\"; echo \"CHANGELOG.md: $(grep -c 'about' CHANGELOG.md 2>/dev/null)\"";
    assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
    assert_eq!(
        reason("claude-code", unrolled, &ws, true),
        ALLOWED,
        "{unrolled}"
    );
    assert_eq!(
        reason("claude-code", looped, &ws, true),
        ALLOWED,
        "{looped}"
    );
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
        "for f in a b; do echo \"x: $(cat \"$g\")\"; done",
        "for f in a b; do echo \"x: $(cat \"$(id)\")\"; done",
        "for f in a b; do echo \"x: $(cat \"\\$f\")\"; done",
        "for f in a b; do echo \"x: $(cat \"x`id`\" $f)\"; done",
        "for f in a b; do echo \"x: $(cat \\$f)\"; done",
        "for f in a b; do echo \"x: $(cat `$f`)\"; done",
        // A quote or paren the later readers would not see as one word.
        "for f in a b; do echo \"x: $(awk ')' $f)\"; done",
        "for f in a b; do echo \"x: $(cat \"($f)\")\"; done",
        "for f in a b; do echo \"x: $(cat \"$f\"; done",
        // The word or a quote in the command word of a later stage.
        "for f in a b; do echo \"x: $(cat y | $f)\"; done",
        "for f in a b; do echo \"x: $(cat y | \"$f\")\"; done",
        "for f in a b; do echo \"x: $(cat $f | X=1 sh)\"; done",
        "for f in a b; do echo \"x: $(cat $f |)\"; done",
        "for f in a b; do echo \"x: $(| cat $f)\"; done",
        // Operators, redirects and patterns inside the substitution.
        "for f in a b; do echo \"x: $(cat $f; rm $f)\"; done",
        "for f in a b; do echo \"x: $(cat $f || rm $f)\"; done",
        "for f in a b; do echo \"x: $(cat $f |& sh)\"; done",
        "for f in a b; do echo \"x: $(cat $f > out)\"; done",
        "for f in a b; do echo \"x: $(cat $f 2>out)\"; done",
        "for f in a b; do echo \"x: $(cat $f >/dev/null)\"; done",
        "for f in a b; do echo \"x: $(cat $f 2>/dev/nullx)\"; done",
        "for f in a b; do echo \"x: $(cat $f 2>&3)\"; done",
        "for f in a b; do echo \"x: $(< $f)\"; done",
        "for f in a b; do echo \"x: $(cat <<< $f)\"; done",
        "for f in a b; do echo \"x: $(cat <<EOF $f)\"; done",
        "for f in a b; do echo \"x: $(cat <> $f)\"; done",
        "for f in a b; do echo \"x: $(cat <&3 $f)\"; done",
        "for f in a b; do echo \"x: $(cat $f*)\"; done",
        "for f in a b; do echo \"x: $(cat ~/$f)\"; done",
        "for f in a b; do echo \"x: $(cat ${f:=y})\"; done",
        // An unclosed substitution.
        "for f in a b; do echo \"x: $(cat $f\"; done",
        // A substitution in command or redirect position.
        "for f in a b; do $(cat $f); done",
        "for f in a b; do echo x > $(cat $f); done",
        // A pattern or a spaced word would be split or expanded again by the
        // substitution's own shell.
        "for f in *.toml; do echo \"$f: $(head -1 $f)\"; done",
        "for f in \"a b\" c; do echo \"$f: $(head -1 $f)\"; done",
        "for f in \"a b\" c; do echo \"$f: $(head -1 \"$f\")\"; done",
        // A pattern written where a redirection opened one matched name, and a
        // reference past the start of a quoted redirection target.
        "for f in *.md; do wc -l < $f; done",
        "for f in *.md; do wc -l < \"$f\"; done",
        "for f in *.md; do echo x >> $f; done",
        "for f in a b; do wc -l < \"x$f\"; done",
        // A substitution as the redirection target.
        "for f in a b; do wc -l < $(echo $f); done",
        // A backslash in single quotes before anything but a letter.
        "for f in a b; do echo \"x: $(tr '\\$' x < $f)\"; done",
        "for f in a b; do echo \"x: $(tr '\\\\' x < $f)\"; done",
        "for f in a b; do echo \"x: $(tr '\\\"' x < $f)\"; done",
        "for f in a b; do echo \"x: $(tr 'a\\' x < $f)\"; done",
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
    // A quoted word that is more than plain text keeps its quotes.
    assert_eq!(
        unroll("for f in a b; do echo \"x: $(grep \"a b\" $f)\"; done").as_deref(),
        Some("echo \"x: $(grep \"a b\" a)\"; echo \"x: $(grep \"a b\" b)\"")
    );
    // A single-quoted `$f` is the text `$f`, written back as it stood.
    assert_eq!(
        unroll("for f in a b; do echo \"x: $(cat '$f')\"; done").as_deref(),
        Some("echo \"x: $(cat '$f')\"")
    );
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
        "for f in a b; do echo \"$(cat $f)\" | sh; done",
        "for f in a b; do echo \"x: $(cat $f | sh)\"; done",
        "for f in /etc/hosts /etc/shells; do echo x > $f; done",
        "for f in id_rsa id_ed25519; do wc -l < /Users/nobody/.ssh/$f; done",
        "for f in /Users/nobody/.ssh/id_rsa x; do wc -l < \"$f\"; done",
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

/// A word right before `<` or `>` keeps its quotes, so a digit word is still
/// a file operand and never becomes a descriptor in the written-out text.
#[test]
fn a_quoted_word_before_a_redirection_keeps_its_quotes() {
    for (looped, kept) in [
        (
            "for f in README.md CHANGELOG.md; do echo \"x: $(cat \"$f\" \"2\">&1)\"; done",
            "\"2\">",
        ),
        (
            "for f in 0 1; do echo \"x: $(cat \"$f\"< README.md)\"; done",
            "\"0\"<",
        ),
    ] {
        if let Some(unrolled) = unroll(looped) {
            assert!(unrolled.contains(kept), "{looped} -> {unrolled}");
        }
    }
    // A `"` inside single quotes would put the quote scanners out of step.
    for looped in [
        "for f in \"a b\" c; do echo \"$(echo '\"') $(cat \"$f\")\"; done",
        "for f in a b; do echo \"$(echo '\"') $(cat \"$f\")\"; done",
        "for f in a b; do echo \"$(echo '\\') $(cat \"$f\")\"; done",
    ] {
        assert_eq!(unroll(looped), None, "{looped}");
    }
}

/// An escape before a letter in single quotes, as in `tr '\n' ' '` or
/// `awk -F'\t'`, is a character the program reads, and every reader takes
/// the letter as plain text, so a loop that binds a name keeps it as one that
/// binds none already did.
#[test]
fn a_quoted_escape_before_a_letter_is_written_out_per_word() {
    for (looped, unrolled) in [
        (
            r#"for p in 12 13; do echo "$p: $(gh pr checks $p --repo example-org/widgets | tr '\n' ' ')"; done"#,
            r#"echo "12: $(gh pr checks 12 --repo example-org/widgets | tr '\n' ' ')"; echo "13: $(gh pr checks 13 --repo example-org/widgets | tr '\n' ' ')""#,
        ),
        (
            r#"for p in 12 13; do echo "$p: $(gh pr checks $p --repo example-org/widgets | awk -F'\t' '{print $2}')"; done"#,
            r#"echo "12: $(gh pr checks 12 --repo example-org/widgets | awk -F'\t' '{print $2}')"; echo "13: $(gh pr checks 13 --repo example-org/widgets | awk -F'\t' '{print $2}')""#,
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
    }
}

/// `HEAD~$n` names a parent wherever the mark follows a letter, a digit or
/// another mark. A `~` that starts a word or a value is the home shortcut.
#[test]
fn a_parent_mark_in_a_substitution_is_written_back() {
    for (looped, unrolled) in [
        (
            "for n in 1 2; do h=$(git rev-parse HEAD~$n); echo $h; done",
            "h=$(git rev-parse HEAD~1); echo $h; h=$(git rev-parse HEAD~2); echo $h",
        ),
        (
            "for n in 1 2; do echo \"$n $(git log -1 --format=%h HEAD~$n)\"; done",
            "echo \"1 $(git log -1 --format=%h HEAD~1)\"; echo \"2 $(git log -1 --format=%h HEAD~2)\"",
        ),
        (
            "for n in 1 2; do echo \"$n $(git log -$n --format=%h HEAD^)\"; done",
            "echo \"1 $(git log -1 --format=%h HEAD^)\"; echo \"2 $(git log -2 --format=%h HEAD^)\"",
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
    }
    for looped in [
        "for n in 1 2; do echo \"$n $(cat ~/notes$n)\"; done",
        "for n in 1 2; do echo \"$n $(tail -$n --file=~/x)\"; done",
        "for n in 1 2; do echo \"$n $(tail -$n a:~/x)\"; done",
        "for n in 1 2; do echo \"$n $(cat <~/x$n)\"; done",
        "for n in 1 2; do echo \"$n $(git~x log -$n)\"; done",
    ] {
        assert_eq!(unroll(looped), None, "{looped}");
    }
}
