//! A `$` inside single quotes, or right before the quote that closes a
//! double-quoted run, is a character the program reads. `awk '{print $2}'`
//! and `grep -c '^M$'` inside a substitution were read as expansions or as
//! an ANSI-C quote, so a labelled print of a read reviewed, and an anchored
//! `grep` blocked outright with no approval left to give it.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn single_quoted_dollars_in_a_printed_read_allow() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo \"state: $(gh pr checks 12 --repo example-org/widgets | awk '{print $2}')\"",
        "echo \"lines: $(awk '{print $2}' README.md)\"",
        "echo \"literal: $(printf '%s' '$HOME')\"",
        "echo \"windows: $(grep -c '^M$' README.md)\"",
        "echo \"windows: $(gh pr checks 12 --repo example-org/widgets | grep -c '^M$')\"",
        "echo \"ends: $(grep -c \"end$\" README.md)\"",
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn an_anchored_pattern_in_a_substitution_is_not_an_ansi_c_quote() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo \"$(grep -c '^M$' README.md)\"",
        "echo $(grep -c '^M$' README.md)",
        "wc -l $(grep -l 'x$' README.md)",
        "wc -l $(grep -l \"x$\" README.md)",
    ] {
        assert_ne!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn live_expansions_and_quotes_keep_their_answer() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "echo \"home: $(printf '%s' \"$HOME\")\"",
        "echo \"key: $(cat $HOME/.ssh/id_rsa)\"",
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
    for command in ["wc -l $(printf $\"a\")", "wc -l $(cat '$(id)')"] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn a_prompt_expansion_in_a_substitution_keeps_its_refusal() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"wc -l $(cat "${RUN@P}")"#,
        r#"wc -l $(printf '%s' "${X@P}")"#,
        r#"wc -l $(printf '%s' "\\" "'${X@P}'")"#,
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn a_parameter_operand_with_quotes_of_its_own_reads_as_the_raw_text() {
    for text in [
        r#"echo "${x:-"it's"}"; $'\x69d'; echo "${x:-"it's"}""#,
        r#"echo "${x:-'a'}" $'\x69d'"#,
        r#"echo "${x:-${y}"it's"}"; $'\x69d'; echo "${x:-${y}"it's"}""#,
        r#"echo "${x:-${y:-z}'}" $'\x69d'"#,
        r#"echo "${x:-$(printf x})"it's"}"; $'\x65cho' MARKER"#,
        r#"echo "${x:-$( (printf x}) )"it's"}"; $'\x65cho' MARKER"#,
    ] {
        assert!(
            crate::shell_plain_ansi_c::opens_dollar_quote(text),
            "{text}"
        );
    }
    assert!(!crate::shell_plain_ansi_c::opens_dollar_quote(
        "echo \"${HOME}: $(grep -c '^M$' README.md)\""
    ));
    assert!(!crate::shell_plain_ansi_c::opens_dollar_quote(
        "echo \"${x:-${HOME}}: $(grep -c '^M$' README.md)\""
    ));
    assert!(!crate::shell_plain_ansi_c::opens_dollar_quote(
        "grep -c '^M$' README.md; echo \"${x:-$(date)}\""
    ));
    assert!(!crate::shell_plain_ansi_c::opens_dollar_quote(
        "echo \"${x:-$((1 + 2))}: $(grep -c '^M$' README.md)\""
    ));
}

/// A whole quoted print is judged like a labelled one: a step before it that
/// may rewrite the tree keeps the chain under review.
#[test]
fn a_whole_quoted_read_after_a_tree_rewrite_stays_reviewed() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "git stash apply; echo \"$(cat README.md)\"",
        "git stash apply && echo \"$(cat README.md)\"",
        "git checkout main -- README.md; echo \"$(cat README.md)\"",
        "git pull; printf '%s' \"$(cat README.md)\"",
    ] {
        assert_eq!(decision(&controls, command).0, "review", "{command}");
    }
}
