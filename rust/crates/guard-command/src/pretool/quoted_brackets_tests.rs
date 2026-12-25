use super::{reread, swapped};

fn same(command: &str) -> Option<String> {
    reread(command, |text| {
        assert!(!text.contains(".state)"), "{text}");
        Some(text.to_owned())
    })
}

#[test]
fn a_quoted_filter_comes_back_as_it_was_written() {
    for command in [
        r#"while true; do s=$(gh pr view 7 --jq '"\(.state)"'); echo "$s"; sleep 9; done"#,
        r#"for i in 1 2; do echo "$i $(gh pr view $i --jq='(.state)')"; done"#,
        r#"for i in 1 2; do n=$(gh pr checks $i | grep -cE '(a|b)' | head -1); done"#,
        "for i in 1 2; do n=$(gh pr checks $i | grep --ignore-case -cE '(a|b)'); done",
        "for i in 1 2; do n=$(gh pr checks $i | grep -cE '(<<?|`b`)'); done",
        r#"s=$(gh pr view 7 --jq '(.state)' 2>&1); case "$s" in OPEN*) echo a;; esac"#,
    ] {
        assert_eq!(same(command).as_deref(), Some(command));
    }
}

#[test]
fn a_reader_sees_no_bracket_of_a_quoted_word() {
    let (text, words) = swapped("n=$(gh pr checks 7 | grep -cE '(a|b)')").unwrap();
    assert_eq!(text.matches(['(', ')']).count(), 2, "{text}");
    assert_eq!(words, ["'(a|b)'"]);
}

#[test]
fn a_word_written_twice_comes_back_twice() {
    let list = reread("n=$(grep -c '(a)' f)", |text| {
        Some(format!("{text}; {text}"))
    });
    assert_eq!(
        list.as_deref(),
        Some("n=$(grep -c '(a)' f); n=$(grep -c '(a)' f)")
    );
}

#[test]
fn quoting_outside_the_grammar_is_left_alone() {
    for command in [
        // Nothing to swap, or the bracket is one the shell reads.
        "n=$(grep -c 'a' f)",
        "echo '(a)'",
        r#"n=$(grep -c "(a)" f)"#,
        // The quotes are text inside double quotes.
        r#"n=$(echo "it's (a) isn't" f)"#,
        r#"echo "'(a)'" $(date)"#,
        // Glued to other text, or not closed.
        "n=$(grep -c x'(a)' f)",
        "n=$(grep -c '(a)'x f)",
        "n=$(grep -c '(a) f)",
        // Quoting with rules of its own.
        r"n=$(grep -c $'(a\')' f)",
        "n=$(grep -c '(a)' `cat f`)",
        "n=$(cat <<'(a)' f)",
        "n=$(cat <<<'x' | grep '(a)')",
        "n=$(echo \"`cat f`\" | grep '(a)')",
        "n=$(( 1 )); m=$(grep '(a)' f)",
        "n=$(echo ${x:-')'} '(a)')",
        "n=$( (cd a) ; grep '(a)' f)",
        "n=$(case x in x) grep '(a)' f;; esac)",
        "n=$(true;case\tx in x) grep '(a)' f;; esac)",
        "n=$(date # it's\ngrep '(a)' f)",
        "n=$(grep '(a)' f \u{E000}0\u{E001})",
    ] {
        assert_eq!(swapped(command), None, "{command}");
    }
}

#[test]
fn a_stand_in_taken_apart_refuses_the_list() {
    let command = "n=$(grep -c '(a)' f)";
    for broken in [
        "\u{E000}0\u{E001}",
        "'\u{E000}7\u{E001}'",
        "'\u{E000}0'",
        "a\u{E001}",
    ] {
        assert_eq!(reread(command, |_| Some(broken.to_owned())), None);
    }
}
