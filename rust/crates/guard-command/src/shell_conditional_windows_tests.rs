//! Which comparisons the Windows reader takes as Git Bash comparisons.
use super::{
    comparison_is_inert, escaped_comparisons, numbered_targets_absent,
    rewrite_with_quoted_comparisons,
};

fn backslashes(text: &str) -> Vec<usize> {
    text.char_indices()
        .filter(|(_, value)| *value == '\\')
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn a_clock_comparison_reads_as_git_bash_reads_it() {
    for text in [
        r#"until [ "$(date +%Y%m%d)" \> "20200101" ]; do sleep 5; done; echo quiet-window-done"#,
        r#"while true; do t=$(date +%Y%m%d); if [ "$t" \> "20200101" ]; then echo done; break; fi; sleep 10; done"#,
        r#"while [ "$(date +%H%M)" \< "1500" ]; do sleep 30; done; echo ok"#,
        r#"[ "$(date +%H)" \> "12" ] && echo late"#,
        r#"[ "$v" \> 1.2.10 ] || echo old"#,
        r#"true && [ "$v" \< "main" ]"#,
        r#"if [ "$a" \< "$b" ]; then echo first; fi"#,
    ] {
        assert_eq!(escaped_comparisons(text), backslashes(text), "{text}");
    }
}

#[test]
fn a_comparison_cmd_could_run_keeps_the_literal_reading() {
    for text in [
        // cmd would empty a file named by a word, not a number.
        r#"[ "$a" \> "package.json" ]"#,
        r#"[ "$a" \> .git/config ]"#,
        r#"[ "$a" \> '12' ]"#,
        // cmd runs a real program and feeds it the file or its output.
        r#"cat notes.md; [ "$a" \> 12 ]"#,
        r#"tee; [ "$a" \< notes.md ]"#,
        r#"echo [ "$a" \> 12 ]"#,
        // A `^` or an assigned `%` changes how cmd splits the line.
        r#"cat notes.md ^& [ "$a" \> 12 ]"#,
        "set A=x^&del notes.md\n[ \"%A%\" \\> 12 ]",
        r#"for %i in (1) do [ "%i" \> 12 ]"#,
        // Not a word of its own.
        r#"[ "$a" \>12 ]"#,
        r#"[ "$a"\> 12 ]"#,
        // Quoted, or inside a here-document.
        r#"echo '[ "$a" \> 12 ]'"#,
        r#"echo "[ x \> 12 ]""#,
        "cat <<EOF\n[ \"$a\" \\> 12 ]\nEOF",
        // An operand without one.
        r#"[ "$a" \> ]"#,
        r#"[ "$a" \> "12 ]"#,
        // A quoted number with more of the file name after its quote.
        r#"[ "$a" \> "1"\..\README.md ]"#,
        r#"[ "a" \> "12"\..\package.json ]"#,
        r#"[ "a" \> "12"x ]"#,
        r#"[ "a" \> "12"]"#,
    ] {
        assert_eq!(escaped_comparisons(text), Vec::<usize>::new(), "{text}");
    }
}

#[test]
fn a_double_bracket_comparison_follows_the_same_rule() {
    let inert = |text: &str| {
        let chars: Vec<char> = text.chars().collect();
        let operator = chars
            .iter()
            .position(|value| matches!(value, '<' | '>'))
            .unwrap();
        comparison_is_inert(&chars, operator)
    };
    for text in [
        r#"while [[ "$(date +%Y%m%d)" < "20200101" ]]; do sleep 5; done"#,
        r#"while true; do t=$(date +%Y%m%d); if [[ "$t" > "20200101" ]]; then break; fi; done"#,
        r#"[[ "a" < "b" ]] && echo yes"#,
        r#"until [[ "$(date +%H%M%S)" > "145135" ]]; do sleep 5; done"#,
    ] {
        assert!(inert(text), "{text}");
    }
    for text in [
        r#"[[ "$t" > "notes.md" ]]"#,
        r#"[[ "$t" > "12"\..\package.json ]]"#,
        r#"x=1; [[ "$t" > "12" ]]"#,
        r#"time [[ "$t" > "12" ]]"#,
        r#"true && cat <<<x; [[ "$t" < "notes.md" ]]"#,
    ] {
        assert!(!inert(text), "{text}");
    }
}

#[test]
fn a_rewrite_keeps_the_comparisons_its_line_proved() {
    let poll = r#"while true; do t=$(date +%Y%m%d); if [ "$t" \> "20200101" ]; then echo done; break; fi; sleep 10; done"#;
    let flat = r#"t=$(date +%Y%m%d); [ "$t" \> "20200101" ]; echo done; sleep 10"#;
    assert_eq!(
        rewrite_with_quoted_comparisons(poll, flat).as_deref(),
        Some(r#"t=$(date +%Y%m%d); [ "$t" '>' "20200101" ]; echo done; sleep 10"#)
    );
    let poll = r#"while true; do t=$(date +%Y%m%d); if [[ "$t" > "20200101" ]]; then echo done; break; fi; sleep 10; done"#;
    let flat = r#"t=$(date +%Y%m%d); [[ "$t" > "20200101" ]]; echo done; sleep 10"#;
    assert_eq!(
        rewrite_with_quoted_comparisons(poll, flat).as_deref(),
        Some(r#"t=$(date +%Y%m%d); [[ "$t" '>' "20200101" ]]; echo done; sleep 10"#)
    );
}

#[test]
fn a_rewrite_of_an_unproved_line_keeps_the_literal_reading() {
    for (original, rewritten) in [
        // cmd runs `cat` with the comparison's redirect on the line.
        (
            r#"cat notes.md; [ "$t" \> 12 ]"#,
            r#"cat notes.md; [ "$t" \> 12 ]"#,
        ),
        // The operand is a file name, not a number.
        (
            r#"while true; do if [ "$t" \> notes.md ]; then break; fi; done"#,
            r#"[ "$t" \> notes.md ]"#,
        ),
        // The rewrite repeats the comparison.
        (
            r#"while [ "$t" \> 12 ]; do sleep 1; done"#,
            r#"[ "$t" \> 12 ]; [ "$t" \> 12 ]"#,
        ),
        // The rewrite changes an operand.
        (
            r#"while [ "$t" \> 12 ]; do sleep 1; done"#,
            r#"[ "$t" \> 13 ]"#,
        ),
        // The rewrite adds a comparison the line never had.
        (r#"while true; do sleep 1; done"#, r#"[ "$t" \> 12 ]"#),
        // A here-document anywhere keeps the literal reading.
        (
            "while [ \"$t\" \\> 12 ]; do cat <<EOF\nx\nEOF\ndone",
            "[ \"$t\" \\> 12 ]; cat <<EOF\nx\nEOF",
        ),
    ] {
        assert_eq!(
            rewrite_with_quoted_comparisons(original, rewritten),
            None,
            "{original}"
        );
    }
}

#[test]
fn a_numbered_target_that_exists_keeps_the_review() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("20200101"), "kept").unwrap();
    let cwd = root.path().to_str();
    for text in [
        r#"[ "$(date +%Y%m%d)" \> "20200101" ]"#,
        r#"[ "$(date +%Y%m%d)" '>' "20200101" ]"#,
        r#"[ "$(date +%Y%m%d)" \> 20200101 ]"#,
    ] {
        assert!(!numbered_targets_absent(text, cwd), "{text}");
        assert!(!numbered_targets_absent(text, None), "{text}");
    }
    for text in [
        r#"[ "$(date +%Y%m%d)" \> "20300101" ]"#,
        r#"[ "$(date +%Y%m%d)" '>' "20300101" ]"#,
        r#"[ "$a" \< "20200101" ]"#,
        "echo ok > /dev/null 2>&1",
        "ls",
    ] {
        assert!(numbered_targets_absent(text, cwd), "{text}");
    }
}
