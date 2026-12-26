use super::*;

fn words(text: &str) -> Vec<Vec<&str>> {
    simple_commands(text)
        .unwrap_or_else(|| panic!("unread: {text}"))
        .iter()
        .map(|simple| {
            simple
                .words
                .iter()
                .map(|word| &text[word.start..word.end])
                .collect()
        })
        .collect()
}

#[test]
fn lists_pipelines_groups_and_reserved_words_part_commands() {
    assert_eq!(
        words("cd a && if ! grep -q x f; then echo 'a b'; fi | cat"),
        [
            vec!["cd", "a"],
            vec!["grep", "-q", "x", "f"],
            vec!["echo", "'a b'"],
            vec!["fi"],
            vec!["cat"],
        ]
    );
    assert_eq!(
        words("(ls a; ls b) 2>&1 | wc -l"),
        [vec!["ls", "a"], vec!["ls", "b"], vec!["wc", "-l"]]
    );
}

#[test]
fn a_substitution_holds_commands_of_its_own() {
    let text = r#"n="$(git log | wc -l)x" cmd"#;
    assert_eq!(
        words(text),
        [
            vec!["git", "log"],
            vec!["wc", "-l"],
            vec![r#"n="$(git log | wc -l)x""#, "cmd"],
        ]
    );
    let word = &simple_commands(text).unwrap()[2].words[0];
    let (start, end) = word.substitutions[0];
    assert_eq!(&text[start..end], "$(git log | wc -l)");
}

#[test]
fn redirects_are_not_words() {
    let text = r#"grep x 2>/dev/null <<< "$o" >> out | sort < f &> g"#;
    assert_eq!(words(text), [vec!["grep", "x"], vec!["sort"]]);
    let commands = simple_commands(text).unwrap();
    let (operator, value) = &commands[0].here_strings[0];
    assert!(text[*operator..].starts_with("<<<"));
    assert_eq!(&text[value.start..value.end], r#""$o""#);
    assert!(!commands[0].other_input && commands[1].other_input);
}

#[test]
fn shapes_this_scan_does_not_read_give_nothing() {
    for text in [
        "cat <<E\nx\nE",
        "echo `ls`",
        "ls # note",
        "f() { ls; }",
        "a=(b c)",
        "case x in a) ls;; esac",
        "[[ a < b ]]",
        "function f { ls; }",
        "echo $((1+2))",
        "echo $[1+2]",
        "((a))",
        "echo ${a:-$(ls)}",
        "echo $'a\\'b'",
        "echo 'open",
        "echo \"open",
        "echo $(ls",
        "ls )",
        "(ls) x",
        "cat <(ls)",
        "tee >(cat)",
        "gr\\\nep x",
        "ls >",
    ] {
        assert!(simple_commands(text).is_none(), "{text}");
    }
}
