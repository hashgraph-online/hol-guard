use super::{literal_words, quoted_words};

#[test]
fn a_backslash_in_double_quotes_stays_before_an_ordinary_character() {
    let words = literal_words(r#"grep -n "staging.hol\|https://.*staging" deploy.sh"#);
    assert!(words.contains(&r"staging.hol\|https://.*staging".to_owned()));
}

#[test]
fn a_backslash_in_double_quotes_escapes_only_the_shell_specials() {
    let words = literal_words(r#"grep "a\"b\\c\$d\`e*" notes.txt"#);
    assert!(words.contains(&r#"a"b\c$d`e*"#.to_owned()));
    let words = quoted_words("grep \"one\\\ntwo\" notes.txt").expect("words");
    assert_eq!(words[1].value, "onetwo");
}

#[test]
fn a_backslash_in_single_quotes_is_an_ordinary_character() {
    let words = literal_words(r"grep 'a\|b.*\$' notes.txt");
    assert!(words.contains(&r"a\|b.*\$".to_owned()));
}

#[test]
fn a_quoted_backslash_keeps_the_glob_quoted() {
    let words = quoted_words(r#"ls "x\*" y*"#).expect("words");
    assert!(words[1].quoted_glob && !words[1].unquoted_glob);
    assert!(words[2].unquoted_glob);
}

#[test]
fn substitutions_and_unquoted_backslashes_still_yield_no_words() {
    assert!(literal_words(r#"grep "a\|$HOME*" notes.txt"#).is_empty());
    assert!(literal_words(r#"grep "a\|`id`*" notes.txt"#).is_empty());
    assert!(quoted_words(r"grep a\|b.* notes.txt").is_none());
    assert!(quoted_words(r#"grep "a\|b"#).is_none());
}

/// `app/docs/\[\[...slug\]\]` reaches the program as the folder name, the
/// same as the quoted spelling: an escaped bracket or parenthesis is quoted.
#[test]
fn an_escaped_bracket_or_parenthesis_is_a_quoted_character() {
    let words = quoted_words(r"cat app/docs/\[\[...slug\]\]/page.tsx").expect("words");
    assert_eq!(words[1].value, "app/docs/[[...slug]]/page.tsx");
    assert!(words[1].quoted_glob && !words[1].unquoted_glob);
    let words = literal_words(r"head -5 app/\(group\)/overview/page.tsx");
    assert!(words.contains(&"app/(group)/overview/page.tsx".to_owned()));
    // Next to an unquoted glob the word is still a glob.
    let words = quoted_words(r"ls app/\[slug\]/*.tsx").expect("words");
    assert!(words[1].unquoted_glob);
    // Any other escape still yields no words.
    assert!(quoted_words(r"cat app/\*/page.tsx").is_none());
}

#[test]
fn a_quoted_word_sharing_text_with_an_unquoted_glob_is_left_out() {
    let words = literal_words(r#"grep -e "x\|.en*" x\|.en*"#);
    assert!(words.is_empty());
    let words = literal_words(r#"grep "x\|.en*" .en*"#);
    assert!(!words.contains(&r"x\|.en*".to_owned()));
}

#[test]
fn unquoted_parentheses_make_the_word_a_glob() {
    let words = literal_words(r#"rg -n x "app/(shop)/[id]""#);
    assert!(words.contains(&"app/(shop)/[id]".to_owned()));
    let words = literal_words(r#"rg -n x "app/(shop)/[id]" "app/"(shop)"/[id]""#);
    assert!(!words.contains(&"app/(shop)/[id]".to_owned()));
    let words = quoted_words(r#"ls "app/"(shop)"/[id]""#).expect("words");
    assert!(words[1].unquoted_glob);
}

#[test]
fn zsh_extended_glob_operators_make_the_word_a_glob() {
    for (text, value) in [
        (r##"rg KEY "site/"^"[id]""##, "site/^[id]"),
        (r##"rg KEY "site/[id]"#"##, "site/[id]#"),
        (r##"rg KEY "site/[id]"~"x""##, "site/[id]~x"),
    ] {
        assert!(!literal_words(text).contains(&value.to_owned()), "{text}");
    }
    // Quoted, the same characters reach the program as written.
    let words = literal_words(r#"rg KEY "site/^[id]#~x""#);
    assert!(words.contains(&"site/^[id]#~x".to_owned()));
    // A leading tilde is the home directory, not a pattern.
    let words = quoted_words("ls ~/site").expect("words");
    assert!(!words[1].unquoted_glob);
}

/// The parser keeps the backslash of a double-quoted `\$` or `` \` ``, so a
/// quoted bracket class around either one is still a literal word under the
/// spelling callers match against.
#[test]
fn an_escaped_substitution_character_is_literal_in_the_parser_spelling() {
    let words = literal_words(r#"grep -nE "['\"\`]/(api|docs)/[A-Za-z]" README.md"#);
    assert!(words.contains(&r#"['"`]/(api|docs)/[A-Za-z]"#.to_owned()));
    assert!(words.contains(&r#"['"\`]/(api|docs)/[A-Za-z]"#.to_owned()));
    let words = literal_words(r#"grep -nE "[\$]x" README.md"#);
    assert!(words.contains(&r"[\$]x".to_owned()));
}

/// A glob whose escaped half is quoted shares its parser spelling with a fully
/// quoted pattern, so neither spelling of that pattern may be listed literal.
#[test]
fn a_parser_spelling_shared_with_an_unquoted_glob_is_not_literal() {
    let words = literal_words(r#"grep -e "." -e ".env.[\$]*" -e .env."[\$]"* README.md"#);
    assert!(!words.contains(&r".env.[\$]*".to_owned()));
    assert!(!words.contains(&r".env.[$]*".to_owned()));
}

#[test]
fn a_dollar_that_ends_a_quoted_pattern_is_kept() {
    assert_eq!(
        literal_words(r#"grep -nE ".{1,3}$" README.md"#),
        ["grep", "-nE", ".{1,3}$", "README.md"]
    );
    assert_eq!(
        literal_words(r#"grep -E "(a$)|b$|c*" notes.txt"#),
        ["grep", "-E", "(a$)|b$|c*", "notes.txt"]
    );
    for text in [
        r#"grep "a$b" notes.txt"#,
        r#"grep "a$$" notes.txt"#,
        r#"grep "a${b}$" notes.txt"#,
        r#"grep "$(id)$" notes.txt"#,
        r#"grep "a$?" notes.txt"#,
        r#"grep "a$" $b"#,
    ] {
        assert!(literal_words(text).is_empty(), "{text}");
    }
    // The other word keeps its unquoted brace list.
    assert!(
        !literal_words(r#"grep -e "a$" -e {x,.env} notes.txt"#).contains(&"{x,.env}".to_owned())
    );
}
