use super::super::PatternClearance;
use super::required_reading;
use std::path::PathBuf;

fn scratch(name: &str) -> PathBuf {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pattern-literals")
        .join(format!("{}-{name}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

#[test]
fn each_alternative_keeps_the_runs_every_match_holds() {
    for (pattern, reading) in [
        ("qoder.*(resume|wait)|(resume|wait).*qoder", "qoder|qoder"),
        ("^fn handle_[a-z]+", "fn handle_"),
        (r"widget\s+frame", "widget.*frame"),
        ("colou?r", "colo.*r"),
        ("ab*c", "a.*c"),
        ("abc{2,3}d", "ab.*d"),
        (r"\bplan\b", "plan"),
        (r"plan\+x", "pla.*x"),
        ("x(a)y", "x.*y"),
        ("x(a|b)?y|z+w", "x.*y|w"),
        ("a[|]b", "a.*b"),
        ("a[]|]b", "a.*b"),
        ("TODO: .*", "TODO: "),
    ] {
        assert_eq!(
            required_reading(pattern).as_deref(),
            Some(reading),
            "{pattern}"
        );
    }
}

#[test]
fn a_pattern_a_dialect_could_read_wider_is_refused() {
    for pattern in [
        // No literal at all, or an alternative without one.
        ".*",
        "a+",
        "(abc)",
        "abc|.*",
        "abc|",
        // Inline flags: `(?x)` drops spaces and starts comments.
        "(?x) a b c",
        "(?i)abc",
        // A verb: `(*ACCEPT)` ends the match before the runs after it.
        "abc(*ACCEPT)zzz",
        "(*ACCEPT)zzz",
        "(*UTF)abc",
        // Escapes that name a character or change the parse.
        r"\x41bc",
        r"\101bc",
        r"abc\1",
        r"\Qa.b\E",
        r"\p{L}abc",
        r"abc\(x\)",
        r"abc\{2\}",
        // In basic grep `\|` is an alternative even inside parentheses.
        r"x(a\|b)y",
        // A brace that is no interval is a literal in extended grep, so the
        // `|` after it would split the pattern.
        "foo{|bar}",
        "foo{a}",
        "foo{,}",
        "foo{1,2,3}",
        // Unbalanced groups and classes.
        "abc)",
        "(abc",
        "abc[",
        "abc[[:alpha:]]",
        r"abc[\]]",
        // Bytes past printable ASCII.
        "caf\u{e9}",
        "abc\tdef",
    ] {
        assert_eq!(required_reading(pattern), None, "{pattern:?}");
    }
}

#[test]
fn a_regex_search_clears_a_file_without_its_required_text() {
    let root = scratch("clear");
    let config = root.join(".env.bak");
    std::fs::write(&config, "APP_MODE=staging\nLOG_LEVEL=debug\n").unwrap();
    for (pattern, cleared) in [
        ("qoder.*(resume|wait)|(resume|wait).*qoder", true),
        (r"widget\s+frame", true),
        ("^LOG_[A-Z]+=debug", false),
        ("app_mode.*(prod|staging)", false),
        ("mode=st[a-z]+|nothing", false),
        // The two runs of one alternative may sit on different lines.
        ("APP.*DEBUG", false),
        ("level(=)?zzz|other", true),
    ] {
        assert_eq!(
            PatternClearance::new(pattern).unwrap().clears(&config),
            cleared,
            "{pattern}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}
