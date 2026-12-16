use super::*;

fn pairs(text: &str) -> Vec<(String, String)> {
    parse(text)
        .into_iter()
        .map(|entry| (entry.name, entry.value.to_string()))
        .collect()
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn the_common_dotenv_subset_is_read() {
    let text = "# synthetic\n\
                PLAIN=alpha\n\
                export EXPORTED=beta\n\
                SPACED = gamma  # a comment\n\
                SINGLE='delta # kept $LITERAL'\n\
                DOUBLE=\"line\\none \\\"q\\\" \\\\\"\n\
                EMPTY=\n";
    assert_eq!(
        pairs(text),
        vec![
            pair("PLAIN", "alpha"),
            pair("EXPORTED", "beta"),
            pair("SPACED", "gamma"),
            pair("SINGLE", "delta # kept $LITERAL"),
            pair("DOUBLE", "line\none \"q\" \\"),
            pair("EMPTY", ""),
        ]
    );
}

#[test]
fn a_line_outside_the_subset_is_skipped_not_guessed() {
    let text = "1BAD=x\nBAD-NAME=x\nno equals\nOPEN=\"never closed\nTRAIL='x' y\nGOOD=kept\n";
    assert_eq!(pairs(text), vec![pair("GOOD", "kept")]);
}

#[test]
fn a_name_set_twice_keeps_its_last_value() {
    assert_eq!(
        pairs("A=1\nB=2\nA=3\n"),
        vec![pair("B", "2"), pair("A", "3")]
    );
}

#[test]
fn an_overlong_value_is_skipped() {
    let long = "x".repeat(MAX_VALUE_BYTES + 1);
    assert!(pairs(&format!("LONG={long}\n")).is_empty());
}

#[test]
fn the_local_file_overrides_and_the_digest_follows_the_bytes() {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join(".env"), "A=one\nB=two\n").unwrap();
    std::fs::write(workspace.path().join(".env.local"), "B=local\n").unwrap();
    let first = read(workspace.path());
    let values: Vec<_> = first
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.value.as_str()))
        .collect();
    assert_eq!(values, vec![("A", "one"), ("B", "local")]);
    assert_eq!(read(workspace.path()).digest, first.digest);
    std::fs::write(workspace.path().join(".env.local"), "B=changed\n").unwrap();
    assert_ne!(read(workspace.path()).digest, first.digest);
}

#[test]
fn a_missing_file_reads_as_nothing() {
    let workspace = tempfile::tempdir().unwrap();
    let files = read(workspace.path());
    assert!(files.entries.is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let workspace = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("synthetic-credentials");
    std::fs::write(&target, "TOKEN=from-another-file\n").unwrap();
    std::os::unix::fs::symlink(&target, workspace.path().join(".env")).unwrap();
    std::fs::hard_link(&target, workspace.path().join(".env.local")).unwrap();
    assert!(read(workspace.path()).entries.is_empty());
}

#[test]
fn the_debug_form_names_no_value() {
    let entry = parse("NAME=synthetic-hidden-value\n").pop().unwrap();
    let shown = format!("{entry:?}");
    assert!(shown.contains("NAME"));
    assert!(!shown.contains("synthetic-hidden-value"));
}

#[test]
fn a_comment_after_an_empty_value_is_not_the_value() {
    let text = "NOTED= # synthetic note\nHASHED=#synthetic-literal\nQUOTED= \"synthetic # kept\"\n";
    assert_eq!(
        pairs(text),
        vec![
            pair("NOTED", ""),
            pair("HASHED", "#synthetic-literal"),
            pair("QUOTED", "synthetic # kept"),
        ]
    );
}
