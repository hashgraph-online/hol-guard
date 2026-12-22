use super::peel;

fn fixture(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("guard-sinkpeel-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("web")).unwrap();
    root.canonicalize().unwrap()
}

/// A Python heredoc wraps nothing, so the sink runs it as it stands. Its
/// body is source the shell never lexes: an apostrophe in a comment is not
/// an open quote, and must not turn the call into a refusal that sends it
/// to Guard's Python sink.
#[test]
fn a_python_heredoc_with_a_quote_in_a_comment_is_not_wrapped() {
    let root = fixture("heredoc-comment-quote");
    for command in [
        "python3 << 'EOF'\nfrom toolz import compose\n# it's\nprint(1)\nEOF",
        "python3 - <<'PY'\n# say \"hi\nprint(1)\nPY",
        "timeout 30 python3 - <<'PY'\nprint(1)  # don't\nPY\n",
    ] {
        assert_eq!(
            peel(command, root.to_str().unwrap(), None, None, false),
            Ok(None),
            "{command}"
        );
    }
    // A `cd` in front still wraps the call, and the peel still refuses it.
    assert!(peel(
        "cd web && python3 << 'EOF'\n# it's\nEOF",
        root.to_str().unwrap(),
        None,
        None,
        false
    )
    .is_err());
}
