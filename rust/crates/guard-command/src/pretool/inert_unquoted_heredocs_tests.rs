use super::quoted;

#[test]
fn an_inert_body_is_judged_as_the_quoted_heredoc_it_equals() {
    for (raw, expected) in [
        ("cat <<EOF\nhi\nEOF", "cat <<'EOF'\nhi\nEOF"),
        (
            "python3 - <<PY\nprint(1)\nPY",
            "python3 - <<'PY'\nprint(1)\nPY",
        ),
        (
            "cat <<-END > notes.txt\n\tline\n\tEND",
            "cat <<-'END' > notes.txt\n\tline\n\tEND",
        ),
        ("cat << EOF\nhi\nEOF", "cat << 'EOF'\nhi\nEOF"),
        (
            "pytest -q tests; python3 - <<PY\nimport json\nprint(json.dumps({}))\nPY",
            "pytest -q tests; python3 - <<'PY'\nimport json\nprint(json.dumps({}))\nPY",
        ),
        // A quoted heredoc beside it is left as written.
        (
            "cat <<'A' >a.txt && cat <<B >b.txt\n$x\nA\nplain\nB",
            "cat <<'A' >a.txt && cat <<'B' >b.txt\n$x\nA\nplain\nB",
        ),
    ] {
        assert_eq!(quoted(raw).as_deref(), Some(expected), "{raw}");
    }
}

#[test]
fn a_body_the_shell_could_change_is_left_as_written() {
    for raw in [
        // Each of these expands in an unquoted heredoc.
        "cat <<EOF\n$HOME\nEOF",
        "cat <<EOF\n${HOME}\nEOF",
        "cat <<EOF\n$(whoami)\nEOF",
        "cat <<EOF\n`whoami`\nEOF",
        "cat <<EOF\nline \\\ncontinued\nEOF",
        "python3 - <<PY\nprint('$USER')\nPY",
        // One expanding body keeps the whole line as written.
        "cat <<A >a.txt && cat <<B >b.txt\nplain\nA\n$x\nB",
        // A heredoc inside a substitution is judged by the substitution rules.
        "git commit -m \"$(cat <<EOF\nsubject\nEOF\n)\"",
        "echo `cat <<EOF\nhi\nEOF\n`",
        // A substitution elsewhere on the line runs regardless of the body.
        "cat <<EOF > $(whoami).txt\nhi\nEOF",
        // The shell's delimiter runs to the end of the word, so its body
        // reaches past the `EOF` line read here.
        "cat <<EOF.foo\nhi\nEOF\n$HOME\nEOF.foo",
        "cat <<EOF\r\nhi\nEOF\n$HOME\nEOF\r",
        "cat <<EOF\u{0c}\nhi\nEOF\n$HOME\nEOF\u{0c}",
        "cat <<EOF\u{a0}\nhi\nEOF\n$HOME\nEOF\u{a0}",
        "cat <<EOF\u{0b}\nhi\nEOF\n$HOME\nEOF\u{0b}",
        "cat <<EOF-x\nhi\nEOF\n$(id)\nEOF-x",
        "cat <<EOF'x'\nhi\nEOF\n$HOME\nEOFx",
        // Nothing to quote.
        "cat <<'EOF'\nhi\nEOF",
        "cat <<\"EOF\"\nhi\nEOF",
        "echo hi",
        "cat <<< hi",
    ] {
        assert_eq!(quoted(raw), None, "{raw}");
    }
}

#[test]
fn a_shift_in_arithmetic_is_not_read_as_a_heredoc() {
    // In each of these `<<` is a shift, so `cmd` runs as a command rather
    // than being read as a heredoc body.
    for raw in [
        "echo $[ 1 << X ]\ncmd\nX",
        "echo ${a:1 << X }\ncmd\nX",
        "a[1 << X ]=3\ncmd\nX",
        "(( a = 1 << X ))\ncmd\nX",
        "echo $(( 1 << X ))\ncmd\nX",
        "echo ]; a[1 << X ]=3\ncmd\nX",
        "a[']' << X ]=3\ncmd\nX",
    ] {
        assert_eq!(quoted(raw), None, "{raw}");
    }
}
