use super::without_launchers;

#[test]
fn a_launcher_in_any_step_reads_as_the_program_behind_it() {
    for (text, read) in [
        ("nohup python3 a.py &", "python3 a.py"),
        ("nohup nice -n 5 node a.js &", "node a.js"),
        ("sleep 1; nohup node a.js", "sleep 1; node a.js"),
        ("cd docs && nohup node ../a.js &", "cd docs && node ../a.js"),
        (
            "nohup node a.js & nohup node b.js & wait",
            "node a.js ; node b.js ; wait",
        ),
        ("nohup bash run.sh a &", "bash run.sh a"),
        ("nohup python3 -c 'print(1)' &", "python3 -c 'print(1)'"),
    ] {
        assert_eq!(without_launchers(text).as_deref(), Some(read), "{text}");
    }
}

#[test]
fn a_step_that_is_not_the_program_it_looks_like_stays_unread() {
    for text in [
        "node a.js &",
        "./nohup node a.js &",
        "nohup -f npm run build &",
        "nohup cd app; node a.js",
        "nohup eval ls; node a.js",
        "nohup $RUNNER a.js &",
        "timeout 5 bash -c 'eval ls'; tail -3 README.md",
        "timeout 5 /bin/sh -c '. ./a.sh'; ls",
        "nohup \"bash\" -lc 'node a.js' &",
        "nohup zsh $SCRIPT &",
        "nohup sh &",
        "cd app && nohup node a.js & node b.js",
        "nohup python3 - <<'E' &\nprint(1)\nE",
        "echo 'nohup node a.js'",
    ] {
        assert_eq!(without_launchers(text), None, "{text}");
    }
}

/// Taking a launcher off to look for a stop reads a shell with options too.
#[test]
fn a_shell_with_options_is_read_only_to_look_for_a_stop() {
    let text = "nohup nice -n 5 bash -e run.sh &";
    assert_eq!(without_launchers(text), None);
    assert_eq!(
        super::strip(text, |_| false).as_deref(),
        Some("bash -e run.sh")
    );
}
