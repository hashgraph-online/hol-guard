use super::super::flatten;

/// A poll that reads the clock, asks one question, takes its step once and
/// sleeps flattens to the pass that holds all of it.
#[test]
fn a_poll_flattens_to_one_pass() {
    for (command, flat) in [
        (
            r#"while true; do t=$(date +%H%M%S); if [ "$t" -gt 145135 ]; then echo done; break; fi; sleep 10; done"#,
            r#"t=$(date +%H%M%S); [ "$t" -gt 145135 ]; echo done; sleep 10"#,
        ),
        (
            r#"while :; do now="$(date +%s)"; if [ "$now" -ge 1796112000 ]; then break; fi; sleep 5; done; echo ready"#,
            r#"now="$(date +%s)"; [ "$now" -ge 1796112000 ]; sleep 5; echo ready"#,
        ),
        (
            "until false; do test -f build/done.txt && break; echo waiting; sleep 2; done",
            "test -f build/done.txt; echo waiting; sleep 2",
        ),
        (
            r#"while true; do if [ "$(date +%H)" -lt 18 ]; then echo early; break; fi; sleep 30; done"#,
            r#"[ "$(date +%H)" -lt 18 ]; echo early; sleep 30"#,
        ),
        (
            "while true; do if curl -sf http://127.0.0.1:3000/health; then echo up; break; fi; sleep 1; done",
            "curl -sf http://127.0.0.1:3000/health; echo up; sleep 1",
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// Anything a single pass would not stand for keeps the loop's review.
#[test]
fn other_polls_keep_their_review() {
    for command in [
        // No pause, no exit, or two exits.
        "while true; do if test -f a; then break; fi; done",
        "while true; do echo tick; sleep 1; done",
        "while true; do test -f a && break; test -f b && break; sleep 1; done",
        // A binding after the exit runs only on passes that stay.
        r#"while true; do t=/tmp/x/.ssh/id_rsa; test -f ready && break; t=README.md; sleep 1; done; cat "$t""#,
        r#"while true; do if test -f ready; then break; fi; t=README.md; sleep 1; done"#,
        // A loop whose test is not a constant is the wait shape, not a poll.
        "while test -f lock; do if test -f a; then break; fi; sleep 1; done",
        // The body writes, runs work each pass, or reads a name it never bound.
        "while true; do date >> log.txt; if test -f a; then break; fi; sleep 1; done",
        "while true; do npm test; if test -f a; then break; fi; sleep 1; done",
        r#"while true; do if [ "$t" -ge 5 ]; then break; fi; t=$(date +%s); sleep 1; done"#,
        r#"while true; do if [ "$HOME" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do PATH=$(pwd); if test -f a; then break; fi; sleep 1; done"#,
        r#"while true; do t=$(cat a; rm a); if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do t=$(cat $HOME/a); if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do t="$(date $(echo +%s))"; if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        "while true; do t=`date`; if test -f a; then break; fi; sleep 1; done",
        // The question changes state or opens a file each pass.
        "while true; do if cd sub; then break; fi; sleep 1; done",
        "while true; do if grep -q ok > out.txt; then break; fi; sleep 1; done",
        r#"while true; do if [ a \>out.txt ]; then break; fi; sleep 1; done"#,
        // An exit that does more than leave, or a step that loops again.
        "while true; do if test -f a; then continue; fi; sleep 1; done",
        "while true; do if test -f a; then echo a; fi; sleep 1; done",
        "while true; do if test -f a; then break; else echo no; fi; sleep 1; done",
        "while true; do if test -f a; then while true; do sleep 1; done; break; fi; sleep 1; done",
        "while true; do test -f a || break; sleep 1; done",
        "while true; do if test -f a; then break; fi; sleep 1; done > out.txt",
        "while true; do if test -f a; then break; fi; sleep 1; done &",
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}
