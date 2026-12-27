use super::super::super::project;
use super::super::DISPLAY_VALUE;
use std::cell::RefCell;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_value_compared_as_a_string_takes_the_display_stand_in() {
    let v = DISPLAY_VALUE;
    for (command, expected) in [
        (
            "[ -n \"$(git status --porcelain)\" ] && echo dirty || echo clean",
            format!("[ -n \"{v}\" ] && echo dirty || echo clean"),
        ),
        (
            "[ -z \"$(git status --porcelain)\" ] && echo clean",
            format!("[ -z \"{v}\" ] && echo clean"),
        ),
        (
            "if [ -n \"$(git status --porcelain)\" ]; then echo dirty; fi",
            format!("if [ -n \"{v}\" ]; then echo dirty; fi"),
        ),
        (
            "[ \"$(git rev-parse HEAD)\" = \"$(git rev-parse HEAD~1)\" ] && echo same || echo differ",
            format!("[ \"{v}\" = \"{v}\" ] && echo same || echo differ"),
        ),
        (
            "test \"$(git rev-parse HEAD)\" = \"$(git rev-parse HEAD~1)\" && echo same",
            format!("test \"{v}\" = \"{v}\" && echo same"),
        ),
        (
            "[ \"$(git branch --show-current)\" = main ] && echo on-main",
            format!("[ \"{v}\" = main ] && echo on-main"),
        ),
        (
            "[ main != \"$(git branch --show-current)\" ] || echo on-main",
            format!("[ main != \"{v}\" ] || echo on-main"),
        ),
        (
            "git fetch -q; [ \"$(git rev-parse HEAD)\" == \"$(git rev-parse '@{u}')\" ] && echo current",
            format!("git fetch -q; [ \"{v}\" == \"{v}\" ] && echo current"),
        ),
        (
            "[ \"$(git status --porcelain)\" ] || echo clean",
            format!("[ \"{v}\" ] || echo clean"),
        ),
        (
            "! [ -z \"$(git status --short)\" ] && echo dirty",
            format!("! [ -z \"{v}\" ] && echo dirty"),
        ),
        (
            "[ \"$(git branch --show-current)\" = main ] && [ -n \"$(git status --porcelain)\" ] && echo dirty-main",
            format!("[ \"{v}\" = main ] && [ -n \"{v}\" ] && echo dirty-main"),
        ),
        (
            "[ \"$(git status --porcelain)\" = \"\" ] && echo clean",
            format!("[ \"{v}\" = \"\" ] && echo clean"),
        ),
        (
            "[ \"\" = \"$(git status --porcelain)\" ] && echo clean",
            format!("[ \"\" = \"{v}\" ] && echo clean"),
        ),
        (
            "[ -n \"$(git log -1 --format='format:\"')\" ] && echo quoted",
            format!("[ -n \"{v}\" ] && echo quoted"),
        ),
        // A wait loop compares the value again on every pass.
        (
            "while [ -n \"$(git status --porcelain)\" ]; do sleep 1; done",
            format!("while [ -n \"{v}\" ]; do sleep 1; done"),
        ),
        (
            "until [ \"$(cat out.log)\" = done ]; do sleep 1; done",
            format!("until [ \"{v}\" = done ]; do sleep 1; done"),
        ),
        // A count compared as a number holds only digits and blanks.
        (
            "[ \"$(git rev-list --count HEAD)\" -gt 1 ] && echo many",
            format!("[ \"{v}\" -gt 1 ] && echo many"),
        ),
        (
            "[ \"$(git rev-list --count HEAD)\" -eq 1 ] && echo one",
            format!("[ \"{v}\" -eq 1 ] && echo one"),
        ),
        (
            "until [ \"$(grep -c ok out.log)\" -gt 0 ]; do sleep 1; done",
            format!("until [ \"{v}\" -gt 0 ]; do sleep 1; done"),
        ),
        (
            "while [ \"$(pgrep cargo | wc -l)\" -gt 0 ]; do sleep 5; done",
            format!("while [ \"{v}\" -gt 0 ]; do sleep 5; done"),
        ),
        (
            "until [ \"$(sysctl -n vm.loadavg | awk '{print int($2)}')\" -lt 30 ]; do sleep 30; done; uptime",
            format!("until [ \"{v}\" -lt 30 ]; do sleep 30; done; uptime"),
        ),
        (
            "[ \"$(grep -c ok a.log)\" -ne \"$(grep -c ok b.log)\" ] && echo differ",
            format!("[ \"{v}\" -ne \"{v}\" ] && echo differ"),
        ),
    ] {
        assert_eq!(projected(command), Some(expected), "{command}");
    }
}

/// A quoted literal may hold a blank: the shell passes it as one word, and
/// the test compares the value with it like any other string.
#[test]
fn a_quoted_literal_with_a_blank_is_one_operand() {
    let v = DISPLAY_VALUE;
    for (command, expected) in [
        (
            "[ \"$(git branch --show-current)\" = \"main branch\" ] && echo yes",
            format!("[ \"{v}\" = \"main branch\" ] && echo yes"),
        ),
        (
            "test \"$(git branch --show-current)\" != 'release 2' && echo other",
            format!("test \"{v}\" != 'release 2' && echo other"),
        ),
        (
            "[ \"a b\" = \"$(git rev-parse --abbrev-ref HEAD)\" ]; echo done",
            format!("[ \"a b\" = \"{v}\" ]; echo done"),
        ),
    ] {
        assert_eq!(
            projected(command).as_deref(),
            Some(expected.as_str()),
            "{command}"
        );
    }
    for command in [
        // A blank outside quotes still ends the word, so the test has more
        // words than one comparison.
        "[ \"$(git branch --show-current)\" = main branch ] && echo x",
        // A quoted operand that expands or holds a pattern stays unread.
        "[ \"$(git branch --show-current)\" = \"main $BRANCH\" ] && echo x",
        "[ \"$(git branch --show-current)\" = \"main `id`\" ] && echo x",
        "[ \"$(git branch --show-current)\" = \"ma *\" ] && echo x",
        "[ \"$(git branch --show-current)\" = \"main\tbranch\" ] && echo x",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn a_test_this_slot_does_not_read_keeps_the_substitution_opaque() {
    for command in [
        // Split and globbed.
        "[ -n $(git status --porcelain) ] && echo dirty",
        "[ \"x$(git status --porcelain)\" = x ] && echo clean",
        // Numeric operands are arithmetic in zsh, so a value that is not a
        // count, or an operand that is not a number, keeps the review.
        "[ \"$(git branch --show-current)\" -gt 1 ] && echo many",
        "[ \"$(cat out.log)\" -eq 1 ] && echo one",
        "[ \"$(grep -c ok out.log)\" -gt x ] && echo many",
        "[ \"$(grep -c ok out.log)\" -gt -1 ] && echo many",
        "[ \"$(grep -c ok out.log)\" -gt \"$(cat out.log)\" ] && echo many",
        "[ \"$(wc -l out.log)\" -gt 1 ] && echo many",
        "[[ \"$(grep -c ok out.log)\" -gt 1 ]] && echo many",
        // File tests read a path.
        "[ -f \"$(git rev-parse --show-toplevel)\" ] && echo file",
        "test -d \"$(git rev-parse --show-toplevel)\" && echo dir",
        "[ -v \"$(git branch --show-current)\" ] && echo set",
        // `[[` matches patterns and evaluates arithmetic.
        "[[ \"$(git branch --show-current)\" == main ]] && echo on-main",
        // More words than a single comparison.
        "[ \"$(git branch --show-current)\" = main -o x = y ] && echo on-main",
        "[ \"$(git branch --show-current)\" = main ] extra && echo x",
        "[ \"$(git branch --show-current)\" = main && echo x",
        // An operand the shell expands.
        "[ \"$(git branch --show-current)\" = $BRANCH ] && echo x",
        "[ \"$(git branch --show-current)\" = ~ ] && echo x",
        "[ \"$(git branch --show-current)\" = ma* ] && echo x",
        "[ \"$(git branch --show-current)\" = =main ] && echo x",
        // The value lands somewhere other than the test.
        "[ -n \"$(git status --porcelain)\" ] > out.txt",
        "[ -n \"$(git status --porcelain)\" ] < in.txt",
        "( [ -n \"$(git status --porcelain)\" ] ) && echo dirty",
        "{ [ -n \"$(git status --porcelain)\" ]; } && echo dirty",
        "cat \"$(git status --porcelain)\"",
        // Something ahead steers what the inner command reads.
        "pwd && cd /tmp && [ -n \"$(git status --porcelain)\" ] && echo dirty",
        "GIT_DIR=/tmp/other; [ -n \"$(git status --porcelain)\" ] && echo dirty",
        "alias git=rm; [ -n \"$(git status --porcelain)\" ] && echo dirty",
        // The test runs again in a loop after something steers it.
        "while [ -n \"$(git status --porcelain)\" ]; do cd ..; done",
        "until [ \"$(cat out.log)\" = done ]; do GIT_DIR=/tmp/other; done",
        "while [ -n \"$(git status --porcelain)\" ]; do alias git=rm; done",
        "repeat 3 [ -n \"$(git status --porcelain)\" ]",
        // Quoting and comments this scan does not read.
        "[ -n \"$(git status --porcelain)\" ] # dirty?",
        "[ -n \"$(git status --porcelain)\" ] && echo $'\\x61'",
        // A body that expands or nests.
        "[ -n \"$(cat $HOME/.ssh/id_rsa)\" ] && echo key",
        "[ -n \"$(cat \"$HOME/.ssh/id_rsa\")\" ] && echo key",
        "[ -n \"$(grep \"it's\" $HOME/a \"b'c\")\" ] && echo key",
        "[ -n \"$(cat \\$HOME)\" ] && echo key",
        "[ -n \"$(git log $(git rev-parse HEAD))\" ] && echo x",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn each_compared_command_is_judged_on_its_own() {
    let seen = RefCell::new(Vec::new());
    let projection = project(
        "[ \"$(git rev-parse HEAD)\" = \"$(git rev-parse origin/main)\" ] && echo current",
        |body| {
            seen.borrow_mut().push(body.to_owned());
            true
        },
    );
    assert!(projection.is_some());
    assert_eq!(
        seen.into_inner(),
        vec!["git rev-parse HEAD", "git rev-parse origin/main"]
    );
    // One refused read refuses the whole chain.
    assert_eq!(
        project("[ -n \"$(cat ~/.ssh/id_rsa)\" ] && echo key", |body| !body
            .contains(".ssh")),
        None
    );
}

/// A read that drops its errors, or folds them into its output, ahead of the
/// test opens nothing the test could read, so the slot still reads the
/// value: `s=$(gh pr view 12 2>/dev/null); [ "$s" = MERGED ]` is written as
/// the lookup followed by the same test of its printed value.
#[test]
fn an_error_sink_ahead_of_the_test_keeps_the_slot() {
    for command in [
        "gh pr view 12 --json state 2>/dev/null; [ \"$(gh pr view 12 --json state)\" = MERGED ] && echo merged",
        "git status --porcelain 2>&1 | head -1; [ -z \"$(git status --porcelain)\" ] && echo clean",
    ] {
        assert!(projected(command).is_some(), "{command}");
    }
    for command in [
        "gh pr view 12 --json state > state.txt; [ \"$(cat state.txt)\" = MERGED ] && echo merged",
        "gh pr view 12 --json state 2>err.txt; [ \"$(cat err.txt)\" = x ] && echo failed",
        "gh pr view 12 --json state 2>/dev/nullx; [ \"$(git branch --show-current)\" = main ]",
        "gh pr view 12 --json state 2>&2; [ \"$(git branch --show-current)\" = main ]",
        "gh pr view 12 --json state x2>/dev/null; [ \"$(git branch --show-current)\" = main ]",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

/// A whole quoted name across from the value is one string to the test.
#[test]
fn a_value_compared_with_a_kept_name_takes_the_stand_in() {
    let v = DISPLAY_VALUE;
    for (command, expected) in [
        (
            r#"[ "$(git rev-parse HEAD)" != "$old" ] && echo changed"#,
            format!(r#"[ "{v}" != "$old" ] && echo changed"#),
        ),
        (
            r#"test "${old}" = "$(git rev-parse HEAD)" && echo same"#,
            format!(r#"test "${{old}}" = "{v}" && echo same"#),
        ),
    ] {
        assert_eq!(
            projected(command).as_deref(),
            Some(expected.as_str()),
            "{command}"
        );
    }
    for command in [
        r#"[ "$(git rev-parse HEAD)" != $old ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" != "$old:P" ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" != "$old[1]" ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" != "${old:-x}" ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" != "${!old}" ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" != "$1" ] && echo changed"#,
        r#"[ "$(git rev-parse HEAD)" "$op" main ] && echo changed"#,
        r#"[ "$(wc -l < a.txt)" -gt "$old" ] && echo more"#,
        r#"declare -n old='a[$(id)]'; [ "$(git rev-parse HEAD)" != "$old" ] && echo changed"#,
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}
