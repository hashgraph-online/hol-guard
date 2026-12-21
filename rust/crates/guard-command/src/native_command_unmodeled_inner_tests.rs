//! A leading `nohup` no longer hides the program it runs from the rules that
//! own that program.
use super::super::tests::controls;
use super::program_text;

fn rule_ids(
    controls: &super::CompiledNativeCommandControls,
    command: &str,
) -> (String, Vec<String>) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
    );
    let rules = result
        .command_extensions
        .as_ref()
        .map(|extensions| {
            extensions
                .observations
                .iter()
                .map(|observation| observation.rule_id.clone())
                .collect()
        })
        .unwrap_or_default();
    (result.minimum_action, rules)
}

#[test]
fn the_text_behind_the_prefix_is_the_program() {
    for (text, expected) in [
        ("nohup ssh web-1 uptime", "ssh web-1 uptime"),
        ("nohup -- ssh web-1 uptime", "ssh web-1 uptime"),
        ("nohup  nohup ssh web-1", "ssh web-1"),
        (
            "/usr/bin/nohup ssh web-1 uptime > out.log 2>&1 &",
            "ssh web-1 uptime > out.log 2>&1 &",
        ),
    ] {
        assert_eq!(program_text(text), Some(expected), "{text}");
    }
    for text in [
        "ssh web-1 uptime",
        "nohup",
        "nohup --help",
        "nohup -- --version",
        "'nohup' ssh web-1",
        "nohup\nssh web-1",
        "nohupx ssh web-1",
        "nohup nohup nohup nohup nohup ssh web-1",
    ] {
        assert_eq!(program_text(text), None, "{text}");
    }
}

#[test]
fn rules_for_the_program_behind_nohup_apply() {
    let controls = controls(serde_json::json!([]), false);
    for (command, rule) in [
        ("nohup ssh web-1 uptime", "command.remote.ssh.execution"),
        (
            "nohup -- ssh deploy@web-1 'systemctl restart app'",
            "command.remote.ssh.execution",
        ),
        (
            "nohup ssh -N -L 8080:db.example:5432 web-1",
            "command.remote.ssh.port-forwarding",
        ),
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(rules.iter().any(|id| id == rule), "{command}: {rules:?}");
    }
}

#[test]
fn a_disabled_permission_blocks_the_program_behind_nohup() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    assert_eq!(rule_ids(&controls, "ssh web-1 uptime").0, "block");
    assert_eq!(rule_ids(&controls, "nohup ssh web-1 uptime").0, "block");
}

#[test]
fn nohup_alone_keeps_its_floor() {
    let controls = controls(serde_json::json!([]), false);
    // The prefix still writes a file the text never names, so the inner
    // program's quiet decision does not stand for the command.
    assert_ne!(rule_ids(&controls, "nohup ls").0, "allow");
}

#[test]
fn an_unmodelled_program_behind_nohup_keeps_a_reviewable_floor() {
    let controls = controls(serde_json::json!([]), false);
    // The program behind the prefix reads as unmodelled too; that must leave
    // the floor in place, not turn into a failed check that blocks.
    for command in [
        "nohup ssh -N -L 8080:db.example:5432 web-1 > tunnel.log 2>&1 &",
        "nohup ssh web-1 uptime > uptime.log",
    ] {
        assert_eq!(rule_ids(&controls, command).0, "review", "{command}");
    }
}

#[test]
fn a_timed_out_inner_check_settles_on_top_of_the_floor() {
    use guard_contracts::NativeCommandObservationBatchV1;

    let failure = super::super::super::inner_failure;
    let with = |error: &str| NativeCommandObservationBatchV1 {
        evaluation_error: Some(error.to_owned()),
        ..NativeCommandObservationBatchV1::default()
    };
    let mut timed_out = with(crate::native_command_program::NATIVE_COMMAND_DEADLINE_EXCEEDED);
    assert!(failure(&mut timed_out));
    let mut failed = with("native_command_unknown_failure");
    assert!(!failure(&mut failed));
    for batch in [&timed_out, &failed] {
        // Consumers pin one value for every evaluation failure.
        assert_eq!(
            batch.evaluation_error.as_deref(),
            Some("native_command_evaluation_failed")
        );
    }
    let mut clean = NativeCommandObservationBatchV1::default();
    assert!(!failure(&mut clean));
    assert_eq!(clean.evaluation_error, None);
}

#[test]
fn a_heredoc_leaves_the_command_around_it() {
    use super::super::heredoc::without_heredoc_bodies;
    for (text, expected) in [
        (
            "ssh deploy@web-1 'bash -s' <<'REMOTE'\nuptime\nREMOTE",
            "ssh deploy@web-1 'bash -s'",
        ),
        ("cat <<'E' | ssh web-1\nuptime\nE", "cat | ssh web-1"),
        (
            "cat <<-EOF > notes.md\n\trm -rf /\n\tEOF\nls",
            "cat > notes.md\nls",
        ),
        (
            "git push --force origin main <<'E'\nyes\nE",
            "git push --force origin main",
        ),
        (
            "git 0<<'E' push --force origin main\nyes\nE",
            "git push --force origin main",
        ),
        ("echo a0<<'E'\nyes\nE", "echo a0"),
        ("true;0<<'E' cat\nyes\nE", "true; cat"),
        ("cmd 2>&1<<'E'\nyes\nE", "cmd 2>&1"),
        ("cat >&2<<'E'\nyes\nE", "cat >&2"),
        ("cmd >|2<<'E'\nyes\nE", "cmd >|2"),
        (
            "ssh web-1 uptime # note\ncat <<'E'\nignored\nE",
            "ssh web-1 uptime # note\ncat",
        ),
    ] {
        assert_eq!(
            without_heredoc_bodies(text).as_deref(),
            Some(expected),
            "{text}"
        );
    }
    for text in [
        "ssh web-1 uptime",
        "cat <<< x",
        "echo 'a << b'",
        "cat <<'EOF'x\nEOF\nEOFx",
        "cat <<'A' <<'B'\nA\nB",
        "cat <<'EOF'\nnever closed",
        "echo \"<<E \"\ncat </dev/null\nE",
        "echo \"x\n<<EOF\n\"\nrm -rf ~\nEOF",
        "nohup ssh web-1 \"a\n<<EOF\nb\"\nEOF\nls",
        "printf '%s' x\\ <<'E' y\nignored\nE",
        "ls # cat <<'E'\nignored\nE",
        "printf '%s' x\\ 0<<'E' y\nignored\nE",
        "cmd \\;2<<'E'\nyes\nE",
        "cmd \\\\ 2<<'E'\nyes\nE",
        ": \\>&0<<'E' printf '%s\\n' kept\nbody\nE",
        "echo x\\ #\"\n<<E\n\"; rm -rf ~; \"\nE\necho ok\"",
        "cat <<\"E\\\" \"\nx\nE\" \nprintf \"%s\\n\" ran\nE\\",
        "cat <<'E\\'\nx\nE\\",
        "cat <<E | sed 's/\\./x/'\nx\nE",
        "cat <<\u{a0}E\nE\nssh web-1 uptime\n\u{a0}E",
        "echo a\u{a0}2<<E\nbody\nE",
    ] {
        assert_eq!(without_heredoc_bodies(text), None, "{text}");
    }
}

#[test]
fn rules_for_the_command_around_a_heredoc_apply() {
    let controls = controls(serde_json::json!([]), false);
    for (command, rule) in [
        (
            "ssh deploy@web-1 'bash -s' <<'REMOTE'\nuptime\nREMOTE",
            "command.remote.ssh.execution",
        ),
        (
            "cat <<'E' | ssh web-1\nuptime\nE",
            "command.remote.ssh.stdin-execution",
        ),
        (
            "git push --force origin main <<'E'\nyes\nE",
            "command.git.force-push",
        ),
        (
            "git 0<<'E' push --force origin main\nyes\nE",
            "command.git.force-push",
        ),
        (
            "nohup ssh web-1 'bash -s' <<'E'\nuptime\nE",
            "command.remote.ssh.execution",
        ),
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(rules.iter().any(|id| id == rule), "{command}: {rules:?}");
    }
}

#[test]
fn a_heredoc_body_is_not_a_command() {
    let controls = controls(serde_json::json!([]), false);
    let (_, rules) = rule_ids(&controls, "cat > notes.md <<'EOF'\nssh web-1 uptime\nEOF");
    assert!(
        !rules.iter().any(|id| id.starts_with("command.remote.ssh.")),
        "{rules:?}"
    );
}

#[test]
fn rules_for_the_program_behind_env_or_a_here_string_apply() {
    let controls = controls(serde_json::json!([]), false);
    for (command, rule) in [
        ("env -i ssh web-1 uptime", "command.remote.ssh.execution"),
        (
            "env -u HOME ssh web-1 uptime",
            "command.remote.ssh.execution",
        ),
        (
            "env --unset=HOME -i ssh web-1 uptime",
            "command.remote.ssh.execution",
        ),
        (
            "nohup env -i ssh web-1 uptime",
            "command.remote.ssh.execution",
        ),
        ("ssh web-1 uptime <<< x", "command.remote.ssh.execution"),
        (
            "ssh web-1 'bash -s' <<< 'uptime'",
            "command.remote.ssh.execution",
        ),
        (
            "env -i git push --force origin main",
            "command.git.force-push",
        ),
        (
            "git push --force origin main <<< yes",
            "command.git.force-push",
        ),
        (
            "env -i ssh web-1 uptime <<< x",
            "command.remote.ssh.execution",
        ),
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(rules.iter().any(|id| id == rule), "{command}: {rules:?}");
    }
}

#[test]
fn only_an_env_that_clears_or_unsets_is_read_through() {
    for (text, program) in [
        ("env git status", "git status"),
        ("env -i git status", "git status"),
        ("env -iv git status", "git status"),
        ("env -u HOME git status", "git status"),
        ("env -uHOME git status", "git status"),
        ("env -iuHOME git status", "git status"),
        ("env -viu HOME git status", "git status"),
        ("env --unset HOME -- git status", "git status"),
        ("env -i whoami", "whoami"),
        ("/usr/bin/env -i git status", "git status"),
    ] {
        assert_eq!(program_text(text), Some(program), "{text}");
    }
    for text in [
        "env",
        "env -i",
        "env -i LD_PRELOAD=./x.so git status",
        "env FOO=1 git status",
        "env -i A-B=1 LD_PRELOAD=./x.so git status",
        "env -S 'git status'",
        "env -C /tmp git status",
        "env -u 'A B' git status",
        "env -iC /tmp git status",
        "env -iuA=B git status",
        "env -- -i git status",
        "'env' -i git status",
    ] {
        assert_eq!(program_text(text), None, "{text}");
    }
}

#[test]
fn a_here_string_descriptor_is_not_an_argument() {
    use super::super::here_string::without_here_string;
    for (text, inner) in [
        (
            "git 0<<< x push --force origin main",
            "git push --force origin main",
        ),
        ("git status <<< x", "git status"),
        ("echo a0<<< x", "echo a0"),
        ("echo 10 <<< x", "echo 10"),
    ] {
        assert_eq!(without_here_string(text).as_deref(), Some(inner), "{text}");
    }
    assert_eq!(without_here_string("echo x\\ 0<<< y"), None);
    // U+00A0 joins the digit to the remote; bash does not split there.
    assert_eq!(
        without_here_string("git push --force origin\u{a0}1<<< x main"),
        None
    );
}

#[test]
fn leading_comment_lines_are_skipped_before_the_command() {
    use super::without_leading_comments;
    for (text, expected) in [
        (
            "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
            "ssh web-1 <<'EOF'\nuptime\nEOF",
        ),
        ("# note\n\n  # more\nnohup ssh web-1", "nohup ssh web-1"),
        ("# note\nssh web-1 <<< 'uptime'", "ssh web-1 <<< 'uptime'"),
        ("ssh web-1 # trailing", "ssh web-1 # trailing"),
    ] {
        assert_eq!(without_leading_comments(text), expected, "{text:?}");
    }
}

#[test]
fn a_remote_login_fed_after_a_leading_comment_is_stdin_execution() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
        "# note\n\n  # more\nnohup ssh web-1 <<'E'\nuptime\nE",
        "# note\nssh web-1 <<< 'uptime'",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(
            rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_fed_login_after_a_leading_comment() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    for command in [
        "# note\nssh web-1 <<'EOF'\nuptime\nEOF",
        "# note\n\n  # more\nnohup ssh web-1 <<'E'\nuptime\nE",
        "# note\nssh web-1 <<< 'uptime'",
        "# check uptime\nssh web-1 uptime",
    ] {
        assert_eq!(rule_ids(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn a_remote_command_after_a_leading_comment_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    let (action, rules) = rule_ids(&controls, "# check uptime\nssh web-1 uptime");
    assert_ne!(action, "allow");
    assert!(
        rules.iter().any(|id| id == "command.remote.ssh.execution"),
        "{rules:?}"
    );
}

#[test]
fn a_heredoc_or_here_string_into_a_remote_login_is_stdin_execution() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 <<'EOF'\nuptime\nEOF",
        "ssh web-1 <<EOF\nuptime\nEOF",
        "ssh web-1 0<<'EOF'\nuptime\nEOF",
        "nohup ssh web-1 <<'EOF'\nuptime\nEOF",
        "ssh web-1 <<< uptime",
        "ssh web-1 0<<< 'sudo reboot'",
        "ssh web-1 00<<'EOF'\nuptime\nEOF",
        "ssh web-1 00<<< uptime",
        // An input redirect before the heredoc or here-string is replaced by it.
        "ssh web-1 </dev/null <<'EOF'\nuptime\nEOF",
        "ssh web-1 0< /dev/null <<< uptime",
        "env -i ssh web-1 <<< uptime",
    ] {
        let (action, rules) = rule_ids(&controls, command);
        assert_ne!(action, "allow", "{command}");
        assert!(
            rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn input_on_another_descriptor_or_a_closed_stdin_is_not_stdin_execution() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "ssh web-1 3<<'EOF'\nuptime\nEOF",
        "ssh web-1 3<<< uptime",
        "ssh web-1 03<<< uptime",
        "ssh -n web-1 <<< uptime",
        // An input redirect after the heredoc or here-string replaces it.
        "ssh web-1 <<'EOF' </dev/null\nuptime\nEOF",
        "ssh web-1 <<< uptime </dev/null",
        "ssh web-1 <<< uptime 0<&-",
        "cat > notes.md <<'EOF'\nssh web-1\nEOF",
    ] {
        let (_, rules) = rule_ids(&controls, command);
        assert!(
            !rules
                .iter()
                .any(|id| id == "command.remote.ssh.stdin-execution"),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn only_a_real_input_redirect_after_the_input_replaces_it() {
    use super::super::heredoc::redirects_standard_input;
    for tail in [
        " </dev/null",
        " 0<&-",
        " 00< in.txt",
        " <>log",
        "x0<in",
        " 0>&-",
        " 0>/dev/null",
        " 0>>file",
        " 00>|out",
        // An escaped or quoted `#` does not start a comment.
        " key\\ #part </dev/null",
        " \\;#x </dev/null",
        " '#' </dev/null",
    ] {
        assert!(redirects_standard_input(tail), "{tail:?}");
    }
    for tail in [
        "",
        " # not </dev/null",
        "\t#0<&-",
        " 3< in.txt",
        " 2>/dev/null",
        " >out.log",
        " >>out.log",
        " 1>&2",
        "x0>out",
        " '<x'",
        " \"0< y\"",
        " <(true)",
        " a#b",
        // An operator ends the word before it, so `#` after one is a comment.
        " ;#x </dev/null",
        " |#x 0<&-",
        "#x <in",
        // A redirect after a separator belongs to the next command.
        "; cat </dev/null",
        " && cat <in.txt",
        " | cat 0<&-",
        " & cat </dev/null",
        "\ncat </dev/null",
    ] {
        assert!(!redirects_standard_input(tail), "{tail:?}");
    }
}

#[test]
fn the_operator_characters_of_a_redirect_do_not_end_the_command() {
    use super::super::heredoc::redirects_standard_input;
    for tail in [" 2>&1 </dev/null", " >|out </dev/null", " 2>&1 0<&-"] {
        assert!(redirects_standard_input(tail), "{tail:?}");
    }
}

#[test]
fn a_later_command_redirecting_its_own_input_leaves_the_heredoc_on_the_login() {
    let (_, feeds) =
        super::super::heredoc::heredocs_removed("ssh web-1 <<'EOF' ; cat </dev/null\nuptime\nEOF")
            .expect("plain heredoc");
    assert!(feeds);
}
