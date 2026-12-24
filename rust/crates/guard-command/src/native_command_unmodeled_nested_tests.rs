//! A command written inside another one, or named by a variable, keeps the
//! rules that own it.
use super::nested::nested_commands;
use super::tests::controls;

const LOGIN: &str = "command.remote.ssh.execution";

fn decide(
    controls: &super::CompiledNativeCommandControls,
    command: &str,
) -> (String, String, Vec<String>) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
    );
    let rules = result
        .command_extensions
        .iter()
        .flat_map(|extensions| &extensions.observations)
        .map(|observation| observation.rule_id.to_string())
        .collect();
    (result.minimum_action, result.reason_code, rules)
}

/// Remote logins no rule named before, each one inside another command.
const INSIDE: &[&str] = &[
    "state=$(ssh web-1 uptime)",
    "state=`ssh web-1 uptime`",
    "echo \"up: $(ssh web-1 uptime)\"",
    "[ \"$(ssh web-1 uptime)\" = a ] && echo y",
    "while true; do out=$(ssh web-1 uptime); echo \"$out\"; sleep 5; done",
    "while ! ssh web-1 true; do sleep 1; done",
    "for h in web-1 web-2; do n=$(ssh $h uptime); done",
    "( cd app; ssh web-1 uptime > out.txt )",
    "check() {\n  if ssh web-1 true; then echo ok; fi\n}\ncheck > out.txt",
    "function up { ssh web-1 uptime; }; up",
    "cat hosts | while read h; do ssh $h uptime; done",
    "cat hosts | xargs -I{} ssh {} uptime",
    "diff <(ssh web-1 cat a) <(ssh web-2 cat a)",
    "coproc ssh web-1 uptime",
    "setsid ssh web-1 uptime",
    "watch -n 5 ssh web-1 uptime",
    "script -q /dev/null ssh web-1 uptime",
    "echo a | unbuffer -p ssh web-1 cat",
    "trap 'ssh web-1 rm x' EXIT; echo hi",
    "trap\t'ssh web-1 uptime' EXIT",
    "trap 'ssh web-1 uptime' EXIT # the user's cleanup",
    "trap -- \"ssh web-1 uptime\" EXIT",
    "find .\t-name a -exec\tssh web-1 uptime \\;",
    "cat > a.ps1 <<'END'\nls\nEND\ntimeout 60 ssh web-1 'powershell -Command -' < a.ps1",
];

/// Remote logins whose parts a variable of the same text holds.
const NAMED: &[&str] = &[
    "HOST=web-1; ssh $HOST uptime",
    "SSH_KEY=key.pem; ssh -i $SSH_KEY web-1 uptime",
    "SSH_OPTS=\"-o BatchMode=yes\"; ssh $SSH_OPTS web-1 uptime",
    "OPTS=\"-o BatchMode=yes\"; ssh $OPTS web-1 uptime",
    "S=\"ssh web-1\"; $S uptime",
    "SSH=\"ssh -i key.pem web-1\"\n$SSH uptime\n$SSH \"ls /srv\"",
];

#[test]
fn a_remote_login_inside_another_command_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    for command in INSIDE.iter().chain(NAMED) {
        let (action, _, rules) = decide(&controls, command);
        assert_eq!(action, "review", "{command}");
        assert!(
            rules.iter().any(|rule| rule == LOGIN),
            "{command}: {rules:?}"
        );
    }
}

#[test]
fn a_disabled_permission_blocks_a_remote_login_inside_another_command() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    for command in INSIDE.iter().chain(NAMED) {
        assert_eq!(decide(&controls, command).0, "block", "{command}");
    }
}

#[test]
fn a_file_copy_run_for_each_file_found_keeps_its_rule() {
    let controls = controls(serde_json::json!([]), false);
    let (action, _, rules) = decide(
        &controls,
        "find . -name '*.log' -exec scp {} web-1:/srv/ \\;",
    );
    assert_eq!(action, "review");
    assert!(
        rules
            .iter()
            .any(|rule| rule == "command.remote.scp.transfer"),
        "{rules:?}"
    );
}

/// Text that only spells a remote login runs none, and stays as quiet as it
/// was.
#[test]
fn text_that_only_mentions_a_remote_login_names_no_rule() {
    let controls = controls(serde_json::json!([]), false);
    for (command, allowed) in [
        ("grep ssh README.md", true),
        ("echo '$(ssh web-1 uptime)'", true),
        ("n=$(grep -c ssh a.txt); echo $n", true),
        ("HOST=web-1; echo $HOST", true),
        ("OPTS=-l; ls $OPTS", true),
        ("echo 'ssh web-1 uptime' > notes.txt", false),
        ("for f in a b; do echo \"ssh $f\"; done > o.txt", false),
        ("cat <<'END' > n.md\n$(ssh web-1 uptime)\nEND", false),
        ("S=\"ssh web-1\"; echo $S > o.txt", false),
    ] {
        let (action, _, rules) = decide(&controls, command);
        assert_eq!(action == "allow", allowed, "{command}: {action}");
        assert!(
            !rules.iter().any(|rule| rule.starts_with("command.remote.")),
            "{command}: {rules:?}"
        );
    }
}

/// Writing out what a variable names is evidence for the rules alone. A
/// command word the text builds still blocks, and so does a name OpenSSH
/// itself reads.
#[test]
fn a_name_a_program_reads_and_a_built_command_word_still_block() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "X=$Y; for f in a b; do $X $f; done",
        "X=rm; for f in a b; do $X $f; done",
        "S=\"rm -rf\"\nn=$($S /srv)",
        "SSH_ASKPASS=./x; ssh web-1 uptime",
        "SSH_AUTH_SOCK=x; ssh web-1 uptime",
        "SSH_SK_PROVIDER=./x; ssh web-1 uptime",
    ] {
        let (action, reason, _) = decide(&controls, command);
        assert_eq!(action, "block", "{command}: {reason}");
    }
    // A program the options name is still the one its own rule reads.
    let (action, _, rules) = decide(
        &controls,
        "SSH_OPTS=\"-o ProxyCommand=./x\"; ssh $SSH_OPTS web-1 uptime",
    );
    assert_ne!(action, "allow");
    assert!(!rules.is_empty() || action == "block", "{rules:?}");
}

#[test]
fn a_login_past_the_first_lines_of_a_script_is_read() {
    let controls = controls(serde_json::json!([]), false);
    let mut script: String = (0..60).map(|n| format!("echo {n} > {n}.txt\n")).collect();
    script.push_str("out=$(ssh web-1 uptime)");
    let (_, _, rules) = decide(&controls, &script);
    assert!(rules.iter().any(|rule| rule == LOGIN), "{rules:?}");
}

#[test]
fn a_plain_pipeline_stage_is_not_read_alone() {
    assert!(nested_commands("cat run.sh | ssh web-1").is_empty());
    assert_eq!(
        nested_commands("cat hosts | xargs -I{} ssh {} uptime"),
        ["xargs -I{} ssh {} uptime"]
    );
    assert_eq!(
        nested_commands("xargs -I{} ssh {} uptime"),
        ["ssh {} uptime"]
    );
    assert_eq!(nested_commands("diff <(sort a) '<(x)'"), ["sort a"]);
}

#[test]
fn a_long_run_of_spaces_is_read_quickly() {
    let text = format!("A=b;{}$A", " ".repeat(30_000));
    let started = std::time::Instant::now();
    let written = super::bound::with_bound_programs(&text).remove(0);
    assert!(written.ends_with(" b"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// A permission for the login covers the login, not the work written beside
/// it inside the same `trap`, `find` or substitution.
#[test]
fn an_allowed_login_inside_another_command_approves_nothing_else() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "enabled"
        }]),
        false,
    );
    assert_eq!(decide(&controls, "ssh web-1 uptime").0, "allow");
    for command in [
        "trap 'ssh web-1 uptime; touch /srv/unapproved' EXIT",
        "trap 'ssh web-1 uptime; rm -rf /srv/app' EXIT",
        "ssh web-1 uptime; trap 'ssh web-1 uptime; touch /srv/unapproved' EXIT",
        "find . -exec ssh web-1 uptime \\; -exec rm -rf {} \\;",
        "find . -exec ssh web-1 uptime \\; -delete",
        "diff <(ssh web-1 uptime; rm -rf /srv/app) a.txt",
        "diff <(ssh web-1 uptime; touch /srv/unapproved) a.txt",
        "state=$(ssh web-1 uptime; touch /srv/unapproved)",
        "echo `ssh web-1 uptime; touch /srv/unapproved`",
        "echo \"$(ssh web-1 uptime; touch /srv/unapproved)\"",
        "if ssh web-1 uptime; then touch /srv/unapproved; fi",
        "(ssh web-1 uptime; touch /srv/unapproved)",
        "{ ssh web-1 uptime; touch /srv/unapproved; }",
        "up() { ssh web-1 uptime; touch /srv/unapproved; }; up",
        "for h in a b; do ssh $h uptime; touch /srv/unapproved; done",
        "coproc { ssh web-1 uptime; touch /srv/unapproved; }",
        "ssh web-1 uptime | while read l; do touch /srv/unapproved; done",
        "S=\"ssh web-1\"; $S uptime; touch /srv/unapproved",
    ] {
        assert_ne!(decide(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn every_action_of_a_find_is_read() {
    assert_eq!(
        nested_commands("find . -exec grep x {} \\; -exec ssh web-1 uptime +"),
        ["grep x {}", "ssh web-1 uptime"]
    );
}

/// A comment and a quoted word are data: neither binds a variable nor starts
/// an action of a `find`.
#[test]
fn a_comment_or_a_quoted_word_runs_no_login() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        "S=echo\n# example; S='ssh web-1'\n$S uptime",
        "S=echo; echo \"a; S='ssh web-1'\"; $S uptime",
        "S=echo; echo 'a; S=\"ssh web-1\"'; $S uptime",
        "find . -printf ' -exec ssh web-1 uptime +'",
        "find . -name \"a -exec ssh web-1 uptime +\"",
    ] {
        let (_, _, rules) = decide(&controls, command);
        assert!(!rules.iter().any(|rule| rule == LOGIN), "{command}");
    }
    for command in [
        "# it's a note\nS=\"ssh web-1\" # don't\n$S uptime",
        "echo \"it's $(date)\"; S=\"ssh web-1\"; $S uptime 'x'",
        "echo it\\'s; S='ssh web-1'; $S uptime",
    ] {
        let (_, _, rules) = decide(&controls, command);
        assert!(
            rules.iter().any(|rule| rule == LOGIN),
            "{command}: {rules:?}"
        );
    }
}

/// The second reading that tells a command's own matches apart stops at the
/// request's deadline, and then nothing is covered.
#[test]
fn an_expired_deadline_covers_nothing() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "enabled"
        }]),
        false,
    );
    let command = crate::parse_command(&crate::CommandModelRequestV1 {
        command: "ssh web-1 uptime; trap 'ssh web-1 uptime' EXIT".to_owned(),
        dialect: crate::default_dialect(),
        transport: crate::default_transport(),
        extraction_provenance: crate::default_provenance(),
    })
    .unwrap();
    let context = crate::pretool::PathContext::default();
    let (batch, _) = controls
        .observe_command(&command, None, context, None)
        .unwrap();
    let own = |deadline| {
        controls.own_matches(
            &command,
            &batch.observations,
            &batch.permission_observations,
            deadline,
            context,
            None,
        )
    };
    assert!(own(None).is_some());
    assert!(own(Some(std::time::Instant::now())).is_none());
}

/// Quotes, comments and heredocs around a variable do not hide the login it
/// names, and a login spelled only in them is not one.
#[test]
fn a_named_program_is_followed_through_quotes_and_comments() {
    use super::bound::with_bound_programs;
    for text in [
        "S='ssh web-1'; cat <<'#END'\n#END\n$S uptime",
        "S='ssh web-1'; echo \"$(printf \"%s\" x; $S uptime)\"",
        "S='ssh web-1'; echo \"$(printf '%s' \"(\"; $S uptime)\"",
        "trap 'echo hi' EXIT; S='ssh web-1'; $S uptime",
        "bash -c \"echo hi\"; S='ssh web-1'; $S uptime",
        "bash -lc 'S=\"ssh web-1\"; $S uptime'",
        "S='ssh web-1'; # it's a note\n$S uptime",
        "S='ssh web-1'; bash -c 'ls # note'; $S uptime",
        "S='ssh web-1'; n=$($S uptime)",
        "S='ssh web-1'; n=\"$($S uptime)\"",
        "S='ssh web-1'; n=`$S uptime`",
        "S='ssh web-1'; n=$((1 + (2))); $S uptime",
        "S='ssh web-1'; false && S=echo; $S uptime",
        "S='ssh web-1'; if false; then S=echo; fi; $S uptime",
        "S='ssh web-1'; (S=echo; ls); $S uptime",
        "S=ls; S='ssh web-1'; $S uptime",
        "S='ssh web-1'; false && S=$(date); $S uptime",
        "S=ssh; \"$S\" web-1 uptime",
        "S=ssh; \"${S}\" web-1 uptime",
        "export S='ssh web-1'; $S uptime",
        "declare -r A=b S='ssh web-1'; $S uptime",
        "S='ssh web-1'; A=b $S uptime",
        "S='ssh web-1'; S=echo $S uptime",
        "S='ssh web-1'; n=$((1 << 2))\n$S uptime",
        "S='ssh web-1'; echo \"$(echo ok # \"\n$S uptime\n)\"",
        "S='ssh web-1'; cat <<END\nit's $(date; $S uptime)\nEND",
        "S='ssh web-1'; cat <<END; echo ok\nit's $(echo \"x)\nEND\n$S uptime",
        "S='ssh web-1'; cat <<A <<-'B'\nit's\nA\n\tit's\n\tB\n$S uptime",
        "S='ssh web-1'; cat <<< it; $S uptime",
        "cat <<'END' | bash\nS='ssh web-1'\n$S uptime\nEND",
        "n=$(cat <<'END'\nit's (\nEND\n); S='ssh web-1'; $S uptime",
    ] {
        let written = with_bound_programs(text).join("\n");
        assert!(written.contains("ssh web-1 uptime"), "{text}: {written}");
    }
    for text in [
        "S='ssh web-1'; ls # ; $S uptime",
        "S='ssh web-1'; \"$S\" uptime",
        "export A; echo S='ssh web-1'; $S uptime",
        "S='ssh web-1'; export $S",
        "S='ssh web-1'; echo 'a; $S uptime'",
        "S='ssh web-1'; echo \"a; $S uptime\"",
        "S='ssh web-1'; echo \"$(date); $S uptime\"",
        "# S='ssh web-1'\n$S uptime",
        "S='ssh web-1'; cat <<'END'\n$S uptime\n$($S uptime)\nEND",
        "S='ssh web-1'; cat <<END\n$S uptime\nEND",
        "cat <<END\nS='ssh web-1'\nEND\n$S uptime",
    ] {
        assert_eq!(with_bound_programs(text), Vec::<String>::new(), "{text}");
    }
    for text in [
        "echo ok # <(ssh web-1 uptime)",
        "echo ok # $(ssh web-1 uptime)",
    ] {
        assert!(nested_commands(text).is_empty(), "{text}");
    }
    // A line of a heredoc body binds nothing, so the earlier value stands.
    let written = with_bound_programs("S=ls; cat <<END\nS='ssh web-1'\nEND\n$S x");
    assert!(written.len() == 1 && written[0].ends_with("\nls x"));
    // What follows a handler does not hide it.
    assert!(
        nested_commands("trap 'ssh web-1 uptime' EXIT >\"$(echo case)\"")
            .contains(&"ssh web-1 uptime".to_owned())
    );
    assert_eq!(
        nested_commands("diff a#b # <(sort x)\n<(sort a)"),
        ["sort a"]
    );
}

/// No spelling makes the reader fail or take long, however it is nested.
#[test]
fn any_text_is_read_quickly_and_without_failing() {
    use super::bound::with_bound_programs;
    let parts = [
        "S='ssh web-1'",
        "$S x",
        "'",
        "\"",
        "`",
        "$(",
        "(",
        ")",
        "\\",
        "#",
        "<<E",
        "<<-'E'",
        "\nE",
        "\n",
        " ",
        ";",
        "é",
        "trap ",
        "bash -c ",
        "=",
        "${S}",
        "\"${S[@]}\"",
    ];
    let mut seed = 7_u32;
    let mut next = || {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        parts[(seed >> 16) as usize % parts.len()]
    };
    for _ in 0..20_000 {
        let text: String = (0..14).map(|_| next()).collect();
        with_bound_programs(&text);
        nested_commands(&text);
    }
    for part in [
        "$(", "`$(", "\"$(", "$( #\n", "<<E\n", "'", "trap '", "S=\"$(",
    ] {
        let text = format!("S='ssh web-1'; {}$S", part.repeat(20_000 / part.len()));
        let started = std::time::Instant::now();
        with_bound_programs(&text);
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_secs(5),
            "{part:?}: {took:?}"
        );
    }
}

/// A disabled login stays blocked when a later assignment that never runs
/// names another program, and when the variable is quoted.
#[test]
fn a_skipped_assignment_or_a_quoted_name_keeps_a_disabled_login_blocked() {
    let controls = controls(
        serde_json::json!([{
            "target_kind": "permission",
            "target_id": "command.remote.ssh.permission.execution",
            "state": "disabled"
        }]),
        false,
    );
    for command in [
        "R='ssh web-1'; false && R=echo; $R uptime",
        "R=ssh; \"$R\" web-1 uptime",
        "export R='ssh web-1'; $R uptime",
        "R='ssh web-1'; A=b $R uptime",
    ] {
        let (action, reason, rules) = decide(&controls, command);
        assert_eq!(action, "block", "{command}: {reason}");
        assert!(
            rules.iter().any(|rule| rule == LOGIN),
            "{command}: {rules:?}"
        );
    }
}
