//! `bash -n deploy.sh` parses a script and runs none of it, so it does not
//! take the review away from the steps it stands beside.
use super::expansion_tests::decision_at;
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_syntax_check_beside_other_steps_keeps_the_review() {
    let controls = controls(serde_json::json!([]), false);
    for check in [
        "bash -n /tmp/hg-absent/a.sh",
        "bash -n a.sh b.sh",
        "sh -n ./configure && echo ok",
        "zsh -nv setup.zsh 2>&1 | head -5",
        "if bash -n a.sh; then echo ok; fi",
        "for f in a.sh b.sh; do bash -n \"$f\" && echo \"$f\"; done",
        "for f in scripts/*.sh; do bash -n \"$f\"; done",
        "for f in a.sh b.sh; do [ -f \"$f\" ] && bash -n \"$f\" && echo \"${f%.sh}\"; done",
        "for f in a.sh b.sh; do if [ -f \"$f\" ]; then bash -n \"$f\"; fi; done",
        "for f in a.sh; do echo \"bash ()\"; bash -n \"$f\"; done",
        "for f in a.sh; do echo 'echo() { x; }'; bash -n \"$f\"; done",
        "for f in a.sh; do echo \"checking; please wait\"; bash -n \"$f\"; done",
        "my_echo() { ls; }; for f in a.sh; do bash -n \"$f\"; done",
        "bash -n \"./pre -flight.sh\"",
        "find . -name '*.sh' && bash -n a.sh",
        "echo \"$PATH\"; bash -n a.sh",
    ] {
        for command in [
            format!("{check}\npython3 - <<'PY'\nprint(1)\nPY"),
            format!("cat > notes.txt <<'E'\nhello\nE\n{check}"),
        ] {
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("review", "native_command_review_required"),
                "{command}"
            );
        }
    }
}

/// None of these is only a check: the option is missing, turned off again,
/// hidden in a name, or the shell takes its program from somewhere else.
#[test]
fn a_shell_that_may_run_its_script_keeps_the_block() {
    let controls = controls(github("enabled", None), false);
    for launch in [
        "bash $f",
        "bash \"$f\"",
        "bash +n \"$f\"",
        "bash -n +n \"$f\"",
        "bash -n $f",
        "bash -n \"$f\" a.sh",
        "bash -n \"${f:-+n}\" a.sh",
        "bash -n \"$@\"",
        "bash -no noexec \"$f\"",
        "bash -n -c \"$f\"",
        "bash -n -s \"$f\"",
        "bash -n --rcfile \"$f\"",
        "fish -n \"$f\"",
        "./bash -n \"$f\"",
        "bash -n a.sh; bash \"$f\"",
        "bash -n \"$f\"; sudo bash \"$f\"",
        "bash -n \"$f\"; env bash \"$f\"",
        "bash -n \"$f\" && \\bash \"$f\"",
    ] {
        let command = format!("for f in scripts/*.sh; do {launch}; done");
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

/// Quoted, a name is one word, but `+n` in it turns the check off and the
/// shell then runs its input.
#[test]
fn a_name_the_text_does_not_show_to_hold_a_script_keeps_the_block() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "bash -n \"$f\"",
        "f=+n; bash -n \"$f\"",
        "for f in +n; do bash -n \"$f\"; done",
        "for f in *; do bash -n \"$f\"; done",
        "for f in $LIST; do bash -n \"$f\"; done",
        "for f; do bash -n \"$f\"; done",
        "for f in a.sh; do f=+n; bash -n \"$f\"; done",
        "for f in a.sh; do read f; bash -n \"$f\"; done",
        "for f in a.sh; do echo \"${f:=+n}\"; bash -n \"$f\"; done",
        "for f in a.sh; do eval \"$x\"; bash -n \"$f\"; done",
        "for f in a.sh; do echo \"$f\"; done; bash -n \"$f\"",
        "bash -n \"$f\"; for f in a.sh; do echo \"$f\"; done",
        "for g in a.sh; do bash -n \"$f\"; done",
        "for f in scripts/*.sh; do bash -n \"$f\"; bash \"$f\"; done",
        "for f in a.sh; do n=$'\\x66'; printf -v \"$n\" %s +n; bash -n \"$f\"; done",
        "for f in a.sh; do printf -v \"$n\" %s +n && bash -n \"$f\"; done",
        "for f in a.sh; do { read \"$n\"; }; bash -n \"$f\"; done",
        "for f in a.sh; do g=+n; bash -n \"$f\"; done",
        "trap 'printf -v \"$n\" +n' DEBUG; for f in a.sh; do bash -n \"$f\"; done",
        "echo() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        "declare -n \"$n=x\"; for f in x; do bash -n \"$f\"; done",
        "for f in a.sh; do echo \"a; b\"; printf -v \"$n\" +n; bash -n \"$f\"; done",
        "for f in \"a;do echo \"; do printf -v \"$n\" +n; bash -n \"$f\"; done",
        // A backslash at the end of a line joins the two halves of a name.
        "ec\\\nho() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        "echo \\\n() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        "ev\\\nal \"$x\"; for f in a.sh; do echo; bash -n \"$f\"; done",
        "echo $'a'; ev\\\nal \"$x\"; for f in a.sh; do echo; bash -n \"$f\"; done",
        "# note\\\neval \"$x\"; for f in a.sh; do echo; bash -n \"$f\"; done",
        "\"echo\"() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        "echo say() { printf -v \"$n\" +n; }; for f in a.sh; do echo; bash -n \"$f\"; done",
        // The shell sets or reads these names itself.
        "for _ in a.sh; do echo +n; bash -n \"$_\" < steps.txt; done",
        "for BASH_REMATCH in a.sh; do [[ +n =~ .* ]]; bash -n \"$BASH_REMATCH\" < steps.txt; done",
        "for match in a.sh; do [[ +n =~ .* ]]; bash -n \"$match\" < steps.txt; done",
        "for PATH in scripts; do bash -n \"$PATH\"; done",
    ] {
        let command = format!("cat > notes.txt <<'E'\nhello\nE\n{command}");
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

/// `bash -n` checks nothing once the text makes `bash` start something else,
/// whether the script is spelled out or held by a loop.
#[test]
fn a_shell_name_the_text_redefines_keeps_the_block() {
    let controls = controls(github("enabled", None), false);
    for redefined in [
        "hash -p ./mock-shell bash; ",
        "hash>log -p ./mock-shell bash; ",
        "bash() { ./x; }; ",
        "bash () { ./x; }\n",
        "function bash { ./x; }; ",
        "shopt -s expand_aliases\nalias bash='./x #'\n",
        "shopt -s expand_aliases\nBASH_ALIASES[bash]=./x\n",
        "BASH_CMDS[bash]=./x; ",
        "export PATH=./tools:$PATH; ",
        "PATH+=:./tools; ",
        "read -r PATH < dirs.txt; ",
        "enable -f ./x.so bash; ",
        ". ./env.sh; ",
        "builtin . ./env.sh; ",
        "ls() { \"$@\"; }; ls . ./env.sh; ",
    ] {
        for check in ["bash -n a.sh", "for f in a.sh; do bash -n \"$f\"; done"] {
            let command = format!("cat > notes.txt <<'E'\nhello\nE\n{redefined}{check}");
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("block", FAILED),
                "{command}"
            );
        }
    }
}

#[test]
fn a_node_check_and_a_shell_check_in_one_loop_can_be_approved() {
    let controls = controls(serde_json::json!([]), false);
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join("project");
    std::fs::create_dir(&project).unwrap();
    for name in ["app.js", "setup.sh", "a.sh", "b.sh"] {
        std::fs::write(project.join(name), "").unwrap();
    }
    for command in [
        "for n in 1 2; do node --check app.js; bash -n setup.sh; done",
        "for f in a.sh b.sh; do node --check app.js && bash -n \"$f\"; done",
    ] {
        // Whether the loop runs in the sandbox or asks depends on whether the
        // sandbox can start this machine's Node; neither refuses it. A loader
        // path the agent exports can make Node load code before the check, so
        // the loop never runs directly then.
        for exported in [&[][..], &["LD_LIBRARY_PATH"][..]] {
            let (action, code) = decision_at(&controls, home.path(), &project, command, exported);
            assert_ne!(action, "block", "{command}: {code}");
            assert_ne!(code, FAILED, "{command}");
            assert!(
                exported.is_empty() || action != "allow",
                "{command}: {code}"
            );
        }
    }
}

/// The words of a loop bind nothing where the shell does not read a loop, so
/// the name still holds what it held before them.
#[test]
fn words_that_only_look_like_a_loop_keep_the_block() {
    let controls = controls(github("enabled", None), false);
    for loop_text in [
        "echo ok # for f in a.sh\n",
        "echo ok # for f in a.sh; do\n",
        "echo ok # x; for f in a.sh; do\n",
        "# it's\necho 'x\nfor f in a.sh; do echo '\n",
        "echo 'x\nfor f in a.sh; do echo '\n",
        "echo \"x\nfor f in a.sh; do echo \"\n",
        "echo \"$(echo \"x\nfor f in a.sh; do echo \")\"\n",
        "echo $'\\'\nfor f in a.sh; do echo '\n",
        "echo for f in a.sh; do ",
        "echo for f in a.sh; ",
        "for f in a.sh; ",
        "echo do for f in a.sh\"; do echo hi\"; ",
        "while echo do for f in a.sh; do ",
        "while echo { for f in a.sh; do ",
        "while echo \\; for f in a.sh; do ",
        "while echo \\\nfor f in a.sh; do ",
        "while echo >& for f in a.sh; do ",
        "while echo >| for f in a.sh; do ",
        "until \"do\" for f in a.sh; do ",
    ] {
        for launch in ["bash -n \"$f\" < steps.txt", "bash -n \"$f\""] {
            let end = if loop_text.starts_with("while") || loop_text.starts_with("until") {
                "; done"
            } else {
                ""
            };
            // Nothing here spells `f` before the words of the loop: a line
            // such as `printf -v "$n" +n` can set it unseen.
            let command = format!("cat > notes.txt <<'E'\nhello\nE\n{loop_text}{launch}{end}");
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("block", FAILED),
                "{command}"
            );
        }
    }
}

/// A comment, a quoted word or a list before a loop hides nothing.
#[test]
fn a_loop_after_other_text_still_keeps_the_review() {
    let controls = controls(serde_json::json!([]), false);
    for before in [
        "# check each one\n",
        "echo \"it's fine; # here\"\n",
        "echo a\\'b && ",
        "if true; then ",
        "for n in 1 2; do ",
        "(",
        "{ ",
        "echo a & ",
        "echo a 2>&1; ",
    ] {
        let after = match before {
            "if true; then " => "; fi",
            "for n in 1 2; do " => "; done",
            "(" => ")",
            "{ " => "; }",
            _ => "",
        };
        let command = format!(
            "cat > notes.txt <<'E'\nhello\nE\n{before}for f in a.sh b.sh; do bash -n \"$f\"; done{after}"
        );
        assert_eq!(decision(&controls, &command).0, "review", "{command}");
    }
}

#[test]
fn a_disabled_program_beside_a_syntax_check_still_blocks() {
    let controls = controls(github("disabled", None), false);
    let command = "for f in a.sh b.sh; do bash -n \"$f\"; done; gh repo view example-org/app";
    assert_eq!(decision(&controls, command).0, "block");
}
