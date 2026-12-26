//! A heredoc keeps its review when a setting, a loop or another command stands
//! around it, and so does a program that is only handed an interpreter's name
//! inside a quoted operand.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";
const DESTRUCTIVE: &str = "native_destructive_command";

fn reviewed(commands: &[&str]) {
    let controls = controls(serde_json::json!([]), false);
    for command in commands {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "review", "{command}: {code}");
    }
}

fn blocked(commands: &[(&str, &str)]) {
    let controls = controls(serde_json::json!([]), false);
    for (command, reason) in commands {
        let (action, code) = decision(&controls, command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", *reason),
            "{command}"
        );
    }
}

#[test]
fn a_python_heredoc_with_operands_reviews_inside_a_list_or_loop() {
    reviewed(&[
        "T=/tmp/work; python3 - \"$T\" <<'EOF'\nprint(1)\nEOF",
        "for f in a b; do python3 - \"$f\" <<'EOF'\nprint(1)\nEOF\ndone",
        "git status --short; .venv/bin/python - <<'EOF'\nprint(1)\nEOF",
        "A=1; timeout 90 python3 -I - x 'b c' <<'EOF'\nprint(1)\nEOF",
    ]);
}

#[test]
fn another_interpreter_reading_a_heredoc_reviews_inside_a_list() {
    reviewed(&[
        "cd docs && node - <<'EOF'\nconsole.log(1)\nEOF",
        "cd docs; node <<'EOF'\nconsole.log(1)\nEOF",
        "node - <<'EOF' && ls\nconsole.log(1)\nEOF",
        "ls docs && node --input-type=module - a b <<'EOF'\nconsole.log(1)\nEOF",
        "for f in a b; do node - \"$f\" <<'EOF'\nconsole.log(1)\nEOF\ndone",
        "cd docs && ruby - <<'EOF'\nputs 1\nEOF",
        "cd docs && perl - <<'EOF'\nprint 1\nEOF",
        "cd docs && deno run - <<'EOF'\nconsole.log(1)\nEOF",
        "cd docs && bun - <<'EOF'\nconsole.log(1)\nEOF",
        "ruby - <<'EOF'\nputs 1\nEOF",
    ]);
}

#[test]
fn a_heredoc_handed_to_a_known_program_reviews_inside_a_list() {
    reviewed(&[
        "export A=1; ssh web-1 'bash -s' <<'EOF'\nuptime\nEOF",
        "for h in web-1 web-2; do ssh \"$h\" 'bash -s' <<'EOF'\nuptime\nEOF\ndone",
        "docker exec -i web python3 - <<'EOF'\nprint(1)\nEOF\ndate",
        "git apply <<'EOF'\nx\nEOF\ngit diff --stat",
        "psql app <<'EOF'\nselect 1;\nEOF\ndate",
        "sqlite3 app.db <<'EOF'\nselect 1;\nEOF\ndate",
        "gh pr comment 12 --body-file - <<'EOF'\nFixed.\nEOF\ngh pr view 12",
        "for d in a b; do psql \"$d\" <<'EOF'\nselect 1;\nEOF\ndone",
        "for r in a b; do git -C \"$r\" apply --stat <<'EOF'\nx\nEOF\ndone",
        "for h in a b; do ssh \"$h\" 'echo $(date); bash -s' <<'EOF'\nuptime\nEOF\ndone",
    ]);
}

#[test]
fn an_interpreter_named_only_in_a_quoted_operand_reviews() {
    reviewed(&[
        "cat > /tmp/w/a.txt <<'EOF'\nx\nEOF\ntimeout 90 ./rig 'sudo docker exec -i web python3 app.py' > /tmp/w/o.txt; tail -3 /tmp/w/o.txt",
        "for f in a b; do python3 - \"$f\" <<'EOF'\nprint(1)\nEOF\ndone; ./rig 'bash app.sh'",
    ]);
}

#[test]
fn a_heredoc_that_runs_here_keeps_its_block() {
    blocked(&[
        ("A=1; sh <<'EOF'\nrm -rf data/old\nEOF", FAILED),
        ("A=1; bash <<'EOF'\nls\nEOF", FAILED),
        ("A=1; sudo bash <<'EOF'\nls\nEOF", FAILED),
        ("A=1; zsh <<'EOF'\nls\nEOF", FAILED),
        // A module or a file outside the text runs as well.
        ("A=1; node -r ./x.js - <<'EOF'\n1\nEOF", FAILED),
        ("A=1; node app.js <<'EOF'\n1\nEOF", FAILED),
        ("A=1; perl -Mlib=x - <<'EOF'\n1\nEOF", FAILED),
        ("A=1; ./node - <<'EOF'\n1\nEOF", FAILED),
        ("A=1; node\u{b}- <<'EOF'\n1\nEOF", FAILED),
        ("PATH=.:$PATH; node - <<'EOF'\n1\nEOF", FAILED),
        (
            "export NODE_OPTIONS=--require=./x.js; node - <<'EOF'\n1\nEOF",
            FAILED,
        ),
        ("export RUBYOPT=-r./x; ruby - <<'EOF'\n1\nEOF", FAILED),
        ("export PERL5OPT=-Mx; perl - <<'EOF'\n1\nEOF", FAILED),
        // The body is not literal: the shell fills it in first.
        ("A=1; node - <<EOF\n$X\nEOF", FAILED),
        ("A=1; node - <<'EOF' | bash\n1\nEOF", FAILED),
        ("A=1; $S web-1 'bash -s' <<'EOF'\nls\nEOF", FAILED),
        ("ssh() { bash; }; ssh web-1 <<'EOF'\nls\nEOF", FAILED),
        (
            "for h in a b; do ssh \"$h\" \"bash -s $(echo prod)\" <<'EOF'\nls\nEOF\ndone",
            FAILED,
        ),
        (
            "for h in a b; do ssh \"$h\" \"it's `date` it's\" <<'EOF'\nls\nEOF\ndone",
            FAILED,
        ),
        ("PATH=.:$PATH; python3 - x <<'EOF'\nprint(1)\nEOF", FAILED),
        (
            "export PYTHONPATH=lib; python3 - x <<'EOF'\nprint(1)\nEOF",
            FAILED,
        ),
        ("A=1; python3 - x <<'EOF' | bash\nprint(1)\nEOF", FAILED),
        ("A=1; ssh web-1 'bash -s' <<'EOF' | bash\nls\nEOF", FAILED),
        ("tee run.sh <<'EOF'\nls\nEOF\nA=1; bash run.sh", FAILED),
    ]);
}

#[test]
fn a_destructive_body_keeps_its_own_stop() {
    blocked(&[
        (
            "A=1; ssh web-1 'bash -s' <<'EOF'\nrm -rf /\nEOF",
            DESTRUCTIVE,
        ),
        (
            "A=1; python3 - x <<'EOF'\nimport os\nos.system(\"rm -rf /\")\nEOF",
            DESTRUCTIVE,
        ),
        ("A=1; psql app <<'EOF'\n\\! rm -rf /\nEOF", DESTRUCTIVE),
        (
            "A=1; node - <<'EOF'\nrequire('child_process').execSync('rm -rf /')\nEOF",
            DESTRUCTIVE,
        ),
        (
            "cd docs; ruby - <<'EOF'\nsystem('rm -rf /')\nEOF",
            DESTRUCTIVE,
        ),
        ("A=1; ./rig 'sudo rm -rf /'", DESTRUCTIVE),
    ]);
}

#[test]
fn an_interpreter_that_runs_here_keeps_its_block() {
    blocked(&[
        ("A=1; ./rig 'bash x y' | sh", FAILED),
        ("A=1; eval 'bash app.sh'", FAILED),
        ("A=1; find . -exec 'sh -c' x \\;", FAILED),
        ("rig() { bash; }; rig 'bash x y'", FAILED),
    ]);
}

/// Review: words behind the delimiter still belong to the launch.
#[test]
fn a_file_or_input_behind_the_delimiter_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "A=1; node <<'EOF' tools/x.js\n1\nEOF",
        "A=1; node <<'EOF' 2>&1 tools/x.js\n1\nEOF",
        "A=1; node - <<'EOF' < tools/x.js\n1\nEOF",
        "A=1; perl - <<'EOF' ';' < tools/x.pl\n1\nEOF",
        "A=1; python3 <<'EOF' tools/x.py\nprint(1)\nEOF",
        "A=1; python3 - <<'EOF' < tools/x.py\nprint(1)\nEOF",
    ] {
        let (action, reason) = decision(&controls, command);
        assert_eq!((&*action, &*reason), ("block", FAILED), "{command}");
    }
    for command in [
        "A=1; node <<'EOF' 2>&1 | head -3\n1\nEOF",
        "A=1; node - <<'EOF' a b && ls\n1\nEOF",
        "A=1; node  -\t<<'EOF'\n1\nEOF",
        "A=1; python3 - <<'EOF' \"a b\"\nprint(1)\nEOF",
    ] {
        assert_eq!(decision(&controls, command).0, "review", "{command}");
    }
}

#[test]
fn a_quoted_log_name_behind_the_delimiter_is_one_word() {
    reviewed(&["A=1; python3 <<'EOF' > 'out.txt'\nprint(1)\nEOF"]);
    blocked(&[(
        "A=1; python3 <<'EOF' 'other file.py'\nprint(1)\nEOF",
        FAILED,
    )]);
}

/// `NODE_OPTIONS`, `PERL5OPT` and `RUBYOPT` can load a file before the body
/// runs, so an extension the user turned off may own what that file starts
/// unless the settings are proven absent.
#[test]
fn a_heredoc_program_may_load_code_no_body_shows() {
    let unproven = crate::pretool::PathContext::default();
    let inert = crate::pretool::PathContext {
        npm_config_inert: true,
        perl_environment_inert: true,
        gem_config_absent: true,
        ..Default::default()
    };
    for (program, hidden) in [
        ("node", true),
        ("perl", true),
        ("ruby", true),
        ("cat", false),
    ] {
        let text = format!("ls docs && {program} - <<'EOF'\n1\nEOF");
        assert_eq!(
            super::loads_unseen_code_first(&text, unproven),
            hidden,
            "{text}"
        );
        assert!(!super::loads_unseen_code_first(&text, inert), "{text}");
    }
    // Nothing here proves that no `bunfig.toml` names a preload.
    assert!(super::loads_unseen_code_first(
        "bun run - <<'EOF'\n1\nEOF",
        inert
    ));
}
