//! A name the text itself gives a plain value is judged as that value.
use super::super::tests::controls;
use super::written_out;
use serde_json::json;

const HOME: Option<&str> = Some("/srv/home");

/// The answer where the shell's own home folder is the one the hook declares.
fn verdict(command: &str) -> (String, String) {
    let folder = tempfile::tempdir().unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(folder.path()).unwrap();
    verdict_in_shell(&home, Some(&home), command)
}

/// The answer when the hook declares `home` and the shell's own is `shell`.
fn verdict_in_shell(
    home: &std::path::Path,
    shell: Option<&std::path::Path>,
    command: &str,
) -> (String, String) {
    let controls = controls();
    let folder = tempfile::tempdir().unwrap();
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        environment_digest: "0".repeat(64),
        home: shell.and_then(std::path::Path::to_str).map(str::to_owned),
        ..Default::default()
    };
    let result = crate::pretool::generic::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        crate::pretool::PathContext {
            home_dir: home.to_str(),
            cwd: folder.path().to_str(),
            ..Default::default()
        },
        Some(&environment),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_name_set_once_is_written_out_wherever_it_is_read() {
    for (text, expected) in [
        ("D=/srv/a; ls $D/b", "D=/srv/a; ls /srv/a/b"),
        ("D=/srv/a\nls \"${D}/b\"", "D=/srv/a\nls \"/srv/a/b\""),
        ("D=~/a; ls $D", "D=~/a; ls /srv/home/a"),
        ("ls; D=a; ls $D", "ls; D=a; ls a"),
        ("ls\n\nD=a\n\nls $D", "ls\n\nD=a\n\nls a"),
        ("D=a &&\nls $D", "D=a &&\nls a"),
        ("cd x &&\nD=a && ls $D", "cd x &&\nD=a && ls a"),
        ("D=a && ls $D", "D=a && ls a"),
        ("cd x && D=a && ls $D", "cd x && D=a && ls a"),
        ("A=/a; B=$A/b; ls $B", "A=/a; B=/a/b; ls /a/b"),
        (
            "D=a; for f in x y; do ls $D/$f; done",
            "D=a; for f in x y; do ls a/$f; done",
        ),
        ("D=a; (cd $D; ls)", "D=a; (cd a; ls)"),
        ("D=a; n=$(ls $D)", "D=a; n=$(ls a)"),
        ("export D=a; ls $D", "export D=a; ls a"),
        (
            "D=a; printf '%s\\n' $D \"$x\"; export E=$(ls)",
            "D=a; printf '%s\\n' a \"$x\"; export E=$(ls)",
        ),
        ("D=a; ls -D x $D # it's", "D=a; ls -D x a # it's"),
        ("D=a && ls |& cat; ls $D", "D=a && ls |& cat; ls a"),
        ("D=a; ls & ls $D", "D=a; ls & ls a"),
        ("if-check; D=a; ls $D", "if-check; D=a; ls a"),
        ("D=a; ls x \\\n  $D", "D=a; ls x \\\n  a"),
        ("D=a,b; ls \"$D\"", "D=a,b; ls \"a,b\""),
        (
            "D=a; while IFS=, read -r l; do ls $D; done",
            "D=a; while IFS=, read -r l; do ls a; done",
        ),
        (
            "D=a; read -r -p 'Next? ' l; read -p \\? l; ls $D",
            "D=a; read -r -p 'Next? ' l; read -p \\? l; ls a",
        ),
        ("D=é; E=b; ls é $E", "D=é; E=b; ls é b"),
        (
            "D=a; cat <<'E' > $D/b\nx $D it's\nE\nls $D",
            "D=a; cat <<'E' > a/b\nx $D it's\nE\nls a",
        ),
    ] {
        assert_eq!(written_out(text, HOME).as_deref(), Some(expected), "{text}");
    }
}

#[test]
fn a_name_whose_value_is_in_doubt_keeps_its_spelling() {
    for text in [
        // Set again, or by a word that may set it.
        "D=a; D=b; ls $D",
        "D=a; D+=b; ls $D",
        "D=a; read D; ls $D",
        "D=a; unset D; ls $D",
        "D=a; for D in x y; do ls $D; done",
        "D=a; printf -v D b; ls $D",
        "D=a; : ${D:=b}; ls $D",
        "D=a; . ./env.sh; ls $D",
        "D=a; eval \"$X\"; ls $D",
        "E=eval; $E \"$X\"; ls $E",
        // Set by a builtin whose operand spells the name only when it runs.
        "D=a; N=$(printf '\\104'); printf -v \"$N\" '%s' b; ls $D",
        "D=a; printf -v$N b; ls $D",
        "D=a; 'printf' 2>/dev/null -v $N b; ls $D",
        "D=a; printf>x -v $N b; ls $D",
        "D=a; printf &>x -v $N b; ls $D",
        "D=a; pri\\ntf -v $N b; ls $D",
        "D=a; P=printf; $P -v $N b; ls $D",
        "D=a; read -r -p 'a; b' \"$N\" <<< b; ls $D",
        "D=a; read ? <<< b; ls $D",
        "D=a; read '?'* <<< b; ls $D",
        "D=a; read -r [D] <<< b; ls $D",
        "D=a; read * <<< b; ls $D",
        "D=a; declare x=$(ls) \"$N=b\"; ls $D",
        "D=a; { ls; unset \"$N\"; }; ls $D",
        "D=a; cat <<'E'\ndon't\nE\nread $N; ls $D",
        "D=a; if ls; then export \"$N=b\"; fi; ls $D",
        "D=a; P=$(cat x); $P -v \"$N\" b; ls $D",
        "D=a; : ${!N:=b}; ls $D",
        "D=a; : ${(P)N::=b}; ls $D",
        // Perhaps never set, or set in another shell.
        "false && D=a; ls $D",
        "ls || D=a; ls $D",
        "if ls; then D=a; fi; ls $D",
        "(D=a); ls $D",
        "ls | D=a; ls $D",
        "D=a ls $D",
        "ls $D; D=a",
        "f() { D=a; }; ls $D",
        // Not a plain value, or not a plain read of it.
        "D=\"a b\"; ls $D",
        "D='*'; ls $D",
        "D=\"~/a\"; ls $D",
        "D=$(cat x); ls $D",
        "D=$OTHER/a; ls $D",
        "D=a; ls $D:h",
        "D=a; ls $D[1]",
        "D=a; ls '$D' \\$D",
        "D=a; ls $$D",
        "D=a; echo $((D + 1)) $D",
        // Names that steer a program.
        "PATH=/srv/bin; ls $PATH",
        "HOME=/srv/x; ls $HOME",
        "IFS=a; ls $IFS",
        "D=/srv/a; IFS=/; ls $D",
        "D=~/a; HOME=/srv/x; ls $D",
        "HOME=/srv/x; D=~/a; ls $D",
        // The list behind it ran in a shell of its own.
        "D=ls && true & wait; $D x",
        "D=a && ls |& cat & wait; ls $D",
        // Set again by a name spelled in pieces.
        "DIR=a; read DI\"R\" <<< b; ls $DIR",
        "DIR=a; unset DI\\R; ls $DIR",
        "DIR=a; read D{IR,X} <<< b; ls $DIR",
        "DIR=a; \"un\"set 'DI'R; ls $DIR",
        "D=a; ev\"al\" \"$X\"; ls $D",
        "D=a; pri\\\nntf -v \"$N\" b; ls $D",
        "D=a; printf \\\n-v \"$N\" b; ls $D",
        // The setting before it fails, so this one never runs.
        "readonly A=x; A=y && D=a; ls $D",
        // A value the shell would not read as part of the text.
        "D=a,b; ls {$D,c}",
        "D=1..3; ls x{$D}",
        "D=bob; ls ~$D",
        "D=2; ls $D>x",
        "D=X; $D=1 ls",
        "D=if; $D ls",
        // A joined line, or a delimiter, spelled across a line break.
        "D=a &\\\n& ls $D",
        "false &&\\\n\nD=a; ls $D",
        "cat <<E\nx\\\nE\nD=a\nE\nls $D",
        "cat <<E\r\nx\nE\nD=a\nE\r\nls $D",
        // A line break after an operator leaves the setting behind it.
        "false ||\nD=a; ls $D",
        "false &&\nD=a; ls $D",
        "false && # why\n\nD=a; ls $D",
        "true |\nD=a; ls $D",
        "cat <<'E' &&\nx\nE\nD=a; ls $D",
        // Quoting this reader does not follow.
        "D=a; ls `ls $D`",
        "D=a; ls $'$D' $D",
        "D=a; ls \"$D",
        "D=a; cat <<E\n$D",
        "D=a; cat <<E\n${(P)N::=b}\nE\nls $D",
        "D=a; cat <<E\n$N[$M]\nE\nls $D",
    ] {
        assert_eq!(written_out(text, HOME), None, "{text}");
    }
    assert_eq!(written_out("D=~/a; ls $D", None), None);
}

/// Thirty-two short settings that each double the one before.
#[test]
fn a_value_that_keeps_doubling_is_not_followed() {
    let mut text = format!("V00={}", "a".repeat(64));
    for next in 1..32 {
        let before = next - 1;
        text.push_str(&format!("; V{next:02}=$V{before:02}$V{before:02}"));
    }
    text.push_str("; ls $V31");
    let written = written_out(&text, HOME).unwrap_or_default();
    assert!(written.len() < 64 * 1024, "{}", written.len());
    assert!(!written.contains("ls a"));
}

const FAILED: &str = "native_command_extension_evaluation_failed";
/// A step only the reader past constructs gets behind.
const BEFORE: &str = "python3 - <<'E'\nprint(1)\nE\n";

const NOTE: &str = "cat > notes.txt <<'E'\nready\nE\n";

#[test]
fn a_program_behind_a_plain_name_is_reviewed() {
    for command in [
        format!("{BEFORE}V=~/tools/app/.venv/bin/python; $V -m ruff check a b"),
        format!("{BEFORE}P=~/tools/app/.venv/bin; $P/pytest -q tests/a.py"),
        format!(
            "{NOTE}export REGION=x; R=~/tools/.rig/bin/rig; \
             for f in a.sh b.sh; do $R copy web-1 $f /srv/$f > /dev/null; done"
        ),
        "export REGION=x; R=~/tools/.rig/bin/rig; P=$($R api GET /items | jq -r .id)".to_owned(),
        "M=~/.notes/app/docs\ncat > $M/a.md <<'E'\nready\nE".to_owned(),
    ] {
        let (action, reason) = verdict(&command);
        assert!(held(&action), "{command}: {action} {reason}");
    }
}

/// A home spelling is never written out on Windows, so there the step the
/// reader cannot follow may be stopped instead of reviewed.
fn held(action: &str) -> bool {
    action == "review" || (cfg!(windows) && action == "block")
}

/// A script beside a redirect is reviewed as a launch only for a home folder
/// that exists, as the one here does.
#[test]
fn a_script_behind_a_plain_name_in_a_read_loop_is_reviewed() {
    let command = "S=tools/report.py; while IFS= read -r l; do printf '%s\\n' \"$l\" | \
                   python3 $S > /dev/null 2>&1 || echo \"$l\"; done < notes.txt";
    let (action, reason) = verdict(command);
    assert_eq!(action, "review", "{command}: {reason}");
}

/// Guard's own settings and credentials are not reached by naming a folder.
#[test]
fn a_protected_path_behind_a_plain_name_keeps_its_stop() {
    for command in [
        "M=~/.hol-guard\ncat > $M/config.toml <<'E'\nready\nE",
        "H=~; M=$H/.hol-guard\ncat > \"$M/config.toml\" <<'E'\nready\nE",
        "M=~/.ssh\ncat > $M/config <<'E'\nready\nE",
    ] {
        let (action, reason) = verdict(command);
        assert_eq!(action, "block", "{command}: {reason}");
    }
}

/// A path the text spells once already does not hide the one a name spells.
#[test]
fn a_protected_path_spelled_elsewhere_does_not_hide_a_second_one() {
    let text = "M=/srv/.hol-guard; ls $M/config # /srv/.hol-guard/config";
    let written = written_out(text, HOME).unwrap();
    let hidden = |text: &str, written: &str| {
        crate::native_command_controls::writes_out_a_protected_path(text, written)
    };
    assert!(hidden(text, &written), "{written}");
    assert!(!hidden(&written, &written));
}

/// `~` is written out only where the shell is known to read it the same way.
#[test]
fn a_home_folder_the_hook_cannot_confirm_is_not_written_out() {
    let command = format!("{BEFORE}V=~/tools/app/.venv/bin/python; $V -m ruff check a b");
    let folders = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let [home, other] = folders
        .each_ref()
        .map(|folder| crate::runtime_read_paths::canonicalize_text(folder.path()).unwrap());
    for (shell, expected) in [
        (
            Some(home.as_path()),
            if cfg!(windows) { "block" } else { "review" },
        ),
        (Some(other.as_path()), "block"),
        (None, "block"),
    ] {
        let (action, reason) = verdict_in_shell(&home, shell, &command);
        assert_eq!(action, expected, "{shell:?}: {reason}");
    }
}

/// Every judge reads the written text, so what it blocks stays blocked.
#[test]
fn a_destructive_step_behind_a_plain_name_stays_blocked() {
    for step in [
        "R=rm; $R -rf ~/Documents",
        "R=/bin/rm; D=~/Documents; $R -rf $D",
        "false && PY=./tools/a.py; $PY x",
        "PY=./tools/a.py; . ./env.sh; $PY x",
        "A=echo; N=$(printf '\\101'); printf -v \"$N\" '%s' rm; $A -rf ~/Documents",
        "A=echo; N=$(printf '\\101'); read -r \"$N\" <<< rm; $A -rf ~/Documents",
        "A=echo; N=$(printf '\\101'); : <<E\n${(P)N::=rm}\nE\n$A -rf ~/Documents",
        "A=echo; N=$(printf '\\101'); cat <<E\n${!N:=rm}\nE\n$A -rf ~/Documents",
        "P=/srv/bin; PATH=$P:$PATH; python3 a.py",
        "R=~/tools/.rig/bin/rig; $R run web-1 'uptime'; D=~/Documents; rm -rf $D",
        "V=~/tools/bin/python; V=./other; $V -m pytest",
    ] {
        let command = format!("{BEFORE}{step}");
        assert_eq!(verdict(&command).0, "block", "{command}");
    }
    let named = format!("{BEFORE}R=rm; $R -rf ~/Documents");
    assert_ne!(verdict(&named).1, FAILED, "{named}");
}

/// The shell expands braces before it fills a name in, so a brace that touches
/// the name can read another one.
#[test]
fn a_name_that_touches_a_brace_keeps_its_spelling() {
    for step in [
        "$D{cho,x} a.md",
        "{$D,x}cho a.md",
        "{x,$D}cho a.md",
        "echo {1..$D}",
        "echo {$D..9}",
    ] {
        let text = format!("D=e; Dcho=ls; Dx=; {step}");
        assert_eq!(written_out(&text, HOME), None, "{text}");
    }
    for step in ["echo $D/{a,b}.md", "echo {a,b}/$D.md", "echo \"$D\"{a,b}"] {
        let text = format!("D=e; {step}");
        assert!(written_out(&text, HOME).is_some(), "{text}");
    }
}
