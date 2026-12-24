//! A name the text itself gives a plain value is judged as that value.
use super::super::tests::{verdict, verdict_for_home};
use super::written_out;

const HOME: Option<&str> = Some("/srv/home");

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
    ] {
        assert_eq!(written_out(text, HOME), None, "{text}");
    }
    assert_eq!(written_out("D=~/a; ls $D", None), None);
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
        assert_eq!(action, "review", "{command}: {reason}");
    }
}

/// A script beside a redirect is reviewed as a launch only for a home folder
/// that exists, so this one names a real folder.
#[test]
fn a_script_behind_a_plain_name_in_a_read_loop_is_reviewed() {
    let home = std::env::temp_dir();
    let command = "S=tools/report.py; while IFS= read -r l; do printf '%s\\n' \"$l\" | \
                   python3 $S > /dev/null 2>&1 || echo \"$l\"; done < notes.txt";
    let (action, reason) = verdict_for_home(home.to_str().unwrap(), command);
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
