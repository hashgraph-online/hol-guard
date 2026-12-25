#![cfg(unix)]
use super::in_full;

const HOME: &str = "/srv/people/ada";
const SCRIPT: &str = ".agents/skills/notes/scripts/check.py";

/// `H` stands for the spelling under test.
fn spelled(command: &str, home: &str) -> String {
    command.replace("H/", home)
}

#[test]
fn a_script_below_home_is_written_out_wherever_it_runs() {
    for command in [
        format!("python3 H/{SCRIPT}"),
        format!("python3 -I H/{SCRIPT} notes.md --strict"),
        format!("python3 H/{SCRIPT} < notes.md"),
        format!("python3 H/{SCRIPT} --help 2>&1 | head -20"),
        format!("cat notes.md | python3 H/{SCRIPT} && echo clean"),
        format!("cd docs && python3.12 H/{SCRIPT} notes.md > out.txt"),
        format!("timeout 30 python3 H/{SCRIPT}; echo done"),
        format!("MODE=fast python3 H/{SCRIPT}"),
        format!("n=$(python3 H/{SCRIPT} notes.md); echo \"$n\""),
        format!("if python3 H/{SCRIPT}; then echo ok; fi"),
        "node H/tools/build.mjs".into(),
        "bash H/tools/build.sh one two".into(),
        "H/tools/build < notes.md".into(),
        format!("python3 H/{SCRIPT} H/notes.md < H/other.md"),
    ] {
        let full = spelled(&command, &format!("{HOME}/"));
        for home in ["~/", "$HOME/", "${HOME}/"] {
            let written = spelled(&command, home);
            assert_eq!(in_full(&written, HOME).as_ref(), Some(&full), "{written}");
        }
        assert_eq!(in_full(&full, HOME), None, "settled: {full}");
    }
    assert_eq!(
        in_full(&format!("python3 \"$HOME/{SCRIPT}\""), HOME),
        Some(format!("python3 {HOME}/{SCRIPT}"))
    );
}

#[test]
fn text_that_may_read_home_differently_is_left_alone() {
    for command in [
        // The shell keeps these as they stand.
        "python3 '~/tools/check.py'",
        "python3 \"~/tools/check.py\"",
        "python3 '$HOME/tools/check.py'",
        "python3 \\~/tools/check.py",
        // Another account, and the folder stack.
        "python3 ~grace/tools/check.py",
        "python3 ~+/tools/check.py",
        // HOME may be another folder by then.
        "HOME=/srv/other python3 ~/tools/check.py",
        "export HOME=/srv/other; python3 ~/tools/check.py",
        "read HOME < name; python3 ~/tools/check.py",
        "export $(cat settings); python3 ~/tools/check.py",
        "read \"$name\" < value; python3 ~/tools/check.py",
        "source ./settings; python3 ~/tools/check.py",
        ". ./settings; python3 ~/tools/check.py",
        "eval \"$setup\"; python3 ~/tools/check.py",
        // Words that are more than one plain path.
        "python3 ~/tools/*.py",
        "python3 ~/tools/$name.py",
        "python3 ~/tools/../check.py",
        "python3 ~/tools/check.py --root=~/docs",
        "python3 ~/tools/check.py \"$HOME/my notes.md\"",
        "D=~/docs; python3 ~/tools/check.py",
        // Text this reader does not follow.
        "python3 ~/tools/check.py <<'END'\nhello\nEND",
        // No script of the home folder runs.
        "cat ~/notes.md",
        "python3 tools/check.py ~/notes.md",
        "python3 -c 'print(1)' < ~/notes.md",
        "cp ~/tools/check.py .",
    ] {
        assert_eq!(in_full(command, HOME), None, "{command}");
    }
    assert_eq!(in_full("python3 ~/tools/check.py", "/srv/a b"), None);
    assert_eq!(in_full("python3 ~/tools/check.py", "people/ada"), None);
}
