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
        format!("d=$(date); python3 H/{SCRIPT} \"$d\""),
        format!("if python3 H/{SCRIPT}; then echo ok; fi"),
        "node H/tools/build.mjs".into(),
        "bash H/tools/build.sh one two".into(),
        "H/tools/build < notes.md".into(),
        "bash -eu -o pipefail H/tools/build.sh".into(),
        "bash -O extglob H/tools/build.sh".into(),
        "bash -euo pipefail H/tools/build.sh".into(),
        "node -r ./setup.cjs H/tools/build.mjs".into(),
        "python3 -W ignore H/tools/check.py".into(),
        "python3 -O H/tools/check.py".into(),
        "python3 H/tools/check.py docs/HOME.md MY_HOME".into(),
        "python3 H/tools/check.py \"about ~5 rows\"".into(),
        "git diff HEAD~1 | python3 H/tools/check.py".into(),
        "export MODE=\"a b\"; python3 H/tools/check.py".into(),
        "printf \"%s\\n\" -verbose && python3 H/tools/check.py".into(),
        "printf '%s ' -v name; python3 H/tools/check.py".into(),
        "printf -- '-v'; python3 H/tools/check.py".into(),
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
    assert_eq!(
        in_full(&format!("python3 \"$HOME\"/{SCRIPT}"), HOME),
        Some(format!("python3 {HOME}/{SCRIPT}"))
    );
    // A script already named in full still has its other paths written out.
    for (written, full) in [
        ("\"$HOME/notes.md\"", format!("{HOME}/notes.md")),
        ("< ~/notes.md", format!("< {HOME}/notes.md")),
    ] {
        assert_eq!(
            in_full(&format!("python3 {HOME}/{SCRIPT} {written}"), HOME),
            Some(format!("python3 {HOME}/{SCRIPT} {full}"))
        );
    }
    assert_eq!(
        in_full("python3 ~/tools/check.py", "/srv/HOME/ada"),
        Some("python3 /srv/HOME/ada/tools/check.py".into())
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
        "export HO\"ME\"=/srv/other; python3 ~/tools/check.py",
        "export HO\\ME=/srv/other; python3 ~/tools/check.py",
        "unset HOME; python3 ~/tools/check.py",
        // A value may name what is set.
        "e=E; declare -n ref=HOM$e; ref=/srv/other; python3 ~/tools/check.py",
        "e=E; declare -n ref; ref=HOM$e; python3 ~/tools/check.py",
        "e=E; typeset -gn ref=HOM$e; ref=/srv/other; python3 ~/tools/check.py",
        "e=E; declare \"-n\" ref=HOM$e; ref=/srv/other; python3 ~/tools/check.py",
        "e=E; t=HOM$e=5; declare -i n=t; python3 ~/tools/check.py",
        "e=E; t=HOM$e=5; let t; python3 ~/tools/check.py",
        "e=E; OPTIND=HOM$e=5; MODE=fast ~/tools/build",
        "e=E; export OPTIND=HOM$e=5; ~/tools/build",
        "e=E; for SECONDS in HOM$e=5; do ~/tools/build; done",
        "e=E; declare -a n='([HOM$e=5]=x)'; MODE=fast ~/tools/build",
        "e=E; readonly -a n='([HOM$e=5]=x)'; ~/tools/build",
        "e=E; v=\"([HOM$e=5]=x)\"; declare n=$v; ~/tools/build",
        "e=E; t=HOM$e=5; a[t]=x; ~/tools/build",
        "e=E; t=HOM$e=5; echo ${a[t]}; ~/tools/build",
        "e=E; t=HOM$e=5; echo ${e:t}; ~/tools/build",
        // The path may be split into several words.
        "IFS=/; python3 $HOME/tools/check.py",
        "IFS=/; python3 /srv/people/ada/tools/check.py $HOME/notes.md",
        "I\"FS\"=/; python3 $HOME/tools/check.py",
        // The name, the option or the program may be quoted or worked out.
        "printf -v HO\"ME\" /srv/other; python3 ~/tools/check.py",
        "printf \"-v\" HO\"ME\" /srv/other; python3 ~/tools/check.py",
        "printf '-v' \"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "printf -\"v\" \"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "printf -v\"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "printf $o \"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "print\"f\" -v \"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "MODE=fast printf -v \"${n}ME\" /srv/other; python3 ~/tools/check.py",
        "MODE=fast eval \"$setup\"; python3 ~/tools/check.py",
        "\"eval\" \"$setup\"; python3 ~/tools/check.py",
        "$run \"${n}ME=/srv/other\"; python3 ~/tools/check.py",
        "python3 ~/tools/check.py ${HOME:-/srv/other}",
        "python3 ~/tools/check.py ~1/notes.md",
        "python3 ~/tools/check.py \"$(cat ~1/notes.md)\"",
        "python3 ~/tools/check.py \"~/notes.md\"",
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
    // A separator set for one reader splits no word that starts with `~`.
    assert_eq!(
        in_full("IFS= read -r x < a.md; python3 ~/tools/check.py", HOME),
        Some(format!(
            "IFS= read -r x < a.md; python3 {HOME}/tools/check.py"
        ))
    );
    assert_eq!(in_full("python3 ~/tools/check.py", "/srv/a b"), None);
    assert_eq!(in_full("python3 ~/tools/check.py", "people/ada"), None);
}

#[test]
fn settings_may_stand_before_a_home_program() {
    for (typed, full) in [
        (
            "MODE=fast ~/tools/build",
            format!("MODE=fast {HOME}/tools/build"),
        ),
        (
            "A=1 B='two words' $HOME/tools/build --all",
            format!("A=1 B='two words' {HOME}/tools/build --all"),
        ),
        (
            "declare -r MODE=fast; ~/tools/build",
            format!("declare -r MODE=fast; {HOME}/tools/build"),
        ),
        (
            "export MODE=$1; ~/tools/build ${MODE:-fast} ${MODE:0:3}",
            format!("export MODE=$1; {HOME}/tools/build ${{MODE:-fast}} ${{MODE:0:3}}"),
        ),
        (
            "[ -f notes.md ] && ~/tools/build '<<<' <<< '<<<'",
            format!("[ -f notes.md ] && {HOME}/tools/build '<<<' <<< '<<<'"),
        ),
    ] {
        assert_eq!(in_full(typed, HOME), Some(full), "{typed}");
    }
    for command in [
        "HOME=/srv/other ~/tools/build",
        "MODE=~/docs ~/tools/build",
        "MODE=fast cat ~/tools/build",
    ] {
        assert_eq!(in_full(command, HOME), None, "{command}");
    }
}

#[test]
fn a_program_whose_output_becomes_part_of_a_command_is_left_alone() {
    for command in [
        "s=$(~/bin/report --json); echo \"$s\"",
        "s=$($HOME/bin/report --json); echo \"$s\"",
        "s=\"$(~/bin/report)\"; echo \"$s\"",
        "echo \")\"; s=$(~/bin/report); echo \"$s\"",
        "echo $(python3 ~/tools/check.py)",
        "echo \"$(cd docs && python3 ~/tools/check.py)\"",
        "echo $(echo $(~/bin/report))",
        "ls > $(~/bin/report)",
        "python3 ~/tools/check.py $(~/bin/report)",
        "export MODE=$(~/bin/report); python3 ~/tools/check.py",
        "python3 ~/tools/check.py \"$(MODE=fast ~/bin/report)\"",
        "python3 ~/tools/check.py \"$(timeout 5 ~/bin/report)\"",
        "python3 ~/tools/check.py <<< \"$(~/bin/report)\"",
        "cat <<< \"$(~/bin/report)\"",
        "cat <<< $(~/bin/report)",
        "<<< \"$(~/bin/report)\"",
        "(cat) <<< \"$(~/bin/report)\"",
        "cat <<< \"$(/srv/people/ada/bin/report)\"; python3 ~/tools/check.py",
    ] {
        assert_eq!(in_full(command, HOME), None, "{command}");
    }
}
