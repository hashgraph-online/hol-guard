//! The same written script behind a flag, a deadline or a virtual
//! environment's interpreter, and after a step that changes nothing.
use super::*;

/// Each `launch` after a write of `g.py`, joined by a newline.
fn after_the_write(launch: &str) -> String {
    format!("cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\n{launch}")
}

fn accepted(text: &str) -> bool {
    let root = tempfile::tempdir().unwrap();
    runs_only_scripts_it_wrote(text, context(root.path()))
}

#[test]
fn the_written_script_is_found_behind_flags_wrappers_and_paths() {
    for launch in [
        "python3 -I {d}/g.py",
        "python3 -u -B {d}/g.py --all",
        "python3 -uB {d}/g.py",
        "timeout 60 python3 {d}/g.py",
        "timeout 1.5m python3 -u {d}/g.py | tail -5",
        "time python3 {d}/g.py",
        "nohup python3 {d}/g.py",
        ".venv/bin/python {d}/g.py",
        "/usr/bin/python3.12 {d}/g.py",
        "python3 \"{d}/g.py\"",
        "python3 '{d}/g.py'",
        "python3 {d}/g.py > out.log 2>&1",
    ] {
        let text = after_the_write(&launch.replace("{d}", DIR));
        assert!(accepted(&text), "{text:?}");
    }
    let shell =
        format!("cat > {DIR}/g.sh <<'SH'\necho ok\nSH\nbash -n {DIR}/g.sh && bash -eu {DIR}/g.sh");
    assert!(accepted(&shell));
    for launch in [
        // Each of these runs something other than the file, or takes the file
        // as the value of an option.
        "python3 -c {d}/g.py",
        "python3 -m {d}/g.py",
        "python3 -W {d}/g.py old.py",
        "python3 - {d}/g.py",
        "timeout -k {d}/g.py 5 python3 old.py",
        "timeout 60 python3 old.py {d}/g.py",
        "python3 \"{d}/g.py other\"",
        "PYTHONSTARTUP=old.py python3 {d}/g.py",
        "xargs python3 {d}/g.py",
    ] {
        let text = after_the_write(&launch.replace("{d}", DIR));
        assert!(!accepted(&text), "{text:?}");
    }
}

#[test]
fn a_step_that_changes_nothing_may_stand_in_between() {
    for between in [
        "echo running",
        "echo \"== $HOME ==\"; ls -la src 2>/dev/null",
        "wc -l {d}/g.py && head -3 {d}/g.py",
        "ls src | head -3",
        "chmod +x {d}/g.py",
        "date +%s",
        "mkdir -p out",
        "cd src",
        "printf '%s\\n' start >&2",
        "printf 'round %d of %s\\n' 1 \"$HOME\"",
        "python3 {d}/g.py --check | tail -2",
        "for i in 1 2; do python3 {d}/g.py $i; done",
        "n=3",
        "[ -s {d}/g.py ] && test ! -L {d}/g.py",
        "if [ \"$n\" = 3 ]; then echo ready; fi",
    ] {
        let text = after_the_write(&format!("{between}\npython3 {DIR}/g.py").replace("{d}", DIR));
        assert!(accepted(&text), "{text:?}");
    }
    assert!(accepted(&after_the_write(&format!(
        "echo '{{}}' | python3 {DIR}/g.py"
    ))));
    for between in [
        "cp old.py {d}/g.py",
        "echo x > {d}/g.py",
        "echo x >{d}/g.py",
        "cat old.py >> {d}/g.py",
        "echo \"$(cp old.py {d}/g.py)\"",
        "echo `cp old.py {d}/g.py`",
        // The splitter reads this quote as closed; the shell does not.
        "echo \"a\\\"\" ; cp old.py {d}/g.py \"",
        "ls | tee {d}/g.py",
        "ls & cp old.py {d}/g.py",
        "sort -o {d}/g.py old.py",
        "printf -v PATH /tmp/other",
        "printf '-v' PATH /tmp/other",
        "printf \"-\"v PATH /tmp/other",
        "printf '%n' PATH",
        "printf 'a %5ln' PATH",
        "for o in -v; do printf $o PATH /tmp/other; done",
        // These evaluate an operand as arithmetic, which can set a name.
        "test -v 'a[PATH=1]'",
        "[ -v 'a[PATH=1]' ]",
        "test -t 'PATH=1'",
        "for o in -v; do test $o 'a[PATH=1]'; done",
        "date 01010000",
        "for PATH in /tmp/other; do ls; done",
        "PATH=/tmp/other",
        "cd \"$(cp old.py {d}/g.py)\"",
        "python3 other.py",
        "python3 {d}/g.py > {d}/g.py",
        "true || true",
    ] {
        let text = after_the_write(&format!("{between}\npython3 {DIR}/g.py").replace("{d}", DIR));
        assert!(!accepted(&text), "{text:?}");
    }
}

#[test]
fn a_step_that_only_looks_harmless_does_not_count() {
    let script = after_the_write(&format!("ls\npython3 {DIR}/g.py"));
    assert!(accepted(&script));
    // After a newline the earlier step could have placed the file.
    assert!(!accepted(&format!("git status\n{script}")));
    for before in [
        "ls() { cp old.py g.py; }",
        "function ls { cp old.py g.py; }",
        "alias ls='cp old.py g.py'",
        "eval \"$setup\"",
        "source setup.sh",
        ". setup.sh",
        "\"$setup\" x",
        "PATH=/tmp/other:$PATH",
        "enable -n echo",
    ] {
        // Joined by `&&`, so only the meaning of `ls` is in question.
        let text = format!("{before}\ncat > g.py <<'PY' && ls && python3 g.py\nprint(1)\nPY");
        assert!(!accepted(&text), "{text:?}");
    }
    assert!(accepted(
        "git status\ncat > g.py <<'PY' && ls && python3 g.py\nprint(1)\nPY"
    ));
}

#[test]
fn a_loop_counts_the_steps_after_the_launch() {
    let write = format!("cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\n");
    for rest in [
        "for i in 1 2 3; do python3 {d}/g.py $i; done",
        "for i in 1 2 3; do echo $i; timeout 9 python3 {d}/g.py $i | tail -1; done; git status",
        "while ! python3 {d}/g.py; do sleep 1; done",
        "for i in 1 2; do python3 {d}/g.py; cd sub; done",
    ] {
        let text = format!("{write}{}", rest.replace("{d}", DIR));
        assert!(accepted(&text), "{text:?}");
    }
    for rest in [
        "for i in 1 2; do python3 {d}/g.py; cp old.py {d}/g.py; done",
        "while python3 {d}/g.py; do cp old.py {d}/g.py; done",
        "for i in 1 2; do python3 {d}/g.py $(cp old.py {d}/g.py); done",
    ] {
        let text = format!("{write}{}", rest.replace("{d}", DIR));
        assert!(!accepted(&text), "{text:?}");
    }
    // The next round would run the file of that name in another folder.
    for script in ["g.py", "/proc/self/cwd/g.py"] {
        let text = format!(
            "cat > {script} <<'PY' && while echo on && python3 {script}; do cd sub; done\nprint(1)\nPY"
        );
        assert!(!accepted(&text), "{text:?}");
    }
    // A loop that ended before the script was written changes nothing here.
    assert!(accepted(
        "for i in 1 2; do git fetch; done\ncat > g.py <<'PY' && python3 g.py\nprint(1)\nPY"
    ));
}

#[test]
fn a_folder_set_at_the_start_is_filled_in() {
    for text in [
        "D={d}\ncat > $D/g.py <<'PY'\nprint(1)\nPY\npython3 $D/g.py",
        "D={d}; cat > \"$D/g.py\" <<'PY'\nprint(1)\nPY\npython3 \"${D}/g.py\" --out $D/out.txt",
        "mkdir -p out\nroot={d}\nwork=$root/w\ncat > $work/g.py <<'PY'\nprint(1)\nPY\npython3 $work/g.py",
    ] {
        let text = text.replace("{d}", DIR);
        assert!(accepted(&text), "{text:?}");
    }
    for text in [
        // Set again, so the two reads may differ.
        "D={d}\ncat > $D/g.py <<'PY'\nprint(1)\nPY\nD=old\npython3 $D/g.py",
        "D={d}\ncat > $D/g.py <<'PY'\nprint(1)\nPY\nfor D in old; do python3 $D/g.py; done",
        // Never set, or set to something this text does not spell.
        "cat > $D/g.py <<'PY'\nprint(1)\nPY\npython3 $D/g.py",
        "D=$(cat where)\ncat > $D/g.py <<'PY'\nprint(1)\nPY\npython3 $D/g.py",
        // May not be set at all.
        "cd src && D={d}\ncat > $D/g.py <<'PY'\nprint(1)\nPY\npython3 $D/g.py",
        // Not the value: single quotes, the process id, a modifier.
        "D={d}\ncat > {d}/g.py <<'PY'\nprint(1)\nPY\npython3 '$D/g.py'",
        "D={d}\ncat > $D/g.py <<'PY'\nprint(1)\nPY\npython3 $$D/g.py",
        "D={d}\ncat > {d}:h/g.py <<'PY'\nprint(1)\nPY\npython3 $D:h/g.py",
    ] {
        let text = text.replace("{d}", DIR);
        assert!(!accepted(&text), "{text:?}");
    }
}

#[test]
fn every_way_of_running_a_written_script_reaches_review() {
    let controls = controls(serde_json::json!([]), false);
    for launch in [
        "python3 -I {d}/g.py",
        "timeout 60 python3 {d}/g.py",
        "time python3 {d}/g.py",
        ".venv/bin/python {d}/g.py",
        "echo running; python3 {d}/g.py",
        "for i in 1 2; do python3 {d}/g.py $i; done",
        "bash -n {d}/g.py && echo ok",
    ] {
        let command = after_the_write(&launch.replace("{d}", DIR));
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("review", "native_command_review_required"),
            "{command}"
        );
    }
    for launch in [
        "cp old.py {d}/g.py; timeout 60 python3 {d}/g.py",
        "echo x > {d}/g.py; python3 {d}/g.py",
        "for i in 1 2; do python3 {d}/g.py; cp old.py {d}/g.py; done",
    ] {
        let command = after_the_write(&launch.replace("{d}", DIR));
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

#[test]
fn the_written_body_answers_to_its_owners_behind_a_deadline() {
    let controls = controls(github("disabled", None), false);
    let command = format!(
        "cat > {DIR}/g.sh <<'SH'\ngh repo delete example-org/app --yes\nSH\necho go; timeout 60 bash {DIR}/g.sh"
    );
    let (action, code) = decision(&controls, &command);
    assert_eq!(action, "block", "{command}: {code}");
}

#[test]
fn running_the_approved_command_again_keeps_its_approval() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    let text = "cat > g.py <<'PY'\nprint(1)\nprint(2)\nPY\npython3 g.py";
    let script = root.path().join("g.py");
    std::fs::write(&script, "print(1)\nprint(2)\n").unwrap();
    assert!(runs_only_scripts_it_wrote(text, context));
    for other in [
        "print(1)\nprint(3)\n",
        "print(1)\n",
        "print(1)\nprint(2)\n\n",
    ] {
        std::fs::write(&script, other).unwrap();
        assert!(!runs_only_scripts_it_wrote(text, context), "{other:?}");
    }
    // The body is compared as it is spelled, not with a setting filled in.
    std::fs::write(&script, "print('out')\n").unwrap();
    assert!(!runs_only_scripts_it_wrote(
        "D=out\ncat > g.py <<'PY'\nprint('$D')\nPY\npython3 g.py",
        context
    ));
    // A step before the write could still put another file there.
    std::fs::write(&script, "print(1)\nprint(2)\n").unwrap();
    assert!(!runs_only_scripts_it_wrote(
        &format!("cp old.py g.py\n{text}"),
        context
    ));
}
