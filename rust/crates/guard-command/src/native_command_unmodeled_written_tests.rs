//! A script written from a heredoc and launched straight after reaches review,
//! while a launch whose file the text does not spell keeps the block.
use super::super::tests::{controls, decision, github};
use super::*;

const FAILED: &str = "native_command_extension_evaluation_failed";
#[cfg(unix)]
const DIR: &str = "/tmp/hg-written-script-absent";
/// `/tmp` names no fixed folder on Windows.
#[cfg(windows)]
const DIR: &str = "C:/hg-written-script-absent";

fn context(cwd: &Path) -> PathContext<'_> {
    PathContext {
        cwd: cwd.to_str(),
        ..PathContext::default()
    }
}

#[test]
fn a_script_written_then_run_reaches_review_and_not_a_dead_end() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        format!("cat > {DIR}/g.py <<'PY'\nimport json\nprint(1)\nPY\npython3 {DIR}/g.py notes.json"),
        format!(
            "cat > {DIR}/g.py <<'PY'\nimport json\nprint(1)\nPY\npython3 {DIR}/g.py notes.json && grep -n until notes.json"
        ),
        format!("mkdir -p {DIR} && cat > {DIR}/g.sh <<'SH'\necho ok\nSH\nbash {DIR}/g.sh"),
        format!("cat <<'JS' > {DIR}/g.js && node {DIR}/g.js\nconsole.log(1)\nJS"),
        format!("cat > {DIR}/a.py <<'PY'\nprint(1)\nPY\ncat > {DIR}/b.py <<EOF\nprint(2)\nEOF\npython3 {DIR}/a.py"),
    ] {
        let (action, code) = decision(&controls, &command);
        assert_eq!((action.as_str(), code.as_str()), ("review", "native_command_review_required"), "{command}");
    }
}

#[test]
fn a_launch_this_text_does_not_spell_keeps_the_block() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        // A step between the write and the launch could replace the file.
        format!("cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\ncp other.py {DIR}/g.py\npython3 {DIR}/g.py"),
        // The launch runs even when the write never happened.
        format!("cat > {DIR}/g.py <<'PY' || true\nprint(1)\nPY\npython3 {DIR}/g.py"),
        // Appending keeps whatever the file held before.
        format!("cat >> {DIR}/g.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/g.py"),
        // The launched file is not the one written.
        format!("cat > {DIR}/a.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/b.py"),
        // A body that expands runs text this command does not hold.
        format!("cat > {DIR}/g.sh <<SH\n$(id)\nSH\nbash {DIR}/g.sh"),
        // A program other than `cat` writes the file.
        format!("tee {DIR}/g.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/g.py"),
        // The first script runs before the second launch and could rewrite it.
        format!("cat > {DIR}/a.py <<'PY'\nprint(1)\nPY\ncat > {DIR}/b.py <<'PY'\nprint(2)\nPY\npython3 {DIR}/a.py; python3 {DIR}/b.py"),
    ] {
        let (action, code) = decision(&controls, &command);
        assert_eq!((action.as_str(), code.as_str()), ("block", FAILED), "{command}");
    }
}

#[test]
fn the_written_body_still_answers_to_its_owners() {
    let controls = controls(github("disabled", None), false);
    let command = format!(
        "cat > {DIR}/g.sh <<'SH'\ngh repo delete example-org/app --yes\nSH\nbash {DIR}/g.sh"
    );
    let (action, code) = decision(&controls, &command);
    assert_eq!(action, "block", "{command}: {code}");
}

#[test]
fn only_a_file_that_was_not_there_counts() {
    let root = tempfile::tempdir().unwrap();
    let absent_write = "cat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py";
    assert!(runs_only_scripts_it_wrote(
        absent_write,
        context(root.path())
    ));
    // A file already there keeps its old contents if the write fails.
    std::fs::write(root.path().join("g.py"), "print(0)\n").unwrap();
    assert!(!runs_only_scripts_it_wrote(
        absent_write,
        context(root.path())
    ));
    assert!(!runs_only_scripts_it_wrote(
        "cat > g.py <<'PY'; python3 g.py\nprint(1)\nPY",
        context(root.path())
    ));
    // After `&&` the launch runs only once the write succeeded.
    assert!(runs_only_scripts_it_wrote(
        "cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        context(root.path())
    ));
    assert!(!runs_only_scripts_it_wrote(
        "cat > g.py <<'PY' &&\nprint(1)\nPY\ncat > h.py <<'QY'; python3 g.py\nprint(2)\nQY",
        context(root.path())
    ));
    // A relative path read from another directory than the hook's.
    let moved = "cd sub && cat > n.py <<'PY'\nprint(1)\nPY\npython3 n.py";
    assert!(!runs_only_scripts_it_wrote(moved, context(root.path())));
    // A relative path with no working directory to read it from.
    assert!(!runs_only_scripts_it_wrote(
        "cat > n.py <<'PY'\nprint(1)\nPY\npython3 n.py",
        PathContext::default()
    ));
}

#[test]
fn only_a_sequential_step_joins_the_write_to_the_launch() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    for joined in [";", "; ", " && ", "&&"] {
        let text = format!("cat > n.py <<'PY'{joined}python3 n.py\nprint(1)\nPY");
        assert!(runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    let after_the_body = "cat > n.py <<'PY'\nprint(1)\nPY\npython3 n.py";
    assert!(runs_only_scripts_it_wrote(after_the_body, context));
    // A redirect this reader does not take as part of a plain write.
    assert!(!runs_only_scripts_it_wrote(
        "cat > n.py <<'PY' 2>&1; python3 n.py\nprint(1)\nPY",
        context
    ));
    for joined in [" | ", " & ", " || "] {
        let text = format!("cat > n.py <<'PY'{joined}python3 n.py\nprint(1)\nPY");
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    // No launch at all is not this shape.
    assert!(!runs_only_scripts_it_wrote(
        "cat > n.py <<'PY'\nprint(1)\nPY",
        context
    ));
    // `-c` runs its argument, not the file after it.
    assert!(!runs_only_scripts_it_wrote(
        "cat > n.py <<'PY'\nprint(1)\nPY\npython3 -c n.py",
        context
    ));
}

#[test]
fn a_write_that_may_be_skipped_or_is_negated_does_not_count() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    // A step joined to the write by `&&` still runs it before the launch.
    assert!(runs_only_scripts_it_wrote(
        "true && cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        context
    ));
    for text in [
        // `a || write && launch` is `(a || write) && launch`: the write is
        // skipped whenever `a` succeeds, and the launch still runs.
        "true || cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        "[ -f g.py ] || cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        "true || cat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        "true | cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        // Under `!` the `&&` runs the launch only when the write failed.
        "! cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        "if ! cat > g.py <<'PY'; then python3 g.py; fi\nprint(1)\nPY",
        // A negated launch of a file this text never wrote is still a launch.
        "cat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py; ! python3 other.py",
    ] {
        assert!(!runs_only_scripts_it_wrote(text, context), "{text:?}");
    }
    // Skipped or negated, the old text of a file already there would run.
    std::fs::write(root.path().join("g.py"), "print(0)\n").unwrap();
    assert!(!runs_only_scripts_it_wrote(
        "true || cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        context
    ));
}

#[test]
fn a_directory_change_anywhere_in_a_step_keeps_the_failure() {
    let root = tempfile::tempdir().unwrap();
    // The hook's directory holds no `g.py`; the one the shell moves to does.
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("sub/g.py"), "print(0)\n").unwrap();
    let context = context(root.path());
    assert!(runs_only_scripts_it_wrote(
        "cat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        context
    ));
    for change in [
        "builtin cd sub",
        "command cd sub",
        "time cd sub",
        "DIR=1 cd sub",
        "builtin pushd sub",
    ] {
        let text = format!("{change}\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py");
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
}

#[test]
fn an_earlier_step_that_could_place_the_file_keeps_the_failure() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    // Nothing stands at `g.py` when the command is read, but an earlier step
    // could put a read-only file there; the write then fails and the launch
    // after a newline runs that file.
    for before in [
        "cp other.py g.py && chmod 444 g.py",
        "cp other.py g.py; chmod 444 g.py",
        "python3 make.py",
    ] {
        let text = format!("{before}\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py");
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    // A directory or another written script cannot be the old file.
    for before in ["mkdir -p out", "cat > h.py <<'QY'\nprint(2)\nQY"] {
        let text = format!("{before}\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py");
        assert!(runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    // After `&&` the launch runs only once the write succeeded.
    assert!(runs_only_scripts_it_wrote(
        "cp other.py g.py && chmod 444 g.py\ncat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
        context
    ));
}

#[test]
fn a_prepared_step_or_launch_that_hides_another_file_keeps_the_failure() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    for text in [
        // A substitution inside `mkdir` can place the file the write fails over.
        "mkdir \"$(cp old.py g.py; chmod 444 g.py)\"\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        "mkdir $(install -m 444 old.py g.py)\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        "mkdir -p out > g.py\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        // `bash g.sh` reads a `g.sh` on `$PATH` when the directory has none.
        "cat > g.sh <<'SH'\necho ok\nSH\nbash g.sh",
        "cat > g.sh <<'SH'; sh g.sh\necho ok\nSH",
        // A separator inside a comment starts no command.
        "true # ; cat > g.py <<'PY' && python3 g.py\npython3 old.py\nPY",
        "cat > g.py <<'PY' # note\nprint(1)\nPY\npython3 g.py",
    ] {
        assert!(!runs_only_scripts_it_wrote(text, context), "{text:?}");
    }
    for text in [
        "mkdir -p out/sub\ncat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py",
        // A slash keeps `bash` off `$PATH`, and `&&` proves the write ran.
        "cat > ./g.sh <<'SH'\necho ok\nSH\nbash ./g.sh",
        "cat > g.sh <<'SH' && bash g.sh\necho ok\nSH",
        // A `#` inside a word is not a comment.
        "echo a#b && cat > g.py <<'PY' && python3 g.py\nprint(1)\nPY",
    ] {
        assert!(runs_only_scripts_it_wrote(text, context), "{text:?}");
    }
}

#[test]
fn a_launch_that_may_load_another_file_than_its_operand_keeps_the_failure() {
    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    for text in [
        // Node falls back to `out/g.js` and friends when `out/g` is missing.
        "cat > out/g <<'JS'\nconsole.log(1)\nJS\nnode out/g",
        "cat > out/g.js <<'JS'; node out/g.js\nconsole.log(1)\nJS",
        // `bash +x old.sh` runs `old.sh`, not the file named `+x`.
        "cat > +x <<'SH' && bash +x old.sh\necho ok\nSH",
    ] {
        assert!(!runs_only_scripts_it_wrote(text, context), "{text:?}");
    }
    for text in [
        // After `&&` the write succeeded, so Node loads the written file.
        "cat > out/g.js <<'JS' && node out/g.js\nconsole.log(1)\nJS",
        "cat > ./+x <<'SH'\necho ok\nSH\nbash ./+x",
    ] {
        assert!(runs_only_scripts_it_wrote(text, context), "{text:?}");
    }
}

/// Agents often enter the project first, write a scratch test to an absolute
/// path and run it on the next line. The `cd` places no file, so the launch
/// still runs only the program this text spells.
#[test]
fn a_leading_cd_into_the_project_does_not_hide_the_written_script() {
    let controls = controls(serde_json::json!([]), false);
    let project = tempfile::tempdir().unwrap();
    let project = crate::test_shell_paths::real_shell_word(project.path());
    let command = format!(
        "cd {project} && cat > {DIR}/g.py <<'PY'\nimport json\nprint(1)\nPY\n\npython3 {DIR}/g.py"
    );
    let (action, code) = decision(&controls, &command);
    assert_eq!(
        (action.as_str(), code.as_str()),
        ("review", "native_command_review_required"),
        "{command}"
    );

    let root = tempfile::tempdir().unwrap();
    let context = context(root.path());
    for text in [
        // A substitution in the `cd` operand could place the file first.
        format!("cd \"$(cp old.py {DIR}/g.py)\" && cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/g.py"),
        format!("cd $(install -m 444 old.py {DIR}/g.py)\ncat > {DIR}/g.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/g.py"),
        // A relative script after a `cd` is looked up where the shell went.
        "cd sub && cat > g.py <<'PY'\nprint(1)\nPY\npython3 g.py".to_owned(),
        // A `cd` between the write and the launch moves a relative path.
        "cat > g.py <<'PY'\nprint(1)\nPY\ncd sub\npython3 g.py".to_owned(),
        "cat > /proc/self/cwd/g.py <<'PY' && cd sub && python3 /proc/self/cwd/g.py\nprint(1)\nPY"
            .to_owned(),
        // A process-relative path names another file once the `cd` has run.
        "cd sub && cat > /proc/self/cwd/g.py <<'PY'\nprint(1)\nPY\npython3 /proc/self/cwd/g.py"
            .to_owned(),
        "cat > /dev/fd/3 <<'PY'\nprint(1)\nPY\npython3 /dev/fd/3".to_owned(),
        // Climbing into `/proc` is the same path.
        "cd sub && cat > /tmp/../proc/self/cwd/g.py <<'PY'\nprint(1)\nPY\npython3 /tmp/../proc/self/cwd/g.py"
            .to_owned(),
    ] {
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    // A Windows folder that is only named like one of them is ordinary.
    for (path, ordinary) in [
        ("C:/dev/project/g.py", cfg!(windows)),
        ("/dev/project/g.py", false),
        ("/proc/self/cwd/g.py", false),
    ] {
        let path = std::path::Path::new(path);
        if path.has_root() {
            assert_eq!(super::is_ordinary_file_path(path), ordinary, "{path:?}");
        }
    }
    // So is a symbolic link on the way that points into `/proc`.
    #[cfg(unix)]
    {
        let link = root.path().join("here");
        std::os::unix::fs::symlink("/proc/self/cwd", &link).unwrap();
        let script = link.join("g.py");
        let script = script.display();
        let text = format!("cd sub && cat > {script} <<'PY'\nprint(1)\nPY\npython3 {script}");
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
        let chained = root.path().join("there");
        std::os::unix::fs::symlink(&link, &chained).unwrap();
        let script = chained.join("g.py");
        let script = script.display();
        let text = format!("cd sub && cat > {script} <<'PY'\nprint(1)\nPY\npython3 {script}");
        assert!(!runs_only_scripts_it_wrote(&text, context), "{text:?}");
        // A link to an ordinary directory keeps the exemption.
        let plain = root.path().join("plain");
        std::fs::create_dir(root.path().join("real")).unwrap();
        std::os::unix::fs::symlink(root.path().join("real"), &plain).unwrap();
        let script = plain.join("g.py");
        let script = script.display();
        let text = format!("cd sub && cat > {script} <<'PY'\nprint(1)\nPY\npython3 {script}");
        assert!(runs_only_scripts_it_wrote(&text, context), "{text:?}");
    }
    assert!(runs_only_scripts_it_wrote(
        &format!("cd sub && cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\npython3 {DIR}/g.py"),
        context
    ));
}

#[path = "native_command_unmodeled_written_launch_tests.rs"]
mod launch_tests;
