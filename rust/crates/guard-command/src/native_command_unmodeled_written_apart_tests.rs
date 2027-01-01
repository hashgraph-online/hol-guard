//! A step that plainly leaves the written script alone does not cost the
//! command its review, and one that could replace it still does.
use super::super::super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";
#[cfg(unix)]
const DIR: &str = "/tmp/hg-written-apart-absent";
/// `/tmp` names no fixed folder on Windows.
#[cfg(windows)]
const DIR: &str = "C:/hg-written-apart-absent";

#[cfg(unix)]
const OTHER: &str = "/tmp/hg-other-apart-absent";
#[cfg(windows)]
const OTHER: &str = "C:/hg-other-apart-absent";

/// The command with `step` before the write, and with it before the launch.
fn around(step: &str) -> [String; 2] {
    let write = format!("cat > {DIR}/g.py <<'PY'\nprint(1)\nPY\n");
    [
        format!("{step}\n{write}python3 {DIR}/g.py"),
        format!("{write}{step}\npython3 {DIR}/g.py"),
    ]
}

#[test]
fn a_step_that_leaves_the_script_alone_keeps_the_review() {
    let controls = controls(serde_json::json!([]), false);
    for step in [
        "cp app.py {o}/app.bak.py",
        "cp -p app.py {o}/app.py",
        "rm old.py",
        "rm -f {o}/a.py {o}/b.py",
        "V=$(cat VERSION)",
        "V=$(ls -1 src | head -1)",
        "V=$(ls src/*.py | wc -l)",
    ] {
        for command in around(&step.replace("{o}", OTHER)) {
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("review", "native_command_review_required"),
                "{command}"
            );
        }
    }
}

#[test]
fn a_quoted_kept_value_between_the_two_keeps_the_review() {
    let controls = controls(serde_json::json!([]), false);
    let [_, between] = around("V=\"$(ls -1 src | head -1)\"");
    assert_eq!(decision(&controls, &between).0, "review", "{between}");
}

#[test]
fn a_step_that_could_replace_the_script_keeps_the_block() {
    let controls = controls(serde_json::json!([]), false);
    for step in [
        "cp old.py {d}/g.py",
        "cp old.py {d}/G.PY",
        "cp other/g.py {d}",
        "cp -r other {d}",
        "cp a.py b.py {d}",
        "cp old.py $(echo {d}/g.py)",
        "cp old.py \"$T\"",
        "mv old.py {d}/g.py",
        "mv other {d}",
        "ln -s old.py {d}/g.py",
        "rm a.py; cp old.py {d}/g.py",
        "rm $(cp old.py {d}/g.py)",
        "rm a.py > {d}/g.py",
        "V=$(cp old.py {d}/g.py)",
        "V=$(ls; cp old.py {d}/g.py)",
        "V=$(ls > {d}/g.py)",
        "V=$(cat VERSION) cp old.py {d}/g.py",
        "PATH=$(cat VERSION)",
        // Git can start a program its settings name.
        "git status --short",
        "V=$(git log -1 --format=%h)",
        "git log --output={d}/g.py",
        "git log '--output={d}/g.py'",
        "git grep -O./x one",
        "git checkout other",
        "git -c core.pager=./x log",
        // The settings file of `curl` can send an answer to any path.
        "curl -s http://127.0.0.1:9301/x",
        "curl -s http://127.0.0.1:9301/x -o {d}/g.py",
        "V=$(curl -s http://127.0.0.1:9301/x)",
        "cp old.py {d}/g.py; V=$(cat VERSION)",
        "export PATH=$(cat VERSION)",
        // A file named `-v` would turn the pattern into an option.
        "V=$(printf *)",
        "V=$(printf -*)",
        "V=$(cat VERSION | sort ?o)",
        "cp() { command cp old.py {d}/g.py; }; cp a.py b.py",
        "alias rm='cp old.py {d}/g.py'; rm x.py y.py",
    ] {
        let step = step.replace("{d}", DIR);
        for command in around(&step) {
            let (action, code) = decision(&controls, &command);
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("block", FAILED),
                "{command}"
            );
        }
    }
    // Node looks for `g.js.js` once `g.js` is gone, and a shell script that is
    // taken away with its folder may be found elsewhere.
    for step in ["rm {d}/g.js", "rm -rf {d}", "rm -rf ../w"] {
        let command = format!(
            "cat > {DIR}/g.js <<'JS' &&\nconsole.log(1)\nJS\n{} && node {DIR}/g.js",
            step.replace("{d}", DIR)
        );
        let (action, code) = decision(&controls, &command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

#[test]
fn a_disabled_program_beside_the_script_still_blocks() {
    let controls = controls(github("disabled", None), false);
    for command in around("V=$(cat VERSION); gh repo delete example-org/app --yes") {
        let (action, code) = decision(&controls, &command);
        assert_eq!(action, "block", "{command}: {code}");
    }
}

#[cfg(unix)]
#[test]
fn a_copy_onto_a_link_to_the_script_does_not_count() {
    use super::super::runs_only_scripts_it_wrote;
    let root = tempfile::tempdir().unwrap();
    let context = crate::pretool::PathContext {
        cwd: root.path().to_str(),
        ..crate::pretool::PathContext::default()
    };
    let command = "cat > g.py <<'PY'\nprint(1)\nPY\ncp old.py b.py\npython3 g.py";
    assert!(runs_only_scripts_it_wrote(command, context));
    std::os::unix::fs::symlink(root.path().join("g.py"), root.path().join("b.py")).unwrap();
    assert!(!runs_only_scripts_it_wrote(command, context));
}

/// Whether the script `g.py` of `root` counts as written with `step` before
/// its launch from that folder.
#[cfg(unix)]
fn counts(root: &std::path::Path, step: &str) -> bool {
    let context = crate::pretool::PathContext {
        cwd: root.to_str(),
        ..crate::pretool::PathContext::default()
    };
    let command = format!("cat > g.py <<'PY'\nprint(1)\nPY\n{step}\npython3 g.py");
    super::super::runs_only_scripts_it_wrote(&command, context)
}

#[cfg(unix)]
#[test]
fn a_copy_over_an_earlier_copy_or_into_a_folder_counts() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("b.py"), "old").unwrap();
    std::fs::create_dir(root.path().join("backup")).unwrap();
    assert!(counts(root.path(), "cp old.py b.py"));
    assert!(counts(root.path(), "cp old.py backup"));
    assert!(counts(root.path(), "cp old.py backup/"));
    std::os::unix::fs::symlink(root.path().join("g.py"), root.path().join("backup/old.py"))
        .unwrap();
    assert!(!counts(root.path(), "cp old.py backup"));
}

#[cfg(unix)]
#[test]
fn a_copy_does_not_count_when_the_script_is_a_link() {
    let root = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(root.path().join("b.py"), root.path().join("g.py")).unwrap();
    assert!(!counts(root.path(), "cp old.py b.py"));
}

#[cfg(unix)]
#[test]
fn a_removed_folder_that_holds_the_script_does_not_count() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    std::fs::create_dir(&work).unwrap();
    std::os::unix::fs::symlink(&work, root.path().join("alias")).unwrap();
    let remove = format!("rm -rf {}", work.display());
    assert!(counts(&work, "rm -f old.py"));
    assert!(!counts(&work, &remove));
    assert!(!counts(&root.path().join("alias"), &remove));
}
