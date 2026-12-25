use super::*;
use base64::Engine;
use sha2::Digest;

fn project() -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let environment = root.join(".venv");
    std::fs::create_dir_all(environment.join("bin")).unwrap();
    std::fs::write(environment.join("bin/ruff"), "#!/bin/sh\n").unwrap();
    std::fs::write(environment.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    std::fs::write(root.join("Makefile"), "check:\n\tpytest -q\n").unwrap();
    std::fs::write(root.join("run.sh"), "python3 -m tool\n").unwrap();
    std::fs::write(root.join("build.sh"), "echo built\n").unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"scripts":{"test":"node --test"}}"#,
    )
    .unwrap();
    (directory, root, vec![environment])
}

#[test]
fn only_a_command_that_can_use_the_environment_asks_early() {
    let (_directory, root, environments) = project();
    for command in [
        "python3 -m pytest",
        "pytest -q",
        "uv run tool",
        "ruff check .",
        ".venv/bin/anything",
        "source .venv/bin/activate && go test",
        "make check",
        "./run.sh",
        "bash run.sh",
    ] {
        assert!(
            uses_environment(command, std::slice::from_ref(&root), &environments),
            "{command}"
        );
    }
    for command in [
        "npm test",
        "node --test a.test.js",
        "grep -r value src",
        "./build.sh",
        "cargo build",
    ] {
        assert!(
            !uses_environment(command, std::slice::from_ref(&root), &environments),
            "{command}"
        );
    }
}

#[test]
fn past_a_read_bound_a_command_may_use_python() {
    let (_directory, root, environments) = project();
    let large = "#\n".repeat(40 * 1024);
    std::fs::write(root.join("large.sh"), &large).unwrap();
    std::fs::write(root.join("large.log"), &large).unwrap();
    assert!(uses_environment(
        "./large.sh",
        std::slice::from_ref(&root),
        &environments
    ));
    assert!(!uses_environment(
        "grep value large.log",
        std::slice::from_ref(&root),
        &environments
    ));
    let many: Vec<_> = (0..=MAX_SCRIPTS).map(|n| format!("part-{n}.txt")).collect();
    for name in &many {
        std::fs::write(root.join(name), "text\n").unwrap();
    }
    assert!(uses_environment(
        &format!("cat {}", many.join(" ")),
        std::slice::from_ref(&root),
        &environments
    ));
}

/// A private home with the session's repository and one beside it. `/tmp`, as
/// the place of a sibling repository is judged by its path.
struct Beside(PathBuf);

impl Beside {
    fn new(name: &str) -> Self {
        let home = Path::new("/tmp").join(format!("guard-venv-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        for repository in ["work/app", "work/other"] {
            let git = home.join(repository).join(".git");
            std::fs::create_dir_all(&git).unwrap();
            std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        }
        std::fs::create_dir(home.join("work/other/web")).unwrap();
        Self(home.canonicalize().unwrap())
    }

    /// Gives a repository an environment that holds one package file. With
    /// `linked` the file is shared with a store and no `RECORD` lists it.
    fn environment(&self, repository: &str, linked: bool) {
        let environment = self.0.join(repository).join(".venv");
        let site = environment.join("lib/python3.12/site-packages/sample");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(environment.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        std::fs::write(site.join("core.py"), "VALUE = 1\n").unwrap();
        if linked {
            std::fs::hard_link(site.join("core.py"), self.0.join("store.py")).unwrap();
        }
    }

    fn asks(&self, command: &str) -> bool {
        let (home, cwd) = (self.0.to_str(), self.0.join("work/app"));
        let context = PathContext::for_session(home, cwd.to_str(), None);
        unreadable(Some(command), context)
    }

    fn other(&self) -> String {
        self.0.join("work/other").to_str().unwrap().to_owned()
    }
}

impl Drop for Beside {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_box_in_another_project_does_not_ask_for_the_session_s_packages() {
    let home = Beside::new("quiet");
    home.environment("work/app", true);
    let other = home.other();
    let run = |then: &str| format!("cd {other} && {then}");
    // No environment there, and then one the box can read.
    assert!(!home.asks(&run("python3 tool.py")));
    home.environment("work/other", false);
    assert!(!home.asks(&run("python3 tool.py")));
    assert!(!home.asks(&run("cd web && python3 tool.py")));
    // The session's own project still asks.
    assert!(home.asks("python3 tool.py"));
}

#[test]
fn a_folder_of_the_same_name_in_the_session_is_not_the_one_entered() {
    let home = Beside::new("same-name");
    home.environment("work/other", true);
    let other = home.other();
    let own = home.0.join("work/app/web");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("Makefile"), "check:\n\tpytest -q\n").unwrap();
    std::fs::write(format!("{other}/web/Makefile"), "check:\n\techo done\n").unwrap();
    let run = format!("cd {other} && cd web && make check");
    assert!(!home.asks(&run));
    std::fs::write(format!("{other}/web/Makefile"), "check:\n\tpytest -q\n").unwrap();
    assert!(home.asks(&run));
}

#[test]
fn a_box_in_another_project_asks_for_the_packages_of_that_project() {
    let home = Beside::new("asks");
    home.environment("work/other", true);
    let other = home.other();
    std::fs::write(format!("{other}/Makefile"), "check:\n\tpytest -q\n").unwrap();
    std::fs::write(format!("{other}/web/run.sh"), "python3 -m tool\n").unwrap();
    std::fs::write(home.0.join("work/app/quiet.sh"), "python3 -m tool\n").unwrap();
    std::fs::write(format!("{other}/quiet.sh"), "echo built\n").unwrap();
    for then in [
        "python3 tool.py",
        "make check",
        "cd web && ./run.sh",
        "bash web/run.sh",
    ] {
        assert!(home.asks(&format!("cd {other} && {then}")), "{then}");
    }
    assert!(home.asks("cd ~/work/other && make check"));
    // The home folder's variable leads to the same place, in each spelling.
    for start in [
        "${HOME}/work/other",
        "$HOME/work/other",
        "\"$HOME/work/other\"",
    ] {
        let steps = format!("cd {other} && cd {start}");
        assert!(
            home.asks(&format!("{steps} && cd web && ./run.sh")),
            "{start}"
        );
        assert!(!home.asks(&format!("{steps} && ./quiet.sh")), "{start}");
    }
    // A later folder that is not written out may be any folder there.
    for step in [
        "cd $PART",
        "cd w*",
        "cd \"we\"b",
        "cd \"a b\"",
        "cd w\\eb",
        "cd ~+",
        "cd ~someone",
        "cd '$HOME'",
        "cd '${HOME}/work'",
    ] {
        let command = format!("cd {other} && {step} && ./run.sh");
        let folders = entered_folders(&command, Path::new(&other), &home.0);
        assert!(!folders.1, "{step}");
        assert!(home.asks(&command), "{step}");
    }
    // A command there with no sign of Python keeps its route, and a script of
    // the same name in the session's project says nothing about it.
    for then in ["node --test a.test.js", "./quiet.sh"] {
        assert!(!home.asks(&format!("cd {other} && {then}")), "{then}");
    }
    // More folders than are followed may hide a use of Python.
    let enter = |count: usize| -> String {
        let steps: String = (0..count).map(|n| format!("cd {other}/d{n} && ")).collect();
        format!("cd {other} && {steps}node --test a.test.js")
    };
    let folders = |count| entered_folders(&enter(count), Path::new(&other), &home.0);
    let (found, all) = folders(MAX_FOLDERS - 1);
    assert_eq!((found.len(), all), (MAX_FOLDERS, true));
    assert!(!folders(MAX_FOLDERS).1);
    assert!(!home.asks("python3 tool.py"), "the session's own project");
}

/// Parentheses, a pipe and a second `-C` decide which folder a relative name
/// starts from, so it is looked up from each folder before it.
#[test]
fn a_relative_folder_is_looked_up_from_every_folder_before_it() {
    let home = Beside::new("nested");
    home.environment("work/other", true);
    let other = home.other();
    std::fs::create_dir_all(format!("{other}/web/one/two")).unwrap();
    std::fs::create_dir(format!("{other}/tasks")).unwrap();
    std::fs::write(format!("{other}/tasks/run.sh"), "python3 -m tool\n").unwrap();
    let make = "check:\n\tpytest -q\n";
    std::fs::write(format!("{other}/web/one/two/Makefile"), make).unwrap();
    for then in [
        "(cd web && true); cd tasks && ./run.sh",
        "cd web | cat; cd tasks && ./run.sh",
        "make -C web -C one -C two check",
        "cd web && make -C one/two check",
    ] {
        assert!(home.asks(&format!("cd {other} && {then}")), "{then}");
    }
    let quiet = "make -C web -C one check";
    assert!(!home.asks(&format!("cd {other} && {quiet}")));
}

/// The session's own project follows its folders too. One that is not written
/// out adds nothing there.
#[test]
fn a_folder_entered_in_the_session_s_project_is_read_too() {
    let home = Beside::new("own");
    home.environment("work/app", true);
    let web = home.0.join("work/app/web");
    std::fs::create_dir(&web).unwrap();
    assert!(!home.asks("cd web && make check"));
    std::fs::write(web.join("Makefile"), "check:\n\tpytest -q\n").unwrap();
    assert!(home.asks("cd web && make check"));
    assert!(home.asks("make -C web check"));
    assert!(!home.asks("make check"));
    assert!(!home.asks("cd $PART && make check"));
    // A folder read before or after one that is not written out still counts.
    assert!(home.asks("cd web && cd \"$PART\" && make check"));
    assert!(home.asks("cd $PART; cd web && make check"));
    // Quotes keep `~` as it is: a folder of that name, not the home folder.
    std::fs::create_dir(home.0.join("work/app/~")).unwrap();
    std::fs::rename(web.join("Makefile"), home.0.join("work/app/~/Makefile")).unwrap();
    assert!(home.asks("cd '~' && make check"));
    assert!(!home.asks("cd ~ && make check"));
    let named = home.0.join("work/app/~tools");
    std::fs::rename(home.0.join("work/app/~"), &named).unwrap();
    assert!(home.asks("cd '~tools' && make check"));
    assert!(home.asks("make -C \"~tools\" check"));
    assert!(!home.asks("cd ~tools && make check"));
    // Single quotes keep a variable too. The folders after it still count.
    assert!(home.asks("cd '$HOME'; cd '~tools' && make check"));
    // More folders than are followed may hide a use of Python.
    let enter = |count: usize| -> String {
        let steps = (0..count).map(|n| {
            std::fs::create_dir_all(home.0.join(format!("work/app/d{n}"))).unwrap();
            format!("(cd d{n} && node --test a.test.js); ")
        });
        steps.collect()
    };
    assert!(!home.asks(&enter(MAX_FOLDERS - 1)));
    assert!(home.asks(&enter(MAX_FOLDERS)));
}

/// Below the root of the other repository a relative `cd` names no certain
/// folder for the launch, so the session's own packages are asked about.
#[test]
fn a_box_whose_folder_cannot_be_told_is_judged_by_the_session() {
    let home = Beside::new("unknown");
    home.environment("work/app", true);
    let relative = "cd ../other/web && python3 tool.py";
    let work = home.0.join("work/app");
    assert_eq!(
        crate::contained_box_fit::launch_root(relative, &work, &home.0),
        None
    );
    assert!(home.asks(relative));
}

#[test]
fn entry_turned_on_asks_first_for_python_that_cannot_read_its_packages() {
    use crate::contained_entry::{write, Gate};
    use crate::pretool::workspace_contained_tests::{controls, host, workspace};

    let ws = workspace("venv-entry", true);
    let home = tempfile::tempdir().unwrap();
    let gate = Gate::new(["omp".to_owned()].into_iter().collect()).unwrap();
    write(home.path(), &gate).unwrap();
    let store = tempfile::tempdir_in(ws.parent().unwrap()).unwrap();
    let site = ws.join(".venv/lib/python3.12/site-packages/sample");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(ws.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    // Linked to a store, with no RECORD to vouch for it.
    std::fs::write(store.path().join("core.py"), "VALUE = 1\n").unwrap();
    std::fs::hard_link(store.path().join("core.py"), site.join("core.py")).unwrap();

    let controls = controls();
    let decide = |command: &str| {
        let context = crate::pretool::PathContext {
            guard_home: home.path().to_str(),
            ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            context,
            None,
        )
    };
    if !host() {
        return;
    }
    // A script in the workspace, beside a search nothing proves read-only: the
    // sandbox is the only route, and the package is the only thing in its way.
    std::fs::write(ws.join("tool.py"), "print(1)\n").unwrap();
    let run = "rg --no-ignore kept; python3 tool.py data.csv";
    let python = decide(run);
    assert_eq!(python.minimum_action, "review");
    assert_eq!(python.reason, REASON);
    assert_eq!(
        decide("rg --no-ignore TODO").minimum_action,
        "sandbox-required"
    );
    // The quiet neighbor: once its RECORD lists it, the package runs.
    let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest("VALUE = 1\n"));
    let record = ws.join(".venv/lib/python3.12/site-packages/sample-1.0.dist-info");
    std::fs::create_dir_all(&record).unwrap();
    std::fs::write(
        record.join("RECORD"),
        format!("sample/core.py,sha256={digest},10\n"),
    )
    .unwrap();
    assert_eq!(decide(run).minimum_action, "sandbox-required");
}
