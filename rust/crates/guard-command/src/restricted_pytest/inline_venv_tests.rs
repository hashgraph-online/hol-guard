#![cfg(unix)]
//! `.venv/bin/python -c ...` has to see the packages of that environment, so
//! the contained run starts the launcher the command named.
use super::contained_tests::{fixture, Fixture};
use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::process::{Command, Output};

const PROGRAM: &str = "import project_only, sys; print(project_only.VALUE, sys.prefix)";

/// The interpreter a `/usr/bin/python3` environment links to, which on macOS
/// is the tool behind the shim. CI has to have one, so the tests cannot pass
/// there without running.
fn base() -> Option<PathBuf> {
    let shim = Path::new("/usr/bin/python3");
    let base = developer_shim::forwarded_tool(shim).or_else(|| shim.canonicalize().ok());
    if base.is_none() {
        assert!(env::var_os("CI").is_none(), "these tests need python3");
        eprintln!("skipping: no /usr/bin/python3");
    }
    base
}

fn version(base: &Path) -> String {
    let output = Command::new(base)
        .args([
            "-I",
            "-c",
            "import sys; print('%d.%d' % sys.version_info[:2])",
        ])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A project with a `.venv` that alone holds the module `project_only`.
fn project(name: &str, base: &Path) -> Fixture {
    let fixture = fixture(name);
    let environment = fixture.0.join(".venv");
    let packages = environment.join(format!("lib/python{}/site-packages", version(base)));
    fs::create_dir_all(environment.join("bin")).unwrap();
    fs::create_dir_all(&packages).unwrap();
    fs::write(fixture.0.join("pyproject.toml"), "").unwrap();
    fs::write(packages.join("project_only.py"), "VALUE = 'found'\n").unwrap();
    fs::write(
        environment.join("pyvenv.cfg"),
        format!(
            "home = {}\ninclude-system-site-packages = false\n",
            base.parent().unwrap().display()
        ),
    )
    .unwrap();
    symlink(base, environment.join("bin/python")).unwrap();
    symlink("python", environment.join("bin/python3")).unwrap();
    fixture
}

fn plan(workspace: &Path, command: &[&str]) -> Value {
    let reply = authority::evaluate(
        "prepare_inline",
        &json!({
            "command": command,
            "workspace": workspace,
            "cwd": workspace,
            "platform": "darwin",
            "backend_executable": "/usr/bin/true",
            "search_path": "/usr/bin:/bin",
        }),
    );
    assert!(reply["value"].is_object(), "{reply}");
    reply["value"].clone()
}

/// What the planned command itself prints.
fn run(plan: &Value) -> Output {
    let words: Vec<&str> = plan["command"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect();
    Command::new(words[0]).args(&words[1..]).output().unwrap()
}

#[test]
fn an_inline_program_starts_the_environment_it_names() {
    let Some(base) = base() else { return };
    let project = project("guard-inline-venv", &base);
    for name in ["python", "python3"] {
        let named = format!(".venv/bin/{name}");
        let plan = plan(&project.0, &[&named, "-c", PROGRAM]);
        let launcher = project.0.join(&named);
        assert_eq!(plan["command"][0], json!(launcher), "{plan}");
        assert_eq!(plan["profile_version"], "python-eval-readonly-v1");
        for path in [&plan["command"][0], &plan["executable"]] {
            assert!(
                plan["allowed_executables"]
                    .as_array()
                    .unwrap()
                    .contains(path),
                "{plan}"
            );
        }
        let output = run(&plan);
        let printed = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            printed.trim(),
            format!("found {}", project.0.join(".venv").display()),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_system_interpreter_does_not_see_the_environment() {
    let Some(base) = base() else { return };
    let project = project("guard-inline-system", &base);
    let plan = plan(&project.0, &["python3", "-c", PROGRAM]);
    let started = plan["command"][0].as_str().unwrap();
    assert!(!Path::new(started).starts_with(&project.0), "{plan}");
    let output = run(&plan);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{plan}");
    assert!(
        error.contains("No module named 'project_only'"),
        "{plan} {error}"
    );
}

/// The project's own launcher may link straight to the tool behind the
/// `/usr/bin` shim. A link of the caller's own on the way there can be
/// repointed after the check, and a launcher outside the project needs its
/// environment approved, so neither is taken for that tool.
#[cfg(target_os = "macos")]
#[test]
fn only_the_projects_own_link_reaches_the_developer_tool() {
    let Some(tool) = developer_shim::forwarded_tool(Path::new("/usr/bin/python3")) else {
        eprintln!("skipping: no sealed developer directory");
        return;
    };
    let project = project("guard-inline-venv-link", &tool);
    let outside = fixture("guard-inline-venv-outside");
    let approved = |link: &Path| {
        executables::executable_symlink_chain_is_approved(link, &project.0, None, &tool)
    };
    assert!(approved(&project.0.join(".venv/bin/python3")));
    let hop = outside.0.join("python3");
    symlink(&tool, &hop).unwrap();
    assert!(!approved(&hop));
    // Only the environment's Python launcher is lent the tool: not a link
    // beside it under another name, nor a Python name outside its `bin`.
    let git = tool.with_file_name("git");
    for (name, target) in [(".venv/bin/git", &git), ("git", &git), ("python", &tool)] {
        let link = project.0.join(name);
        symlink(target, &link).unwrap();
        assert!(!approved(&link), "{name}");
    }
    // A Python name in that `bin` that starts another tool is not a launcher.
    let disguised = project.0.join(".venv/bin/python3.99");
    symlink(&git, &disguised).unwrap();
    assert!(!approved(&disguised));
    let through = project.0.join("python3");
    symlink(&hop, &through).unwrap();
    assert!(!approved(&through));
}
