//! A contained test run can start the system's text tools and nothing more.
// The plan and sandbox helpers drive macOS's sandbox and run only there.
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]
use super::contained_tests::fixture;
use super::system_tools::text_tools;
use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const SEARCH_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

fn plan(workspace: &Path) -> Value {
    authority::evaluate(
        "prepare",
        &json!({
            "command": ["python3", "-m", "pytest"],
            "workspace": workspace,
            "cwd": workspace,
            "home": std::env::var_os("HOME").map(PathBuf::from),
            "platform": "darwin",
            "backend_executable": "/usr/bin/sandbox-exec",
            "search_path": SEARCH_PATH,
            "read_only_workspace": true,
        }),
    )
}

/// A Python project under `root` that a pytest plan accepts.
fn project(root: &Path) -> PathBuf {
    let workspace = root.join("project");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(
        workspace.join("pyproject.toml"),
        "[project]\nname = \"demo\"\n",
    )
    .unwrap();
    workspace
}

fn allowed(plan: &Value) -> Vec<String> {
    plan["value"]["allowed_executables"]
        .as_array()
        .unwrap_or_else(|| panic!("{plan}"))
        .iter()
        .map(|path| path.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_system_text_tools_are_found_by_their_system_paths() {
    let fixture = fixture("guard-text-tools");
    let tools = text_tools(&fixture.0, &["/bin", "/usr/bin"]);
    for (spelled, name) in [("/bin/sh", "sh"), ("/usr/bin/sed", "sed")] {
        if Path::new(spelled).exists() {
            assert!(
                tools
                    .iter()
                    .any(|tool| tool.file_name().is_some_and(|file| file == name)),
                "{spelled} missing from {tools:?}"
            );
        }
    }
    for tool in &tools {
        let name = tool.file_name().unwrap().to_string_lossy();
        assert!(
            !["curl", "ssh", "sudo", "git", "python3", "env", "xargs", "find"]
                .contains(&name.as_ref()),
            "{tool:?} is not a text tool"
        );
    }
}

#[test]
fn a_tool_the_caller_can_change_is_never_granted() {
    let fixture = fixture("guard-text-tools-owned");
    let directory = fixture.0.join("bin");
    fs::create_dir_all(&directory).unwrap();
    let sed = directory.join("sed");
    fs::write(&sed, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&sed, fs::Permissions::from_mode(0o755)).unwrap();
    let workspace = fixture.0.join("project");
    fs::create_dir_all(&workspace).unwrap();

    let tools = text_tools(&workspace, &[directory.to_str().unwrap()]);
    assert!(tools.is_empty(), "{tools:?}");

    let inside = text_tools(&fixture.0, &[directory.to_str().unwrap()]);
    assert!(inside.is_empty(), "{inside:?}");
}

#[test]
fn a_link_the_caller_owns_cannot_point_a_tool_name_at_a_system_program() {
    let fixture = fixture("guard-text-tools-link");
    let directory = fixture.0.join("bin");
    fs::create_dir_all(&directory).unwrap();
    let real = ["/usr/bin/sed", "/bin/sed"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .expect("a system sed");
    std::os::unix::fs::symlink(real, directory.join("sed")).unwrap();
    let workspace = fixture.0.join("project");
    fs::create_dir_all(&workspace).unwrap();

    let tools = text_tools(&workspace, &[directory.to_str().unwrap()]);
    assert!(tools.is_empty(), "{tools:?}");
}

/// Debian and Ubuntu reach `awk` through `/etc/alternatives`, a directory
/// outside the program roots that only root can change.
#[cfg(target_os = "linux")]
#[test]
fn a_tool_reached_through_the_alternatives_directory_is_granted() {
    let link = Path::new("/usr/bin/awk");
    let through_alternatives =
        fs::read_link(link).is_ok_and(|target| target.starts_with("/etc/alternatives"));
    if !through_alternatives {
        return;
    }
    let fixture = fixture("guard-text-tools-alternatives");
    let tools = text_tools(&fixture.0, &["/usr/bin"]);
    assert!(tools.iter().any(|tool| tool == link), "{tools:?}");
}

#[cfg(target_os = "macos")]
#[test]
fn a_pytest_plan_names_the_text_tools_and_no_other_program() {
    let fixture = fixture("guard-text-tools-plan");
    let reply = plan(&project(&fixture.0));
    let allowed = allowed(&reply);
    assert!(allowed.iter().any(|path| path == "/usr/bin/sed"), "{reply}");
    assert!(allowed.iter().any(|path| path == "/bin/sh"), "{reply}");
    assert!(
        !allowed
            .iter()
            .any(|path| path.ends_with("/curl") || path.ends_with("/git")),
        "{reply}"
    );
    assert!(reply["value"]["denied_capabilities"]
        .as_array()
        .unwrap()
        .contains(&json!("unapproved-process-exec")));
}

/// Run `program` under the pytest plan's profile and environment.
#[cfg(target_os = "macos")]
fn run_contained(workspace: &Path, private: &Path, program: &str) -> std::process::Output {
    let reply = plan(workspace);
    let plan = &reply["value"];
    for directory in ["home", "tmp"] {
        fs::create_dir_all(private.join(directory)).unwrap();
    }
    let mut profile_input = plan.clone();
    profile_input["private_root"] = json!(private);
    for key in ["backend", "denied_capabilities", "executable"] {
        profile_input.as_object_mut().unwrap().remove(key);
    }
    let profile = profiles::evaluate("macos_profile", &profile_input).unwrap();
    let profile = profile["value"]
        .as_str()
        .unwrap_or_else(|| panic!("{profile}"));
    let environment = authority::evaluate(
        "environment",
        &json!({
            "source": {},
            "workspace": workspace,
            "cwd": workspace,
            "private_home": private.join("home"),
            "private_tmp": private.join("tmp"),
            "allowed_executables": plan["allowed_executables"],
        }),
    );
    let environment = environment["value"].as_object().unwrap();
    Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(profile)
        .arg(plan["command"][0].as_str().unwrap())
        .args(["-c", program])
        .current_dir(workspace)
        .env_clear()
        .envs(
            environment
                .iter()
                .map(|(key, value)| (key, value.as_str().unwrap())),
        )
        .output()
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn a_contained_test_can_shell_out_to_sed_but_not_to_other_programs() {
    let fixture = fixture("guard-text-tools-run");
    let workspace = project(&fixture.0);
    let private = fixture.0.join("private");

    let edit = "import subprocess, sys\n\
        out = subprocess.run('printf a | sed s/a/edited/', shell=True, capture_output=True, text=True)\n\
        sys.stdout.write(out.stdout)\n\
        sys.exit(out.returncode)";
    let output = run_contained(&workspace, &private, edit);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("edited"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let fetch = "import subprocess, sys\n\
        try:\n    subprocess.run(['/usr/bin/curl', '--version'], check=True)\n\
        except (PermissionError, OSError, subprocess.CalledProcessError):\n    sys.exit(7)";
    let output = run_contained(&workspace, &private, fetch);
    assert_eq!(
        output.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
