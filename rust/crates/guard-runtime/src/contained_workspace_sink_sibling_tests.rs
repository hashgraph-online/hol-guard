//! The root a workspace sandbox runs from when the call's absolute script
//! lies in a sibling repository, or its `cd` enters one below its root.

use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// A private home holding the session's repository, a sibling one with a
/// script, and a plain directory with one. `/tmp`, not `$TMPDIR`: macOS puts
/// the latter below `/private/var`, which the path proofs judge as its own
/// location rather than a home. The returned handle removes the fixture.
fn fixture() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("guard-sink-sibling-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = directory.path().to_path_buf();
    let projects = root.join("home/projects");
    for directory in [
        "app/.git",
        "app/web",
        "report/.git",
        "report/scripts",
        "report/packages/web",
        "plain",
    ] {
        fs::create_dir_all(projects.join(directory)).unwrap();
    }
    for repository in ["app", "report"] {
        let config = projects.join(repository).join(".git/config");
        fs::write(config, "[core]\n\tbare = false\n").unwrap();
    }
    for project in ["app", "report", "plain"] {
        fs::write(projects.join(project).join("package.json"), "{}").unwrap();
    }
    fs::write(projects.join("report/scripts/report.py"), "").unwrap();
    fs::write(projects.join("plain/probe.py"), "").unwrap();
    let root = root.canonicalize().unwrap();
    (directory, root)
}

fn sibling_root(command: &str, workspace: &str, home: &Path) -> Option<PathBuf> {
    let payload: Map<String, Value> =
        serde_json::from_value(json!({ "tool_input": { "command": command } })).unwrap();
    super::sibling_root(&payload, workspace, home)
}

#[test]
fn a_script_in_a_sibling_repository_runs_from_its_root() {
    let (_fixture, root) = fixture();
    let (home, projects) = (root.join("home"), root.join("home/projects"));
    let workspace = projects.join("app");
    let workspace = workspace.to_str().unwrap();
    let report = projects.join("report");
    let sibling = format!("python3 {}/scripts/report.py --top 40", report.display());
    assert_eq!(sibling_root(&sibling, workspace, &home), Some(report));
    for command in [
        // The workspace's own script runs from the workspace.
        "python3 scripts/report.py".to_owned(),
        // A script outside any repository roots nothing.
        format!("python3 {}/plain/probe.py", projects.display()),
        // A list is not one command; its `cd` form is planned on its own.
        format!(
            "python3 {}/scripts/report.py && ls",
            projects.join("report").display()
        ),
    ] {
        assert_eq!(sibling_root(&command, workspace, &home), None, "{command}");
    }
}

/// The hook searches and notes `box_root`, and the launch runs in what
/// `sibling_root` answers or in the call's folder. From a folder below the
/// workspace's root both must name one folder.
#[test]
fn hook_and_launch_root_the_box_in_the_same_folder_from_a_subfolder() {
    let (_fixture, root) = fixture();
    let (home, projects) = (root.join("home"), root.join("home/projects"));
    let cwd = projects.join("app/scripts");
    fs::create_dir_all(&cwd).unwrap();
    let at = cwd.to_str().unwrap();
    let report = projects.join("report");
    for command in [
        "python3 job.py".to_owned(),
        "cd .. && python3 scripts/job.py".to_owned(),
        format!("python3 {}/scripts/report.py", report.display()),
        format!("cd {}/scripts && python3 report.py", report.display()),
        format!(
            "cd {} && python3 - <<'EOF'\nprint(1)\nEOF",
            report.display()
        ),
        format!("cd {}/scripts; ./job.sh > job.log", report.display()),
    ] {
        let launch = sibling_root(&command, at, &home).unwrap_or_else(|| cwd.clone());
        let hook = guard_command::contained_box_fit::box_root(&command, &cwd, &home);
        assert_eq!(launch, hook, "{command}");
    }
}

#[test]
fn a_cd_below_a_sibling_root_runs_from_that_root() {
    let (_fixture, root) = fixture();
    let (home, projects) = (root.join("home"), root.join("home/projects"));
    let workspace = projects.join("app");
    let workspace = workspace.to_str().unwrap();
    let report = projects.join("report");
    // The absolute spelling and the relative climb that names the same
    // directory both root at the sibling.
    for entered in [
        format!("cd {}/packages/web && npm test", report.display()),
        "cd ../report/packages/web && npm test".to_owned(),
    ] {
        assert_eq!(
            sibling_root(&entered, workspace, &home),
            Some(report.clone()),
            "{entered}"
        );
    }
    for command in [
        // The root itself is authorized again for the rest, by Guard's sink.
        format!("cd {} && npm test", report.display()),
        // A directory inside the workspace runs from the workspace.
        format!("cd {}/web && npm test", projects.join("app").display()),
        // A directory in no repository roots nothing.
        format!("cd {}/plain && npm test", projects.display()),
        // A climb into a directory in no repository roots nothing.
        "cd ../plain && npm test".to_owned(),
    ] {
        assert_eq!(sibling_root(&command, workspace, &home), None, "{command}");
    }
}

/// From a folder that only holds projects, the launch starts in the project
/// the command enters, at its root and below it, and stays in the session's
/// folder for a command that names a neighbor.
#[test]
fn a_project_in_a_folder_of_projects_roots_the_launch() {
    let (_fixture, root) = fixture();
    let (home, projects) = (root.join("home"), root.join("home/projects"));
    let (report, workspace) = (projects.join("report"), projects.to_str().unwrap());
    let web = report.join("packages/web");
    for (command, neighbor) in [
        (
            format!("cd {} && ./run.sh | sort", web.display()),
            "../../../app/package.json",
        ),
        (
            format!(
                "cd {} && python3 - <<'EOF'\nprint(1)\nEOF",
                report.display()
            ),
            "../app/package.json",
        ),
    ] {
        let found = sibling_root(&command, workspace, &home);
        assert_eq!(found.as_ref(), Some(&report), "{command}");
        let judged = guard_command::contained_box_fit::box_root(&command, &projects, &home);
        assert_eq!(judged, report, "{command}");
        // Spelled from the session folder, the launch runs the same text.
        let short = command.replace(&format!("{workspace}/"), "");
        let context = guard_command::pretool::PathContext {
            home_dir: home.to_str(),
            cwd: Some(workspace),
            ..Default::default()
        };
        assert_eq!(
            guard_command::pretool::generic::contained_target(&short, context).as_ref(),
            Some(&command)
        );
        let full = projects.join("app/package.json");
        for named in [neighbor, full.to_str().unwrap()] {
            let text = format!("{command}\ncat {named}");
            assert_eq!(sibling_root(&text, workspace, &home), None, "{text}");
            let judged = guard_command::contained_box_fit::box_root(&text, &projects, &home);
            assert_eq!(judged, projects, "{text}");
        }
    }
}
