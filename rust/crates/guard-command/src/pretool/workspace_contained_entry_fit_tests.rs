#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::tests::{decide, guard_home};
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use crate::restricted_pytest::test_bounds::limited;
use guard_contracts::GuardExecutionEnvironmentV1;

const COMMAND: &str = "rg --no-ignore kept docs";

fn same_as_off(ws: &Path, name: &str, on: &Path) {
    let off = guard_home(&format!("{name}-off"), &[]);
    let before = decide("omp", COMMAND, ws, &off);
    let after = decide("omp", COMMAND, ws, on);
    assert_eq!(before.minimum_action, "review", "{name}");
    assert_eq!(after.reason_code, before.reason_code, "{name}");
    assert_eq!(after.minimum_action, before.minimum_action, "{name}");
    assert_eq!(after.reason, before.reason, "{name}");
}

/// The environment a hook reports for a shell with these variables set.
fn shell(home: &Path, names: &[&str]) -> GuardExecutionEnvironmentV1 {
    GuardExecutionEnvironmentV1 {
        home: Some(home.to_string_lossy().into_owned()),
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        ..Default::default()
    }
}

fn files(folder: &Path, count: usize) {
    std::fs::create_dir_all(folder).unwrap();
    for index in 0..count {
        std::fs::write(folder.join(format!("row_{index}.txt")), "x").unwrap();
    }
}

#[test]
fn a_folder_over_the_search_limit_keeps_the_decision_it_has_with_entry_off() {
    let ws = workspace("fit-over", true);
    let on = guard_home("fit-over-on", &["omp"]);
    files(&ws.join("rows"), 400);
    limited(300, || same_as_off(&ws, "fit-over", &on));
}

#[test]
fn a_folder_just_under_the_search_limit_enters_the_box() {
    let ws = workspace("fit-under", true);
    let on = guard_home("fit-under-on", &["omp"]);
    files(&ws.join("rows"), 250);
    let decision = limited(300, || decide("omp", COMMAND, &ws, &on));
    if host() {
        assert_eq!(decision.reason_code, CONTAINED);
    }
}

#[test]
fn a_folder_the_launch_would_refuse_keeps_the_decision() {
    let on = guard_home("fit-causes-on", &["omp"]);

    let names = workspace("fit-names", true);
    for index in 0..300 {
        std::fs::write(names.join(format!("part{index}-token.txt")), "x").unwrap();
    }
    same_as_off(&names, "fit-names", &on);

    let linked = workspace("fit-linked", true);
    let outside = linked.with_extension("outside");
    let _ = std::fs::remove_file(&outside);
    std::fs::write(linked.join(".env"), "A=1\n").unwrap();
    std::fs::hard_link(linked.join(".env"), &outside).unwrap();
    same_as_off(&linked, "fit-linked", &on);
    std::fs::remove_file(outside).unwrap();

    let closed = workspace("fit-closed", true);
    let folder = closed.join("closed");
    let _ = std::fs::create_dir(&folder);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A root user lists it anyway, so there is no refusal to foresee.
    if std::fs::read_dir(&folder).is_err() {
        same_as_off(&closed, "fit-closed", &on);
    }
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_refused_launch_keeps_the_decision_on_the_retry() {
    let ws = workspace("fit-refused", true);
    let on = guard_home("fit-refused-on", &["omp"]);
    if host() {
        assert_eq!(decide("omp", COMMAND, &ws, &on).reason_code, CONTAINED);
    }
    assert!(crate::contained_box_fit::record_refusal(&on, &ws));
    same_as_off(&ws, "fit-refused", &on);
}

/// The launch roots the box in the sibling repository the command moves into,
/// so the hook asks about that folder.
#[test]
fn a_sibling_repository_is_asked_about_where_the_box_is_rooted() {
    let base = Path::new("/tmp").join(format!("guard-fit-sibling-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for project in ["home/projects/app", "home/projects/other"] {
        std::fs::create_dir_all(base.join(project).join(".git")).unwrap();
        std::fs::write(
            base.join(project).join(".git/config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
    }
    let home = std::fs::canonicalize(base.join("home")).unwrap();
    let (app, other) = (home.join("projects/app"), home.join("projects/other"));
    let on = guard_home("fit-sibling-on", &["omp"]);
    let command = format!("cd {} && rg --no-ignore kept", other.display());
    let evaluate = || {
        let context = crate::pretool::PathContext {
            guard_home: on.to_str(),
            ..crate::pretool::PathContext::for_session(home.to_str(), app.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            context,
            None,
        )
        .reason_code
    };
    let small = limited(300, evaluate);
    if host() {
        assert_eq!(small, CONTAINED);
    }
    assert!(crate::contained_box_fit::record_refusal(&on, &other));
    assert_ne!(limited(300, evaluate), CONTAINED, "a refused launch");
    std::fs::remove_dir_all(on.join("contained-box-refused-v1")).unwrap();
    files(&other.join("rows"), 400);
    assert_ne!(limited(300, evaluate), CONTAINED, "a folder over the limit");
    std::fs::remove_dir_all(base).unwrap();
}

/// The box would let a program change the project it is moved into. A change
/// under another name is reviewed there as a plain one is.
#[test]
fn a_renamed_change_in_an_entered_project_keeps_its_review() {
    let base = Path::new("/tmp").join(format!("guard-renamed-sibling-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for project in ["home/projects/app", "home/projects/other"] {
        std::fs::create_dir_all(base.join(project).join(".git")).unwrap();
        std::fs::write(
            base.join(project).join(".git/config"),
            "[core]\n\tbare = false\n",
        )
        .unwrap();
    }
    let home = std::fs::canonicalize(base.join("home")).unwrap();
    let (app, other) = (home.join("projects/app"), home.join("projects/other"));
    std::fs::write(other.join("notes.md"), "kept").unwrap();
    // Two places below the entered project: its own folder, and a repository
    // of its own.
    let (docs, nested) = (other.join("docs"), other.join("vendor/tool"));
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(nested.join(".git")).unwrap();
    std::fs::write(nested.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    let on = guard_home("renamed-sibling-on", &["omp"]);
    let evaluate_as = |session: &Path, command: &str| {
        let context = crate::pretool::PathContext {
            guard_home: on.to_str(),
            ..crate::pretool::PathContext::for_session(home.to_str(), session.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            context,
            None,
        )
        .reason_code
    };
    let evaluate_from = |session: &Path, program: &str| {
        let entered = format!("cd {} && python3", other.display());
        let fed = evaluate_as(session, &format!("{entered} - <<'EOF'\n{program}\nEOF"));
        // The same program as an argument takes another way into the box.
        let typed = evaluate_as(session, &format!("{entered} -c \"{program}\""));
        // The read-only sandbox, which lets nothing change, may take it too.
        let read_only = "native_python_eval_readonly_containment_required";
        assert!(
            typed == read_only || (fed == CONTAINED) == (typed == CONTAINED),
            "{program}: {fed}, {typed}"
        );
        fed
    };
    let evaluate = |program: &str| evaluate_from(&app, program);
    let renamed = "import os\nfs = os\nfs.remove('notes.md')";
    assert_ne!(evaluate_from(&nested, renamed), CONTAINED);
    for program in [
        "import os\nos.remove('notes.md')",
        "import os\nfs = os\nfs.remove('notes.md')",
        "from pathlib import Path\nlist(map(Path.unlink, Path('.').glob('*.md')))",
    ] {
        assert_ne!(evaluate(program), CONTAINED, "{program}");
    }
    if host() {
        let read = "import os\nprint(os.path.exists('notes.md'))";
        assert_eq!(evaluate(read), CONTAINED);
        // Back to the root of the project the session sits in is no other one.
        assert_eq!(evaluate_from(&docs, renamed), CONTAINED);
    }
    std::fs::remove_dir_all(base).unwrap();
}

/// The box cannot run beside a nested repository whose hooks it cannot learn,
/// so the call is reviewed instead of refused at launch. One it can read
/// changes nothing.
#[test]
fn a_nested_repository_with_unknown_hooks_keeps_the_decision() {
    let on = guard_home("fit-nested-on", &["omp"]);
    for (name, extra) in [
        ("fit-nested-known", ""),
        ("fit-nested", "[include]\n\tpath = ../x\n"),
    ] {
        let ws = workspace(name, true);
        let git = ws.join("vendor/lib/.git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            git.join("config"),
            format!("[core]\n\tbare = false\n{extra}"),
        )
        .unwrap();
        if extra.is_empty() {
            if host() {
                assert_eq!(decide("omp", COMMAND, &ws, &on).reason_code, CONTAINED);
            }
        } else {
            same_as_off(&ws, name, &on);
        }
    }
}

/// A session open on a folder that only holds projects, too large to search,
/// still gets the box around the one project a command enters. A command that
/// names a neighbor project is asked about where it is today.
#[test]
fn a_project_in_a_large_folder_of_projects_gets_its_own_box() {
    let base = Path::new("/tmp").join(format!("guard-fit-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for name in ["app", "other", "linked"] {
        let repository = base.join("home/projects").join(name);
        std::fs::create_dir_all(repository.join(".git")).unwrap();
        std::fs::write(repository.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(repository.join("kept.txt"), "kept\n").unwrap();
    }
    let home = std::fs::canonicalize(base.join("home")).unwrap();
    let projects = home.join("projects");
    files(&projects.join("other/rows"), 400);
    std::fs::write(projects.join("other/.env"), "A=1\n").unwrap();
    std::fs::hard_link(projects.join("other/.env"), projects.join("linked/.env")).unwrap();
    let on = guard_home("fit-parent-on", &["omp"]);
    let app = projects.join("app").display().to_string();
    let evaluate_in = |command: String, shell: Option<&GuardExecutionEnvironmentV1>| {
        let context = crate::pretool::PathContext {
            guard_home: on.to_str(),
            ..crate::pretool::PathContext::for_session(home.to_str(), projects.to_str(), shell)
        };
        limited(300, || {
            crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
                "omp",
                "PreToolUse",
                &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
                Some(&controls()),
                None,
                context,
                shell,
            )
            .reason_code
        })
    };
    // A machine may have no `rg`, and the box runs none it cannot find.
    let tools = home.join(".nvm/versions/node/v20.0.0/bin");
    std::fs::create_dir_all(&tools).unwrap();
    std::fs::write(tools.join("rg"), b"\x7fELF").unwrap();
    std::fs::set_permissions(tools.join("rg"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let shell = |home: &Path, names: &[&str]| GuardExecutionEnvironmentV1 {
        path: format!("{}:/usr/bin:/bin", tools.display()),
        ..shell(home, names)
    };
    let usual = shell(&home, &["HOME", "PATH"]);
    let evaluate = |command: String| evaluate_in(command, Some(&usual));
    for command in [
        format!("cd {app} && rg --no-ignore kept"),
        "cd app && rg --no-ignore kept".to_owned(),
        "cd app && make -k > out.txt".to_owned(),
        "(cd app && rg --no-ignore kept)".to_owned(),
        format!("rg --no-ignore kept {app}"),
        format!("ls -laR {app} | head -20"),
        "rg --no-ignore kept ~/projects/app".to_owned(),
        format!("cd {app} && python3 - <<'EOF'\nopen('out.txt', 'w').write('x')\nEOF"),
    ] {
        let reason = evaluate(command.clone());
        if host() {
            assert_eq!(reason, CONTAINED, "{command}");
        }
    }
    for command in [
        format!("cd {app} && python3 - <<'EOF'\nopen('../other/out.txt', 'w').write('x')\nEOF"),
        format!("cd {app} && python3 make.py && echo x > ../other/out.txt"),
        "rg --no-ignore kept".to_owned(),
        "cd app && rg --no-ignore kept ../other/kept.txt".to_owned(),
        "cd app && make -k > ../other/out.txt".to_owned(),
        format!("rg --no-ignore kept {app} {}/other", projects.display()),
        format!("rg --no-ignore --pre ./show.sh kept {app}"),
        format!("rg --no-ignore kept {app} > other/out.txt"),
        "rg --no-ignore kept ~/projects/app ~/projects/other".to_owned(),
    ] {
        assert_ne!(evaluate(command.clone()), CONTAINED, "{command}");
    }
    // A shell that may look for `app` elsewhere first, or whose own home folder
    // is another one, may not enter the project the full spelling names.
    let searching = shell(&home, &["CDPATH", "HOME", "PATH"]);
    let elsewhere = shell(&projects, &["HOME", "PATH"]);
    let bare = "cd app && rg --no-ignore kept";
    let tilde = "rg --no-ignore kept ~/projects/app";
    for (command, shell) in [
        (bare, Some(&searching)),
        (bare, None),
        ("(cd app && rg --no-ignore kept)", Some(&searching)),
        (tilde, Some(&elsewhere)),
    ] {
        let reason = evaluate_in(command.to_owned(), shell);
        assert_ne!(reason, CONTAINED, "{command}");
    }
    for (command, shell) in [
        ("cd ./app && rg --no-ignore kept", &searching),
        (tilde, &searching),
        (bare, &elsewhere),
    ] {
        let reason = evaluate_in(command.to_owned(), Some(shell));
        if host() {
            assert_eq!(reason, CONTAINED, "{command}");
        }
    }
    // A neighbor reached through a link inside the project.
    std::os::unix::fs::symlink(projects.join("other"), projects.join("app/near")).unwrap();
    let through = format!("cd {app} && rg --no-ignore kept near/");
    assert_ne!(evaluate(through.clone()), CONTAINED, "{through}");
    // A neighbor's secret that the project holds under another name.
    let linked = projects.join("linked");
    for joined in [
        format!("cd {} && rg --no-ignore kept", linked.display()),
        "cd linked && rg --no-ignore kept".to_owned(),
        format!("rg --no-ignore kept {}", linked.display()),
    ] {
        assert_ne!(evaluate(joined.clone()), CONTAINED, "{joined}");
    }
    std::fs::remove_dir_all(base).unwrap();
}

/// `git -C` on one project gets the box around that project too. A second
/// project, a helper the options, the environment or the project's own
/// settings name, and a file written elsewhere keep the question.
#[test]
fn git_on_one_project_in_a_large_folder_gets_its_own_box() {
    let base = Path::new("/tmp").join(format!("guard-fit-git-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    for name in ["app", "helped", "other"] {
        let repository = base.join("home/projects").join(name);
        std::fs::create_dir_all(&repository).unwrap();
        std::fs::write(repository.join("kept.txt"), "kept\n").unwrap();
        for arguments in [
            &["init", "-q", "-b", "main"][..],
            &["config", "user.email", "agent@example.com"],
            &["config", "user.name", "agent"],
            &["config", "commit.gpgsign", "false"],
            &["add", "kept.txt"],
            &["commit", "-qm", "first"],
        ] {
            let status = std::process::Command::new("git")
                .args(arguments)
                .current_dir(&repository)
                .status();
            assert!(status.unwrap().success(), "{name}: {arguments:?}");
        }
    }
    let home = std::fs::canonicalize(base.join("home")).unwrap();
    let projects = home.join("projects");
    files(&projects.join("other/rows"), 400);
    let settings = projects.join("helped/.git/config");
    let mut text = std::fs::read_to_string(&settings).unwrap();
    text.push_str("[core]\n\tfsmonitor = ./watch.sh\n\thooksPath = hooks\n");
    std::fs::write(settings, text).unwrap();
    let on = guard_home("fit-git-on", &["omp"]);
    let evaluate = |command: &str| {
        let context = crate::pretool::PathContext {
            guard_home: on.to_str(),
            ..crate::pretool::PathContext::for_session(home.to_str(), projects.to_str(), None)
        };
        limited(300, || {
            crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
                "omp",
                "PreToolUse",
                &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
                Some(&controls()),
                None,
                context,
                None,
            )
            .reason_code
        })
    };
    let reason = evaluate("git -C app merge next");
    if host() {
        assert_eq!(reason, CONTAINED);
    }
    for command in [
        "git -C app merge next && git -C other merge next",
        "git -C app -c core.hooksPath=../other merge next",
        "GIT_EXTERNAL_DIFF=./show.sh git -C app merge next",
        "git -C helped merge next",
        "git -C app merge next > other/out.txt",
        "git -C app merge next && rm -rf other",
    ] {
        assert_ne!(evaluate(command), CONTAINED, "{command}");
    }
    std::fs::remove_dir_all(base).unwrap();
}
