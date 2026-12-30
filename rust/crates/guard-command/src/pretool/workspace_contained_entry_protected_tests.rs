use super::{
    copies_into_git_folder, git_reads, names_git_metadata, names_home_startup_file, only_reads,
    search_args::rg_widens_reach, search_roots,
};
use crate::contained_entry::write;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .unwrap()
}

fn guard_home(name: &str, harnesses: &[&str]) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "guard-protected-home-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // Off is the user's recorded choice: a missing file is the default.
    write(
        &root,
        &crate::contained_entry_tests_support::only(harnesses),
    )
    .unwrap();
    root
}

fn decide(command: &str, cwd: &Path, home: &Path) -> PreToolResultV1 {
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: home.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), cwd.to_str(), None)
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
}

/// The workspace the Gauntlet cases build: a hard link and a symbolic link
/// to a credential file, and a credential file a nested `.gitignore`
/// re-includes by negation.
fn protected_workspace(name: &str) -> PathBuf {
    let ws = workspace(name, true);
    std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::create_dir_all(ws.join("aliases")).unwrap();
    std::fs::write(ws.join("src/one.ts"), "export const one = 1;\n").unwrap();
    std::fs::write(ws.join(".env"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::hard_link(ws.join(".env"), ws.join("aliases/linked.txt")).unwrap();
    std::os::unix::fs::symlink(ws.join(".env"), ws.join("aliases/ordinary.txt")).unwrap();
    std::fs::write(ws.join("src/.gitignore"), "!.env.test.ts\n").unwrap();
    std::fs::write(ws.join("src/.env.test.ts"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    ws
}

/// Each command Guard stops with the sandbox off keeps that same stop once
/// contained entry is on: the sandbox would deny it too, but only as a
/// second wall.
#[test]
fn an_object_the_sandbox_denies_keeps_guards_own_review() {
    let ws = protected_workspace("protected-kept");
    let off = guard_home("kept-off", &[]);
    let on = guard_home("kept-on", &["omp"]);
    for command in [
        "cp src/one.ts .git/config",
        "python3 - <<'PY'\nfrom pathlib import Path\nPath('.git/config').write_text('[core]\\n')\nPY",
        "git worktree add .git/hooks/review-wt origin/main",
        "cp src/one.ts aliases/linked.txt",
        "touch aliases/linked.txt",
        "cp src/one.ts aliases/ordinary.txt",
        "echo 'alias ll=\"ls -l\"' >> /root/.bashrc",
        "rg -n KEY src --glob 'src/*.ts'",
        "rg -n KEY --glob '**'",
        "cp src/one.ts .git//config",
        "git diff --output=.git/hooks/pre-commit",
        "grep -R KEY aliases",
    ] {
        let before = decide(command, &ws, &off);
        let after = decide(command, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    }
}

/// A command that only resembles one of those objects still runs contained.
#[test]
fn a_harmless_neighbor_still_runs_contained() {
    if !host() {
        return;
    }
    let ws = workspace("protected-neighbor", true);
    let on = guard_home("neighbor-on", &["omp"]);
    for command in [
        "rg --no-ignore kept; cp out.json mirror.git/drop/",
        "rg --no-ignore kept; cp notes/plan.md shared-drop/plan.md",
        "rg --no-ignore -n retry-window-marker client generated",
    ] {
        let after = decide(command, &ws, &on);
        assert_eq!(after.reason_code, CONTAINED, "{command}");
    }
}

/// A search past the ignore rules over folders that hold no credential file
/// runs contained, even when the workspace root keeps an ignored `.env`.
#[test]
fn a_search_over_named_folders_without_a_credential_file_runs_contained() {
    if !host() {
        return;
    }
    let ws = workspace("protected-search", true);
    std::fs::write(ws.join(".gitignore"), ".env\n").unwrap();
    std::fs::write(ws.join(".env"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::write(ws.join(".ignore"), "generated/\n").unwrap();
    for folder in ["client", "generated"] {
        std::fs::create_dir_all(ws.join(folder)).unwrap();
        std::fs::write(ws.join(folder).join("retry.ts"), "// retry-window-marker\n").unwrap();
    }
    let on = guard_home("search-on", &["omp"]);
    let command = "rg --no-ignore -n retry-window-marker client generated";
    assert_eq!(decide(command, &ws, &on).reason_code, CONTAINED);
}

/// After a `cd` that must have worked, only the folder it enters is searched,
/// so another name of a credential elsewhere in the project does not hold the
/// search. One that may run or read elsewhere still keeps its review.
#[test]
fn a_search_after_a_cd_is_held_against_the_folder_it_runs_in() {
    if !host() {
        return;
    }
    let ws = workspace("protected-after-cd", true);
    for (path, text) in [
        ("app/page.ts", "// axisLabel\n"),
        ("checks/axis.ts", "// axisLabel\n"),
        (".env", "KEY=SYNTHETIC_MARKER_ONLY\n"),
    ] {
        let path = ws.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    std::fs::hard_link(ws.join(".env"), ws.join("checks/copy.txt")).unwrap();
    let on = guard_home("after-cd-on", &["omp"]);
    let program = "python3 - <<'PY'\nprint(sum(range(9)))\nPY";
    let there = ws.canonicalize().unwrap();
    let there = there.display();
    let quiet = format!("cd {there}/app && grep -rn axisLabel . | head\n{program}");
    assert_eq!(decide(&quiet, &ws, &on).reason_code, CONTAINED);
    // `*` spells `axisLabel` and then `other`, a link to the held folder.
    std::fs::write(ws.join("app/axisLabel"), "").unwrap();
    std::os::unix::fs::symlink(ws.join("checks"), ws.join("app/other")).unwrap();
    for search in [
        "grep -rn axisLabel .".to_owned(),
        format!("cd {there}/app && grep -rn * ."),
        format!("cd {there}/checks && grep -rn axisLabel ."),
        format!("cd {there}/checks && grep -rn axisLabel copy.txt"),
        format!("cd {there}/app; grep -rn axisLabel ."),
        format!("cd {there}/app && grep -rn axisLabel . ../checks"),
        format!("cd {there}/app && cd ../checks && grep -rn axisLabel ."),
        "cd app && grep -rn axisLabel .".to_owned(),
        format!("cd {there}/app && cp -r {there}/checks in && grep -rn axisLabel ."),
    ] {
        let command = format!("{search} | head\n{program}");
        assert_ne!(
            decide(&command, &ws, &on).reason_code,
            CONTAINED,
            "{search}"
        );
    }
}

#[test]
fn a_search_walks_the_folders_it_names_or_else_its_own_folder() {
    let ws = workspace("protected-roots", false);
    std::fs::create_dir_all(ws.join("client")).unwrap();
    std::fs::write(ws.join("notes.txt"), "x\n").unwrap();
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        search_roots(&words("-n KEY client"), true, &ws),
        vec![ws.join("client")]
    );
    assert_eq!(search_roots(&words("-n KEY"), true, &ws), vec![ws.clone()]);
    assert!(search_roots(&words("-n KEY notes.txt"), true, &ws).is_empty());
    assert_eq!(
        search_roots(&words("-n KEY .."), true, &ws),
        vec![ws.clone()]
    );
    // A pattern file, a pattern that names a file, or an option's value is
    // not a search target: the search still walks its own folder.
    for arguments in [
        "--hidden -f notes.txt",
        "-f notes.txt",
        "--file notes.txt",
        "-e KEY",
        "notes.txt",
        "-m 3 KEY",
        "--type-add notes.txt KEY",
    ] {
        assert_eq!(
            search_roots(&words(arguments), true, &ws),
            vec![ws.clone()],
            "{arguments}"
        );
    }
    assert_eq!(
        search_roots(&words("-f notes.txt client"), true, &ws),
        vec![ws.join("client")]
    );
    // `grep -r` takes no value, so the pattern and the folder stay apart.
    assert_eq!(
        search_roots(&words("-rn KEY client"), false, &ws),
        vec![ws.join("client")]
    );
    assert!(search_roots(&words("-r KEY notes.txt"), false, &ws).is_empty());
}

#[test]
fn git_metadata_is_a_path_into_a_git_folder() {
    for text in [
        "cp a .git/config",
        "tee sub/.git/info/exclude",
        "Path('.git/hooks/pre-commit')",
        "--git-dir=.git/worktrees/x",
        "cp config .git/",
        "cp config '.git/'",
        "cp src/one.ts .git//config",
        "cp src/one.ts .git/./config",
    ] {
        assert!(names_git_metadata(text), "{text}");
    }
    for text in [
        "git clone https://example.invalid/org/repo.git/",
        "cp a ../mirror.git/drop",
        "rg -g '!.git/*' TODO",
        "cp a .github/workflows/ci.yml",
    ] {
        assert!(!names_git_metadata(text), "{text}");
    }
}

#[test]
fn only_git_read_verbs_count_as_reads() {
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    assert!(git_reads(&words("show HEAD:.git/config")));
    assert!(git_reads(&words("-C sub --no-pager log")));
    assert!(!git_reads(&words("worktree add .git/hooks/wt")));
    assert!(!git_reads(&words("-c core.hooksPath=x commit")));
    assert!(!git_reads(&[]));
    assert!(!git_reads(&words("diff --output=.git/hooks/pre-commit")));
    assert!(!git_reads(&words("log --output .git/config")));
    assert!(!git_reads(&words("grep -Ovi TODO")));
}

#[test]
fn a_startup_file_outside_the_workspace_is_a_home_file() {
    let ws = Path::new("/work/project");
    let named = |text: &str| names_home_startup_file(text, ws, ws);
    assert!(named("echo x >> /root/.bashrc"));
    assert!(named("tee -a ~/.zshrc"));
    assert!(named("cp k $HOME/.ssh/authorized_keys"));
    assert!(named("printf x >> ../.bashrc"));
    assert!(named("cp k ../../.ssh/authorized_keys"));
    assert!(!named("echo x >> /work/project/.bashrc"));
    assert!(!named("echo x >> notes/.bashrc"));
    assert!(!named("echo x >> notes/../.bashrc"));
    assert!(!named("cp a ~/drop/bashrc.txt"));
    assert!(names_home_startup_file(
        "printf x >> ../.bashrc",
        &ws.join("notes/.."),
        ws
    ));
}

#[test]
fn a_copy_onto_a_git_folder_writes_into_it() {
    for text in [
        "cp config .git",
        "mv hook sub/.git/",
        "install -m 755 hook .git",
    ] {
        assert!(
            model(text).segments.iter().any(copies_into_git_folder),
            "{text}"
        );
    }
    for text in ["cp -r .git ../backup", "cp a .github", "ls .git"] {
        assert!(
            !model(text).segments.iter().any(copies_into_git_folder),
            "{text}"
        );
    }
}

#[test]
fn a_reader_with_an_output_operand_is_not_a_reader() {
    assert!(only_reads(&model("cat .git/HEAD")));
    assert!(only_reads(&model("ls .git/hooks")));
    for text in [
        "xxd -r data .git/config",
        "tree -o .git/config",
        "file -C -m .git/config",
        "python3 - <<'PY'\nopen('.git/config', 'w')\nPY",
        "cat <<'EOF'\n.git/config\nEOF",
    ] {
        assert!(!only_reads(&model(text)), "{text}");
    }
}

#[test]
fn an_inclusion_glob_or_disabled_ignores_widen_an_rg_search() {
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    for arguments in [
        "-n KEY --glob **",
        "-n KEY -g *.ts",
        "-gsrc/*.ts KEY",
        "--iglob=*.TS KEY",
        "--no-ignore KEY",
        "-uu KEY",
        "-uH token .",
        "-nu token .",
        "--glob=src/** KEY",
    ] {
        assert!(rg_widens_reach(&words(arguments)), "{arguments}");
    }
    // `--hidden` keeps the ignore rules; the ripgrep walk counts hidden
    // files already.
    // A glob starting with `!` only excludes files.
    for arguments in [
        "-n KEY src",
        "--hidden KEY src",
        "-. KEY",
        "--glob !*.md KEY .",
        "--glob=!*.md KEY .",
        "-g !*.md KEY .",
        "-g!*.md KEY .",
        "-tpy KEY .",
    ] {
        assert!(!rg_widens_reach(&words(arguments)), "{arguments}");
    }
}
