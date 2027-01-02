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

/// Folders removed when the test ends, passed or not.
struct Removed([PathBuf; 2]);

impl Drop for Removed {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = std::fs::remove_dir_all(folder);
        }
    }
}

/// A live GnuPG lock is two names of one file in one folder and holds no key.
/// A name that only looks like a lock, or a lock with a name elsewhere, counts.
#[test]
fn a_gnupg_lock_hides_no_second_name() {
    use crate::shell_secret_read_links::no_credential_has_a_second_name as proven;
    let ws = workspace("protected-lock", true).canonicalize().unwrap();
    let home = guard_home("lock-home", &[]);
    let _removed = Removed([ws.clone(), home.clone()]);
    let store = home.join(".gnupg");
    std::fs::create_dir_all(&store).unwrap();
    let lock = store.join("pubring.kbx.lock");
    std::fs::write(&lock, "1\n").unwrap();
    std::fs::hard_link(&lock, store.join(".#lk0x1.example.1")).unwrap();
    let proven = || proven(&ws, Some(&home), std::time::Duration::from_secs(5));
    assert!(proven());
    // A lock left behind by a crash, renamed and moved below by a repair.
    std::fs::create_dir_all(store.join("old")).unwrap();
    for (kept, moved) in [
        ("pubring.db.lock.stale-1", ".#lk0x2.example.2.stale-1"),
        (".#lk0x3.example.3", "old/pubring.db.lock.bak-1"),
    ] {
        std::fs::write(store.join(kept), "1\n").unwrap();
        std::fs::hard_link(store.join(kept), store.join(moved)).unwrap();
        assert!(proven(), "{kept}");
    }
    // A key with a second name below is not one, whatever that is called.
    let key = store.join("secring.gpg");
    std::fs::write(&key, "SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::hard_link(&key, store.join("old/secring.lock.bak")).unwrap();
    assert!(!proven());
    std::fs::remove_file(key).unwrap();
    std::fs::remove_file(store.join("old/secring.lock.bak")).unwrap();
    for name in ["recovery.locked.key", "recovery.lock", "recovery.lock.bak"] {
        let key = store.join(name);
        std::fs::write(&key, "SYNTHETIC_MARKER_ONLY\n").unwrap();
        assert!(proven(), "{name}");
        let linked = ws.join("notes.txt");
        std::fs::hard_link(&key, &linked).unwrap();
        assert!(!proven(), "{name}");
        assert!(
            super::searches_a_linked_secret(
                &model("grep -rn marker ."),
                &ws,
                Some(home.to_str().unwrap())
            ),
            "{name}"
        );
        std::fs::remove_file(linked).unwrap();
        std::fs::remove_file(key).unwrap();
    }
}

/// A package tree too large to scan does not stop a search when no credential
/// has a second name. One that has keeps the stop, whether it is the
/// project's own or one of the home folder, and so does a proof that ran out
/// of time.
#[test]
fn a_large_project_is_searched_unless_a_credential_has_a_second_name() {
    use crate::shell_secret_read_links::no_credential_has_a_second_name as proven;
    use std::time::Duration;
    let ws = workspace("protected-large", true).canonicalize().unwrap();
    let home = guard_home("large-home", &[]);
    let _removed = Removed([ws.clone(), home.clone()]);
    std::fs::write(ws.join(".env"), "KEY=SYNTHETIC_MARKER_ONLY\n").unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "SYNTHETIC_MARKER_ONLY\n").unwrap();
    for folder in 0..21 {
        let package = ws.join(format!("node_modules/p{folder}"));
        std::fs::create_dir_all(&package).unwrap();
        for file in 0..1_000 {
            std::fs::write(package.join(format!("f{file}.js")), "").unwrap();
        }
    }
    let stops = |command: &str| {
        super::searches_a_linked_secret(&model(command), &ws, Some(home.to_str().unwrap()))
    };
    let searches = ["rg -n marker", "grep -rn marker ."];
    for command in searches {
        assert!(!stops(command), "{command}");
    }
    assert!(!proven(&ws, Some(&home), Duration::ZERO));
    for credential in [ws.join(".env"), home.join(".ssh/id_ed25519")] {
        let linked = ws.join("node_modules/p3/notes.txt");
        std::fs::hard_link(&credential, &linked).unwrap();
        for command in searches {
            assert!(stops(command), "{command} {}", credential.display());
        }
        std::fs::remove_file(linked).unwrap();
    }
    assert!(!stops("rg -n marker"));
}
