//! `find . -name '*.pyc' -delete` (or `-exec rm -rf {} +` over `__pycache__`)
//! clears stale bytecode before a test run.
//!
//! The removal is the one `rm -f` of each file makes, so it runs in the
//! workspace sandbox instead of stopping for review. A walk that can reach
//! anything but regenerated names, or that starts outside the workspace,
//! keeps the review.
#![cfg(unix)]
use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const CONTAINED: &str = "native_workspace_containment_required";

fn verdict(home: &std::path::Path, cwd: &std::path::Path, command: &str) -> (String, String) {
    let controls = local_admin_controls(Vec::new());
    let result = evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn deleting_bytecode_by_name_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard find delete {}", std::process::id()));
    // A run killed before its cleanup leaves the fixture behind.
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [&home, &repository, &repository.join("pkg/__pycache__")] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    std::fs::write(repository.join("pkg/app.py"), "VALUE = 1\n").unwrap();
    std::fs::write(repository.join("pkg/__pycache__/app.cpython-312.pyc"), "x").unwrap();
    std::fs::write(
        repository.join(".gitignore"),
        "__pycache__/\n.pytest_cache/\n",
    )
    .unwrap();

    for command in [
        "find . -name '*.pyc' -delete",
        "find . -type d -name __pycache__ -delete",
        "find pkg -name '*.pyc' -delete",
        "find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete",
        "git status --short && find . -name '*.pyc' -delete && git status --short",
        // `-exec rm` over the same names, recursive only for cache directories.
        "find . -type d -name __pycache__ -exec rm -rf {} +",
        "find . -name __pycache__ -type d -exec rm -rf {} +",
        "find . -name '*.pyc' -exec rm -f {} +",
        "find . -name '*.pyc' -exec rm {} \\;",
        "find . -type d -name .pytest_cache -exec rm -r {} +",
    ] {
        assert_eq!(
            verdict(&home, &repository, command),
            ("sandbox-required".to_owned(), CONTAINED.to_owned()),
            "{command}"
        );
    }
    // A relative root that passes through a link walks a directory outside
    // the workspace.
    let outside = root.join("outside/pkg");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("app.pyc"), "x").unwrap();
    std::os::unix::fs::symlink(root.join("outside"), repository.join("linked")).unwrap();
    for command in [
        "find linked/pkg -name '*.pyc' -delete",
        "find linked -name '*.pyc' -delete",
        "find . -name '*.py' -delete",
        "find . -delete",
        "find / -name '*.pyc' -delete",
        "find .. -name '*.pyc' -delete",
        "find ~ -name '*.pyc' -delete",
        "find -L . -name '*.pyc' -delete",
        "find linked -type d -name __pycache__ -exec rm -rf {} +",
        "find . -exec rm -rf {} +",
        "find . -name '*.py' -exec rm -f {} +",
        "find . -name '*.pyc' -exec rm -rf {} +",
        "find . -name '*.pyc' -exec rm -f {} + -exec rm -rf pkg \\;",
        "find / -type d -name __pycache__ -exec rm -rf {} +",
    ] {
        assert_ne!(
            verdict(&home, &repository, command).1,
            CONTAINED,
            "{command}"
        );
    }
}

#[test]
fn a_recursive_cache_removal_that_could_take_kept_files_is_reviewed() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard find rm kept {}", std::process::id()));
    // A run killed before its cleanup leaves the fixture behind.
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [
        &home,
        &repository.join("src"),
        &repository.join("pkg/__pycache__"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    std::fs::write(repository.join("src/app.py"), "VALUE = 1\n").unwrap();
    std::fs::write(repository.join(".gitignore"), "__pycache__/\n").unwrap();
    std::fs::write(repository.join("pkg/__pycache__/app.cpython-312.pyc"), "x").unwrap();
    let clean = "find . -type d -name __pycache__ -exec rm -rf {} +";
    assert_eq!(
        verdict(&home, &repository, clean),
        ("sandbox-required".to_owned(), CONTAINED.to_owned())
    );
    // An earlier command can move work under a cache name first.
    assert_ne!(
        verdict(
            &home,
            &repository,
            &format!("mv src __pycache__ && {clean}")
        )
        .1,
        CONTAINED
    );
    // Untracked work in a cache folder no ignore rule covers.
    std::fs::create_dir_all(repository.join("lib/.pytest_cache")).unwrap();
    std::fs::write(repository.join("lib/.pytest_cache/notes.txt"), "keep\n").unwrap();
    let pytest_cache = "find . -type d -name .pytest_cache -exec rm -rf {} +";
    assert_ne!(verdict(&home, &repository, pytest_cache).1, CONTAINED);
    std::fs::remove_dir_all(repository.join("lib")).unwrap();
    assert_eq!(verdict(&home, &repository, pytest_cache).1, CONTAINED);
    // `find` walks into a nested repository, whose files the workspace
    // listing does not show. Its own Git answers for them: an untracked file
    // in a cache folder it does not ignore is kept work.
    let nested = repository.join("nested");
    git(&home, &repository, &["init", "--quiet", "nested"]);
    std::fs::create_dir_all(nested.join("__pycache__")).unwrap();
    std::fs::write(nested.join("__pycache__/notes.txt"), "keep\n").unwrap();
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    // Even one the workspace ignores.
    std::fs::write(repository.join(".gitignore"), "__pycache__/\nnested/\n").unwrap();
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    // Once its own rules ignore the cache, the walk takes nothing it keeps.
    std::fs::write(nested.join(".gitignore"), "__pycache__/\n").unwrap();
    assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    // Its configuration must start no program, as the workspace's must not.
    git(&home, &nested, &["config", "core.fsmonitor", "true"]);
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    git(&home, &nested, &["config", "--unset", "core.fsmonitor"]);
    assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    // A repository inside the nested one is not proved.
    git(&home, &nested, &["init", "--quiet", "deeper"]);
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    std::fs::remove_dir_all(nested.join("deeper")).unwrap();
    // A repository whose `.git` is a gitfile, as a linked worktree's is, is
    // proved the same way.
    let separate = root.join("separate-git-dir");
    git(
        &home,
        &repository,
        &[
            "init",
            "--quiet",
            "--separate-git-dir",
            separate.to_str().unwrap(),
            "linked",
        ],
    );
    assert!(repository.join("linked/.git").is_file());
    assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    std::fs::create_dir_all(repository.join("linked/__pycache__")).unwrap();
    std::fs::write(repository.join("linked/__pycache__/notes.txt"), "keep\n").unwrap();
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    std::fs::remove_dir_all(repository.join("linked")).unwrap();
    // A repository inside a cache-named folder the workspace ignores is
    // removed with that folder, so its own clean listing proves nothing.
    let cached = repository.join("pkg/__pycache__/project");
    std::fs::create_dir_all(&cached).unwrap();
    git(&home, &cached, &["init", "--quiet"]);
    std::fs::write(cached.join("app.py"), "VALUE = 1\n").unwrap();
    git(&home, &cached, &["add", "app.py"]);
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    std::fs::remove_dir_all(&cached).unwrap();
    assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    // More nested repositories than the proof checks keep the review.
    for index in 0..5 {
        git(
            &home,
            &repository,
            &["init", "--quiet", &format!("many/{index}")],
        );
    }
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    std::fs::remove_dir_all(repository.join("many")).unwrap();
    std::fs::remove_dir_all(&nested).unwrap();
    // An ignored folder that is no repository is fine.
    std::fs::create_dir_all(repository.join("nested/__pycache__")).unwrap();
    std::fs::write(repository.join("nested/__pycache__/m.pyc"), "x").unwrap();
    assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    // Git can collapse an entire untracked or ignored parent directory.
    // A repository beneath it owns its own cache files independently.
    for parent in ["untracked-parent", "nested/ignored-parent"] {
        let inner = repository.join(parent).join("project");
        std::fs::create_dir_all(inner.join("__pycache__")).unwrap();
        git(&home, &inner, &["init", "--quiet"]);
        std::fs::write(inner.join("__pycache__/kept.txt"), "keep\n").unwrap();
        git(&home, &inner, &["add", "-f", "__pycache__/kept.txt"]);
        assert_ne!(verdict(&home, &repository, clean).1, CONTAINED, "{parent}");
        let inner_root = format!(
            "find {parent}/project/__pycache__ -type d -name __pycache__ -exec rm -rf {{}} +"
        );
        assert_ne!(
            verdict(&home, &repository, &inner_root).1,
            CONTAINED,
            "{parent}"
        );
        std::fs::remove_dir_all(repository.join(parent)).unwrap();
        assert_eq!(verdict(&home, &repository, clean).1, CONTAINED);
    }
    let gitlink = "160000,0123456789abcdef0123456789abcdef01234567,vendor";
    git(
        &home,
        &repository,
        &["update-index", "--add", "--cacheinfo", gitlink],
    );
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    // A walk rooted below a gitlink must not rely on the outer index.
    std::fs::create_dir_all(repository.join("vendor/pkg/__pycache__")).unwrap();
    std::fs::write(repository.join("vendor/pkg/__pycache__/kept.txt"), "keep\n").unwrap();
    assert_ne!(
        verdict(
            &home,
            &repository,
            "find vendor/pkg/__pycache__ -type d -name __pycache__ -exec rm -rf {} +"
        )
        .1,
        CONTAINED
    );
    std::fs::remove_dir_all(repository.join("vendor")).unwrap();
    git(&home, &repository, &["rm", "--cached", "--quiet", "vendor"]);
    // A root named like a cache is a match too, removed whole.
    let cache_root = "find pkg/__pycache__ -type d -name __pycache__ -exec rm -rf {} +";
    assert_eq!(verdict(&home, &repository, cache_root).1, CONTAINED);
    // A file Git tracks under a cache name, even an ignored one.
    std::fs::write(repository.join("pkg/__pycache__/kept.txt"), "keep\n").unwrap();
    git(
        &home,
        &repository,
        &["add", "-f", "pkg/__pycache__/kept.txt"],
    );
    assert_ne!(verdict(&home, &repository, clean).1, CONTAINED);
    assert_ne!(verdict(&home, &repository, cache_root).1, CONTAINED);
}

/// The contained run asks for a second receipt from the agent's own shell,
/// whose environment the harness fills for every command. Oh My Pi exports
/// `GIT_SEQUENCE_EDITOR` and `SSH_ASKPASS` there. Neither changes what `find`
/// removes, so the cache proof still holds and both receipts agree. A
/// variable that moves the repository Git reads still keeps the review.
#[test]
fn an_agent_shell_git_editor_variable_keeps_the_cache_removal_contained() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("guard find rm shell env {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let repository = root.join("repository");
    for directory in [
        &home,
        &repository.join("src"),
        &repository.join("pkg/__pycache__"),
    ] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let home = home.canonicalize().unwrap();
    let repository = repository.canonicalize().unwrap();
    git(&home, &repository, &["init", "--quiet"]);
    std::fs::write(repository.join("src/app.py"), "VALUE = 1\n").unwrap();
    std::fs::write(repository.join(".gitignore"), "__pycache__/\n").unwrap();
    std::fs::write(repository.join("pkg/__pycache__/app.cpython-312.pyc"), "x").unwrap();
    let verdict = |names: &[&str]| {
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
            environment_names: ["HOME", "PATH"]
                .iter()
                .chain(names)
                .map(|name| (*name).to_owned())
                .collect(),
            environment_digest: "0".repeat(64),
            home: Some(home.to_str().unwrap().to_owned()),
            ..Default::default()
        };
        let controls = local_admin_controls(Vec::new());
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {
                "command": "find . -type d -name __pycache__ -exec rm -rf {} +"
            }}),
            Some(&controls),
            None,
            guard_command::pretool::PathContext {
                literal_words: &[],
                guard_home: None,
                home_dir: home.to_str(),
                cwd: repository.to_str(),
                cdpath_unset: false,
                rustup_override_absent: false,
                go_toolchain_inert: false,
                cargo_config_inert: false,
                cargo_compiler_inert: false,
                npm_config_inert: false,
                pip_config_inert: false,
                python_environment_inert: false,
                perl_environment_inert: false,
                shell_home_matches: false,
                ripgrep_config_absent: false,
                gem_config_absent: false,
                http_config_absent: false,
                openssl_config_absent: false,
                ffreport_absent: false,
                psql_environment: Default::default(),
                creates_nothing: false,
            },
            Some(&environment),
        );
        (result.minimum_action, result.reason_code)
    };
    let contained = ("sandbox-required".to_owned(), CONTAINED.to_owned());
    assert_eq!(verdict(&[]), contained);
    assert_eq!(
        verdict(&[
            "GIT_EDITOR",
            "GIT_SEQUENCE_EDITOR",
            "GIT_TERMINAL_PROMPT",
            "SSH_ASKPASS"
        ]),
        contained
    );
    assert_ne!(verdict(&["GIT_DIR"]).1, CONTAINED);
}
