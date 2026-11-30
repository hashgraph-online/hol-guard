#![cfg(unix)]
//! Reads of a committed file in a Git checkout a tool keeps below a hidden
//! home directory: a harness's cached checkout under `~/.cache`, a plugin
//! manager's clone under `~/.local/share`, a framework that is itself the
//! checkout (`~/.oh-my-zsh`). The index is the proof; untracked files, hidden
//! names inside the checkout, store directories and dotfiles repositories
//! keep their review.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

const CACHE_CHECKOUT: &str = ".cache/suite-runner/trusted-main";
const FRAMEWORK: &str = ".shellkit";
const PLUGIN: &str = ".local/share/editor/lazy/outline";
const CONFIG_CHECKOUT: &str = ".config/editor";

fn root(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-home-checkout-reads")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(root.join("home/work/project/.git")).unwrap();
    root
}

fn git(home: &Path, repository: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(repository)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

/// A checkout at `relative` below `home` that tracks `tracked` and leaves
/// `untracked` out of its index.
fn checkout(home: &Path, relative: &str, tracked: &[(&str, &str)], untracked: &[(&str, &str)]) {
    let repository = home.join(relative);
    std::fs::create_dir_all(&repository).unwrap();
    git(home, &repository, &["init", "-q"]);
    for (path, contents) in tracked.iter().chain(untracked) {
        let file = repository.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, contents).unwrap();
    }
    let mut add = vec!["add", "--"];
    add.extend(tracked.iter().map(|(path, _)| *path));
    git(home, &repository, &add);
}

fn home(name: &str) -> PathBuf {
    let home = root(name).join("home");
    // A catalog larger than the small-document budget: the index alone
    // has to carry the proof for an ordinary name.
    let catalog = format!(
        "{{\"scenarios\": [{}]}}\n",
        vec!["{\"id\": \"case\"}"; 20_000].join(",")
    );
    checkout(
        &home,
        CACHE_CHECKOUT,
        &[
            ("ci/suite/scenarios.json", &catalog),
            ("ci/suite/README.md", "# Suite\n"),
            ("src/lib.rs", "pub fn run() {}\n"),
            ("config.json", "{\"retries\": 2}\n"),
            (".github/workflows/ci.yml", "name: ci\n"),
        ],
        &[("notes.txt", "draft\n"), ("build/out.txt", "built\n")],
    );
    checkout(
        &home,
        FRAMEWORK,
        &[
            ("shellkit.sh", "echo ready\n"),
            ("lib/prompt.sh", "PS1='> '\n"),
        ],
        &[],
    );
    checkout(
        &home,
        PLUGIN,
        &[("lua/outline/init.lua", "return {}\n")],
        &[],
    );
    checkout(&home, CONFIG_CHECKOUT, &[("init.lua", "vim = 1\n")], &[]);
    std::fs::canonicalize(home).unwrap()
}

fn action(home: &Path, harness: &str, command: &str) -> String {
    let cwd = home.join("work/project");
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

fn native_action(home: &Path, harness: &str, tool: &str, target: &str) -> String {
    let cwd = home.join("work/project");
    let path = home.join(target);
    let path = path.to_str().unwrap();
    let input = if tool == "read" {
        json!({"path": path})
    } else {
        json!({"file_path": path})
    };
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": tool, "tool_input": input}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
    .minimum_action
}

#[test]
fn committed_files_of_a_checkout_below_a_hidden_home_directory_read() {
    let home = home("allowed");
    let catalog = format!("~/{CACHE_CHECKOUT}/ci/suite/scenarios.json");
    let commands = [
        format!("jq '.scenarios|length' {catalog}"),
        format!("head -3 {catalog}"),
        format!("wc -l {catalog}"),
        format!("jq -r '.scenarios[0].id' {catalog} | head -1"),
        format!("cat ~/{CACHE_CHECKOUT}/ci/suite/README.md"),
        format!("sed -n '1,20p' ~/{CACHE_CHECKOUT}/src/lib.rs"),
        format!("grep -n run ~/{CACHE_CHECKOUT}/src/lib.rs"),
        format!("rg -n run ~/{CACHE_CHECKOUT}/src/lib.rs"),
        format!("cat ~/{CACHE_CHECKOUT}/config.json"),
        format!("cat ~/{FRAMEWORK}/shellkit.sh"),
        format!("head ~/{FRAMEWORK}/lib/prompt.sh"),
        format!("cat ~/{PLUGIN}/lua/outline/init.lua"),
        format!("cat {}/{CACHE_CHECKOUT}/src/lib.rs", home.display()),
    ];
    for harness in ["claude-code", "codex", "omp"] {
        for command in &commands {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
    for target in [
        format!("{CACHE_CHECKOUT}/ci/suite/scenarios.json"),
        format!("{FRAMEWORK}/shellkit.sh"),
    ] {
        assert_eq!(
            native_action(&home, "claude-code", "Read", &target),
            "allow",
            "Read {target}"
        );
        assert_eq!(
            native_action(&home, "omp", "read", &target),
            "allow",
            "read {target}"
        );
    }
}

#[test]
fn files_the_checkout_does_not_vouch_for_keep_review() {
    let home = home("reviewed");
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            // Untracked and built files are not the repository's content.
            format!("cat ~/{CACHE_CHECKOUT}/notes.txt"),
            format!("cat ~/{CACHE_CHECKOUT}/build/out.txt"),
            // The administrative tree and the checkout's own hidden folders.
            format!("cat ~/{CACHE_CHECKOUT}/.git/config"),
            format!("cat ~/{CACHE_CHECKOUT}/.github/workflows/ci.yml"),
            // A checkout inside a store directory keeps the store's rule.
            format!("cat ~/{CONFIG_CHECKOUT}/init.lua"),
        ] {
            assert_ne!(
                action(&home, harness, &command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_dotfiles_repository_at_home_vouches_for_nothing() {
    let home = root("dotfiles").join("home");
    std::fs::create_dir_all(home.join(".cache/tool")).unwrap();
    std::fs::write(home.join(".cache/tool/state.json"), "{}\n").unwrap();
    git(&home, &home, &["init", "-q"]);
    git(&home, &home, &["add", "--", ".cache/tool/state.json"]);
    let home = std::fs::canonicalize(home).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert_ne!(
            action(&home, harness, "cat ~/.cache/tool/state.json"),
            "allow",
            "{harness}"
        );
    }
}

#[test]
fn a_dotfiles_repository_below_a_hidden_folder_keeps_review_for_a_profile_holding_a_token() {
    let home = root("hidden-dotfiles").join("home");
    // Assembled at run time so the source holds no token-shaped literal.
    let token = ["gh", "p_", "Q7mZr2Lx9VbN", "4cTe8WkPy1Hs", "6DfJa3Ug5RoM"].concat();
    let profile = format!("export GH_TOKEN={token}\n");
    checkout(
        &home,
        ".dotfiles",
        &[("zshrc", &profile), ("README.md", "# Dots\n")],
        &[],
    );
    let home = std::fs::canonicalize(home).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert_ne!(
            action(&home, harness, "cat ~/.dotfiles/zshrc"),
            "allow",
            "{harness}"
        );
        assert_eq!(
            action(&home, harness, "cat ~/.dotfiles/README.md"),
            "allow",
            "{harness}"
        );
    }
}

#[test]
fn a_large_tracked_file_is_scanned_whole_and_one_past_the_cap_keeps_review() {
    let home = root("large-dotfiles").join("home");
    // Assembled at run time so the source holds no token-shaped literal.
    let token = ["gh", "p_", "Q7mZr2Lx9VbN", "4cTe8WkPy1Hs", "6DfJa3Ug5RoM"].concat();
    let filler = "echo one two three four five six seven\n".repeat(8_000);
    // A shell history past the small-document budget with a token after
    // the first 256 KiB, kept under a name no other screen flags.
    let history = format!("{filler}export GH_TOKEN={token}\n");
    let clean = format!("{filler}echo done\n");
    let oversized = "echo one two three four five six seven\n".repeat(30_000);
    checkout(
        &home,
        ".local/share/dotkit",
        &[
            ("dot_history", &history),
            ("dot_aliases", &clean),
            ("dot_archive", &oversized),
        ],
        &[],
    );
    let home = std::fs::canonicalize(home).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for (file, expected) in [
            ("dot_history", false),
            ("dot_aliases", true),
            ("dot_archive", false),
        ] {
            let command = format!("cat ~/.local/share/dotkit/{file}");
            assert_eq!(
                action(&home, harness, &command) == "allow",
                expected,
                "{harness} {file}"
            );
        }
    }
}

#[test]
fn a_tracked_file_with_a_second_hard_link_keeps_review() {
    let home = home("hard-link");
    let repository = home.join(CACHE_CHECKOUT);
    std::fs::write(home.join("outside.txt"), "draft\n").unwrap();
    std::fs::hard_link(home.join("outside.txt"), repository.join("src/linked.rs")).unwrap();
    git(&home, &repository, &["add", "--", "src/linked.rs"]);
    for harness in ["claude-code", "codex", "omp"] {
        assert_ne!(
            action(
                &home,
                harness,
                &format!("cat ~/{CACHE_CHECKOUT}/src/linked.rs")
            ),
            "allow",
            "{harness}"
        );
    }
}

#[test]
fn tracked_build_output_keeps_review() {
    let home = root("tracked-build-output").join("home");
    checkout(
        &home,
        CACHE_CHECKOUT,
        &[
            ("dist/bundle.js", "ordinary output\n"),
            ("build/output.txt", "ordinary output\n"),
            ("nested/out/report.txt", "ordinary output\n"),
            ("src/lib.rs", "pub fn run() {}\n"),
        ],
        &[],
    );
    let home = std::fs::canonicalize(home).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for target in [
            "dist/bundle.js",
            "build/output.txt",
            "nested/out/report.txt",
        ] {
            let command = format!("cat ~/{CACHE_CHECKOUT}/{target}");
            assert_ne!(
                action(&home, harness, &command),
                "allow",
                "{harness}: {command}"
            );
        }
        assert_eq!(
            action(
                &home,
                harness,
                &format!("cat ~/{CACHE_CHECKOUT}/src/lib.rs")
            ),
            "allow",
            "{harness}"
        );
    }
    for target in [
        "dist/bundle.js",
        "build/output.txt",
        "nested/out/report.txt",
    ] {
        let path = format!("{CACHE_CHECKOUT}/{target}");
        assert_ne!(native_action(&home, "claude-code", "Read", &path), "allow");
        assert_ne!(native_action(&home, "omp", "read", &path), "allow");
    }
}
