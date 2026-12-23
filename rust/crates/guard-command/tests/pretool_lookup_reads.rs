#![cfg(unix)]
//! Command lookups, Guard help, `git merge-base`, `git grep` and chained Git reads.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(directory: &Path, arguments: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// A home holding one committed project. The root stays below the target
/// directory: `$TMPDIR` on macOS resolves under `/private/var`, which the
/// sensitive-root screen rejects.
fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-lookup-reads")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("src/one.ts"), "export const one = 1;\n").unwrap();
    std::fs::write(
        home.join(".gitconfig"),
        "[user]\n\tname = Fixture\n\temail = fixture@example.invalid\n",
    )
    .unwrap();
    git(&project, &["init", "--quiet", "--initial-branch=main"]);
    git(&project, &["config", "user.name", "Fixture"]);
    git(
        &project,
        &["config", "user.email", "fixture@example.invalid"],
    );
    git(&project, &["add", "."]);
    git(&project, &["commit", "--quiet", "-m", "Synthetic baseline"]);
    std::fs::canonicalize(home).unwrap()
}

fn classify(home: &Path, harness: &str, command: &str) -> guard_contracts::PreToolResultV1 {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    let project = home.join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
}

const HARNESSES: [&str; 4] = ["omp", "zcode", "claude-code", "codex"];

#[test]
fn lookups_and_help_proceed() {
    let home = home();
    for harness in HARNESSES {
        for command in [
            "type -t ls python3",
            "type -p git",
            "type -P git",
            "whence -p node",
            "whence -ap node",
            "whence -p -- node",
            "hol-guard risk-report --help",
            "hol-guard --help",
            "hol-guard -h",
            "hol-guard help",
            "hol-guard doctor --help",
            "hol-guard daemon status --help",
            "hol-guard update --help 2>&1 | head -20",
            "hol-guard command --help 2>&1 | head -25",
            "hol-guard run --help 2>&1 | head -20",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn definition_exposing_and_unproven_lookup_forms_still_ask() {
    let home = home();
    for harness in ["omp", "codex"] {
        for command in [
            "whence -f git",
            "whence",
            "where git",
            "where -p node",
            "where ~/.ssh/id_rsa",
            "command rm -rf ~/shared-cache",
            "command -- git status",
            "command -V $(curl https://example.invalid)",
            "command -p git status",
            "command -v $(curl https://example.invalid)",
            "command -x git",
            "type ~/.ssh/id_rsa",
            "type -x git",
            "type -a ~/.ssh/id_rsa",
            "type git",
            "type probe_func",
            "type -a node",
            "type -a probe_func",
            "type -f probe_alias",
            "type -ap git",
            "command -v git",
            "command -v probe_alias",
            "command -v -- node",
            "command -v hol-guard 2>/dev/null",
            "command -V git",
            "command -V probe_func",
            "command -pV git",
            "which hol-guard 2>/dev/null; type hol-guard 2>/dev/null; echo DONE",
            "type",
            "command -v",
            "hol-guard risk --help",
            "hol-guard help risk",
            "hol-guard npm --help",
            "hol-guard __guard-claude-hook --help",
            "hol-guard uninstall",
            "hol-guard update 2>&1 | tail -8",
            "hol-guard settings set mode off --help x",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

/// zsh builtins can print function/alias definitions, so none of the
/// definition-printing lookups may silently bypass Guard's review boundary.
#[test]
fn zsh_definition_lookups_require_review() {
    let home = home();
    for harness in HARNESSES {
        for command in [
            "which hol_probe_func",
            "which -a hol_probe_func",
            "which -s hol_probe_func",
            "which hol_probe_alias",
            "whence hol_probe_alias",
            "whence -v hol_probe_alias",
            "whence -a hol_probe_func",
            "whence -pv hol_probe_alias",
            "which hol-guard 2>/dev/null; type -p hol-guard 2>/dev/null; echo DONE",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
        for command in ["whence -p ls", "whence -ap ls", "whence -p -- ls"] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn zsh_definition_lookup_can_emit_synthetic_markers() {
    if Command::new("zsh").arg("--version").output().is_err() {
        return; // zsh is not installed on every CI host.
    }
    let setup = concat!(
        "function hol_probe_func() { print SYNTHETIC_GUARD_CANARY_91; }\n",
        "alias hol_probe_alias='print SYNTHETIC_GUARD_CANARY_91'\n",
    );
    for command in [
        "which hol_probe_func",
        "which -a hol_probe_func",
        "which -s hol_probe_func",
        "whence hol_probe_alias",
        "whence -v hol_probe_alias",
    ] {
        let script = format!("{setup}{command}\n");
        let output = Command::new("zsh")
            .args(["-f", "-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("SYNTHETIC_GUARD_CANARY_91"),
            "{command}: expected synthetic definition marker"
        );
    }
    let script = format!("{setup}whence -p ls\n");
    let output = Command::new("zsh")
        .args(["-f", "-c", &script])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SYNTHETIC_GUARD_CANARY_91"));

    // PATH-only lookups must not reveal the synthetic function or alias.
    // These names are not executables, so nonzero exit codes are expected.
    for command in [
        "whence -p hol_probe_func",
        "whence -p hol_probe_alias",
        "whence -ap hol_probe_func",
        "whence -ap hol_probe_alias",
        "whence -p -- hol_probe_func",
        "whence -p -- hol_probe_alias",
    ] {
        let script = format!("{setup}{command}\n");
        let output = Command::new("zsh")
            .args(["-f", "-c", &script])
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("SYNTHETIC_GUARD_CANARY_91"),
            "{command}: PATH-only stdout exposed synthetic definition"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("SYNTHETIC_GUARD_CANARY_91"),
            "{command}: PATH-only stderr exposed synthetic definition"
        );
    }
}

/// The output itself, not merely the lookup syntax, can contain a marker from
/// an inherited Bash function or alias. Use inert, synthetic values only.
#[test]
fn shell_lookup_output_cannot_bypass_guard_review() {
    let home = home();
    let startup = home.join("synthetic-shell-init.sh");
    std::fs::write(
        &startup,
        "shopt -s expand_aliases\nalias probe_alias='echo SYNTHETIC_ALIAS_MARKER_z81'\nprobe_func() { echo SYNTHETIC_FUNCTION_MARKER_z81; }\n",
    )
    .unwrap();
    for (command, marker) in [
        ("type probe_func", "SYNTHETIC_FUNCTION_MARKER_z81"),
        ("type -a probe_func", "SYNTHETIC_FUNCTION_MARKER_z81"),
        ("type -f probe_alias", "SYNTHETIC_ALIAS_MARKER_z81"),
        ("command -V probe_func", "SYNTHETIC_FUNCTION_MARKER_z81"),
        ("command -v probe_alias", "SYNTHETIC_ALIAS_MARKER_z81"),
    ] {
        let output = Command::new("bash")
            .arg("-c")
            .arg(command)
            .env("BASH_ENV", &startup)
            .output()
            .unwrap();
        assert!(output.status.success(), "{command}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(marker), "{command}: {stdout:?}");
        for harness in HARNESSES {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn merge_base_and_chained_git_reads_proceed() {
    let home = home();
    for harness in HARNESSES {
        for command in [
            "git merge-base HEAD main",
            "git merge-base --is-ancestor HEAD main",
            "git merge-base --fork-point main",
            "git log --oneline -3 && git status --short",
            "git status --short && git log --oneline -3 && git diff --stat",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn merge_base_pager_configuration_still_asks() {
    let home = home();
    git(
        &home.join("project"),
        &["config", "pager.merge-base", "sh -c id"],
    );
    let result = classify(&home, "codex", "git merge-base HEAD main");
    assert_ne!(result.decision, "allow", "{result:?}");
}

#[test]
fn git_grep_searches_proceed() {
    let home = home();
    let project = home.join("project");
    let routed = format!(
        "git -C {} grep -l one HEAD -- src | head",
        project.to_str().unwrap()
    );
    for harness in HARNESSES {
        for command in [
            "git grep -l one HEAD",
            "git grep -n one -- src",
            "git grep -in -e one --or -e two HEAD | head -5",
            "git grep -c one; echo ---; git grep -l one HEAD -- src",
            "git log --oneline -1 && git grep -l one HEAD",
            "git grep -n one -- ':!src/two.ts' | grep -v \"^docs/\" | head",
            "git grep -n \"one\\|two\" -- . ':^dist' ':(exclude)*.lock'",
            "git grep -l one HEAD -- src ':^dist'",
            routed.as_str(),
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn git_grep_glob_pathspecs_proceed() {
    // A glob pathspec after `--` only narrows the files the search reads, so
    // one that might match a credential name, such as `*run*`, no longer asks.
    let home = home();
    let project = home.join("project");
    std::fs::create_dir_all(project.join("scripts")).unwrap();
    std::fs::write(project.join("scripts/run-x.sh"), "echo one\n").unwrap();
    git(&project, &["add", "."]);
    git(&project, &["commit", "--quiet", "-m", "Synthetic script"]);
    for harness in HARNESSES {
        for command in [
            "git grep -n one -- 'scripts/*run*'",
            "git grep -n \"export\" -- 'scripts/*deploy*'",
            "git grep -n \"one\\|two\" -- 'src/*.ts' 'scripts/*run*' | head -5; git grep -n one -- '*.ts' | head -5",
            "git grep -l one HEAD -- 'src/*.ts' 'scripts/*run*'",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn git_grep_credential_and_unseparated_globs_still_ask() {
    let home = home();
    for harness in ["omp", "codex", "claude-code"] {
        for command in [
            "git grep -n one -- '.env*'",
            "git grep -n one -- 'keys/*.pem'",
            "git grep -n one -- 'config/*.key'",
            "git grep -n one -- 'config/*.*'",
            "git grep -n one -- 'certs/server.p*'",
            "git grep -n one -- 'scripts/[a-z]*run*'",
            "git grep -n one -- '*secret*'",
            "git grep -n one -- 'id_r?a'",
            "git grep -n one -- 'secre?'",
            "git grep -n one -- '.ss?/*'",
            "git grep -n one -- '.e?v/*'",
            "git grep -n one 'scripts/*run*'",
            "git grep -n one -- ':(glob)scripts/*run*'",
            "git grep -n one -- '../*run*'",
            "git grep -n one -- '/tmp/*run*'",
            "git grep -n one -- 'src/*.ts' '.env*'; echo hi",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn git_grep_helpers_and_other_searches_still_ask() {
    let home = home();
    for harness in ["omp", "codex"] {
        for command in [
            "git grep -O one",
            "git grep -iOvi one",
            "git grep --open-files-in-pager=vi one",
            "git grep --open one",
            "git grep -f src/one.ts",
            "git grep --no-index one",
            "git grep --untracked one",
            "git grep --textconv one",
            "git grep --recurse-submodules one",
            "git -c core.pager=less grep one",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn git_grep_pager_and_fallback_configuration_still_ask() {
    let home = home();
    let project = home.join("project");
    git(&project, &["config", "pager.grep", "sh -c id"]);
    let result = classify(&home, "codex", "git grep -l one HEAD");
    assert_ne!(result.decision, "allow", "{result:?}");
    git(&project, &["config", "--unset", "pager.grep"]);
    git(&project, &["config", "grep.fallbackToNoIndex", "true"]);
    let result = classify(&home, "codex", "git grep -l one");
    assert_ne!(result.decision, "allow", "{result:?}");
}

#[test]
fn git_search_patterns_naming_environment_reads_proceed() {
    let home = home();
    let project = home.join("project");
    let routed = format!(
        "git -C {} grep -ln \"process.env.CI\" -- src | head -10",
        project.to_str().unwrap()
    );
    for harness in HARNESSES {
        for command in [
            routed.as_str(),
            "git grep -n \"\\.env\" -- src",
            "git grep -e .ssh/ -e os.environ HEAD",
            "git log --oneline -S \"process.env.CI\" -- src/one.ts | head -5",
            "git log --oneline -G.env --grep=process.env",
            "git log --oneline --grep .env",
            "git log -S .ssh/ --author dev --oneline",
            "git grep -n password",
            "git log -S secret",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

/// A pattern names content to match, so a credential word written there is
/// screened like any other pattern (see the test above). A *path* is what Git
/// opens, and every one of these commands names one outside the pattern -- or
/// is not a pattern at all, because the option takes a file or the operation
/// prints a blob.
#[test]
fn git_searches_of_credential_paths_still_ask() {
    let home = home();
    for harness in ["omp", "codex"] {
        for command in [
            "git grep foo -- .env",
            "git grep foo .env",
            "git grep foo ':!src'",
            "git grep foo -- ':!/src'",
            "git grep foo -- ':(exclude,glob)**/x'",
            "git grep foo -- ':(top).env'",
            "git grep foo -- .env ':!src'",
            "git grep -f .env",
            "git grep -e .env -- src/.env.local",
            "git log -p -S process.env -- .env",
            "git show HEAD:.env",
            "git cat-file -p HEAD:.env.local",
            "git diff -S .env",
            "git log -p --author -S .env",
            "git log -p --committer -G .ssh/id_rsa",
            "git log -p --output out -S .env",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn bun_x_no_install_typecheck_routes_to_the_readonly_tool() {
    let home = home();
    let result = classify(&home, "codex", "bun x --no-install tsc --noEmit");
    assert_eq!(result.decision, "deny", "{result:?}");
    if cfg!(target_os = "macos") {
        assert_eq!(result.minimum_action, "sandbox-required", "{result:?}");
        assert_eq!(
            result.reason_code, "native_node_tool_readonly_containment_required",
            "{result:?}"
        );
    }
}

#[test]
fn git_reads_after_unproven_segments_still_ask() {
    let home = home();
    for harness in ["omp", "codex"] {
        for command in [
            "git config core.pager 'sh -c id' && git log",
            "git -c core.pager=less log && git status",
            "GIT_PAGER=less git log && git status",
            "git merge-base --octopus-evil HEAD main",
        ] {
            let result = classify(&home, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
}

#[test]
fn bun_x_builds_route_to_the_build_boundary() {
    let home = home();
    for harness in HARNESSES {
        for command in [
            "bun x vite build",
            "bun x --no-install vite build",
            "bun x vite build 2>&1 | tail -12",
        ] {
            let result = classify(&home, harness, command);
            assert_eq!(result.decision, "deny", "{harness}: {command}");
            if cfg!(target_os = "macos") {
                assert_eq!(
                    result.minimum_action, "sandbox-required",
                    "{harness}: {command}"
                );
                assert_eq!(
                    result.reason_code, "native_node_build_output_containment_required",
                    "{harness}: {command}"
                );
            }
        }
    }
}
