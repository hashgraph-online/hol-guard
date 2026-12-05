use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

#[test]
fn pager_checks_follow_the_actual_subcommand_and_global_override() {
    let root = std::env::temp_dir().join(format!("guard-git-pager-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    let config = repository.join(".git/config");
    let enabled = github_controls("enabled");
    for (settings, command, expected) in [
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git status --short",
            "allow",
        ),
        (
            "[pager]\nlog = ./synthetic-never-execute\n",
            "git status --short",
            "allow",
        ),
        (
            "[pager]\nstatus = ./synthetic-never-execute\n",
            "git status --short",
            "deny",
        ),
        ("[pager]\nstatus = true\n", "git status --short", "deny"),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nstatus = true\n",
            "git status --short",
            "deny",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nstatus = false\n",
            "git status --short",
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nstatus = cat\n",
            "git status --short",
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git --no-pager diff --no-ext-diff --no-textconv",
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git -P diff --no-ext-diff --no-textconv",
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git diff --no-ext-diff --no-textconv -- -P",
            "deny",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git diff --no-ext-diff --no-textconv",
            "deny",
        ),
        // A read that starts no helper does not need the probe in a chain.
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nlog = false\n",
            "git log --oneline -1 && git rev-parse HEAD",
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n",
            "git rev-parse HEAD; git log --oneline -1",
            "deny",
        ),
    ] {
        std::fs::write(&config, settings).unwrap();
        for harness in ["omp", "zcode"] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                Some(&enabled),
                None,
                home.to_str(),
                repository.to_str(),
            );
            assert_eq!(
                result.decision, expected,
                "{harness}: {command}: {settings}"
            );
        }
    }
    std::fs::write(&config, "[pager]\nstatus = true\n").unwrap();
    let context = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into(), "GIT_PAGER".into()],
        environment_digest: "0".repeat(64),
        home: None,
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    for (command, expected) in [
        ("git status --short", "deny"),
        ("git --no-pager status --short", "allow"),
    ] {
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&enabled),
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
            Some(&context),
        );
        assert_eq!(result.decision, expected, "{command}: inherited pager");
    }
    for (settings, pager_disabled, expected) in [
        (
            "[pager]\nstatus = ./synthetic-never-execute\n",
            true,
            "deny",
        ),
        ("[pager]\nstatus = cat\n", false, "allow"),
        ("[core]\npager = cat\n", false, "allow"),
    ] {
        std::fs::write(&config, settings).unwrap();
        let mut caller = context.clone();
        caller.environment_names = vec!["GIT_CONFIG_NOSYSTEM".into(), "PAGER".into()];
        caller.pager_disabled = pager_disabled;
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":"git status --short"}}),
            Some(&enabled),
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
            Some(&caller),
        );
        assert_eq!(result.decision, expected, "PAGER override: {settings}");
    }
    for (settings, git_pager_disabled, pager_disabled, expected) in [
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nstatus = true\n",
            true,
            false,
            "allow",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nstatus = true\n",
            false,
            true,
            "deny",
        ),
        ("[pager]\nstatus = true\n", false, true, "allow"),
    ] {
        std::fs::write(&config, settings).unwrap();
        let mut caller = context.clone();
        caller.environment_names = vec![
            "GIT_CONFIG_NOSYSTEM".into(),
            if git_pager_disabled {
                "GIT_PAGER"
            } else {
                "PAGER"
            }
            .into(),
        ];
        caller.git_pager_disabled = git_pager_disabled;
        caller.pager_disabled = pager_disabled;
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":"git status --short"}}),
            Some(&enabled),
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
            Some(&caller),
        );
        assert_eq!(
            result.decision, expected,
            "disabled pager precedence: {settings}: {} / {}",
            result.reason_code, result.reason
        );
    }
}

#[test]
fn empty_git_pager_overrides_a_custom_pager_variable() {
    let root = std::env::temp_dir().join(format!("guard-git-empty-pager-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    std::fs::write(repository.join(".git/config"), "[pager]\nstatus = true\n").unwrap();
    let enabled = github_controls("enabled");
    // GIT_PAGER="" (no pager) is present in the environment alongside PAGER=delta.
    let caller = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec![
            "GIT_CONFIG_NOSYSTEM".into(),
            "GIT_PAGER".into(),
            "PAGER".into(),
        ],
        environment_digest: "0".repeat(64),
        home: None,
        git_pager_disabled: true,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    let mut without_git_pager = caller.clone();
    without_git_pager
        .environment_names
        .retain(|name| name != "GIT_PAGER");
    without_git_pager.git_pager_disabled = false;
    for (context, expected) in [(&caller, "allow"), (&without_git_pager, "deny")] {
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":"git status --short"}}),
            Some(&enabled),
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
            Some(context),
        );
        assert_eq!(result.decision, expected, "{:?}", context.environment_names);
    }
}

#[test]
fn piped_git_output_never_starts_a_configured_pager() {
    let root = std::env::temp_dir().join(format!("guard-git-piped-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    std::fs::write(
        repository.join(".git/config"),
        "[core]\npager = ./synthetic-never-execute\n[pager]\nshow = ./synthetic-never-execute\n",
    )
    .unwrap();
    let enabled = github_controls("enabled");
    let context = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: None,
        git_pager_disabled: false,
        pager_disabled: false,
        xdg_config_home: None,
        git_config_no_system: true,
        ..Default::default()
    };
    for (command, expected) in [
        ("git log --oneline -2 | cat", "allow"),
        ("git log --oneline -2 | head -5", "allow"),
        ("git show --stat HEAD | head -20", "allow"),
        ("git diff --no-ext-diff --no-textconv | cat", "allow"),
        ("git log --oneline -2 2>&1 | cat", "allow"),
        ("git log --oneline -2", "deny"),
        ("git show --stat HEAD", "deny"),
        ("echo HEAD | git log --oneline -2", "deny"),
        ("git log --oneline -2 | cat && git log --oneline -1", "deny"),
        ("git log --oneline -2 || cat", "deny"),
    ] {
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":command}}),
            Some(&enabled),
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
            Some(&context),
        );
        assert_eq!(
            result.decision, expected,
            "{command}: {} / {}",
            result.reason_code, result.reason
        );
    }
}

/// `fsck` runs `commit-graph verify`, `refs verify` and `multi-pack-index
/// verify` as children, and each child consults its own `pager.<command>`
/// key rather than `pager.fsck`. A program named by one of those keys runs
/// from a check that `pager.fsck` alone would prove quiet, so the proof reads
/// them too. Disabling the pager on the command line still allows the check:
/// `--no-pager` and `-P` reach the children as well.
#[test]
fn fsck_reads_the_pager_keys_of_the_commands_it_runs() {
    let root = std::env::temp_dir().join(format!("guard-git-fsck-pager-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    let config = repository.join(".git/config");
    let enabled = github_controls("enabled");
    for (settings, command, expected) in [
        ("", "git fsck --no-progress", "allow"),
        (
            "[pager]\ncommit-graph = ./synthetic-never-execute\n",
            "git fsck --no-progress",
            "deny",
        ),
        (
            "[pager]\nrefs = ./synthetic-never-execute\n",
            "git fsck --no-progress",
            "deny",
        ),
        (
            "[pager]\nmulti-pack-index = ./synthetic-never-execute\n",
            "git fsck --no-progress",
            "deny",
        ),
        ("[pager]\ncommit-graph = true\n", "git fsck", "deny"),
        (
            "[pager]\ncommit-graph = false\n",
            "git fsck --no-progress",
            "allow",
        ),
        (
            "[pager]\ncommit-graph = cat\n",
            "git fsck --no-progress",
            "allow",
        ),
        (
            "[pager]\ncommit-graph = ./synthetic-never-execute\n",
            "git --no-pager fsck --no-progress",
            "allow",
        ),
        (
            "[pager]\nrefs = ./synthetic-never-execute\n",
            "git -P fsck --no-progress",
            "allow",
        ),
        // Another command's children are its own; a check of the object store
        // is the only read that starts these three.
        (
            "[pager]\ncommit-graph = ./synthetic-never-execute\n",
            "git status --short",
            "allow",
        ),
    ] {
        std::fs::write(&config, settings).unwrap();
        for harness in ["omp", "zcode"] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                Some(&enabled),
                None,
                home.to_str(),
                repository.to_str(),
            );
            assert_eq!(
                result.decision, expected,
                "{harness}: {command}: {settings}"
            );
        }
    }
}

/// A `pager.<child>` key that only says "page" leaves the program to the rest
/// of Git's pager chain, and the child reads `core.pager` from the repository
/// itself. A `PAGER` that pages nothing does not settle that: the configured
/// program still runs ahead of it, so the check keeps its review until someone
/// reads `core.pager` too. An empty or `cat` setting names no program, and a
/// `GIT_PAGER` that pages nothing stops the child before it reads either.
#[test]
fn an_enabled_fsck_child_reads_the_configured_core_pager() {
    let root = std::env::temp_dir().join(format!("guard-git-fsck-core-{}", std::process::id()));
    let home = root.join("home");
    let repository = root.join("repository");
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repository)
        .status()
        .unwrap()
        .success());
    let config = repository.join(".git/config");
    let enabled = github_controls("enabled");
    for (settings, git_pager_disabled, expected) in [
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\ncommit-graph = true\n",
            false,
            "deny",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\nrefs = true\n",
            false,
            "deny",
        ),
        (
            "[core]\npager = ./synthetic-never-execute\n[pager]\ncommit-graph = true\n",
            true,
            "allow",
        ),
        (
            "[core]\npager = cat\n[pager]\ncommit-graph = true\n",
            false,
            "allow",
        ),
        (
            "[core]\npager = \n[pager]\ncommit-graph = true\n",
            false,
            "allow",
        ),
    ] {
        std::fs::write(&config, settings).unwrap();
        // `GIT_PAGER` answers only where the session actually carries it, so
        // the row that turns it off names it too.
        let mut environment_names: Vec<String> = vec!["GIT_CONFIG_NOSYSTEM".into(), "PAGER".into()];
        if git_pager_disabled {
            environment_names.push("GIT_PAGER".into());
        }
        let context = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
            environment_names,
            environment_digest: "0".repeat(64),
            home: None,
            git_pager_disabled,
            pager_disabled: true,
            xdg_config_home: None,
            git_config_no_system: true,
            ..Default::default()
        };
        let result = guard_command::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name":"bash", "tool_input":{"command":"git fsck --no-progress"}}),
            Some(&enabled),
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
            Some(&context),
        );
        assert_eq!(result.decision, expected, "core pager child: {settings}");
    }
}
