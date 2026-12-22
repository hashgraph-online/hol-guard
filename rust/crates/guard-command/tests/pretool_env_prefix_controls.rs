#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node, git_github_controls, FixtureCleanup};
use serde_json::json;

fn evaluate(root: &std::path::Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node(
        "zcode",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&git_github_controls("default", "default")),
        root,
        root.join("project").to_str(),
    )
}

#[test]
fn a_reviewable_setting_before_an_unmodeled_script_reaches_ordinary_review() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-env-prefix-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project/scripts")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::write(root.join("project/scripts/report.mjs"), "console.log(1)\n").unwrap();
    let modules = root.join("project/node_modules");

    for command in [
        format!(
            "REPORT_SOURCE={} REPORT_DIR=.tmp/report node scripts/report.mjs",
            modules.display()
        ),
        format!(
            "env REPORT_SOURCE={} REPORT_DIR=.tmp/report node scripts/report.mjs",
            modules.display()
        ),
    ] {
        let result = evaluate(&root, &command);
        // Hosts with the workspace sandbox run the script there instead.
        assert!(
            matches!(
                (result.minimum_action.as_str(), result.reason_code.as_str()),
                ("review", "native_command_review_required")
                    | ("sandbox-required", "native_workspace_containment_required")
            ),
            "{command}: {}",
            result.reason
        );
    }

    let result = evaluate(&root, &format!("REPORT_SOURCE={} ls", modules.display()));
    assert_eq!(result.minimum_action, "review", "{}", result.reason);
    assert!(
        result
            .reason
            .contains("the REPORT_SOURCE setting can change how this command runs"),
        "{}",
        result.reason
    );

    let result = evaluate(
        &root,
        &format!("NODE_PATH={} node scripts/report.mjs", modules.display()),
    );
    // The modules sit inside the workspace, so the sandbox bounds them too.
    assert!(
        matches!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("review", "native_command_review_required")
                | ("sandbox-required", "native_workspace_containment_required")
        ),
        "{}",
        result.reason
    );

    let result = evaluate(
        &root,
        &format!("NODE_PATH={} gh api user", modules.display()),
    );
    assert_eq!(result.minimum_action, "block", "{}", result.reason);
    assert!(
        result
            .reason
            .contains("the NODE_PATH setting can load code")
            && result.reason.contains("Run the command without it"),
        "{}",
        result.reason
    );

    // A canonical, existing `node_modules` directory inside the working tree
    // is a dependency tree the project already trusts: the setting is named in
    // an ordinary review (or the workspace sandbox) instead of the hard block,
    // and never settles lower.
    std::fs::create_dir_all(&modules).unwrap();
    let modules = modules.canonicalize().unwrap();
    for command in [
        format!("NODE_PATH={} node scripts/report.mjs", modules.display()),
        format!(
            "env NODE_PATH={} node scripts/report.mjs",
            modules.display()
        ),
    ] {
        let result = evaluate(&root, &command);
        assert!(
            matches!(
                result.minimum_action.as_str(),
                "review" | "sandbox-required"
            ),
            "{command}: {}",
            result.reason
        );
        assert_ne!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}"
        );
    }
    // Any other plain module path in front of `node` only picks which code
    // the script loads, so it reaches review or the sandbox, never allow.
    std::fs::create_dir_all(root.join("project/vendor")).unwrap();
    for command in [
        format!(
            "NODE_PATH={} node scripts/report.mjs",
            root.join("project/vendor").display()
        ),
        format!(
            "NODE_PATH={}:/usr/lib node scripts/report.mjs",
            modules.display()
        ),
        "NODE_PATH=node_modules node scripts/report.mjs".to_owned(),
        format!(
            "NODE_PATH={}/../project/node_modules node scripts/report.mjs",
            modules.display()
        ),
    ] {
        let result = evaluate(&root, &command);
        assert!(
            matches!(
                result.minimum_action.as_str(),
                "review" | "sandbox-required"
            ),
            "{command}: {} {}",
            result.minimum_action,
            result.reason
        );
    }
    // Loader hooks keep the block.
    let result = evaluate(
        &root,
        "NODE_OPTIONS=--require=./hook.js node scripts/report.mjs",
    );
    assert_eq!(result.minimum_action, "block", "{}", result.reason);

    for command in [
        "NODE_OPTIONS=--require=./hook.js node scripts/report.mjs",
        "BASH_ENV=./hook.sh node scripts/report.mjs",
    ] {
        assert_ne!(
            evaluate(&root, command).minimum_action,
            "allow",
            "{command}"
        );
    }
}

#[test]
fn an_open_quote_is_named_instead_of_the_extension_controls() {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-open-quote-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    let command = "gh api graphql -f query='mutation($t: ID!) { resolveReviewThread(input: {threadId: $t}) { thread { isResolved } } }' -f t=PRRT_example'}";
    let result = evaluate(&root, command);
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("block", "native_command_extension_evaluation_failed"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("has a shell syntax error: it leaves a quote open"),
        "{}",
        result.reason
    );
}

#[test]
fn a_trailing_operator_is_named_instead_of_the_extension_controls() {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-trailing-operator-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    for (command, operator) in [("git diff --check &&", "&&"), ("git status --short |", "|")] {
        let result = evaluate(&root, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert!(
            result.reason.contains(&format!(
                "it ends with `{operator}` and no command after it"
            )),
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_substituted_setting_is_named_with_a_safe_alternative() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-env-substitution-{}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "SERVICE_TOKEN=$(echo x) echo done",
        "env SERVICE_TOKEN=$(echo x) echo done",
        "SERVICE_TOKEN=`echo x` echo done",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason
        );
        assert!(
            result.reason.contains("SERVICE_TOKEN")
                && result.reason.contains("command substitution")
                && result.reason.contains("run the commands separately"),
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_credential_setting_is_named_with_a_safe_alternative() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-env-credential-{}", std::process::id()));
    std::fs::create_dir_all(root.join("project/scripts")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::write(root.join("project/scripts/report.ts"), "console.log(1)\n").unwrap();
    for (command, setting) in [
        ("REPORT_API_KEY=fixture-value ls", "REPORT_API_KEY"),
        (
            "REPORT_API_KEY=fixture-value REPORT_ID=7 bun scripts/report.ts --json",
            "REPORT_API_KEY",
        ),
        (
            "REPORT_ID=7 SERVICE_TOKEN=fixture-value node scripts/report.ts",
            "SERVICE_TOKEN",
        ),
        ("env SERVICE_TOKEN=fixture-value ls", "SERVICE_TOKEN"),
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("block", "native_command_extension_evaluation_failed"),
            "{command}: {}",
            result.reason
        );
        assert!(
            result.reason.contains(setting)
                && result.reason.contains("passes a credential")
                && result.reason.contains("ask the user to run the command")
                && !result.reason.contains("fixture-value")
                && !result.reason.contains("hol-guard doctor"),
            "{command}: {}",
            result.reason
        );
    }
}

/// A `NODE_OPTIONS` holding only engine sizes or quieting flags loads no
/// code, and the runtime already reads an inherited one that way. Written in
/// front of the command it is the same setting, so it is projected away and
/// the command is judged on its own. Guard used to block it and offer a
/// hand-written `node --max-old-space-size=N node_modules/...` form instead;
/// the command the developer wrote now reaches the ordinary proofs.
#[test]
fn a_heap_only_node_options_setting_leaves_the_command_to_the_ordinary_proofs() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-env-node-heap-{}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "NODE_OPTIONS=--max-old-space-size=6144 bunx tsc --noEmit",
        "NODE_OPTIONS=--max-old-space-size=6144 npx tsc --noEmit",
        "NODE_OPTIONS=--max-old-space-size=99999999 bunx tsc --noEmit",
        "NODE_OPTIONS='--max-old-space-size=6144 --no-warnings' bunx tsc --noEmit",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason
        );
        assert!(
            !result.reason.contains("NODE_OPTIONS"),
            "{command}: {}",
            result.reason
        );
    }
    // A value that can load code, open a port or name a file keeps the
    // refusal, and so does a setting sitting beside an inert one: the reason
    // names the setting that actually stopped the reading.
    for (command, setting) in [
        (
            "NODE_OPTIONS='--max-old-space-size=6144 --require ./x.js' bunx tsc --noEmit",
            "NODE_OPTIONS",
        ),
        (
            "NODE_OPTIONS=--require=./x.js bunx tsc --noEmit",
            "NODE_OPTIONS",
        ),
        ("NODE_OPTIONS=--inspect bunx tsc --noEmit", "NODE_OPTIONS"),
        (
            "NODE_OPTIONS=--max-old-space-size=6144 NODE_PATH=/ws bunx tsc --noEmit",
            "NODE_PATH",
        ),
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason
        );
        assert!(
            result
                .reason
                .contains(&format!("the {setting} setting can load code"))
                && result.reason.contains("Run the command without it")
                && !result.reason.contains("more memory"),
            "{command}: {}",
            result.reason
        );
    }
}

/// An `env` that names no program prints the environment and exits. Reading it
/// as an interpreter that launches a file nobody opened blocked `env`,
/// `env -0` and `env | grep '^PATH='` outright, with no approval row to give
/// them. The dump is still a read of every secret the session exports, so it
/// stays at review; what it must not be is unapprovable.
#[test]
fn an_env_that_names_no_program_is_reviewed_rather_than_refused() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-env-dump-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("project")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());

    for command in [
        "env",
        "env -0",
        "env | grep '^PATH='",
        "/usr/bin/env | head -5",
        "env -u NODE_OPTIONS | sort",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}: {}",
            result.reason
        );
        assert!(
            matches!(
                result.minimum_action.as_str(),
                "review" | "sandbox-required"
            ),
            "{command}: {} ({})",
            result.minimum_action,
            result.reason
        );
    }

    // An `env` that does name a program still runs whatever that program is,
    // so the prefix keeps the evaluation failure it arrived with. `-S` and
    // `--split-string` carry the program inside the option's own value, so the
    // launch arrives as one dash-prefixed word and must be read as a launch.
    for command in [
        "env -i sh -c 'echo hi'",
        "env -S bash",
        "env -Sbash",
        "env --split-string=sh",
        "env -iS'sh -c id'",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("block", "native_command_extension_evaluation_failed"),
            "{command}: {}",
            result.reason
        );
    }
}

#[test]
fn a_path_setting_naming_one_data_file_reaches_the_ordinary_decision() {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-env-data-path-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project/scripts")).unwrap();
    std::fs::create_dir_all(root.join("project/out")).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    std::fs::write(root.join("project/scripts/report.mjs"), "console.log(1)\n").unwrap();
    std::fs::write(root.join("project/out/ledger.jsonl"), "{}\n").unwrap();
    let ledger = root.join("project/out/ledger.jsonl");

    // The setting names a file of records, so the command decides the way it
    // does without it, or with the same value under a `*_FILE` name.
    for (command, plain) in [
        ("REPORT_LEDGER_PATH=out/ledger.jsonl ls", "ls"),
        (
            "REPORT_LEDGER_PATH=out/ledger.jsonl git status --short",
            "git status --short",
        ),
        (
            "REPORT_LEDGER_PATH=out/ledger.jsonl REPORT_ALLOW_CREATE=1 node scripts/report.mjs",
            "node scripts/report.mjs",
        ),
        (
            &format!(
                "REPORT_LEDGER_PATH={} node scripts/report.mjs",
                ledger.display()
            ),
            "node scripts/report.mjs",
        ),
        ("env REPORT_LEDGER_PATH=out/report.csv ls", "ls"),
    ] {
        let expected = evaluate(&root, plain).minimum_action;
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, expected,
            "{command}: {}",
            result.reason
        );
        assert_ne!(
            result.reason_code, "native_command_extension_evaluation_failed",
            "{command}"
        );
    }

    // A directory, a list, a script, a second value the run actually gets,
    // or a name another family claims keeps the refusal.
    for (command, setting) in [
        ("REPORT_SOURCE_PATH=src ls", "REPORT_SOURCE_PATH"),
        (
            "REPORT_LEDGER_PATH=a.jsonl:b.jsonl ls",
            "REPORT_LEDGER_PATH",
        ),
        ("REPORT_LEDGER_PATH=scripts/run.sh ls", "REPORT_LEDGER_PATH"),
        (
            "REPORT_LEDGER_PATH=out/ledger.jsonl REPORT_LEDGER_PATH=src ls",
            "REPORT_LEDGER_PATH",
        ),
        (
            "REPORT_PLUGIN_PATH=out/ledger.json ls",
            "REPORT_PLUGIN_PATH",
        ),
        (
            "REPORT_CONFIG_PATH=out/ledger.json ls",
            "REPORT_CONFIG_PATH",
        ),
        ("LUA_PATH=out/ledger.json ls", "LUA_PATH"),
        ("C_INCLUDE_PATH=out/ledger.json ls", "C_INCLUDE_PATH"),
        ("GCONV_PATH=out/ledger.json ls", "GCONV_PATH"),
        ("COMPILER_PATH=out/x.txt ls", "COMPILER_PATH"),
        (
            "CORECLR_ENABLE_PROFILING=1 CORECLR_PROFILER_PATH=out/p.json ls",
            "CORECLR_PROFILER_PATH",
        ),
        ("GIT_EXEC_PATH=out/ledger.json git status", "GIT_EXEC_PATH"),
    ] {
        let result = evaluate(&root, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
        assert!(
            result.reason.contains(&format!("the {setting} setting")),
            "{command}: {}",
            result.reason
        );
    }
}
