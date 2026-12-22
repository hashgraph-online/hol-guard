use super::{browser_runner_arguments, loopback_only, plain_browser_name};

fn words(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

fn passes(package: &str, command: &str) -> bool {
    browser_runner_arguments(package, &words(command))
}

#[test]
fn run_subcommands_pass() {
    assert!(passes("playwright", "npx playwright test"));
    assert!(passes(
        "playwright",
        "npx playwright test e2e/home.spec.ts --project=chromium"
    ));
    assert!(passes("cypress", "npx cypress run --browser chrome"));
    assert!(passes(
        "cypress",
        "bunx cypress run --config baseUrl=http://localhost:3000"
    ));
    assert!(passes("wdio", "npx wdio run wdio.conf.ts"));
}

#[test]
fn runners_that_are_not_browser_runners_pass() {
    assert!(passes("vitest", "npx vitest --browser"));
    assert!(passes("jest", "npx jest"));
}

#[test]
fn other_subcommands_keep_the_review() {
    assert!(!passes("playwright", "npx playwright install"));
    assert!(!passes(
        "playwright",
        "npx playwright install chromium --with-deps"
    ));
    assert!(!passes("playwright", "npx playwright"));
    assert!(!passes("cypress", "npx cypress install"));
    assert!(!passes("cypress", "npx cypress open"));
    assert!(!passes("wdio", "npx wdio config"));
    assert!(!passes("playwright", "npx playwright-core test"));
}

#[test]
fn public_addresses_keep_the_review() {
    assert!(!passes(
        "cypress",
        "npx cypress run --config baseUrl=https://example.com"
    ));
    assert!(!passes(
        "wdio",
        "npx wdio run wdio.conf.ts --baseUrl https://example.com/"
    ));
    assert!(!passes(
        "cypress",
        "npx cypress run --config baseUrl=http://user@localhost:3000"
    ));
    assert!(!passes(
        "cypress",
        "npx cypress run --config baseUrl=http://localhost.example.com"
    ));
    assert!(!passes(
        "wdio",
        "npx wdio run wdio.conf.ts --baseUrl https:example.com"
    ));
}

#[test]
fn browser_paths_keep_the_review() {
    assert!(!passes("cypress", "npx cypress run --browser ./bin/run.sh"));
    assert!(!passes("cypress", "npx cypress run --browser=/tmp/chrome"));
    assert!(!passes("cypress", "npx cypress run -b ../chrome"));
    assert!(!passes("cypress", "npx cypress run --browser"));
    assert!(!passes("cypress", "npx cypress run -b/tmp/custom-browser"));
    assert!(!passes("cypress", "npx cypress run -qb/tmp/custom-browser"));
    assert!(!passes("cypress", "npx cypress run -b=C:evil"));
    assert!(passes("cypress", "npx cypress run -bchrome"));
    assert!(passes("cypress", "npx cypress run -q -b firefox"));
}

#[test]
fn host_options_must_be_loopback() {
    for command in [
        "npx wdio run wdio.conf.ts --hostname example.com",
        "npx wdio run wdio.conf.ts --hostname=example.com",
        "npx wdio run wdio.conf.ts -h example.com",
        "npx wdio run wdio.conf.ts -hexample.com",
        "npx wdio run wdio.conf.ts --hostname",
        "npx wdio run wdio.conf.ts --browser --hostname example.com",
        "npx wdio run wdio.conf.ts -b -h example.com",
    ] {
        assert!(!passes("wdio", command), "{command}");
    }
    assert!(passes(
        "wdio",
        "npx wdio run wdio.conf.ts --hostname localhost"
    ));
    assert!(passes("wdio", "npx wdio run wdio.conf.ts -h 127.0.0.1"));
}

#[test]
fn browser_names_are_plain() {
    assert!(plain_browser_name("chromium"));
    assert!(plain_browser_name("chrome:beta"));
    assert!(plain_browser_name("msedge-dev"));
    assert!(!plain_browser_name(""));
    assert!(!plain_browser_name("chrome.exe"));
    assert!(!plain_browser_name("bin/chrome"));
    assert!(!plain_browser_name("C:evil"));
    assert!(!plain_browser_name("c:chrome"));
    assert!(!plain_browser_name("--hostname"));
    assert!(!plain_browser_name("-h"));
}

#[test]
fn loopback_words() {
    assert!(loopback_only("--project=chromium"));
    assert!(loopback_only("baseUrl=http://localhost:3000/app"));
    assert!(loopback_only("http://127.0.0.1"));
    assert!(loopback_only("http://[::1]:8080/"));
    assert!(loopback_only("http://LOCALHOST:5173"));
    assert!(!loopback_only("http://localhost:"));
    assert!(!loopback_only("http://localhost:99999x"));
    assert!(!loopback_only("http://[::2]:80"));
    assert!(!loopback_only("http://127.0.0.2"));
    assert!(!loopback_only("http://localhost:3000,https://example.com"));
    assert!(!loopback_only("http://localhost'@example.com/"));
    assert!(!loopback_only("http://localhost,@example.com/"));
    assert!(!loopback_only("http://user@localhost:3000/"));
    assert!(!loopback_only("'http://localhost\"@example.com'"));
    assert!(!loopback_only("https:example.com"));
    assert!(!loopback_only("--baseUrl=https:example.com"));
    assert!(!loopback_only("HTTPS:/example.com"));
    assert!(!loopback_only("http:\\\\example.com"));
    assert!(!loopback_only("ws:example.com"));
    assert!(loopback_only("https:localhost:3000"));
    assert!(loopback_only("localhost:3000"));
}

/// The whole verdict over an installed, locked `@playwright/test`, the
/// package that ships the `playwright` executable.
mod verdict {
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::super::super::*;

    const INSTALLED: &str = "1.50.1";

    fn write(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn evidence(path: &Path) -> PackageExecutionFileEvidence {
        PackageExecutionFileEvidence {
            path: path.to_string_lossy().into_owned(),
            resolved_path: Some(path.to_string_lossy().into_owned()),
            status: "available",
            file_identity: Some("dev:1:ino:2".to_owned()),
            content_hash: Some("a".repeat(64)),
        }
    }

    fn workspace() -> TempDir {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        write(
            &root.join("package.json"),
            r#"{"devDependencies": {"@playwright/test": "^1.50.0"}}"#,
        );
        write(
            &root.join("node_modules/@playwright/test/package.json"),
            &format!(r#"{{"name": "@playwright/test", "version": "{INSTALLED}"}}"#),
        );
        write(
            &root.join("node_modules/@playwright/test/cli.js"),
            "#!/usr/bin/env node\n",
        );
        write(
            &root.join("package-lock.json"),
            &format!(
                r#"{{"packages": {{"node_modules/@playwright/test": {{"version": "{INSTALLED}"}}}}}}"#
            ),
        );
        dir
    }

    fn intent(root: &Path, command: &str) -> PackageIntent {
        let target = PackageIntentTarget {
            ecosystem: "npm".to_owned(),
            package_name: Some("playwright".to_owned()),
            raw_spec: "playwright".to_owned(),
            requested_specifier: None,
            source_url: None,
            source_kind: None,
            source_repository: None,
            source_revision_kind: None,
            source_identity: None,
            source_invalid_reason: None,
            alias: None,
            dependency_group: None,
            extras: Vec::new(),
            editable: false,
        };
        PackageIntent {
            package_manager: "npx".to_owned(),
            intent_kind: "execute",
            command_tokens: command.split_whitespace().map(str::to_owned).collect(),
            redacted_command: command.to_owned(),
            targets: vec![target],
            manifest_paths: Vec::new(),
            lockfile_paths: Vec::new(),
            flags: Vec::new(),
            notes: Vec::new(),
            local_executions: vec![LocalPackageExecutionEvidence {
                manager_name: "npx".to_owned(),
                path_source: "path".to_owned(),
                effective_cwd: root.to_string_lossy().into_owned(),
                cwd_source: "workspace".to_owned(),
                manager_is_guard_shim: false,
                local_only_requested: false,
                context_hash: "b".repeat(64),
                package_name: Some("playwright".to_owned()),
                executable_name: Some("playwright".to_owned()),
                declared_version: Some("^1.50.0".to_owned()),
                manager: Some(evidence(&root.join("node_modules/.bin/npx"))),
                local_executable: Some(evidence(
                    &root.join("node_modules/@playwright/test/cli.js"),
                )),
                manifests: vec![evidence(&root.join("package.json"))],
                lockfiles: vec![evidence(&root.join("package-lock.json"))],
                typescript_launch: None,
            }],
            execution_context_hashes: Vec::new(),
            execution_context_cwds: Vec::new(),
            execution_context_reason_codes: Vec::new(),
            routine_local_runner: false,
            launch_keeps_npm_environment: false,
        }
    }

    #[test]
    fn a_locked_playwright_test_run_is_routine() {
        let dir = workspace();
        let root = dir.path();
        assert!(routine_local_runner(&intent(root, "npx playwright test")));
        assert!(routine_local_runner(&intent(
            root,
            "npx --no-install playwright test"
        )));
        assert!(routine_local_runner(&intent(
            root,
            "npx playwright test e2e/home.spec.ts --project=chromium"
        )));
    }

    #[test]
    fn installing_browsers_or_a_public_address_keeps_the_review() {
        let dir = workspace();
        let root = dir.path();
        assert!(!routine_local_runner(&intent(
            root,
            "npx playwright install"
        )));
        assert!(!routine_local_runner(&intent(
            root,
            "npx playwright install chromium"
        )));
        assert!(!routine_local_runner(&intent(
            root,
            "npx playwright test --config=https://example.com/pw.config.ts"
        )));
    }

    #[test]
    fn an_install_that_drifted_from_the_lockfile_keeps_the_review() {
        let dir = workspace();
        let root = dir.path();
        write(
            &root.join("node_modules/@playwright/test/package.json"),
            r#"{"name": "@playwright/test", "version": "1.50.2"}"#,
        );
        assert!(!routine_local_runner(&intent(root, "npx playwright test")));
        assert!(!routine_local_runner(&intent(
            root,
            "npx --no-install playwright test"
        )));
    }
}

#[test]
fn options_that_reach_a_hosted_service_keep_the_review() {
    assert!(!passes(
        "cypress",
        "npx cypress run --record --key example-key"
    ));
    assert!(!passes("cypress", "npx cypress run --record=true"));
    assert!(!passes("cypress", "npx cypress run -k example-key"));
    assert!(!passes(
        "cypress",
        "npx cypress run --parallel --ci-build-id 7"
    ));
    assert!(!passes(
        "wdio",
        "npx wdio run wdio.conf.ts --user example --key example-key"
    ));
    assert!(!passes("wdio", "npx wdio run wdio.conf.ts -u example"));
    assert!(!passes(
        "playwright",
        "npx playwright test --ui --ui-host 0.0.0.0"
    ));
    assert!(!passes(
        "playwright",
        "npx playwright test --ui-host=example.com"
    ));
    assert!(passes(
        "playwright",
        "npx playwright test --ui --ui-host 127.0.0.1"
    ));
    assert!(passes(
        "cypress",
        "npx cypress run --spec cypress/e2e/home.cy.ts"
    ));
}

#[test]
fn words_the_address_check_cannot_read_keep_the_review() {
    let escaped = r#"npx cypress run --config {"baseUrl":"https://example.com"}"#;
    assert!(!passes("cypress", escaped));
    assert!(!passes(
        "cypress",
        r#"npx cypress run --env=["https:\/\/example.com"]"#
    ));
    assert!(!passes(
        "cypress",
        "npx cypress run --config baseUrl=https%3A%2F%2Fexample.com"
    ));
    let tabbed = vec![
        "npx".to_owned(),
        "wdio".to_owned(),
        "run".to_owned(),
        "--baseUrl".to_owned(),
        "https\t:example.com".to_owned(),
    ];
    assert!(!browser_runner_arguments("wdio", &tabbed));
    assert!(passes(
        "wdio",
        "npx wdio run wdio.conf.ts --baseUrl http://[::1]:4567"
    ));
}

#[test]
fn json_escapes_keep_the_review() {
    for command in [
        r#"npx cypress run --env=url="https\u003a//example.com""#,
        r#"npx cypress run --config baseUrl=https\u003a//example.com"#,
        r#"npx cypress run --env "label=x""#,
    ] {
        assert!(!passes("cypress", command), "{command}");
    }
}

#[test]
fn a_non_ascii_word_before_a_colon_does_not_panic() {
    assert!(loopback_only("label=é:foo"));
    assert!(loopback_only("é:http://localhost:3000"));
    assert!(!loopback_only("é:http://example.com"));
}
