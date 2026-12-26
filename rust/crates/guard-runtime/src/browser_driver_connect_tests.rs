use std::collections::HashMap;
use std::fs;

use serde_json::Value;

use super::launch::package_name;
use super::{connect, driver, plan, plan_pinned, Environment};
use crate::browser_driver_pin::Pin;

fn environment(home: &std::path::Path) -> Environment {
    Environment {
        claude_commands: false,
        home: home.to_path_buf(),
        variables: HashMap::new(),
    }
}

#[test]
fn drivers_are_named_by_profile_id_or_server_name() {
    assert_eq!(
        driver("browser.playwright-mcp").unwrap().server,
        "playwright"
    );
    assert_eq!(driver(" playwright ").unwrap().id, "browser.playwright-mcp");
    assert_eq!(
        driver("chrome-devtools").unwrap().id,
        "browser.chrome-devtools-mcp"
    );
    assert!(driver("browser.unknown").is_none());
}

#[test]
fn package_names_drop_their_version() {
    assert_eq!(package_name("@playwright/mcp@latest"), "@playwright/mcp");
    assert_eq!(package_name("@playwright/mcp"), "@playwright/mcp");
    assert_eq!(
        package_name("chrome-devtools-mcp@0.4.0"),
        "chrome-devtools-mcp"
    );
    assert_eq!(package_name("-y"), "-y");
}

#[test]
fn every_harness_gets_an_isolated_entry_in_its_own_file() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let guard_home = home.path().join("guard");
    for (harness, file) in [
        ("claude-code", ".claude.json"),
        ("codex", ".codex/config.toml"),
        ("cursor", ".cursor/mcp.json"),
    ] {
        let preview = plan("browser.playwright-mcp", harness, &environment).unwrap();
        assert_eq!(preview.server.action, "create_file", "{harness}");
        assert_eq!(preview.path, home.path().join(file));
        assert!(preview.to_json()["isolated_profile"].as_bool().unwrap());
        assert_eq!(preview.to_json()["pinned_version"], "0.0.86");
        let answer = connect(
            "browser.playwright-mcp",
            harness,
            &environment,
            &guard_home,
            None,
            None,
        )
        .unwrap();
        assert_eq!(answer["written"], Value::Bool(true));
        // No Guard store exists in this home, so nothing records the driver
        // and the connect still succeeds.
        assert_eq!(answer["driver_recorded"], Value::Bool(false));
        assert!(!guard_home.join("guard.db").exists());
        let text = fs::read_to_string(home.path().join(file)).unwrap();
        assert!(text.contains("@playwright/mcp@0.0.86"), "{text}");
        assert!(!text.contains("@latest"), "{text}");
        assert!(text.contains("--isolated"), "{text}");
        let again = plan("playwright", harness, &environment).unwrap();
        assert_eq!(again.server.action, "already_connected");
        assert_eq!(again.server.connected_as, vec!["playwright".to_owned()]);
    }
}

#[test]
fn an_entry_is_connected_by_what_it_runs_not_by_its_name() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let settings = home.path().join(".cursor/mcp.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let write =
        |servers: &str| fs::write(&settings, format!("{{\"mcpServers\": {servers}}}")).unwrap();

    write(r#"{"playwright": {"command": "node", "args": ["other-server.js"]}}"#);
    let taken = plan("playwright", "cursor", &environment).unwrap();
    assert_eq!(taken.server.action, "conflict");
    assert!(!taken.writes());

    write(r#"{"web": {"command": "/opt/tools/bin/mcp-server-playwright"}}"#);
    let by_path = plan("playwright", "cursor", &environment).unwrap();
    assert_eq!(by_path.server.action, "already_connected");
    assert_eq!(by_path.server.connected_as, vec!["web".to_owned()]);

    write(r#"{"devtools": {"command": "chrome-devtools-mcp.cmd"}}"#);
    let windows = plan("chrome-devtools", "cursor", &environment).unwrap();
    assert_eq!(windows.server.action, "already_connected");
}

#[test]
fn only_the_program_that_runs_counts_as_the_driver() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let settings = home.path().join(".cursor/mcp.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let action = |entry: &str| {
        fs::write(
            &settings,
            format!("{{\"mcpServers\": {{\"web\": {entry}}}}}"),
        )
        .unwrap();
        plan("playwright", "cursor", &environment)
            .unwrap()
            .server
            .action
    };

    for runs in [
        r#"{"command": "npx", "args": ["-y", "@playwright/mcp@latest"]}"#,
        r#"{"command": "npx", "args": ["--package", "@playwright/mcp", "mcp-server-playwright"]}"#,
        r#"{"command": "npx", "args": ["--package=@playwright/mcp@1.2", "playwright-mcp"]}"#,
        r#"{"command": "pnpm", "args": ["dlx", "@playwright/mcp"]}"#,
        r#"{"command": "cmd", "args": ["/c", "npx", "-y", "@playwright/mcp"]}"#,
        r#"{"command": "NPX.CMD", "args": ["@playwright/mcp"]}"#,
    ] {
        assert_eq!(action(runs), "already_connected", "{runs}");
    }
    for other in [
        r#"{"command": "node", "args": ["server.js", "--label", "@playwright/mcp"]}"#,
        r#"{"command": "npx", "args": ["-y", "other-mcp", "@playwright/mcp"]}"#,
        r#"{"command": "npx", "args": ["--package=@playwright/mcp@0.0.86", "other-tool"]}"#,
        r#"{"command": "npx", "args": ["-y", "--package", "@playwright/mcp@0.0.86"]}"#,
        r#"{"command": "npm", "args": ["install", "@playwright/mcp"]}"#,
        r#"{"args": ["@playwright/mcp"]}"#,
    ] {
        assert_eq!(action(other), "add", "{other}");
    }
}

#[test]
fn a_connected_entry_without_an_exact_version_is_reported_as_floating() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let settings = home.path().join(".cursor/mcp.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let floating = |entry: &str| {
        fs::write(
            &settings,
            format!("{{\"mcpServers\": {{\"web\": {entry}}}}}"),
        )
        .unwrap();
        let plan = plan("playwright", "cursor", &environment).unwrap();
        assert_eq!(plan.server.action, "already_connected", "{entry}");
        let json = plan.to_json();
        assert_eq!(
            json["floating_entries"].as_array().unwrap().len(),
            plan.floating.len()
        );
        assert_eq!(
            json["pin_note"].is_string(),
            !plan.floating.is_empty(),
            "{entry}"
        );
        plan.floating
    };

    for floats in [
        r#"{"command": "npx", "args": ["-y", "@playwright/mcp@latest", "--isolated"]}"#,
        r#"{"command": "npx", "args": ["-y", "@playwright/mcp"]}"#,
        r#"{"command": "npx", "args": ["--package=@playwright/mcp@^0.0.86", "mcp-server-playwright"]}"#,
        r#"{"command": "cmd", "args": ["/c", "npx", "-y", "@playwright/mcp@next"]}"#,
    ] {
        assert_eq!(floating(floats), vec!["web".to_owned()], "{floats}");
    }
    for pinned in [
        r#"{"command": "npx", "args": ["-y", "@playwright/mcp@0.0.86", "--isolated"]}"#,
        // An exact version a person pinned by hand does not float; Guard
        // keeps asking about it only until that version is recorded.
        r#"{"command": "npx", "args": ["-y", "@playwright/mcp@0.0.80"]}"#,
        r#"{"command": "/opt/tools/bin/mcp-server-playwright"}"#,
    ] {
        assert!(floating(pinned).is_empty(), "{pinned}");
    }
}

#[test]
fn a_turned_off_entry_is_neither_connected_nor_overwritten() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let settings = home.path().join(".cursor/mcp.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        r#"{"mcpServers": {"playwright": {"command": "npx", "args": ["@playwright/mcp"], "disabled": true}}}"#,
    )
    .unwrap();
    let preview = plan("playwright", "cursor", &environment).unwrap();
    assert_eq!(preview.server.action, "conflict");
    assert!(preview
        .server
        .problem
        .as_deref()
        .unwrap()
        .contains("turned off"));
    assert!(!preview.writes());
    // The AI tool never starts a turned-off entry, so it gets no pin warning.
    assert!(preview.floating.is_empty());
    assert!(preview.to_json()["pin_note"].is_null());
}

#[test]
fn claude_config_dir_moves_the_settings_file() {
    let home = tempfile::tempdir().unwrap();
    let mut environment = environment(home.path());
    let elsewhere = home.path().join("profile");
    environment.variables.insert(
        "CLAUDE_CONFIG_DIR".to_owned(),
        elsewhere.to_string_lossy().into_owned(),
    );
    let preview = plan("playwright", "claude-code", &environment).unwrap();
    assert_eq!(preview.path, elsewhere.join(".claude.json"));
}

#[test]
fn a_file_changed_after_the_preview_is_not_written() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let path = home.path().join(".cursor/mcp.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "{\"mcpServers\": {}}\n").unwrap();
    let preview = plan("playwright", "cursor", &environment).unwrap();
    let seen = preview.before_sha256();
    fs::write(
        &path,
        "{\"mcpServers\": {\"docs\": {\"command\": \"d\"}}}\n",
    )
    .unwrap();
    let refused = connect(
        "playwright",
        "cursor",
        &environment,
        &home.path().join("guard"),
        seen.as_deref(),
        None,
    )
    .unwrap_err();
    assert_eq!(refused.code, "settings_changed");
    assert!(!fs::read_to_string(&path).unwrap().contains("playwright"));
}

#[test]
fn the_earlier_file_is_kept_in_the_guard_home() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let path = home.path().join(".claude.json");
    fs::write(&path, "{\"theme\": \"dark\"}\n").unwrap();
    let preview = plan("chrome-devtools", "claude-code", &environment).unwrap();
    let guard_home = home.path().join("guard");
    connect(
        "chrome-devtools",
        "claude-code",
        &environment,
        &guard_home,
        preview.before_sha256().as_deref(),
        None,
    )
    .unwrap();
    let backups = super::write::backups_dir(&guard_home, "claude-code");
    let kept: Vec<_> = fs::read_dir(backups).unwrap().collect();
    assert_eq!(kept.len(), 1);
    let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(written["theme"], "dark");
    assert_eq!(written["mcpServers"]["chrome-devtools"]["type"], "stdio");
}

#[cfg(unix)]
#[test]
fn a_linked_settings_file_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    let target = home.path().join("real.json");
    fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(&target, home.path().join(".claude.json")).unwrap();
    let refused = plan("playwright", "claude-code", &environment).unwrap_err();
    assert_eq!(refused.code, "settings_link");
}

#[test]
fn unknown_drivers_and_harnesses_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let environment = environment(home.path());
    assert_eq!(
        plan("selenium", "codex", &environment).unwrap_err().code,
        "driver_unknown"
    );
    assert_eq!(
        plan("playwright", "vim", &environment).unwrap_err().code,
        "harness_unknown"
    );
}

#[test]
fn every_driver_starts_one_exact_version() {
    for driver in &super::DRIVERS {
        let args = driver.args();
        let package = &args[1];
        assert_eq!(package_name(package), driver.packages[0], "{package}");
        let version = driver.version();
        assert!(
            !version.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
            "{} must pin an exact version, not {version:?}",
            driver.id
        );
        assert_eq!(args.last().map(String::as_str), Some("--isolated"));
    }
}

#[test]
fn the_playwright_pin_matches_the_gauntlet_reference_driver() {
    let lock: Value = serde_json::from_str(include_str!(
        "../../../../ci/gauntlet/docker/real-browser/package.json"
    ))
    .unwrap();
    let playwright = driver("playwright").unwrap();
    assert_eq!(
        lock["dependencies"]["@playwright/mcp"],
        playwright.version(),
        "browser connect and the Gauntlet real-browser lane must run the same driver version"
    );
}

fn hand_pin(version: &str) -> Pin {
    Pin {
        version: version.to_owned(),
        integrity: "sha512-chosen".to_owned(),
        published: None,
        same_publisher: Some(true),
    }
}

#[test]
fn a_hand_pin_re_pins_only_the_entry_guard_wrote() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".claude.json");
    // Another entry starts the driver: Guard leaves it to the person.
    let foreign =
        r#"{"mcpServers": {"pw": {"command": "npx", "args": ["-y", "@playwright/mcp@0.0.86"]}}}"#;
    fs::write(&path, foreign).unwrap();
    let env = environment(home.path());
    let held = plan_pinned("playwright", "claude-code", &env, Some(hand_pin("99.0.0"))).unwrap();
    assert_eq!(held.server.action, "conflict");
    let problem = held.server.problem.unwrap();
    assert!(
        problem.contains("pw already starts Playwright MCP"),
        "{problem}"
    );
    assert!(problem.contains("@playwright/mcp@99.0.0"), "{problem}");
    // The entry Guard wrote is re-pinned in place.
    fs::remove_file(&path).unwrap();
    let first = plan("playwright", "claude-code", &env).unwrap();
    fs::write(&path, first.server.after.unwrap()).unwrap();
    let repin = plan_pinned("playwright", "claude-code", &env, Some(hand_pin("99.0.0"))).unwrap();
    assert_eq!(repin.server.action, "repin");
    let after = repin.server.after.unwrap();
    assert!(after.contains("@playwright/mcp@99.0.0"), "{after}");
    assert!(!after.contains("@playwright/mcp@0.0.86"), "{after}");
}
