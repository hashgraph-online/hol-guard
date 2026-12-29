//! BP-T163: which harness configuration entries give the hook a launch it can read.

use super::{server_launches, server_relayed, set_test_home, LaunchLookup};
use serde_json::{json, Value};
use std::path::Path;

/// A home whose Claude Code user state and Codex user config declare `playwright` as `entry`,
/// and an empty session folder inside it.
struct Fixture {
    home: tempfile::TempDir,
}

impl Fixture {
    fn new(entry: &Value) -> Self {
        let home = tempfile::tempdir().expect("temp home");
        let state = json!({"mcpServers": {"playwright": entry}});
        std::fs::write(home.path().join(".claude.json"), state.to_string()).expect("state");
        std::fs::create_dir(home.path().join(".codex")).expect("codex home");
        std::fs::write(home.path().join(".codex/config.toml"), toml_config(entry)).expect("config");
        std::fs::create_dir_all(home.path().join("project/app")).expect("project");
        Self { home }
    }

    fn project(&self) -> &Path {
        self.home.path()
    }

    fn launches(&self, harness: &str, cwd: Option<&str>) -> bool {
        set_test_home(Some(self.home.path().to_path_buf()));
        let found =
            server_launches(harness, LaunchLookup::Server("playwright"), cwd, None).is_some();
        set_test_home(None);
        found
    }

    fn session(&self) -> String {
        let dir = self.project().join("project/app");
        dir.to_str().expect("printable").to_owned()
    }
}

fn toml_config(entry: &Value) -> String {
    let mut servers = toml::Table::new();
    servers.insert(
        "playwright".into(),
        toml::Value::try_from(entry).expect("toml entry"),
    );
    let mut table = toml::Table::new();
    table.insert("mcp_servers".into(), toml::Value::Table(servers));
    table.to_string()
}

fn plain() -> Value {
    json!({"command": "npx", "args": ["@playwright/mcp@latest"]})
}

#[test]
fn a_plain_launch_seen_from_a_known_session_directory_is_read() {
    let fixture = Fixture::new(&plain());
    let session = fixture.session();
    for harness in ["claude-code", "codex"] {
        assert!(fixture.launches(harness, Some(&session)), "{harness}");
    }
}

#[test]
fn an_unknown_or_relative_session_directory_keeps_the_review() {
    let fixture = Fixture::new(&plain());
    for harness in ["claude-code", "codex"] {
        for cwd in [None, Some("project/app"), Some("")] {
            assert!(!fixture.launches(harness, cwd), "{harness} {cwd:?}");
        }
    }
}

#[test]
fn a_value_the_harness_may_expand_keeps_the_review() {
    for entry in [
        json!({"command": "npx", "args": ["${BROWSER_PACKAGE}"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "${BROWSER_FLAGS}"]}),
        json!({"command": "${LAUNCHER}", "args": ["@playwright/mcp@latest"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"BROWSER": "${CHOICE}"}}),
    ] {
        let fixture = Fixture::new(&entry);
        let session = fixture.session();
        for harness in ["claude-code", "codex"] {
            assert!(
                !fixture.launches(harness, Some(&session)),
                "{harness} {entry}"
            );
        }
    }
}

#[test]
fn a_driver_configuration_file_or_passed_through_attach_variable_keeps_the_review() {
    for entry in [
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "--config", "browser.json"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest", "--config=browser.json"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"PLAYWRIGHT_MCP_CONFIG": "browser.json"}}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": ["PLAYWRIGHT_MCP_CDP_ENDPOINT"]}),
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": "PLAYWRIGHT_MCP_CONFIG"}),
    ] {
        let fixture = Fixture::new(&entry);
        let session = fixture.session();
        for harness in ["claude-code", "codex"] {
            assert!(
                !fixture.launches(harness, Some(&session)),
                "{harness} {entry}"
            );
        }
    }
    let harmless =
        json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env_vars": ["LANG"]});
    let fixture = Fixture::new(&harmless);
    assert!(fixture.launches("codex", Some(&fixture.session())));
}

#[test]
fn a_codex_project_layer_in_a_parent_of_the_session_directory_is_part_of_the_union() {
    let fixture = Fixture::new(&plain());
    let session = fixture.session();
    let layer = fixture.project().join("project/.codex");
    std::fs::create_dir(&layer).expect("project layer");
    let attached = json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"PLAYWRIGHT_MCP_CDP_ENDPOINT": "http://localhost:9222"}});
    std::fs::write(layer.join("config.toml"), toml_config(&attached)).expect("layer config");
    assert!(!fixture.launches("codex", Some(&session)));
    std::fs::write(layer.join("config.toml"), toml_config(&plain())).expect("layer config");
    assert!(fixture.launches("codex", Some(&session)));
    std::fs::write(layer.join("config.toml"), "not = [toml").expect("layer config");
    assert!(!fixture.launches("codex", Some(&session)));
}

/// The packages `harness` finds for `lookup` in a home whose files hold the given server tables,
/// seen from `project/app`.
fn packages(
    harness: &str,
    lookup: LaunchLookup<'_>,
    files: &[(&str, Value)],
) -> Option<Vec<String>> {
    let home = tempfile::tempdir().expect("temp home");
    let session = home.path().join("project/app");
    std::fs::create_dir_all(&session).expect("session");
    for (file, servers) in files {
        let path = home.path().join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("config dir");
        let config = json!({"mcpServers": servers});
        std::fs::write(path, config.to_string()).expect("config");
    }
    set_test_home(Some(home.path().to_path_buf()));
    let found = server_launches(harness, lookup, session.to_str(), None);
    set_test_home(None);
    found.map(|launches| launches.into_iter().map(|launch| launch.package).collect())
}

#[test]
fn cursor_reads_every_entry_with_the_reported_command_line() {
    let command = LaunchLookup::Command("npx @playwright/mcp@latest");
    let remote = json!({"url": "https://browser.example.test/mcp"});
    let user = (
        ".cursor/mcp.json",
        json!({"browser": plain(), "remote": remote}),
    );
    assert_eq!(
        packages("cursor", command, std::slice::from_ref(&user)),
        Some(vec!["@playwright/mcp".to_owned()])
    );
    // Another command line is a different server, and no entry declares this one.
    let other = LaunchLookup::Command("npx -y @playwright/mcp@latest");
    assert_eq!(packages("cursor", other, std::slice::from_ref(&user)), None);
    // A project entry with the same command line that attaches a real browser keeps the review.
    let attached = json!({
        "command": "npx",
        "args": ["@playwright/mcp@latest"],
        "env": {"PLAYWRIGHT_MCP_CDP_ENDPOINT": "http://localhost:9222"},
    });
    let project = ("project/.cursor/mcp.json", json!({"shared": attached}));
    assert_eq!(packages("cursor", command, &[user.clone(), project]), None);
    // So does an entry whose launch cannot be compared.
    let unreadable = ("project/.cursor/mcp.json", json!({"odd": {"command": 7}}));
    assert_eq!(
        packages("cursor", command, &[user.clone(), unreadable]),
        None
    );
    // So does an entry that loads more variables from an environment file the hook does not read.
    let env_file = json!({"command": "npx", "args": ["@playwright/mcp@latest"], "envFile": ".env"});
    let project = ("project/.cursor/mcp.json", json!({"shared": env_file}));
    assert_eq!(packages("cursor", command, &[user, project]), None);
}

#[test]
fn cursor_reads_a_named_server_from_the_user_and_project_files() {
    let files = [
        (".cursor/mcp.json", json!({"playwright": plain()})),
        (
            "project/app/.cursor/mcp.json",
            json!({"playwright": plain()}),
        ),
    ];
    assert_eq!(
        packages("cursor", LaunchLookup::Server("playwright"), &files),
        Some(vec![
            "@playwright/mcp".to_owned(),
            "@playwright/mcp".to_owned()
        ])
    );
}

#[test]
fn oh_my_pi_reads_every_entry_whose_name_flattens_the_same() {
    let devtools = json!({"command": "npx", "args": ["chrome-devtools-mcp@latest"]});
    let lookup = LaunchLookup::Server("chrome-devtools");
    let user = (".omp/agent/mcp.json", json!({"chrome-devtools": devtools}));
    assert_eq!(
        packages("omp", lookup, std::slice::from_ref(&user)),
        Some(vec!["chrome-devtools-mcp".to_owned()])
    );
    let attached = json!({"command": "npx", "args": ["chrome-devtools-mcp@latest", "--browserUrl=http://localhost:9222"]});
    for file in [
        "project/.omp/.mcp.json",
        "project/app/.omp/mcp.json",
        ".omp/agent/.mcp.json",
    ] {
        let project = (file, json!({"chrome_devtools": attached.clone()}));
        let found =
            packages("omp", lookup, &[user.clone(), project]).is_some_and(|found| found.len() == 2);
        assert!(found, "{file} is read");
    }
    // An entry under another name is another server.
    let unrelated = (".omp/agent/.mcp.json", json!({"devtools": attached}));
    assert_eq!(
        packages("omp", lookup, &[user, unrelated]),
        Some(vec!["chrome-devtools-mcp".to_owned()])
    );
}

#[test]
fn a_harness_whose_configuration_the_hook_does_not_read_keeps_the_review() {
    let files = [
        (".cursor/mcp.json", json!({"playwright": plain()})),
        (".omp/agent/mcp.json", json!({"playwright": plain()})),
        (".mcp.json", json!({"playwright": plain()})),
    ];
    for harness in ["zcode", "pi", "cline"] {
        // Z Code reads only its own `mcp.servers`, so a `mcpServers` table elsewhere is not one.
        assert_eq!(
            packages(harness, LaunchLookup::Server("playwright"), &files),
            None,
            "{harness}"
        );
    }
    let command = LaunchLookup::Command("npx @playwright/mcp@latest");
    for harness in ["claude-code", "codex", "omp", "zcode"] {
        assert_eq!(packages(harness, command, &files), None, "{harness}");
    }
}

/// The packages Z Code finds for `playwright` in a home whose files hold the given `mcp.servers`
/// tables, seen from `project/app`.
fn zcode_packages(files: &[(&str, Value)]) -> Option<Vec<String>> {
    let home = tempfile::tempdir().expect("temp home");
    let session = home.path().join("project/app");
    std::fs::create_dir_all(&session).expect("session");
    for (file, servers) in files {
        let path = home.path().join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("config dir");
        let config = json!({"mcp": {"servers": servers}, "plugins": {}});
        std::fs::write(path, config.to_string()).expect("config");
    }
    set_test_home(Some(home.path().to_path_buf()));
    let found = server_launches(
        "zcode",
        LaunchLookup::Server("playwright"),
        session.to_str(),
        None,
    );
    set_test_home(None);
    found.map(|launches| launches.into_iter().map(|launch| launch.package).collect())
}

#[test]
fn zcode_reads_its_desktop_cli_and_project_server_tables() {
    let playwright = || vec!["@playwright/mcp".to_owned()];
    for file in [
        ".zcode/cli/config.json",
        ".zcode/cli/setting.json",
        "project/.zcode/cli/config.json",
        "project/app/.zcode/cli/config.json",
    ] {
        let only = (file, json!({"playwright": plain()}));
        assert_eq!(zcode_packages(&[only]), Some(playwright()), "{file}");
    }
    let user = (".zcode/cli/config.json", json!({"playwright": plain()}));
    let cli = (".zcode/cli/setting.json", json!({"playwright": plain()}));
    assert_eq!(
        zcode_packages(&[user.clone(), cli]).map(|found| found.len()),
        Some(2)
    );
    // Any layer that attaches the server to an existing browser keeps the review.
    let attached = json!({"command": "npx", "args": ["@playwright/mcp@latest"], "env": {"PLAYWRIGHT_MCP_CDP_ENDPOINT": "http://localhost:9222"}});
    for file in [".zcode/cli/setting.json", "project/.zcode/cli/config.json"] {
        let layer = (file, json!({"playwright": attached.clone()}));
        assert_eq!(zcode_packages(&[user.clone(), layer]), None, "{file}");
    }
    // So does a remote server, a layer that is not JSON and a server no layer declares.
    let remote = (
        "project/.zcode/cli/config.json",
        json!({"playwright": {"url": "https://browser.example.test/mcp"}}),
    );
    assert_eq!(zcode_packages(&[user.clone(), remote]), None);
    let other = (".zcode/cli/config.json", json!({"devtools": plain()}));
    assert_eq!(zcode_packages(&[other]), None);
    let home = tempfile::tempdir().expect("temp home");
    let session = home.path().join("project");
    std::fs::create_dir_all(home.path().join(".zcode/cli")).expect("cli dir");
    std::fs::create_dir_all(&session).expect("session");
    let config = json!({"mcp": {"servers": {"playwright": plain()}}});
    std::fs::write(
        home.path().join(".zcode/cli/config.json"),
        config.to_string(),
    )
    .expect("config");
    std::fs::write(home.path().join(".zcode/cli/setting.json"), "{not json").expect("setting");
    set_test_home(Some(home.path().to_path_buf()));
    let found = server_launches(
        "zcode",
        LaunchLookup::Server("playwright"),
        session.to_str(),
        None,
    );
    set_test_home(None);
    assert!(found.is_none());
}

#[test]
fn the_home_the_hook_reports_wins_over_the_resident_home() {
    // The resident can run with another HOME than the harness, for example when the Desktop app
    // started it. The launch is read from the harness's own home, which the hook reports.
    // The session sits outside both homes, so neither is read as a project layer.
    let fixture = Fixture::new(&plain());
    let elsewhere = tempfile::tempdir().expect("session");
    let session = elsewhere.path().to_str().expect("printable").to_owned();
    let resident = tempfile::tempdir().expect("resident home");
    let reported = fixture.home.path().to_str().expect("printable");
    for harness in ["claude-code", "codex"] {
        set_test_home(Some(resident.path().to_path_buf()));
        let lookup = LaunchLookup::Server("playwright");
        let from_hook = server_launches(harness, lookup, Some(&session), Some(reported));
        let lookup = LaunchLookup::Server("playwright");
        let from_resident = server_launches(harness, lookup, Some(&session), None);
        let lookup = LaunchLookup::Server("playwright");
        let relative = server_launches(harness, lookup, Some(&session), Some("home"));
        set_test_home(None);
        assert!(from_hook.is_some(), "{harness}");
        assert!(from_resident.is_none(), "{harness}");
        assert!(
            relative.is_none(),
            "{harness}: a relative home is not a home"
        );
    }
}

/// Guard's installer wrapping `playwright` in the relay, launched by `runtime`.
fn relayed(runtime: &str, relay_args: &[&str]) -> Value {
    let mut args = vec![
        "mcp-relay",
        "python3",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "codex-mcp-proxy",
        "--guard-home",
        "/guard-home",
        "--server-name",
        "playwright",
        "--config-path",
        "/config.toml",
    ];
    args.extend_from_slice(relay_args);
    json!({"command": runtime, "args": args})
}

fn relayed_packages(entry: &Value) -> Option<Vec<String>> {
    let fixture = Fixture::new(entry);
    let session = fixture.session();
    set_test_home(Some(fixture.home.path().to_path_buf()));
    let found = server_launches(
        "codex",
        LaunchLookup::Server("playwright"),
        Some(&session),
        None,
    );
    set_test_home(None);
    found.map(|launches| launches.into_iter().map(|launch| launch.package).collect())
}

#[test]
fn guard_relay_launched_by_this_runtime_is_read_as_the_launch_it_wraps() {
    let own = std::env::current_exe().expect("test executable");
    let own = own.to_str().expect("printable");
    let wrapped = relayed(
        own,
        &["--command", "npx", "--arg=-y", "--arg=@playwright/mcp"],
    );
    // The fixture's home holds the session directory, so the user config is also its project
    // layer and the entry is read twice.
    assert_eq!(
        relayed_packages(&wrapped),
        Some(vec!["@playwright/mcp".to_owned(); 2])
    );
    // The wrapped launch is checked as any other: an attach variable it passes through, a value
    // the harness may expand or a driver configuration file keeps the review.
    for extra in [
        vec!["--server-env-key", "PLAYWRIGHT_CDP_ENDPOINT"],
        vec!["--arg=$PROFILE"],
        vec!["--arg=--config", "--arg=c.json"],
    ] {
        let mut args = vec!["--command", "npx", "--arg=@playwright/mcp"];
        args.extend(extra.iter().copied());
        assert_eq!(relayed_packages(&relayed(own, &args)), None, "{extra:?}");
    }
    // A relay argv the relay itself refuses keeps the review.
    assert_eq!(relayed_packages(&relayed(own, &["--unknown", "x"])), None);
}

#[test]
fn a_relay_launched_by_any_other_executable_keeps_the_review() {
    let dir = tempfile::tempdir().expect("other runtime");
    let other = dir.path().join("hol-guard-runtime");
    std::fs::write(&other, "#!/bin/sh\n").expect("other runtime");
    let other = other.to_str().expect("printable");
    // The launch is read as the other executable's own, or not at all, never as the one it wraps.
    let wrapped = relayed(other, &["--command", "npx", "--arg=@playwright/mcp"]);
    let wrapped_package = |entry: &Value| {
        relayed_packages(entry)
            .unwrap_or_default()
            .iter()
            .any(|package| package == "@playwright/mcp")
    };
    assert!(!wrapped_package(&wrapped));
    // A relative name is never this runtime.
    let relative = relayed(
        "hol-guard-runtime",
        &["--command", "npx", "--arg=@playwright/mcp"],
    );
    assert!(!wrapped_package(&relative));
}

#[test]
fn only_a_server_every_entry_wraps_in_this_runtimes_relay_reads_as_relayed() {
    let own = std::env::current_exe().expect("test executable");
    let own = own.to_str().expect("printable");
    let guard_home = tempfile::tempdir().expect("guard home");
    let relayed_with = |entry: &Value, home: &Path| {
        let fixture = Fixture::new(entry);
        let session = fixture.session();
        set_test_home(Some(fixture.home.path().to_path_buf()));
        let found = server_relayed(
            "codex",
            LaunchLookup::Server("playwright"),
            Some(&session),
            None,
            home,
        );
        set_test_home(None);
        found
    };
    let wraps = ["--command", "npx", "--arg=@playwright/mcp"];
    // `relayed` names `/guard-home`: each entry is moved to the real home, escaped as JSON text
    // (a Windows path holds backslashes), so only the launch checks can tell the entries apart.
    let named = serde_json::to_string(guard_home.path().to_str().expect("printable")).unwrap();
    let named = &named[1..named.len() - 1];
    let at_home = |entry: Value| -> Value {
        serde_json::from_str(&entry.to_string().replace("/guard-home", named)).unwrap()
    };
    let relayed_here = |entry: Value| relayed_with(&at_home(entry), guard_home.path());
    assert!(relayed_here(relayed(own, &wraps)));
    // Windows finds `npx` under a name that ends in capitals.
    let windows = ["--command", r"C:\node\npx.CMD", "--arg=@playwright/mcp"];
    assert!(relayed_here(relayed(own, &windows)));
    let elsewhere = tempfile::tempdir().expect("another home");
    assert!(!relayed_with(
        &at_home(relayed(own, &wraps)),
        elsewhere.path()
    ));
    // A home that does not exist reads as no relay.
    let missing = guard_home.path().join("missing");
    assert!(!relayed_with(&at_home(relayed(own, &wraps)), &missing));
    assert!(!relayed_here(plain()));
    let attach = [&wraps[..], &["--server-env-key", "PLAYWRIGHT_CDP_ENDPOINT"]].concat();
    assert!(!relayed_here(relayed(own, &attach)));
    assert!(!relayed_here(relayed("hol-guard-runtime", &wraps)));
}
