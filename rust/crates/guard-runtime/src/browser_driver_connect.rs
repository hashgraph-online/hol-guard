//! Connecting a first-party browser driver to an AI tool: the one MCP server
//! entry `hol-guard browser connect` previews and the dashboard's connect page
//! writes after the person confirms it.
//!
//! The entry launches the driver's published package with an isolated
//! browser profile, so the agent never drives the person's signed-in browser
//! unless they change it themselves. Nothing here writes on its own: the CLI
//! only previews and prints a signed link, and the daemon writes only after a
//! one-use challenge from the preview the person saw comes back
//! (`browser_driver_connect_routes.rs`). The settings text is edited by the
//! same editors as the Cloud actions entry, so other settings, comments and
//! layout stay as they were; the write is in `browser_driver_connect_write.rs`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::browser_driver_pin::Pin;
use crate::cloud_actions_host_apply::files::sha256_hex;
use crate::cloud_actions_host_config::{
    active_servers, entry_turned_off, plan_server_replace, plan_server_text, ServerPlan,
};

#[path = "browser_driver_connect_protocol.rs"]
mod protocol;
#[cfg(test)]
#[path = "browser_driver_connect_tests.rs"]
mod tests;
#[path = "browser_driver_connect_write.rs"]
pub(crate) mod write;

#[path = "browser_driver_launch.rs"]
mod launch;

pub(crate) use self::launch::exact_version;
use self::launch::Started;
pub(crate) use self::protocol::chrome_installed;
pub(crate) use self::write::{backups_dir, Failure};

/// One driver Guard can connect.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Driver {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    /// The MCP server name the entry is written under.
    pub(crate) server: &'static str,
    /// The npm packages that run this driver, under any entry name.
    packages: &'static [&'static str],
    /// The programs those packages install, run directly or by path.
    programs: &'static [&'static str],
    command: &'static str,
    /// The package the entry starts, at the exact version Guard vouches for.
    /// A floating tag such as `@latest` changes what runs without anyone
    /// reviewing it, so Guard's package policy asks again on every launch;
    /// an exact version is the same reviewed package each time.
    pinned: &'static str,
    /// The registry's `dist.integrity` for the pinned version, recorded with
    /// the connected driver so a later check can compare what was fetched.
    integrity: &'static str,
    /// The arguments after the pinned package.
    options: &'static [&'static str],
}

pub(crate) const DRIVERS: [Driver; 2] = [
    Driver {
        id: "browser.playwright-mcp",
        label: "Playwright MCP",
        server: "playwright",
        packages: &["@playwright/mcp"],
        programs: &["mcp-server-playwright", "playwright-mcp"],
        command: "npx",
        pinned: "@playwright/mcp@0.0.86",
        integrity: "sha512-4SL9OSINmik3+EObCYJIxH8BkhcqqGU6CM8XIgztW015iBVR9WR6Q0xF180Ery+xuEVyyK5r6nC2bOg3zjgCoA==",
        options: &["--isolated"],
    },
    Driver {
        id: "browser.chrome-devtools-mcp",
        label: "Chrome DevTools MCP",
        server: "chrome-devtools",
        packages: &[
            "chrome-devtools-mcp",
            "@modelcontextprotocol/server-chrome-devtools",
        ],
        programs: &["chrome-devtools-mcp", "chrome-devtools"],
        command: "npx",
        pinned: "chrome-devtools-mcp@1.14.0",
        integrity: "sha512-sO7GYmqnvmjQ0l9jiuvw2DyPxi3nBATFbxvNU8ArapYOUXE79z6fbigKuDbJ8/jsi/4OA3OvHlGq83mHLwemGA==",
        options: &["--isolated"],
    },
];

/// The AI tools Guard writes a driver entry for, with the name people know them by.
pub(crate) const HARNESSES: [(&str, &str); 3] = [
    ("claude-code", "Claude Code"),
    ("codex", "Codex"),
    ("cursor", "Cursor"),
];

/// The variables that move an AI tool's settings file.
const SETTINGS_VARIABLES: [&str; 2] = ["CLAUDE_CONFIG_DIR", "CODEX_HOME"];

impl Driver {
    /// Whether the entry runs the driver with its own temporary profile.
    pub(crate) fn isolated(&self) -> bool {
        self.options.contains(&"--isolated")
    }
}

/// A driver by profile id or by its server name.
pub(crate) fn driver(name: &str) -> Option<&'static Driver> {
    let name = name.trim();
    DRIVERS
        .iter()
        .find(|driver| driver.id == name || driver.server == name)
}

/// The AI tool's display name; `None` for one Guard does not connect.
pub(crate) fn harness_label(slug: &str) -> Option<&'static str> {
    HARNESSES
        .iter()
        .find(|(known, _)| *known == slug)
        .map(|(_, label)| *label)
}

/// Where the AI tool keeps its settings, and what it reads them from.
#[derive(Debug, Clone)]
pub(crate) struct Environment {
    pub(crate) home: PathBuf,
    pub(crate) variables: HashMap<String, String>,
}

impl Environment {
    /// This process's home folder and the AI tools' settings variables.
    pub(crate) fn current() -> Option<Self> {
        let home = crate::claude_hook_bridge::home_directory()?;
        let variables = SETTINGS_VARIABLES
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), std::env::var(name).ok()?)))
            .collect();
        Some(Self { home, variables })
    }
}

/// The settings file the AI tool reads its MCP servers from.
pub(crate) fn settings_path(harness: &str, environment: &Environment) -> Option<PathBuf> {
    let request = json!({
        "op": "settings_path",
        "ai_tool": harness,
        "home": environment.home.to_string_lossy(),
        "environ": environment.variables,
    });
    let answer = crate::cloud_actions_host_apply::answer("settings_path", request)?;
    answer
        .get("path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
}

/// What connecting one driver to one AI tool would change.
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub(crate) driver: &'static Driver,
    pub(crate) harness: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) server: ServerPlan,
    /// The settings file's bytes when read, `None` when it did not exist.
    pub(crate) before: Option<Vec<u8>>,
    /// Entries that run this driver at a floating version, by server name.
    pub(crate) floating: Vec<String>,
    /// Every active entry that starts this driver, without the one a re-pin
    /// replaces.
    pub(crate) started: Vec<Started>,
    /// The version this plan pins: the shipped one unless the person chose
    /// another.
    pub(crate) pin: Pin,
    /// The protocol protection of the active entries in `started`.
    pub(crate) protection: Option<protocol::Protection>,
}

impl Plan {
    pub(crate) fn before_sha256(&self) -> Option<String> {
        self.before.as_deref().map(sha256_hex)
    }

    /// The exact version an active entry starts, when one does.
    pub(crate) fn pinned_launch(&self) -> Option<&str> {
        self.started
            .iter()
            .rev()
            .find_map(|entry| entry.version_of(self.driver))
    }

    /// Whether an active entry runs the driver and every one that does passes
    /// the driver's profile options, such as `--isolated`.
    pub(crate) fn isolated_launch(&self) -> bool {
        !self.started.is_empty() && self.started.iter().all(|entry| entry.passes_options)
    }

    /// Whether confirming this plan writes anything.
    pub(crate) fn writes(&self) -> bool {
        matches!(self.server.action, "create_file" | "add" | "repin")
    }

    /// An entry already starts the version this plan pins, but Guard has
    /// not recorded that version: confirming records it and writes nothing.
    /// Another entry that names no exact version does not stand in the way;
    /// starting that one is still reviewed.
    pub(crate) fn records_only(&self, guard_home: &Path) -> bool {
        self.server.action == "already_connected"
            && starts_at(&self.started, self.driver, &self.pin.version)
            && !crate::browser_driver_record::is_recorded(guard_home, self.driver, &self.pin)
    }

    /// The first version, other than the one this plan pins, that an entry
    /// starts and Guard has not recorded. Starting it is still reviewed, and
    /// only a person naming that version records it.
    pub(crate) fn unrecorded_version(&self, guard_home: &Path) -> Option<&str> {
        let recorded = crate::browser_driver_record::recorded_versions(guard_home, self.driver);
        self.started
            .iter()
            .filter_map(|entry| entry.version_of(self.driver))
            .find(|version| {
                *version != self.pin.version && !recorded.iter().any(|known| known == version)
            })
    }

    /// What the person can do about [`Plan::unrecorded_version`].
    pub(crate) fn unrecorded_note(&self, guard_home: &Path) -> Option<String> {
        let version = self.unrecorded_version(guard_home)?;
        Some(format!(
            "An entry starts {label} {version}, which Guard has not recorded, so starting it is \
             still reviewed. To record that version, run `hol-guard browser connect {server} \
             --harness {harness} --pin {version}`.",
            label = self.driver.label,
            server = self.driver.server,
            harness = self.harness,
        ))
    }

    /// The plan as the CLI and the dashboard show it.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "driver": {"id": self.driver.id, "label": self.driver.label},
            "harness": {"id": self.harness, "label": harness_label(self.harness)},
            "settings_path": self.path.to_string_lossy(),
            "server_name": self.driver.server,
            "entry": self.server.entry,
            "action": self.server.action,
            "connected_as": self.server.connected_as,
            "problem": self.server.problem,
            "isolated_profile": self.driver.isolated(),
            "pinned_version": self.pin.version,
            "shipped_version": self.driver.version(),
            "pin": self.pin.to_json(self.driver, chrono::Utc::now()),
            "floating_entries": self.floating,
            "pin_note": (!self.floating.is_empty()).then(|| pin_note(self.driver)),
            "before_sha256": self.before_sha256(),
            "restart_required": true,
            "restart_note": restart_note(self.harness),
        })
    }
}

/// What to change in an entry that lets the driver's version float.
pub(crate) fn pin_note(driver: &Driver) -> String {
    format!(
        "This entry starts {package} without an exact version. A tag such as `@latest` or a \
         bare package name can start a version you never connected, so Guard asks each time \
         it starts. To pin it, change {package} to `{pinned}` (or another exact version) in \
         the entry's arguments, then connect again so Guard records that version.",
        package = driver.package(),
        pinned = driver.pinned
    )
}

/// What the person must do before the agent sees the driver's tools.
pub(crate) fn restart_note(harness: &str) -> String {
    let label = harness_label(harness).unwrap_or("the AI tool");
    format!(
        "Restart {label} (start a new agent session) to load the browser tools. \
         A session that is already running does not pick up new MCP servers."
    )
}

/// Read the settings file and work out the change; never writes.
pub(crate) fn plan(
    driver_name: &str,
    harness: &str,
    environment: &Environment,
) -> Result<Plan, Failure> {
    plan_pinned(driver_name, harness, environment, None)
}

/// [`plan`] pinning `pin` instead of the shipped version. An entry Guard
/// wrote under the driver's name at another version is re-pinned; an entry
/// the person wrote under another name is left for them to change.
pub(crate) fn plan_pinned(
    driver_name: &str,
    harness: &str,
    environment: &Environment,
    pin: Option<Pin>,
) -> Result<Plan, Failure> {
    let driver = driver(driver_name).ok_or_else(|| {
        Failure::new(
            "driver_unknown",
            "Guard connects browser.playwright-mcp and browser.chrome-devtools-mcp.",
        )
    })?;
    let harness = HARNESSES
        .iter()
        .map(|(slug, _)| *slug)
        .find(|slug| *slug == harness.trim())
        .ok_or_else(|| {
            Failure::new(
                "harness_unknown",
                "Guard connects browser drivers to claude-code, codex and cursor.",
            )
        })?;
    let path = settings_path(harness, environment)
        .ok_or_else(|| Failure::new("settings_unavailable", "The settings file was not found."))?;
    let before = write::read_settings(&path)?;
    let text = match before.as_deref().map(std::str::from_utf8) {
        Some(Err(_)) => {
            return Err(Failure::new(
                "settings_unreadable",
                "The settings file is not UTF-8 text.",
            ))
        }
        Some(Ok(text)) => Some(text),
        None => None,
    };
    let chosen = pin.is_some();
    let pin = pin.unwrap_or_else(|| Pin::shipped(driver));
    let args = driver.args_for(&pin.version);
    let repin = text.filter(|_| chosen).and_then(|text| {
        plan_server_replace(
            harness,
            text,
            driver.server,
            driver.command,
            &args,
            &|entry| driver.has_guard_shape(entry) && !entry_turned_off(entry),
        )
    });
    let server = repin
        .or_else(|| {
            plan_server_text(
                harness,
                text,
                driver.server,
                driver.command,
                &args,
                &|_, entry| driver.launches(entry),
            )
        })
        .ok_or_else(|| Failure::new("harness_unknown", "Guard does not edit this AI tool."))?;
    let replaced = (server.action == "repin").then_some(driver.server);
    let active: Vec<_> = active_servers(harness, text.unwrap_or_default())
        .into_iter()
        .filter(|entry| Some(entry.name.as_str()) != replaced)
        .collect();
    let started: Vec<Started> = active
        .iter()
        .filter_map(|entry| driver.started(entry))
        .collect();
    let protection = active
        .iter()
        .filter(|entry| driver.launches(&entry.entry))
        .fold(None, |known, entry| {
            protocol::joined(known, harness, &entry.entry)
        });
    let floating = started
        .iter()
        .filter(|entry| entry.floats())
        .map(|entry| entry.name.clone())
        .collect();
    let server = held_elsewhere(server, chosen, &started, &pin, driver);
    Ok(Plan {
        driver,
        harness,
        path,
        server,
        before,
        floating,
        started,
        pin,
        protection,
    })
}

/// Whether an entry starts the driver's own package at exactly `version`.
fn starts_at(started: &[Started], driver: &Driver, version: &str) -> bool {
    started
        .iter()
        .any(|entry| entry.version_of(driver) == Some(version))
}

/// A version chosen by hand while only entries Guard did not write start the
/// driver, none of them at that version of the driver's own package. Guard
/// re-pins only its own entry, so the person changes that entry by hand
/// instead of Guard rewriting it.
fn held_elsewhere(
    server: ServerPlan,
    chosen: bool,
    started: &[Started],
    pin: &Pin,
    driver: &Driver,
) -> ServerPlan {
    if !chosen || server.action != "already_connected" || starts_at(started, driver, &pin.version) {
        return server;
    }
    let names = server.connected_as.join(", ");
    ServerPlan {
        action: "conflict",
        problem: Some(format!(
            "{names} already starts {label}, but not as {package}@{version}. Change that entry \
             to {package}@{version}, or remove it and connect again.",
            label = driver.label,
            package = driver.package(),
            version = pin.version
        )),
        after: None,
        ..server
    }
}

/// Re-read the settings and write the entry, only while the file still holds
/// what the confirmed preview read. A copy of the earlier file is kept in
/// `guard_home`.
pub(crate) fn connect(
    driver_name: &str,
    harness: &str,
    environment: &Environment,
    guard_home: &Path,
    before_sha256: Option<&str>,
    pin: Option<Pin>,
) -> Result<Value, Failure> {
    let plan = plan_pinned(driver_name, harness, environment, pin)?;
    let records_only = plan.records_only(guard_home);
    if plan.before_sha256().as_deref() != before_sha256 {
        return Err(Failure::new(
            "settings_changed",
            "The settings file changed after the preview. Review the new preview and confirm again.",
        ));
    }
    if plan.writes() {
        let after = plan.server.after.as_deref().unwrap_or_default();
        write::write_settings(&write::Write {
            path: &plan.path,
            guard_home,
            harness: plan.harness,
            before: plan.before.as_deref(),
            after: after.as_bytes(),
        })?;
    } else if plan.server.action != "already_connected" {
        let problem = plan.server.problem.as_deref();
        return Err(Failure::new(
            "settings_unwritable",
            problem.unwrap_or("Guard cannot add the entry to this settings file."),
        ));
    }
    // The entry is in place; record the driver version in the package
    // policy's store so the harness launching it is not asked about again.
    // After a write, a store that is missing or busy leaves the launch
    // reviewed as before, which the answer reports rather than failing the
    // connect. A confirmation that only records fails when it cannot. An
    // entry Guard did not write and does not pin is not recorded.
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let recorded = if plan.writes() || records_only {
        crate::browser_driver_record::record(guard_home, plan.driver, &plan.pin, &now)
            .unwrap_or(false)
    } else {
        crate::browser_driver_record::is_recorded(guard_home, plan.driver, &plan.pin)
    };
    if records_only && !recorded {
        return Err(Failure::new(
            "driver_not_recorded",
            "Guard could not record the driver version. Try again in a moment.",
        ));
    }
    let mut answer = plan.to_json();
    answer["connected"] = json!(true);
    answer["written"] = json!(plan.writes());
    answer["driver_recorded"] = json!(recorded);
    let recorded_now = recorded && (plan.writes() || records_only);
    answer["wrote"] = crate::browser_driver_connect_receipt::receipt(
        &plan,
        guard_home,
        plan.writes(),
        recorded_now,
    );
    Ok(answer)
}

/// The dashboard page where the person confirms connecting `driver` to `harness`.
pub(crate) fn connect_page_path(driver: &Driver, harness: &str, version: Option<&str>) -> String {
    match version {
        Some(version) => format!(
            "/extensions/browser/connect/{}/{harness}/{version}",
            driver.id
        ),
        None => format!("/extensions/browser/connect/{}/{harness}", driver.id),
    }
}

pub(crate) use crate::browser_connect_link::{locator_connect_link, pinned_connect_link};
