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

use serde_json::{json, Map, Value};

use crate::cloud_actions_host_apply::files::sha256_hex;
use crate::cloud_actions_host_config::{entry_turned_off, plan_server_text, ServerPlan};

#[path = "browser_driver_connect_protocol.rs"]
mod protocol;
#[cfg(test)]
#[path = "browser_driver_connect_tests.rs"]
mod tests;
#[path = "browser_driver_connect_write.rs"]
mod write;

pub(crate) use self::protocol::chrome_installed;
pub(crate) use self::write::Failure;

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
        programs: &["mcp-server-playwright"],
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
        programs: &["chrome-devtools-mcp"],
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

impl Driver {
    pub(crate) fn args(&self) -> Vec<String> {
        ["-y", self.pinned]
            .iter()
            .chain(self.options)
            .map(|arg| (*arg).to_owned())
            .collect()
    }

    /// The exact package version the entry starts, such as `0.0.86`.
    pub(crate) fn version(&self) -> &'static str {
        let name = package_name(self.pinned);
        self.pinned.get(name.len() + 1..).unwrap_or_default()
    }

    /// The npm package the entry starts, such as `@playwright/mcp`.
    pub(crate) fn package(&self) -> &'static str {
        package_name(self.pinned)
    }

    /// The registry integrity value of the pinned version.
    pub(crate) fn integrity(&self) -> &'static str {
        self.integrity
    }

    /// Whether an existing entry already runs this driver, by what it runs
    /// and never by its name: an entry under the driver's name that runs
    /// something else is a conflict, not a connected driver. Only the program
    /// that runs counts: the driver's own program, or its package handed to a
    /// package runner (`npx`, `bunx`, `pnpm dlx`, `npm exec`, behind `cmd /c`
    /// on Windows). A driver name among another program's arguments does not.
    fn launches(&self, entry: &Map<String, Value>) -> bool {
        self.launch_of(entry).is_some()
    }

    /// Whether an entry starts the exact pinned package through a package
    /// runner. An installed program has no version Guard could vouch for.
    pub(crate) fn pins(&self, entry: &Map<String, Value>) -> bool {
        matches!(self.launch_of(entry), Some(Launch::Package(spec)) if spec == self.pinned)
    }

    /// Whether an entry that runs this driver lets the version float: it
    /// hands the package runner a spec other than the exact pin, such as
    /// `@playwright/mcp@latest` or a bare `@playwright/mcp`. Each launch of
    /// such an entry may run a version nobody connected, so Guard's package
    /// policy keeps reviewing it. An entry that runs an installed program has
    /// no spec Guard could pin and is not reported.
    pub(crate) fn floats(&self, entry: &Map<String, Value>) -> bool {
        matches!(self.launch_of(entry), Some(Launch::Package(spec)) if spec != self.pinned)
    }

    fn launch_of(&self, entry: &Map<String, Value>) -> Option<Launch> {
        let (command, args) = protocol::launch(entry)?;
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.runs(&command, &args)
    }

    fn runs(&self, command: &str, args: &[&str]) -> Option<Launch> {
        let program = program_name(command);
        if self.programs.contains(&program.as_str()) {
            return Some(Launch::Program);
        }
        let launched = match (program.as_str(), args.first().copied()) {
            ("cmd", Some(flag)) if flag.eq_ignore_ascii_case("/c") => {
                return args.get(1).and_then(|inner| self.runs(inner, &args[2..]));
            }
            ("npx" | "bunx" | "pnpx", _) => args,
            ("npm" | "pnpm" | "yarn" | "bun", Some("exec" | "dlx" | "x")) => &args[1..],
            _ => return None,
        };
        self.runner_starts(launched)
    }

    /// What a package runner given `args` starts of this driver: a
    /// `--package` value or the first word that is not an option.
    fn runner_starts(&self, args: &[&str]) -> Option<Launch> {
        let mut words = args.iter().copied();
        while let Some(word) = words.next() {
            let package = match word {
                "-p" | "--package" => words.next(),
                "--" => continue,
                _ => match word.strip_prefix("--package=") {
                    Some(value) => Some(value),
                    None if word.starts_with('-') => continue,
                    None if self.packages.contains(&package_name(word)) => {
                        return Some(Launch::Package(word.to_owned()));
                    }
                    None if self.programs.contains(&program_name(word).as_str()) => {
                        return Some(Launch::Program);
                    }
                    None => return None,
                },
            };
            if let Some(package) =
                package.filter(|package| self.packages.contains(&package_name(package)))
            {
                return Some(Launch::Package(package.to_owned()));
            }
        }
        None
    }
}

/// How an entry starts a driver.
enum Launch {
    /// The driver's own installed program.
    Program,
    /// The driver's package spec handed to a package runner.
    Package(String),
}

/// `/usr/bin/npx`, `npx.cmd` and `NPX.EXE` read as `npx`.
fn program_name(word: &str) -> String {
    let file = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lower = file.to_ascii_lowercase();
    [".cmd", ".exe", ".bat", ".ps1"]
        .iter()
        .find_map(|suffix| lower.strip_suffix(suffix))
        .map_or_else(|| lower.clone(), str::to_owned)
}

/// `@scope/name@1.2` and `name@latest` read as the package name.
fn package_name(word: &str) -> &str {
    let start = usize::from(word.starts_with('@'));
    match word[start..].find('@') {
        Some(at) => &word[..start + at],
        None => word,
    }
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
    /// Whether an active entry starts the exact pinned package.
    pub(crate) pinned_launch: bool,
    /// The protocol protection of the active entries that run this driver.
    pub(crate) protection: Option<protocol::Protection>,
}

impl Plan {
    pub(crate) fn before_sha256(&self) -> Option<String> {
        self.before.as_deref().map(sha256_hex)
    }

    /// Whether confirming this plan writes anything.
    pub(crate) fn writes(&self) -> bool {
        matches!(self.server.action, "create_file" | "add")
    }

    /// An entry already starts the exact pinned version, but Guard has not
    /// recorded that version: confirming records it and writes nothing.
    pub(crate) fn records_only(&self, guard_home: &Path) -> bool {
        self.server.action == "already_connected"
            && self.floating.is_empty()
            && self.pinned_launch
            && !crate::browser_driver_record::is_recorded(guard_home, self.driver)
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
            "pinned_version": self.driver.version(),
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
        "This entry does not start {pinned}, the version Guard connects. A tag such as \
         `@latest` or a bare package name can start a version you never connected, so \
         Guard asks each time it starts. To pin it, change {package} to `{pinned}` in the \
         entry's arguments, then connect again so Guard records that version.",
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
    let floating = std::cell::RefCell::new(Vec::<String>::new());
    let pinned_launch = std::cell::Cell::new(false);
    let protection = std::cell::Cell::new(None::<protocol::Protection>);
    let server = plan_server_text(
        harness,
        text,
        driver.server,
        driver.command,
        &driver.args(),
        &|name, entry| {
            let floats = driver.floats(entry) && !entry_turned_off(entry);
            if driver.pins(entry) && !entry_turned_off(entry) {
                pinned_launch.set(true);
            }
            let mut floating = floating.borrow_mut();
            if floats && !floating.iter().any(|known| known == name) {
                floating.push(name.to_owned());
            }
            let launches = driver.launches(entry);
            if launches && !entry_turned_off(entry) {
                protection.set(protocol::joined(protection.get(), harness, entry));
            }
            launches
        },
    )
    .ok_or_else(|| Failure::new("harness_unknown", "Guard does not edit this AI tool."))?;
    Ok(Plan {
        driver,
        harness,
        path,
        server,
        before,
        floating: floating.into_inner(),
        pinned_launch: pinned_launch.get(),
        protection: protection.get(),
    })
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
) -> Result<Value, Failure> {
    let plan = plan(driver_name, harness, environment)?;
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
        crate::browser_driver_record::record(guard_home, plan.driver, &now).unwrap_or(false)
    } else {
        crate::browser_driver_record::is_recorded(guard_home, plan.driver)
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
    Ok(answer)
}

/// The dashboard page where the person confirms connecting `driver` to `harness`.
pub(crate) fn connect_page_path(driver: &Driver, harness: &str) -> String {
    format!("/extensions/browser/connect/{}/{harness}", driver.id)
}

pub(crate) use crate::browser_connect_link::{connect_link, locator_connect_link};
