//! How an MCP server entry starts a browser driver, for
//! `browser_driver_connect`: the driver's own program, or its package handed
//! to a package runner, and the exact version that package is pinned to.

use serde_json::{Map, Value};

use super::Driver;
use crate::cloud_actions_host_config::ActiveServer;

/// One active settings entry that starts a driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Started {
    /// The entry's name in the settings file.
    pub(crate) name: String,
    /// The npm package the entry hands to a package runner; `None` for an
    /// installed program, which has no version Guard could vouch for.
    package: Option<String>,
    /// The exact version of that package; `None` when it floats.
    version: Option<String>,
    /// Whether this is the entry Guard writes, which it may re-pin.
    pub(crate) guard_owned: bool,
    /// Whether the entry passes every option Guard writes after the package,
    /// such as `--isolated` for a temporary browser profile.
    pub(crate) passes_options: bool,
    /// Whether npm reads the options after the package itself, so one meant
    /// for the driver has to follow a `--`.
    pub(crate) npm_keeps_options: bool,
}

impl Started {
    /// The exact version of `driver`'s own package this entry starts. A
    /// driver's older package name is another package, which Guard neither
    /// records nor compares versions with.
    pub(crate) fn version_of(&self, driver: &Driver) -> Option<&str> {
        self.version
            .as_deref()
            .filter(|_| self.package.as_deref() == Some(driver.package()))
    }

    /// Whether the entry lets the version float: it hands the package runner
    /// a spec with no exact version, such as `@playwright/mcp@latest` or a
    /// bare `@playwright/mcp`. Each launch may run a version nobody connected,
    /// so Guard's package policy keeps reviewing it. An installed program has
    /// no spec Guard could pin and is not reported.
    pub(crate) fn floats(&self) -> bool {
        self.package.is_some() && self.version.is_none()
    }

    /// [`Started::floats`] for `driver`'s own package. Its older package name
    /// is another package, which no version number turns into this one.
    pub(super) fn floats_in(&self, driver: &Driver) -> bool {
        self.floats() && self.package.as_deref() == Some(driver.package())
    }
}

impl super::Plan {
    /// Whether an entry that leaves one of the driver's options off is an
    /// `npm exec` launch, whose options need a `--` in front.
    pub(crate) fn npm_keeps_options(&self) -> bool {
        self.started
            .iter()
            .any(|entry| !entry.passes_options && entry.npm_keeps_options)
    }

    /// Every exact version the active entries start.
    pub(crate) fn pinned_launches(&self) -> Vec<&str> {
        self.started
            .iter()
            .filter_map(|entry| entry.version_of(self.driver))
            .collect()
    }

    /// The active entries that run an installed program or an older package
    /// name, so nothing says which version of the driver's package runs.
    pub(crate) fn unversioned(&self) -> Vec<&str> {
        self.started
            .iter()
            .filter(|entry| !entry.floats() && entry.version_of(self.driver).is_none())
            .map(|entry| entry.name.as_str())
            .collect()
    }
}

impl Driver {
    #[cfg(test)]
    pub(crate) fn args(&self) -> Vec<String> {
        self.args_for(self.version())
    }

    /// The entry's arguments with the package pinned to `version`.
    pub(crate) fn args_for(&self, version: &str) -> Vec<String> {
        let spec = format!("{}@{version}", self.package());
        ["-y", spec.as_str()]
            .into_iter()
            .chain(self.options.iter().copied())
            .map(str::to_owned)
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
    pub(crate) fn launches(&self, entry: &Map<String, Value>) -> bool {
        self.with_launch(entry, |_| ()).is_some()
    }

    /// How an active entry starts this driver; `None` when it runs something
    /// else.
    pub(crate) fn started(&self, server: &ActiveServer) -> Option<Started> {
        self.with_launch(&server.entry, |launched| {
            let Launched {
                launch,
                passed,
                npm_keeps_options,
            } = launched;
            let (package, version) = match launch {
                Launch::Package(spec) => (
                    Some(package_name(&spec).to_owned()),
                    exact_version(&spec).map(str::to_owned),
                ),
                Launch::Program => (None, None),
            };
            Started {
                name: server.name.clone(),
                package,
                version,
                guard_owned: server.name == self.server
                    && server.guard_keys
                    && self.has_guard_shape(&server.entry),
                passes_options: self.options.iter().all(|option| turns_on(&passed, option)),
                npm_keeps_options,
            }
        })
    }

    /// The exact version an entry starts through a package runner, such as
    /// `0.0.86` for `@playwright/mcp@0.0.86`. A tag, a range, a pre-release
    /// or a bare package name is no version, and an installed program has
    /// none Guard could vouch for.
    pub(super) fn pins(&self, entry: &Map<String, Value>) -> Option<String> {
        exact_version(&self.spec_of(entry)?).map(str::to_owned)
    }

    /// Whether an entry is exactly what Guard writes for the version it
    /// pins: the same command and the same arguments, nothing added. Only
    /// such an entry is re-pinned; one the person changed, with an option or
    /// an argument of their own, is left for them so an update never drops
    /// what they set.
    pub(crate) fn has_guard_shape(&self, entry: &Map<String, Value>) -> bool {
        let Some(version) = self.pins(entry) else {
            return false;
        };
        let args: Option<Vec<&str>> = entry
            .get("args")
            .and_then(Value::as_array)
            .map(|args| args.iter().filter_map(Value::as_str).collect());
        entry.get("command").and_then(Value::as_str) == Some(self.command)
            && args.is_some_and(|args| args == self.args_for(&version))
    }

    /// The package spec a running process starts of this driver through a
    /// package runner, read from its command line: `npx -y name@1.2.3`, the
    /// same launch behind `node npx-cli.js`, or the one-word `npm exec
    /// name@1.2.3` title npm gives the process. `None` for any other
    /// process, including the driver's own program, which names no version.
    pub(crate) fn started_by(&self, argv: &[String]) -> Option<String> {
        // A title overwrites the command line in place, leaving empty words behind it.
        let given: Vec<&str> = argv
            .iter()
            .map(String::as_str)
            .filter(|word| !word.is_empty())
            .collect();
        let words: Vec<&str> = match given.as_slice() {
            [title] => title.split_whitespace().collect(),
            _ => given,
        };
        let (first, mut rest) = words.split_first()?;
        let mut program = program_name(first);
        // `node path/to/npx-cli.js ...` runs the package runner its script names.
        if let (true, Some((script, after))) = (
            matches!(program.as_str(), "node" | "bun"),
            rest.split_first(),
        ) {
            let script = program_name(script);
            let runner = match script.strip_suffix(".js").unwrap_or(&script) {
                "npx" | "npx-cli" => Some("npx"),
                "npm" | "npm-cli" => Some("npm"),
                "pnpm" | "pnpm.cjs" => Some("pnpm"),
                "pnpx" => Some("pnpx"),
                _ => None,
            };
            if let Some(runner) = runner {
                program = runner.to_owned();
                rest = after;
            }
        }
        match self.runs(&program, rest)?.launch {
            Launch::Package(spec) => Some(spec),
            Launch::Program => None,
        }
    }

    /// The package spec an entry hands to a package runner to start this
    /// driver; `None` when it starts something else or an installed program.
    pub(crate) fn spec_of(&self, entry: &Map<String, Value>) -> Option<String> {
        self.with_launch(entry, |launched| match launched.launch {
            Launch::Package(spec) => Some(spec),
            Launch::Program => None,
        })
        .flatten()
    }

    /// Project while the decoded argument storage is still in scope. The
    /// relay decoder owns its strings; callers receive only their own result.
    fn with_launch<T>(
        &self,
        entry: &Map<String, Value>,
        project: impl for<'a> FnOnce(Launched<'a>) -> T,
    ) -> Option<T> {
        let (command, arguments) = super::protocol::launch(entry)?;
        let args: Vec<&str> = arguments.iter().map(String::as_str).collect();
        self.runs(&command, &args).map(project)
    }

    /// What `command` starts of this driver, and the arguments that reach the
    /// driver: never an option the package runner keeps for itself.
    fn runs<'a>(&self, command: &str, args: &[&'a str]) -> Option<Launched<'a>> {
        let program = program_name(command);
        if self.programs.contains(&program.as_str()) {
            return Some(Launched {
                launch: Launch::Program,
                passed: args.to_vec(),
                npm_keeps_options: false,
            });
        }
        let launched = match (program.as_str(), args.first().copied()) {
            ("cmd", Some(flag)) if flag.eq_ignore_ascii_case("/c") => {
                return args.get(1).and_then(|inner| self.runs(inner, &args[2..]));
            }
            ("npx" | "bunx" | "pnpx", _) => args,
            ("npm" | "pnpm" | "yarn" | "bun", Some("exec" | "dlx" | "x")) => &args[1..],
            _ => return None,
        };
        let (launch, at) = self.runner_starts(launched)?;
        let (before, after) = (&launched[..at], &launched[at + 1..]);
        // `npm exec` reads every option up to `--` itself, even one that follows the package.
        let kept_by_npm = program == "npm" && !before.contains(&"--");
        let passed = match after.iter().position(|word| *word == "--") {
            Some(end) if kept_by_npm => &after[end + 1..],
            None if kept_by_npm => &[],
            _ => after,
        };
        Some(Launched {
            launch,
            passed: passed.to_vec(),
            npm_keeps_options: kept_by_npm,
        })
    }

    /// What a package runner given `args` starts of this driver. The first
    /// word that is not an option is what runs. Without `--package` that word
    /// names the package; with it, the word names a program the package
    /// installs, so a driver package alongside some other program starts no
    /// driver. Also where in `args` that word is.
    fn runner_starts(&self, args: &[&str]) -> Option<(Launch, usize)> {
        let ours = |package: &&str| self.packages.contains(&package_name(package));
        let mut words = args.iter().copied().enumerate();
        let mut package: Option<&str> = None;
        while let Some((at, word)) = words.next() {
            let value = match word {
                "-p" | "--package" => words.next().map(|(_, value)| value),
                "--" => continue,
                _ => word.strip_prefix("--package="),
            };
            if value.is_some() {
                package = package.or(value.filter(ours));
                continue;
            }
            if word.starts_with('-') {
                continue;
            }
            let runs_package = ours(&word);
            if !runs_package && !self.programs.contains(&program_name(word).as_str()) {
                return None;
            }
            let launch = match package.or(runs_package.then_some(word)) {
                Some(spec) => Launch::Package(spec.to_owned()),
                None => Launch::Program,
            };
            return Some((launch, at));
        }
        None
    }
}

/// What an entry starts of a driver.
struct Launched<'a> {
    launch: Launch,
    /// The arguments that reach the driver.
    passed: Vec<&'a str>,
    npm_keeps_options: bool,
}

/// Whether `passed` leaves the driver's `option`, such as `--isolated`, on. The last word about
/// it counts, so `--isolated=false` or `--no-isolated` after it turns it off again.
fn turns_on(passed: &[&str], option: &str) -> bool {
    let negated = format!("--no-{}", option.trim_start_matches('-'));
    let mut on = false;
    for (at, word) in passed.iter().enumerate() {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (*word, None),
        };
        if name == option {
            let next = passed.get(at + 1).copied();
            on = match value {
                Some(value) => value.eq_ignore_ascii_case("true"),
                None => !next.is_some_and(|next| next.eq_ignore_ascii_case("false")),
            };
        } else if name == negated {
            on = false;
        }
    }
    on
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
pub(super) fn package_name(word: &str) -> &str {
    let start = usize::from(word.starts_with('@'));
    match word[start..].find('@') {
        Some(at) => &word[..start + at],
        None => word,
    }
}

/// The exact stable version in a package spec, such as `1.2.3` in
/// `name@1.2.3`; `None` for a tag, a range, a pre-release or no version.
pub(crate) fn exact_version(spec: &str) -> Option<&str> {
    let version = spec.get(package_name(spec).len() + 1..)?;
    crate::browser_driver_update::stable(version).map(|_| version)
}
