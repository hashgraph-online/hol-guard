//! How an MCP server entry starts a browser driver, for
//! `browser_driver_connect`: the driver's own program, or its package handed
//! to a package runner, and the exact version that package is pinned to.

use serde_json::{Map, Value};

use super::Driver;

impl Driver {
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
        self.launch_of(entry).is_some()
    }

    /// The exact version an entry starts through a package runner, such as
    /// `0.0.86` for `@playwright/mcp@0.0.86`. A tag, a range, a pre-release
    /// or a bare package name is no version, and an installed program has
    /// none Guard could vouch for.
    pub(crate) fn pins(&self, entry: &Map<String, Value>) -> Option<String> {
        match self.launch_of(entry)? {
            Launch::Package(spec) => exact_version(&spec).map(str::to_owned),
            Launch::Program => None,
        }
    }

    /// Whether an entry that runs this driver lets the version float: it
    /// hands the package runner a spec with no exact version, such as
    /// `@playwright/mcp@latest` or a bare `@playwright/mcp`. Each launch of
    /// such an entry may run a version nobody connected, so Guard's package
    /// policy keeps reviewing it. An entry that runs an installed program has
    /// no spec Guard could pin and is not reported.
    pub(crate) fn floats(&self, entry: &Map<String, Value>) -> bool {
        matches!(self.launch_of(entry), Some(Launch::Package(spec)) if exact_version(&spec).is_none())
    }

    /// Whether an entry passes every option Guard writes after the package,
    /// such as `--isolated` for a temporary browser profile.
    pub(crate) fn passes_options(&self, entry: &Map<String, Value>) -> bool {
        let args: Vec<&str> = entry
            .get("args")
            .and_then(Value::as_array)
            .map(|args| args.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        self.options.iter().all(|option| args.contains(option))
    }

    /// Whether an entry hands this driver's package to a package runner, at
    /// any version: the shape Guard writes, so a re-pin may replace it.
    pub(crate) fn runs_package(&self, entry: &Map<String, Value>) -> bool {
        matches!(self.launch_of(entry), Some(Launch::Package(_)))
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
        match self.runs(&program, rest)? {
            Launch::Package(spec) => Some(spec),
            Launch::Program => None,
        }
    }

    fn launch_of(&self, entry: &Map<String, Value>) -> Option<Launch> {
        let command = entry.get("command").and_then(Value::as_str)?;
        let args: Vec<&str> = entry
            .get("args")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        self.runs(command, &args)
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
