//! Advisory uv fix selection: the package intent parser still owns decisions.

use super::super::uv_sync_install_set::normalize_python_name;
use super::{optional_string, Map, Value};
use crate::package_intent_common::{
    collect_package_specs_with, python_target, UV_ADD_VALUE_OPTIONS, UV_PIP_INSTALL_VALUE_OPTIONS,
};
use crate::package_manager_command::strip_package_manager_global_options;

struct UvPrefix {
    environment: bool,
    flags: Vec<&'static str>,
}

impl UvPrefix {
    fn same_constraints(&self, other: &Self) -> bool {
        self.environment == other.environment
            && self.flags.len() == other.flags.len()
            && self.flags.iter().all(|flag| other.flags.contains(flag))
    }

    fn render(&self) -> String {
        let mut prefix = String::from("uv");
        for flag in &self.flags {
            prefix.push(' ');
            prefix.push_str(flag);
        }
        prefix.push_str(if self.environment {
            " pip install"
        } else {
            " add"
        });
        prefix
    }
}

struct UvInstall {
    prefix: UvPrefix,
    names: Vec<String>,
}

enum UvClause {
    Unrelated,
    NoNamedInstall,
    Install(UvInstall),
}

/// Preserve the independent named install's mode and finite copy flags.
/// The unnamed requirements fallback remains only for direct install chains
/// without these flags or clauses which may resolve additional packages.
pub(super) fn uv_fix_prefix(package: &Map<String, Value>) -> Option<String> {
    let command = optional_string(package.get("redactedCommand")).unwrap_or_default();
    let name = normalize_python_name(&optional_string(package.get("name")).unwrap_or_default());
    let tokens = crate::command_launcher_floors::shlex_split(&command).ok()?;
    let mut installs = Vec::new();
    let mut no_named_install = false;
    for clause in tokens.split(|token| token == ";") {
        match uv_install(clause).ok()? {
            UvClause::Install(install) => installs.push(install),
            UvClause::NoNamedInstall => no_named_install = true,
            UvClause::Unrelated => {}
        }
    }
    let mut naming = installs
        .iter()
        .filter(|install| install.names.contains(&name))
        .map(|install| &install.prefix);
    if let Some(prefix) = naming.next() {
        return naming
            .all(|other| prefix.same_constraints(other))
            .then(|| prefix.render());
    }
    if no_named_install
        || installs
            .iter()
            .any(|install| !install.prefix.flags.is_empty())
    {
        return None;
    }
    // Existing unnamed requirements heuristic, without a flag to lose.
    (!installs.is_empty()).then(|| {
        let environment = installs.iter().any(|install| install.prefix.environment);
        UvPrefix {
            environment,
            flags: Vec::new(),
        }
        .render()
    })
}

/// Finite copy-only reading of leading uv options. Disagreement with the
/// shared parser or unknown grammar omits the suggestion, never a decision.
fn uv_copy_verb_index(tokens: &[String]) -> Option<(usize, Vec<&'static str>)> {
    const VALUES: &[&str] = &[
        "--cache-dir",
        "--config-file",
        "--directory",
        "--index",
        "--python",
        "--project",
    ];
    let mut flags = Vec::new();
    let mut options = tokens.iter().enumerate().skip(1);
    while let Some((index, token)) = options.next() {
        let word = token.as_str();
        if VALUES.contains(&word) {
            let (_, value) = options.next()?;
            if value.is_empty() || value.starts_with('-') {
                return None;
            }
        } else if let Some((key, value)) = word.split_once('=') {
            if !VALUES.contains(&key) || value.is_empty() {
                return None;
            }
        } else if matches!(
            word,
            "--no-progress" | "--quiet" | "--verbose" | "-q" | "-v"
        ) {
            continue;
        } else if word == "--offline" {
            if !flags.contains(&"--offline") {
                flags.push("--offline");
            }
        } else if word == "--no-cache" {
            if !flags.contains(&"--no-cache") {
                flags.push("--no-cache");
            }
        } else {
            return matches!(word, "add" | "pip" | "sync" | "run").then_some((index, flags));
        }
    }
    None
}

/// Reject missing known option values or unbound trailing copy constraints.
/// Other post-verb grammar and workspace option forwarding remain unchanged.
fn known_install_values_complete(args: &[String], values: &[&str]) -> bool {
    const COMMON: &[&str] = &[
        "-r",
        "--extra-index-url",
        "--index-url",
        "--prefix",
        "--registry",
        "--requirement",
        "-e",
        "--editable",
    ];
    if args.is_empty() {
        return false;
    }
    let mut words = args.iter();
    while let Some(token) = words.next() {
        let (key, inline) = token
            .split_once('=')
            .map_or((token.as_str(), None), |(key, value)| (key, Some(value)));
        // Only leading flags have a checked binding to the command prefix.
        // Do not emit a generic command that could drop a trailing constraint.
        if matches!(key, "--offline" | "--no-cache" | "--no-cache-dir" | "-n") {
            return false;
        }
        if COMMON.contains(&key) || values.contains(&key) {
            let Some(value) = inline.or_else(|| words.next().map(String::as_str)) else {
                return false;
            };
            if value.is_empty() || value.starts_with('-') {
                return false;
            }
        }
    }
    true
}

/// uv sync and a bare direct program run can resolve project dependencies.
/// They have no explicit install targets in this finite copy grammar; they
/// do not justify an unnamed fallback and are not classified as read-only.
fn no_named_install(words: &[String]) -> bool {
    match words {
        [_, command] => command == "sync",
        [_, command, arg] if command == "run" => !arg.is_empty() && !arg.starts_with('-'),
        [_, command, arg] if command == "pip" => {
            matches!(arg.as_str(), "list" | "freeze" | "check")
        }
        _ => false,
    }
}

/// Parse one uv clause for advisory copy; reject ambiguous uv grammar.
fn uv_install(tokens: &[String]) -> Result<UvClause, ()> {
    if !tokens.first().is_some_and(|command| {
        command
            .rsplit('/')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("uv"))
    }) {
        return Ok(UvClause::Unrelated);
    }
    let words = strip_package_manager_global_options(tokens);
    let (verb, flags) = uv_copy_verb_index(tokens).ok_or(())?;
    if words.get(1..) != tokens.get(verb..) {
        return Err(());
    }
    if no_named_install(&words) {
        return Ok(UvClause::NoNamedInstall);
    }
    let (environment, args, values) = match words.get(1).map(String::as_str).ok_or(())? {
        "add" => (false, &words[2..], UV_ADD_VALUE_OPTIONS),
        "pip" if words.get(2).is_some_and(|word| word == "install") => {
            (true, &words[3..], UV_PIP_INSTALL_VALUE_OPTIONS)
        }
        _ => return Err(()),
    };
    if !known_install_values_complete(args, values) {
        return Err(());
    }
    let names = collect_package_specs_with(args, values)
        .iter()
        .filter_map(|spec| python_target(spec, false, None, Vec::new()).package_name)
        .map(|name| normalize_python_name(&name))
        .collect();
    Ok(UvClause::Install(UvInstall {
        prefix: UvPrefix { environment, flags },
        names,
    }))
}
