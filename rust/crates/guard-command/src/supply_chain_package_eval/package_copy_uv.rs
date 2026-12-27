//! Advisory uv fix selection: the package intent parser still owns decisions.

use super::super::uv_sync_install_set::normalize_python_name;
use super::{optional_string, Map, Value};
use crate::package_intent_common::{
    collect_package_specs_with, python_target, UV_ADD_VALUE_OPTIONS, UV_PIP_INSTALL_VALUE_OPTIONS,
};
use crate::package_manager_command::strip_package_manager_global_options;

/// Retain the existing unnamed requirements fallback heuristic, but omit a
/// suggestion for conflicting named modes or ambiguous leading option values.
pub(super) fn uses_uv_pip_install(package: &Map<String, Value>) -> Option<bool> {
    let command = optional_string(package.get("redactedCommand")).unwrap_or_default();
    let name = normalize_python_name(&optional_string(package.get("name")).unwrap_or_default());
    let tokens = crate::command_launcher_floors::shlex_split(&command).ok()?;
    let mut installs = Vec::new();
    for clause in tokens.split(|token| token == ";") {
        if let Some((mode, names)) = uv_install(clause).ok()? {
            installs.push((mode, names));
        }
    }
    let mut naming = installs
        .iter()
        .filter(|(_, names)| names.contains(&name))
        .map(|(mode, _)| *mode);
    if let Some(mode) = naming.next() {
        // The same explicitly named package in both modes has no unique fix.
        return naming.all(|other| other == mode).then_some(mode);
    }
    // Existing heuristic: an unnamed package may have come from a
    // requirements file. This PR does not change mixed-mode preference.
    (!installs.is_empty()).then(|| installs.iter().any(|(mode, _)| *mode))
}

/// Finite copy-only reading of leading uv options. Disagreement with the
/// shared parser or unknown grammar omits the suggestion, never a decision.
fn uv_copy_verb_index(tokens: &[String]) -> Option<usize> {
    const VALUES: &[&str] = &[
        "--cache-dir",
        "--config-file",
        "--directory",
        "--index",
        "--python",
        "--project",
    ];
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
        } else {
            return matches!(word, "add" | "pip" | "sync").then_some(index);
        }
    }
    None
}

/// Reject missing operands for known value-taking install options. Other
/// post-verb grammar and workspace option forwarding remain unchanged.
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

type UvInstall = (bool, Vec<String>);

/// Parse one uv install for copy; reject ambiguous uv clauses.
fn uv_install(tokens: &[String]) -> Result<Option<UvInstall>, ()> {
    if !tokens.first().is_some_and(|command| {
        command
            .rsplit('/')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("uv"))
    }) {
        return Ok(None);
    }
    let words = strip_package_manager_global_options(tokens);
    if words.get(1..) != tokens.get(uv_copy_verb_index(tokens).ok_or(())?..) {
        return Err(());
    }
    let (mode, args, values) = match words.get(1).map(String::as_str).ok_or(())? {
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
    Ok(Some((mode, names)))
}
