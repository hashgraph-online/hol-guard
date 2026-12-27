//! Advisory uv fix selection: the package intent parser still owns decisions.

use super::super::uv_sync_install_set::normalize_python_name;
use super::{optional_string, Map, Value};
use crate::package_intent_common::{
    collect_package_specs_with, command_name, python_target, UV_ADD_VALUE_OPTIONS,
    UV_PIP_INSTALL_VALUE_OPTIONS,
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
    exact_name_only: bool,
}

enum UvClause {
    Unrelated,
    NoNamedInstall,
    Install(UvInstall),
}

/// Preserve the independent named install's mode and finite copy constraints.
/// Unnamed dependencies must not be assigned to a project or environment
/// when the original install clauses disagree.
pub(super) fn uv_fix_prefix(package: &Map<String, Value>) -> Option<String> {
    let command = optional_string(package.get("redactedCommand")).unwrap_or_default();
    let name = normalize_python_name(&optional_string(package.get("name")).unwrap_or_default());
    if command.len() > crate::command_model::MAX_COMMAND_BYTES {
        return None;
    }
    let mut installs = Vec::new();
    let mut no_named_install = false;
    // The combined redacted command joins quoted argv with bare separators.
    // Split the original text before decoding argv so a quoted ";" stays a value.
    let clauses = crate::data_flow::extract_command_segments(&command);
    if clauses.len() > crate::command_model::MAX_COMMAND_SEGMENTS
        || clauses.join(" ; ") != command
        || clauses.iter().any(|clause| {
            crate::data_flow::split_top_level_pipes(clause).as_slice()
                != std::slice::from_ref(clause)
        })
    {
        return None;
    }
    for clause in clauses {
        let tokens = crate::command_launcher_floors::shlex_split(&clause).ok()?;
        match uv_install(&tokens).ok()? {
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
    let first = &installs.first()?.prefix;
    if no_named_install
        || !first.flags.is_empty()
        || installs.iter().any(|install| install.exact_name_only)
        || !installs
            .iter()
            .all(|install| first.same_constraints(&install.prefix))
    {
        return None;
    }
    Some(first.render())
}

/// Finite copy-only reading of leading uv options. Disagreement with the
/// shared parser or unknown leading grammar omits the suggestion.
fn uv_copy_verb_index(tokens: &[String]) -> Option<(usize, Vec<&'static str>)> {
    const VALUES: &[&str] = &["--cache-dir", "--config-file", "--index"];
    let mut flags = Vec::new();
    let mut options = tokens.iter().enumerate().skip(1);
    while let Some((index, token)) = options.next() {
        let word = token.as_str();
        if unbound_target_option(word) {
            return None;
        }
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

/// Finite registry operand only, excluding local distribution spellings.
fn separator_operand(token: &str) -> bool {
    let name_end = token.find(['=', '<', '>', '!', '~']).unwrap_or(token.len());
    let (name, suffix) = token.split_at(name_end);
    let lower_name = name.to_ascii_lowercase();
    if [".whl", ".zip", ".tar.gz", ".tar.bz2", ".tar.xz"]
        .iter()
        .any(|suffix| lower_name.ends_with(*suffix))
        || python_target(token, false, None, Vec::new()).source_url.is_some()
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name.ends_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    if suffix.is_empty() {
        return true;
    }
    ["==", ">=", "<=", "~=", "!=", ">", "<"].iter().any(|op| {
        suffix.strip_prefix(*op).is_some_and(|version| {
            version.starts_with(|c: char| c.is_ascii_digit())
                && version.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'!')
                })
        })
    })
}

/// Reject unbound effects. True requires an exact named separator target.
fn known_install_values_complete(args: &[String], values: &[&str]) -> Option<bool> {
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
        return None;
    }
    let mut words = args.iter();
    while let Some(token) = words.next() {
        if token == "--" {
            let operands = words.as_slice();
            return (!operands.is_empty() && operands.iter().all(|word| separator_operand(word)))
                .then_some(true);
        }
        let (key, inline) = token
            .split_once('=')
            .map_or((token.as_str(), None), |(key, value)| (key, Some(value)));
        // Reject trailing constraints and possible short dev clusters rather
        // than emit a generic command with different effects.
        if unbound_target_option(key)
            || (key.starts_with('-') && !key.starts_with("--") && key.contains('D'))
            || matches!(
                key,
                "--offline"
                    | "--no-cache"
                    | "--no-cache-dir"
                    | "-n"
                    | "--no-sync"
                    | "--no-deps"
            )
        {
            return None;
        }
        if COMMON.contains(&key) || values.contains(&key) {
            let value = inline.or_else(|| words.next().map(String::as_str))?;
            if value.is_empty() || value.starts_with('-') {
                return None;
            }
            // Build config requires a key=value, not a bare punctuation value.
            if matches!(key, "--config-setting" | "-C")
                && value.split_once('=').is_none_or(|(key, _)| key.is_empty())
            {
                return None;
            }
        }
    }
    Some(false)
}

/// uv sync and a bare direct program run can resolve project dependencies.
/// They have no explicit install targets in this finite copy grammar; they
/// do not justify an unnamed fallback and are not classified as read-only.
fn no_named_install(words: &[String]) -> bool {
    match words {
        [_, command] => command == "sync",
        [_, command, arg] if command == "sync" => arg == "--locked",
        [_, command, arg] if command == "run" => !arg.is_empty() && !arg.starts_with('-'),
        [_, command, arg] if command == "pip" => {
            matches!(arg.as_str(), "list" | "freeze" | "check")
        }
        _ => false,
    }
}

/// These exact options can select a different environment, project, script,
/// interpreter, package or dependency group. Advisory copy cannot bind that
/// target from redacted text; suppress the suggestion rather than drop it.
/// Call only at option positions, not on already-consumed option values.
fn unbound_target_option(token: &str) -> bool {
    const TARGET_OPTIONS: &[&str] = &[
        "--active",
        "--dev",
        "--directory",
        "--group",
        "--no-dev",
        "--no-project",
        "--only-dev",
        "--optional",
        "--package",
        "--prefix",
        "--project",
        "--python",
        "--python-platform",
        "--python-version",
        "--script",
        "--system",
        "--target",
        "--user",
        "-p",
    ];
    let key = token.split_once('=').map_or(token, |(key, _)| key);
    // uv's short -p takes a Python selector, including attached values.
    TARGET_OPTIONS.contains(&key) || key.starts_with("-p")
}

/// Read one uv clause for advisory copy, omitting known unbound cases.
fn uv_install(tokens: &[String]) -> Result<UvClause, ()> {
    let Some(command) = tokens.first() else {
        return Ok(UvClause::Unrelated);
    };
    if command_name(command) != "uv" {
        return Ok(UvClause::Unrelated);
    }
    // Redacted executable paths and shims are not bound to bare uv.
    if !command.eq_ignore_ascii_case("uv") && !command.eq_ignore_ascii_case("uv.exe") {
        return Err(());
    }
    // Redaction can shorten an operand or replace an entire inline option.
    // Never turn an unbound target into a default-project/environment fix.
    if tokens.iter().any(|token| token == "[REDACTED_URL]") {
        return Err(());
    }
    let (verb, flags) = uv_copy_verb_index(tokens).ok_or(())?;
    // Normalize only finite bare .exe presentation spellings for comparison.
    let mut normalized = tokens.to_vec();
    if command.eq_ignore_ascii_case("uv.exe") {
        if !tokens[1..verb].iter().all(|word| {
            matches!(
                word.as_str(),
                "--no-progress" | "--quiet" | "--verbose" | "-q" | "-v"
            )
        }) {
            return Err(());
        }
        normalized[0] = "uv".to_owned();
    }
    let words = strip_package_manager_global_options(&normalized);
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
    let exact_name_only = known_install_values_complete(args, values).ok_or(())?;
    let specs = collect_package_specs_with(args, values);
    if exact_name_only && specs.iter().any(|word| !separator_operand(word)) {
        return Err(());
    }
    let names = specs
        .iter()
        .filter_map(|spec| python_target(spec, false, None, Vec::new()).package_name)
        .map(|name| normalize_python_name(&name))
        .collect();
    Ok(UvClause::Install(UvInstall {
        prefix: UvPrefix { environment, flags },
        names,
        exact_name_only,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn prefix(command: &str, name: &str) -> Option<String> {
        let package = json!({"name": name, "redactedCommand": command});
        uv_fix_prefix(package.as_object().unwrap())
    }

    #[test]
    fn explicit_unbound_uv_targets_do_not_get_a_default_prefix() {
        for option in [
            "--project",
            "--target",
            "--python",
            "--prefix",
            "--script",
            "--package",
            "--group",
            "--optional",
            "--python-version",
            "--python-platform",
            "-p",
        ] {
            for command in [
                format!("uv {option} other pip install example"),
                format!("uv pip install example {option}=other"),
                format!("uv.exe pip install example {option} other"),
            ] {
                assert_eq!(prefix(&command, "example"), None, "{command}");
            }
        }
        for option in [
            "--system",
            "--active",
            "--user",
            "--no-project",
            "--dev",
            "--no-dev",
            "--only-dev",
        ] {
            for command in [
                format!("uv add example {option}"),
                format!("uv.exe pip install example {option}=true"),
            ] {
                assert_eq!(prefix(&command, "example"), None, "{command}");
            }
        }
        for command in [
            "uv pip install example -p3.12",
            "uv.exe pip install example --target output",
            "uv --project other add example --cache-dir ';'",
            "uv pip install example ; uv --project other add example",
        ] {
            assert_eq!(prefix(command, "example"), None, "{command}");
        }
    }

    #[test]
    fn copy_omits_unbound_effects_and_executable_paths() {
        for command in [
            "uv.exe add -D example",
            "uv add example -qD",
            "uv add -Dv example",
            "uv.exe add --no-sync example",
            "uv add example --no-sync=true",
            "uv pip install example --no-deps",
            r"'C:\Program Files\uv.exe' pip install example",
            "/usr/local/bin/uv pip install example",
            "./uv add example",
            "uv.cmd add example",
            "uv.ps1 add example",
            "uv.bat add example",
            "uv pip install example ; uv.exe --directory app pip install other",
            "uv pip install example ; uv --directory app pip install --no-deps other",
        ] {
            assert_eq!(prefix(command, "example"), None, "{command}");
        }
        // Redaction cannot prove --no-deps was a real raw flag.
        let argv = [
            "uv",
            "--directory",
            "app",
            "pip",
            "install",
            "--no-deps#https://example.invalid/x",
            "other",
        ]
        .map(String::from);
        let redacted = crate::package_intent_common::redacted_command(&argv);
        assert_eq!(redacted, "uv --directory app pip install --no-deps other");
        let chain = format!("uv pip install example ; {redacted}");
        assert_eq!(prefix(&chain, "example"), None);
    }

    #[test]
    fn bare_windows_reporting_options_share_the_finite_copy_grammar() {
        for command in [
            "uv.exe --quiet pip install example",
            "UV.EXE -q pip install example",
            "uv pip install example ; uv.exe --quiet pip install other",
        ] {
            assert_eq!(
                prefix(command, "example").as_deref(),
                Some("uv pip install"),
                "{command}"
            );
        }
        assert_eq!(
            prefix("uv.exe --unknown pip install example", "example"),
            None
        );
    }

    #[test]
    fn only_finite_named_positionals_follow_the_option_separator() {
        for (command, expected) in [
            ("uv pip install -- example", "uv pip install"),
            ("uv add -- example", "uv add"),
            ("uv add -- example>=1 other", "uv add"),
            ("uv.exe --quiet pip install -- example==1.0", "uv pip install"),
        ] {
            assert_eq!(
                prefix(command, "example").as_deref(),
                Some(expected),
                "{command}"
            );
        }
        for command in [
            "uv pip install example -- --directory app",
            "uv add -- --no-sync example",
            "uv add example --",
            "uv add -- example --",
            "uv add -- example -D",
            "uv add -- ./example",
            "uv add -- other",
            "uv add -- example@https://example.invalid/a",
        ] {
            assert_eq!(prefix(command, "example"), None, "{command}");
        }
    }

    #[test]
    fn uv_target_option_checks_do_not_read_consumed_values_as_options() {
        for command in [
            "uv --cache-dir=--project pip install example",
            "uv pip install example --config-setting 'key=--target=out'",
            "uv --cache-dir project pip install example",
        ] {
            assert_eq!(
                prefix(command, "example").as_deref(),
                Some("uv pip install"),
                "{command}"
            );
        }
        assert_eq!(
            prefix("uv pip install project", "project").as_deref(),
            Some("uv pip install")
        );
    }
}
