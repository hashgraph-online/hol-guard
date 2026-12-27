//! User-controlled advisory text only; the package intent parser owns decisions.
//! This finite grammar reads serialized copy, not raw launch provenance.
//! Earlier redaction can remove wrappers or environment assignments. A hint
//! is not authority or a proof that retrying repeats the original launch.

use super::super::uv_sync_install_set::normalize_python_name;
use super::{optional_string, Map, Value};
use crate::package_intent_common::python_target;
use crate::package_manager_command::strip_package_manager_global_options;
use crate::pep440::{SpecifierSet, Version};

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
    NoNamedInstall,
    Install(UvInstall),
}

/// Preserve the independent named install's mode and finite copy constraints.
/// Only an explicit transitive dependency can use a finite same-mode
/// fallback; direct or unknown package provenance requires an exact name.
pub(super) fn uv_fix_prefix(package: &Map<String, Value>) -> Option<String> {
    let command = optional_string(package.get("redactedCommand")).unwrap_or_default();
    let name = renderable_package_name(package)?;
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
    if package.get("direct").and_then(Value::as_bool) != Some(false)
        || no_named_install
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reporting {
    Quiet,
    Verbose,
}

#[derive(Default)]
struct CopyOptions {
    flags: Vec<&'static str>,
    reporting: Option<Reporting>,
}

impl CopyOptions {
    /// Only exact global reporting options are effect-neutral for copy.
    /// uv rejects quiet and verbose together; do not turn that into an install.
    fn reporting(&mut self, word: &str) -> bool {
        let mode = match word {
            "--quiet" | "-q" => Reporting::Quiet,
            "--verbose" | "-v" => Reporting::Verbose,
            "--no-progress" => return true,
            _ => return false,
        };
        if self.reporting.is_some_and(|previous| previous != mode) {
            return false;
        }
        self.reporting = Some(mode);
        true
    }

    /// These exact leading global flags are rendered unchanged.
    /// No value options, short clusters, aliases or inline booleans are copied.
    fn leading(&mut self, word: &str) -> bool {
        let flag = match word {
            "--offline" => "--offline",
            "--no-cache" => "--no-cache",
            _ => return self.reporting(word),
        };
        if !self.flags.contains(&flag) {
            self.flags.push(flag);
        }
        true
    }
}

/// A deliberately small advisory grammar, not uv's package intent grammar.
/// A leading option must be in the finite allowlist before finding the verb.
fn uv_copy_verb_index(tokens: &[String]) -> Option<(usize, CopyOptions)> {
    let mut options = CopyOptions::default();
    for (index, token) in tokens.iter().enumerate().skip(1) {
        if matches!(token.as_str(), "add" | "pip" | "sync" | "run") {
            return Some((index, options));
        }
        if !options.leading(token) {
            return None;
        }
    }
    None
}

/// PEP 503 names with no extras, markers, paths, URLs or archive spellings.
/// The archive list includes every uv 0.9 source/wheel extension; malformed
/// archive filenames are also not a registry target.
fn plain_registry_name(name: &str) -> bool {
    let lower_name = name.to_ascii_lowercase();
    let archives = [
        ".whl",
        ".zip",
        ".tar",
        ".tgz",
        ".tbz",
        ".tlz",
        ".txz",
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.lz",
        ".tar.lzma",
        ".tar.zst",
    ];
    name.len() <= 256
        && !archives.iter().any(|suffix| lower_name.ends_with(*suffix))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate version text with the existing PEP 440 parser and a shell-safe
/// spelling. Epochs (which contain a shell metacharacter) are not copied.
fn advisory_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 256
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && Version::parse(version).is_ok()
}

/// Only ordinary, typed risk/advisory reasons can accompany a registry hint.
/// Unknown codes or fields can describe a source effect that copy cannot bind.
/// Raw cloud reason rows have a particularly small recorded schema.
pub(super) fn ordinary_copy_reason(reason: &Map<String, Value>, raw_cloud: bool) -> bool {
    const FIELDS: &[&str] = &[
        "advisoryId",
        "code",
        "message",
        "packageName",
        "severity",
        "source",
        "ruleId",
        "policyRuleId",
    ];
    let code = reason.get("code").and_then(Value::as_str);
    if !reason.iter().all(|(key, value)| {
        FIELDS.contains(&key.as_str())
            && (!raw_cloud || key != "ruleId")
            && (key != "policyRuleId" || code == Some("policy_rule_match"))
            && matches!(value, Value::String(_) | Value::Null)
    }) {
        return false;
    }
    match code {
        Some("known_advisory" | "upgrade_required") => true,
        // Guard Cloud's selected-rule attribution is evidence, not a
        // package source selector. It is typed in cloud_rule_ids.
        Some("policy_rule_match") => reason
            .get("policyRuleId")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.trim().is_empty()),
        Some("package_signal_severity") => {
            reason.get("source").and_then(Value::as_str) == Some("package_signals")
        }
        Some(code) if !raw_cloud => matches!(
            code,
            "known_malware"
                | "known_exploited"
                | "critical_active_exploit"
                | "known_malware_or_kev"
                | "maintainer_compromise"
                | "bundle_match"
                | "stale_low_confidence"
                | "transitive_lockfile_match"
                | "transitive_low_confidence_match"
                | "recommended_fix_version"
                | "cloud_auth_error"
                | "cloud_http_error"
                | "cloud_timeout"
                | "cloud_validation_error"
                | "package_install_review"
        ),
        _ => false,
    }
}

pub(super) fn ordinary_copy_reason_rows(value: Option<&Value>, raw_cloud: bool) -> bool {
    match value {
        Some(Value::Array(rows)) => rows.iter().all(|row| {
            row.as_object()
                .is_some_and(|reason| ordinary_copy_reason(reason, raw_cloud))
        }),
        // Local producers omit the optional reasons field when no reason
        // exists; a cloud response must explicitly carry its reason array.
        None | Some(Value::Null) => !raw_cloud,
        _ => false,
    }
}

/// Local bundle reasons are a concatenation of the package reasons. A
/// policy_override row from a uniquely identified other package must not
/// suppress the deciding package's safe hint. Never ignore an unbound row,
/// a row on the primary package, or any source-risk/unknown reason.
fn other_local_policy_reason(
    draft: &super::super::EvaluationDraft,
    reason: &Map<String, Value>,
) -> bool {
    if !matches!(
        draft.enforcement.as_str(),
        "offline_cached" | "policy_override"
    ) || reason.len() != 4
        || reason.get("code").and_then(Value::as_str) != Some("policy_override")
        || reason.get("source").and_then(Value::as_str) != Some("policy")
        || reason.get("severity").and_then(Value::as_str) != Some("low")
    {
        return false;
    }
    let Some(primary) = draft.packages.first() else {
        return false;
    };
    let Some(primary_name) = primary.get("name").and_then(Value::as_str) else {
        return false;
    };
    if primary.get("ecosystem").and_then(Value::as_str) != Some("pypi")
        || !plain_registry_name(primary_name)
    {
        return false;
    }
    let row = Value::Object(reason.clone());
    let mut matching = draft.packages.iter().filter(|package| {
        package
            .get("reasons")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.contains(&row))
    });
    let Some(other) = matching.next() else {
        return false;
    };
    if std::ptr::eq(primary, other) || matching.next().is_some() {
        return false;
    }
    let Some(other_name) = other.get("name").and_then(Value::as_str) else {
        return false;
    };
    let Some(rule_id) = other.get("ruleId").and_then(Value::as_str) else {
        return false;
    };
    let message = format!("Local synced policy rule {rule_id} matched this package request.");
    other.get("ecosystem").and_then(Value::as_str) == Some("pypi")
        && plain_registry_name(other_name)
        && normalize_python_name(primary_name) != normalize_python_name(other_name)
        && !rule_id.trim().is_empty()
        && reason.get("message").and_then(Value::as_str) == Some(message.as_str())
}

pub(super) fn draft_reasons_are_ordinary(draft: &super::super::EvaluationDraft) -> bool {
    draft.reasons.iter().all(|reason| {
        ordinary_copy_reason(reason, false) || other_local_policy_reason(draft, reason)
    })
}

/// A package result cannot substitute an alias, namespace or external source
/// for the finite plain registry name that the fix renderer will print.
fn renderable_package_name(package: &Map<String, Value>) -> Option<String> {
    let name = package.get("name")?.as_str()?;
    let version = package.get("recommendedFixVersion")?.as_str()?;
    if !plain_registry_name(name)
        || !advisory_version(version)
        || super::package_install_target(package) != name
        || !super::uv_copy_source_fields_absent(package)
        || !ordinary_copy_reason_rows(package.get("reasons"), false)
    {
        return None;
    }
    Some(normalize_python_name(name))
}

/// Only shell-safe single constraints can name a registry dependency.
/// The producer's quote-lossy shlex makes quoted and unquoted redirection
/// spellings indistinguishable. Do not turn <, > or shell history ! into an
/// install hint; no arbitrary equality, wildcard, marker or composite range.
fn registry_operand(token: &str) -> Option<String> {
    let name_end = token.find(['=', '<', '>', '!', '~']).unwrap_or(token.len());
    let (name, suffix) = token.split_at(name_end);
    if !plain_registry_name(name) {
        return None;
    }
    if !suffix.is_empty() {
        let version = ["==", "~="]
            .iter()
            .find_map(|op| suffix.strip_prefix(*op))?;
        if !advisory_version(version) || SpecifierSet::parse(suffix).is_err() {
            return None;
        }
    }
    let target = python_target(token, false, None, Vec::new());
    if target.source_url.is_some() || !target.extras.is_empty() {
        return None;
    }
    let parsed = normalize_python_name(&target.package_name?);
    let name = normalize_python_name(name);
    (parsed == name).then_some(name)
}

/// Read every postverb token. Only exact presentation options before a
/// separator and finite registry operands are accepted. All other options
/// (including constraints we cannot preserve, preview and source limits)
/// make the entire advisory chain ambiguous. No token is skipped as a value.
fn named_install_operands(
    args: &[String],
    options: &mut CopyOptions,
) -> Option<(Vec<String>, bool)> {
    let mut names = Vec::new();
    let mut separator = false;
    for (index, token) in args.iter().enumerate() {
        if !separator && token == "--" {
            if index + 1 == args.len() {
                return None;
            }
            separator = true;
        } else if separator || !options.reporting(token) {
            names.push(registry_operand(token)?);
        }
    }
    (!names.is_empty()).then_some((names, separator))
}

/// uv sync and a bare direct program run can resolve project dependencies.
/// They have no explicit install targets in this finite copy grammar; they
/// do not justify an unnamed fallback and are not classified as read-only.
fn no_named_install(words: &[String]) -> bool {
    match words {
        [_, command] => command == "sync",
        [_, command, arg] if command == "sync" => arg == "--locked",
        [_, command, arg] if command == "run" => plain_registry_name(arg),
        [_, command, arg] if command == "pip" => {
            matches!(arg.as_str(), "list" | "freeze" | "check")
        }
        _ => false,
    }
}

/// Read one uv clause for advisory copy, omitting known unbound cases.
fn uv_install(tokens: &[String]) -> Result<UvClause, ()> {
    let command = tokens.first().ok_or(())?;
    // Never discard an unknown clause: a source-environment assignment or
    // executable wrapper could otherwise conceal another uv install.
    // Redacted executable paths and shims are not bound to bare uv.
    if !command.eq_ignore_ascii_case("uv") && !command.eq_ignore_ascii_case("uv.exe") {
        return Err(());
    }
    // Redaction can shorten an operand or replace an entire inline option.
    // Never turn an unbound target into a default-project/environment fix.
    if tokens.iter().any(|token| token == "[REDACTED_URL]") {
        return Err(());
    }
    let (verb, mut options) = uv_copy_verb_index(tokens).ok_or(())?;
    // Only a verified bare executable spelling reaches this comparison.
    let mut normalized = tokens.to_vec();
    normalized[0] = "uv".to_owned();
    let words = strip_package_manager_global_options(&normalized);
    if words.get(1..) != tokens.get(verb..) {
        return Err(());
    }
    if no_named_install(&words) {
        return Ok(UvClause::NoNamedInstall);
    }
    let (environment, args) = match words.get(1).map(String::as_str).ok_or(())? {
        "add" => (false, &words[2..]),
        "pip" if words.get(2).is_some_and(|word| word == "install") => (true, &words[3..]),
        _ => return Err(()),
    };
    let (names, exact_name_only) = named_install_operands(args, &mut options).ok_or(())?;
    Ok(UvClause::Install(UvInstall {
        prefix: UvPrefix {
            environment,
            flags: options.flags,
        },
        names,
        exact_name_only,
    }))
}

#[cfg(test)]
#[path = "package_copy_uv_tests.rs"]
mod tests;
