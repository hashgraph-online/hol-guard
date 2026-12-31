//! Signed release facts and workspace preferences. The catalog lookup is always local.
use crate::blood_index::VerifiedIndex;
use crate::supply_chain_bundle::{
    load_supply_chain_bundle_response, parse_iso_timestamp, SupplyChainBundlePolicyRule as Rule,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Target = Map<String, Value>;
const DEVICE: &str = "blood-device-v1";
/// An exception for one project. Older versions of Guard do not know the name
/// and leave the exception out.
const PROJECT: &str = "blood-project-v1";
pub(crate) const POLICY_UNAVAILABLE: &str = "blood_policy_unavailable";
pub(crate) const POLICY_REFRESH_MESSAGE: &str =
    "Refresh the authenticated workspace policy before installing this Blood release.";

#[derive(Default)]
pub(crate) struct Policy {
    pub report: bool,
    checked: bool,
    refresh_required: bool,
    days: u64,
    access: bool,
    exceptions: Vec<(String, String)>,
    /// Rules for one package: name, version or every version, and stop or ask.
    rules: Vec<(String, Option<String>, bool)>,
}

impl Policy {
    pub(crate) fn requires_refresh(&self) -> bool {
        self.refresh_required
    }

    /// The project check reports what is known and does not ask for a refresh.
    pub(crate) fn without_refresh(mut self) -> Self {
        self.refresh_required = false;
        self
    }

    /// The strictest rule for a package: `true` stops it, `false` asks.
    fn package_rule(&self, target: &Target) -> Option<bool> {
        if self.rules.is_empty() {
            return None;
        }
        let (repo, folder, _, pin) = source_address(target)?;
        let name = package_name(&repo, &folder);
        self.rules
            .iter()
            .filter(|(package, version, _)| {
                package.eq_ignore_ascii_case(&name)
                    && version.as_deref().is_none_or(|version| version == pin)
            })
            .map(|(_, _, stop)| *stop)
            .max()
    }
}

/// `owner/repo` or `owner/repo/folder`.
pub(crate) fn package_name(repo: &str, folder: &str) -> String {
    if folder.is_empty() {
        repo.to_owned()
    } else {
        format!("{repo}/{folder}")
    }
}

/// Whether HOL already publishes this version, so its name is not private.
pub(crate) fn is_public(index: &VerifiedIndex<'_>, target: &Target) -> bool {
    let Some((repo, folder, _, _)) = source_address(target) else {
        return false;
    };
    release_row(index, target).is_some()
        || index.packages.iter().any(|package| {
            package["repository"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(&repo))
                && package["folder"] == folder
        })
}

/// Whether HOL has read this exact version.
pub(crate) fn is_checked(index: &VerifiedIndex<'_>, target: &Target) -> bool {
    release_row(index, target).is_some_and(|row| row.1 & 1 != 0)
}

/// When the version was first seen, its facts and its known problem.
fn release_row<'a>(index: &VerifiedIndex<'a>, target: &Target) -> Option<(u64, u8, &'a Value)> {
    use base64ct::{Base64, Encoding};
    let (repo, folder, tag) = address(target)?;
    let digest = Sha256::digest(format!("{repo}\0{folder}\0{tag}").as_bytes());
    let releases = index.releases?;
    let issue = &releases["problems"][hex::encode(digest)];
    let bucket = Base64::decode_vec(releases["facts"][usize::from(digest[0])].as_str()?).ok()?;
    let bytes = bucket.chunks_exact(21).find(|r| r[..16] == digest[..16])?;
    let observed = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    Some((u64::from(observed), bytes[20], issue))
}

// This function is called only for a configured workspace. Missing or
// rejected policy cannot authorize exceptions, reporting or an install.
pub(crate) fn install_policy(
    workspace: &str,
    raw: Option<Value>,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
    project: Option<&str>,
) -> Policy {
    raw.as_ref()
        .and_then(|raw| policy(workspace, raw, read, now, project))
        .unwrap_or_else(|| Policy {
            refresh_required: true,
            ..Default::default()
        })
}

pub(crate) fn workspace_policy(
    store: &dyn crate::local_supply_chain::SupplyChainStore,
    now: u64,
    project: Option<&str>,
) -> Policy {
    store
        .get_cloud_workspace_id()
        .filter(|id| !id.trim().is_empty())
        .map(|id| {
            install_policy(
                &id,
                store.get_cached_supply_chain_bundle(&id),
                |key| store.get_sync_payload(key),
                now,
                project,
            )
        })
        .unwrap_or_default()
}

/// The folder name that a one-project exception refers to.
pub(crate) fn project_name(folder: Option<&std::path::Path>) -> Option<String> {
    let folder = folder?;
    let full = folder.canonicalize();
    let name = full.as_deref().unwrap_or(folder).file_name()?.to_str()?;
    Some(name.to_lowercase())
}

pub(crate) fn policy(
    workspace: &str,
    raw: &Value,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
    project: Option<&str>,
) -> Option<Policy> {
    let bundle = load_supply_chain_bundle_response(raw).ok()?;
    let keys = read("supply_chain_bundle_keyring")?;
    let entitlement = read("supply_chain_bundle_entitlement")?;
    if entitlement["workspace_id"] != workspace {
        return None;
    }
    let version = entitlement["bundle_version"].as_str()?;
    if !crate::supply_chain_bundle_cache_trust::validate_cached_supply_chain_bundle(
        &bundle,
        workspace,
        Some(now as f64),
        Some(&keys),
        Some(version),
    )
    .ok()?
    {
        return None;
    }
    Some(preferences(&bundle.bundle.policy_rules, now, project))
}

pub(crate) fn reporting_targets(
    store: &dyn crate::local_supply_chain::SupplyChainStore,
    id: Option<&str>,
    raw: &Value,
    notes: &Value,
    targets: &[Target],
) -> Vec<Target> {
    // An update describes the old resolution, not an explicit install choice.
    if !explicit_add(notes) {
        return Vec::new();
    }
    if id
        .and_then(|id| {
            policy(
                id,
                raw,
                |key| store.get_sync_payload(key),
                crate::supply_chain_bundle::now_seconds() as u64,
                None,
            )
        })
        .is_some_and(|p| p.report)
    {
        targets.iter().filter_map(cloud_target).collect()
    } else {
        Vec::new()
    }
}

// Only a connection failure on an optional install report can be handled
// locally. A workspace with any other policy still needs a Cloud verdict.
pub(crate) fn offline_report(
    manager: &Value,
    store: &dyn crate::local_supply_chain::SupplyChainStore,
) -> Option<()> {
    if manager != "blood" {
        return None;
    }
    let id = store.get_cloud_workspace_id()?;
    let raw = store.get_cached_supply_chain_bundle(&id)?;
    let now = crate::supply_chain_bundle::now_seconds() as u64;
    let settings = policy(&id, &raw, |key| store.get_sync_payload(key), now, None)?;
    let bundle = load_supply_chain_bundle_response(&raw).ok()?;
    if !device_only(&settings, &bundle.bundle.policy_rules, now) {
        return None;
    }
    if !settings.checked && !settings.access && settings.days == 0 {
        return Some(());
    }
    let index = store.get_sync_payload(crate::blood_index::CACHE_KEY)?;
    let keys = store.get_sync_payload("supply_chain_bundle_keyring")?;
    crate::blood_index::verify(&index, &keys, &id, now, false)?.releases?;
    Some(())
}

fn inactive(rule: &Rule, now: u64) -> bool {
    rule.enabled == Some(false)
        || rule
            .expires_at
            .as_deref()
            .is_some_and(|s| parse_iso_timestamp(s, "expiresAt").is_ok_and(|t| t <= now as f64))
}

fn explicit_add(notes: &Value) -> bool {
    notes.as_array().is_some_and(|values| {
        values.iter().any(|note| note == "blood pkg add")
            && !values.iter().any(|note| note == "blood pkg update")
    })
}

fn reporting_rule(rule: &Rule) -> bool {
    rule.rule_id == "blood-device-report-v1"
        && rule.action == "ask"
        && rule.expires_at.is_none()
        && rule.priority.is_none()
}

fn global_device_rule(rule: &Rule) -> bool {
    rule.ecosystem_selector.as_deref() == Some(DEVICE)
        && rule.harness_selector.is_none()
        && rule.version_range_selector.is_none()
        && rule.severity_threshold.is_none()
}

fn project_exception(rule: &Rule) -> bool {
    rule.ecosystem_selector.as_deref() == Some(PROJECT)
        && rule.harness_selector.is_some()
        && exception(rule)
}

fn exception(rule: &Rule) -> bool {
    rule.action == "allow"
        && rule.rule_id.starts_with("exception:")
        && rule.expires_at.is_some()
        && rule.severity_threshold.is_none()
}

/// A workspace rule for one package, made by hand.
fn package_rule(rule: &Rule) -> Option<(String, Option<String>, bool)> {
    let stop = match rule.action.as_str() {
        "block" => true,
        "ask" | "review" => false,
        _ => return None,
    };
    if rule.ecosystem_selector.as_deref() != Some("blood")
        || rule.harness_selector.is_some()
        || rule.severity_threshold.is_some()
    {
        return None;
    }
    let package = rule.package_selector.as_deref()?.trim();
    // Without a slash the rule names no repository.
    if !package.contains('/') || package.contains('*') {
        return None;
    }
    let version = rule
        .version_range_selector
        .as_deref()
        .map(|version| version.trim().trim_start_matches('='))
        .filter(|version| !matches!(*version, "" | "*"))
        .map(str::to_owned);
    Some((package.to_owned(), version, stop))
}

/// Whether the saved bundle names a live rule for Blood packages. Its signature
/// may be old, so this only ever raises a question.
pub(crate) fn names_blood_rule(raw: &Value, now: u64) -> bool {
    load_supply_chain_bundle_response(raw).is_ok_and(|saved| {
        saved.bundle.policy_rules.iter().any(|rule| {
            !inactive(rule, now)
                && (package_rule(rule).is_some()
                    || (global_device_rule(rule) && !reporting_rule(rule)))
        })
    })
}

fn device_only(settings: &Policy, rules: &[Rule], now: u64) -> bool {
    settings.report
        && rules.iter().all(|r| {
            inactive(r, now)
                || project_exception(r)
                || r.enabled == Some(true)
                    && global_device_rule(r)
                    && match r.package_selector.as_deref() {
                        Some("report") => reporting_rule(r),
                        Some("unchecked") => settings.checked && r.action == "block",
                        Some("access") => settings.access && r.action == "ask",
                        Some(s) => {
                            settings.days > 0
                                && s == format!("recent-{}", settings.days)
                                && r.action == "ask"
                        }
                        None => false,
                    }
        })
}

fn preferences(rules: &[Rule], now: u64, project: Option<&str>) -> Policy {
    let mut policy = Policy::default();
    for rule in rules {
        if rule.enabled != Some(true)
            || rule
                .expires_at
                .as_deref()
                .is_some_and(|s| !parse_iso_timestamp(s, "expiresAt").is_ok_and(|t| t > now as f64))
        {
            continue;
        }
        // Only an exact, unexpired workspace exception can lift a preset.
        // Keep catalog findings and other direct-source checks independent.
        let everywhere =
            rule.ecosystem_selector.as_deref() == Some("blood") && rule.harness_selector.is_none();
        let here = project_exception(rule) && rule.harness_selector.as_deref() == project;
        if exception(rule) && (everywhere || here) {
            if let (Some(package), Some(tag)) =
                (&rule.package_selector, &rule.version_range_selector)
            {
                policy
                    .exceptions
                    .push((package.clone(), tag.trim_start_matches('=').to_owned()));
            }
        }
        policy.rules.extend(package_rule(rule));
        if !global_device_rule(rule) {
            continue;
        }
        match rule.package_selector.as_deref().unwrap_or("") {
            "report" if reporting_rule(rule) => policy.report = true,
            "unchecked" if rule.action == "block" => policy.checked = true,
            "access" if rule.action == "ask" => policy.access = true,
            s if rule.action == "ask" => {
                if let Some(n) = s
                    .strip_prefix("recent-")
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|n| (1..=365).contains(n))
                {
                    policy.days = policy.days.max(n);
                }
            }
            _ => {}
        }
    }
    policy
}

fn address(target: &Target) -> Option<(String, String, &str)> {
    source_address(target)
        .filter(|(_, _, kind, _)| *kind == "tag")
        .map(|(repo, folder, _, tag)| (repo, folder, tag))
}

/// Repository, folder, `tag` or `rev`, and the pinned value.
pub(crate) fn source_address(target: &Target) -> Option<(String, String, &str, &str)> {
    let field = |key: &str| target.get(key)?.as_str();
    let kind = field("source_revision_kind")?;
    if field("source_invalid_reason").is_some() || !matches!(kind, "tag" | "rev") {
        return None;
    }
    let repo = crate::blood_index::github_repository(field("source_url")?)?;
    let (owner, name) = repo.split_once('/')?;
    let tag = field("requested_specifier")?;
    let tokens = crate::shell_tokens(field("raw_spec")?, false).ok()?;
    let words: Vec<_> = tokens.iter().map(String::as_str).collect();
    let folder = crate::blood_index::option(&words, "--path").unwrap_or_default();
    let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
    let segment =
        |s: &str| !matches!(s, "" | "." | "..") && s.bytes().all(|c| word(c) || c == b'.');
    if owner.is_empty()
        || owner.len() > 39
        || !owner.bytes().all(word)
        || !segment(name)
        || name.len() > 100
        || folder.len() > 200
        || (!folder.is_empty()
            && !folder.split('/').all(|s| {
                !matches!(s.trim(), "" | "." | "..")
                    && s.bytes().all(|c| word(c) || matches!(c, b'.' | b' '))
            }))
        || tag.is_empty()
        || tag.len() > 512
        || !tag
            .bytes()
            .all(|c| word(c) || matches!(c, b'.' | b'/' | b'+'))
    {
        return None;
    }
    Some((repo.to_ascii_lowercase(), folder.to_owned(), kind, tag))
}

pub(crate) fn cloud_target(target: &Target) -> Option<Target> {
    let (repo, folder, tag) = address(target)?;
    let (owner, name) = repo.split_once('/')?;
    let name = if folder.is_empty() {
        name.into()
    } else {
        format!("{name}/{folder}")
    };
    Some(
        json!({"ecosystem":"blood","namespace":owner,"name":name,"version":tag})
            .as_object()?
            .clone(),
    )
}

pub(crate) type Warning = (&'static str, String);

pub(crate) fn findings(
    index: Option<&VerifiedIndex<'_>>,
    target: &Target,
    now: u64,
    policy: &Policy,
) -> Vec<Warning> {
    let release = release_warning(index, target, now, policy);
    let catalog = match index {
        Some(i) => crate::blood_index::finding(i, target, now),
        None => Some((
            "blood_unknown",
            "No verified Blood index is available for this version.".into(),
        )),
    };
    catalog.into_iter().chain(release).collect()
}

/// Findings for one install. The workspace index comes first. The public list
/// of known problems fills in when there is no index, or when a version is
/// pinned by commit, which the index does not name. Without an account only
/// known problems are reported.
pub(crate) fn install_findings(
    account: bool,
    index: Option<&VerifiedIndex<'_>>,
    list: Option<&crate::blood_free_list::ProblemList<'_>>,
    target: &Target,
    now: u64,
    policy: &Policy,
) -> Vec<Warning> {
    let by_commit = target.get("source_revision_kind").and_then(Value::as_str) == Some("rev");
    let known = list
        .filter(|_| index.is_none() || by_commit)
        .and_then(|list| list.warning(target, now));
    let mut warnings = if account {
        findings(index, target, now, policy)
    } else {
        Vec::new()
    };
    if let Some(known) = known {
        warnings.retain(|(code, _)| *code != "blood_unknown");
        warnings.push(known);
    }
    warnings
}

fn release_warning(
    index: Option<&VerifiedIndex<'_>>,
    target: &Target,
    now: u64,
    policy: &Policy,
) -> Option<Warning> {
    let row = index.and_then(|index| release_row(index, target));
    let fresh = index.is_some_and(|i| now < i.expires_at);
    let mut review = None;
    if let Some((_, _, issue)) = row {
        if let Some(answer @ ("ask" | "stop")) = issue[0].as_str() {
            // Expired signatures authorize warnings only. A current workspace
            // rule can still block the release as unchecked below.
            let code = if !fresh {
                "blood_expired"
            } else if answer == "stop" {
                "blood_stop"
            } else {
                "blood_ask"
            };
            let reason = issue[1]
                .as_str()
                .unwrap_or("Review this release before installing.");
            review = Some((code, format!("Blood release ({answer}): {reason}")));
            if !fresh {
                review = Some((
                    code,
                    format!("Expired Blood index. Review this release: {reason}"),
                ));
            } else if answer == "stop" {
                return review;
            }
        }
    }
    if let Some((repo, folder, tag)) = address(target) {
        let name = package_name(&repo, &folder);
        if policy
            .exceptions
            .iter()
            .any(|(package, version)| package == &name && version == tag)
        {
            return review;
        }
    }
    let ruled = policy.package_rule(target);
    if let Some(true) = ruled {
        return Some((
            "blood_rule_stop",
            "A workspace rule stops this Blood package.".into(),
        ));
    }
    let checked = fresh && row.is_some_and(|r| r.1 & 1 != 0);
    if policy.refresh_required {
        return Some((POLICY_UNAVAILABLE, POLICY_REFRESH_MESSAGE.into()));
    }
    if policy.checked && !checked {
        return Some((
            "blood_unchecked",
            "Workspace requires a checked Blood release.".into(),
        ));
    }
    if review.is_some() {
        return review;
    }
    if ruled.is_some() {
        return Some((
            "blood_rule_ask",
            "A workspace rule asks about this Blood package.".into(),
        ));
    }
    let row = row?;
    if policy.access && row.1 & 2 != 0 {
        return Some((
            "blood_access",
            "Workspace asks before granting new access.".into(),
        ));
    }
    if policy.days > 0 && row.0 > now.saturating_sub(policy.days * 86400) {
        return Some((
            "blood_recent",
            format!(
                "Workspace asks about releases newer than {} days.",
                policy.days
            ),
        ));
    }
    None
}

/// Prefer a signed explanation for the same install without filtering policy evidence.
pub(crate) fn display_reason(reasons: &[Target]) -> Option<&Target> {
    let first = reasons.first()?;
    let code = |r: &Target| {
        r.get("code")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("blood_"))
    };
    if !code(first) {
        return Some(first);
    }
    reasons
        .iter()
        .find(|r| {
            matches!(
                r.get("code").and_then(Value::as_str),
                Some(
                    "blood_stop"
                        | "blood_rule_stop"
                        | "blood_unchecked"
                        | "blood_policy_unavailable"
                )
            )
        })
        .or_else(|| {
            reasons.iter().find(|r| {
                matches!(
                    r.get("code").and_then(Value::as_str),
                    Some("blood_ask" | "blood_expired" | "blood_rule_ask")
                )
            })
        })
        .or(Some(first))
}

/// The blocking refresh reason may follow an ordinary Git source warning.
pub(crate) fn refresh_block_reason(primary: &Target, reasons: &[Target]) -> bool {
    if primary.get("ecosystem").and_then(Value::as_str) != Some("blood")
        || reasons
            .first()
            .and_then(|r| r.get("code"))
            .and_then(Value::as_str)
            != Some("git_dependency_source")
    {
        return false;
    }
    // Only the canonical local copy is eligible, and never promote its raw
    // package-name prefix to the summary.
    let prefixed = primary
        .get("name")
        .and_then(Value::as_str)
        .map(|name| format!("Blood index: {name}: {POLICY_REFRESH_MESSAGE}"));
    reasons.iter().any(|r| {
        r.get("code").and_then(Value::as_str) == Some(POLICY_UNAVAILABLE)
            && r.get("source").and_then(Value::as_str) == Some("guard-local")
            && r.get("severity").and_then(Value::as_str) == Some("high")
            && r.get("message")
                .and_then(Value::as_str)
                .is_some_and(|message| {
                    message == POLICY_REFRESH_MESSAGE || prefixed.as_deref() == Some(message)
                })
    })
}

/// A review or block must still explain independently observed checksum
/// mismatch, even when a signed release warning is the primary explanation.
pub(crate) fn checksum_message(reasons: &[Target], primary: Option<String>) -> Option<String> {
    let mismatch = reasons
        .iter()
        .find(|reason| reason.get("code").and_then(Value::as_str) == Some("blood_hash_mismatch"));
    let Some(message) = mismatch
        .and_then(|reason| reason.get("message"))
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty())
    else {
        return primary;
    };
    match primary {
        Some(primary) if primary != message => Some(format!("{primary} {message}")),
        Some(primary) => Some(primary),
        None => Some(message.to_owned()),
    }
}

#[cfg(test)]
#[path = "blood_releases_tests.rs"]
mod tests;
