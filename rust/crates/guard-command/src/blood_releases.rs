//! Signed release facts and workspace preferences. The catalog lookup is always local.
use crate::blood_index::VerifiedIndex;
use crate::supply_chain_bundle::{
    load_supply_chain_bundle_response, parse_iso_timestamp, SupplyChainBundlePolicyRule as Rule,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Target = Map<String, Value>;
const DEVICE: &str = "blood-device-v1";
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
}

impl Policy {
    pub(crate) fn requires_refresh(&self) -> bool {
        self.refresh_required
    }
}

// This function is called only for a configured workspace. Missing or
// rejected policy cannot authorize exceptions, reporting or an install.
pub(crate) fn install_policy(
    workspace: &str,
    raw: Option<Value>,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
) -> Policy {
    raw.as_ref()
        .and_then(|raw| policy(workspace, raw, read, now))
        .unwrap_or_else(|| Policy {
            refresh_required: true,
            ..Default::default()
        })
}

pub(crate) fn workspace_policy(
    store: &dyn crate::local_supply_chain::SupplyChainStore,
    now: u64,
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
            )
        })
        .unwrap_or_default()
}

pub(crate) fn policy(
    workspace: &str,
    raw: &Value,
    read: impl Fn(&str) -> Option<Value>,
    now: u64,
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
    Some(preferences(&bundle.bundle.policy_rules, now))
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
    let settings = policy(&id, &raw, |key| store.get_sync_payload(key), now)?;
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

fn device_only(settings: &Policy, rules: &[Rule], now: u64) -> bool {
    settings.report
        && rules.iter().all(|r| {
            inactive(r, now)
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

fn preferences(rules: &[Rule], now: u64) -> Policy {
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
        if rule.ecosystem_selector.as_deref() == Some("blood")
            && rule.action == "allow"
            && rule.rule_id.starts_with("exception:")
            && rule.expires_at.is_some()
            && rule.harness_selector.is_none()
            && rule.severity_threshold.is_none()
        {
            if let (Some(package), Some(tag)) =
                (&rule.package_selector, &rule.version_range_selector)
            {
                policy
                    .exceptions
                    .push((package.clone(), tag.trim_start_matches('=').to_owned()));
            }
        }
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
    let field = |key: &str| target.get(key)?.as_str();
    if field("source_invalid_reason").is_some() || field("source_revision_kind")? != "tag" {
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
    Some((repo.to_ascii_lowercase(), folder.to_owned(), tag))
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

type Warning = (&'static str, String);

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

fn release_warning(
    index: Option<&VerifiedIndex<'_>>,
    target: &Target,
    now: u64,
    policy: &Policy,
) -> Option<Warning> {
    use base64ct::{Base64, Encoding};
    let row = address(target).and_then(|(repo, folder, tag)| {
        let digest = Sha256::digest(format!("{repo}\0{folder}\0{tag}").as_bytes());
        let releases = index?.releases?;
        let issue = &releases["problems"][hex::encode(digest)];
        let bucket =
            Base64::decode_vec(releases["facts"][usize::from(digest[0])].as_str()?).ok()?;
        let bytes = bucket.chunks_exact(21).find(|r| r[..16] == digest[..16])?;
        let observed = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        Some((u64::from(observed), bytes[20], issue))
    });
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
        let name = if folder.is_empty() {
            repo
        } else {
            format!("{repo}/{folder}")
        };
        if policy
            .exceptions
            .iter()
            .any(|(package, version)| package == &name && version == tag)
        {
            return review;
        }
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
                Some("blood_stop" | "blood_unchecked" | "blood_policy_unavailable")
            )
        })
        .or_else(|| {
            reasons.iter().find(|r| {
                matches!(
                    r.get("code").and_then(Value::as_str),
                    Some("blood_ask" | "blood_expired")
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

/// A blocked install must still explain independently observed checksum
/// mismatch, even when a signed release warning is the primary explanation.
pub(crate) fn checksum_block_message(
    reasons: &[Target],
    primary: Option<String>,
) -> Option<String> {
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
