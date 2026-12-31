//! Signed release facts and workspace preferences. The catalog lookup is always local.
use crate::blood_index::VerifiedIndex;
use crate::supply_chain_bundle::load_supply_chain_bundle_response;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

#[path = "blood_policy.rs"]
mod policy;
use policy::{device_only, policy};
pub(crate) use policy::{
    install_policy, names_blood_rule, project_names, workspace_policy, Policy,
};

#[cfg(test)]
pub(crate) fn policy_for_tests(
    rules: &[crate::supply_chain_bundle::SupplyChainBundlePolicyRule],
) -> Policy {
    policy::preferences(rules, 1, &[])
}

type Target = Map<String, Value>;
pub(crate) const POLICY_UNAVAILABLE: &str = "blood_policy_unavailable";
pub(crate) const POLICY_REFRESH_MESSAGE: &str =
    "Refresh the authenticated workspace policy before installing this Blood release.";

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
                &[],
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
    let settings = policy(&id, &raw, |key| store.get_sync_payload(key), now, &[])?;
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

fn explicit_add(notes: &Value) -> bool {
    notes.as_array().is_some_and(|values| {
        values.iter().any(|note| note == "blood pkg add")
            && !values.iter().any(|note| note == "blood pkg update")
    })
}

fn address(target: &Target) -> Option<(String, String, &str)> {
    source_address(target)
        .filter(|(_, _, kind, _)| *kind == "tag")
        .map(|(repo, folder, _, tag)| (repo, folder, tag))
}

/// Repository, folder, `tag` or `rev`, and the pinned value.
pub(crate) fn source_address(target: &Target) -> Option<(String, String, &str, &str)> {
    let field = |key: &str| target.get(key)?.as_str();
    let kind = field("source_revision_kind").filter(|kind| matches!(*kind, "tag" | "rev"))?;
    let (repo, folder) = package_address(target)?;
    let pin = field("requested_specifier")?;
    if pin.is_empty()
        || pin.len() > 512
        || !pin
            .bytes()
            .all(|c| word(c) || matches!(c, b'.' | b'/' | b'+'))
    {
        return None;
    }
    Some((repo, folder, kind, pin))
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
}

/// Repository and folder of a package on GitHub, pinned or not.
fn package_address(target: &Target) -> Option<(String, String)> {
    let field = |key: &str| target.get(key)?.as_str();
    if field("source_invalid_reason").is_some() {
        return None;
    }
    let repo = crate::blood_index::github_repository(field("source_url")?)?;
    let (owner, name) = repo.split_once('/')?;
    let tokens = crate::shell_tokens(field("raw_spec")?, false).ok()?;
    let words: Vec<_> = tokens.iter().map(String::as_str).collect();
    let folder = crate::blood_index::option(&words, "--path").unwrap_or_default();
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
    {
        return None;
    }
    Some((repo.to_ascii_lowercase(), folder.to_owned()))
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

/// The findings a project check repeats. The other ones only matter while
/// a package is being added.
pub(crate) fn in_project_check(code: &str) -> bool {
    matches!(
        code,
        "blood_stop"
            | "blood_ask"
            | "blood_expired"
            | "blood_unchecked"
            | "blood_access"
            | "blood_recent"
            | "blood_rule_stop"
            | "blood_rule_ask"
            | "blood_hash_mismatch"
            | "blood_unavailable"
    )
}

/// How much a known problem weighs. Zero is another kind of finding.
pub(crate) fn problem_weight(code: &str) -> u8 {
    match code {
        "blood_stop" => 3,
        "blood_ask" => 2,
        "blood_expired" => 1,
        _ => 0,
    }
}

/// Findings for one install. The workspace index comes first. The public list
/// of known problems fills in when there is no current index, or when a version
/// is pinned by commit, which the index does not name. Without an account only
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
        .filter(|_| by_commit || index.is_none_or(|index| now >= index.expires_at))
        .and_then(|list| list.warning(target, now));
    let mut warnings = if account {
        findings(index, target, now, policy)
    } else {
        Vec::new()
    };
    if let Some(known) = known {
        warnings.retain(|(code, _)| *code != "blood_unknown");
        let weight = problem_weight(known.0);
        if warnings.iter().all(|w| problem_weight(w.0) < weight) {
            warnings.retain(|w| problem_weight(w.0) == 0);
            warnings.push(known);
        }
    }
    warnings
}

/// What a rule for one commit says about a package listed by its tag. An
/// exception for the tag does not cover the commit.
pub(crate) fn revision_finding(
    target: &Target,
    revision: &str,
    policy: &Policy,
) -> Option<Warning> {
    let mut pinned = target.clone();
    pinned.insert("source_revision_kind".into(), "rev".into());
    pinned.insert("requested_specifier".into(), revision.into());
    if policy.allows(&pinned) {
        return None;
    }
    policy.version_rule(&pinned).map(rule_warning)
}

fn rule_warning(stop: bool) -> Warning {
    if stop {
        (
            "blood_rule_stop",
            "A workspace rule stops this Blood package.".into(),
        )
    } else {
        (
            "blood_rule_ask",
            "A workspace rule asks about this Blood package.".into(),
        )
    }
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
    if policy.allows(target) {
        return review;
    }
    let ruled = policy.package_rule(target);
    if let Some(true) = ruled {
        return Some(rule_warning(true));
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
        return Some(rule_warning(false));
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
