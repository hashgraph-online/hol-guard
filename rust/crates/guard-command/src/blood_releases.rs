//! Signed release facts and workspace preferences. The catalog lookup is always local.
use crate::blood_index::VerifiedIndex;
use crate::supply_chain_bundle::{
    load_supply_chain_bundle_response, parse_iso_timestamp, SupplyChainBundlePolicyRule as Rule,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Target = Map<String, Value>;
const DEVICE: &str = "blood-device-v1";

#[derive(Default)]
pub(crate) struct Policy {
    pub report: bool,
    checked: bool,
    days: u64,
    access: bool,
    exceptions: Vec<(String, String)>,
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

// Only a connection failure on an optional install report can be handled
// locally. A workspace with any other policy still needs a Cloud verdict.
pub(crate) fn offline_report(
    store: &dyn crate::local_supply_chain::SupplyChainStore,
) -> Option<()> {
    let id = store.get_cloud_workspace_id()?;
    let raw = store.get_cached_supply_chain_bundle(&id)?;
    let now = crate::supply_chain_bundle::now_seconds() as u64;
    let settings = policy(&id, &raw, |key| store.get_sync_payload(key), now)?;
    let bundle = load_supply_chain_bundle_response(&raw).ok()?;
    if !device_only(&settings, &bundle.bundle.policy_rules) {
        return None;
    }
    let index = store.get_sync_payload(crate::blood_index::CACHE_KEY)?;
    let keys = store.get_sync_payload("supply_chain_bundle_keyring")?;
    crate::blood_index::verify(&index, &keys, &id, now, false)?.releases?;
    Some(())
}

fn device_only(settings: &Policy, rules: &[Rule]) -> bool {
    settings.report
        && rules.iter().all(|r| {
            r.enabled == Some(true)
                && r.ecosystem_selector.as_deref() == Some(DEVICE)
                && match r.package_selector.as_deref() {
                    Some("report") => r.rule_id == "blood-device-report-v1" && r.action == "ask",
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
        if rule.ecosystem_selector.as_deref() != Some(DEVICE) {
            continue;
        }
        match rule.package_selector.as_deref().unwrap_or("") {
            "report" if rule.rule_id == "blood-device-report-v1" => policy.report = true,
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

fn address(target: &Target) -> Option<(String, &str, &str)> {
    let field = |key: &str| target.get(key)?.as_str();
    if field("source_invalid_reason").is_some() || field("source_revision_kind")? != "tag" {
        return None;
    }
    let repo = crate::blood_index::github_repository(field("source_url")?)?;
    let (owner, name) = repo.split_once('/')?;
    let tag = field("requested_specifier")?;
    let words = field("raw_spec")?
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let folder = words
        .windows(2)
        .find(|p| p[0] == "--path")
        .map_or("", |p| p[1]);
    let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
    let segment =
        |s: &str| !matches!(s, "" | "." | "..") && s.bytes().all(|c| word(c) || c == b'.');
    if owner.is_empty()
        || owner.len() > 39
        || !owner.bytes().all(word)
        || !segment(name)
        || name.len() > 100
        || folder.len() > 200
        || (!folder.is_empty() && !folder.split('/').all(segment))
        || tag.is_empty()
        || tag.len() > 512
        || !tag
            .bytes()
            .all(|c| word(c) || matches!(c, b'.' | b'/' | b'+'))
    {
        return None;
    }
    Some((repo.to_ascii_lowercase(), folder, tag))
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

pub(crate) fn warning(
    index: Option<&VerifiedIndex<'_>>,
    target: &Target,
    now: u64,
    policy: &Policy,
) -> Option<(&'static str, String)> {
    let release = release_warning(index, target, now, policy)?;
    if matches!(release.0, "blood_stop" | "blood_unchecked") {
        return Some(release);
    }
    // Keep checksum enforcement even when a release also warrants review.
    let catalog = index.and_then(|i| crate::blood_index::finding(i, target, now));
    Some(combine(release, catalog))
}

type Warning = (&'static str, String);

fn combine(release: Warning, catalog: Option<Warning>) -> Warning {
    match catalog {
        Some(("blood_hash_mismatch" | "blood_missing_hash" | "blood_no_checksum", detail)) => {
            ("blood_release_checksum", format!("{detail} {}", release.1))
        }
        _ => release,
    }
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
    let mut review = None;
    if let Some((_, _, issue)) = row {
        if let Some(answer @ ("ask" | "stop")) = issue[0].as_str() {
            let code = if answer == "stop" {
                "blood_stop"
            } else {
                "blood_ask"
            };
            let reason = issue[1]
                .as_str()
                .unwrap_or("Review this release before installing.");
            review = Some((code, format!("Blood release ({answer}): {reason}")));
            if answer == "stop" {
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
    let fresh = index.is_some_and(|i| now < i.expires_at);
    if policy.checked && !(fresh && row.is_some_and(|r| r.1 & 1 != 0)) {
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

/// Keep the signed warning once in the summary. The workspace response and
/// package evidence retain their individual codes for audit and enforcement.
pub(crate) fn summarize(reasons: &mut Vec<Target>) {
    let signed: Vec<String> = reasons
        .iter()
        .filter_map(|reason| {
            let code = reason.get("code")?.as_str()?;
            if !matches!(code, "blood_ask" | "blood_stop" | "blood_release_checksum") {
                return None;
            }
            reason.get("message")?.as_str().map(str::to_owned)
        })
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    reasons.retain(|reason| {
        let code = reason
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !code.starts_with("blood_") {
            return true;
        }
        let Some(message) = reason.get("message").and_then(Value::as_str) else {
            return true;
        };
        if !matches!(code, "blood_ask" | "blood_stop" | "blood_release_checksum")
            && signed.iter().any(|s| {
                s.strip_suffix(message)
                    .is_some_and(|prefix| prefix.ends_with(": "))
            })
        {
            return false;
        }
        seen.insert((code.to_owned(), message.to_owned()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tagged() -> Target {
        json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":"github:Example/Repo --tag V2 --path Lib","source_revision_kind":"tag","requested_specifier":"V2"}).as_object().unwrap().clone()
    }

    #[test]
    fn release_review_keeps_checksum_enforcement() {
        let review = ("blood_ask", "Tag changed.".to_owned());
        let hash = ("blood_hash_mismatch", "Checksum differs.".to_owned());
        assert_eq!(
            combine(review, Some(hash)),
            (
                "blood_release_checksum",
                "Checksum differs. Tag changed.".to_owned()
            )
        );
    }

    #[test]
    fn offline_reporting_requires_complete_device_policy() {
        let mut rules = vec![Rule {
            enabled: Some(true),
            action: "ask".into(),
            rule_id: "blood-device-report-v1".into(),
            ecosystem_selector: Some(DEVICE.into()),
            package_selector: Some("report".into()),
            ..Default::default()
        }];
        assert!(device_only(&preferences(&rules, 1), &rules));
        rules.push(Rule {
            enabled: Some(true),
            action: "block".into(),
            ..Default::default()
        });
        assert!(!device_only(&preferences(&rules, 1), &rules));
    }

    #[test]
    fn repeated_release_warning_keeps_distinct_policy_evidence() {
        let mut reasons: Vec<Target> = serde_json::from_value(json!([
            {"code":"blood_review","message":"Review this tag."},
            {"code":"blood_ask","message":"Blood release (ask): Review this tag."},
            {"code":"policy_rule_match","message":"Review this tag."}
        ]))
        .unwrap();
        summarize(&mut reasons);
        assert_eq!(reasons.len(), 2);
        assert_eq!(reasons[0]["code"], "blood_ask");
        assert_eq!(reasons[1]["code"], "policy_rule_match");
    }

    #[test]
    fn only_explicit_github_tags_are_reportable() {
        let mut target = tagged();
        for url in [
            "ssh://git@github.com/Example/Repo.git",
            "ssh://github.com/Example/Repo",
        ] {
            target.insert("source_url".into(), json!(url));
            assert_eq!(cloud_target(&target), cloud_target(&tagged()));
        }
        assert_eq!(
            Value::Object(cloud_target(&target).unwrap()),
            json!({"ecosystem":"blood","namespace":"example","name":"repo/Lib","version":"V2"})
        );
        for url in [
            "file:local",
            "github:owner/repo?query",
            "https://example.org/a/b",
            "github:owner/repo/folder",
        ] {
            target.insert("source_url".into(), json!(url));
            assert!(cloud_target(&target).is_none());
        }
        for kind in ["rev", "branch", "default"] {
            let mut target = tagged();
            target.insert("source_revision_kind".into(), json!(kind));
            assert!(cloud_target(&target).is_none());
        }
    }

    #[test]
    fn local_rules_match_only_the_selected_release() {
        let key = hex::encode(Sha256::digest(b"example/repo\0Lib\0V2"));
        let evaluate = |row: Value, policy: &Policy, now| {
            use base64ct::{Base64, Encoding};
            let mut bytes = hex::decode(&key[..32]).unwrap();
            bytes.extend_from_slice(&(row[0].as_u64().unwrap() as u32).to_be_bytes());
            bytes.push(u8::from(row[1] == true) | (u8::from(row[2] == true) << 1));
            let mut facts = vec![String::new(); 256];
            facts[usize::from(bytes[0])] = Base64::encode_string(&bytes);
            let releases = json!({"facts":facts,"problems":{(key.clone()):[row[3],row[4]]}});
            let index = VerifiedIndex {
                packages: &[],
                issued_at: 100000,
                expires_at: 103600,
                releases: Some(&releases),
            };
            warning(Some(&index), &tagged(), now, policy).map(|w| w.0)
        };
        let mut policy = Policy::default();
        assert_eq!(evaluate(json!([100000, true, true]), &policy, 100001), None);
        policy.checked = true;
        policy.access = true;
        policy.days = 1;
        for (row, expected) in [
            (json!([100000, true, false]), Some("blood_recent")),
            (json!([100000, true, true]), Some("blood_access")),
            (json!([100000, false, false]), Some("blood_unchecked")),
            (
                json!([100000, true, true, "stop", "Review"]),
                Some("blood_stop"),
            ),
            (
                json!([100000, true, true, "ask", "Review"]),
                Some("blood_ask"),
            ),
            (json!([13601, true, false]), None),
        ] {
            assert_eq!(evaluate(row, &policy, 100001), expected);
        }
        assert_eq!(
            evaluate(json!([100000, true, false]), &policy, 103600),
            Some("blood_unchecked")
        );
        assert!(!preferences(&[], 100001).report);
    }
}
