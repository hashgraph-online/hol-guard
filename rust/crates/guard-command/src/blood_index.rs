//! Signed whole-catalog lookup. The public response cannot supply its own trust anchor.
use crate::supply_chain_bundle::{
    canonical_supply_chain_bundle_payload, computed_key_fingerprint, load_rsa_public_key_der,
    load_supply_chain_verification_keys, RingRsaPssVerify, RsaPssVerify,
};
use base64ct::{Base64, Encoding};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "blood_install_warning.rs"]
mod install_warning;
pub use install_warning::{command_warning, protect_warning};

pub const CACHE_KEY: &str = "blood_package_index_v1";
/// A digest of what the index says is wrong. It changes only when that does,
/// not with the hourly facts, and lets added projects be checked again.
pub const DIGEST_KEY: &str = "blood_package_index_digest_v1";
pub const INDEX_URL: &str = "https://hol.org/api/v1/blood/packages/index.json?signed=1";

pub struct VerifiedIndex<'a> {
    pub issued_at: u64,
    pub expires_at: u64,
    pub packages: &'a [Value],
    pub(crate) releases: Option<&'a Value>,
}

/// Use an expired but authentic cache for warnings only. A stale result cannot
/// establish that a requested version is current.
pub fn verify<'a>(
    raw: &'a Value,
    keyring: &Value,
    workspace: &str,
    now: u64,
    offline: bool,
) -> Option<VerifiedIndex<'a>> {
    if workspace.is_empty() || keyring["workspace_id"] != workspace {
        return None;
    }
    let (issued_at, expires_at) =
        verify_envelope(raw, keyring, "blood-package-index.v1", now, offline)?;
    let index = &raw["payload"]["index"];
    Some(VerifiedIndex {
        issued_at,
        expires_at,
        packages: index["packages"].as_array()?,
        releases: index.get("releases"),
    })
}

/// The parts of an index that change the answer about an added project. The
/// dates and the signature of the download are left out.
pub fn findings_digest(index: &Value) -> String {
    let versions: Vec<_> = index["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|package| {
            let versions = package["versions"].as_array().into_iter().flatten();
            versions.map(|v| {
                (
                    &package["repository"],
                    &package["folder"],
                    &v["tag"],
                    &v["commit"],
                    &v["state"],
                    &v["checksum"],
                )
            })
        })
        .collect();
    let parts = serde_json::json!([
        versions,
        index["releases"]["facts"],
        index["releases"]["problems"],
        index["compilerNotices"]
    ]);
    hex::encode(Sha256::digest(parts.to_string().as_bytes()))
}

/// Check the signature, key, dates and format of a downloaded Blood file.
/// Returns when it was issued and when it expires.
pub(crate) fn verify_envelope(
    raw: &Value,
    keyring: &Value,
    index_schema: &str,
    now: u64,
    offline: bool,
) -> Option<(u64, u64)> {
    let payload = &raw["payload"];
    if raw["signatureAlgorithm"] != "rsa-pss-sha256"
        || payload["schema"] != "hol.blood-signed-index.v1"
        || payload["index"]["schema"] != index_schema
    {
        return None;
    }
    let issued_at = payload["issuedAt"].as_u64()?;
    let expires = payload["expiresAt"].as_u64()?;
    if issued_at > now.saturating_add(300)
        || expires <= issued_at
        || expires - issued_at > 86400
        || (!offline && now >= expires)
        || now.saturating_sub(issued_at) > 7 * 86400
    {
        return None;
    }
    let keys = load_supply_chain_verification_keys(Some(keyring)).ok()?;
    let key_id = payload["keyId"].as_str()?;
    let mut candidates = keys.iter().filter(|k| k.key_id == key_id);
    let signer = candidates.next()?;
    if candidates.next().is_some() || computed_key_fingerprint(signer) != signer.fingerprint_sha256
    {
        return None;
    }
    for key in keys
        .iter()
        .filter(|k| k.fingerprint_sha256 == signer.fingerprint_sha256)
    {
        match key.state.as_str() {
            "active" => {}
            "grace" if key.valid_until_timestamp().ok()?? >= now as f64 => {}
            _ => return None,
        }
    }
    let bytes = canonical_supply_chain_bundle_payload(payload.as_object()?);
    if raw["payloadHash"].as_str()? != hex::encode(Sha256::digest(&bytes)) {
        return None;
    }
    let der = load_rsa_public_key_der(&signer.public_key_pem).ok()?;
    let signature = Base64::decode_vec(raw["signature"].as_str()?).ok()?;
    RingRsaPssVerify.verify(&der, &bytes, &signature).ok()?;
    Some((issued_at, expires))
}

pub(crate) fn github_repository(url: &str) -> Option<&str> {
    let repo = url
        .strip_prefix("github:")
        .or_else(|| url.strip_prefix("https://github.com/"))
        .or_else(|| url.strip_prefix("git@github.com:"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))
        .or_else(|| url.strip_prefix("ssh://github.com/"))?;
    Some(repo.strip_suffix(".git").unwrap_or(repo))
}

pub(crate) fn option<'a>(words: &[&'a str], key: &str) -> Option<&'a str> {
    let mut iter = words.iter().copied();
    while let Some(word) = iter.next() {
        if matches!(
            word,
            "--branch" | "--rev" | "--tag" | "--path" | "--hash" | "--installed"
        ) {
            let value = iter.next()?;
            if word == key {
                return Some(value);
            }
        }
    }
    None
}

/// Findings are local inputs to the existing package review policy.
pub(crate) fn finding(
    index: &VerifiedIndex<'_>,
    target: &serde_json::Map<String, Value>,
    now: u64,
) -> Option<(&'static str, String)> {
    let field = |key: &str| target.get(key).and_then(Value::as_str).unwrap_or_default();
    let raw = field("raw_spec");
    let tokens = crate::shell_tokens(raw, false).unwrap_or_default();
    let words: Vec<_> = tokens.iter().map(String::as_str).collect();
    let option = |key: &str| option(&words, key);
    let repo = github_repository(field("source_url")).unwrap_or_default();
    let folder = option("--path").unwrap_or_default();
    // Keep approval material stable throughout the signed validity window.
    let freshness = if now < index.expires_at {
        "current, under 24 hours old"
    } else if now.saturating_sub(index.issued_at) < 86400 {
        "expired, under 24 hours old"
    } else {
        "expired, 1–7 days old"
    };
    let warn = |code, message: &str| Some((code, format!("{message} Index {freshness}.")));
    if words.first() == Some(&"--incomplete-workspace") {
        return warn(
            "blood_unknown",
            "Could not check all Blood workspace members.",
        );
    }
    let unknown = || warn("blood_unknown", "No matching checked Blood version.");
    if !field("source_invalid_reason").is_empty() || field("package_name") == "<unresolved>" {
        return unknown();
    }
    let mut packages = index.packages.iter().filter(|p| {
        !repo.is_empty()
            && p["repository"]
                .as_str()
                .is_some_and(|r| r.eq_ignore_ascii_case(repo))
            && p["folder"] == folder
    });
    let Some(package) = packages.next() else {
        return unknown();
    };
    if packages.next().is_some() {
        return unknown();
    }
    let Some(versions) = package["versions"].as_array() else {
        return unknown();
    };
    let pin = field("requested_specifier");
    let candidate = versions.iter().find(|v| {
        !pin.is_empty()
            && match field("source_revision_kind") {
                "branch" => false,
                "rev" => v["commit"] == pin,
                "tag" => v["tag"] == pin,
                _ => v["tag"] == pin || v["commit"] == pin,
            }
    });
    let Some(version) = candidate else {
        return unknown();
    };
    match version["state"].as_str() {
        Some("blocked" | "withdrawn" | "moved") => {
            return warn(
                "blood_unavailable",
                "The Blood version is blocked, withdrawn or has a moved tag.",
            );
        }
        Some("clear" | "review") => {}
        _ => return unknown(),
    }
    let Some(expected) = version["checksum"].as_str() else {
        return warn(
            "blood_no_checksum",
            "The checked Blood version has no checksum.",
        );
    };
    if let Some(hash) = option("--hash") {
        if hash != expected {
            return warn(
                "blood_hash_mismatch",
                "The Blood checksum differs from the checked files.",
            );
        }
    }
    let mut grants = Vec::new();
    let mut args = words.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "--path" | "--branch" | "--rev" | "--tag" | "--installed" | "--hash" => {
                args.next();
            }
            "--allow-ffi" | "--unresolved-grant" => grants.push(arg),
            "--caps" | "--allow-callback" => {
                grants.push(arg);
                grants.push(args.next().unwrap_or_default());
            }
            _ => {}
        }
    }
    if !grants.is_empty() && more_access(version, &serde_json::json!({"cli_flags":grants})) {
        return warn(
            "blood_access_increase",
            "This command requests more access than the checked Blood version.",
        );
    }
    if let Some(installed) = option("--installed") {
        if let Some(old) = versions.iter().find(|v| v["checksum"] == installed) {
            if more_access(old, version) {
                return warn(
                    "blood_access_increase",
                    "The new Blood version asks for additional access.",
                );
            }
        } else if version["state"] != "review" {
            return warn(
                "blood_unknown_installed",
                "The installed Blood checksum is unknown.",
            );
        }
    }
    if version["state"] == "review" {
        return warn(
            "blood_catalog_review",
            "Review this Blood version before installation.",
        );
    }
    if option("--hash").is_none() {
        return warn(
            "blood_missing_hash",
            "This command does not pin the Blood checksum.",
        );
    }
    if now >= index.expires_at || !version["command"].is_string() {
        return warn(
            "blood_review",
            "Review this Blood version before installation.",
        );
    }
    None
}

fn more_access(before: &Value, after: &Value) -> bool {
    fn grants(v: &Value) -> std::collections::BTreeSet<String> {
        let mut set = std::collections::BTreeSet::new();
        let mut flags = v["cli_flags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        while let Some(flag) = flags.next() {
            if matches!(flag, "--allow-ffi" | "--unresolved-grant") {
                set.insert(flag.to_owned());
            } else if let Some((flag, values)) = flag
                .split_once('=')
                .or_else(|| flags.next().map(|value| (flag, value)))
            {
                for value in values.split(',') {
                    set.insert(format!("{flag} {value}"));
                }
            }
        }
        set
    }
    (after["native"] == true && before["native"] != true)
        || !grants(after).is_subset(&grants(before))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_changed_checksum_or_fact_changes_the_digest_and_a_date_does_not() {
        let index = json!({
            "generatedAt": 1,
            "packages": [{"repository": "example-org/widgets", "folder": "", "versions": [
                {"tag": "v1", "commit": "c", "state": "clear", "checksum": "a"}
            ]}],
            "releases": {"facts": ["AAAA"], "problems": {}},
            "compilerNotices": []
        });
        let changed = |pointer: &str, value: Value| {
            let mut next = index.clone();
            *next.pointer_mut(pointer).unwrap() = value;
            findings_digest(&next) != findings_digest(&index)
        };
        assert!(!changed("/generatedAt", json!(2)));
        assert!(changed("/packages/0/versions/0/checksum", json!("b")));
        assert!(changed("/packages/0/versions/0/state", json!("moved")));
        assert!(changed("/releases/facts/0", json!("AAAB")));
    }

    #[test]
    fn local_blood_findings_bind_revision_folder_checksum_and_access() {
        let mut packages = vec![json!({
            "repository": "example-org/widgets", "folder": "lib",
            "versions": [
                {"tag":"v2","state":"clear","checksum":"b","command":"present","cli_flags":["--caps","Fs,Net"]},
                {"tag":"v1","state":"clear","checksum":"a","command":null,"cli_flags":["--caps","Fs"]}
            ]
        })];
        let outcome = |data: &[Value], raw: &str| {
            let target = json!({"source_url":"github:example-org/widgets","requested_specifier":"v2","raw_spec":raw});
            let index = VerifiedIndex {
                issued_at: 10,
                expires_at: 3600,
                packages: data,
                releases: None,
            };
            finding(&index, target.as_object().unwrap(), 100).map(|v| v.0)
        };
        assert_eq!(outcome(&packages, "--path lib --hash b"), None);
        assert_eq!(
            outcome(&packages, "--path lib --hash b --caps Net,Fs"),
            None
        );
        assert_eq!(
            outcome(&packages, "--path lib --hash b --allow-ffi"),
            Some("blood_access_increase")
        );
        assert_eq!(
            outcome(&packages, "--incomplete-workspace --update"),
            Some("blood_unknown")
        );
        let pinned = json!({"source_url":"github:example-org/widgets","requested_specifier":"v1","source_revision_kind":"tag","raw_spec":"--path lib --installed a --hash a --update"});
        let index = VerifiedIndex {
            issued_at: 10,
            expires_at: 3600,
            packages: &packages,
            releases: None,
        };
        assert_eq!(
            finding(&index, pinned.as_object().unwrap(), 100).unwrap().0,
            "blood_review"
        );
        assert_eq!(outcome(&packages, "--path lib"), Some("blood_missing_hash"));
        assert_eq!(outcome(&packages, "--hash b"), Some("blood_unknown"));
        assert_eq!(
            outcome(&packages, "--path lib --hash c"),
            Some("blood_hash_mismatch")
        );
        assert_eq!(
            outcome(&packages, "--path lib --installed a --update"),
            Some("blood_access_increase")
        );
        assert_eq!(
            outcome(&packages, "--path lib --installed other --update"),
            Some("blood_unknown_installed")
        );
        packages[0]["versions"][0]["state"] = json!("review");
        assert_eq!(
            outcome(&packages, "--path lib --installed other --update"),
            Some("blood_catalog_review")
        );
        packages[0]["versions"][0]["state"] = json!("blocked");
        assert_eq!(
            outcome(&packages, "--path lib --hash b"),
            Some("blood_unavailable")
        );
    }
}
