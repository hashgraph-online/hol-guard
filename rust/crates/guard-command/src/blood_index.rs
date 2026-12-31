//! Signed whole-catalog lookup. The public response cannot supply its own trust anchor.
use crate::supply_chain_bundle::{
    canonical_supply_chain_bundle_payload, computed_key_fingerprint, load_rsa_public_key_der,
    load_supply_chain_verification_keys, RingRsaPssVerify, RsaPssVerify,
};
use base64ct::{Base64, Encoding};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const CACHE_KEY: &str = "blood_package_index_v1";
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

/// The standalone protect route already reviews direct sources and updates.
/// Include the local catalog reason without replacing that decision.
pub fn protect_warning(
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
    resolves_dependencies: bool,
    workspace_dir: Option<&std::path::Path>,
    targets: impl Iterator<Item = Value>,
) -> Option<(bool, String)> {
    warning(
        read,
        bundle,
        resolves_dependencies,
        workspace_dir,
        targets,
        false,
    )
}

/// The same answers for a shell command an agent is about to run. Only what is
/// known about a package and the rules of the workspace count here. A version
/// nobody has checked, or a command without a checksum, stays quiet. When the
/// rules of the workspace cannot be read, a saved Blood rule makes it a question.
pub fn command_warning(
    command: &str,
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
) -> Option<(bool, String)> {
    let installs = crate::package_intent_parser::blood_installs(command, cwd, home);
    if installs.is_empty() {
        return None;
    }
    let updates = installs
        .iter()
        .any(|intent| intent.notes.iter().any(|note| note == "blood pkg update"));
    let targets = installs.into_iter().flat_map(|intent| intent.targets);
    warning(
        read,
        bundle,
        updates,
        cwd,
        targets.map(|target| {
            serde_json::json!({
                "ecosystem": "blood",
                "package_name": target.package_name,
                "raw_spec": target.raw_spec,
                "version": target.requested_specifier,
                "source_url": target.source_url,
                "source_invalid_reason": target.source_invalid_reason,
            })
        }),
        true,
    )
}

fn warning(
    read: impl Fn(&str) -> Option<Value>,
    bundle: impl Fn(&str) -> Option<Value>,
    resolves_dependencies: bool,
    workspace_dir: Option<&std::path::Path>,
    targets: impl Iterator<Item = Value>,
    command: bool,
) -> Option<(bool, String)> {
    let raw = read(CACHE_KEY);
    let now = crate::supply_chain_bundle::now_seconds() as u64;
    let index = raw.as_ref().and_then(|raw| {
        let scope = read("oauth_local_credentials")?;
        let workspace = scope["workspace_id"].as_str()?;
        let keys = read("supply_chain_bundle_keyring")?;
        verify(raw, &keys, workspace, now, true)
    });
    let saved_list = read(crate::blood_free_list::CACHE_KEY);
    let list = saved_list
        .as_ref()
        .and_then(|raw| crate::blood_free_list::verify(raw, now, true));
    let account = read("oauth_local_credentials").is_some_and(|scope| {
        scope["workspace_id"]
            .as_str()
            .is_some_and(|id| !id.trim().is_empty())
    });
    let mut policy = read("oauth_local_credentials")
        .and_then(|scope| {
            let id = scope["workspace_id"]
                .as_str()
                .filter(|id| !id.trim().is_empty())?;
            Some(crate::blood_releases::install_policy(
                id,
                bundle(id),
                &read,
                now,
                crate::blood_releases::project_name(workspace_dir).as_deref(),
            ))
        })
        .unwrap_or_default();
    let unread = command && policy.requires_refresh();
    if unread {
        policy = Default::default();
    }
    let mut outside = false;
    let mut warnings = Vec::new();
    let mut mismatch = None;
    let mut block = false;
    for mut value in targets {
        if value["ecosystem"] != "blood"
            || value["artifact_type"] == "package_request" && value["package_name"].is_null()
            || value["source_url"]
                .as_str()
                .is_some_and(|s| s.starts_with("file:"))
        {
            continue;
        }
        outside = true;
        value["requested_specifier"] = value["version"].clone();
        let tokens = crate::shell_tokens(value["raw_spec"].as_str().unwrap_or_default(), false)
            .unwrap_or_default();
        let words: Vec<_> = tokens.iter().map(String::as_str).collect();
        if let Some(flag) = ["--tag", "--branch", "--rev"]
            .into_iter()
            .find(|key| option(&words, key).is_some())
        {
            value["source_revision_kind"] = flag.trim_start_matches('-').into();
        }
        let target = value.as_object()?;
        for (code, reason) in crate::blood_releases::install_findings(
            account,
            index.as_ref(),
            list.as_ref(),
            target,
            now,
            &policy,
        ) {
            let quiet = matches!(
                code,
                "blood_unknown"
                    | "blood_unknown_installed"
                    | "blood_missing_hash"
                    | "blood_no_checksum"
                    | "blood_review"
            );
            if command && quiet {
                continue;
            }
            let stop = matches!(
                code,
                "blood_unchecked" | "blood_stop" | "blood_rule_stop" | "blood_policy_unavailable"
            );
            if code == "blood_hash_mismatch" && mismatch.is_none() {
                mismatch = Some(format!(
                    "{}: {reason}",
                    value["package_name"].as_str().unwrap_or("Blood")
                ));
            }
            if stop && !block {
                warnings.clear();
            }
            block |= stop;
            if warnings.len() >= 4 || block != stop {
                continue;
            }
            warnings.push(format!(
                "{}: {reason}",
                value["package_name"].as_str().unwrap_or("Blood")
            ));
        }
    }
    if resolves_dependencies && policy.requires_refresh() && !block {
        warnings.clear();
        warnings.push(crate::blood_releases::POLICY_REFRESH_MESSAGE.to_owned());
        block = true;
    }
    if unread && outside && warnings.is_empty() {
        let ruled = read("oauth_local_credentials")
            .and_then(|scope| bundle(scope["workspace_id"].as_str()?))
            .is_some_and(|raw| crate::blood_releases::names_blood_rule(&raw, now));
        if ruled {
            warnings.push(crate::blood_releases::POLICY_REFRESH_MESSAGE.to_owned());
        }
    }
    combine_warnings(block, warnings, mismatch)
}

fn combine_warnings(
    block: bool,
    mut warnings: Vec<String>,
    mismatch: Option<String>,
) -> Option<(bool, String)> {
    // A policy stop takes priority but cannot erase independent checksum evidence.
    if let (true, Some(message)) = (block, mismatch) {
        warnings.truncate(3);
        warnings.push(message);
    }
    (!warnings.is_empty()).then(|| (block, warnings.join(" ")))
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
        } else {
            return warn(
                "blood_unknown_installed",
                "The installed Blood checksum is unknown.",
            );
        }
    }
    if option("--hash").is_none() {
        return warn(
            "blood_missing_hash",
            "This command does not pin the Blood checksum.",
        );
    }
    if now >= index.expires_at || !version["command"].is_string() || version["state"] != "clear" {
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
    fn policy_refresh_keeps_checksum_warning() {
        let refresh = crate::blood_releases::POLICY_REFRESH_MESSAGE;
        let (block, message) = combine_warnings(
            true,
            vec![refresh.into()],
            Some("widgets: checksum differs".into()),
        )
        .unwrap();
        assert!(block);
        assert!(message.contains(refresh) && message.contains("checksum differs"));
    }

    #[test]
    fn missing_workspace_policy_holds_only_relevant_blood_targets() {
        let read = |key: &str| {
            (key == "oauth_local_credentials").then(|| json!({"workspace_id": "synthetic"}))
        };
        let blood = json!({
            "ecosystem": "blood",
            "package_name": "widgets",
            "source_url": "github:example-org/widgets",
            "raw_spec": "github:example-org/widgets --tag v2",
            "version": "v2",
        });
        let unrelated = json!({"ecosystem":"npm","package_name":"widgets"});
        let local = json!({
            "ecosystem":"blood","package_name":"widgets","source_url":"file:local"
        });
        let held =
            protect_warning(read, |_| None, false, None, [blood.clone()].into_iter()).unwrap();
        assert!(held.0);
        assert!(held
            .1
            .contains("Refresh the authenticated workspace policy"));
        assert!(protect_warning(|_| None, |_| None, false, None, [blood].into_iter()).is_none());
        assert!(
            protect_warning(read, |_| None, false, None, [unrelated, local].into_iter()).is_none()
        );
    }

    #[test]
    fn a_command_without_readable_rules_stays_quiet() {
        let read = |key: &str| {
            (key == "oauth_local_credentials").then(|| json!({"workspace_id": "synthetic"}))
        };
        let add = "blood pkg add github:example-org/widgets@v2";
        assert!(command_warning(add, None, None, read, |_| None).is_none());
        assert!(command_warning("blood test", None, None, read, |_| None).is_none());
    }

    #[test]
    fn a_command_names_every_install_and_no_removal() {
        let names = |command: &str| -> Vec<String> {
            crate::package_intent_parser::blood_installs(command, None, None)
                .into_iter()
                .flat_map(|intent| intent.targets)
                .map(|target| target.source_url.unwrap_or_default())
                .collect()
        };
        let bad = vec!["github:example-org/bad".to_owned()];
        for command in [
            "blood pkg add github:example-org/bad@v1",
            "blood pkg remove old && blood pkg add github:example-org/bad@v1",
            "npm test; blood pkg add github:example-org/bad --tag v1",
            "cd app && blood pkg add github:example-org/bad@v1",
        ] {
            assert_eq!(names(command), bad, "{command}");
        }
        assert!(names("blood pkg remove old && blood test").is_empty());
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
        packages[0]["versions"][0]["state"] = json!("blocked");
        assert_eq!(
            outcome(&packages, "--path lib --hash b"),
            Some("blood_unavailable")
        );
    }
}
