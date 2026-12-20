//! Compare trusted publication metadata after independent build verification.
//! A caller-supplied comparison alone cannot establish provenance.
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-scanner-release-history-v1";
pub(crate) const COMMAND: &str = "scanner-release-history";
const INVALID: &str = "invalid release history";
const SCHEMA: &str = "guard.scanner-release-history.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    repository_id: String,
    observed_id: u64,
    prior: Release,
    current: Release,
    comparison: Comparison,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    status: String,
    base: String,
    ancestor: String,
    ahead: u64,
    behind: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    revision: String,
    resolved: String,
    tag: String,
    sha256: String,
    release: Publication,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    id: u64,
    tag_name: String,
    immutable: bool,
    draft: bool,
    prerelease: bool,
    published_at: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    name: String,
    digest: Option<String>,
    state: String,
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn version(tag: &str) -> Option<[u64; 3]> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let mut values = [0; 3];
    for value in &mut values {
        let part = parts.next()?;
        *value = part.parse().ok()?;
        if part != value.to_string() {
            return None;
        }
    }
    parts.next().is_none().then_some(values)
}

struct Checked<'a> {
    published: i64,
    version: [u64; 3],
    name: &'a str,
}

fn family<'a>(name: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let number = tag.strip_prefix('v').unwrap_or(tag);
    let (prefix, suffix) = name.split_once(number)?;
    let prefix = prefix.strip_suffix('v').unwrap_or(prefix);
    if (!prefix.is_empty() && !prefix.ends_with(['-', '_', '.']))
        || (!suffix.is_empty() && !suffix.starts_with(['-', '_', '.']))
        || suffix.contains(number)
    {
        return None;
    }
    Some((prefix, suffix))
}

fn checked(row: &Release, now: i64) -> Option<Checked<'_>> {
    let item = &row.release;
    if !item.immutable
        || item.draft
        || item.prerelease
        || item.id == 0
        || row.tag != item.tag_name
        || row.revision != row.resolved
        || !hex(&row.revision, 40)
        || !hex(&row.sha256, 64)
    {
        return None;
    }
    let published = chrono::DateTime::parse_from_rfc3339(&item.published_at)
        .ok()?
        .timestamp();
    if published <= 0 || published > now {
        return None;
    }
    let digest = format!("sha256:{}", row.sha256);
    let mut matches = item
        .assets
        .iter()
        .filter(|a| a.digest.as_ref() == Some(&digest));
    let asset = matches.next()?;
    if matches.next().is_some()
        || asset.state != "uploaded"
        || asset.name.is_empty()
        || !asset
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
        || item.assets.iter().filter(|a| a.name == asset.name).count() != 1
    {
        return None;
    }
    Some(Checked {
        published,
        version: version(&row.tag)?,
        name: &asset.name,
    })
}

fn compare(data: Request, now: i64) -> Option<Value> {
    let prior = &data.prior;
    let current = &data.current;
    let link = &data.comparison;
    if data.schema != SCHEMA
        || data.observed_id == 0
        || data.repository_id != data.observed_id.to_string()
        || prior.release.id == current.release.id
        || prior.revision == current.revision
        || prior.sha256 == current.sha256
        || link.status != "ahead"
        || link.base != prior.revision
        || link.ancestor != prior.revision
        || link.ahead == 0
        || link.behind != 0
    {
        return None;
    }
    let old = checked(prior, now)?;
    let new = checked(current, now)?;
    if old.published >= new.published
        || old.version >= new.version
        || (old.name != new.name
            && family(old.name, &prior.tag)? != family(new.name, &current.tag)?)
    {
        return None;
    }
    Some(json!({
        "schema": SCHEMA,
        "previousRevision": prior.revision,
        "currentRevision": current.revision,
        "previousArtifactSha256": prior.sha256,
        "currentArtifactSha256": current.sha256,
        "previousPublishedAt": old.published,
        "currentPublishedAt": new.published,
        "commitsAhead": link.ahead,
        "checkedAt": now,
        "expiresAt": now + 86400,
    }))
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 262144 {
        return Err(INVALID.into());
    }
    let data: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    Ok(compare(data, chrono::Utc::now().timestamp())
        .unwrap_or_else(|| json!({"schema": SCHEMA, "matched": false})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(index: u64, date: &str, digit: &str) -> Value {
        let tag = format!("v1.0.{index}");
        json!({
            "revision": digit.repeat(40), "resolved": digit.repeat(40), "tag": tag, "sha256": digit.repeat(64),
            "release": {
                "id": index, "tag_name": tag, "immutable": true, "draft": false, "prerelease": false,
                "published_at": date,
                "assets": [{"name": format!("tool-{tag}.zip"), "state": "uploaded",
                    "digest": format!("sha256:{}",digit.repeat(64))}]
            }
        })
    }

    fn fixture() -> Value {
        json!({
            "schema": SCHEMA, "repository_id": "12", "observed_id": 12,
            "prior": release(1, "2025-01-01T00:00:00Z", "a"),
            "current": release(2, "2025-01-02T00:00:00Z", "b"),
            "comparison": {"base": "a".repeat(40), "ancestor": "a".repeat(40),
                "status": "ahead", "ahead": 5, "behind": 0}
        })
    }

    fn check(value: Value) -> Option<Value> {
        compare(serde_json::from_value(value).ok()?, 1760000000)
    }

    #[test]
    fn reports_only_ordered_immutable_builds() {
        let output = check(fixture()).unwrap();
        assert_eq!(output["commitsAhead"], 5);
        assert_eq!(output["expiresAt"], 1760086400);
        assert!(!output.to_string().contains("tool"));
        for (path, replacement) in [
            ("/prior/release/immutable", json!(false)),
            ("/current/release/draft", json!(true)),
            ("/current/release/prerelease", json!(true)),
            ("/prior/release/id", json!(2)),
            ("/prior/release/published_at", json!("2025-01-02T00:00:00Z")),
            (
                "/current/release/published_at",
                json!("2035-01-01T00:00:00Z"),
            ),
            ("/current/release/assets/0/name", json!("other-v1.0.2.zip")),
            ("/current/release/assets/0/state", json!("open")),
            ("/prior/release/assets/0/digest", Value::Null),
            ("/prior/release/tag_name", json!("v2.0.0")),
            ("/observed_id", json!(13)),
            ("/current/resolved", json!("d".repeat(40))),
            ("/comparison/ancestor", json!("d".repeat(40))),
            ("/comparison/base", json!("d".repeat(40))),
            ("/comparison/status", json!("diverged")),
            ("/comparison/ahead", json!(0)),
            ("/comparison/behind", json!(1)),
        ] {
            let mut value = fixture();
            *value.pointer_mut(path).unwrap() = replacement;
            assert!(check(value).is_none(), "{path}");
        }
    }

    #[test]
    fn matches_exact_names_or_one_complete_release_token() {
        for (old, new, matched) in [
            ("tool.v1.0.1.zip", "tool.v1.0.2.zip", true),
            ("tool-v1.0.1.zip", "tool-v1.0.1.zip", true),
            ("v1.0.1.zip", "v1.0.2.zip", true),
            ("tool_1.0.1", "tool_1.0.2", true),
            ("tool-11.0.1.zip", "tool-11.0.2.zip", false),
            ("tool-v1.0.10.zip", "tool-v1.0.20.zip", false),
            ("toolv1.0.1.zip", "toolv1.0.2.zip", false),
            ("tool.v1.0.1.arm", "tool.v1.0.2.x86", false),
        ] {
            let mut value = fixture();
            value["prior"]["release"]["assets"][0]["name"] = json!(old);
            value["current"]["release"]["assets"][0]["name"] = json!(new);
            assert_eq!(check(value).is_some(), matched, "{old} {new}");
        }
    }

    #[test]
    fn rejects_ambiguous_assets_and_version_regression() {
        let mut value = fixture();
        let assets = value["current"]["release"]["assets"]
            .as_array_mut()
            .unwrap();
        assets.push(assets[0].clone());
        assert!(check(value).is_none());
        let mut value = fixture();
        value["prior"] = release(3, "2025-01-01T00:00:00Z", "a");
        assert!(check(value).is_none());
        for tag in ["1.2", "v01.2.3", "v1.2.3-alpha", "v1.2.3.extra", "v1.+2.3"] {
            assert!(version(tag).is_none());
        }
    }
}
