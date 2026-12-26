//! Positive immutable data only. An installed 0.0 Root never becomes an update
//! publisher or acquires an invented expiry. Policy admission verifies the
//! selected root-to-record proof and archive digest separately.
use super::*;

pub(super) fn fetch(input: &Value) -> Result<Value, String> {
    let identity = release::identity(input)?;
    destination(&identity.source, &input["location"], &input["length"])
}

/// Bound of one `installed-assets` request.
const BATCH_ITEMS: usize = 64;

/// Resolve several downloads against one verified release. Checking the release
/// reads and hashes the whole runtime, so a bulk prefetch asks once per batch.
/// Every location keeps the single request's checks and one refusal refuses all.
pub(super) fn fetch_all(input: &Value) -> Result<Value, String> {
    let items = bounded(input)?;
    let identity = release::identity(input)?;
    destinations(&identity.source, items)
}

fn bounded(input: &Value) -> Result<&[Value], String> {
    input["items"]
        .as_array()
        .filter(|items| (1..=BATCH_ITEMS).contains(&items.len()))
        .map(Vec::as_slice)
        .ok_or_else(|| "pack_installed_asset_batch_invalid".to_string())
}

fn destinations(source: &str, items: &[Value]) -> Result<Value, String> {
    let resolved = items
        .iter()
        .map(|item| destination(source, &item["location"], &item["length"]))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "items": resolved }))
}

fn destination(source: &str, location: &Value, length: &Value) -> Result<Value, String> {
    let invalid = || "pack_installed_asset_invalid".to_string();
    let fields = location.as_object().ok_or_else(invalid)?;
    if fields.len() != 2 || !fields.contains_key("tag") || !fields.contains_key("asset") {
        return Err(invalid());
    }
    let tag = location["tag"].as_str().ok_or_else(invalid)?;
    let prefix = format!("extension-data-{source}-0.0-");
    let batch = tag.strip_prefix(&prefix).ok_or_else(invalid)?;
    let asset = location["asset"].as_str().ok_or_else(invalid)?;
    let (digest, bound) = if let Some(value) = asset
        .strip_prefix("pack-")
        .and_then(|s| s.strip_suffix(".zip"))
    {
        (value, 32 * 1024 * 1024)
    } else {
        return Err(invalid());
    };
    if !hex(source, 40)
        || batch.len() != 6
        || !batch.bytes().all(|b| b.is_ascii_digit())
        || !hex(digest, 64)
        || !length.as_u64().is_some_and(|n| n > 0 && n <= bound)
    {
        return Err(invalid());
    }
    Ok(json!({
        "url": format!("https://github.com/hashgraph-online/hol-guard/releases/download/{tag}/{asset}"),
        "sha256": digest,
        "length": length,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_public_positive_asset_only() {
        let source = "a".repeat(40);
        let target = json!({"tag":format!("extension-data-{source}-0.0-000000"),
            "asset":format!("pack-{}.zip", "b".repeat(64))});
        let result = destination(&source, &target, &json!(10)).unwrap();
        assert!(result["url"]
            .as_str()
            .unwrap()
            .starts_with("https://github.com/hashgraph-online/hol-guard/releases/download/"));
        for length in [json!(0), json!(-1), json!(33554433u64), json!("10")] {
            assert!(destination(&source, &target, &length).is_err());
        }
        for field in ["url", "member"] {
            let mut substituted = target.clone();
            substituted[field] = json!("https://example.com/policy");
            assert!(destination(&source, &substituted, &json!(10)).is_err());
        }
        for tag in [
            format!("extension-data-{}-0.0-000000", "c".repeat(40)),
            format!("extension-data-{source}-1.0-000000"),
            format!("extension-data-{source}-0.0-../000"),
        ] {
            let mut substituted = target.clone();
            substituted["tag"] = json!(tag);
            assert!(destination(&source, &substituted, &json!(10)).is_err());
        }
        let mut metadata = target;
        metadata["asset"] = json!(format!("object-{}.json", "b".repeat(64)));
        assert!(destination(&source, &metadata, &json!(10)).is_err());
    }

    #[test]
    fn a_batch_answers_in_order_and_one_bad_location_refuses_it() {
        let source = "a".repeat(40);
        let item = |digit: &str| {
            json!({"length": 10, "location": {
                "tag": format!("extension-data-{source}-0.0-000000"),
                "asset": format!("pack-{}.zip", digit.repeat(64))}})
        };
        let items = [item("b"), item("c")];
        let reply = destinations(&source, &items).unwrap();
        for (index, each) in items.iter().enumerate() {
            let single = destination(&source, &each["location"], &each["length"]).unwrap();
            assert_eq!(reply["items"][index], single);
        }
        assert_eq!(reply["items"].as_array().unwrap().len(), 2);
        let mut foreign = item("d");
        foreign["location"]["tag"] = json!(format!("extension-data-{}-0.0-000000", "e".repeat(40)));
        assert!(destinations(&source, &[item("b"), foreign]).is_err());
        assert!(destinations(&source, &[item("b"), json!(null)]).is_err());
    }

    #[test]
    fn a_batch_is_bounded_and_needs_a_verified_release() {
        for items in [
            json!(null),
            json!([]),
            json!(vec![json!({}); BATCH_ITEMS + 1]),
        ] {
            assert_eq!(
                fetch_all(&json!({ "items": items })).unwrap_err(),
                "pack_installed_asset_batch_invalid"
            );
        }
        // Bounds alone never answer: the release evidence is still required.
        assert_eq!(
            fetch_all(&json!({ "items": [{}] })).unwrap_err(),
            "pack_lifecycle_release_missing"
        );
        assert!(bounded(&json!({"items": vec![json!({}); BATCH_ITEMS]})).is_ok());
    }
}
