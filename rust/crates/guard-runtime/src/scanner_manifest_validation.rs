//! Internal scanner subprocess boundary; caller supplies read-only path facts.
use std::collections::BTreeMap;
use std::io::{self, Read};

use serde::Deserialize;
use serde_json::{Map, Value};

#[path = "scanner_manifest_validation/manifest_checks.rs"]
mod manifest_checks;
use manifest_checks::ManifestSnapshot;

pub(crate) const COMMAND: &str = "scanner-manifest-validation";
pub(crate) const FEATURE: &str = "native-scanner-manifest-validation-v1";
const MAX_REQUEST: usize = 512 * 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;
const MAX_PATH_FACTS: usize = 4096;
const REQUEST_SCHEMA: &str = "guard-scanner-manifest-validation-request.v1";
const REPLY_SCHEMA: &str = "guard-scanner-manifest-validation-result.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    exists: bool,
    valid_json: bool,
    object: Option<Map<String, Value>>,
    rendered_name: String,
    rendered_version: String,
    decimal_version: String,
    path_facts: Vec<PathFact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathFact {
    path: String,
    require_exists: bool,
    allowed: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn run(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    reader
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut payload)?;
    if payload.len() > MAX_REQUEST {
        return Err(invalid("scanner manifest request too large"));
    }
    let request: Request = serde_json::from_slice(&payload)?;
    if request.schema != REQUEST_SCHEMA
        || (!request.valid_json && request.object.is_some())
        || request.path_facts.len() > MAX_PATH_FACTS
    {
        return Err(invalid("invalid scanner manifest request"));
    }
    let mut facts = BTreeMap::new();
    for fact in &request.path_facts {
        if facts
            .insert((fact.path.as_str(), fact.require_exists), fact.allowed)
            .is_some()
        {
            return Err(invalid("duplicate manifest path fact"));
        }
    }
    let missing = std::cell::Cell::new(false);
    let checks = manifest_checks::evaluate(
        ManifestSnapshot {
            exists: request.exists,
            valid_json: request.valid_json,
            object: request.object.as_ref(),
            rendered_name: &request.rendered_name,
            rendered_version: &request.rendered_version,
            decimal_version: &request.decimal_version,
        },
        |path, require_exists| {
            facts
                .get(&(path, require_exists))
                .copied()
                .unwrap_or_else(|| {
                    missing.set(true);
                    false
                })
        },
    );
    if missing.get() {
        return Err(invalid("incomplete manifest path facts"));
    }
    let out = serde_json::to_vec(&serde_json::json!({"schema": REPLY_SCHEMA, "checks": checks}))?;
    if out.len() > MAX_REPLY {
        return Ok(serde_json::to_vec(
            &serde_json::json!({"schema": REPLY_SCHEMA, "result": "output_limit"}),
        )?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Value {
        serde_json::json!({
            "schema": REQUEST_SCHEMA,
            "exists": true,
            "valid_json": true,
            "object": {"name":"example","version":"١.٢.٣","description":"Public catalog","skills":"./skills"},
            "rendered_name": "example",
            "rendered_version": "١.٢.٣",
            "decimal_version": "0.0.0",
            "path_facts": [{"path":"./skills","require_exists":false,"allowed":true}],
        })
    }

    fn evaluate(value: &Value) -> io::Result<Value> {
        let bytes = serde_json::to_vec(value)?;
        let rows = run(bytes.as_slice())?;
        Ok(serde_json::from_slice(&rows)?)
    }

    #[test]
    fn manifest_returns_the_ordered_category_without_changing_the_version_copy() {
        let response = evaluate(&request()).unwrap();
        assert_eq!(response["schema"], REPLY_SCHEMA);
        let rows = response["checks"].as_array().unwrap();
        assert_eq!(rows.len(), 9);
        assert_eq!(rows[2]["name"], "Required fields present");
        assert_eq!(rows[3]["message"], r#"Version "١.٢.٣" follows semver."#);
        assert_eq!(rows[6]["applicable"], false);
        assert_eq!(rows[8]["points"], 3);
    }

    #[test]
    fn required_fields_distinguish_nonempty_strings_from_missing_or_nontext_values() {
        for field in ["name", "version", "description"] {
            for value in [Value::Null, serde_json::json!(false), serde_json::json!("")] {
                let mut input = request();
                input["object"][field] = value;
                let rows = evaluate(&input).unwrap();
                assert_eq!(rows["checks"][2]["points"], 0, "{field}");
            }
            let mut input = request();
            input["object"].as_object_mut().unwrap().remove(field);
            let rows = evaluate(&input).unwrap();
            assert_eq!(rows["checks"][2]["points"], 0, "{field}");
        }
        assert_eq!(evaluate(&request()).unwrap()["checks"][2]["points"], 5);
    }

    #[test]
    fn manifest_refuses_missing_or_duplicate_path_facts_and_oversized_input() {
        let mut value = request();
        value["path_facts"] = serde_json::json!([]);
        assert_eq!(
            evaluate(&value).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut value = request();
        let repeated = value["path_facts"][0].clone();
        value["path_facts"].as_array_mut().unwrap().push(repeated);
        assert_eq!(
            evaluate(&value).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            run(io::repeat(b' ').take((MAX_REQUEST + 1) as u64))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
