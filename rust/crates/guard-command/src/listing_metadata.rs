//! Private prototype; offline display metadata only.
use regex::Regex;
use serde_json::{json, Value};
use std::fmt::Write;
use std::sync::LazyLock;
use url::{Host, Url};

pub(super) const MAX_WIRE_BYTES: usize = 64 * 1024;
const REQUEST: &str = "guard.extension-listing-request.v1";

pub(super) fn evaluate(bytes: &[u8]) -> Result<Value, &'static str> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err("listing_request_limit");
    }
    let request: Value = serde_json::from_slice(bytes).map_err(|_| "listing_request")?;
    let object = request.as_object().ok_or("listing_request")?;
    let text = |key| {
        object
            .get(key)
            .and_then(Value::as_str)
            .ok_or("listing_request")
    };
    if text("schema")? != REQUEST {
        return Err("listing_request");
    }
    let operation = text("operation")?;
    let result = evaluate_operation(operation, object);
    if let Err(reason) = result {
        if let Some((code, message)) = listing_diagnostic(reason) {
            return Ok(json!({"error": {"code": code, "message": message}}));
        }
    }
    result
}

fn evaluate_operation(
    operation: &str,
    object: &serde_json::Map<String, Value>,
) -> Result<Value, &'static str> {
    let text = |key| {
        object
            .get(key)
            .and_then(Value::as_str)
            .ok_or("listing_request")
    };
    match operation {
        "schema" => Ok(json!({"value": listing_schema(text("version")?)?})),
        "category" => Ok(json!({"value": category(text("extensionId")?)})),
        "template" => Ok(json!({"rendered": template(
            text("extensionId")?, text("kind")?, text("name")?, text("homepage")?
        )?})),
        "validate" => {
            let value = object.get("value").ok_or("listing_request")?;
            let expected = match object.get("expectedId") {
                None | Some(Value::Null) => None,
                Some(Value::String(id)) => Some(id.as_str()),
                _ => return Err("listing_request"),
            };
            validate(value, expected)?;
            Ok(json!({"value": value}))
        }
        _ => Err("listing_request"),
    }
}

const V1: &str = "guard.extension-listing.v1";
const V2: &str = "guard.extension-listing.v2";
const V3: &str = "guard.extension-listing.v3";
const SCHEMA: &str = "listing_schema";
const SCHEMA_VERSION: &str = "listing_diagnostic_schema_version";
const PROFILE_LINKEDIN: &str = "listing_diagnostic_profile_linkedin";
const PROFILE_X: &str = "listing_diagnostic_profile_x";
const CREDIT_ROLES: &str = "listing_diagnostic_credit_roles";
const ID: &str = "listing_identity";
const TEXT: &str = "listing_text";
const URL: &str = "listing_url";
const PROFILE: &str = "listing_profile";
const CONTRIBUTORS: &str = "listing_contributors";
const REFERENCES: &str = "listing_references";
const SIZE: &str = "listing_limit";
const LIMITS: [&str; 2] = [
    "Coverage is limited to the reviewed operations and the surrounding Guard policy.",
    "A maintainer profile is not a security certification or an official upstream endorsement.",
];

fn listing_diagnostic(reason: &str) -> Option<(&'static str, &'static str)> {
    Some(match reason {
        SCHEMA_VERSION => (
            SCHEMA,
            "Listing uses an unsupported metadata schema version.",
        ),
        SCHEMA => (
            SCHEMA,
            "Listing does not match the bounded publisher metadata contract.",
        ),
        ID => (
            ID,
            "Listing identity must match its native contribution and filename.",
        ),
        TEXT => (
            TEXT,
            "Listing text must be trimmed, single-line plain text.",
        ),
        URL => (
            URL,
            "Listing links must use public HTTPS without credentials.",
        ),
        PROFILE => (
            PROFILE,
            "A contributor profile must name at least one public field.",
        ),
        PROFILE_LINKEDIN => (
            URL,
            "Contributor LinkedIn links must use a public LinkedIn profile or company URL.",
        ),
        PROFILE_X => (
            URL,
            "Contributor X links must use a public x.com or twitter.com profile URL.",
        ),
        CONTRIBUTORS => (
            CONTRIBUTORS,
            "Contributor GitHub identities must be unique.",
        ),
        CREDIT_ROLES => (CONTRIBUTORS, "Contributor credit roles must be unique."),
        REFERENCES => (
            REFERENCES,
            "Original contribution references must be unique.",
        ),
        SIZE => (SIZE, "Listing exceeds its byte budget."),
        _ => return None,
    })
}

static SCHEMAS: LazyLock<[Value; 3]> = LazyLock::new(|| {
    [
        include_str!("listing_schemas/v1.json"),
        include_str!("listing_schemas/v2.json"),
        include_str!("listing_schemas/v3.json"),
    ]
    .map(|raw| serde_json::from_str(raw).expect("packaged schema"))
});
struct NoExternal;
impl jsonschema::Retrieve for NoExternal {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "listing schemas may not fetch resources",
        )
        .into())
    }
}
static VALIDATORS: LazyLock<[jsonschema::Validator; 3]> = LazyLock::new(|| {
    SCHEMAS.each_ref().map(|schema| {
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .with_retriever(NoExternal)
            .build(schema)
            .expect("bounded local listing schema")
    })
});
static LINKEDIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Ahttps://(?:www\.)?linkedin\.com/(?:in|company)/[A-Za-z0-9][A-Za-z0-9-]{1,99}/?\z",
    )
    .unwrap()
});
static X: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\Ahttps://(?:www\.)?(?:x\.com|twitter\.com)/[A-Za-z0-9_]{1,15}/?\z").unwrap()
});

fn schema_index(version: &str) -> Result<usize, &'static str> {
    match version {
        V1 => Ok(0),
        V2 => Ok(1),
        V3 => Ok(2),
        _ => Err(SCHEMA_VERSION),
    }
}
pub fn listing_schema(version: &str) -> Result<&'static Value, &'static str> {
    Ok(&SCHEMAS[schema_index(version)?])
}
fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}
fn plain(v: &Value) -> Result<(), &'static str> {
    let s = v.as_str().ok_or(TEXT)?;
    if s != s.trim_matches(space) || s.chars().any(|c| (c as u32) < 32 || c == '\u{007f}') {
        return Err(TEXT);
    }
    Ok(())
}
fn public_https(raw: &str) -> Result<(), &'static str> {
    if raw
        .chars()
        .any(|c| c <= ' ' || c == '\u{007f}' || c == '\\')
    {
        return Err(URL);
    }
    // For the prototype require an explicit authority; URL normalization alone
    // must not turn an authority-less string into an accepted absolute link.
    let (scheme, tail) = raw.split_once("://").ok_or(URL)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(URL);
    }
    let authority = tail.split(['/', '?', '#']).next().ok_or(URL)?;
    if authority.is_empty() || authority.contains('@') {
        return Err(URL);
    }
    let parsed = Url::parse(raw).map_err(|_| URL)?;
    match parsed.host() {
        Some(Host::Domain(host))
            if host.contains('.')
                && !host.ends_with('.')
                && !matches!(host, "localhost" | "localhost.localdomain")
                && ![".localhost", ".local", ".internal"]
                    .iter()
                    .any(|suffix| host.ends_with(suffix))
                && parsed.port().is_none() =>
        {
            Ok(())
        }
        _ => Err(URL),
    }
}
fn link(v: &Value) -> Result<(), &'static str> {
    public_https(v.as_str().ok_or(URL)?)
}
fn profile(v: &Value) -> Result<(), &'static str> {
    let p = v.as_object().filter(|x| !x.is_empty()).ok_or(PROFILE)?;
    for k in ["description", "organization"] {
        if let Some(v) = p.get(k) {
            plain(v)?;
        }
    }
    if let Some(v) = p.get("website").filter(|v| v.is_string()) {
        link(v)?;
    }
    for (k, re, diagnostic) in [
        ("linkedin", &*LINKEDIN, PROFILE_LINKEDIN),
        ("x", &*X, PROFILE_X),
    ] {
        if let Some(v) = p.get(k).filter(|v| !v.is_null()) {
            if !v.as_str().is_some_and(|s| re.is_match(s)) {
                return Err(diagnostic);
            }
            link(v)?;
        }
    }
    Ok(())
}
fn duplicates<T: Ord>(values: impl IntoIterator<Item = T>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    values.into_iter().any(|v| !seen.insert(v))
}
pub fn encode(v: &Value) -> Result<String, &'static str> {
    let mut ordered = v.clone();
    ordered.sort_all_objects();
    let ascii = serde_json::to_string_pretty(&ordered).map_err(|_| SCHEMA)?;
    let mut buffer = String::with_capacity(ascii.len() + 1);
    for c in ascii.chars() {
        if c < '\u{007f}' {
            buffer.push(c);
        } else {
            for word in c.encode_utf16(&mut [0; 2]) {
                write!(buffer, "\\u{word:04x}").expect("String is writable");
            }
        }
    }
    buffer.push('\n');
    Ok(buffer)
}
pub fn validate(v: &Value, expected_id: Option<&str>) -> Result<(), &'static str> {
    let index = schema_index(v["schemaVersion"].as_str().ok_or(SCHEMA_VERSION)?)?;
    if !VALIDATORS[index].is_valid(v) {
        return Err(SCHEMA);
    }
    if expected_id.is_some_and(|id| v["extensionId"].as_str() != Some(id)) {
        return Err(ID);
    }
    plain(&v["tagline"])?;
    for item in v["limitations"].as_array().ok_or(SCHEMA)? {
        plain(item)?;
    }
    if index > 0 {
        plain(&v["summary"])?;
        if !v["upstream"].is_null() {
            plain(&v["upstream"]["name"])?;
        }
    }
    if v["documentationUrl"].is_string() {
        link(&v["documentationUrl"])?;
    }
    if index > 0 {
        let contributors = v["contributors"].as_array().ok_or(SCHEMA)?;
        if duplicates(contributors.iter().map(|x| x["githubId"].to_string())) {
            return Err(CONTRIBUTORS);
        }
        for c in contributors {
            let roles = c["roles"].as_array().ok_or(SCHEMA)?;
            if duplicates(roles.iter().filter_map(Value::as_str)) {
                return Err(CREDIT_ROLES);
            }
            if let Some(p) = c.get("profile") {
                profile(p)?;
            }
        }
        let refs = v["originalContributions"].as_array().ok_or(SCHEMA)?;
        if duplicates(refs.iter().filter_map(|x| x["url"].as_str())) {
            return Err(REFERENCES);
        }
        for row in refs {
            link(&row["url"])?;
        }
        if !v["upstream"].is_null() {
            link(&v["upstream"]["url"])?;
        }
    }
    if index == 2 {
        link(&v["icon"]["url"])?;
        plain(&v["icon"]["alt"])?;
    }
    if encode(v)?.len() > 16_384 {
        return Err(SIZE);
    }
    Ok(())
}
pub fn template(id: &str, kind: &str, name: &str, homepage: &str) -> Result<String, &'static str> {
    let tagline: String = format!("Reviewed operation coverage for {name}.")
        .chars()
        .take(140)
        .collect();
    let mut row = json!({
        "schemaVersion": V3, "extensionId": id, "tagline":tagline.trim_end_matches(space),
        "category": if kind=="mcp" { "specialized-tools" } else { "other" },
        "limitations":LIMITS, "summary":format!("Reviewed operation coverage for {name} through the native Guard contract."),
        "icon":{"url":"https://example.com/icon.svg","alt":format!("{name} icon")},
        "contributors":[], "originalContributions":[], "upstream":null
    });
    if public_https(homepage).is_ok() {
        row["documentationUrl"] = json!(homepage);
    }
    validate(&row, Some(id))?;
    encode(&row)
}
#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    #[test]
    fn inert_metadata_matches_python_bytes() {
        for (kind, id, name, home, expected) in [
            (
                "cli",
                "command.fixture-tool",
                "Fixture",
                "https://docs.example.test/tool",
                "1d45e34fc86273cf3a66262c28f76b1c5439d4016885cfa12d30005f9ac35eaf",
            ),
            (
                "mcp",
                "mcp.fixture-tool",
                "Fixture Café",
                "https://docs.example.test/tool",
                "ee79d1afdaa0c62fe185fc6cc833184b3c7c5406835b95b55c5b6cd51cb53827",
            ),
            (
                "cli",
                "command.fixture-tool",
                "Fixture",
                "",
                "373755c292245f0bf7456b4d4a78f813dfe4ca9db4875c0099ac99fbfbd8a4e6",
            ),
            (
                "cli",
                "command.fixture-tool",
                "Fixture",
                "http://docs.example.test/tool",
                "373755c292245f0bf7456b4d4a78f813dfe4ca9db4875c0099ac99fbfbd8a4e6",
            ),
        ] {
            let answer = template(id, kind, name, home).unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(answer.as_bytes())), expected);
            let value = serde_json::from_str(&answer).unwrap();
            assert_eq!(validate(&value, Some("fixture.other")), Err(ID));
        }
    }
    #[test]
    fn wire_distinguishes_metadata_rejection_from_bad_requests() {
        let schema = json!({"schema": REQUEST, "operation": "schema", "version": "unused"});
        let response = evaluate(&serde_json::to_vec(&schema).unwrap()).unwrap();
        assert_eq!(
            response,
            json!({"error": {
                "code": "listing_schema",
                "message": "Listing uses an unsupported metadata schema version."
            }})
        );
        let v1 = json!({"schema":REQUEST,"operation":"validate","value":{"schemaVersion":V1}});
        let response = evaluate(&serde_json::to_vec(&v1).unwrap()).unwrap();
        assert_eq!(
            response["error"]["message"],
            "Listing does not match the bounded publisher metadata contract."
        );
        assert_eq!(
            evaluate(br#"{"schema":"unrelated"}"#),
            Err("listing_request")
        );
        assert_eq!(
            evaluate(&vec![b' '; MAX_WIRE_BYTES + 1]),
            Err("listing_request_limit")
        );
    }
    #[test]
    fn utf16_escapes_and_schema_shapes() {
        assert_eq!(
            encode(&json!({"z":"🦀\u{007f}","a":0})).unwrap(),
            "{\n  \"a\": 0,\n  \"z\": \"\\ud83e\\udd80\\u007f\"\n}\n"
        );
        for version in [V1, V2, V3] {
            assert_eq!(
                listing_schema(version).unwrap()["properties"]["schemaVersion"]["const"],
                version
            );
        }
    }
}

pub fn category(id: &str) -> &'static str {
    if matches!(
        id,
        "command.container-runtime"
            | "command.data-protection"
            | "command.encoded-execution"
            | "command.filesystem"
            | "command.git"
            | "command.guard-self-protection"
            | "command.kubernetes-secrets"
            | "command.shell-mutations"
            | "command.system"
            | "command.windows"
    ) {
        return "core-safety";
    }
    if matches!(
        id,
        "command.api-gateway"
            | "command.cdn"
            | "command.infrastructure-as-code"
            | "command.kubernetes-operations"
            | "command.load-balancer"
    ) || ["command.cloud.", "command.dns."]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    {
        return "cloud-infrastructure";
    }
    if ["command.backup.", "command.database.", "command.storage."]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    {
        return "data-resilience";
    }
    if id == "command.github"
        || ["command.cicd.", "command.platform.", "command.remote."]
            .iter()
            .any(|prefix| id.starts_with(prefix))
    {
        return "delivery-remote";
    }
    if matches!(
        id,
        "command.email" | "command.feature-flags" | "command.monitoring" | "command.payment"
    ) || ["command.messaging.", "command.search."]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    {
        return "managed-services";
    }
    if ["command.package."]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    {
        return "package-supply-chain";
    }
    if matches!(id, "command.skill-sunset" | "command.tui-runner")
        || ["command.mcp-", "mcp."]
            .iter()
            .any(|prefix| id.starts_with(prefix))
    {
        return "specialized-tools";
    }
    "other"
}

#[test]
fn category_matches_existing_offline_taxonomy() {
    assert_eq!(category("command.fixture-tool"), "other");
    assert_eq!(category("mcp.fixture"), "specialized-tools");
    assert_eq!(category("command.tui-runner"), "specialized-tools");
    assert_eq!(category("command.cloud.fixture"), "cloud-infrastructure");
}

#[test]
fn diagnostics_keep_the_same_first_failure_layer() {
    let mut value: Value =
        serde_json::from_str(&template("command.fixture-tool", "cli", "Fixture", "").unwrap())
            .unwrap();
    value["documentationUrl"] = json!("not a URI");
    assert_eq!(validate(&value, Some("wrong")), Err(SCHEMA));
    value["documentationUrl"] = json!("https://localhost/");
    assert_eq!(validate(&value, Some("wrong")), Err(ID));
    value["tagline"] = json!("Fixture coverage ");
    assert_eq!(validate(&value, None), Err(TEXT));
    value["tagline"] = json!("Fixture coverage");
    assert_eq!(validate(&value, None), Err(URL));
}
