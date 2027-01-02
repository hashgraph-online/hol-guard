//! Offline manifest and marketplace verification from bounded local observations.
//! Path containment and untrusted labels stay with the scanner. No package,
//! command, network endpoint or asset body is opened here.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const FEATURE: &str = "native-scanner-static-verification-v1";
pub(crate) const CHUNK_FEATURE: &str = "native-scanner-static-verification-chunks-v1";
pub(crate) const COMMAND: &str = "scanner-static-verification";
const SCHEMA: &str = "guard.scanner-static-verification.v1";
const INVALID: &str = "invalid scanner static verification request";
const MAX_ROWS: usize = 4096;
const MAX_WIRE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Manifest {
    Missing {},
    Invalid {},
    Shape {},
    Object {
        required: [bool; 3],
        interface: Interface,
    },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Interface {
    Absent {},
    Shape {},
    Object {
        required: [bool; 4],
        capabilities: bool,
        assets_complete: bool,
    },
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Marketplace {
    Missing {},
    Invalid {},
    Shape {},
    Object {
        legacy: bool,
        name: bool,
        plugins: Vec<Plugin>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Plugin {
    NotObject {},
    Object {
        discovery: Option<Discovery>,
        policy: Option<Policy>,
        category: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Discovery {
    MissingLegacySource,
    MissingSource,
    UnsafeSource,
    MissingPath,
    NotDotRelative,
    EscapesRoot,
}

impl Discovery {
    fn issue(&self, legacy: bool) -> Option<&'static str> {
        match (self, legacy) {
            (Self::MissingLegacySource, true) => Some("missing source"),
            (Self::MissingSource, false) => Some("missing \"source.source\""),
            (Self::UnsafeSource, false) => Some("\"source.source\" is unsafe"),
            (Self::MissingPath, false) => Some("missing \"source.path\""),
            (Self::NotDotRelative, false) => Some("\"source.path\" must start with \"./\""),
            (Self::EscapesRoot, false) => Some("\"source.path\" escapes the repository root"),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    installation: bool,
    authentication: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    manifest: Option<Manifest>,
    marketplace: Marketplace,
    #[serde(default)]
    marketplace_offset: usize,
}

#[derive(Serialize)]
struct Case {
    component: &'static str,
    name: &'static str,
    passed: bool,
    message: String,
    classification: &'static str,
}

fn case(
    component: &'static str,
    name: &'static str,
    passed: bool,
    message: impl Into<String>,
    classification: &'static str,
) -> Case {
    Case {
        component,
        name,
        passed,
        message: message.into(),
        classification,
    }
}

fn fields(missing: &[bool], names: &[&str]) -> Vec<String> {
    missing
        .iter()
        .zip(names)
        .filter(|(present, _)| !**present)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

fn manifest_cases(manifest: Manifest) -> Vec<Case> {
    let c = |name, passed, message, classification| {
        case("manifest", name, passed, message, classification)
    };
    let (required, interface) = match manifest {
        Manifest::Missing {} => {
            return vec![c(
                "plugin.json exists",
                false,
                ".codex-plugin/plugin.json is missing",
                "missing-manifest",
            )]
        }
        Manifest::Invalid {} => {
            return vec![c(
                "plugin.json parses",
                false,
                "Invalid .codex-plugin/plugin.json",
                "invalid-json",
            )]
        }
        Manifest::Shape {} => {
            return vec![c(
                "plugin.json shape",
                false,
                ".codex-plugin/plugin.json must be an object",
                "schema",
            )]
        }
        Manifest::Object {
            required,
            interface,
        } => (required, interface),
    };
    let mut rows = vec![c(
        "plugin.json parses",
        true,
        ".codex-plugin/plugin.json is valid JSON",
        "pass",
    )];
    let missing = fields(&required, &["name", "version", "description"]);
    let passed = missing.is_empty();
    rows.push(case(
        "manifest",
        "required fields",
        passed,
        if passed {
            "All required manifest fields are present".to_owned()
        } else {
            format!("Missing required manifest fields: {}", missing.join(", "))
        },
        if passed { "pass" } else { "schema" },
    ));
    let (required, capabilities, assets_complete) = match interface {
        Interface::Absent {} => {
            rows.push(c(
                "interface metadata",
                true,
                "interface metadata not declared",
                "optional",
            ));
            return rows;
        }
        Interface::Shape {} => {
            rows.push(c(
                "interface metadata",
                false,
                "interface must be an object",
                "schema",
            ));
            return rows;
        }
        Interface::Object {
            required,
            capabilities,
            assets_complete,
        } => (required, capabilities, assets_complete),
    };
    let missing = fields(
        &required,
        &[
            "displayName",
            "shortDescription",
            "developerName",
            "category",
        ],
    );
    let passed = missing.is_empty();
    rows.push(case(
        "manifest",
        "interface metadata",
        passed,
        if passed {
            "interface metadata is publishable".to_owned()
        } else {
            format!("Missing interface fields: {}", missing.join(", "))
        },
        if passed { "pass" } else { "schema" },
    ));
    rows.push(c(
        "capability enumeration",
        capabilities,
        if capabilities {
            "Capabilities are declared for discovery"
        } else {
            "interface.capabilities must be a non-empty string array"
        },
        if capabilities { "pass" } else { "schema" },
    ));
    rows.push(c(
        "interface assets",
        assets_complete,
        if assets_complete {
            "Declared interface assets resolve inside the plugin"
        } else {
            "Missing or unsafe interface assets: {assets}"
        },
        if assets_complete {
            "pass"
        } else {
            "asset-missing"
        },
    ));
    rows
}

fn marketplace_cases(marketplace: Marketplace, offset: usize) -> Result<Vec<Case>, &'static str> {
    let c = |name, passed, message, classification| {
        case("marketplace", name, passed, message, classification)
    };
    let (legacy, name, plugins) = match marketplace {
        Marketplace::Missing {} => {
            return Ok(vec![c(
                "marketplace optional",
                true,
                "No marketplace manifest present",
                "optional",
            )])
        }
        Marketplace::Invalid {} => {
            return Ok(vec![c(
                "marketplace manifest parses",
                false,
                "Invalid marketplace manifest",
                "invalid-json",
            )])
        }
        Marketplace::Shape {} => {
            return Ok(vec![c(
                "marketplace manifest shape",
                false,
                "Marketplace manifest must be a JSON object",
                "schema",
            )])
        }
        Marketplace::Object {
            legacy,
            name,
            plugins,
        } => (legacy, name, plugins),
    };
    if plugins.len() > MAX_ROWS || offset.checked_add(plugins.len()).is_none() {
        return Err(INVALID);
    }
    let pass = if legacy { "compatibility" } else { "pass" };
    let mut rows = vec![c(
        "marketplace manifest parses",
        true,
        if legacy {
            "{marketplace} is valid JSON (legacy compatibility mode)"
        } else {
            "{marketplace} is valid JSON"
        },
        pass,
    )];
    rows.push(c(
        "marketplace name",
        name,
        if name {
            "Marketplace name is declared"
        } else {
            "{marketplace} must declare a string \"name\""
        },
        if name { pass } else { "schema" },
    ));
    if plugins.is_empty() {
        rows.push(c(
            "plugins listed",
            false,
            "plugins array missing/empty",
            "schema",
        ));
        return Ok(rows);
    }
    rows.push(c("plugins listed", true, "plugins found", "pass"));
    let mut discovery_issues = Vec::new();
    let mut policy_issues = Vec::new();
    for (local_index, plugin) in plugins.into_iter().enumerate() {
        let index = offset + local_index;
        let (discovery, policy, category) = match plugin {
            Plugin::NotObject {} => {
                discovery_issues.push(format!("plugin[{index}] must be an object"));
                continue;
            }
            Plugin::Object {
                discovery,
                policy,
                category,
            } => (discovery, policy, category),
        };
        if let Some(issue) = discovery {
            discovery_issues.push(format!(
                "plugin[{index}] {}",
                issue.issue(legacy).ok_or(INVALID)?
            ));
        }
        let Some(policy) = policy else {
            policy_issues.push(format!("plugin[{index}] missing policy object"));
            continue;
        };
        if !policy.installation {
            policy_issues.push(format!("plugin[{index}] missing policy.installation"));
        }
        if !policy.authentication {
            policy_issues.push(format!("plugin[{index}] missing policy.authentication"));
        }
        if !category {
            policy_issues.push(format!("plugin[{index}] missing category"));
        }
    }
    for (name, success, issues) in [
        (
            "discovery simulation",
            "Marketplace entries are discoverable",
            discovery_issues,
        ),
        (
            "policy metadata",
            "Marketplace policy metadata is complete",
            policy_issues,
        ),
    ] {
        let passed = issues.is_empty();
        rows.push(case(
            "marketplace",
            name,
            passed,
            if passed {
                success.to_owned()
            } else {
                issues.join("; ")
            },
            if passed { pass } else { "schema" },
        ));
    }
    Ok(rows)
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA {
        return Err(INVALID.into());
    }
    let mut rows = request.manifest.map(manifest_cases).unwrap_or_default();
    rows.extend(marketplace_cases(
        request.marketplace,
        request.marketplace_offset,
    )?);
    Ok(
        json!({"schema": SCHEMA, "request_sha256": hex::encode(Sha256::digest(bytes)), "cases": rows}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_historical_static_verification_cases_and_bound_input() {
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../testdata/static_verification/vectors.json"))
                .unwrap();
        assert_eq!(vectors.len(), 9);
        for vector in vectors {
            let wire = serde_json::to_vec(&vector["request"]).unwrap();
            let answer = project(&wire).unwrap();
            assert_eq!(answer["schema"], SCHEMA);
            assert_eq!(answer["request_sha256"], hex::encode(Sha256::digest(&wire)));
            assert_eq!(answer["cases"], vector["cases"]);
        }
    }

    #[test]
    fn refuses_unsupported_source_issue_and_private_fields() {
        for value in [
            json!({"schema":SCHEMA,"manifest":null,"marketplace":{"state":"missing","path":"example"}}),
            json!({"schema":SCHEMA,"manifest":null,"marketplace":{"state":"object","legacy":true,"name":true,"plugins":[{"kind":"object","discovery":"unsafe_source","policy":null,"category":false}]}}),
        ] {
            assert!(project(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }
}
