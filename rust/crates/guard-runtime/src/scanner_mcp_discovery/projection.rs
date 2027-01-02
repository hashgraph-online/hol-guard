//! Passive final stdio discovery projection. Process launch and containment remain host-owned.
use super::{
    frames::valid_legacy,
    list_cache,
    pages::{list_result, modern_handshake, responses, tool_schema, MODERN},
    tool_inventory, trace_summary, DiscoveryPages, Value,
};
use serde_json::{json, Map};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const CAPS: [&str; 7] = [
    "tools",
    "resources",
    "prompts",
    "logging",
    "completions",
    "tasks",
    "extensions",
];
#[derive(Debug, Clone, Copy)]
pub enum Analyzer {
    Valid,
    Invalid,
    Unavailable,
}

fn case(name: &str, section: &str, passed: bool, message: &str, class: &str) -> Value {
    json!({"component":"mcp","name":format!("stdio {section}:{name}"),"passed":passed,"message":message,"classification":class})
}
fn py_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}
fn methods(fields: impl IntoIterator<Item = String>) -> String {
    fields
        .into_iter()
        .map(|f| format!("{f}/list"))
        .collect::<Vec<_>>()
        .join(", ")
}
/// Capture sizes and digest are host I/O facts, not analyzer decisions.
pub(super) struct CaptureFacts<'a> {
    pub(super) attempted_modern: bool,
    pub(super) name: &'a str,
    pub(super) returncode: i32,
    pub(super) timed_out: bool,
    pub(super) stdout_size: usize,
    pub(super) stderr_size: usize,
    pub(super) stderr_digest: &'a str,
    pub(super) skill_uri: Option<&'a str>,
    pub(super) origin: Option<&'a str>,
}

pub(super) fn project_from_capture(
    pages: &mut DiscoveryPages,
    messages: &[Value],
    facts: CaptureFacts<'_>,
    analyze: impl Fn(&[Value]) -> Analyzer,
    parse_primary: impl Fn(&[u8]) -> Option<Value>,
) -> Option<Value> {
    let CaptureFacts {
        attempted_modern,
        name,
        returncode,
        timed_out,
        stdout_size,
        stderr_size,
        stderr_digest,
        skill_uri,
        origin,
    } = facts;
    if stdout_size > 256 * 1024
        || stderr_size > 8 * 1024 * 1024
        || stderr_digest.len() != 64
        || !stderr_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let replies = responses(messages);
    let init = replies
        .get(&1)
        .filter(|r| r.get("error").is_none())
        .and_then(|r| r.get("result"))
        .filter(|v| v.is_object());
    let protocol = if attempted_modern {
        init.filter(|v| modern_handshake(v))
            .map(|_| MODERN.to_owned())
    } else {
        init.filter(|v| valid_legacy(v))
            .and_then(|v| v["protocolVersion"].as_str())
            .map(str::to_owned)
    };
    let requests = pages.request_ids();
    let capabilities = init
        .and_then(|v| v.get("capabilities"))
        .and_then(Value::as_object);
    let mut required: BTreeSet<String> = ["tools", "resources", "prompts"]
        .into_iter()
        .filter(|k| capabilities.is_some_and(|m| m.contains_key(*k)))
        .map(str::to_owned)
        .collect();
    if requests.contains_key("tasks") {
        required.insert("tasks".into());
    }
    if required.is_empty() {
        required.insert("tools".into());
    }
    if requests.contains_key("skills") {
        required.insert("skills".into());
    }
    let mut successful = if protocol.is_some() {
        pages.completed_fields(messages)
    } else {
        BTreeSet::new()
    };
    let mut invalid_tools = false;
    let mut unavailable = false;
    let tools: Vec<Value> = requests["tools"]
        .iter()
        .filter_map(|id| replies.get(id))
        .filter_map(|r| r["result"]["tools"].as_array())
        .flatten()
        .cloned()
        .collect();
    if protocol.is_some() && (required.contains("tools") || successful.contains("tools")) {
        invalid_tools = tools
            .iter()
            .any(|t| !tool_schema(t, protocol.as_deref() == Some(MODERN)));
        if successful.contains("tools") {
            if !invalid_tools {
                match analyze(&tools) {
                    Analyzer::Valid => {}
                    Analyzer::Invalid => invalid_tools = true,
                    Analyzer::Unavailable => unavailable = true,
                }
            }
            if invalid_tools || unavailable {
                successful.remove("tools");
            }
        }
    }
    let clean = returncode == 0 && !timed_out;
    let complete = clean && !unavailable && required.is_subset(&successful);
    let missing: Vec<String> = required.difference(&successful).cloned().collect();
    let incomplete = missing.iter().any(|f| {
        requests.get(f).is_some_and(|ids| {
            ids.iter()
                .filter_map(|i| replies.get(i))
                .filter_map(|r| list_result(r, f, pages.protocol()))
                .any(|r| !r["nextCursor"].is_null())
        })
    });
    let invalid_cache: Vec<String> = missing
        .iter()
        .filter(|f| {
            protocol.as_deref() == Some(MODERN)
                && requests.get(*f).is_some_and(|ids| {
                    ids.iter().filter_map(|i| replies.get(i)).any(|r| {
                        r["result"].is_object()
                            && r["result"]["resultType"] == "complete"
                            && !list_cache(&r["result"])
                    })
                })
        })
        .cloned()
        .collect();
    let invalid_lists: Vec<String> = missing
        .iter()
        .filter(|f| {
            matches!(f.as_str(), "resources" | "prompts")
                && requests.get(*f).is_some_and(|ids| {
                    ids.iter()
                        .any(|i| replies.get(i).is_some_and(|r| r["result"].is_object()))
                })
        })
        .cloned()
        .collect();
    let unstable: Vec<String> = pages.unstable.intersection(&required).cloned().collect();
    let (classification, message) = if complete {
        (
            "read-only-probe",
            format!(
                "MCP discovery responses were observed for {}{}",
                successful.iter().cloned().collect::<Vec<_>>().join(", "),
                if successful.contains("skills") && skill_uri.is_none() {
                    ". Skill discovery inspected metadata only"
                } else {
                    ""
                }
            ),
        )
    } else if !clean {
        (
            "runtime",
            if timed_out {
                "MCP discovery timed out"
            } else {
                "MCP discovery process failed"
            }
            .into(),
        )
    } else if unavailable {
        ("unavailable","Tool schema analyzer unavailable. Reinstall the scanner with its dependencies and retry.".into())
    } else if invalid_tools {
        ("protocol","Check tools/list tool schemas, descriptions and boolean hints for invalid fields or excessive complexity".into())
    } else if !invalid_cache.is_empty() {
        ("protocol",format!("Check {} on every page. Set ttlMs to a nonnegative duration and cacheScope to public or private.",methods(invalid_cache)))
    } else if !unstable.is_empty() {
        ("protocol",format!("Check {} for repeated identifiers, changed cache scope or a list change during discovery. Retry with a stable inventory.",methods(unstable)))
    } else if missing.iter().any(|s| s == "tasks") {
        (
            "protocol",
            "Check tasks/list metadata, unique task identifiers and pagination on every page"
                .into(),
        )
    } else if incomplete {
        (
            "protocol",
            "MCP discovery reported additional pages without a complete result".into(),
        )
    } else if !invalid_lists.is_empty() {
        ("protocol",format!("Check {} on every page. Each entry needs a name. Check resource URIs and sizes, prompt arguments and boolean required flags.",methods(invalid_lists)))
    } else {
        (
            "protocol",
            "MCP discovery did not return successful responses for the advertised surfaces".into(),
        )
    };
    let skill_requests = if successful.contains("skills") {
        requests["skills"].iter().copied().collect()
    } else {
        BTreeSet::new()
    };
    let inventory = if complete && successful.contains("tools") {
        Some(tool_inventory(&tools)?)
    } else {
        None
    };
    let inventory_counts: Option<Map<String, Value>> = inventory
        .as_ref()
        .map(|(_, counts)| counts.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
    let summary = trace_summary(
        messages,
        &skill_requests,
        protocol.as_deref(),
        requests["tools"][0],
        inventory
            .as_ref()
            .zip(inventory_counts.as_ref())
            .map(|((h, _), c)| (h.as_str(), c)),
    );
    let mut side = if skill_uri.is_some() {
        "Probe requested read-only discovery and verification of the selected skill"
    } else {
        "Probe used initialization and read-only discovery methods only"
    }
    .to_owned();
    if let Some((_, counts)) = &inventory {
        if !counts.is_empty() {
            side.push_str(&format!(
                ". Server hints ({}). No tools were called.",
                counts
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let mut digest = Sha256::new();
    digest.update(format!("{summary}\n{stderr_digest}\n{}", py_bool(complete)).as_bytes());
    digest.update(format!("\nstdio-capture.v1:{stdout_size}:{}", stderr_size).as_bytes());
    digest.update(format!("\nstdio-exit.v1:{returncode}:{}", py_bool(timed_out)).as_bytes());
    let inventory_hash = inventory.as_ref().map(|(hash, _)| {
        let binding = format!(
            "[\"mcp-server-tools.v1\",{},\"{hash}\"]",
            super::pages::ascii_string(name)
        );
        let hash = format!("{:x}", Sha256::digest(binding.as_bytes()));
        digest.update(hash.as_bytes());
        hash
    });
    let mut skill_status = None;
    let mut manifest_hash = None;
    let mut snapshot = None;
    if let Some(uri) = skill_uri {
        let mut status = if clean {
            pages.skill_integrity(messages, parse_primary)
        } else {
            "unavailable"
        };
        if status == "primary-unverified" {
            return None;
        } // Do not claim missing metadata proof.
        if status == "verified" {
            if !successful.contains("skills") {
                status = "unavailable";
            } else if !pages.skill_agrees_catalog(messages) {
                status = "mismatch";
            }
        }
        let files = if status == "verified" {
            pages.skill_files()
        } else {
            vec![]
        };
        let encode_files = |space: &str| {
            format!(
                "[{}]",
                files
                    .iter()
                    .map(|(uri, digest, size)| format!(
                        "[{}{space}{}{space}{size}]",
                        super::pages::ascii_string(uri),
                        super::pages::ascii_string(digest)
                    ))
                    .collect::<Vec<_>>()
                    .join(space)
            )
        };
        digest.update(
            format!(
                "[{}, {}, {}, {}]",
                super::pages::ascii_string(name),
                super::pages::ascii_string(uri),
                super::pages::ascii_string(status),
                encode_files(", ")
            )
            .as_bytes(),
        );
        if !files.is_empty() && complete {
            if let Some(origin) = origin {
                let manifest = format!(
                    r#"["mcp-skill-v1",{},{},{}]"#,
                    super::pages::ascii_string(name),
                    super::pages::ascii_string(uri),
                    encode_files(",")
                );
                let hash = format!("{:x}", Sha256::digest(manifest.as_bytes()));
                if let Some((ttl, scope)) = pages.skill_cache(messages) {
                    let payload = format!(
                        r#"{{"cacheScope": {}, "fileCount": {}, "manifestSha256": {}, "originSha256": {}, "ttlMs": {ttl}}}"#,
                        super::pages::ascii_string(&scope),
                        files.len(),
                        super::pages::ascii_string(&hash),
                        super::pages::ascii_string(origin)
                    );
                    digest.update(payload.as_bytes());
                    snapshot = Some(
                        json!({"origin_sha256":origin,"manifest_sha256":hash,"file_count":files.len(),"ttl_ms":ttl,"cache_scope":scope}),
                    );
                } else {
                    digest.update(b"skill-cache-invalid");
                }
                manifest_hash = Some(hash);
            }
        }
        skill_status = Some(status);
    }
    let caps = if complete {
        successful
            .iter()
            .filter(|f| CAPS.contains(&f.as_str()))
            .cloned()
            .collect::<Vec<_>>()
    } else {
        vec![]
    };
    let trace = json!({"component":"mcp","name":"stdio","command":[],"returncode":returncode,"stdout":summary,"stderr":format!("[stderr redacted; {} bytes; sha256={stderr_digest}]",stderr_size),
       "timed_out":timed_out,"protocol_version":protocol,"transport":"stdio","capabilities":caps,"evidence_hash":format!("{:x}",digest.finalize()),"redacted":true,"evidence_type":"behavior",
       "remote_rate_limit":null,"discovery_complete":complete,"skill_manifest_sha256":manifest_hash,"tool_inventory_sha256":inventory_hash,"captured_stdout_bytes":stdout_size,"captured_stderr_bytes":stderr_size,"skill_snapshot":snapshot,"authorization_metadata":null});
    let mut cases = vec![
        case(
            name,
            "launch",
            clean,
            if clean {
                "Bounded stdio process exited cleanly"
            } else {
                "Bounded stdio process did not exit cleanly"
            },
            if clean { "pass" } else { "runtime" },
        ),
        case(
            name,
            "initialize",
            init.is_some(),
            if init.is_none() {
                "MCP lifecycle request did not return a valid result"
            } else if protocol.as_deref() == Some(MODERN) {
                "MCP discovery returned a result"
            } else {
                "MCP initialize returned a result"
            },
            if init.is_some() { "pass" } else { "protocol" },
        ),
        case(
            name,
            "protocol",
            protocol.is_some(),
            &protocol.as_ref().map_or(
                "MCP server did not negotiate a supported protocol version".to_owned(),
                |p| format!("MCP protocol {p} is supported"),
            ),
            if protocol.as_deref() == Some(MODERN) {
                "modern-protocol"
            } else if protocol.is_some() {
                "legacy-protocol"
            } else {
                "protocol"
            },
        ),
        case(name, "discovery", complete, &message, classification),
        case(name, "side effects", true, &side, "read-only-probe"),
    ];
    if let Some(status) = skill_status {
        let message = match status {
            "verified" => "Skill files matched the declared manifest and frontmatter",
            "mismatch" => {
                "Compare the skill listing, requested manifest and file contents for changes"
            }
            "dynamic" => "Dynamic skill content has no immutable manifest to verify",
            "over-budget" => "Declared skill files exceed the bounded verification budget",
            "unavailable" => {
                "The requested skill did not return a usable manifest within the probe limits"
            }
            _ => return None,
        };
        cases.push(case(
            name,
            "skill integrity",
            status == "verified",
            message,
            &format!("skill-{status}"),
        ));
        if manifest_hash.is_some() && snapshot.is_none() {
            cases.push(case(name,"skill cache",false,"Return valid ttlMs and cacheScope on every resources/read response. Refetch before use.","skill-cache-invalid"));
        }
    }
    Some(json!({"cases":cases,"trace":trace}))
}

#[cfg(test)]
#[path = "projection_tests.rs"]
mod historical_tests;
