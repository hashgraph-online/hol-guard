//! Render a reviewed CLI contribution's complete source and portable cases.
//! This is a pure projection: it neither installs nor executes the extension.
use crate::extension_discovery::{canonical_json, replay};
use crate::reviewed_invocation_bindings::{
    validate_reviewed_invocations, ReviewedInvocation, ReviewedOperation,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const REQUEST: &str = "guard.extension-command-kit-request.v1";
const ANSWER: &str = "guard.extension-command-kit-answer.v1";
const INVALID: &str = "command_kit_projection_invalid";
const GUIDANCE: &str =
    "Inspect the exact target and required permissions before running this operation.";
const DESCRIPTION: &str =
    "Reviews inventoried operations; unknown invocations also require review.";
const EXTENSION_DESCRIPTION: &str =
    "Conservative operation knowledge compiled from a contributor inventory.";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    schema_version: String,
    discovery: Value,
    review: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Review {
    schema_version: String,
    discovery_digest: String,
    entries: BTreeMap<String, Decision>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Decision {
    state: String,
    reviewed: bool,
    rationale: String,
    evidence_url: String,
    risk_classes: Vec<String>,
    safer_alternative: String,
    safe_argv: Vec<Vec<String>>,
}

impl Default for Decision {
    fn default() -> Self {
        Self {
            state: "review".into(),
            reviewed: false,
            rationale: String::new(),
            evidence_url: String::new(),
            risk_classes: vec!["execution".into()],
            safer_alternative: GUIDANCE.into(),
            safe_argv: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Operation {
    id: String,
    path: Vec<String>,
    flags: Vec<String>,
    options_with_values: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Publisher {
    id: String,
    display_name: String,
}

#[derive(Deserialize)]
struct Metadata {
    slug: String,
    name: String,
    publisher: Publisher,
    homepage: String,
    executable: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    license: String,
}

fn digest(value: &Value) -> Result<String, &'static str> {
    Ok(format!("{:x}", Sha256::digest(canonical_json(value)?)))
}

fn joined(executable: &str, words: &[String]) -> String {
    std::iter::once(executable)
        .chain(words.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

fn validate(
    discovery: &Value,
    review: &Review,
    operations: &[Operation],
    executable: &str,
) -> Result<(), &'static str> {
    if review.schema_version != "guard.extension-review.v1"
        || discovery["digest"].as_str() != Some(review.discovery_digest.as_str())
        || review.entries.len() != operations.len()
    {
        return Err(INVALID);
    }
    let mut rows = Vec::new();
    let mut blocked = BTreeSet::new();
    let mut literal_set = BTreeSet::new();
    let mut grammar_operations = Vec::new();
    for op in operations {
        let decision = review.entries.get(&op.id).ok_or(INVALID)?;
        if !matches!(decision.state.as_str(), "review" | "block")
            || !decision.risk_classes.iter().any(|risk| risk == "execution")
            || decision.risk_classes.iter().any(|risk| {
                !matches!(
                    risk.as_str(),
                    "execution" | "destructive_shell" | "network_egress" | "local_secret_read"
                )
            })
            || !decision
                .risk_classes
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || decision.rationale.chars().count() > 512
            || decision.evidence_url.chars().count() > 512
            || decision.safer_alternative.is_empty()
            || decision.safer_alternative.chars().count() > 256
            || decision.safe_argv.len() > 16
            || !decision.safe_argv.windows(2).all(|pair| pair[0] < pair[1])
            || (decision.reviewed
                && (decision.rationale.is_empty() || decision.evidence_url.is_empty()))
            || (!decision.reviewed && decision != &Decision::default())
            || (decision.state == "block" && op.path.is_empty())
            || (!decision.safe_argv.is_empty()
                && (decision.state != "review" || !decision.reviewed))
        {
            return Err(INVALID);
        }
        if decision.state == "block" {
            blocked.insert(op.id.clone());
        }
        for argv in &decision.safe_argv {
            if argv.is_empty()
                || argv.len() > 16
                || argv
                    .iter()
                    .any(|word| word.is_empty() || word.chars().count() > 64)
                || !literal_set.insert(argv)
            {
                return Err(INVALID);
            }
            rows.push(ReviewedInvocation {
                operation_id: op.id.clone(),
                argv: argv.clone(),
            });
        }
        grammar_operations.push(ReviewedOperation {
            operation_id: op.id.clone(),
            path: op.path.clone(),
            flags: op.flags.iter().cloned().collect(),
            options_with_values: op.options_with_values.iter().cloned().collect(),
        });
    }
    if rows.len() > 64 {
        return Err("safe_variant_limit");
    }
    if operations.len() + 2 * rows.len() > 256 {
        return Err(INVALID);
    }
    if let Some(refusal) = validate_reviewed_invocations(
        executable,
        &grammar_operations,
        &rows,
        &blocked,
        Some(Instant::now() + Duration::from_secs(5)),
    )? {
        return Err(refusal.code);
    }
    Ok(())
}

fn executable_matcher(executable: &str, operation: Option<&Operation>) -> Value {
    let path = operation.map_or(&[][..], |op| op.path.as_slice());
    let flags = operation.map_or(&[][..], |op| op.flags.as_slice());
    let options = operation.map_or(&[][..], |op| op.options_with_values.as_slice());
    json!({
        "op":"executable.v1","config":{
            "executables":[executable],"subcommands":path,
            "allow_leading_options":!path.is_empty(),
            "leading_options_with_values":options,
            "interspersed_options_with_values":options,"interspersed_flags":flags,
            "options_with_values":[],"required_flags":[],
            "required_flags_in_all_arguments":false,"required_option_values":[],
            "forbidden_flags":[],"inverse_flag_pairs":[],
            "fail_secure_unknown_options":!path.is_empty()
        }
    })
}

fn safe_variants(executable: &str, decision: &Decision) -> Result<Vec<Value>, &'static str> {
    decision
        .safe_argv
        .iter()
        .map(|argv| {
            let identity = digest(&json!(argv))?;
            Ok(json!({
                "variant_id":format!("literal-{}", &identity[..16]),
                "title":"Explicitly reviewed literal invocation",
                "matcher":{"op":"reviewed-literal.v1","config":{
                    "executable":executable,"arguments":argv
                }}
            }))
        })
        .collect()
}

fn case(
    id: &str,
    command: &str,
    catalog: &str,
    rule: &str,
    action: &str,
    segments: &[u8],
) -> Value {
    json!({
        "id":id,"command":command,"enabled_extensions":[catalog],
        "disabled_permissions":[],"expected_action":action,
        "rule_id":rule,"expected_effective_segments":segments
    })
}

fn render(
    metadata: &Metadata,
    operations: &[Operation],
    review: &Review,
    revision_digest: &str,
) -> Result<Value, &'static str> {
    let revision_hex = revision_digest.get(..16).ok_or(INVALID)?;
    let revision_number = u64::from_str_radix(revision_hex, 16).map_err(|_| INVALID)?;
    let revision = format!("1.0.{revision_number}");
    let catalog = format!("command.{}", metadata.slug);
    let action_class = format!("{catalog} invocation");
    let unclassified = Decision {
        safe_argv: review
            .entries
            .values()
            .flat_map(|decision| decision.safe_argv.clone())
            .collect(),
        ..Decision::default()
    };
    let risks: BTreeSet<_> = review
        .entries
        .values()
        .flat_map(|d| d.risk_classes.iter())
        .collect();
    let mut permissions = Vec::with_capacity(operations.len() + 1);
    let mut rules = Vec::with_capacity(operations.len() + 1);
    let mut cases = Vec::new();
    for operation in std::iter::once(None).chain(operations.iter().map(Some)) {
        let suffix = operation.map_or("unclassified", |op| op.id.as_str());
        let decision = match operation {
            None => &unclassified,
            Some(op) => review.entries.get(&op.id).ok_or(INVALID)?,
        };
        let permission_id = format!("{catalog}.permission.{suffix}");
        let rule_id = format!("{catalog}.{suffix}");
        let title = match operation {
            None => "Unclassified invocation".into(),
            Some(op) if op.path.is_empty() => "Root invocation".into(),
            Some(op) => op.path.join(" ").chars().take(96).collect::<String>(),
        };
        let words = operation.map_or(&[][..], |op| op.path.as_slice());
        let example = joined(&metadata.executable, words)
            .chars()
            .take(120)
            .collect::<String>();
        let block = decision.state == "block";
        let tier = if block { "high" } else { "medium" };
        let floor = if block { "block" } else { "review" };
        permissions.push(json!({
            "permission_id":permission_id,"implementation_version":revision,
            "label":title,"description":DESCRIPTION,"risk_tier":tier,"baseline_floor":floor,
            "default_enabled":true,"configurable":operation.is_some(),
            "fixed_reason":operation.is_none().then_some("Unknown operations retain review."),
            "typed_capabilities":[],"action_classes":[action_class],"dependencies":[],
            "conflicts":[],"implied_permissions":[],"introduced_version":"1.0.0","deprecated":false,
            "safer_guidance":[decision.safer_alternative],"example_command":example
        }));
        rules.push(json!({
            "rule_id":rule_id,"rule_version":revision,"permission_id":permission_id,
            "title":title,"description":DESCRIPTION,"severity":tier,"risk_classes":decision.risk_classes,
            "action_classes":[action_class],"safer_alternatives":[decision.safer_alternative],
            "default_mode":if block {"enforce"} else {"review"},
            "matcher":executable_matcher(&metadata.executable,operation),
            "safe_variants":safe_variants(&metadata.executable,decision)?
        }));
        if let Some(op) = operation {
            cases.push(case(
                &op.id,
                &joined(&metadata.executable, &op.path),
                &catalog,
                &rule_id,
                &decision.state,
                &[0],
            ));
            for (index, argv) in decision.safe_argv.iter().enumerate() {
                let command = joined(&metadata.executable, argv);
                let id = format!("{}-safe-{index}", op.id);
                cases.push(case(&id, &command, &catalog, &rule_id, "review", &[]));
                cases.push(case(
                    &format!("{id}-unclassified"),
                    &command,
                    &catalog,
                    &format!("{catalog}.unclassified"),
                    "review",
                    &[],
                ));
            }
        }
    }
    let extension = json!({
        "extension_id":catalog,"version":"1.0.0","name":metadata.name,
        "description":if metadata.description.is_empty() {EXTENSION_DESCRIPTION} else {&metadata.description},
        "action_classes":[action_class],"risk_classes":risks,"safer_alternatives":[GUIDANCE],
        "reference_urls":[metadata.homepage],"required":false,"source":"built-in",
        "aliases":[],"dependencies":[],"conflicts":[],"ecosystem_ids":[],
        "executables":[metadata.executable],"project_markers":[],
        "publisher":{"id":metadata.publisher.id,"display_name":metadata.publisher.display_name,"url":metadata.homepage},
        "homepage":metadata.homepage,"icon":{"kind":"none"},
        "license":(!metadata.license.is_empty()).then_some(&metadata.license),
        "permissions":permissions,"rules":rules
    });
    Ok(json!({
        "schemaVersion":ANSWER,"revisionDigest":revision_digest,
        "source":{"schema":"guard.command-extension-source.v1","extension":extension},
        "cases":cases
    }))
}

pub(super) fn evaluate(bytes: &[u8]) -> Result<Value, &'static str> {
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema_version != REQUEST || request.discovery["metadata"]["kind"] != "cli" {
        return Err(INVALID);
    }
    let discovery = replay::replay_diagnostic(request.discovery.clone()).map_err(|_| INVALID)?;
    if discovery != request.discovery {
        return Err(INVALID);
    }
    let metadata: Metadata =
        serde_json::from_value(discovery["metadata"].clone()).map_err(|_| INVALID)?;
    let operations: Vec<Operation> =
        serde_json::from_value(discovery["operations"].clone()).map_err(|_| INVALID)?;
    let review: Review = serde_json::from_value(request.review.clone()).map_err(|_| INVALID)?;
    validate(&discovery, &review, &operations, &metadata.executable)?;
    let revision = digest(&json!({"discovery":discovery,"review":request.review}))?;
    render(&metadata, &operations, &review, &revision)
}

#[cfg(test)]
#[path = "authoring_kit_tests.rs"]
mod tests;
