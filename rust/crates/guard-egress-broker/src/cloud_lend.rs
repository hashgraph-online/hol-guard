//! The cloud CLI rule (GSB-T220).
//!
//! The box's cloud CLI holds a placeholder key pair and signs with it. The
//! broker reads the whole request, decides it by the action it names, and
//! signs a read again with the person's key. Everything else is a held
//! effect: a create, update, delete or run never leaves with the person's
//! key, and neither does a read that returns or mints a secret.
//!
//! Only services that name their action in the request are lent to: an
//! `X-Amz-Target` header on a `POST` (JSON services), or an `Action`
//! parameter in the query or a form body (query services). The service is
//! the one the box's own signature names, and it must be the host's first
//! label, or the provider would refuse the signature. A REST service, where
//! the path is the operation, is never lent to, and neither is object
//! storage: a bucket name is the box's choice, so a bucket host could be
//! anyone's. A request that names no action, or two different ones, is
//! held.

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::cloud_sign::{self, Key, Signed};
use crate::credential::{Lent, Use};
use crate::host::Host;
use crate::request::Head;

/// The provider's API domain. Only its own regional and global endpoints
/// are lent to; a customer's endpoint under it (a bucket, a load balancer,
/// an API gateway, a search domain) has more labels and is not.
const DOMAIN: &str = ".amazonaws.com";
/// Action name prefixes that read.
const READS: &[&str] = &[
    "Describe", "List", "Get", "Head", "Lookup", "Search", "BatchGet", "Query", "Scan",
];
/// Services that name every action in the request.
const ACTION_SERVICES: &[&str] = &[
    "autoscaling",
    "cloudformation",
    "cloudtrail",
    "dynamodb",
    "ec2",
    "ecs",
    "elasticache",
    "elasticloadbalancing",
    "events",
    "iam",
    "kinesis",
    "kms",
    "logs",
    "monitoring",
    "rds",
    "secretsmanager",
    "sns",
    "sqs",
    "ssm",
    "states",
    "sts",
];
/// Reads whose answer is a body a person often keeps a secret in, or a token
/// that acts for a workflow, though no word in the name says so: a run
/// document's content, a command's output, a workflow definition or an
/// execution's input and output, an activity's task token, a rule's target
/// input, a task's override environment, a stack's outputs and a connection's
/// authorization settings.
const HELD_READS: &[&str] = &[
    "GetDocument",
    "ListTargetsByRule",
    "DescribeTasks",
    "DescribeStacks",
    "DescribeConnection",
    "DescribeStateMachine",
    "DescribeStateMachineForExecution",
    "DescribeExecution",
    "GetExecutionHistory",
    "GetActivityTask",
];
/// Words that mark a read as one that returns or mints a secret, or
/// returns text a person often keeps one in: start-up scripts and launch
/// settings, console output, task and template definitions, environment
/// settings, run commands, automations, associations and maintenance tasks
/// with their parameters and output, tunnel keys, spot launch settings, and
/// stack set and change set templates.
const SECRET_WORDS: &[&str] = &[
    "Secret",
    "Credential",
    "Token",
    "Password",
    "Decrypt",
    "DataKey",
    "Parameter",
    "AccessKey",
    "PrivateKey",
    "Login",
    "Session",
    "Export",
    "Attribute",
    "UserData",
    "ConsoleOutput",
    "ConsoleScreenshot",
    "TaskDefinition",
    "Environment",
    "Template",
    "LaunchConfiguration",
    "Command",
    "Automation",
    "MaintenanceWindow",
    "Association",
    "Vpn",
    "Spot",
    "StackSet",
    "ChangeSet",
];
/// Signing headers the box sent, replaced by the broker's own.
const SIGNING_HEADERS: &[&str] = &["x-amz-date", "x-amz-security-token", "x-amz-content-sha256"];
const MAX_NAME: usize = 64;

/// Whether `host` is one of the provider's own API endpoints for a service
/// that names its actions: `service` or `service.region` below the API
/// domain.
pub(crate) fn api_host(host: &Host) -> bool {
    let Host::Name(name) = host else {
        return false;
    };
    let Some(labels) = name.strip_suffix(DOMAIN) else {
        return false;
    };
    let labels: Vec<&str> = labels.split('.').collect();
    if !labels.iter().all(|label| dns_label(label)) {
        return false;
    }
    match labels.as_slice() {
        [service] => ACTION_SERVICES.contains(service),
        [service, second] => ACTION_SERVICES.contains(service) && region(second),
        _ => false,
    }
}

/// Whether a request header is one the broker removes before it signs.
pub(crate) fn drops_header(lower: &str) -> bool {
    SIGNING_HEADERS.contains(&lower)
}

/// The rule on the whole request.
pub(crate) fn verdict(head: &Head, host: &Host, body: &[u8]) -> Use {
    // The service the box signs for must be the host's own; an unsigned
    // request names none and is held.
    let service = box_scope(head).map(|(_, service)| service);
    let own = match (host, &service) {
        (Host::Name(name), Some(service)) => {
            name.split('.').next() == Some(service.as_str()) && api_host(host)
        }
        _ => false,
    };
    if !own {
        return Use::Held;
    }
    let (_, query) = head
        .target
        .split_once('?')
        .unwrap_or((head.target.as_str(), ""));
    let post = head.method == "POST";
    // The headers the rule reads must reach the provider as read: one the
    // `Connection` header names is dropped on the way.
    if head.values("connection").any(|value| {
        value
            .split(',')
            .any(|name| RULE_HEADERS.contains(&name.trim().to_ascii_lowercase().as_str()))
    }) {
        return Use::Held;
    }
    let mut actions: Vec<String> = Vec::new();
    let targeted = head.values("x-amz-target").next().is_some();
    // A target names the action only for a JSON body; on any other body the
    // provider may take the action from the body instead.
    if targeted && !json(head) {
        return Use::Held;
    }
    for target in head.values("x-amz-target") {
        if !post {
            return Use::Held;
        }
        actions.push(target.rsplit('.').next().unwrap_or_default().to_owned());
    }
    actions.extend(parameters(query, "Action"));
    if form(head) {
        if !post {
            return Use::Held;
        }
        match std::str::from_utf8(body) {
            Ok(text) => actions.extend(parameters(text, "Action")),
            Err(_) => return Use::Held,
        }
    } else if !body.is_empty() && !targeted {
        // A body that is neither a form nor named by a target header has no
        // action the rule can read, yet it is signed and sent: a provider
        // that reads it anyway could act on it. It is held.
        return Use::Held;
    }
    actions.sort();
    actions.dedup();
    match actions.as_slice() {
        [action] if (post || head.method == "GET") && read_action(action) => Use::Lend,
        _ => Use::Held,
    }
}

/// The headers to add and the `Authorization` to send for a request the
/// rule lends to, or `None` when the box did not sign it: an unsigned
/// request goes on unsigned, with no credential.
pub(crate) struct Applied {
    pub authorization: Zeroizing<String>,
    pub headers: Vec<(&'static str, String)>,
}

pub(crate) fn sign(lent: &Lent, head: &Head, host: &str, body: &[u8]) -> Option<Applied> {
    let (region, service) = box_scope(head)?;
    let now = OffsetDateTime::now_utc();
    let time = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let payload_hash = hex::encode(Sha256::digest(body));
    let (path, query) = head
        .target
        .split_once('?')
        .unwrap_or((head.target.as_str(), ""));
    let path = if path.is_empty() { "/" } else { path };
    // The services lent to read the path encoded twice.
    let path = cloud_sign::encode(path.as_bytes(), true);
    let query = cloud_sign::canonical_query(query)?;
    let mut added: Vec<(&'static str, String)> = vec![
        ("X-Amz-Date", time.clone()),
        ("X-Amz-Content-Sha256", payload_hash.clone()),
    ];
    if let Some(token) = lent.session_token() {
        added.push(("X-Amz-Security-Token", token.to_owned()));
    }
    let mut headers: Vec<(String, String)> = vec![("host".to_owned(), host.to_owned())];
    for (name, value) in head.forwarded_headers() {
        let lower = name.to_ascii_lowercase();
        let signed = lower == "content-type"
            || lower == "content-md5"
            || (lower.starts_with("x-amz-") && !drops_header(&lower));
        if signed {
            push_value(&mut headers, lower, &value);
        }
    }
    for (name, value) in &added {
        push_value(&mut headers, name.to_ascii_lowercase(), value);
    }
    headers.sort_by(|left, right| left.0.cmp(&right.0));
    let (access_key, secret) = lent.key_pair();
    let authorization = cloud_sign::authorization(
        &Key { access_key, secret },
        &Signed {
            method: &head.method,
            path: &path,
            query: &query,
            headers: &headers,
            payload_hash: &payload_hash,
            time: &time,
            region: &region,
            service: &service,
        },
    );
    Some(Applied {
        authorization,
        headers: added,
    })
}

/// Repeated headers join with a comma, as the signature reads them.
fn push_value(headers: &mut Vec<(String, String)>, name: String, value: &str) {
    let value = cloud_sign::canonical_value(value);
    match headers.iter_mut().find(|(seen, _)| *seen == name) {
        Some((_, joined)) => {
            joined.push(',');
            joined.push_str(&value);
        }
        None => headers.push((name, value)),
    }
}

/// The region and service the box's own signature names.
fn box_scope(head: &Head) -> Option<(String, String)> {
    let value = head.values("authorization").next()?;
    let rest = value.strip_prefix(cloud_sign::ALGORITHM)?.trim_start();
    let credential = rest
        .split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("Credential="))?;
    let parts: Vec<&str> = credential.split('/').collect();
    let [_, date, region, service, "aws4_request"] = parts.as_slice() else {
        return None;
    };
    let name = |text: &str| {
        !text.is_empty()
            && text.len() <= MAX_NAME
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    (date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) && name(region) && name(service))
        .then(|| ((*region).to_owned(), (*service).to_owned()))
}

/// The headers [`verdict`] reads to find the action.
const RULE_HEADERS: [&str; 2] = ["x-amz-target", "content-type"];

fn json(head: &Head) -> bool {
    let mut kinds = head.values("content-type");
    let kind = kinds.next().and_then(|value| value.split(';').next());
    kinds.next().is_none()
        && kind.is_some_and(|kind| {
            let kind = kind.trim().to_ascii_lowercase();
            kind == "application/x-amz-json-1.0" || kind == "application/x-amz-json-1.1"
        })
}

fn form(head: &Head) -> bool {
    head.values("content-type").any(|value| {
        value.split(';').next().is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    })
}

/// Every value of the parameter `name` in a query or form body. A value
/// whose escape does not decode is kept as an empty name, which no read
/// matches.
fn parameters(text: &str, name: &str) -> Vec<String> {
    text.split('&')
        .filter_map(|part| part.split_once('='))
        .filter(|(key, _)| cloud_sign::decode(key).as_deref() == Some(name.as_bytes()))
        .map(|(_, value)| {
            cloud_sign::decode(&value.replace('+', " "))
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .unwrap_or_default()
        })
        .collect()
}

fn read_action(action: &str) -> bool {
    action.len() <= MAX_NAME
        && action.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && READS.iter().any(|prefix| {
            action.strip_prefix(prefix).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_uppercase())
            })
        })
        && !SECRET_WORDS.iter().any(|word| action.contains(word))
        && !HELD_READS.contains(&action)
}

fn region(label: &str) -> bool {
    let parts: Vec<&str> = label.split('-').collect();
    parts.len() >= 3
        && parts[0].len() == 2
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && parts[1..parts.len() - 1]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
}

fn dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
#[path = "cloud_lend_tests.rs"]
mod tests;
