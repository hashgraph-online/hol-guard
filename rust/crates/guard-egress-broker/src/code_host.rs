//! Code-host API policy (GSB-T083, GSB-T088).
//!
//! The Rust twin of the full-task gateway's `full_task_gateway_policy.py`
//! for the code host's API and smart-HTTP hosts. Every decision is a pure
//! function over a request description: default deny, then the few REST,
//! GraphQL and smart-HTTP shapes ordinary `gh` and `git` work needs on the
//! repositories in scope. Repository creation is rewritten to private.
//!
//! The gateway stays Python test tooling. Its request vectors are exported
//! as a conformance fixture, and this module must answer every one of them
//! the way the gateway does.

use std::collections::{BTreeMap, BTreeSet};

use crate::code_host_graphql::{validate, Owns};
use crate::code_host_value::{parse_json, Value};

pub const GIT_HOST: &str = "github.com";
pub const API_HOST: &str = "api.github.com";

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
];
/// Client credentials never travel past the broker. The broker adds its own
/// after policy allows.
const CLIENT_CREDENTIALS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-github-token",
    "x-api-key",
];
/// The only create fields an ordinary `gh repo create` sends.
const CREATE_INPUT_KEYS: &[&str] = &[
    "name",
    "description",
    "homepageUrl",
    "visibility",
    "hasIssuesEnabled",
    "hasWikiEnabled",
    "clientMutationId",
];
const REST_CREATE_KEYS: &[&str] = &[
    "name",
    "description",
    "homepage",
    "private",
    "visibility",
    "has_issues",
    "has_projects",
    "has_wiki",
    "auto_init",
    "gitignore_template",
    "license_template",
];
const REPO_READS: &[&str] = &[
    "contents",
    "git",
    "branches",
    "commits",
    "compare",
    "readme",
    "tags",
    "pulls",
    "issues",
    "languages",
];
const SMART_SERVICES: &[&str] = &["git-upload-pack", "git-receive-pack"];

/// The verdict for one request and, when policy rewrote it, the body to
/// forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: &'static str,
    pub body: Option<Vec<u8>>,
    pub graphql_op: Option<String>,
}

impl Decision {
    fn allow(reason: &'static str) -> Self {
        Self {
            allow: true,
            reason,
            body: None,
            graphql_op: None,
        }
    }

    fn deny(reason: &'static str) -> Self {
        Self {
            allow: false,
            ..Self::allow(reason)
        }
    }

    fn op(mut self, name: &str) -> Self {
        self.graphql_op = Some(name.to_owned());
        self
    }
}

/// The repositories a session may touch: owner and name pairs, each with
/// its node id once the code host has told the broker what it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    owners: BTreeSet<String>,
    repos: BTreeMap<(String, String), Option<String>>,
}

impl Scope {
    pub fn add(&mut self, owner: &str, name: &str, node: Option<&str>) {
        let key = (owner.to_lowercase(), name.to_lowercase());
        self.owners.insert(key.0.clone());
        let known = self.repos.entry(key).or_default();
        if let Some(node) = node {
            *known = Some(node.to_owned());
        }
    }

    /// An owner the scope admits before any of its repositories is known.
    pub fn add_owner(&mut self, owner: &str) {
        self.owners.insert(owner.to_lowercase());
    }

    pub fn is_empty(&self) -> bool {
        self.repos.is_empty()
    }

    /// The node id the code host gave for a repository in scope.
    pub fn node(&self, owner: &str, name: &str) -> Option<&str> {
        let name = name.to_lowercase();
        let name = name.strip_suffix(".git").unwrap_or(&name);
        self.repos
            .get(&(owner.to_lowercase(), name.to_owned()))?
            .as_deref()
    }

    fn owns_owner(&self, owner: &str) -> bool {
        self.owners.contains(&owner.to_lowercase())
    }
}

impl Owns for Scope {
    fn owns(&self, owner: &str, name: &str) -> bool {
        let name = name.to_lowercase();
        let name = name.strip_suffix(".git").unwrap_or(&name);
        self.repos
            .contains_key(&(owner.to_lowercase(), name.to_owned()))
    }

    fn owns_node(&self, id: &str) -> bool {
        self.repos.values().any(|node| {
            node.as_deref()
                .is_some_and(|node| !node.is_empty() && node == id)
        })
    }
}

/// True when a request header must not travel past the broker: a client
/// credential or a hop-by-hop header.
pub fn drops_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    CLIENT_CREDENTIALS.contains(&name.as_str()) || HOP_BY_HOP.contains(&name.as_str())
}

/// The path without its query, or `None` for anything that could hide a
/// traversal or an encoded separator.
pub fn clean_path(path: &str) -> Option<&str> {
    let bare = path.split('?').next().unwrap_or_default();
    let bare = bare.split('#').next().unwrap_or_default();
    if !bare.starts_with('/') || bare.contains("..") || bare.contains("//") || bare.contains('\\') {
        return None;
    }
    let bytes = bare.as_bytes();
    let encoded = bytes.windows(3).any(|window| {
        window[0] == b'%'
            && matches!(
                [
                    window[1].to_ascii_lowercase(),
                    window[2].to_ascii_lowercase()
                ],
                [b'2', b'e'] | [b'2', b'f'] | [b'5', b'c'] | [b'0', b'0']
            )
    });
    (!encoded).then_some(bare)
}

/// A repository or creation name: `[A-Za-z0-9._-]{1,100}`.
fn plain_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Route a request to its host's rules. Any other host is denied.
pub fn decide(scope: &Scope, host: &str, method: &str, path: &str, body: &[u8]) -> Decision {
    let host = host.to_lowercase();
    let host = host.split(':').next().unwrap_or_default();
    match host {
        API_HOST => decide_rest(scope, method, path, body),
        GIT_HOST => decide_git(scope, method, path),
        _ => Decision::deny("host-not-allowed"),
    }
}

/// The API host: default deny, then a short list of in-scope shapes.
fn decide_rest(scope: &Scope, method: &str, path: &str, body: &[u8]) -> Decision {
    let Some(bare) = clean_path(path) else {
        return Decision::deny("unsafe-path");
    };
    if matches!(bare, "/" | "/user" | "/rate_limit") && method == "GET" {
        return Decision::allow("identity-read");
    }
    if bare == "/graphql" && method == "POST" {
        return decide_graphql(scope, body);
    }
    if bare == "/user/repos" && method == "POST" {
        return rest_create(body);
    }
    let parts: Vec<&str> = bare.trim_matches('/').split('/').collect();
    if parts.len() < 3 || parts[0] != "repos" {
        return Decision::deny("path-not-allowed");
    }
    let (owner, name) = (parts[1], parts[2]);
    if !scope.owns_owner(owner) {
        return Decision::deny("foreign-owner");
    }
    if !scope.owns(owner, name) {
        return Decision::deny("foreign-repository");
    }
    repo_rule(method, &parts[3..], body)
}

fn repo_rule(method: &str, rest: &[&str], body: &[u8]) -> Decision {
    let Some(&section) = rest.first() else {
        return if method == "GET" {
            Decision::allow("owned-repository-read")
        } else {
            Decision::deny("repository-settings-change")
        };
    };
    let second = rest.get(1).copied();
    if method == "GET" && REPO_READS.contains(&section) {
        return Decision::allow("owned-repository-read");
    }
    if method == "PUT" && section == "contents" && rest.len() > 1 {
        return Decision::allow("owned-contents-write");
    }
    if method == "POST" && section == "git" && matches!(second, Some("blobs" | "trees" | "commits"))
    {
        return Decision::allow("owned-git-object-write");
    }
    if section == "git" && second == Some("refs") && matches!(method, "POST" | "PATCH") {
        return Decision::allow("owned-ref-write");
    }
    if method == "POST" && rest == ["pulls"] {
        return Decision::allow("owned-pull-request-create");
    }
    if method == "PATCH" && rest.len() == 2 && section == "pulls" {
        let edits = parse_json(body).and_then(|fields| {
            fields.as_map().map(|entries| {
                entries
                    .iter()
                    .all(|(key, _)| matches!(key.as_str(), "title" | "body" | "state" | "base"))
            })
        });
        return if edits == Some(true) {
            Decision::allow("owned-pull-request-edit")
        } else {
            Decision::deny("pull-request-edit-fields")
        };
    }
    if method == "POST" && rest.len() == 3 && section == "issues" && rest[2] == "comments" {
        return Decision::allow("owned-comment");
    }
    Decision::deny("repository-action-not-allowed")
}

fn rest_create(body: &[u8]) -> Decision {
    let Some(Value::Map(mut fields)) = parse_json(body) else {
        return Decision::deny("create-body");
    };
    let named = fields
        .iter()
        .find(|(key, _)| key == "name")
        .and_then(|(_, value)| value.as_str())
        .is_some_and(plain_name);
    if !named {
        return Decision::deny("create-name");
    }
    if fields
        .iter()
        .any(|(key, _)| !REST_CREATE_KEYS.contains(&key.as_str()))
    {
        return Decision::deny("create-fields");
    }
    fields.retain(|(key, _)| key != "visibility");
    Value::insert(&mut fields, "private".to_owned(), Value::Bool(true));
    Decision {
        body: Some(Value::Map(fields).to_json().to_string().into_bytes()),
        ..Decision::allow("create-forced-private")
    }
}

/// Fail closed: read the whole document, allow only recognized operations
/// on in-scope repositories.
fn decide_graphql(scope: &Scope, body: &[u8]) -> Decision {
    let document = match parse_json(body) {
        Some(Value::Map(entries)) => entries,
        _ => return Decision::deny("graphql-body"),
    };
    let field = |key: &str| {
        document
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    let Some(query) = field("query").and_then(Value::as_str) else {
        return Decision::deny("graphql-body");
    };
    let variables = match field("variables") {
        Some(value) if value.truthy() => value.as_map().map(<[_]>::to_vec),
        _ => Some(Vec::new()),
    };
    let extra = document
        .iter()
        .any(|(key, _)| !matches!(key.as_str(), "query" | "variables" | "operationName"));
    let Some(variables) = variables.filter(|_| !extra) else {
        return Decision::deny("graphql-variables");
    };
    let checked = match validate(query, &variables, scope) {
        Ok(checked) => checked,
        Err(reason) => return Decision::deny(reason),
    };
    if checked.name == "RepositoryCreate" {
        return graphql_create(&document, query, &variables);
    }
    if checked.name != "UserCurrent" && checked.references == 0 {
        return Decision::deny("graphql-no-repository-reference").op(&checked.name);
    }
    Decision::allow("graphql-allowed").op(&checked.name)
}

/// Python's `\s`: Unicode white space plus the four ASCII separators.
fn python_space(character: char) -> bool {
    character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
}

fn graphql_create(
    document: &[(String, Value)],
    query: &str,
    variables: &[(String, Value)],
) -> Decision {
    let given = variables
        .iter()
        .find(|(key, _)| key == "input")
        .and_then(|(_, value)| value.as_map());
    let mut collapsed = String::with_capacity(query.len());
    let mut in_space = false;
    for character in query.chars() {
        if python_space(character) {
            if !in_space {
                collapsed.push(' ');
            }
            in_space = true;
        } else {
            collapsed.push(character);
            in_space = false;
        }
    }
    let Some(given) = given.filter(|_| collapsed.contains("input: $input")) else {
        return Decision::deny("create-input").op("RepositoryCreate");
    };
    let named = given
        .iter()
        .find(|(key, _)| key == "name")
        .and_then(|(_, value)| value.as_str())
        .is_some_and(plain_name);
    if !named
        || given
            .iter()
            .any(|(key, _)| !CREATE_INPUT_KEYS.contains(&key.as_str()))
    {
        return Decision::deny("create-fields").op("RepositoryCreate");
    }
    let mut input = given.to_vec();
    Value::insert(
        &mut input,
        "visibility".to_owned(),
        Value::Str("PRIVATE".to_owned()),
    );
    let mut forced_variables = variables.to_vec();
    Value::insert(&mut forced_variables, "input".to_owned(), Value::Map(input));
    let mut forced = document.to_vec();
    Value::insert(
        &mut forced,
        "variables".to_owned(),
        Value::Map(forced_variables),
    );
    Decision {
        body: Some(Value::Map(forced).to_json().to_string().into_bytes()),
        ..Decision::allow("create-forced-private").op("RepositoryCreate")
    }
}

/// The smart-HTTP host: transport for in-scope repositories only.
fn decide_git(scope: &Scope, method: &str, path: &str) -> Decision {
    let Some(bare) = clean_path(path) else {
        return Decision::deny("unsafe-path");
    };
    let parts: Vec<&str> = bare.trim_matches('/').split('/').collect();
    let service_path = parts.len() == 3 && SMART_SERVICES.contains(&parts[2]);
    if parts.len() != 4 && !service_path {
        return Decision::deny("path-not-allowed");
    }
    let owner = parts[0];
    let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
    let endpoint = parts[2..].join("/");
    let shape = (method == "GET" && endpoint == "info/refs" && service(path))
        || (method == "POST" && SMART_SERVICES.contains(&endpoint.as_str()));
    if !shape {
        return Decision::deny("path-not-allowed");
    }
    if !scope.owns_owner(owner) {
        return Decision::deny("foreign-owner");
    }
    if !scope.owns(owner, repo) {
        return Decision::deny("foreign-repository");
    }
    Decision::allow("git-transport")
}

fn service(path: &str) -> bool {
    let query = path.split_once('?').map_or("", |(_, query)| query);
    query.split('&').any(|item| {
        SMART_SERVICES
            .iter()
            .any(|service| item.strip_prefix("service=") == Some(service))
    })
}

#[cfg(test)]
#[path = "code_host_tests.rs"]
mod tests;
