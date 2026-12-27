//! A small GraphQL reader and fail-closed checker (GSB-T088).
//!
//! The Rust twin of the full-task gateway's `full_task_graphql.py`. The
//! broker lends a code-host credential to a GraphQL request only once policy
//! admits it, so policy reads the whole document rather than matching parts
//! of it. Syntax the reader does not know is a rejection. Each operation kind
//! has a short list of root fields, every repository reference (literal or
//! variable) must name a repository in scope, and every nested selection
//! must be listed in the schema table. The conformance fixture holds both
//! readers to the same answer for every recorded request.

use crate::code_host_graphql_parse::{read, Field, Fragments, Selection};
use crate::code_host_schema::{field, mutation_payload, type_fits};
use crate::code_host_value::Value;

/// Why a document was refused. Each is a stable reason code.
pub type Rejection = &'static str;

/// Fragments are read at depth zero, so spreads can nest a selection deeper
/// than the reader allows one document to. The checker stops there.
const MAX_CHECK_DEPTH: usize = 64;
/// The most fields the checker visits, so fragments spread inside fragments
/// cannot multiply the work without bound.
const MAX_VISITS: usize = 100_000;

pub(crate) const QUERIES: &[&str] = &[
    "UserCurrent",
    "RepositoryInfo",
    "Repository",
    "RepositoryNameWithOwner",
    "PullRequestForBranch",
    "PullRequestByNumber",
    "PullRequestList",
    "PullRequestProjectItems",
];
const QUERY_ROOTS: &[&str] = &["repository", "viewer"];
const VIEWER_FIELDS: &[&str] = &["login", "id", "name", "url", "databaseId", "__typename"];
const ID_KEYS: &[&str] = &[
    "repositoryid",
    "headrepositoryid",
    "baserepositoryid",
    "repoid",
];
const CROSS_OWNER_KEYS: &[&str] = &[
    "ownerid",
    "teamid",
    "templaterepositoryid",
    "organizationid",
];

/// The root field each allowed mutation may name.
fn mutation_roots(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "RepositoryCreate" => Some(&["createRepository"]),
        "PullRequestCreate" => Some(&["createPullRequest"]),
        _ => None,
    }
}

/// What the checker needs to know about the scope.
pub trait Owns {
    fn owns(&self, owner: &str, name: &str) -> bool;
    fn owns_node(&self, id: &str) -> bool;
}

/// A `$variable` replaced by its value, everywhere inside `value`. A
/// variable the request does not define reads as null.
fn resolve(value: &Value, variables: &[(String, Value)]) -> Value {
    match value {
        Value::Var(name) => variables
            .iter()
            .find(|(key, _)| key == name)
            .map_or(Value::Null, |(_, value)| value.clone()),
        Value::List(items) => {
            Value::List(items.iter().map(|item| resolve(item, variables)).collect())
        }
        Value::Map(entries) => Value::Map(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), resolve(item, variables)))
                .collect(),
        ),
        other => other.clone(),
    }
}

struct Checker<'a> {
    owns: &'a dyn Owns,
    variables: Vec<(String, Value)>,
    fragments: &'a Fragments,
    references: usize,
    visits: usize,
}

impl<'a> Checker<'a> {
    /// Every repository reference inside an argument or variable must be in
    /// scope.
    fn reference_walk(&mut self, value: &Value) -> Result<(), Rejection> {
        match value {
            Value::List(items) => {
                for item in items {
                    self.reference_walk(item)?;
                }
            }
            Value::Map(entries) => {
                let has = |key: &str| entries.iter().any(|(name, _)| name == key);
                let lowered_has_id = entries
                    .iter()
                    .any(|(name, _)| name.to_lowercase() == "repositoryid");
                let owner = value.get("owner").and_then(Value::as_str);
                let name = if has("name") {
                    value.get("name")
                } else {
                    value.get("repo")
                }
                .and_then(Value::as_str);
                if let (Some(owner), Some(name)) = (owner, name) {
                    if !lowered_has_id {
                        self.references += 1;
                        if !self.owns.owns(owner, name) {
                            return Err("foreign-repository");
                        }
                    }
                }
                for (key, item) in entries {
                    let lowered = key.to_lowercase();
                    if ID_KEYS.contains(&lowered.as_str()) {
                        self.references += 1;
                        match item.as_str() {
                            Some(id) if self.owns.owns_node(id) => {}
                            _ => return Err("foreign-repository-id"),
                        }
                    } else if CROSS_OWNER_KEYS.contains(&lowered.as_str()) {
                        return Err("cross-owner-reference");
                    } else {
                        self.reference_walk(item)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Flatten fragments. A type condition must be the parent type or one
    /// listed for it.
    fn expand<'s>(
        &mut self,
        selections: &'s [Selection],
        parent: &str,
        seen: &[&str],
        out: &mut Vec<&'s Field>,
    ) -> Result<(), Rejection>
    where
        'a: 's,
    {
        for item in selections {
            self.visits += 1;
            if self.visits > MAX_VISITS {
                return Err("graphql-too-large");
            }
            match item {
                Selection::Field(field) => out.push(field),
                Selection::Inline(condition, body) => {
                    if let Some(condition) = condition {
                        if !type_fits(condition, parent) {
                            return Err("graphql-fragment-type");
                        }
                    }
                    self.expand(body, parent, seen, out)?;
                }
                Selection::Spread(name) => {
                    let Some((type_name, body)) = self.fragments.get(name) else {
                        return Err("graphql-fragment");
                    };
                    if seen.contains(&name.as_str()) {
                        return Err("graphql-fragment");
                    }
                    if !type_fits(type_name, parent) {
                        return Err("graphql-fragment-type");
                    }
                    let mut deeper = seen.to_vec();
                    deeper.push(name);
                    self.expand(body, parent, &deeper, out)?;
                }
            }
        }
        Ok(())
    }

    fn expanded<'s>(
        &mut self,
        selections: &'s [Selection],
        parent: &str,
    ) -> Result<Vec<&'s Field>, Rejection>
    where
        'a: 's,
    {
        let mut out = Vec::new();
        self.expand(selections, parent, &[], &mut out)?;
        Ok(out)
    }

    /// Admit `node` only when the schema lists its field name under the
    /// parent type, then recurse into objects.
    fn select(&mut self, node: &'a Field, parent: &str, depth: usize) -> Result<(), Rejection> {
        if depth > MAX_CHECK_DEPTH {
            return Err("graphql-too-deep");
        }
        let Some(child) = field(parent, &node.name) else {
            return Err("graphql-selection-not-allowed");
        };
        for (_, value) in &node.args {
            let resolved = resolve(value, &self.variables);
            self.reference_walk(&resolved)?;
        }
        let Some(child) = child else {
            if node.selections.is_some() || !node.args.is_empty() {
                return Err("graphql-selection-not-allowed");
            }
            return Ok(());
        };
        let Some(selections) = &node.selections else {
            return Err("graphql-selection-not-allowed");
        };
        for item in self.expanded(selections, child)? {
            self.select(item, child, depth + 1)?;
        }
        Ok(())
    }

    fn root(&mut self, node: &'a Field, roots: &[&str]) -> Result<(), Rejection> {
        if !roots.contains(&node.name.as_str()) {
            return Err("graphql-root-not-allowed");
        }
        let arg = |key: &str| {
            node.args
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value)
        };
        let keys_are = |keys: &[&str]| {
            node.args.len() == keys.len() && keys.iter().all(|key| arg(key).is_some())
        };
        match node.name.as_str() {
            "viewer" => {
                let Some(selections) = node.selections.as_ref().filter(|_| node.args.is_empty())
                else {
                    return Err("graphql-viewer");
                };
                let children = self.expanded(selections, "Viewer")?;
                if children.iter().any(|child| {
                    !VIEWER_FIELDS.contains(&child.name.as_str())
                        || child.selections.is_some()
                        || !child.args.is_empty()
                }) {
                    return Err("graphql-viewer");
                }
            }
            "repository" => {
                let (Some(selections), true) = (&node.selections, keys_are(&["owner", "name"]))
                else {
                    return Err("graphql-repository-arguments");
                };
                let owner = arg("owner").map(|value| resolve(value, &self.variables));
                let name = arg("name").map(|value| resolve(value, &self.variables));
                let (Some(Value::Str(owner)), Some(Value::Str(name))) = (owner, name) else {
                    return Err("graphql-repository-arguments");
                };
                self.references += 1;
                if !self.owns.owns(&owner, &name) {
                    return Err("foreign-repository");
                }
                for child in self.expanded(selections, "Repository")? {
                    self.select(child, "Repository", 0)?;
                }
            }
            root => {
                let input = arg("input").filter(|value| matches!(value, Value::Var(_)));
                let (Some(selections), Some(input), true) =
                    (&node.selections, input, keys_are(&["input"]))
                else {
                    return Err("graphql-mutation-arguments");
                };
                let resolved = resolve(input, &self.variables);
                self.reference_walk(&resolved)?;
                let payload = mutation_payload(root).ok_or("graphql-root-not-allowed")?;
                for child in self.expanded(selections, payload)? {
                    self.select(child, payload, 0)?;
                }
            }
        }
        Ok(())
    }
}

/// The checked operation: its kind, its name and how many repository
/// references it made.
#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    pub kind: String,
    pub name: String,
    pub references: usize,
}

/// Read and check one GraphQL document against the scope.
pub(crate) fn validate(
    query: &str,
    variables: &[(String, Value)],
    owns: &dyn Owns,
) -> Result<Checked, Rejection> {
    let (mut operations, fragments) = read(query)?;
    if operations.len() != 1 {
        return Err("graphql-anonymous-or-multiple");
    }
    let operation = operations.remove(0);
    let roots: &[&str] = match operation.kind.as_str() {
        "query" if QUERIES.contains(&operation.name.as_str()) => QUERY_ROOTS,
        "query" => return Err("graphql-operation-not-allowed"),
        "mutation" => mutation_roots(&operation.name).ok_or("graphql-operation-not-allowed")?,
        _ => return Err("graphql-anonymous-or-multiple"),
    };
    let mut merged: Vec<(String, Value)> = operation
        .defaults
        .iter()
        .map(|(key, value)| (key.clone(), resolve(value, &[])))
        .collect();
    for (key, value) in variables {
        Value::insert(&mut merged, key.clone(), value.clone());
    }
    let mut checker = Checker {
        owns,
        variables: merged.clone(),
        fragments: &fragments,
        references: 0,
        visits: 0,
    };
    checker.reference_walk(&Value::Map(merged))?;
    let parent = if operation.kind == "query" {
        "Query"
    } else {
        "Mutation"
    };
    let selections = &operation.selections;
    for node in checker.expanded(selections, parent)? {
        checker.root(node, roots)?;
    }
    Ok(Checked {
        kind: operation.kind.clone(),
        name: operation.name.clone(),
        references: checker.references,
    })
}

/// The one repository a query reads, when its response names the
/// repository's node id plainly: a single query whose only root field is an
/// unaliased `repository`, with no fragment and no alias anywhere, so
/// `data.repository.id` can only be that repository's own id. Call it only
/// on a document `validate` admitted.
pub(crate) fn sole_repository(
    query: &str,
    variables: &[(String, Value)],
) -> Option<(String, String)> {
    let (operations, fragments) = read(query).ok()?;
    let [operation] = operations.as_slice() else {
        return None;
    };
    if operation.kind != "query" || !fragments.is_empty() {
        return None;
    }
    let [Selection::Field(root)] = operation.selections.as_slice() else {
        return None;
    };
    if root.name != "repository" || aliased(&operation.selections) {
        return None;
    }
    let mut merged: Vec<(String, Value)> = operation
        .defaults
        .iter()
        .map(|(key, value)| (key.clone(), resolve(value, &[])))
        .collect();
    for (key, value) in variables {
        Value::insert(&mut merged, key.clone(), value.clone());
    }
    let argument = |key: &str| {
        root.args
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| resolve(value, &merged))
            .and_then(|value| value.as_str().map(str::to_owned))
    };
    Some((argument("owner")?, argument("name")?))
}

fn aliased(selections: &[Selection]) -> bool {
    selections.iter().any(|selection| match selection {
        Selection::Field(field) => {
            field.aliased || field.selections.as_deref().is_some_and(aliased)
        }
        Selection::Inline(_, inner) => aliased(inner),
        Selection::Spread(_) => true,
    })
}

#[cfg(test)]
#[path = "code_host_graphql_tests.rs"]
mod tests;
