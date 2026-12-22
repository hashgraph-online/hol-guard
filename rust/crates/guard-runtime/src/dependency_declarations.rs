//! Redacted direct-dependency evidence. Identity tokens cannot leave this operation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub(crate) const COMMAND: &str = "dependency-declarations";
pub(crate) const FEATURE: &str = "native-dependency-declarations-v1";
const SCHEMA: &str = "guard.dependency-declarations.v1";
const INVALID: &str = "dependency_declarations_invalid";
const MAX_DECLARATIONS: usize = 128;
const MAX_ROWS: usize = 48_000;
const MAX_WIRE: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Ecosystem {
    Npm,
    Pypi,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Development,
    Optional,
    Peer,
    Runtime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    entries: Vec<(Ecosystem, String, Scope)>,
    incomplete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    manifests: Vec<Manifest>,
}

#[derive(Serialize)]
pub(crate) struct Reply {
    schema: &'static str,
    declarations: Vec<(Ecosystem, Vec<Scope>)>,
    incomplete: bool,
}

fn valid_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(crate) fn project(input: &[u8]) -> Result<Reply, String> {
    if input.len() > MAX_WIRE {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(input).map_err(|_| INVALID.to_owned())?;
    if request.schema != SCHEMA
        || request.manifests.len() > 2
        || request
            .manifests
            .iter()
            .map(|manifest| manifest.entries.len())
            .sum::<usize>()
            > MAX_ROWS
    {
        return Err(INVALID.into());
    }
    let mut incomplete = false;
    let mut scopes = BTreeMap::<_, BTreeSet<_>>::new();
    for manifest in request.manifests {
        incomplete |= manifest.incomplete;
        for (ecosystem, token, scope) in manifest.entries {
            if !valid_token(&token) {
                return Err(INVALID.into());
            }
            scopes.entry((ecosystem, token)).or_default().insert(scope);
        }
    }
    incomplete |= scopes.len() > MAX_DECLARATIONS;
    let mut declarations: Vec<_> = scopes
        .into_iter()
        .map(|((ecosystem, _), scopes)| (ecosystem, scopes.into_iter().collect()))
        .collect();
    // Token order cannot affect which public evidence is retained.
    declarations.sort_unstable();
    declarations.truncate(MAX_DECLARATIONS);
    Ok(Reply {
        schema: SCHEMA,
        declarations,
        incomplete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_vec};

    #[test]
    fn merges_identity_scopes_and_preserves_distinct_public_shape_multiplicity() {
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let wire = to_vec(&json!({
            "schema": SCHEMA,
            "manifests": [{
                "incomplete": true,
                "entries": [
                    ["npm", first, "runtime"],
                    ["npm", first, "runtime"],
                    ["npm", first, "development"],
                    ["npm", second, "runtime"],
                    ["pypi", first, "runtime"]
                ]
            }]
        }))
        .unwrap();
        let reply = project(&wire).unwrap();
        assert!(reply.incomplete);
        assert_eq!(
            reply.declarations,
            vec![
                (Ecosystem::Npm, vec![Scope::Development, Scope::Runtime]),
                (Ecosystem::Npm, vec![Scope::Runtime]),
                (Ecosystem::Pypi, vec![Scope::Runtime]),
            ]
        );
        let projected = serde_json::to_string(&reply).unwrap();
        assert!(!projected.contains(&first) && !projected.contains(&second));
    }

    #[test]
    fn bounds_declarations_and_refuses_literal_or_invalid_tokens() {
        let rows: Vec<_> = (0..129)
            .map(|index| json!(["pypi", format!("{index:064x}"), "runtime"]))
            .collect();
        let wire =
            to_vec(&json!({"schema": SCHEMA, "manifests":[{"incomplete": false, "entries":rows}]}))
                .unwrap();
        let reply = project(&wire).unwrap();
        assert!(reply.incomplete && reply.declarations.len() == MAX_DECLARATIONS);
        let denied = to_vec(&json!({
            "schema": SCHEMA,
            "manifests":[{"incomplete":false,"entries":[["npm", "literal-name", "runtime"]]}]
        }))
        .unwrap();
        assert!(project(&denied).is_err());
        assert!(project(&vec![0; MAX_WIRE + 1]).is_err());
    }
}
