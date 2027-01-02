//! Lexical local-name analysis over bounded parser facts. Source bytes and
//! runtime credential values are not executed or read by this projection.
use std::collections::BTreeSet;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalNode {
    Children(Vec<LocalNode>),
    // Nested definitions evaluate their headers in the enclosing scope.
    Definition {
        name: String,
        header: Vec<LocalNode>,
    },
    LambdaDefaults(Vec<LocalNode>),
    ComprehensionInputs(Vec<LocalNode>),
    External(Vec<String>),
    Bind {
        name: String,
        children: Vec<LocalNode>,
    },
}

pub fn local_names(
    parameters: impl IntoIterator<Item = String>,
    body: &[LocalNode],
) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = parameters.into_iter().collect();
    let mut external = BTreeSet::new();
    let mut pending: Vec<&LocalNode> = body.iter().collect();
    while let Some(node) = pending.pop() {
        match node {
            LocalNode::Children(children)
            | LocalNode::LambdaDefaults(children)
            | LocalNode::ComprehensionInputs(children) => pending.extend(children),
            LocalNode::Definition { name, header } => {
                names.insert(name.clone());
                pending.extend(header);
            }
            LocalNode::Bind { name, children } => {
                names.insert(name.clone());
                pending.extend(children);
            }
            LocalNode::External(values) => external.extend(values.iter().cloned()),
        }
    }
    names.retain(|name| !external.contains(name));
    names
}
#[test]
fn nested_body_is_not_part_of_outer_scope() {
    let body = [
        LocalNode::Definition {
            name: "nested".into(),
            header: vec![LocalNode::Bind {
                name: "argument_default".into(),
                children: vec![],
            }],
        },
        LocalNode::External(vec!["outside".into()]),
        LocalNode::Bind {
            name: "outside".into(),
            children: vec![],
        },
    ];
    assert_eq!(
        local_names(["parameter".into()], &body),
        BTreeSet::from([
            "nested".into(),
            "parameter".into(),
            "argument_default".into()
        ])
    );
}
