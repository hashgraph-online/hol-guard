//! Bound traversal work without recursively measuring parser facts.
use super::{Function, Node, Target};
use std::collections::BTreeMap;

pub(super) fn fact_budget(root: &Node, functions: &BTreeMap<usize, Function>) -> Option<usize> {
    let mut todo = vec![root];
    for definition in functions.values() {
        todo.extend(definition.body.iter());
    }
    let mut count = 0usize;
    while let Some(node) = todo.pop() {
        count = count.checked_add(1)?;
        match node {
            Node::Sequence(nodes) | Node::Comprehension(nodes) => todo.extend(nodes),
            Node::If {
                test,
                body,
                alternative,
            }
            | Node::Loop {
                test,
                body,
                alternative,
                ..
            } => {
                todo.push(test);
                todo.extend(body);
                todo.extend(alternative);
            }
            Node::IfChain {
                branches,
                alternative,
            } => {
                count = count.checked_add(branches.len().checked_sub(1)?)?;
                for branch in branches {
                    todo.push(&branch.test);
                    todo.extend(&branch.body);
                }
                todo.extend(alternative);
            }
            Node::Try {
                body,
                handlers,
                success,
                final_body,
            } => {
                todo.extend(body);
                todo.extend(handlers.iter().flatten());
                todo.extend(success);
                todo.extend(final_body);
            }
            Node::Definition { header, .. } => todo.extend(header),
            Node::Class { header, body, .. } => {
                todo.extend(header);
                todo.extend(body);
            }
            Node::Access { children, .. } => todo.extend(children),
            Node::Assignment { targets, rhs, .. } => {
                todo.push(rhs);
                for target in targets {
                    match target {
                        Target::Other(node) => todo.push(node),
                        Target::Name(_) => count = count.checked_add(1)?,
                    }
                }
            }
            _ => {}
        }
    }
    count.checked_mul(65)?.checked_mul(8)?.checked_add(1)
}
