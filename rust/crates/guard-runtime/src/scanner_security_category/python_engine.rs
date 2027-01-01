//! Bounded static analysis traversal over normalized parser facts. No input
//! code is executed. The caller owns the original credential-shaped predicate.
use super::{
    python_access::{key, matches, Access, Candidate},
    python_arguments::{argument_literals, Argument, Parameters},
    python_calls::DeferredCalls,
    python_literals::{literal_keys, Expr},
    python_scope::{Bindings, Scope},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Target {
    Name(String),
    Other(Box<Node>),
}
#[derive(Clone)]
struct BindingValues {
    imports: BTreeSet<String>,
    definitions: BTreeSet<String>,
    literals: BTreeSet<String>,
}
fn derive_values(state: &Scope, literal: &Expr, access: &Access) -> BindingValues {
    let imports = if let Access::Name(name) = access {
        state.imports.get(name).cloned().unwrap_or_default()
    } else {
        ["getenv", "environ", "environ.get"]
            .into_iter()
            .filter(|m| matches(access, m, &state.imports))
            .map(str::to_owned)
            .collect()
    };
    let definitions = if let Access::Name(name) = access {
        state.definitions.get(name).cloned().unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    BindingValues {
        imports,
        definitions,
        literals: literal_keys(literal, &state.literals),
    }
}
fn assign_values(state: &mut Scope, target: &str, values: BindingValues) {
    state.forget(target);
    if !values.imports.is_empty() {
        state.imports.insert(target.to_owned(), values.imports);
    }
    if !values.definitions.is_empty() {
        state
            .definitions
            .insert(target.to_owned(), values.definitions);
    }
    if !values.literals.is_empty() {
        state.literals.insert(target.to_owned(), values.literals);
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Node {
    Sequence(Vec<Node>),
    Forget(String),
    Import(String, BTreeSet<String>),
    Assign {
        target: String,
        literal: Expr,
        access: Access,
    },
    Assignment {
        targets: Vec<Target>,
        literal: Expr,
        access: Access,
        rhs: Box<Node>,
    },
    If {
        test: Box<Node>,
        body: Vec<Node>,
        alternative: Vec<Node>,
    },
    Loop {
        test: Box<Node>,
        target: Option<String>,
        body: Vec<Node>,
        alternative: Vec<Node>,
    },
    Try {
        body: Vec<Node>,
        handlers: Vec<Vec<Node>>,
        success: Vec<Node>,
        final_body: Vec<Node>,
    },
    Definition {
        id: usize,
        name: Option<String>,
        header: Vec<Node>,
    },
    Class {
        name: String,
        header: Vec<Node>,
        body: Vec<Node>,
    },
    Comprehension(Vec<Node>),
    Call {
        name: String,
        positional: Vec<Argument>,
        keywords: Vec<(Option<String>, Expr)>,
    },
    Access {
        candidate: Candidate<(usize, Expr)>,
        children: Vec<Node>,
    },
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    pub positional_only: Vec<String>,
    pub regular: Vec<String>,
    pub keyword_only: Vec<String>,
    pub used: BTreeSet<String>,
    pub locals: BTreeSet<String>,
    pub body: Vec<Node>,
}
#[derive(Clone, Default)]
struct Frame {
    state: Scope,
    lexical: Option<usize>,
    enclosing: Option<usize>,
}
enum Task<'a> {
    Visit(&'a Node, usize),
    Join(Vec<usize>, usize),
    Forget(&'a str, usize),
    BindDefinition(&'a str, usize, usize),
    BindValues(&'a str, BindingValues, usize),
    Fork(&'a Node, usize),
    ClassBody(&'a str, &'a [Node], usize),
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub lines: BTreeSet<usize>,
    pub incomplete: bool,
}
fn push<'a>(stack: &mut Vec<Task<'a>>, nodes: &'a [Node], scope: usize) {
    stack.extend(nodes.iter().rev().map(|node| Task::Visit(node, scope)));
}
fn branch(scopes: &mut Vec<Frame>, parent: usize) -> usize {
    let p = &scopes[parent];
    let child = Frame {
        state: Scope {
            imports: p.state.imports.clone(),
            definitions: p.state.definitions.clone(),
            literals: p.state.literals.clone(),
            ..Scope::default()
        },
        lexical: Some(p.lexical.unwrap_or(parent)),
        enclosing: None,
    };
    let id = scopes.len();
    scopes.push(child);
    id
}
fn deferred(scopes: &[Frame], mut id: usize) -> (Bindings, Bindings) {
    let mut overlays = vec![];
    while let Some(parent) = scopes[id].enclosing {
        overlays.push(scopes[id].state.clone());
        id = parent;
    }
    overlays.reverse();
    scopes[id].state.deferred(&overlays)
}
fn fact_budget(root: &Node, functions: &BTreeMap<usize, Function>) -> Option<usize> {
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

pub fn analyze(
    root: &Node,
    functions: &BTreeMap<usize, Function>,
    credential: impl Fn(&str) -> bool,
) -> Findings {
    let mut out = Findings::default();
    let mut scopes = vec![Frame::default()];
    let mut stack = vec![Task::Visit(root, 0)];
    let mut pending = vec![];
    let mut contexts = DeferredCalls::default();
    // Every normalized node is owned once. The nested body visit cap permits
    // at most 64 additional visits beyond the first; a branch creates at
    // most a few bookkeeping tasks per node. Account for all such work rather
    // than imposing an unrelated fixed limit on a valid source tree.
    let Some(mut budget) = fact_budget(root, functions) else {
        out.incomplete = true;
        return out;
    };
    while !stack.is_empty() || !pending.is_empty() {
        if budget == 0 {
            out.incomplete = true;
            break;
        }
        budget -= 1;
        if stack.is_empty() {
            let (id, outer) = pending.pop().unwrap();
            let Some(function) = functions.get(&id) else {
                out.incomplete = true;
                continue;
            };
            let base = deferred(&scopes, outer);
            for state in contexts.drain(id, base, &function.locals).into_iter().rev() {
                let scope = scopes.len();
                scopes.push(Frame {
                    state,
                    ..Frame::default()
                });
                push(&mut stack, &function.body, scope);
            }
        }
        let Some(task) = stack.pop() else { continue };
        match task {
            Task::Forget(name, scope) => scopes[scope].state.forget(name),
            Task::BindValues(name, values, scope) => {
                assign_values(&mut scopes[scope].state, name, values)
            }
            Task::BindDefinition(name, id, scope) => {
                let state = &mut scopes[scope].state;
                state.forget(name);
                state
                    .definitions
                    .insert(name.into(), BTreeSet::from([id.to_string()]));
            }
            Task::Join(ids, scope) => {
                // Deferred lookups skip branch frames and keep copied bindings.
                let branches = ids
                    .iter()
                    .map(|i| std::mem::take(&mut scopes[*i].state))
                    .collect::<Vec<_>>();
                if scopes[scope].state.join(&branches).is_none() {
                    out.incomplete = true;
                }
            }
            Task::Fork(node, scope) => {
                let first = branch(&mut scopes, scope);
                let second = branch(&mut scopes, scope);
                match node {
                    Node::If {
                        body, alternative, ..
                    } => {
                        stack.push(Task::Join(vec![first, second], scope));
                        push(&mut stack, alternative, second);
                        push(&mut stack, body, first);
                    }
                    Node::Loop {
                        target,
                        body,
                        alternative,
                        ..
                    } => {
                        push(&mut stack, alternative, scope);
                        stack.push(Task::Join(vec![first, second], scope));
                        push(&mut stack, body, first);
                        if let Some(name) = target {
                            stack.push(Task::Forget(name, first));
                        }
                    }
                    _ => out.incomplete = true,
                }
            }
            Task::ClassBody(name, body, scope) => {
                let p = &scopes[scope];
                let child = Frame {
                    state: Scope {
                        imports: p.state.imports.clone(),
                        literals: p.state.literals.clone(),
                        ..Scope::default()
                    },
                    lexical: Some(p.lexical.unwrap_or(scope)),
                    enclosing: None,
                };
                let id = scopes.len();
                scopes.push(child);
                stack.push(Task::Forget(name, scope));
                push(&mut stack, body, id);
            }
            Task::Visit(node, scope) => match node {
                Node::Sequence(nodes) => push(&mut stack, nodes, scope),
                Node::Forget(name) => scopes[scope].state.forget(name),
                Node::Import(name, bindings) => {
                    let state = &mut scopes[scope].state;
                    state.forget(name);
                    if !bindings.is_empty() {
                        state.imports.insert(name.clone(), bindings.clone());
                    }
                }
                Node::Assign {
                    target,
                    literal,
                    access,
                } => {
                    let values = derive_values(&scopes[scope].state, literal, access);
                    assign_values(&mut scopes[scope].state, target, values);
                }
                Node::Assignment {
                    targets,
                    literal,
                    access,
                    rhs,
                } => {
                    let values = derive_values(&scopes[scope].state, literal, access);
                    for target in targets.iter().rev() {
                        match target {
                            Target::Name(name) => {
                                stack.push(Task::BindValues(name, values.clone(), scope))
                            }
                            Target::Other(node) => stack.push(Task::Visit(node, scope)),
                        }
                    }
                    stack.push(Task::Visit(rhs, scope));
                }
                Node::If { test, .. } | Node::Loop { test, .. } => {
                    stack.push(Task::Fork(node, scope));
                    stack.push(Task::Visit(test, scope));
                }
                Node::Try {
                    body,
                    handlers,
                    success,
                    final_body,
                } => {
                    let ok = branch(&mut scopes, scope);
                    let alternatives = handlers
                        .iter()
                        .map(|_| branch(&mut scopes, scope))
                        .collect::<Vec<_>>();
                    let mut all = vec![ok];
                    all.extend(&alternatives);
                    push(&mut stack, final_body, scope);
                    stack.push(Task::Join(all, scope));
                    for (nodes, id) in handlers.iter().zip(alternatives).rev() {
                        push(&mut stack, nodes, id);
                    }
                    push(&mut stack, success, ok);
                    push(&mut stack, body, ok);
                }
                Node::Definition { id, name, header } => {
                    let p = &scopes[scope];
                    pending.push((
                        *id,
                        if p.enclosing.is_some() {
                            scope
                        } else {
                            p.lexical.unwrap_or(scope)
                        },
                    ));
                    if let Some(name) = name {
                        stack.push(Task::BindDefinition(name, *id, scope));
                    }
                    push(&mut stack, header, scope);
                }
                Node::Class { name, header, body } => {
                    stack.push(Task::ClassBody(name, body, scope));
                    push(&mut stack, header, scope);
                }
                Node::Comprehension(nodes) => {
                    let p = &scopes[scope];
                    let enclosing = if p.enclosing.is_some() {
                        scope
                    } else {
                        p.lexical.unwrap_or(scope)
                    };
                    let child = Frame {
                        state: Scope {
                            imports: p.state.imports.clone(),
                            definitions: p.state.definitions.clone(),
                            literals: p.state.literals.clone(),
                            enclosing: true,
                            ..Scope::default()
                        },
                        lexical: None,
                        enclosing: Some(enclosing),
                    };
                    let id = scopes.len();
                    scopes.push(child);
                    push(&mut stack, nodes, id);
                }
                Node::Call {
                    name,
                    positional,
                    keywords,
                } => {
                    let state = &scopes[scope].state;
                    if let Some(ids) = state.definitions.get(name) {
                        for id in ids {
                            let Ok(id) = id.parse::<usize>() else {
                                out.incomplete = true;
                                continue;
                            };
                            let Some(f) = functions.get(&id) else {
                                out.incomplete = true;
                                continue;
                            };
                            let po = f
                                .positional_only
                                .iter()
                                .map(String::as_str)
                                .collect::<Vec<_>>();
                            let regular = f.regular.iter().map(String::as_str).collect::<Vec<_>>();
                            let ko = f
                                .keyword_only
                                .iter()
                                .map(String::as_str)
                                .collect::<Vec<_>>();
                            let arguments = argument_literals(
                                &Parameters {
                                    positional_only: &po,
                                    regular: &regular,
                                    keyword_only: &ko,
                                },
                                positional,
                                keywords,
                                &state.literals,
                                &f.used,
                            );
                            contexts.observe(id, state, &f.used, arguments);
                        }
                    }
                }
                Node::Access {
                    candidate,
                    children,
                } => {
                    push(&mut stack, children, scope);
                    let state = &scopes[scope].state;
                    if let Some((line, expr)) = key(candidate, &state.imports) {
                        let values = literal_keys(expr, &state.literals);
                        if !values.is_empty() && values.iter().all(|v| credential(v)) {
                            out.lines.insert(*line);
                        }
                    }
                }
            },
        }
    }
    out.incomplete |= contexts.incomplete;
    out
}

#[cfg(test)]
#[path = "python_engine_budget_tests.rs"]
mod budget_tests;
