//! Frame lifetimes for the bounded Python facts traversal. The arena retains
//! only small identity/link metadata after the last consumer releases state.
use super::super::python_scope::{Bindings, Scope};

#[derive(Default)]
pub(super) struct Frame {
    pub(super) state: Scope,
    pub(super) lexical: Option<usize>,
    pub(super) enclosing: Option<usize>,
    pub(super) deferred_pins: usize,
    pub(super) finished: bool,
}

pub(super) fn branch(scopes: &mut Vec<Frame>, parent: usize) -> usize {
    let p = &scopes[parent];
    let child = Frame {
        state: Scope {
            imports: p.state.imports.clone(),
            definitions: p.state.definitions.clone(),
            literals: p.state.literals.clone(),
            ..Scope::default()
        },
        lexical: Some(p.lexical.unwrap_or(parent)),
        ..Frame::default()
    };
    let id = scopes.len();
    scopes.push(child);
    id
}

pub(super) fn pin_deferred(scopes: &mut [Frame], mut id: usize) {
    loop {
        // The number of pending bodies is bounded by normalized facts and the
        // existing body visit budget. A pin retains exactly the enclosing chain.
        scopes[id].deferred_pins += 1;
        let Some(parent) = scopes[id].enclosing else {
            break;
        };
        id = parent;
    }
}

fn release_if_finished(frame: &mut Frame) {
    if frame.finished && frame.deferred_pins == 0 {
        frame.state = Scope::default();
    }
}

pub(super) fn finish(scopes: &mut [Frame], id: usize) {
    let frame = &mut scopes[id];
    frame.finished = true;
    release_if_finished(frame);
}

pub(super) fn consume_deferred(scopes: &mut [Frame], mut id: usize) -> (Bindings, Bindings) {
    let mut overlays = vec![];
    let mut chain = vec![id];
    while let Some(parent) = scopes[id].enclosing {
        overlays.push(scopes[id].state.clone());
        id = parent;
        chain.push(id);
    }
    overlays.reverse();
    let base = scopes[id].state.deferred(&overlays);
    for id in chain {
        let frame = &mut scopes[id];
        frame.deferred_pins -= 1;
        release_if_finished(frame);
    }
    base
}

#[test]
fn completed_scopes_release_only_after_the_final_deferred_consumer() {
    use std::collections::BTreeSet;
    let mut frames = vec![
        Frame::default(),
        Frame {
            enclosing: Some(0),
            ..Frame::default()
        },
    ];
    frames[0]
        .state
        .imports
        .insert("env".into(), BTreeSet::from(["getenv".into()]));
    frames[1]
        .state
        .literals
        .insert("key".into(), BTreeSet::from(["FIXTURE_TOKEN".into()]));
    frames[1].state.captures.insert("key".into());
    pin_deferred(&mut frames, 1);
    pin_deferred(&mut frames, 1);
    finish(&mut frames, 1);
    finish(&mut frames, 0);
    assert!(frames[1].state.literals.contains_key("key"));
    let first = consume_deferred(&mut frames, 1);
    assert!(frames[0].state.imports.contains_key("env"));
    assert!(frames[1].state.literals.contains_key("key"));
    let second = consume_deferred(&mut frames, 1);
    assert_eq!(first, second);
    assert!(second.0.contains_key("env"));
    assert!(second.1.contains_key("key"));
    assert!(frames[0].state.imports.is_empty());
    assert!(frames[1].state.literals.is_empty());
}
