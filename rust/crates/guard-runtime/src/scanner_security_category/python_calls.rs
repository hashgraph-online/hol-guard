//! Bounded deferred call observations from static, normalized syntax facts.
use super::{
    python_arguments::NameMembership,
    python_scope::{Bindings, Scope},
};
use std::collections::{BTreeMap, BTreeSet};

const MAX_CALL_STATES: usize = 16;
const MAX_EXTRA_BODY_VISITS: usize = 64;
type Context = (Bindings, Bindings, Bindings);

pub struct DeferredCalls {
    called: BTreeMap<usize, Vec<Context>>,
    extra_body_visits: usize,
    pub incomplete: bool,
}
impl Default for DeferredCalls {
    fn default() -> Self {
        Self {
            called: BTreeMap::new(),
            extra_body_visits: MAX_EXTRA_BODY_VISITS,
            incomplete: false,
        }
    }
}
impl DeferredCalls {
    pub fn observe(
        &mut self,
        id: usize,
        scope: &Scope,
        names: &impl NameMembership,
        arguments: Bindings,
    ) {
        let subset = |bindings: &Bindings| {
            bindings
                .iter()
                .filter(|(name, _)| names.contains_name(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        };
        let context = (subset(&scope.imports), subset(&scope.literals), arguments);
        let states = self.called.entry(id).or_default();
        if !states.contains(&context) {
            if states.len() < MAX_CALL_STATES {
                states.push(context);
            } else {
                self.incomplete = true;
            }
        }
    }
    pub fn drain(
        &mut self,
        id: usize,
        base: (Bindings, Bindings),
        locals: &BTreeSet<String>,
    ) -> Vec<Scope> {
        let mut states = self.called.remove(&id).unwrap_or_default();
        if states.is_empty() {
            states.push((base.0, base.1, Bindings::new()));
        }
        if states.len() > self.extra_body_visits + 1 {
            self.incomplete = true;
        }
        states.truncate(self.extra_body_visits + 1);
        self.extra_body_visits -= states.len() - 1;
        states
            .into_iter()
            .map(|(imports, literals, arguments)| {
                let mut state = Scope {
                    imports,
                    literals,
                    ..Scope::default()
                };
                for local in locals {
                    state.forget(local);
                }
                state.literals.extend(arguments);
                state
            })
            .collect()
    }
}

#[test]
fn contexts_deduplicate_and_preserve_global_and_local_budget() {
    let mut contexts = DeferredCalls::default();
    let names = BTreeSet::from(["visible".to_owned()]);
    for id in 0..6 {
        for number in 0..17 {
            let scope = Scope {
                literals: Bindings::from([
                    ("visible".into(), BTreeSet::from([number.to_string()])),
                    ("hidden".into(), BTreeSet::from(["ignored".into()])),
                ]),
                ..Scope::default()
            };
            contexts.observe(id, &scope, &names, Bindings::new());
            contexts.observe(id, &scope, &names, Bindings::new());
        }
    }
    assert!(contexts.incomplete);
    let empty = Bindings::new();
    let base = (empty.clone(), empty.clone());
    for id in 0..4 {
        assert_eq!(contexts.drain(id, base.clone(), &BTreeSet::new()).len(), 16);
    }
    let last = contexts.drain(4, base.clone(), &names);
    assert_eq!(last.len(), 5);
    assert!(last.iter().all(|s| s.literals.is_empty()));
    assert_eq!(contexts.drain(5, base, &names).len(), 1);
}
