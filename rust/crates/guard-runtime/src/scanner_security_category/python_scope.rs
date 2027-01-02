//! Exact branch/deferred scope binding operations for static source analysis.
use std::collections::{BTreeMap, BTreeSet};

pub type Bindings = BTreeMap<String, BTreeSet<String>>;
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    pub imports: Bindings,
    pub definitions: Bindings,
    pub literals: Bindings,
    pub captures: BTreeSet<String>,
    pub enclosing: bool,
}
impl Scope {
    pub fn forget(&mut self, name: &str) {
        if self.enclosing {
            self.captures.insert(name.to_owned());
        }
        self.imports.remove(name);
        self.definitions.remove(name);
        self.literals.remove(name);
    }
    pub fn deferred(&self, overlays: &[Scope]) -> (Bindings, Bindings) {
        let mut imports = self.imports.clone();
        let mut literals = self.literals.clone();
        for overlay in overlays {
            for name in &overlay.captures {
                imports.remove(name);
                literals.remove(name);
                if let Some(value) = overlay.imports.get(name) {
                    imports.insert(name.clone(), value.clone());
                }
                if let Some(value) = overlay.literals.get(name) {
                    literals.insert(name.clone(), value.clone());
                }
            }
        }
        (imports, literals)
    }
    pub fn replace_bindings(&mut self, source: Scope) {
        self.imports = source.imports;
        self.definitions = source.definitions;
        self.literals = source.literals;
    }
    /// Incremental branch join: imports/definitions union and literal
    /// intersection with a monotonic cap. An absent or over-cap literal
    /// cannot be reintroduced by later alternatives.
    pub fn merge_branch(&mut self, alternative: &Scope) {
        for (k, v) in &alternative.imports {
            self.imports
                .entry(k.clone())
                .or_default()
                .extend(v.iter().cloned());
        }
        for (k, v) in &alternative.definitions {
            self.definitions
                .entry(k.clone())
                .or_default()
                .extend(v.iter().cloned());
        }
        self.literals.retain(|name, values| {
            let Some(other) = alternative.literals.get(name) else {
                return false;
            };
            values.extend(other.iter().cloned());
            values.len() <= 8
        });
    }
    pub fn join(&mut self, branches: &[Scope]) -> Option<()> {
        let (first, alternatives) = branches.split_first()?;
        self.imports = first.imports.clone();
        self.definitions = first.definitions.clone();
        self.literals = first.literals.clone();
        for alternative in alternatives {
            self.merge_branch(alternative);
        }
        Some(())
    }
}
#[test]
fn forgotten_literals_do_not_reappear_after_branch() {
    let mut a = Scope::default();
    a.literals
        .insert("x".into(), BTreeSet::from(["synthetic".into()]));
    let mut b = a.clone();
    b.forget("x");
    let mut joined = Scope::default();
    joined.join(&[a, b]).unwrap();
    assert!(!joined.literals.contains_key("x"));
}

#[test]
fn incremental_join_matches_nested_join_at_literal_cap() {
    let arms = (0..12)
        .map(|i| {
            let mut state = Scope::default();
            state
                .literals
                .insert("key".into(), BTreeSet::from([format!("fixture-{i}")]));
            state
                .imports
                .insert("alias".into(), BTreeSet::from([format!("import-{i}")]));
            state
        })
        .collect::<Vec<_>>();
    let mut nested = arms.last().unwrap().clone();
    for arm in arms[..arms.len() - 1].iter().rev() {
        let mut joined = Scope::default();
        joined.join(&[arm.clone(), nested]).unwrap();
        nested = joined;
    }
    let mut incremental = arms[0].clone();
    for arm in &arms[1..] {
        incremental.merge_branch(arm);
    }
    assert_eq!(nested, incremental);
    assert!(!incremental.literals.contains_key("key"));
    assert_eq!(incremental.imports["alias"].len(), 12);
}
