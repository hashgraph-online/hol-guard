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
    pub fn join(&mut self, branches: &[Scope]) -> Option<()> {
        let (first, alternatives) = branches.split_first()?;
        self.imports = first.imports.clone();
        self.definitions = first.definitions.clone();
        self.literals = first.literals.clone();
        for alternative in alternatives {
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
