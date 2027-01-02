//! Static argument fact binding; does not call a Python function.
use super::python_literals::{literal_keys, Expr, Literals};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub trait NameMembership {
    fn contains_name(&self, name: &str) -> bool;
}
impl NameMembership for BTreeSet<String> {
    fn contains_name(&self, name: &str) -> bool {
        self.contains(name)
    }
}
pub enum UsedMask {
    Dense(Vec<u8>),
    Sparse(Vec<u32>),
}
pub enum UsedNames {
    Direct(BTreeSet<String>),
    Indexed {
        names: Arc<BTreeMap<String, usize>>,
        mask: Arc<UsedMask>,
    },
}
impl From<BTreeSet<String>> for UsedNames {
    fn from(names: BTreeSet<String>) -> Self {
        Self::Direct(names)
    }
}
impl NameMembership for UsedNames {
    fn contains_name(&self, name: &str) -> bool {
        match self {
            Self::Direct(names) => names.contains(name),
            Self::Indexed { names, mask } => {
                names.get(name).is_some_and(|&i| match mask.as_ref() {
                    UsedMask::Dense(mask) => {
                        mask.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
                    }
                    UsedMask::Sparse(indices) => {
                        u32::try_from(i).is_ok_and(|i| indices.binary_search(&i).is_ok())
                    }
                })
            }
        }
    }
}
pub struct Parameters<'a> {
    pub positional_only: &'a [&'a str],
    pub regular: &'a [&'a str],
    pub keyword_only: &'a [&'a str],
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Argument {
    Value(Expr),
    Starred,
}
pub fn argument_literals(
    params: &Parameters<'_>,
    positional: &[Argument],
    keywords: &[(Option<String>, Expr)],
    literals: &Literals,
    used: &impl NameMembership,
) -> Literals {
    let mut passed: BTreeMap<&str, &Expr> = BTreeMap::new();
    for (param, value) in params
        .positional_only
        .iter()
        .chain(params.regular)
        .zip(positional)
    {
        let Argument::Value(value) = value else { break };
        passed.insert(param, value);
    }
    let allowed: BTreeSet<&str> = params
        .regular
        .iter()
        .chain(params.keyword_only)
        .copied()
        .collect();
    for (name, value) in keywords {
        if let Some(name) = name.as_deref() {
            if allowed.contains(name) {
                passed.insert(name, value);
            }
        }
    }
    passed
        .into_iter()
        .filter_map(|(name, value)| {
            if !used.contains_name(name) {
                return None;
            }
            let keys = literal_keys(value, literals);
            (!keys.is_empty()).then(|| (name.to_owned(), keys))
        })
        .collect()
}
#[test]
fn only_known_ordinary_arguments_bind_and_keywords_replace() {
    let params = Parameters {
        positional_only: &["p"],
        regular: &["q"],
        keyword_only: &["k"],
    };
    let args = [
        Argument::Value(Expr::Text("first".into())),
        Argument::Starred,
        Argument::Value(Expr::Text("unbound".into())),
    ];
    let kws = [
        (Some("q".into()), Expr::Text("second".into())),
        (Some("p".into()), Expr::Text("not_keyword".into())),
        (None, Expr::Other),
    ];
    let used = BTreeSet::from(["p".into(), "q".into(), "k".into()]);
    assert_eq!(
        argument_literals(&params, &args, &kws, &Literals::new(), &used),
        Literals::from([
            ("p".into(), BTreeSet::from(["first".into()])),
            ("q".into(), BTreeSet::from(["second".into()]))
        ])
    );
}

#[test]
fn indexed_membership_retains_exact_names_without_expansion() {
    let names = Arc::new(BTreeMap::from([
        ("a".into(), 0),
        ("b".into(), 1),
        ("later".into(), 8),
    ]));
    let mask = Arc::new(UsedMask::Dense(vec![1, 1]));
    let used = UsedNames::Indexed { names, mask };
    assert!(used.contains_name("a"));
    assert!(used.contains_name("later"));
    assert!(!used.contains_name("b"));
    assert!(!used.contains_name("missing"));
}
