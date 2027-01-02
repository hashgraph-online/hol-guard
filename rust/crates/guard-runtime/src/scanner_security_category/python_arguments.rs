//! Static argument fact binding; does not call a Python function.
use super::python_literals::{literal_keys, Expr, Literals};
use std::collections::{BTreeMap, BTreeSet};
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
    used: &BTreeSet<String>,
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
            if !used.contains(name) {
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
