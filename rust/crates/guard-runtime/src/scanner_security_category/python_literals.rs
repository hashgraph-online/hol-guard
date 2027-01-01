//! Bounded, non-executing literal evaluator for the scanner's normalized
//! Python syntax observations. Unknown expressions retain unknown values.
use std::collections::{BTreeMap, BTreeSet};
pub type Literals = BTreeMap<String, BTreeSet<String>>;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Expr {
    Text(String),
    Name(String),
    Add(Box<Expr>, Box<Expr>),
    Other,
}
pub fn literal_keys(expr: &Expr, literals: &Literals) -> BTreeSet<String> {
    let mut todo = vec![expr];
    let mut values = BTreeSet::from([String::new()]);
    for _ in 0..64 {
        let Some(part) = todo.pop() else {
            return values;
        };
        let single;
        let suffixes = match part {
            Expr::Add(left, right) => {
                todo.push(right);
                todo.push(left);
                continue;
            }
            Expr::Name(name) => {
                let Some(suffixes) = literals.get(name) else {
                    return BTreeSet::new();
                };
                suffixes
            }
            Expr::Text(text) => {
                single = BTreeSet::from([text.clone()]);
                &single
            }
            Expr::Other => return BTreeSet::new(),
        };
        if suffixes.is_empty()
            || values.len().saturating_mul(suffixes.len()) > 8
            || values
                .iter()
                .map(|v| v.chars().count())
                .max()
                .unwrap_or_default()
                .saturating_add(
                    suffixes
                        .iter()
                        .map(|v| v.chars().count())
                        .max()
                        .unwrap_or_default(),
                )
                > 4096
        {
            return BTreeSet::new();
        }
        values = values
            .iter()
            .flat_map(|prefix| {
                suffixes
                    .iter()
                    .map(move |suffix| format!("{prefix}{suffix}"))
            })
            .collect();
    }
    BTreeSet::new()
}
#[test]
fn refuses_unknown_oversized_and_branch_explosion() {
    let env = BTreeMap::from([("x".into(), (0..5).map(|i| i.to_string()).collect())]);
    let expr = Expr::Add(
        Box::new(Expr::Name("x".into())),
        Box::new(Expr::Name("x".into())),
    );
    assert!(literal_keys(&expr, &env).is_empty());
    assert!(literal_keys(&Expr::Text("α".repeat(4097)), &env).is_empty());
    assert!(literal_keys(&Expr::Other, &env).is_empty());
}
