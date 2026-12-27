//! Planner selection for the native sink and installed compatibility clients.
//! A classification can have several true flags, for example Bun inline
//! evaluation is also a tool invocation. The selected planner determines
//! which receipt the sink must verify after preparation.

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Eval,
    Vitest,
    NodeTest,
    Git,
    Pytest,
    NodeTool,
    Package,
}

const ROUTES: [(&str, Kind); 6] = [
    ("package_test", Kind::Package),
    ("inline_eval", Kind::Eval),
    ("node_tool", Kind::NodeTool),
    ("git", Kind::Git),
    ("vitest", Kind::Vitest),
    ("node_test", Kind::NodeTest),
];

const FALLBACK: (&str, Kind) = ("pytest", Kind::Pytest);

#[cfg(any(unix, test))]
pub(crate) fn select(flags: &Value) -> Option<Kind> {
    if flags.as_object()?.len() != ROUTES.len() {
        return None;
    }
    let mut selected = None;
    for (name, kind) in ROUTES {
        if flags.get(name)?.as_bool()? {
            selected.get_or_insert(kind);
        }
    }
    Some(selected.unwrap_or(FALLBACK.1))
}

pub(crate) fn plan() -> Value {
    json!({
        "order": ROUTES.map(|(name, _)| name),
        "resolved": ROUTES.iter().filter_map(|(name, kind)| (*kind != Kind::Package).then_some(name)).collect::<Vec<_>>(),
        "fallback": FALLBACK.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_never_hides_a_partial_or_malformed_classification() {
        let mut flags = json!({
            "package_test": false, "inline_eval": true, "node_tool": true,
            "git": false, "vitest": true, "node_test": false
        });
        assert_eq!(select(&flags), Some(Kind::Eval));
        flags["inline_eval"] = json!(false);
        assert_eq!(select(&flags), Some(Kind::NodeTool));
        flags["package_test"] = json!(true);
        assert_eq!(select(&flags), Some(Kind::Package));
        flags["node_test"] = json!(0);
        assert_eq!(select(&flags), None);
        flags.as_object_mut().unwrap().remove("node_test");
        assert_eq!(select(&flags), None);
    }
}
