//! Read-only projection for the local extensions inventory CLI.

use serde_json::{json, Value};

use crate::runner_authority_op::KindResult;

use super::selection::{reportable, text_or_empty};

pub(crate) const FEATURE: &str = "fleet-extension-rows-v1";

pub(super) fn project(rows: &[&Value]) -> KindResult {
    let mut rows: Vec<_> = reportable(rows)?
        .into_iter()
        .filter(|row| row.kind == "plugin")
        .collect();
    rows.sort_by(|a, b| {
        (&a.harness, &a.name, a.config_path.as_deref().unwrap_or("")).cmp(&(
            &b.harness,
            &b.name,
            b.config_path.as_deref().unwrap_or(""),
        ))
    });
    let count = rows.len();
    // Keep the same request as the older inventory selector and a compact
    // tuple for the reply. The caller carries the opaque local fact fields
    // at this index without echoing large values through the native transport.
    let items: Vec<_> = rows
        .into_iter()
        .map(|row| {
            json!([
                row.index,
                row.name,
                row.harness,
                text_or_empty(row.row.get("artifact_type")),
                row.config_path,
                row.first_seen_at,
                row.last_seen_at,
            ])
        })
        .collect();
    Ok(json!({ "kind": "extensions", "count": count, "items": items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_extensions_in_cli_order_without_echoing_local_facts() {
        let row = |kind, harness, name, path: Value, present| {
            json!({
                "artifact_type": kind, "harness": harness, "artifact_name": name,
                "config_path": path, "present": present, "artifact_hash": "opaque-hash",
                "first_seen_at": "2026-10-16T12:00:00+00:00",
                "last_seen_at": "2026-10-17T12:00:00.9+00:00",
            })
        };
        let first = row("extension", "gemini", "  demo ", json!("/z"), true);
        let second = row("plugin", "codex", "another", Value::Null, true);
        let earlier_path = row("plugin", "gemini", "demo", json!("/a"), true);
        let duplicate = row("plugin-file", "gemini", "demo", json!("/z"), true);
        let inactive = row("plugin", "codex", "removed", Value::Null, false);
        let skill = row("skill", "codex", "skill", Value::Null, true);
        let answer = project(&[
            &first,
            &second,
            &earlier_path,
            &duplicate,
            &inactive,
            &skill,
        ])
        .unwrap();
        assert_eq!(
            answer,
            json!({
                "kind": "extensions", "count": 3, "items": [
                    [1, "another", "codex", "plugin", null, "2026-10-16T12:00:00Z", "2026-10-17T12:00:00Z"],
                    [2, "demo", "gemini", "plugin", "/a", "2026-10-16T12:00:00Z", "2026-10-17T12:00:00Z"],
                    [0, "demo", "gemini", "extension", "/z", "2026-10-16T12:00:00Z", "2026-10-17T12:00:00Z"],
                ],
            })
        );
        assert_eq!(
            project(&[]).unwrap(),
            json!({"kind": "extensions", "count": 0, "items": []})
        );
        assert!(project(&[&Value::Null]).is_err());
    }
}
