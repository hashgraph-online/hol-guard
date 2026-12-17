//! Inspect only the bounded ownership header on the answer reader. The
//! variable-size fields stay opaque until the ordered writer drains them.

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Edge {
    Pre,
    Post,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    kind: Edge,
    has_receipt: bool,
    receipt_recorded: bool,
    has_activity: bool,
    activity_recorded: bool,
}

// Return a replacement method prefix and the unchanged field bytes. This
// keeps queue accounting identical to the earlier method-based protocol.
pub(super) fn submission(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let Some(raw) = body.strip_prefix(br#"{"edge":"#) else {
        return Some((b"", body));
    };
    let header = &raw[..raw.len().min(160)];
    let end = header.iter().position(|byte| *byte == b'}')? + 1;
    let owner: Ownership = serde_json::from_slice(&header[..end]).ok()?;
    if (!owner.has_receipt || owner.receipt_recorded)
        && (!owner.has_activity || owner.activity_recorded)
    {
        return None;
    }
    let fields = &raw[end..];
    if !fields.starts_with(br#","fields":{"#) {
        return None;
    }
    let method: &[u8] = match owner.kind {
        Edge::Pre => br#"{"method":"submit_hook_edge_evidence""#,
        Edge::Post => br#"{"method":"submit_post_tool_edge_evidence""#,
    };
    Some((method, fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_filters_settled_edges_without_parsing_the_payload() {
        for (kind, method) in [
            ("pre", "submit_hook_edge_evidence"),
            ("post", "submit_post_tool_edge_evidence"),
        ] {
            for receipt in [false, true] {
                for activity in [false, true] {
                    let frame = format!(
                        r#"{{"edge":{{"kind":"{kind}","has_receipt":true,"receipt_recorded":{receipt},"has_activity":true,"activity_recorded":{activity}}},"fields":{{"payload":"opaque"}}}}"#
                    );
                    let result = submission(frame.as_bytes());
                    if receipt && activity {
                        assert!(result.is_none());
                        continue;
                    }
                    let (prefix, fields) = result.unwrap();
                    assert_eq!(fields, br#","fields":{"payload":"opaque"}}"#);
                    assert_eq!(
                        [prefix, fields].concat(),
                        format!(r#"{{"method":"{method}","fields":{{"payload":"opaque"}}}}"#)
                            .as_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn incomplete_ownership_cannot_authorize_delivery() {
        assert!(
            submission(br#"{"edge":{"kind":"post","has_receipt":true},"fields":{}}"#).is_none()
        );
        assert!(submission(br#"{"edge":{"kind":"pre","has_receipt":true,"receipt_recorded":"false","has_activity":false,"activity_recorded":false},"fields":{}}"#).is_none());
    }
}
