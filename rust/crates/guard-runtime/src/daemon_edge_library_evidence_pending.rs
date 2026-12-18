//! Infer outstanding work from the compact field stream. The host writes
//! nullable activity before receipt, so an object starts pending work and
//! only a literal null needs to be skipped. Never walk a payload here.

const PRE: &[u8] = br#"{"method":"submit_hook_edge_evidence""#;
const POST: &[u8] = br#"{"method":"submit_post_tool_edge_evidence""#;

fn flag(bytes: &[u8]) -> Option<(bool, &[u8])> {
    if let Some(rest) = bytes.strip_prefix(b"true,") {
        Some((true, rest))
    } else {
        Some((false, bytes.strip_prefix(b"false,")?))
    }
}

// A recorded pre-tool receipt still links a pending activity. The post-tool
// wire representation already omits recorded parts and carries no such link.
fn pending(activity: &[u8], receipt_recorded: bool, activity_recorded: bool) -> bool {
    if activity.starts_with(b"{") {
        return !activity_recorded;
    }
    !receipt_recorded && activity.starts_with(br#"null,"receipt":{"#)
}

// Keep field bytes unchanged for the native writer and library recovery.
// Only the method prefix counts towards queue capacity alongside the fields.
pub(super) fn submission(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let Some(raw) = body.strip_prefix(br#"{"edge":"#) else {
        // Earlier library hosts send complete method submissions.
        return Some((b"", body));
    };
    if let Some(fields) = raw.strip_prefix(br#""pre""#) {
        let flags = fields.strip_prefix(br#","fields":{"receipt_recorded":"#)?;
        let (receipt_recorded, rest) = flag(flags)?;
        let (activity_recorded, rest) = flag(rest.strip_prefix(br#""activity_recorded":"#)?)?;
        let activity = rest.strip_prefix(br#""activity":"#)?;
        return pending(activity, receipt_recorded, activity_recorded).then_some((PRE, fields));
    }
    let fields = raw.strip_prefix(br#""post""#)?;
    let payload = fields.strip_prefix(br#","fields":{"payload":"#)?;
    pending(payload, false, false).then_some((POST, fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_tool_links_and_receipt_only_frames_use_the_actual_fields() {
        for recorded in [true, false] {
            for activity_recorded in [true, false] {
                for receipt in ["null", "{}"] {
                    for activity in ["null", "{}"] {
                        if activity_recorded && activity != "null" {
                            continue; // The host omits recorded activity.
                        }
                        let fields = format!(
                            r#","fields":{{"receipt_recorded":{recorded},"activity_recorded":{activity_recorded},"activity":{activity},"receipt":{receipt}}}}}"#
                        );
                        let frame = format!(r#"{{"edge":"pre"{fields}"#);
                        let expected = activity != "null" || (!recorded && receipt != "null");
                        assert_eq!(
                            submission(frame.as_bytes()),
                            expected.then_some((PRE, fields.as_bytes()))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn post_tool_discovery_and_payload_bytes_pass_through_unchanged() {
        for (payload, receipt) in [
            ("{}", "null"),
            ("null", "{}"),
            ("{}", "{}"),
            ("null", "null"),
        ] {
            let fields = format!(
                r#","fields":{{"payload":{payload},"receipt":{receipt},"harness":"codex","discovery_recorded":true}}}}"#
            );
            let frame = format!(r#"{{"edge":"post"{fields}"#);
            let expected = payload != "null" || receipt != "null";
            assert_eq!(
                submission(frame.as_bytes()),
                expected.then_some((POST, fields.as_bytes()))
            );
        }
    }

    #[test]
    fn ownership_is_bounded_and_rejects_unknown_headers() {
        let frame = br#"{"edge":"post","fields":{"payload":{"opaque":"#;
        assert_eq!(submission(frame).unwrap().0, POST);
        assert!(submission(br#"{"edge":"pre","fields":{"receipt_recorded":"false"}}"#).is_none());
        assert!(submission(br#"{"edge":"unknown","fields":{}}"#).is_none());
        let method = br#"{"method":"submit_post_tool_activity","fields":{}}"#;
        assert_eq!(submission(method), Some((&b""[..], &method[..])));
    }
}
