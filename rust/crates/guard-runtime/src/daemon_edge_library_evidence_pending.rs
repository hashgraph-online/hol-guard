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
fn check_pending(
    activity: &[u8],
    receipt_recorded: bool,
    activity_recorded: bool,
) -> Result<bool, ()> {
    if activity.starts_with(b"{") {
        return if activity_recorded { Err(()) } else { Ok(true) };
    }
    let receipt = activity.strip_prefix(br#"null,"receipt":"#).ok_or(())?;
    if receipt.starts_with(b"{") {
        return Ok(!receipt_recorded);
    }
    if receipt.starts_with(b"null") {
        return Ok(false);
    }
    Err(())
}

/// The method prefix and original field bytes of a queued submission.
type Submission<'a> = (&'a [u8], &'a [u8]);

// Keep field bytes unchanged for the native writer and library recovery.
// Only the method prefix counts towards queue capacity alongside the fields.
pub(super) fn submission(body: &[u8]) -> Result<Option<Submission<'_>>, ()> {
    let Some(raw) = body.strip_prefix(br#"{"edge":"#) else {
        // Earlier library hosts send complete method submissions. A frame
        // that names no supported method is not a settled empty frame.
        return if [PRE, POST, br#"{"method":"submit_post_tool_activity""#]
            .iter()
            .any(|method| body.starts_with(method))
        {
            Ok(Some((b"", body)))
        } else {
            Err(())
        };
    };
    if let Some(fields) = raw.strip_prefix(br#""pre""#) {
        let flags = fields
            .strip_prefix(br#","fields":{"receipt_recorded":"#)
            .ok_or(())?;
        let (receipt_recorded, rest) = flag(flags).ok_or(())?;
        let (activity_recorded, rest) =
            flag(rest.strip_prefix(br#""activity_recorded":"#).ok_or(())?).ok_or(())?;
        let activity = rest.strip_prefix(br#""activity":"#).ok_or(())?;
        check_pending(activity, receipt_recorded, activity_recorded)
            .map(|pending| pending.then_some((PRE, fields)))
    } else {
        let fields = raw.strip_prefix(br#""post""#).ok_or(())?;
        let payload = fields.strip_prefix(br#","fields":{"payload":"#).ok_or(())?;
        check_pending(payload, false, false).map(|pending| pending.then_some((POST, fields)))
    }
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
                            Ok(expected.then_some((PRE, fields.as_bytes())))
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
                Ok(expected.then_some((POST, fields.as_bytes())))
            );
        }
    }

    #[test]
    fn ownership_is_bounded_and_rejects_unknown_headers() {
        let frame = br#"{"edge":"post","fields":{"payload":{"opaque":"#;
        assert_eq!(submission(frame).unwrap().unwrap().0, POST);
        assert!(submission(br#"{"edge":"pre","fields":{"receipt_recorded":"false"}}"#).is_err());
        assert!(submission(br#"{"edge":"unknown","fields":{}}"#).is_err());
        let method = br#"{"method":"submit_post_tool_activity","fields":{}}"#;
        assert_eq!(submission(method), Ok(Some((&b""[..], &method[..]))));
    }
}
