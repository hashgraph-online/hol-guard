use super::*;
use crate::agent_network_local::broker::membership_outbox::read_receipt;

#[test]
fn limited_send_recovers_a_lost_response_without_spending_another_approval() {
    let Fixture {
        home,
        binding,
        envelope,
        ..
    } = setup();
    for status in [429, 503] {
        let result = dispatch_context_enabled(
            home.path(),
            || Ok(4),
            &binding,
            |_, _| Ok(None),
            |_, entry| {
                assert_eq!(entry.envelope, envelope);
                Err(delivery_error((status, json!({"message":"private"}))))
            },
        );
        assert_eq!(
            result,
            Err(if status == 429 {
                "network_context_rate_limited"
            } else {
                "network_context_delivery_pending"
            })
        );
        let pending = pending_sends(&load(home.path()), &envelope.network_id);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["can_cancel"], false);
    }
    let receipt = json!({"ciphertext":true,"messageId":envelope.message_id,"state":"accepted"});
    let result = dispatch_context_enabled(
        home.path(),
        || panic!("checking a receipt does not spend an approval"),
        &binding,
        |_, _| {
            Ok(Some(
                read_receipt(receipt.to_string().as_bytes(), &envelope.message_id).unwrap(),
            ))
        },
        |_, _| panic!("already accepted"),
    )
    .unwrap();
    assert_eq!(result["state"], "accepted");
}
