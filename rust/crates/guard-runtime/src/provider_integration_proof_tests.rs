use super::ProofLedger;

/// "Forget this device" ends every connect under way, whichever provider it is for.
#[test]
fn a_change_for_every_provider_moves_each_epoch() {
    let mut ledger = ProofLedger::default();
    ledger.advance("example-one");
    let (one, two) = (ledger.epoch("example-one"), ledger.epoch("example-two"));
    ledger.advance_all();
    assert_ne!(ledger.epoch("example-one"), one);
    assert_ne!(ledger.epoch("example-two"), two);
}
