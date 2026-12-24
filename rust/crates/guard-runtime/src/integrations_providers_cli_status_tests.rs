//! The status text of one provider.

use serde_json::json;

use super::super::render;
use super::PROVIDER;

#[test]
fn status_shows_settings_and_the_week_of_noise() {
    let answer = json!({
        "summary": {"id": PROVIDER, "state": "connected", "verified": false, "capabilities": []},
        "shares": ["origin"], "last_verified_at_ms": 1_764_892_800_000_i64,
        "settings": [{"capability": "browser.download", "effect": "observe", "require_fresh_check": true}],
        "noise": {"reviews": 4, "allowed_through": 1, "blocks": 2, "would_have_reviewed": 3,
                  "quieted_reason_codes": {"zeta": 1, "alpha": 2}},
        "comparisons": [
            {"capability": "browser.download", "compared": 7, "agreed": 5, "provider_only": 1,
             "guard_only": 1, "needed": 20},
            {"capability": "browser.origin-reputation", "compared": 20, "agreed": 20,
             "provider_only": 0, "guard_only": 0, "needed": 20},
        ],
    });
    let text = render::detail(answer.as_object().expect("object"));
    assert_eq!(
        text,
        "provider.exampleshield  connected  unverified  no capabilities\n  \
         Shares: origin\n  Opt-in facts shared: none\n  \
         browser.download: observe, fresh check required\n  \
         Key last verified: 2025-12-05 00:00:00 UTC\n  \
         Trial of browser.download: 7 of 20 needed before it can ask; 5 agreed with Guard, \
         1 would add a question, 1 it missed\n  \
         Trial of browser.origin-reputation: 20 compared, it can be set to ask; \
         20 agreed with Guard, 0 would add a question, 0 it missed\n  \
         Last 7 days: 4 reviews (1 allowed through), 2 blocks, 3 held back by observe\n  \
         Quieted to findings: alpha (2), zeta (1)\n"
    );
}
