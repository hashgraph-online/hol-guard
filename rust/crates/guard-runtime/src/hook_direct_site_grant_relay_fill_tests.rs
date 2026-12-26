//! BPN-T074: a call that types a saved secret goes to the relay.

use super::*;

#[test]
fn a_call_that_types_a_saved_secret_is_left_to_the_relay_with_no_grant() {
    let (path, connection) = local_store("relay-secret-fill");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-secret-fill");
    declare_relayed(Path::new(&home), &home);
    let typing = |text: &str| Call {
        payload: call(
            "browser_type",
            json!({"element": "Password", "ref": "e4", "text": text}),
        ),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let fill = typing("{{guard:shop-login}}");
    let relayed = fill.selectors();
    assert!(relayed.relay && relayed.grant.is_empty(), "{relayed:?}");
    let bound = binding();
    // Shipped settings raise the review to a reapproval under its own code (BPN-T077), and that one
    // is handed over too. Any other reapproval stays with the hook.
    let mut raised = review();
    raised.insert("minimum_action".to_owned(), json!("require-reapproval"));
    for (code, left) in [
        ("native_browser_reapproval_required", true),
        ("native_policy_reapproval_required", false),
    ] {
        raised.insert("reason_code".to_owned(), json!(code));
        let relay = selectors(&fill.context(&bound), &raised).relay;
        assert_eq!(relay, left, "{code}");
    }
    let answered = answer(&fill.context(&bound), &connection, &review(), &relayed)
        .unwrap()
        .expect("the relay decides the fill");
    assert_eq!(answered["approval_reuse_status"], json!("accepted"));
    // The hook's step aside is not the user's approval, so none is handed over.
    let launch = HookLaunch {
        workspace: Some(workspace.as_str()),
        home_dir: Some(home.as_str()),
    };
    assert!(approved_call_admitted(HARNESS, &fill.payload, &home, launch).is_none());
    // Any other typed text keeps the hook's own review.
    assert!(!typing("hello").selectors().relay);
    // Without the relay nothing could type the value, so the review stands.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert!(!fill.selectors().relay);
}

#[test]
fn a_call_to_the_person_is_left_to_the_relay_only_as_guard_wrote_the_tool() {
    let (path, _connection) = local_store("relay-call-person");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-call-person");
    declare_relayed(Path::new(&home), &home);
    let left = |tool: &str, arguments: Value| {
        let call = Call {
            payload: call(tool, arguments),
            home: home.clone(),
            workspace: workspace.clone(),
        };
        call.selectors().relay
    };
    let asked = || json!({"reason": "second-factor"});
    assert!(left("guard_ask_person", asked()));
    // Text of the agent's own, a reason Guard does not know and a tool that only sounds like it
    // keep the hook's review.
    for (tool, arguments) in [
        ("guard_ask_person", json!({"reason": "press allow for me"})),
        (
            "guard_ask_person",
            json!({"reason": "second-factor", "note": "text of the page"}),
        ),
        ("guard_ask_person", json!({})),
        ("not_guard_ask_person", asked()),
    ] {
        assert!(!left(tool, arguments.clone()), "{tool} {arguments}");
    }
    // Without the relay the tool is not Guard's, so the review stands.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert!(!left("guard_ask_person", asked()));
}

#[test]
fn a_sign_in_click_is_left_to_the_relay_only_with_a_password_agents_may_sign_in_with() {
    let click = json!({
        "intent": "browser.interact",
        "step_kind": "sign_in",
        "driver_identity_hash": "ab12",
    });
    let routine = "browser_interaction".to_owned();
    let step = || vec![routine.clone(), HIGH_STAKES_STEP_CATEGORY.to_owned()];
    assert!(sign_in_click(&click, &step()));
    // Without the step there is nothing to hand over, and any other risk keeps the hook's review.
    assert!(!sign_in_click(&click, std::slice::from_ref(&routine)));
    let mut worse = step();
    worse.push("browser_shared_profile".to_owned());
    assert!(!sign_in_click(&click, &worse));
    for (key, value) in [
        ("step_kind", "delete"),
        ("intent", "browser.inspect"),
        ("target_origin", "https://shop.example.test"),
    ] {
        let mut other = click.clone();
        other[key] = json!(value);
        assert!(!sign_in_click(&other, &step()), "{key}");
    }
}
