use guard_contracts::{
    DaemonListFieldV1, DaemonRoutePayloadV1, DaemonSessionClaimsV1, DaemonSessionPayloadV1,
};

use super::{session_authorize, SessionRequest, BROWSER_CONNECT_SURFACE};

fn payload(version: Option<&str>) -> DaemonSessionPayloadV1 {
    DaemonSessionPayloadV1 {
        harness: Some("codex".to_owned()),
        workspace_id: None,
        workspace_id_camel: None,
        location_id: None,
        location_id_camel: None,
        daemon_origin: None,
        daemon_origin_camel: None,
        dashboard_session_nonce: None,
        driver: Some("browser.playwright-mcp".to_owned()),
        version: version.map(str::to_owned),
        managers: DaemonListFieldV1::Absent,
    }
}

fn allowed(claims: &DaemonSessionClaimsV1, version: Option<&str>) -> bool {
    let payload = payload(version);
    let request = SessionRequest {
        method: "POST",
        path: "/v1/browser/drivers/connect",
        claims,
        payload: Some(&payload),
        header_nonce: None,
        request_origin: None,
    };
    matches!(
        session_authorize(&request),
        DaemonRoutePayloadV1::SessionAuthorize { allowed: true, .. }
    )
}

fn link(version: Option<&str>) -> DaemonSessionClaimsV1 {
    DaemonSessionClaimsV1 {
        surface: Some(BROWSER_CONNECT_SURFACE.to_owned()),
        driver: Some("browser.playwright-mcp".to_owned()),
        harness: Some("codex".to_owned()),
        driver_version: version.map(str::to_owned),
        ..Default::default()
    }
}

#[test]
fn a_connect_link_pins_only_the_version_it_named() {
    let pinned = link(Some("1.2.3"));
    assert!(allowed(&pinned, Some("1.2.3")));
    assert!(!allowed(&pinned, Some("1.2.4")));
    assert!(!allowed(&pinned, None));
    // A link without a version connects only the version Guard ships with.
    let shipped = link(None);
    assert!(allowed(&shipped, None));
    assert!(!allowed(&shipped, Some("1.2.3")));
    let own = crate::browser_driver_connect::driver("browser.playwright-mcp").unwrap();
    assert!(allowed(&shipped, Some(own.version())));
    assert!(!allowed(&pinned, Some(own.version())));
}
