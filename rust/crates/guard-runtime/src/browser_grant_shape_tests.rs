use super::*;

#[test]
fn site_grant_shapes_name_their_scope() {
    let verb = grant_shape(
        "browser-grant:v2:drv:site:od:category:browser_navigation:verb:navigate:profile:isolated",
    );
    assert_eq!(verb.target, "site-verb");
    assert_eq!(verb.driver_identity_hash, Some("drv"));
    assert_eq!(verb.origin_digest, Some("od"));
    assert_eq!(verb.category, Some("browser_navigation"));
    assert_eq!(verb.verb, Some("navigate"));
    assert_eq!(verb.profile_mode, Some("isolated"));
    let group = grant_shape("browser-grant:v2:drv:group:gd");
    assert_eq!(group.target, "site-group");
    assert_eq!(group.group_digest, Some("gd"));
    assert_eq!(group.origin_digest, None);
    let session = grant_shape("browser-grant:v2:drv:session:s1:site:d1");
    assert_eq!(session.target, "session-site");
    assert_eq!(session.origin_digest, Some("d1"));
    let reading = grant_shape("browser-grant:v2:drv:session:s1:read:d1");
    assert_eq!(reading.target, "session-site-read");
    assert_eq!(reading.origin_digest, Some("d1"));
    let delegated = grant_shape("browser-grant:v2:drv:session:s1:delegate:d1");
    assert_eq!(delegated.target, "session-site-delegate");
    assert_eq!(delegated.origin_digest, Some("d1"));
    assert_eq!(grant_shape("browser-grant:v2:drv:site:od").target, "site");
    assert_eq!(
        grant_shape("browser-grant:v2:drv:site:od:category:c:verb:v").target,
        "unknown"
    );
}

#[test]
fn deny_selectors_name_a_site_or_a_group() {
    let site = grant_shape("browser-deny:v1:site:od");
    assert_eq!(site.target, "deny-site");
    assert_eq!(site.origin_digest, Some("od"));
    let group = grant_shape("browser-deny:v1:group:gd");
    assert_eq!(group.target, "deny-site-group");
    assert_eq!(group.group_digest, Some("gd"));
    assert_eq!(grant_shape("browser-deny:v1:other:x").target, "unknown");
    assert_eq!(grant_shape("browser-deny:v1:site:a:b").target, "unknown");
}

#[test]
fn mcp_grant_shapes_keep_their_targets() {
    assert_eq!(
        grant_shape("mcp-temporary-grant:v1:exact:ff").target,
        "exact"
    );
    let category = grant_shape("mcp-temporary-grant:v1:srv:category:browser_read");
    assert_eq!(category.target, "category");
    assert_eq!(category.server_identity_hash, Some("srv"));
    assert_eq!(
        grant_shape("mcp-temporary-grant:v1:srv:server").target,
        "server"
    );
    assert_eq!(grant_shape("anything").target, "unknown");
}
