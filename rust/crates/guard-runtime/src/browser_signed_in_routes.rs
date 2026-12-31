//! The sites agents stay signed in on, in the dashboard's Browser area.
//!
//! | Request | Does |
//! | --- | --- |
//! | `GET /v1/browser/signed-in` | Sites and times. Never a cookie. |
//! | `POST /v1/browser/signed-in/forget` | Removes one with its keychain records. |
//!
//! No route adds a site: only the person's answer after a sign-in does.

use std::path::Path;

use serde_json::{json, Value};

use crate::browser_kept_sites::{self as kept, KeptSite, Vault};
use crate::browser_routes::{error, ok, read_body, RouteAnswer, INVALID_REQUEST};

pub(crate) const SIGNED_IN: &str = "/v1/browser/signed-in";
pub(crate) const FORGET: &str = "/v1/browser/signed-in/forget";
const NOT_FOUND: &str = "browser_signed_in_site_not_found";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!((method, path), ("GET", SIGNED_IN) | ("POST", FORGET))
}

pub(crate) fn answer(
    guard_home: &Path,
    vault: &dyn Vault,
    method: &str,
    path: &str,
    body: &[u8],
) -> RouteAnswer {
    let answer = match (method, path) {
        ("GET", SIGNED_IN) => list(guard_home),
        ("POST", FORGET) => forget(guard_home, vault, body),
        _ => Err(error(404, "not_found")),
    };
    answer.unwrap_or_else(|refused| refused)
}

fn list(guard_home: &Path) -> Result<RouteAnswer, RouteAnswer> {
    let held = kept::sites(guard_home).map_err(|code| error(503, &code))?;
    let rows: Vec<Value> = held.iter().map(row).collect();
    Ok(ok(json!({ "sites": rows })))
}

fn row(held: &KeptSite) -> Value {
    json!({
        "site": held.site,
        "kept_unix": held.kept_unix,
        "used_unix": held.used_unix,
    })
}

fn forget(guard_home: &Path, vault: &dyn Vault, body: &[u8]) -> Result<RouteAnswer, RouteAnswer> {
    let fields = read_body(body)?;
    let site = fields.get("site").and_then(Value::as_str);
    let (Some(site), 1) = (site, fields.len()) else {
        return Err(error(400, INVALID_REQUEST));
    };
    if !kept::forget(vault, guard_home, site).map_err(|code| error(503, &code))? {
        return Err(error(404, NOT_FOUND));
    }
    Ok(ok(json!({ "forgotten": site })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_kept_sites::tests::Drawer;

    #[test]
    fn a_kept_site_is_listed_without_its_cookies_and_forgotten_once() {
        let home = tempfile::tempdir().unwrap();
        let vault = Drawer::default();
        let call = |method: &str, path: &str, body: Value| {
            answer(
                home.path(),
                &vault,
                method,
                path,
                body.to_string().as_bytes(),
            )
        };
        assert_eq!(call("GET", SIGNED_IN, json!({})).body, json!({"sites": []}));
        let cookies =
            [json!({"name": "sid", "value": "planted-value", "domain": ".example-shop.com"})];
        let site = "example-shop.com";
        assert_eq!(
            kept::keep(&vault, home.path(), site, &cookies, true, 1_000),
            Ok(true)
        );
        let listed = call("GET", SIGNED_IN, json!({}));
        assert_eq!(listed.body["sites"][0]["site"], json!(site));
        assert_eq!(listed.body["sites"][0]["kept_unix"], json!(1_000));
        assert!(!listed.body.to_string().contains("planted-value"));
        for wrong in [json!({}), json!({"site": 1}), json!({"site": site, "x": 1})] {
            assert_eq!(call("POST", FORGET, wrong).status, 400);
        }
        assert_eq!(call("POST", FORGET, json!({"site": site})).status, 200);
        assert_eq!(vault.len(), 0);
        assert_eq!(call("POST", FORGET, json!({"site": site})).status, 404);
    }
}
