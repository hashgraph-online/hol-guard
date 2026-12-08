//! `GET /v1/browser/drivers` (BP-T074): the browser driver profiles this Guard
//! ships, for the Protection Center's Browser area.
//!
//! The answer reads the compiled first-party profiles only. It names each
//! profile, its publisher, its trust class, the profile mode it assumes when a
//! launch says nothing, how many tools it describes, and the digest of the
//! shipped profile file, which is part of every browser grant's driver
//! identity. Nothing here reads the store or changes a decision.

use guard_command::browser_driver_compile::CompiledBrowserDriverV1;
use guard_command::browser_first_party_drivers::{
    first_party_browser_drivers, first_party_profile_digest,
};
use serde_json::{json, Value};

use crate::browser_routes::{ok, RouteAnswer};
use crate::browser_session_store::profile_mode_text;

pub(crate) const DRIVERS: &str = "/v1/browser/drivers";

/// The installed driver profiles, in the order Guard tries them.
pub(crate) fn drivers() -> RouteAnswer {
    let items: Vec<Value> = first_party_browser_drivers()
        .iter()
        .map(driver_item)
        .collect();
    ok(json!({ "drivers": items }))
}

fn driver_item(driver: &CompiledBrowserDriverV1) -> Value {
    json!({
        "id": driver.id,
        "name": driver.name,
        "publisher_name": driver.publisher_name,
        "publisher_verified": driver.publisher_verified,
        "trust_class": driver.trust_class,
        "profile_mode_default": profile_mode_text(driver.profile_mode_default),
        "tool_count": driver.tools.len(),
        "profile_digest": first_party_profile_digest(&driver.id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_every_shipped_profile_without_secrets() {
        let answer = drivers();
        assert_eq!(answer.status, 200);
        let listed = answer.body["drivers"].as_array().expect("drivers list");
        assert_eq!(listed.len(), first_party_browser_drivers().len());
        assert!(!listed.is_empty(), "first-party profiles compile");
        for driver in listed {
            let id = driver["id"].as_str().expect("driver id");
            assert!(id.starts_with("browser."), "{id}");
            assert_eq!(driver["trust_class"], "first-party", "{id}");
            let digest = driver["profile_digest"].as_str().expect("profile digest");
            assert_eq!(digest.len(), 64, "{id}");
            assert!(driver["tool_count"].as_u64().is_some(), "{id}");
        }
    }
}
