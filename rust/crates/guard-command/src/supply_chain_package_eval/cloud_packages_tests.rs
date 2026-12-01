use serde_json::json;

use super::*;

fn cloud_package(name: &str, decision: &str) -> Map<String, Value> {
    let item = json!({"ecosystem": "npm", "name": name, "version": "1.0.0", "decision": decision});
    package_from_cloud_result(item.as_object().unwrap())
}

fn names(packages: &[Map<String, Value>]) -> Vec<&str> {
    packages
        .iter()
        .map(|package| package["name"].as_str().unwrap())
        .collect()
}

#[test]
fn the_blocking_package_comes_first_even_when_cloud_lists_it_later() {
    // Cloud lists results in name order, so an allowed `@a-scope/...` package
    // sorts before the blocked `@b-scope/...` one that set the decision.
    let mut packages = vec![
        cloud_package("@a-scope/allowed", "allow"),
        cloud_package("@b-scope/blocked", "block"),
        cloud_package("@c-scope/review", "ask"),
    ];
    deciding_packages_first(&mut packages);
    assert_eq!(
        names(&packages),
        ["@b-scope/blocked", "@c-scope/review", "@a-scope/allowed"]
    );
}

#[test]
fn packages_with_the_same_decision_keep_cloud_order() {
    let mut packages = vec![
        cloud_package("first-allowed", "allow"),
        cloud_package("first-blocked", "block"),
        cloud_package("second-allowed", "allow"),
        cloud_package("second-blocked", "block"),
    ];
    deciding_packages_first(&mut packages);
    assert_eq!(
        names(&packages),
        [
            "first-blocked",
            "second-blocked",
            "first-allowed",
            "second-allowed"
        ]
    );
}
