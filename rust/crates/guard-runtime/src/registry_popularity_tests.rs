//! The popularity half of the package review rule, against recorded npm
//! download-count answers. A widely used npm package with no risk finding
//! may continue; a little-used one, one with a risk finding, and any package
//! whose count cannot be read keep the review.

use std::path::Path;

use guard_command::supply_chain_package_eval::{
    popular_watched_npm_package, POPULAR_WEEKLY_DOWNLOADS,
};
use serde_json::{json, Map, Value};

use crate::package_authority_op::ResidentEvalDeps;

const DOWNLOADS: &str = "https://api.npmjs.org/downloads/point/last-week/";

fn object(value: Value) -> Map<String, Value> {
    value.as_object().expect("object").clone()
}

fn watched(reasons: Value) -> Map<String, Value> {
    object(json!({"name": "zod", "decision": "monitor", "reasons": reasons}))
}

fn unknown() -> Map<String, Value> {
    watched(json!([{"code": "no_cached_match", "severity": "unknown"}]))
}

fn target(name: &str) -> Map<String, Value> {
    object(json!({"name": name, "ecosystem": "npm", "raw_spec": name}))
}

fn popular(fixtures: Value, target: &Map<String, Value>, package: &Map<String, Value>) -> bool {
    let holder = ResidentEvalDeps::new(
        Path::new("/nonexistent/guard.db"),
        Path::new("/nonexistent"),
    )
    .with_registry_metadata_override(fixtures.as_object().cloned());
    popular_watched_npm_package(&holder.as_deps(), target, package)
}

fn count(name: &str, downloads: u64) -> Value {
    json!({ format!("{DOWNLOADS}{name}"): {"downloads": downloads, "package": name} })
}

#[test]
fn a_widely_used_package_with_no_finding_may_continue() {
    assert!(popular(
        count("zod", 477_413_943),
        &target("zod"),
        &unknown()
    ));
    assert!(popular(
        count("zod", POPULAR_WEEKLY_DOWNLOADS),
        &target("zod"),
        &unknown()
    ));
}

#[test]
fn a_scoped_package_is_counted_under_its_encoded_name() {
    let fixtures = json!({
        format!("{DOWNLOADS}%40babel%2Fcore"): {"downloads": 287_618_808, "package": "@babel/core"}
    });
    let scoped = object(json!({
        "name": "core", "namespace": "@babel", "ecosystem": "npm", "raw_spec": "@babel/core"
    }));
    assert!(popular(fixtures, &scoped, &unknown()));
}

#[test]
fn a_little_used_package_keeps_its_review() {
    assert!(!popular(
        count("zod", POPULAR_WEEKLY_DOWNLOADS - 1),
        &target("zod"),
        &unknown()
    ));
    assert!(!popular(count("zodd", 12), &target("zodd"), &unknown()));
}

#[test]
fn a_risk_finding_keeps_the_review_whatever_the_downloads() {
    for code in [
        "advisory",
        "runtime_known_vulnerable",
        "known_malware",
        "git_dependency_source",
    ] {
        let package = watched(json!([
            {"code": "no_cached_match", "severity": "unknown"},
            {"code": code, "severity": "high"}
        ]));
        assert!(
            !popular(count("zod", 477_413_943), &target("zod"), &package),
            "{code}"
        );
    }
    let mut asked = unknown();
    asked.insert("decision".to_owned(), json!("ask"));
    assert!(!popular(count("zod", 477_413_943), &target("zod"), &asked));
}

#[test]
fn empty_or_malformed_reasons_do_not_prove_an_unknown_package() {
    for reasons in [
        json!([]),
        json!(null),
        json!([null]),
        json!([{"code": "no_cached_match"}, "invalid"]),
    ] {
        assert!(!popular(
            count("zod", 477_413_943),
            &target("zod"),
            &watched(reasons)
        ));
    }
}

#[test]
fn an_unreadable_count_keeps_the_review() {
    for fixtures in [
        json!({}),
        json!({ format!("{DOWNLOADS}zod"): {"error": "package zod not found"} }),
        json!({ format!("{DOWNLOADS}zod"): {"downloads": "many", "package": "zod"} }),
        json!({ format!("{DOWNLOADS}zod"): {"downloads": 477_413_943, "package": "react"} }),
    ] {
        assert!(
            !popular(fixtures.clone(), &target("zod"), &unknown()),
            "{fixtures}"
        );
    }
}

#[test]
fn only_a_plain_npm_registry_install_is_counted() {
    let fixtures = count("zod", 477_413_943);
    let pypi = object(json!({"name": "zod", "ecosystem": "pypi", "raw_spec": "zod"}));
    let git = object(json!({
        "name": "zod", "ecosystem": "npm", "raw_spec": "github:colinhacks/zod",
        "source_url": "git+https://github.com/colinhacks/zod.git"
    }));
    assert!(!popular(fixtures.clone(), &pypi, &unknown()));
    assert!(!popular(fixtures, &git, &unknown()));
}
