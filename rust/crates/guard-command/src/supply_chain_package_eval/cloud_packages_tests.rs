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

#[test]
fn only_packages_guard_did_not_allow_are_also_flagged() {
    let packages = [
        cloud_package("blocked", "block"),
        cloud_package("allowed", "allow"),
        cloud_package("review", "ask"),
        cloud_package("watched", "monitor"),
        cloud_package("third", "warn"),
    ];
    assert_eq!(also_flagged(&packages), ["review", "watched"]);
    assert!(also_flagged(&packages[..2]).is_empty());
    assert!(also_flagged(&[]).is_empty());
}

fn fix(request: Value, package: Value) -> Option<String> {
    fix_command_in(request.as_object().unwrap(), package.as_object().unwrap())
}

#[test]
fn the_fix_falls_back_to_the_request_for_the_package_manager() {
    let python = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    let uv = |command: &str| json!({"packageManager": "uv", "redactedCommand": command});
    assert_eq!(
        fix(uv("uv pip install example"), python.clone()).as_deref(),
        Some("uv pip install example==2.0")
    );
    assert_eq!(
        fix(uv("uv add example"), python.clone()).as_deref(),
        Some("uv add example==2.0")
    );
    assert_eq!(
        fix(json!({}), python).as_deref(),
        Some("pip install example==2.0")
    );
}

#[test]
fn a_package_that_names_its_own_manager_keeps_it() {
    let package = json!({
        "ecosystem": "npm",
        "name": "example",
        "recommendedFixVersion": "2.0.0",
        "packageManager": "yarn",
    });
    assert_eq!(
        fix(json!({"packageManager": "pnpm"}), package).as_deref(),
        Some("yarn add example@2.0.0")
    );
}

#[test]
fn the_uv_fix_follows_the_command_that_named_the_package() {
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    for (command, expected) in [
        ("uv --quiet pip install example", "uv pip install"),
        ("uv --directory app pip install example", "uv pip install"),
        ("uv add safe ; uv pip install example", "uv pip install"),
        ("uv pip install safe ; uv add Example>=1", "uv add"),
        ("uv pip install -r requirements.txt", "uv pip install"),
        (
            "uv add other ; uv pip install -r requirements.txt",
            "uv pip install",
        ),
        (
            "uv pip install example --config-setting 'key=a ; b'",
            "uv pip install",
        ),
        ("uv add pip", "uv add"),
        ("uv --cache-dir run pip install example", "uv pip install"),
        ("uv add example", "uv add"),
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(
            fix(request, package.clone()),
            Some(format!("{expected} example==2.0")),
            "{command}"
        );
    }
}

#[test]
fn the_uv_fix_matches_requested_packages_not_other_words() {
    let fix_for = |name: &str, command: &str| {
        fix(
            json!({"packageManager": "uv", "redactedCommand": command}),
            json!({"ecosystem": "pypi", "name": name, "recommendedFixVersion": "2.0"}),
        )
    };
    assert_eq!(
        fix_for("uv", "uv pip install uv ; uv add example").as_deref(),
        Some("uv pip install uv==2.0")
    );
    assert_eq!(
        fix_for("foo-bar", "uv add foo__bar ; uv pip install example").as_deref(),
        Some("uv add foo-bar==2.0")
    );
}

#[test]
fn an_ambiguous_uv_verb_does_not_suggest_a_project_edit() {
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    for command in [
        "uv --cache-dir add pip install example",
        "uv --cache-dir add add example",
        "uv --cache-dir pip pip install example",
        "uv --cache-dir sync pip install example",
        "uv --config-file add pip install example",
        "uv --unknown pip install example",
        "uv --cache-dir",
        "uv --cache-dir --quiet pip install example",
        "uv --cache-dir= pip install example",
        "uv pip install 'example",
        "uv sync",
        "uv add example ; uv pip install example",
        "uv add",
        "uv pip install",
        "uv add example --cache-dir",
        "uv pip install example --config-setting",
        "uv add --config-setting ';' example",
        "uv pip install example --config-setting=",
        "",
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(fix(request, package.clone()), None, "{command}");
    }
    for command in [
        "uv --cache-dir run pip install example",
        "uv --cache-dir=add pip install example",
        "uv --config-file=sync pip install example",
        "uv --quiet pip install example",
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(
            fix(request, package.clone()).as_deref(),
            Some("uv pip install example==2.0"),
            "{command}"
        );
    }
}

#[test]
fn a_separate_named_install_survives_finite_uv_clauses() {
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    for (command, expected) in [
        ("uv sync ; uv pip install example", "uv pip install"),
        ("uv pip install example ; uv run pytest", "uv pip install"),
        ("uv pip list ; uv add example", "uv add"),
        ("uv pip freeze ; uv pip install example", "uv pip install"),
        ("uv pip check ; uv add example", "uv add"),
        (
            "uv sync ; uv --offline pip install example",
            "uv --offline pip install",
        ),
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(
            fix(request, package.clone()),
            Some(format!("{expected} example==2.0")),
            "{command}"
        );
    }
    for command in [
        "uv sync ; uv pip install -r requirements.txt",
        "uv run pytest ; uv add other",
        "uv pip list ; uv pip install -r requirements.txt",
        "uv pip install example ; uv run",
        "uv run --with example pytest ; uv pip install example",
        "uv pip list --unknown ; uv add example",
        "uv pip install example ; uv run pip install other",
        "uv --cache-dir add pip install example ; uv pip install example",
        "uv --unknown sync ; uv add example",
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(fix(request, package.clone()), None, "{command}");
    }
}

#[test]
fn uv_fix_keeps_the_named_installs_cache_and_network_flags() {
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    for (command, expected) in [
        (
            "uv --offline pip install example",
            "uv --offline pip install",
        ),
        ("uv --no-cache add example", "uv --no-cache add"),
        (
            "uv --no-cache --offline pip install example",
            "uv --no-cache --offline pip install",
        ),
        (
            "uv --offline --no-cache --offline add example",
            "uv --offline --no-cache add",
        ),
        (
            "uv --no-cache --offline --no-cache pip install example",
            "uv --no-cache --offline pip install",
        ),
        (
            "uv --offline --no-cache add example ; uv --no-cache --offline add example",
            "uv --offline --no-cache add",
        ),
        (
            "uv --no-cache --offline pip install example ; uv --offline --no-cache --offline pip install example",
            "uv --no-cache --offline pip install",
        ),
        (
            "uv --offline pip install other ; uv pip install example",
            "uv pip install",
        ),
        (
            "uv pip install other ; uv --offline --no-cache add example",
            "uv --offline --no-cache add",
        ),
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(
            fix(request, package.clone()),
            Some(format!("{expected} example==2.0")),
            "{command}"
        );
    }
    for command in [
        "uv --offline pip install -r requirements.txt",
        "uv --offline pip install example ; uv pip install example",
        "uv --offline --no-cache pip install example ; uv --offline pip install example",
        "uv --offline pip install example ; uv --no-cache pip install example",
        "uv --offline add example ; uv --offline pip install example",
        "uv pip install example --offline",
        "uv --offline pip install example --no-cache",
        "uv --offline=1 pip install example",
        "uv pip install example -n",
        "uv --cache-dir --offline pip install example",
    ] {
        let request = json!({"packageManager": "uv", "redactedCommand": command});
        assert_eq!(fix(request, package.clone()), None, "{command}");
    }
}
