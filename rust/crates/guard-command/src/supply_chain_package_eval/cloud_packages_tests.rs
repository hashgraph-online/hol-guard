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
        ("uv add safe ; uv pip install example", "uv pip install"),
        ("uv pip install safe ; uv add Example>=1", "uv add"),
        ("uv pip install -r requirements.txt", "uv pip install"),
        (
            "uv pip install other ; uv pip install -r requirements.txt",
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
        (
            "uv pip install example ; uv sync --locked",
            "uv pip install",
        ),
        (
            "uv sync --locked ; uv pip install example",
            "uv pip install",
        ),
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
        "uv sync --locked ; uv pip install -r requirements.txt",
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

fn assert_uv_example_fix(command: &str, expected_prefix: Option<&str>) {
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    let request = json!({"packageManager": "uv", "redactedCommand": command});
    assert_eq!(
        fix(request, package),
        expected_prefix.map(|prefix| format!("{prefix} example==2.0")),
        "{command}"
    );
}

#[test]
fn uv_fix_does_not_guess_the_origin_of_an_unnamed_dependency() {
    for command in [
        "uv add parent ; uv pip install unrelated",
        "uv pip install unrelated ; uv add parent",
        "uv add other ; uv pip install -r requirements.txt",
    ] {
        assert_uv_example_fix(command, None);
    }
    for (command, expected) in [
        ("uv add parent ; uv add other", "uv add"),
        (
            "uv pip install parent ; uv pip install other",
            "uv pip install",
        ),
    ] {
        assert_uv_example_fix(command, Some(expected));
    }
}

#[test]
fn uv_fix_keeps_quoted_values_when_splitting_clauses() {
    let argv = ["uv", "pip", "install", "example", "--cache-dir", ";"].map(String::from);
    let serialized = crate::package_intent_common::redacted_command(&argv);
    assert_eq!(serialized, "uv pip install example --cache-dir ';'");
    for command in [
        serialized.as_str(),
        "uv --cache-dir ';' pip install example",
        "uv add unrelated ; uv pip install example --cache-dir ';'",
    ] {
        assert_uv_example_fix(command, Some("uv pip install"));
    }
    // Do not reconstruct a value absent from the serialized command.
    assert_uv_example_fix("uv pip install example --cache-dir", None);
}

#[test]
fn uv_fix_omits_unbound_directory_targets() {
    for command in [
        "uv --directory app pip install example",
        "uv --directory=app pip install example",
        "uv pip install example --directory app",
        "uv pip install example --directory=app",
        "uv --offline --directory 'app space' --no-cache add example",
        "uv --directory app pip install example ; uv --directory=app pip install example",
        "uv --directory app pip install example ; uv --directory other pip install example",
        "uv --directory app pip install example ; uv pip install example",
        "uv --directory app pip install example --directory other",
        "uv --directory ../app pip install example",
        "uv --directory /app pip install example",
        "uv --directory '[REDACTED_URL]' pip install example",
        "uv --directory '' pip install example",
        "uv --directory app pip install -r requirements.txt",
        "uv pip install example -- --directory app",
        "uv --directory '.. ' pip install example",
        "uv --directory 'app/.. ' pip install example",
        "uv --directory 'app.' pip install example",
        "uv --directory 'app ' pip install example",
        "uv --directory CON pip install example",
        "uv --directory aux.txt pip install example",
        "uv --directory 'app/LPT1.txt' pip install example",
        "uv --directory 'app/COM1 .txt' pip install example",
        "uv --project project --directory app add example",
        "uv --directory app --python interpreter pip install example",
        "uv --directory app pip install example --target output",
        "uv --directory app pip install example --prefix prefix",
        "uv --directory app add example --script app.py",
        "uv --directory app add example --package other",
        "uv --directory app pip install example --system",
        "uv pip install example '[REDACTED_URL]'",
        "uv pip install example ; uv '[REDACTED_URL]' add other",
    ] {
        assert_uv_example_fix(command, None);
    }

    // A value that looks like a harmless relative directory can be a
    // truncated operand; advisory copy cannot recover its original identity.
    let argv = [
        "uv",
        "--directory=app#https://example.invalid/x",
        "pip",
        "install",
        "example",
    ]
    .map(String::from);
    let serialized = crate::package_intent_common::redacted_command(&argv);
    assert_eq!(serialized, "uv --directory=app pip install example");
    assert_uv_example_fix(&serialized, None);
}

#[test]
fn uv_fix_accepts_only_the_serialized_clause_separator() {
    for command in [
        "uv add other && uv pip install example",
        "uv add other || uv pip install example",
        "uv add other & uv pip install example",
        "uv add other\nuv pip install example",
        "uv add other;uv pip install example",
        "uv add other ; ; uv pip install example",
        "uv pip install example | other",
        "uv pip install example |",
    ] {
        assert_uv_example_fix(command, None);
    }
    assert_uv_example_fix(
        "uv add other ; uv pip install example",
        Some("uv pip install"),
    );
}

#[test]
fn uv_fix_uses_the_shared_windows_executable_name() {
    assert_uv_example_fix(r"'C:\Program Files\uv.exe' pip install example", None);
    for (command, expected) in [
        ("uv.exe add example", "uv add"),
        ("UV.EXE pip install example", "uv pip install"),
    ] {
        assert_uv_example_fix(command, Some(expected));
    }
}

#[test]
fn uv_fix_does_not_offer_a_default_target_on_newly_recognized_copy_shapes() {
    for command in [
        "uv.exe pip install example --target output",
        "uv --project other add example --cache-dir ';'",
        "uv pip install -- example-1.0-py3-none-any.whl",
        "uv pip install -- example-1.0.tar.gz",
        "uv pip install -- example-1.0.zip",
        "uv pip install example-1.0-py3-none-any.whl -- other",
        "uv pip install -- example other.whl",
        "uv pip install -- example other.ZIP",
        "uv pip install -- example other.tar.bz2",
        "uv pip install -- example other.tar.xz",
    ] {
        assert_uv_example_fix(command, None);
    }
    assert_uv_example_fix("uv.exe pip install example", Some("uv pip install"));
    assert_uv_example_fix(
        "uv pip install example --cache-dir ';'",
        Some("uv pip install"),
    );
}

#[test]
fn uv_fix_respects_the_intent_producers_serialized_copy_input() {
    use crate::package_intent_common::build_package_request_artifact;

    let workspace = tempfile::tempdir().unwrap();
    let environment = std::collections::BTreeMap::new();
    let package = json!({"ecosystem": "pypi", "name": "example", "recommendedFixVersion": "2.0"});
    for (command, redacted, expected) in [
        // The producer currently loses a standalone quoted punctuation token.
        // Do not reconstruct missing data or change its security grammar here.
        (
            "uv pip install example --cache-dir ';'",
            "uv pip install example --cache-dir",
            None,
        ),
        // A whole directory option may be replaced before quote serialization.
        (
            "uv pip install example '--directory=app#https://example.invalid/x'",
            "uv pip install example '[REDACTED_URL]'",
            None,
        ),
        (
            "uv add other && uv pip install example",
            "uv add other ; uv pip install example",
            Some("uv pip install example==2.0"),
        ),
    ] {
        let intent = crate::package_intent_parser::parse_package_intent(
            command,
            Some(workspace.path()),
            Some(workspace.path()),
            None,
            Some(&environment),
        )
        .expect("synthetic package intent");
        assert_eq!(intent.redacted_command, redacted, "{command}");
        let artifact = build_package_request_artifact("codex", &intent, "", "workspace");
        let request = request_fix_context(&artifact);
        assert_eq!(request["redactedCommand"], redacted, "{command}");
        assert_eq!(
            fix_command_in(&request, package.as_object().unwrap()).as_deref(),
            expected,
            "{command}"
        );
    }
}
