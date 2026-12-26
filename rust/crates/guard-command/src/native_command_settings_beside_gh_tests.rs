//! A setting the GitHub CLI never reads does not change what it is asked to do.

use super::*;

fn action(command: &str) -> (String, String) {
    let result = evaluate(&binding_with_layers(serde_json::json!([])), command);
    (
        result.minimum_action.to_string(),
        result.reason_code.to_string(),
    )
}

fn binding_without(permission: &str) -> NativeCommandControlBindingV1 {
    let program = packaged_command_program().unwrap();
    binding_with_layers(serde_json::json!([{
        "schema_version": "1.0.0", "kind": "local-admin", "catalog_digest": program.catalog_digest,
        "global_lockdown": false, "controls": [{
            "target_kind": "permission", "target_id": permission, "state": "disabled"
        }]
    }]))
}

#[test]
fn a_plain_setting_leaves_the_github_command_its_own_answer() {
    for command in [
        "gh pr view 11",
        "gh run list -L 3",
        "gh api repos/example-org/app",
        "gh pr comment 11 --body done",
        "gh pr merge 11 --squash",
        "gh repo delete example-org/app --yes",
    ] {
        let alone = action(command);
        for setting in [
            "n=11;",
            "n=11; echo $n;",
            "n=11\n",
            "a=1; b=$a;",
            "PR=11;",
            "REPO=example-org/app &&",
            "RUN_ID=5;",
            "OUT_DIR=out;",
            "BODY_FILE=body.md;",
            "export GH_PAGER=cat;",
        ] {
            let command = format!("{setting} {command}");
            assert_eq!(action(&command), alone, "{command}");
        }
    }
    assert_eq!(action("n=11; gh pr view 11").0, "allow");
    assert_eq!(action("n=11; gh pr merge 11 --squash").0, "review");
    // `--json` does not name `n`.
    assert_eq!(action("n=11; gh pr view $n --json state").0, "allow");
    assert_ne!(action("n=11; read --vn; gh pr view $n").0, "allow");
    // A value only the shell knows still asks, but is no longer refused.
    assert_eq!(action("code=$?; gh pr view 11").0, "review");
    assert_eq!(action("GH_PAGER=cat; gh pr view 11").0, "review");
}

#[test]
fn a_repository_setting_reads_like_the_option() {
    for command in [
        "GH_REPO=example-org/app gh pr view 11",
        "GH_REPO=github.com/example-org/app gh run list",
    ] {
        assert_eq!(action(command).0, "allow", "{command}");
    }
    for command in [
        // Another host, a value the shell still has to work out, a change.
        "GH_REPO=git.example.com/example-org/app gh pr view 11",
        "GH_REPO=$R gh pr view 11",
        "GH_REPO=example-org/app gh pr merge 11 --squash",
        "GH_REPO=example-org/app GH_HOST=git.example.com gh pr view 11",
    ] {
        assert_ne!(action(command).0, "allow", "{command}");
    }
}

#[test]
fn a_setting_the_github_command_reads_keeps_its_stop() {
    for command in [
        "GH_HOST=git.example.com; gh pr view 11",
        "GH_HOST=git.example.com gh pr view 11",
        "GH_CONFIG_DIR=./cfg; gh pr view 11",
        "GH_PAGER=./page.sh; gh pr view 11",
        "GH_PAGER=$P; gh pr view 11",
        "GH_PAGER=cat; GH_PAGER=./page.sh; gh pr view 11",
        "GH_EDITOR=./edit.sh; gh pr view 11",
        "http_proxy=http://proxy.example.com; gh pr view 11",
        "SSL_CERT_DIR=./certs; gh pr view 11",
        "XDG_CONFIG_DIR=./cfg; gh pr view 11",
        "GIT_DIR=./other; gh pr view 11",
        "PATH=./bin; gh pr view 11",
        "n=11; GH_HOST=git.example.com; gh pr view 11",
        "n=11; PATH=./bin; gh pr view 11",
    ] {
        assert_ne!(action(command).0, "allow", "{command}");
    }
}

#[test]
fn a_disabled_permission_still_blocks_behind_a_setting() {
    for (permission, command) in [
        ("read-remote", "gh pr view 11"),
        ("delete-remote", "gh repo delete example-org/app --yes"),
    ] {
        let binding = binding_without(&format!("command.github.permission.{permission}"));
        for setting in [
            "",
            "n=11;",
            "PR=11 &&",
            "GH_PAGER=cat;",
            "GH_REPO=example-org/app",
        ] {
            let command = format!("{setting} {command}");
            let result = evaluate(&binding, command.trim());
            assert_eq!(result.minimum_action, "block", "{command}");
        }
    }
}

#[test]
fn a_standalone_quiet_setting_does_not_erase_other_programs_uncertainty() {
    // Observe the exact parser and compatibility owner without running any
    // of these programs or using a real repository or execution environment.
    for (command, rule) in [
        ("GH_PAGER=cat; git push", "command.git.push"),
        ("GIT_EDITOR=true; git push", "command.git.push"),
        (
            "GH_PAGER=cat; docker push example/fixture",
            "command.container-runtime.docker-sensitive",
        ),
        (
            "GIT_EDITOR=true; docker push example/fixture",
            "command.container-runtime.docker-sensitive",
        ),
    ] {
        let model = crate::parse_command(
            &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
        )
        .unwrap();
        let observations =
            crate::command_compatibility::compatibility_observations(&model, None).unwrap();
        assert!(
            observations.rule_matches.iter().any(|item| {
                item.rule_id == rule && item.segment_indexes.contains(&1) && item.uncertainty
            }),
            "{command}"
        );
    }
}

#[test]
fn quieting_the_github_pager_keeps_the_typed_github_read() {
    for (command, permission, uncertain) in [
        ("GH_PAGER=cat; gh pr view 11", "read-remote", false),
        ("GIT_EDITOR=true; gh pr view 11", "read-remote", true),
        (
            "n=11; gh pr create --title title --body body",
            "propose-remote",
            false,
        ),
        (
            "GIT_EDITOR=true; gh pr create --title title --body body",
            "propose-remote",
            true,
        ),
    ] {
        let model = crate::parse_command(
            &serde_json::from_value(serde_json::json!({"command": command})).unwrap(),
        )
        .unwrap();
        let observations =
            crate::command_compatibility::compatibility_observations(&model, None).unwrap();
        let expected = format!("command.github.permission.{permission}");
        assert!(
            observations.permission_matches.iter().any(|item| {
                item.permission_id == expected
                    && item.segment_indexes.contains(&1)
                    && item.uncertainty == uncertain
            }),
            "{command}"
        );
    }
}
