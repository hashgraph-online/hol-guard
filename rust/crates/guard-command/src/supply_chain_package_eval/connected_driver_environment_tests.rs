//! Launch-environment and global-config cases for the connected driver allow.

use super::*;

#[test]
fn a_launch_environment_that_names_another_registry_keeps_the_review() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    for (name, value) in [
        ("npm_config_registry", "https://registry.example.test"),
        ("NPM_CONFIG_USERCONFIG", "/tmp/other.npmrc"),
        ("npm_config_prefix", "/tmp/other"),
        ("PREFIX", "/tmp/other"),
        ("npm_config_script_shell", "./repo-shell"),
        ("npm_config_node_options", "--require=./preload.cjs"),
        ("NODE_OPTIONS", "--require=./preload.cjs"),
    ] {
        let source = LaunchSource {
            environment: vec![(name.to_owned(), value.to_owned())],
            ..public()
        };
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
            None,
            "{name}"
        );
    }
}

#[test]
fn the_global_npm_config_is_read_too() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let folder = tempfile::tempdir().expect("global folder");
    let global = folder.path().join("npmrc");
    std::fs::write(&global, "registry=https://registry.example.test/\n").expect("write npmrc");
    for global_config in [None, Some(vec![global.clone()])] {
        let source = LaunchSource {
            global_config,
            ..public()
        };
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
            None
        );
    }
    std::fs::write(&global, "fund=false\n").expect("write npmrc");
    let source = LaunchSource {
        global_config: Some(vec![global]),
        ..public()
    };
    let mut result = held(&artifact);
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &source, &mut result).as_deref(),
        Some("allow")
    );
}

#[test]
fn the_global_config_is_found_under_the_prefix_of_node_on_the_launch_path() {
    let prefix = tempfile::tempdir().expect("prefix");
    let bin = prefix.path().join("bin");
    std::fs::create_dir(&bin).expect("bin");
    std::fs::write(bin.join(NODE_PROGRAM), "").expect("node");
    let path = std::env::join_paths([bin.clone()]).expect("path");
    let environment = vec![("PATH".to_owned(), path.to_string_lossy().into_owned())];
    let found = global_config_paths(&environment).expect("node on the path");
    assert!(found.contains(&prefix.path().join("etc").join("npmrc")));
    assert_eq!(global_config_paths(&[]), None);
    for first in ["prefix/bin", ""] {
        let entries = [std::path::PathBuf::from(first), bin.clone()];
        let path = std::env::join_paths(entries).expect("path");
        let environment = vec![("PATH".to_owned(), path.to_string_lossy().into_owned())];
        assert_eq!(global_config_paths(&environment), None, "{first:?}");
    }
}

#[test]
fn an_npx_named_by_path_keeps_the_review() {
    for command in [
        "./npx -y @playwright/mcp@0.0.86 --isolated",
        "/tmp/x/npx -y @playwright/mcp@0.0.86 --isolated",
        "env ./npx -y @playwright/mcp@0.0.86 --isolated",
    ] {
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let mut result = held(&artifact);
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &public(), &mut result).as_deref(),
        Some("allow")
    );
}

#[test]
fn a_setting_after_a_nested_wrapper_chain_keeps_the_review() {
    for command in [
        "env A=1 command env HOME=/tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "env A=1 time env NODE_OPTIONS=--require=./p.cjs npx -y @playwright/mcp@0.0.86",
        "command env A=1 command env npm_config_registry=https://registry.example.test npx -y @playwright/mcp@0.0.86",
    ] {
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
}

#[test]
fn a_launch_moved_to_another_folder_or_search_path_keeps_the_review() {
    for command in [
        "env -C /tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "env A=1 env -C /tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "env --chdir=/tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "env -C \"$X\" npx -y @playwright/mcp@0.0.86 --isolated",
        "env -P /tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "sudo -D /tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "sudo --chdir=/tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "sudo -R /tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
    ] {
        // A wrapper the package runner does not read yields no package intent, so the
        // connected-driver check never sees the launch and the review stays.
        let workspace = tempfile::tempdir().expect("workspace");
        if parse_package_intent(command, Some(workspace.path()), None, None, None).is_none() {
            continue;
        }
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
}

#[test]
fn any_variable_the_launch_sets_keeps_the_review() {
    for command in [
        "OPENSSL_CONF=/tmp/x.cnf npx -y @playwright/mcp@0.0.86 --isolated",
        "env OPENSSL_MODULES=/tmp/x npx -y @playwright/mcp@0.0.86 --isolated",
        "ENV=/tmp/x.sh npx -y @playwright/mcp@0.0.86 --isolated",
        "env A=1 npx -y @playwright/mcp@0.0.86 --isolated",
    ] {
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
}

#[test]
fn a_launch_that_runs_another_command_keeps_the_review() {
    for command in [
        "npx -y -p @playwright/mcp@0.0.86 -c 'node ./unreviewed.cjs'",
        "npx -y --call 'node ./unreviewed.cjs' @playwright/mcp@0.0.86",
        "npx -y --package @playwright/mcp@0.0.86 node ./unreviewed.cjs",
        "npx -y --package=@playwright/mcp@0.0.86 mcp-server-playwright",
    ] {
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
}

#[test]
fn an_abbreviated_runner_option_keeps_the_review() {
    // npm reads any unambiguous prefix of a long option, so only the plain
    // switches Guard knows may come before the driver package.
    for command in [
        "npx -y --pack=left-pad@1.3.0 @playwright/mcp@0.0.86",
        "npx -y --userconf ./other.npmrc @playwright/mcp@0.0.86 --isolated",
        "npx -y --script-shel=./x.sh @playwright/mcp@0.0.86",
        "npx -y --node-opt=--require=./p.cjs @playwright/mcp@0.0.86",
        "npx -y --reg=https://registry.example.test @playwright/mcp@0.0.86",
        "npx --ye @playwright/mcp@0.0.86 --isolated",
    ] {
        let artifact = launch(command);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{command}"
        );
    }
}
