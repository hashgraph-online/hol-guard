use super::*;

#[test]
fn never_enrolled_defaults_keep_first_party_protection_without_external_activation() {
    let mut fresh = binding(&[], false);
    fresh.health = "unenrolled".into();
    fresh.revision = 0;
    fresh.managed_revision = 0;
    fresh.layers.clear();
    fresh.authority = Some(guard_contracts::NativeCommandControlAuthorityV1 {
        epoch: 1,
        mutation_revision: 1,
        authority_key_id: "0".repeat(64),
        recovery: None,
    });
    fresh.effective_digest = fresh.compute_effective_digest().unwrap();
    assert_eq!(decision("pwd", &fresh).minimum_action, "allow");
    assert_eq!(decision("rm -rf /", &fresh).minimum_action, "block");
    let external = decision("ollama rm model", &fresh);
    assert_eq!(external.minimum_action, "review");
    assert!(!external
        .command_extensions
        .unwrap()
        .observations
        .iter()
        .any(|item| item.extension_id == "command.ollama"));
    for fault in 0..4 {
        let mut invalid = fresh.clone();
        match fault {
            0 => invalid.revision = 1,
            1 => invalid.managed_revision = 1,
            2 => invalid.authority.as_mut().unwrap().authority_key_id = "a".repeat(64),
            _ => invalid.authority.as_mut().unwrap().epoch = 2,
        }
        invalid.effective_digest = invalid.compute_effective_digest().unwrap();
        assert_eq!(decision("pwd", &invalid).minimum_action, "block");
    }
}

#[test]
fn delegated_packages_have_owned_native_permission_controls() {
    let program = crate::native_command_program::authored_test_support::full_program();
    let delegated: Vec<_> = program
        .extensions
        .iter()
        .filter(|extension| extension.delegated_protection.as_deref() == Some("package-firewall"))
        .collect();
    assert_eq!(delegated.len(), 8);
    for extension in delegated {
        let permission = &extension.permissions[0].permission_id;
        let controls =
            authored_controls(&binding(&[("permission", permission, "disabled")], false)).unwrap();
        let command = format!("{} install fixture-package", extension.executables[0]);
        let result = evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
            Some(&controls),
            None,
        );
        assert_eq!(result.minimum_action, "block", "{}", extension.extension_id);
        let observations = result.command_extensions.unwrap();
        assert!(observations
            .permission_observations
            .iter()
            .any(|item| &item.permission_id == permission));
        let help = format!("{} --help", extension.executables[0]);
        let result = evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"command":help}),
            Some(&controls),
            None,
        );
        assert!(!result
            .command_extensions
            .unwrap()
            .permission_observations
            .iter()
            .any(|item| &item.permission_id == permission));
    }
}

#[test]
fn native_mcp_defaults_are_opt_in_tightening_only_and_redacted() {
    let tool = serde_json::json!({"tool_name":"mcp__filesystem__write_file", "tool_input":{"path":"fixture.txt","content":"private-fixture-content"}});
    let inactive = authored_controls(&binding(&[], false)).unwrap();
    let off = evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &tool,
        Some(&inactive),
        None,
    );
    assert_eq!(off.minimum_action, "review");
    assert!(off
        .command_extensions
        .unwrap()
        .permission_observations
        .is_empty());
    let enabled = authored_controls(&binding(
        &[("extension", "command.mcp-filesystem", "enabled")],
        false,
    ))
    .unwrap();
    let on = evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &tool,
        Some(&enabled),
        None,
    );
    assert_eq!(on.minimum_action, "block");
    let observations = on.command_extensions.unwrap();
    assert_eq!(
        observations.permission_observations[0].mcp_tool.as_deref(),
        Some("write_file")
    );
    assert!(observations.permission_observations[0]
        .matcher_evidence
        .is_empty());
    let encoded = serde_json::to_string(&observations).unwrap();
    assert!(!encoded.contains("private-fixture-content") && !encoded.contains("fixture.txt"));
    let read = serde_json::json!({"tool_name":"mcp__filesystem__read_file","tool_input":{"path":"fixture.txt"}});
    let inherited = evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &read,
        Some(&enabled),
        None,
    );
    assert_eq!(inherited.minimum_action, "review");
    let managed = authored_controls(&binding(
        &[("extension", "command.mcp-filesystem", "enabled")],
        true,
    ))
    .unwrap();
    let not_opted_in = evaluate_pre_tool_envelope_with_extensions(
        "claude-code",
        "PreToolUse",
        &tool,
        Some(&managed),
        None,
    );
    assert_eq!(not_opted_in.minimum_action, "review");
    assert!(not_opted_in
        .command_extensions
        .unwrap()
        .permission_observations
        .is_empty());

    let hosted = authored_controls(&binding(
        &[("extension", "command.mcp-instapods", "enabled")],
        false,
    ))
    .unwrap();
    for tool_name in [
        "mcp__instapods__delete_pod",
        "mcp__instapods-mcp__exec_command",
    ] {
        let hosted_tool =
            serde_json::json!({"tool_name":tool_name,"tool_input":{"fixture":"synthetic"}});
        let reviewed = evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &hosted_tool,
            Some(&hosted),
            None,
        );
        assert_eq!(reviewed.minimum_action, "review", "{tool_name}");
        let observations = reviewed.command_extensions.unwrap();
        assert!(observations.permission_observations.iter().any(|item| {
            item.extension_id == "command.mcp-instapods"
                && item.permission_id == "command.mcp-instapods.permission.mcp-instapods-tool"
        }));
    }
}

#[test]
fn daecore_named_hooks_select_the_enabled_preset_without_a_launcher_identity() {
    let extension = "command.mcp-daecore";
    let enabled =
        authored_controls(&binding(&[("extension", extension, "enabled")], false)).unwrap();
    let inactive = authored_controls(&binding(&[], false)).unwrap();
    for (controls, tool, expected_row) in [
        (&inactive, "mcp__daecore__correct_memory", None),
        (
            &enabled,
            "mcp__daecore__correct_memory",
            Some("correct_memory"),
        ),
        (&enabled, "mcp__daecore__recall", Some("recall")),
        (&enabled, "mcp__daecore__future_tool", Some("other")),
        (&enabled, "mcp__another_server__correct_memory", None),
    ] {
        let payload = serde_json::json!({"tool_name": tool, "tool_input": {}});
        let result = evaluate_pre_tool_envelope_with_extensions(
            "claude-code",
            "PreToolUse",
            &payload,
            Some(controls),
            None,
        );
        if matches!(expected_row, Some("correct_memory" | "other")) {
            assert_eq!(result.minimum_action, "review", "{tool}");
        } else {
            let baseline =
                crate::pretool::evaluate_pre_tool_envelope("claude-code", "PreToolUse", &payload);
            assert_eq!(result.minimum_action, baseline.minimum_action, "{tool}");
        }
        let evidence = result.command_extensions.unwrap();
        assert!(evidence.evaluation_error.is_none());
        let row = evidence
            .permission_observations
            .iter()
            .find(|entry| entry.extension_id == extension)
            .and_then(|entry| entry.mcp_tool.as_deref());
        assert_eq!(row, expected_row, "{tool}");
    }
}

#[test]
fn a_lone_short_version_flag_is_the_same_inspection_as_the_long_one() {
    let unrestricted = binding(&[], false);
    for command in [
        "npx -v",
        "bunx -v",
        "npm -V",
        "uv -v",
        "go -v",
        "mvn -v",
        "composer -v",
        "bundle -v",
        "gradle -v",
        "cargo -V",
    ] {
        let observations = decision(command, &unrestricted).command_extensions.unwrap();
        assert!(
            !observations
                .permission_observations
                .iter()
                .any(|item| item.extension_id.starts_with("command.package.")),
            "{command}"
        );
    }
    // A flag is only an inspection while it is the whole argument list: a
    // second word can name the package the manager would fetch. And `-V` is
    // not that flag everywhere: Gradle and Maven spell `--show-version` with
    // it, which prints the version and then runs the build, and Bundler reads
    // it as `--verbose`, where a bare `bundle` installs.
    for command in [
        "npx -v left-pad",
        "npx --no-install -v",
        "uv add -v httpx",
        "gradle -V",
        "gradlew -V",
        "mvn -V",
        "mvnw -V",
        "bundle -V",
        "bundler -V",
    ] {
        let observations = decision(command, &unrestricted).command_extensions.unwrap();
        assert!(
            observations
                .permission_observations
                .iter()
                .any(|item| item.extension_id.starts_with("command.package.")),
            "{command}"
        );
    }
}

#[test]
fn a_watched_executable_names_the_program_a_projection_must_not_rewrite_away() {
    let controls = authored_controls(&binding(&[], false)).unwrap();
    let program = crate::native_command_program::authored_test_support::full_program();
    assert!(program
        .extensions
        .iter()
        .flat_map(|extension| &extension.executables)
        .any(|name| controls.watches_executable(name)));
    assert!(!controls.watches_executable("guard-no-such-program"));
    // No authored extension watches `tee`, so the pipeline rewrite that
    // reads a `| tee PATH` stage as the redirect it performs stays on.
    assert!(!controls.watches_executable("tee"));
}

#[test]
fn a_watched_program_is_recognized_however_the_command_spells_its_name() {
    let controls = authored_controls(&binding(&[], false)).unwrap();
    let program = crate::native_command_program::authored_test_support::full_program();
    let declared = program
        .extensions
        .iter()
        .flat_map(|extension| &extension.executables)
        .find(|name| controls.watches_executable(name))
        .expect("an authored extension declares a program it watches")
        .clone();
    // The rest of the program attributes a command by basename, without
    // case. A projection asking whether a program is watched reads the same
    // name, so a path or a shout cannot slip the rewrite past the extension
    // that would have evaluated it.
    assert!(controls.watches_executable(&format!("/usr/bin/{declared}")));
    assert!(controls.watches_executable(&format!("C:\\Windows\\{declared}")));
    assert!(controls.watches_executable(&declared.to_ascii_uppercase()));
}

#[test]
fn a_program_only_a_rule_matcher_requires_is_watched() {
    let controls = authored_controls(&binding(&[], false)).unwrap();
    let program = crate::native_command_program::authored_test_support::full_program();
    // `command.filesystem` is required, so it is always active, and it
    // declares no executables of its own: `rm` reaches it through the
    // programs its rules require. An extension watches what its rules match
    // on, not only what it lists.
    assert!(program
        .extensions
        .iter()
        .find(|extension| extension.extension_id == "command.filesystem")
        .expect("the authored program carries the filesystem extension")
        .executables
        .is_empty());
    assert!(controls.watches_executable("rm"));
    assert!(controls.watches_executable("/bin/rm"));
}
