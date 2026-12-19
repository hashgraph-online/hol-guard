use super::*;

mod wait_hint_tests {
    use super::approval_wait_hint;

    #[test]
    fn only_a_literal_request_id_is_a_shell_wait_hint() {
        assert!(approval_wait_hint("req-1").contains("approvals wait req-1 --json"));
        for id in ["", "-x", "req;id", "$(id)", "req/1", "réq"] {
            assert!(approval_wait_hint(id).is_empty(), "{id}");
        }
    }

    #[test]
    fn a_custom_home_wait_names_the_store_without_weakening_its_review_gate() {
        let hint = super::approval_wait_hint_for_home("req-1", "/custom guard", "/user");
        assert!(hint.contains("--json --home '/custom guard'"));
        let default = super::approval_wait_hint_for_home("req-1", "/user/.hol-guard", "/user");
        assert!(!default.contains("--home"));
        let projected = super::wait_hint_projection(&serde_json::json!({
            "request_id": "req-1", "guard_home": "/custom guard", "home_dir": "/user"
        }))
        .unwrap();
        assert_eq!(projected["hint"], hint);
    }
}

#[test]
fn only_silent_omp_file_reviews_offer_document_discovery() {
    let code = "native_file_read_review";
    for (host, ask, setup) in [
        ("omp", false, false),
        ("omp", true, false),
        ("omp", false, true),
        ("pi", false, false),
    ] {
        let mut reason = safe_alternative_reason("Review.", Some(code), Some(true));
        let step = suggest_next_step(host, ask, setup, code, "", "", &mut reason);
        if host == "omp" && !ask && !setup {
            assert_eq!(step, NextStep::Independent);
            assert!(reason.contains("native glob"));
            assert!(reason.contains("fresh Guard check"));
            assert!(reason.contains("Leave the original pending"));
            assert!(reason.contains("Do not poll"));
        } else {
            assert!(!reason.contains("native glob"));
        }
    }
}

#[test]
fn a_selector_hold_distinguishes_a_new_bounded_read_from_a_retry() {
    let code = "native_unsupported_omp_read_selector";
    for (harness, ask, setup) in [
        ("omp", false, false),
        ("omp", true, false),
        ("omp", false, true),
        ("codex", false, false),
    ] {
        let mut reason = safe_alternative_reason("Review.", Some(code), Some(true));
        let step = suggest_next_step(harness, ask, setup, code, "", "", &mut reason);
        if harness == "omp" && !ask && !setup {
            assert_eq!(step, NextStep::Independent);
            assert!(reason.contains("fresh Guard check"));
            assert!(reason.contains("Never infer a path from a URI"));
            assert!(!reason.contains("perform it another way"));
        } else {
            assert!(!reason.contains("fresh Guard check"));
        }
    }
}

#[test]
fn a_hook_review_cannot_be_replaced_by_changing_the_message_or_signer() {
    let code = "native_command_review_required";
    let mut reason = safe_alternative_reason(
        guard_command::pretool::GIT_COMMIT_HOOKS,
        Some(code),
        Some(true),
    );
    assert_eq!(
        suggest_next_step("omp", false, false, code, "", "", &mut reason),
        NextStep::Independent
    );
    assert!(reason.contains("Keep the hooks enabled"));
    assert!(reason.contains("git rev-parse HEAD"));
    assert!(reason.contains("Do not poll"));
    assert!(!reason.contains("fresh Guard check"));
    assert!(!reason.contains("read-only"));
}

#[test]
fn silent_omp_reviews_keep_the_binding_for_signer_redirects() {
    let code = "native_command_review_required";
    let mut reason = super::safe_alternative_reason(
        "HOL Guard could not verify the configured Git signing helper.",
        Some(code),
        Some(true),
    );
    assert_eq!(
        super::suggest_next_step("omp", false, false, code, "", "", &mut reason),
        NextStep::Replacement
    );
    assert!(reason.contains("fresh Guard check"));
    assert!(reason.contains("Do not retry the pending helper"));
    assert!(!reason.contains("read-only"));
    assert!(!reason.contains("perform it another way"));
}

#[test]
fn message_file_redirect_only_replaces_silent_omp_wait_instructions() {
    let code = "native_command_review_required";
    let original = safe_alternative_reason(
        guard_command::pretool::GIT_MESSAGE_FILE,
        Some(code),
        Some(true),
    );
    for (host, ask) in [("omp", true), ("pi", false), ("omp", false)] {
        let mut reason = original.clone();
        let step = suggest_next_step(host, ask, false, code, "", "", &mut reason);
        if step == NextStep::Replacement {
            assert_eq!((host, ask), ("omp", false));
            for phrase in [
                "pending",
                "git rev-parse HEAD",
                "literal -m",
                "signing and hooks",
                "fresh Guard check",
            ] {
                assert!(reason.contains(phrase), "{reason}");
            }
            assert!(!reason.contains("perform it another way"));
            assert!(!reason.contains(APPROVAL_WAIT));
        } else {
            assert_eq!(step, NextStep::Wait);
            assert_ne!((host, ask), ("omp", false));
            assert_eq!(reason, original);
        }
    }
}

#[test]
fn connector_setup_reason_matches_the_python_vectors_byte_for_byte() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../testdata/connector_setup_reason_vectors.json"
    ))
    .expect("vectors");
    for case in vectors.as_array().expect("cases") {
        let permitted: Vec<&str> = case["permitted"]
            .as_array()
            .expect("permitted")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let text = connector_setup_reason(
            case["name"].as_str().expect("name"),
            case["surface"].as_str().expect("surface"),
            case["ask"].as_bool().expect("ask"),
            &permitted,
            case["approvable"].as_bool().expect("approvable"),
        );
        assert_eq!(text, case["text"].as_str().expect("text"));
        let unlinked = case["unlinked"].as_bool().expect("unlinked");
        assert_eq!(
            is_unlinked_connector_setup_reason(&text),
            unlinked,
            "{text}"
        );
        assert!(!text.contains("http"), "{text}");
        assert_eq!(
            text.ends_with(SAFE_ALTERNATIVE_GUIDANCE),
            unlinked,
            "{text}"
        );
        assert_eq!(
            text.contains("hol-guard approvals"),
            !unlinked,
            "an unlinked text never points at the inbox: {text}"
        );
    }
}

#[test]
fn review_drops_the_inbox_offer_only_when_approval_cannot_let_it_run() {
    let native = "HOL Guard requires review because this command could not be confirmed \
         read-only. Approve it in the HOL Guard inbox (choose Always for a repeated read-only \
         command), or split it into simpler commands.";
    for (queued, reuses, offered) in [
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let text = safe_alternative_reason_with_retry(
            native,
            Some("native_command_review_required"),
            Some(queued),
            reuses,
            false,
        );
        assert!(text.starts_with(
            "HOL Guard requires review because this command could not be confirmed read-only."
        ));
        assert_eq!(text.contains("Approve it in the HOL Guard inbox"), offered);
    }
}

#[test]
fn a_waiting_review_tells_the_agent_to_wait_without_the_users_choices() {
    let wait = "It is waiting for the user's approval in the HOL Guard inbox \
                (`hol-guard approvals`). Do not retry it until it is approved; continue with other work meanwhile.";
    // The wait is said only where a one-time approval lets the retry run. The approval
    // choices belong to the user's card; the agent never needs them, and every later
    // request would carry them.
    for (queued, reuses, exact, waits) in [
        (true, true, false, true),
        (true, false, true, false),
        (true, false, false, false),
        (false, true, true, false),
    ] {
        let text = safe_alternative_reason_with_retry(
            "Needs review.",
            Some("native_network_review"),
            Some(queued),
            reuses,
            exact,
        );
        assert_eq!(text.contains(wait), waits, "{text}");
        assert!(!text.contains("Allow once runs it"), "{text}");
    }
    let hint = super::approval_wait_hint("req-1");
    assert!(hint.len() < 160, "{hint}");
    assert!(
        hint.contains("`hol-guard approvals wait req-1 --json`"),
        "{hint}"
    );
    assert!(hint.contains("only after an allow"), "{hint}");
    assert!(
        hint.contains("a timeout or a block is not approval"),
        "{hint}"
    );
}

#[test]
fn the_hold_names_only_a_plain_rule_identifier() {
    let named = safe_alternative_reason("Held.", Some("native_network_review"), Some(true));
    assert!(
        named.contains("Guard rule: `native_network_review`."),
        "{named}"
    );
    let long = "x".repeat(65);
    for code in ["unknown", "", "Native-Rule", "a`b", long.as_str()] {
        let text = safe_alternative_reason("Held.", Some(code), Some(true));
        assert!(!text.contains("Guard rule:"), "{text}");
    }
}

#[test]
fn a_direct_read_review_leaves_out_the_search_advice() {
    let read = "HOL Guard requires review before this file read can execute. `src/lib/auth` \
         is named like a credential store, so Guard holds a read of it.";
    let text = safe_alternative_reason(read, Some("native_file_read_review"), Some(true));
    assert!(text.starts_with(read));
    assert!(!text.contains("A search is checked"), "{text}");
    let search = safe_alternative_reason(
        "HOL Guard requires review before this file action can execute.",
        Some("native_file_read_review"),
        Some(true),
    );
    assert!(search.contains("A search is checked"), "{search}");
}

#[test]
fn a_build_review_leaves_out_the_install_hint() {
    let build = "HOL Guard requires review before this build or test command can execute, \
         because it can download dependencies and run their build scripts.";
    let text = safe_alternative_reason(build, Some("native_package_review"), Some(true));
    assert!(text.starts_with(build));
    assert!(!text.contains("--ignore-scripts"), "{text}");
    let install = safe_alternative_reason(
        "HOL Guard requires review before this package or script command can execute.",
        Some("native_package_review"),
        Some(true),
    );
    assert!(install.contains("--ignore-scripts"), "{install}");
}

/// Guard tells the agent which install form can proceed. Every form it
/// names has to be one the native authority actually proves script-free,
/// or the advice sends the agent straight back into the same review. The
/// pnpm form needs `--ignore-pnpmfile` as well, because a `.pnpmfile.cjs`
/// hook runs its own code during the install.
#[test]
fn the_install_hint_names_the_managers_its_lockfile_forms_cover() {
    let hint = reason_code_hint("native_package_review");
    assert!(hint.contains("For npm, pnpm and bun, an install"), "{hint}");
    assert!(
        hint.contains("Other package managers, such as pip, uv or cargo, have no form"),
        "{hint}"
    );
}

#[test]
fn every_install_form_the_hint_names_is_one_guard_proves_script_free() {
    let hint = reason_code_hint("native_package_review");
    let forms: Vec<&str> = hint
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|form| form.contains("install") || form.contains(" ci"))
        .collect();
    assert_eq!(forms.len(), 3, "{hint}");
    for form in forms {
        assert!(
            guard_command::pretool::no_script_install_command(form),
            "the hint offers `{form}`, which Guard does not prove script-free"
        );
    }
}

#[test]
fn a_cloud_outage_pause_does_not_offer_the_lockfile_form() {
    let text = safe_alternative_reason(
        "HOL Guard requires review before this package or script command can execute.",
        Some("native_package_cloud_unavailable"),
        Some(true),
    );
    assert!(
        text.contains("Guard Cloud could not check this package"),
        "{text}"
    );
    assert!(!text.contains("--ignore-scripts"), "{text}");
}

#[test]
fn a_chained_command_review_keeps_its_own_advice() {
    for advice in [
        " The other steps do no work of their own, so splitting the command would not avoid the review.",
        " Run the proven-safe steps as separate commands; only the unproven step needs review.",
    ] {
        let reason = format!(
            "HOL Guard requires review because this command chains 2 steps and Step 1 (grep) is not proven read-only.{advice}"
        );
        let text = safe_alternative_reason(&reason, Some("native_command_review_required"), Some(true));
        assert!(text.starts_with(&reason), "{text}");
        assert!(!text.contains("Use a simpler built-in tool"), "{text}");
        assert!(!text.contains("run each step as its own command"), "{text}");
        assert!(text.contains("Guard rule: `native_command_review_required`."));
    }
    let plain = safe_alternative_reason(
        "Needs review.",
        Some("native_command_review_required"),
        Some(true),
    );
    assert!(plain.contains("Use a simpler built-in tool"), "{plain}");
}

#[test]
fn a_generic_review_does_not_repeat_its_own_reason_in_the_hint() {
    for reason in [
        "HOL Guard requires review because this command could not be confirmed read-only.",
        "HOL Guard requires review because this command could not be confirmed read-only. \
         Splitting it into simpler commands can let the read-only parts run without review.",
    ] {
        let text =
            safe_alternative_reason(reason, Some("native_command_review_required"), Some(true));
        assert!(text.starts_with(reason), "{text}");
        assert!(
            text.contains(" Use a simpler built-in tool where one fits. Guard rule:"),
            "{text}"
        );
        assert!(
            !text.contains("Guard could not prove this exact command"),
            "{text}"
        );
        assert!(!text.contains("run each step as its own command"), "{text}");
    }
    let other = safe_alternative_reason(
        "HOL Guard requires review because this command could not be confirmed read-only.",
        Some("native_network_review"),
        Some(true),
    );
    assert!(other.contains("Guard has not seen before"), "{other}");
}
