//! Replays OpenCode pretool plugin vectors recorded from the original Python
//! renderer (see `testdata/opencode/record_plugin_render_vectors.py`). Every
//! expected source comes from Python with the retired bootstrap replaced.

use serde_json::{json, Value};

use crate::opencode_plugin_render::{render, render_for_platform};
use crate::runner_authority_op::ERR_INVALID;

const VECTORS: &str = include_str!("../../testdata/opencode/plugin_render_vectors.json");

fn cases() -> Vec<Value> {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors["schema"], "guard-opencode-plugin-render-vectors.v1");
    let mut cases = vectors["cases"].as_array().unwrap().clone();
    // Preserve every byte outside the two changed launcher fragments,
    // including any copy inserted by historical placeholder expansion.
    for case in &mut cases {
        let source = case["source"].as_str().unwrap();
        let start = source
            .find("from codex_plugin_scanner.guard.bounded_cli_hook_bridge import main_from_argv;")
            .unwrap();
        let end = "raise SystemExit(main_from_argv([json.dumps(config)]))";
        let old = &source[start..start + source[start..].find(end).unwrap() + end.len()];
        let new = concat!(
            "from codex_plugin_scanner.guard.cli.runtime_forward import forward_native;",
            "root=Path(codex_plugin_scanner.__file__).resolve().parent.parent;",
            "sys.exit(forward_native([sys.executable,str(root)],'bounded-hook-bridge-opencode-forward-v1','bounded-hook-bridge','--opencode-forward',25))"
        );
        case["source"] = Value::String(
            source
                .replace("import json,os,sys;trusted=", "import os,sys;trusted=")
                .replace(
                    "guard.codex_hook_windows_job",
                    "guard.native_process_stop_scope",
                )
                .replace(
                    "assign_current_process_to_windows_hook_job",
                    "windows_process_lease",
                )
                .replace(old, new),
        );
    }
    cases
}

#[test]
fn replays_every_recorded_plugin_source() {
    let mut failures = Vec::new();
    let cases = cases();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let answer = render_for_platform(&case["args"], false);
        let expected = case["source"].as_str().unwrap();
        match answer {
            Ok(answer) if answer == json!({ "source": expected }) => {}
            Ok(answer) => {
                let source = answer["source"].as_str().unwrap_or_default();
                let at = source
                    .chars()
                    .zip(expected.chars())
                    .position(|(left, right)| left != right)
                    .unwrap_or(source.len().min(expected.len()));
                let window = |text: &str| text.chars().skip(at).take(120).collect::<String>();
                failures.push(format!(
                    "{name}: first difference at char {at}\n  resident: {:?}\n  python:   {:?}",
                    window(source),
                    window(expected),
                ));
            }
            Err(error) => failures.push(format!("{name}: refused with {error}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(cases.len() >= 9, "only {} cases recorded", cases.len());
}

#[test]
fn windows_source_installs_add_the_job_supervisor_to_the_validated_bridge() {
    let cases = cases();
    let windows = |name: &str| {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        render_for_platform(&case["args"], true).unwrap()["source"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let source = windows("windows_paths_quotes_and_control_characters");
    assert!(source.contains("if (GUARD_NATIVE_BRIDGE === null)"));
    assert!(source.contains("function spawnGuardProcessDirect("));
    assert!(source.contains("nodeSpawn(runtime, [\"hook-launch\", \"--stdin\"]"));
    assert!(source.contains("function spawnGuardProcess(options: GuardProcessOptions)"));
    assert!(source.contains("return spawnGuardProcess({"));
    assert!(source.contains("\"USERPROFILE\", \"HOMEDRIVE\", \"HOMEPATH\""));

    for name in [
        "frozen_cli_has_no_bridge_and_no_import_roots",
        "bridge_argv_with_a_different_subcommand",
    ] {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        assert_eq!(windows(name), case["source"].as_str().unwrap());
    }
}

/// OpenCode calls every function a plugin module exports as a plugin, with
/// its own context. A helper exported beside the plugin is called that way
/// too, and the first one that throws stops the whole module from loading,
/// so OpenCode runs with no Guard review at all.
#[test]
fn the_plugin_module_exports_only_its_plugin_entries() {
    let cases = cases();
    for case in &cases {
        for windows in [false, true] {
            let answer = render_for_platform(&case["args"], windows).unwrap();
            let source = answer["source"].as_str().unwrap();
            let exports: Vec<&str> = source
                .lines()
                .filter(|line| line.trim_start().starts_with("export "))
                .collect();
            assert_eq!(
                exports,
                [
                    "export const HolGuardPretoolPlugin = async ({",
                    "export default {"
                ],
                "{} windows={windows}",
                case["name"]
            );
        }
    }
}

/// OpenCode reads nothing back from a prompt hook, so the plugin itself asks
/// Guard about each prompt, flagged so CIGAR knows its note reaches the model,
/// and adds the note as a hidden text part of the prompt. OpenCode v2 never
/// fires the V1 chat.message hook, so the V2 setup registers the same lookup
/// on its own prompt hook and joins the note to the prompt text.
#[test]
fn the_plugin_hands_cigar_notes_to_the_prompt_on_every_platform() {
    let case = &cases()[0];
    for windows in [false, true] {
        let answer = render_for_platform(&case["args"], windows).unwrap();
        let source = answer["source"].as_str().unwrap();
        for needle in [
            "\"chat.message\": async (",
            "hook_event_name: \"UserPromptSubmit\"",
            "guard_prompt_context: true,",
            "synthetic: true,",
            "return `prt_${stamp}${suffix}`;",
            "async function cigarPromptNote(",
            "await cigarPromptNote(directory, prompt, input.sessionID);",
            "await ctx.session.hook(\"prompt\", async (event) => {",
            "await cigarPromptNote(directory, prompt.text, event.sessionID ?? \"\");",
            "prompt.text = `${prompt.text}\\n\\n${context}`;",
        ] {
            assert!(source.contains(needle), "{needle} windows={windows}");
        }
    }
}

/// Guard runs one plugin call at a time, so the optional prompt lookup must
/// never make a shell tool review fail with "already in progress": it skips
/// while a review runs, and a review waits for a running lookup.
#[test]
fn a_prompt_lookup_never_takes_the_tool_review_slot() {
    let case = &cases()[0];
    for windows in [false, true] {
        let answer = render_for_platform(&case["args"], windows).unwrap();
        let source = answer["source"].as_str().unwrap();
        assert!(
            source.contains("if (fallbackInFlight || promptLookup !== null) {"),
            "windows={windows}"
        );
        let review = source.find("\"tool.execute.before\": async (").unwrap();
        let wait = source[review..]
            .find("await waitForPromptLookup(deadlineMs);")
            .unwrap();
        let call = source[review..]
            .find("result = await runGuardHook(")
            .unwrap();
        assert!(wait < call, "windows={windows}");
    }
}

#[test]
fn a_request_with_a_missing_extra_or_mistyped_field_is_refused() {
    let base = cases()[0]["args"].clone();
    let mut extra = base.clone();
    extra["unexpected"] = json!(true);
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("taskkill_path");
    let mut frozen = base.clone();
    frozen["frozen"] = json!("false");
    let mut stat = base.clone();
    stat["python"]["target_stat"]["mtime_ns"] = json!("1");
    let mut float_stat = base.clone();
    float_stat["python"]["invocation_stat"]["size"] = json!(1.5);
    let mut root = base.clone();
    root["import_roots"] = json!(["/ok", 7]);
    let mut argv = base.clone();
    argv["native_bridge_argv"] = json!("bounded-hook-bridge");
    for (label, request) in [
        ("extra", extra),
        ("missing", missing),
        ("frozen", frozen),
        ("stat", stat),
        ("float stat", float_stat),
        ("import root", root),
        ("argv", argv),
    ] {
        assert_eq!(render(&request).unwrap_err(), ERR_INVALID, "{label}");
    }
}

#[test]
fn a_bridge_config_with_a_lone_surrogate_or_bad_json_is_refused() {
    let mut request = cases()[0]["args"].clone();
    let argv = request["native_bridge_argv"].as_array_mut().unwrap();
    argv[2] = json!(r#"{"guard_home":"\ud800"}"#);
    assert_eq!(render(&request).unwrap_err(), ERR_INVALID);
    let argv = request["native_bridge_argv"].as_array_mut().unwrap();
    argv[2] = json!("{not json");
    assert_eq!(render(&request).unwrap_err(), ERR_INVALID);
}
