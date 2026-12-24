use std::io::Cursor;

use super::*;

fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}

fn options(folder: &Path) -> Options {
    let output = folder.join("zap.json");
    parse(&words(&[
        "--command",
        "node server.mjs",
        "--output",
        output.to_str().unwrap(),
        "--slug",
        "zap",
        "--server",
        "zap",
    ]))
    .unwrap()
}

fn listed(_: &str) -> Result<Vec<Value>, Failure> {
    let url = json!({"properties": {"url": {"type": "string"}}});
    Ok(vec![
        json!({"name": "open_url", "inputSchema": url}),
        json!({"name": "zap_page"}),
        json!({"name": "profile_zap"}),
    ])
}

fn drafted(folder: &Path, answers: &str) -> (Result<Value, Failure>, String) {
    let mut prompts = Vec::new();
    let mut answers = Cursor::new(answers.to_owned());
    let result = draft(&options(folder), listed, &mut answers, &mut prompts);
    (result, String::from_utf8(prompts).unwrap())
}

fn profile(folder: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(folder.join("zap.json")).unwrap()).unwrap()
}

#[test]
fn every_listed_action_is_one_a_profile_can_name() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../contracts/browser-drivers/driver.v1.schema.json"
    ))
    .unwrap();
    assert_eq!(
        schema["$defs"]["verb"]["enum"],
        json!(manifest_verb_names().collect::<Vec<_>>())
    );
}

#[test]
fn each_tool_is_asked_about_and_the_answers_shape_the_draft() {
    let folder = tempfile::tempdir().unwrap();
    let (result, prompts) = drafted(
        folder.path(),
        "\n?\nclick\nother\nIt only names a colour.\n",
    );
    let reply = result.unwrap();
    assert_eq!(reply["tools"], 3);
    assert!(prompts.contains("[1/3] open_url: Navigate"), "{prompts}");
    assert!(prompts.contains("[2/3] zap_page: Other (the name does not say)"));
    assert!(prompts.contains("Actions: Navigate, Read"));
    let written = profile(folder.path());
    assert_eq!(written["tools"][0]["verb"], "Navigate");
    assert_eq!(written["tools"][0]["url"], json!(["url"]));
    assert_eq!(written["tools"][1]["verb"], "Click");
    assert_eq!(written["tools"][2]["verb"], "Other");
    assert_eq!(
        written["tools"][2]["otherReason"],
        "It only names a colour."
    );
    assert_eq!(written["publisher"]["verified"], false);
    assert_eq!(written["profileMode"]["default"], "unknown");

    let rows = std::fs::read_to_string(folder.path().join("zap.gate-rows.json")).unwrap();
    let checked = run_command(
        json!({"op": "validate", "profile": written.to_string(), "gateRows": rows})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(checked["ok"], true, "{checked}");
}

#[test]
fn answers_that_end_early_write_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let (result, _) = drafted(folder.path(), "\n\n");
    assert_eq!(result.unwrap_err().0, "not_confirmed");
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
}

#[test]
fn an_existing_file_or_a_missing_flag_is_refused_before_the_server_starts() {
    let folder = tempfile::tempdir().unwrap();
    let never = |_: &str| -> Result<Vec<Value>, Failure> { panic!("the server was started") };
    let mut unnamed = options(folder.path());
    unnamed.request.remove("server");
    let refused = |options: &Options| {
        draft(options, never, &mut Cursor::new(""), &mut Vec::new())
            .unwrap_err()
            .0
    };
    assert_eq!(refused(&unnamed), "server_missing");
    std::fs::write(folder.path().join("zap.gate-rows.json"), "mine").unwrap();
    assert_eq!(refused(&options(folder.path())), "output_exists");
    assert!(!folder.path().join("zap.json").exists());
}

#[test]
fn unusable_words_and_start_commands_are_refused() {
    for argv in [
        &["--output", "x.json"][..],
        &["--command", "node a.mjs"],
        &["--command", "--output", "x.json"],
        &[
            "--command",
            "node a.mjs",
            "--output",
            "x.json",
            "--mode",
            "own",
        ],
    ] {
        assert_eq!(
            parse(&words(argv)).unwrap_err().0,
            "invalid_request",
            "{argv:?}"
        );
    }
    let piped = live_tools("node a.mjs | tee out.txt").unwrap_err();
    assert_eq!(piped.0, "launch_unsupported");
}

#[cfg(unix)]
#[test]
fn a_stop_signal_cancels_the_listing_or_ends_the_process() {
    let (stop, listing) = (AtomicBool::new(false), Mutex::new(true));
    // The signal arrives as the probe ends: the finished list is not used.
    assert!(cancel_listing(&stop, &listing));
    assert!(!finish_listing(&stop, &listing));

    let (stop, listing) = (AtomicBool::new(false), Mutex::new(true));
    assert!(finish_listing(&stop, &listing));
    // The signal arrives after it: the caller ends the process.
    assert!(!cancel_listing(&stop, &listing));
}

#[test]
fn a_signal_waits_until_the_profile_and_its_rows_are_both_written() {
    let folder = tempfile::tempdir().unwrap();
    let options = options(folder.path());
    let rows = gate_rows_path(&options.output);
    let reply = json!({"profileText": "profile", "gateRowsText": "rows"});
    let held = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| write_pair(&options, &rows, &reply));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!options.output.exists() && !rows.exists());
        drop(held);
        writer.join().unwrap().unwrap();
    });
    assert!(options.output.exists() && rows.exists());
}
