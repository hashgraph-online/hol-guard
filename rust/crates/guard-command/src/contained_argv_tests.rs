use super::*;

#[test]
fn program_preflight_preserves_the_classifiers_rejection_and_clock() {
    for tail in [
        json!(["pytest", "-q"]),
        json!(["node", "--max-old-space-size=1", "--test"]),
    ] {
        let mut command = vec![json!("command"), json!("timeout"), json!("20")];
        command.extend_from_slice(tail.as_array().unwrap());
        let legacy = evaluate("command_prefix_split", &json!({ "command": command })).unwrap();
        let answer = evaluate(
            "command_prefix_split",
            &json!({ "command": command, "program_preflight": true }),
        )
        .unwrap();
        let classification = evaluate("contained_kind", &json!({ "command": tail })).unwrap();
        let kinds_or_error = classification.get("value").unwrap_or(&classification);
        assert!(legacy["value"].get("preflight").is_none());
        assert_eq!(answer["value"]["core_index"], legacy["value"]["core_index"]);
        assert_eq!(answer["value"]["preflight"]["core"], tail);
        assert_eq!(answer["value"]["preflight"]["seconds"], 20);
        assert_eq!(
            answer["value"]["preflight"]["classification"],
            *kinds_or_error
        );
        if tail[0] == "node" {
            assert_eq!(classification["reason_code"], NODE_INVALID);
        }
    }
}

#[test]
fn current_main_unittest_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/contained_unittest_parity.json"
    ))
    .unwrap();
    assert_eq!(vectors["cases"].as_array().unwrap().len(), 13);
    for case in vectors["cases"].as_array().unwrap() {
        assert_eq!(
            evaluate(case["operation"].as_str().unwrap(), &case["input"]).unwrap(),
            case["expected"]
        );
    }
}

#[test]
fn incoming_main_node_and_tsx_script_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/contained_script_parity.json"
    ))
    .unwrap();
    assert_eq!(vectors["cases"].as_array().unwrap().len(), 44);
    for case in vectors["cases"].as_array().unwrap() {
        // Windows also runs a plain workspace script in the read-only
        // AppContainer, so a case can name the answer it gets there.
        let expected = match case.get("windows_expected") {
            Some(expected) if cfg!(windows) => expected,
            _ => &case["expected"],
        };
        assert_eq!(
            evaluate(case["operation"].as_str().unwrap(), &case["input"]).unwrap(),
            *expected,
            "{case}"
        );
    }
}

#[test]
fn relative_node_module_entries_stay_node_tools() {
    for argument in [
        "node_modules/eslint/bin/eslint.js",
        "./node_modules/eslint/bin/eslint.js",
        "/work/app/node_modules/eslint/bin/eslint.js",
        "node_modules/typescript/bin/tsc",
        "node_modules/vite/bin/vite.js",
    ] {
        let result = evaluate(
            "contained_kind",
            &json!({"command": ["node", argument, "src"]}),
        )
        .unwrap();
        assert_eq!(result["value"]["node_tool"], true, "{argument} {result}");
        assert_eq!(result["value"]["vitest"], false, "{argument}");
    }
    for argument in [
        "xnode_modules/eslint/bin/eslint.js",
        "node_modules_evil/eslint/bin/eslint.js",
        "eslint/bin/eslint.js",
    ] {
        let result = evaluate("contained_kind", &json!({"command": ["node", argument]})).unwrap();
        assert_eq!(result["value"]["node_tool"], false, "{argument} {result}");
    }
}

#[test]
fn original_portable_contained_argv_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/contained_execution_parity.json"
    ))
    .unwrap();
    let mut count = 0;
    for case in vectors["cases"].as_array().unwrap() {
        // No caller asks for the test-script screen as an operation any more,
        // so its recorded vectors read the screen the planners still use.
        if case["operation"] == "test_script" {
            let input = &case["input"];
            let named = named_test_script(
                input["value"].as_str().unwrap(),
                input["node"].as_bool().unwrap_or(false),
            );
            assert_eq!(json!({ "value": named }), case["expected"], "case={case}");
            count += 1;
            continue;
        }
        if let Some(result) = evaluate(case["operation"].as_str().unwrap(), &case["input"]) {
            assert_eq!(result, case["expected"], "case={case}");
            count += 1;
        }
    }
    assert!(count >= 80);
}

#[test]
fn bun_inline_eval_is_exact_argv_only() {
    for flag in ["-e", "--eval", "-p", "--print"] {
        let result = evaluate(
            "contained_kind",
            &json!({"command": ["bun", flag, "console.log(1)"]}),
        )
        .unwrap();
        assert_eq!(result["value"]["inline_eval"], true, "{flag} {result}");
    }
    for command in [
        json!(["bun", "-e"]),
        json!(["bun", "-e", "1", "extra"]),
        json!(["bun", "--smol", "-e", "1"]),
        json!(["bun", "run", "-e", "1"]),
        json!(["bun", "script.ts"]),
        json!(["bunx", "-e", "1"]),
        json!(["bun-evil", "-e", "1"]),
    ] {
        let result = evaluate("inline_eval", &json!({ "command": command })).unwrap();
        assert_eq!(result["value"], false, "{command} {result}");
    }
}

#[test]
fn only_a_bare_pnpm_exec_reads_as_vitest() {
    let kind = evaluate(
        "contained_kind",
        &json!({"command": ["pnpm", "exec", "vitest", "run", "a.test.ts"]}),
    )
    .unwrap();
    assert_eq!(kind["value"]["vitest"], true, "{kind}");
    assert_eq!(kind["value"]["node_tool"], false, "{kind}");
    let arguments = evaluate(
        "vitest_arguments",
        &json!({"command": ["pnpm", "exec", "vitest", "run", "a.test.ts"]}),
    )
    .unwrap();
    assert_eq!(arguments["value"], json!(["run", "a.test.ts"]));
    for command in [
        json!(["pnpm", "exec", "-c", "vitest", "run"]),
        json!(["pnpm", "-r", "exec", "vitest", "run"]),
        json!(["pnpm", "exec", "--filter", "app", "vitest", "run"]),
        json!(["pnpm", "exec", "vitest", "watch"]),
        json!(["pnpm", "dlx", "vitest", "run"]),
        json!(["pnpm-evil", "exec", "vitest", "run"]),
    ] {
        let result = evaluate("vitest_arguments", &json!({ "command": command })).unwrap();
        assert!(result.get("value").is_none(), "{command} {result}");
    }
}

/// The route that admits `npm exec` peels npm's own exec options, so the sink
/// has to read the same argv or the run it planned is not the run that was
/// admitted.
#[test]
fn npm_exec_reads_the_runner_behind_its_own_options() {
    for command in [
        json!(["npm", "exec", "--no", "--", "vitest", "run"]),
        json!(["npm", "exec", "--prefer-offline", "vitest", "run"]),
        json!(["npm", "x", "-y", "--silent", "vitest", "run"]),
    ] {
        let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
        assert_eq!(kind["value"]["vitest"], true, "{command} {kind}");
        assert_eq!(kind["value"]["node_tool"], false, "{command} {kind}");
        let arguments = evaluate("vitest_arguments", &json!({ "command": command })).unwrap();
        assert_eq!(arguments["value"], json!(["run"]), "{command}");
    }
    for command in [
        // `--workspace` chooses which package the run reaches, so it is not
        // one of the options that only precede the tool.
        json!(["npm", "exec", "--workspace", "app", "vitest", "run"]),
        // pnpm's and yarn's exec options select packages too, and neither is
        // read from npx's table.
        json!(["pnpm", "exec", "--no", "vitest", "run"]),
        json!(["yarn", "exec", "--no", "vitest", "run"]),
        json!(["npm", "exec", "--no", "--"]),
    ] {
        let result = evaluate("vitest_arguments", &json!({ "command": command })).unwrap();
        assert!(result.get("value").is_none(), "{command} {result}");
    }
}

/// The admission and the classifier read one spelling, so the kind the sink
/// plans is always the kind the admitting reason names. `manager_exec_tool`
/// takes that one reading rather than keeping a second copy of it beside the
/// admission's: if the two answered differently, a widening on either side
/// would admit a run on one route and leave the sink refusing it on another.
#[test]
fn the_classifier_reads_the_local_bin_spelling_the_admission_reads() {
    for (command, tool) in [
        (json!(["pnpm", "exec", "vitest", "run"]), "vitest"),
        (json!(["npm", "exec", "--", "jest", "--ci"]), "jest"),
        (
            json!(["npm", "x", "--yes", "mocha", "--reporter", "spec"]),
            "mocha",
        ),
        (json!(["yarn", "exec", "tsc", "--noEmit"]), "tsc"),
    ] {
        let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
        let expected = tool == "tsc";
        assert_eq!(kind["value"]["node_tool"], expected, "{command} {kind}");
        assert_eq!(kind["value"]["vitest"], !expected, "{command} {kind}");
    }
    // pnpm resolves a bare word against the manifest before it falls back to
    // `pnpm exec`, and since pnpm 7 the words behind that word go to the
    // script, so the shorthand cannot be read as the local-bin run without the
    // manifest neither side here sees. Both readings leave it alone together.
    for command in [
        json!(["pnpm", "vitest", "run"]),
        json!(["pnpm", "jest", "--ci"]),
        json!(["pnpm", "tsc", "--noEmit"]),
        json!(["pnpm", "test"]),
        json!(["pnpm", "run", "test"]),
        json!(["pnpm", "-r", "vitest", "run"]),
    ] {
        let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
        assert_eq!(kind["value"]["vitest"], false, "{command} {kind}");
    }
}

/// The sink plans the call again from its own snapshot, so it has to be able
/// to ask for the same reading the pre-tool pass made of an activation or a
/// trailing group.
#[test]
fn contained_target_answers_the_sink() {
    let root = std::env::temp_dir().join(format!("contained-argv-venv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let venv = root.join("project/.venv");
    std::fs::create_dir_all(venv.join("bin")).unwrap();
    std::fs::write(
        venv.join("pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.12.0\n",
    )
    .unwrap();
    std::fs::write(
        venv.join("bin/activate"),
        format!(
            "VIRTUAL_ENV='{environment}'\nexport VIRTUAL_ENV\n_OLD_VIRTUAL_PATH=\"$PATH\"\nPATH=\"$VIRTUAL_ENV/bin:$PATH\"\nexport PATH\n",
            environment = venv.display()
        ),
    )
    .unwrap();
    std::fs::write(venv.join("bin/pytest"), "#!/bin/sh\nexit 0\n").unwrap();
    let project = root.join("project");
    let input = json!({
        "text": "source .venv/bin/activate && pytest -q",
        "cwd": project.to_str().unwrap(),
        "home": root.to_str().unwrap(),
    });
    let projected = evaluate("contained_target", &input).unwrap();
    assert_eq!(
        projected["value"],
        json!(".venv/bin/pytest -q"),
        "{projected}"
    );
    // An activation the scan cannot read through leaves the command whole.
    let unread = json!({
        "text": "source /nowhere/bin/activate && pytest -q",
        "cwd": project.to_str().unwrap(),
        "home": root.to_str().unwrap(),
    });
    assert_eq!(
        evaluate("contained_target", &unread).unwrap()["value"],
        Value::Null
    );
    // A trailing group runs exactly the list inside it, around an activation
    // or not.
    for (text, expected) in [
        ("(.venv/bin/pytest -q)", ".venv/bin/pytest -q"),
        ("( .venv/bin/pytest -q )", ".venv/bin/pytest -q"),
        ("{ .venv/bin/pytest -q; }", ".venv/bin/pytest -q"),
        (
            "(source .venv/bin/activate && pytest -q)",
            ".venv/bin/pytest -q",
        ),
    ] {
        let grouped = json!({
            "text": text,
            "cwd": project.to_str().unwrap(),
            "home": root.to_str().unwrap(),
        });
        assert_eq!(
            evaluate("contained_target", &grouped).unwrap()["value"],
            json!(expected),
            "{text}"
        );
    }
    // A group behind a conditional that holds a list keeps its parentheses:
    // flattened, `touch b` would run whether or not `false` succeeded.
    let conditional = json!({
        "text": "false && (.venv/bin/pytest -q; touch b)",
        "cwd": project.to_str().unwrap(),
        "home": root.to_str().unwrap(),
    });
    assert_eq!(
        evaluate("contained_target", &conditional).unwrap()["value"],
        Value::Null
    );
    // A plain call is its own answer.
    let plain = json!({
        "text": ".venv/bin/pytest -q",
        "cwd": project.to_str().unwrap(),
        "home": root.to_str().unwrap(),
    });
    assert_eq!(
        evaluate("contained_target", &plain).unwrap()["value"],
        Value::Null
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn contained_target_reads_a_bounded_inline_shell_as_its_script() {
    // The review reads `bash -ec 'pytest -q'` as `pytest -q`, so the sink has
    // to plan that script or it refuses the run the review sent it.
    for (text, script) in [
        ("bash -ec 'pytest -q'", "pytest -q"),
        ("sh -c 'pytest -q'", "pytest -q"),
        ("bash -e -c 'pytest -q'", "pytest -q"),
    ] {
        let input = json!({ "text": text });
        assert_eq!(
            evaluate("contained_target", &input).unwrap()["value"],
            json!(script),
            "{text}"
        );
    }
    // A shell that reads more than its script, a script of several commands
    // (run bare, it would lose `-e`), a script that expands, a brace Bash would
    // expand, or a command with no shell in front stays whole.
    for text in [
        "bash -lc 'pytest -q'",
        "zsh -c 'pytest -q'",
        "bash -ec 'pytest -q; echo done'",
        "bash -ec 'pytest -q && rm -rf x'",
        "bash -ec 'pytest -q | tee log'",
        "bash -c 'pytest \"$X\"'",
        "bash -ec 'python3 build.py {fast,full}'",
        "bash -ec 'python3 build.py ~+'",
        "bash -ec 'python3 build.py ~-/out'",
        "bash -ec 'python3 build.py ~1'",
        "pytest -q",
    ] {
        let input = json!({ "text": text });
        assert_eq!(
            evaluate("contained_target", &input).unwrap()["value"],
            Value::Null,
            "{text}"
        );
    }
}

#[path = "contained_argv_program_tests.rs"]
mod program;
#[path = "contained_argv_script_tests.rs"]
mod script;

/// Bun reads its own `--cwd` ahead of the tool, so `bunx --cwd app tsc` is
/// the `tsc` run the route admits, and the sink has to plan it as that tool
/// rather than as a test runner the words in front of `tsc` never name.
#[test]
fn a_runner_directory_ahead_of_the_tool_keeps_the_tool_kind() {
    for command in [
        json!(["bunx", "--cwd", "app", "tsc", "--noEmit"]),
        json!(["bunx", "--cwd=app", "tsc", "--noEmit"]),
        json!([
            "bunx",
            "--no-install",
            "--cwd",
            "packages/app",
            "eslint",
            "src"
        ]),
        json!([
            "bunx",
            "--cwd",
            "app",
            "--no-install",
            "prettier",
            "--check",
            "."
        ]),
        json!(["bun", "x", "--cwd", "app", "tsc", "--noEmit"]),
    ] {
        let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
        assert_eq!(kind["value"]["node_tool"], true, "{command} {kind}");
    }
    // A test runner behind the same option stays a test run.
    let command = json!(["bunx", "--cwd", "app", "vitest", "run"]);
    let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
    assert_eq!(kind["value"]["node_tool"], false, "{kind}");
    assert_eq!(kind["value"]["vitest"], true, "{kind}");
    // npm has no `--cwd`, so the word after it is not peeled as a directory.
    let command = json!(["npx", "--cwd", "app", "tsc"]);
    let kind = evaluate("contained_kind", &json!({ "command": command })).unwrap();
    assert_eq!(kind["value"]["node_tool"], false, "{kind}");
}

#[test]
fn only_vitest_and_tsx_runs_ask_for_the_transform_image() {
    let required = |command: Value| {
        evaluate("transform_image_required", &json!({ "command": command })).unwrap()["value"]
            .clone()
    };
    for command in [
        json!(["node", "node_modules/vitest/vitest.mjs", "run"]),
        json!([
            "node",
            "--import",
            "file:///w/node_modules/tsx/dist/loader.mjs",
            "a.test.ts"
        ]),
    ] {
        assert_eq!(required(command.clone()), json!(true), "{command}");
    }
    for command in [
        json!([
            "node",
            "node_modules/jest/bin/jest.js",
            "--ci",
            "--runInBand"
        ]),
        json!(["node", "node_modules/mocha/bin/mocha.js"]),
        json!(["node", "node_modules/jest/bin/jest.js", "vitest.mjs"]),
    ] {
        assert_eq!(required(command.clone()), json!(false), "{command}");
    }
}

#[test]
fn a_python_heredoc_is_planned_as_the_inline_program_it_holds() {
    let words = |text: &str| {
        evaluate("command_words", &json!({ "command_text": text })).unwrap()["value"].clone()
    };
    assert_eq!(
        words("python3 - <<'PY'\nimport sys\nprint(sys.version)\nPY"),
        json!(["python3", "-c", "import sys\nprint(sys.version)"])
    );
    // Anything the heredoc reader refuses keeps the plain lexer's reading.
    assert_eq!(words("pytest -q tests"), json!(["pytest", "-q", "tests"]));
    assert_ne!(
        words("python3 - <<'PY'\nprint(1)\nPY\nrm -rf x"),
        json!(["python3", "-c", "print(1)"])
    );
}
