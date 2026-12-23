use super::*;

fn words(command: &[&str]) -> Vec<String> {
    command.iter().map(|word| (*word).to_owned()).collect()
}

fn response(fields: Value) -> Map<String, Value> {
    let Value::Object(response) = fields else {
        unreachable!()
    };
    response
}

#[test]
fn the_tsx_loader_names_the_package_the_image_is_found_from() {
    let loader = "file:///w/node_modules/tsx/dist/loader.mjs";
    assert_eq!(
        tsx_package_dir(&words(&["node", "--import", loader, "x.test.ts"])),
        Some(PathBuf::from("/w/node_modules/tsx"))
    );
    assert_eq!(
        tsx_package_dir(&words(&[
            "node",
            "--import",
            "file:///my%20app/node_modules/tsx/dist/loader.mjs"
        ])),
        Some(PathBuf::from("/my app/node_modules/tsx"))
    );
    assert_eq!(
        tsx_package_dir(&words(&[
            "node",
            "--import",
            "file:/w/node_modules/tsx/dist/loader.mjs?v=1"
        ])),
        Some(PathBuf::from("/w/node_modules/tsx"))
    );
    for command in [
        words(&["node", "--require", loader]),
        words(&["node", "--import", "/w/node_modules/tsx/dist/loader.mjs"]),
        words(&[
            "node",
            "--import",
            "file:///w/node_modules/tsx/dist/esm.mjs",
        ]),
        words(&[
            "node",
            "--import",
            "file:///w/node_modules/tsy/dist/loader.mjs",
        ]),
        words(&["node", "--import"]),
    ] {
        assert_eq!(tsx_package_dir(&command), None, "{command:?}");
    }
}

#[test]
fn only_vitest_and_tsx_runs_need_the_transform_image() {
    let loader = "file:///w/node_modules/tsx/dist/loader.mjs";
    for command in [
        words(&["/usr/bin/node", "/w/node_modules/vitest/vitest.mjs", "run"]),
        words(&["/usr/bin/node", "/w/node_modules/vitest/dist/cli.js", "run"]),
        words(&[
            "/usr/bin/node",
            "--max-old-space-size=4096",
            "/w/node_modules/.bin/vitest",
            "run",
        ]),
        words(&["/usr/bin/node", "--import", loader, "--test", "x.test.ts"]),
    ] {
        assert!(transforms_through_esbuild(&command), "{command:?}");
    }
    // Jest and the other runners load esbuild only when the project's own
    // configuration asks for it, so an esbuild some other dependency left in
    // `node_modules` is not a reason to refuse their run.
    for command in [
        words(&["/usr/bin/node", "/w/node_modules/jest/bin/jest.js", "--ci"]),
        words(&[
            "/usr/bin/node",
            "/w/node_modules/mocha/bin/mocha.js",
            "--watch=false",
        ]),
        words(&["/usr/bin/node", "/w/node_modules/ava/entrypoints/cli.js"]),
        // A test or argument merely named for Vitest is not its entry.
        words(&[
            "/usr/bin/node",
            "/w/node_modules/jest/bin/jest.js",
            "vitest.mjs",
        ]),
        words(&[
            "/usr/bin/node",
            "/w/node_modules/jest/bin/jest.js",
            "src/vitest/x.test.js",
        ]),
        words(&["/usr/bin/node", "--require", loader]),
    ] {
        assert!(!transforms_through_esbuild(&command), "{command:?}");
    }
}

#[test]
fn the_image_starts_only_when_the_resident_allows_it_or_reads_it_as_this_run() {
    let route = readonly::VITEST_ROUTE;
    let allowed = response(json!({"decision": "allow", "policy_action": "allow"}));
    assert!(capability_allowed(&allowed, route));
    let contained = response(json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": route.0,
        "required_execution_profile": route.1,
    }));
    assert!(capability_allowed(&contained, route));
    let mut observed = allowed.clone();
    observed.insert("observe_mode".into(), Value::Bool(true));
    for refused in [
        observed,
        response(json!({"decision": "allow", "policy_action": "require-reapproval"})),
        response(json!({"decision": "deny", "policy_action": "allow"})),
        response(json!({
            "decision": "deny",
            "policy_action": "sandbox-required",
            "reason_code": "native_workspace_containment_required",
            "required_execution_profile": route.1,
        })),
        Map::new(),
    ] {
        assert!(!capability_allowed(&refused, route), "{refused:?}");
    }
}

#[test]
fn the_localhost_preload_is_written_once_and_read_only() {
    let private = tempfile::tempdir().expect("private");
    let preload = write_preload(private.path()).expect("preload");
    assert_eq!(preload, private.path().join("localhost-resolution.cjs"));
    assert_eq!(
        std::fs::read_to_string(&preload).expect("source"),
        LOCALHOST_RESOLUTION
    );
    let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&preload).expect("mode"));
    assert_eq!(mode & 0o777, 0o400);
    assert!(write_preload(private.path()).is_err());
}

#[test]
fn the_images_directory_goes_with_its_guard() {
    let images = Images::create().expect("images");
    let path = images.path.clone();
    std::fs::write(path.join("esbuild"), b"image").expect("image");
    drop(images);
    assert!(!path.exists());
}

/// Run `before`, the preload and then `after` under Node, or `None` when this
/// host has no Node.
fn node_around_preload(before: &str, after: &str) -> Option<std::process::Output> {
    let private = tempfile::tempdir().expect("private");
    let preload = write_preload(private.path()).expect("preload");
    let source = format!(
        "{before}\nrequire({});\n{after}",
        serde_json::to_string(&preload.to_string_lossy()).expect("path"),
    );
    std::process::Command::new("node")
        .args(["-e", &source])
        .output()
        .ok()
}

fn node_with_preload(script: &str) -> Option<std::process::Output> {
    node_around_preload(
        script,
        "console.log(JSON.stringify({usage: process.memoryUsage(), rss: process.memoryUsage.rss()}));",
    )
}

/// The codes, or `saved`, that writing each of `paths` answers with, where
/// making a folder fails with `folder` and writing a file with `file`.
fn save_answers(folder: &str, file: &str, paths: &[&str]) -> Option<Vec<String>> {
    let before = format!(
        "const fs = require('node:fs'); const refuse = (code) => async () => {{ const e = new Error(code); e.code = code; throw e; }}; fs.promises.mkdir = refuse('{folder}'); fs.promises.writeFile = refuse('{file}');"
    );
    let after = format!(
        "import('node:fs/promises').then(async ({{mkdir, writeFile}}) => {{ const answers = []; for (const path of {}) {{ try {{ await mkdir(require('node:path').dirname(path), {{recursive: true}}); await writeFile(path, '{{}}'); answers.push('saved'); }} catch (e) {{ answers.push(e.code); }} }} console.log(JSON.stringify(answers)); }});",
        json!(paths)
    );
    let output = node_around_preload(&before, &after)?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Some(serde_json::from_slice(&output.stdout).expect("json"))
}

#[test]
fn a_refused_save_of_the_results_cache_does_not_fail_the_run() {
    let cache = [
        "/w/node_modules/.vite/results.json",
        "/w/node_modules/.vite/vitest/results.json",
        "/w/node_modules/.vite/vitest/da39a3ee5e6b4b0d3255bfef95601890afd80709/results.json",
        "/w/app/node_modules/.vite/d41d8cd98f00b204e9800998ecf8427e/results.json",
    ];
    for (folder, file) in [
        ("EROFS", "ENOENT"),
        ("ENOENT", "ENOENT"),
        ("EACCES", "EACCES"),
        ("EPERM", "EPERM"),
    ] {
        let Some(answers) = save_answers(folder, file, &cache) else {
            return;
        };
        assert_eq!(answers, vec!["saved"; cache.len()], "{folder} {file}");
    }
}

#[test]
fn any_other_refused_write_still_fails() {
    let other = [
        "/w/results.json",
        "/w/coverage/results.json",
        "/w/node_modules/.vite/deps/results.json",
        "/w/node_modules/pkg/results.json",
        "/w/src/node_modules/.vite.json",
    ];
    let Some(answers) = save_answers("EROFS", "EROFS", &other) else {
        return;
    };
    assert_eq!(answers, vec!["EROFS"; other.len()]);
    // A full disk is not the read-only project, whatever file it stops.
    let cache = ["/w/node_modules/.vite/results.json"];
    assert_eq!(
        save_answers("ENOSPC", "ENOSPC", &cache).unwrap(),
        ["ENOSPC"]
    );
}

#[test]
fn a_refused_memory_read_answers_with_heap_figures() {
    // Inside the sandbox libuv's resident-set read of /proc fails EACCES;
    // tinypool calls memoryUsage() after each task and loses the result.
    let refuse = "const refuse = () => { const e = new Error('EACCES: permission denied, uv_resident_set_memory'); e.code = 'EACCES'; throw e; }; process.memoryUsage = refuse; refuse.rss = refuse;";
    let Some(output) = node_with_preload(refuse) else {
        return;
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    assert!(reply["usage"]["heapUsed"]
        .as_u64()
        .is_some_and(|used| used > 0));
    assert!(reply["rss"].as_u64().is_some_and(|rss| rss > 0));
}

#[test]
fn any_other_memory_error_still_throws() {
    let broken = "const broken = () => { const e = new Error('boom'); e.code = 'EIO'; throw e; }; process.memoryUsage = broken; broken.rss = broken;";
    let Some(output) = node_with_preload(broken) else {
        return;
    };
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("boom"));
}
