use super::*;

fn words(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn the_shim_is_known_by_its_installed_path_only() {
    let layout = Layout::from_executable(Path::new("/home/dev/.hol-guard/shell/omp/bash")).unwrap();
    assert_eq!(layout.guard_home, Path::new("/home/dev/.hol-guard"));
    assert_eq!(layout.harness, "omp");
    assert_eq!(layout.shell, "/bin/bash");
    for path in [
        "/g/shell/claude-code/zsh",
        "/g/bin/hol-guard-runtime",
        "/g/shell/omp/sh",
        "/g/shell/omp/fish",
        "/g/other/omp/bash",
        "/g/shell/Omp/bash",
        "/g/shell/../bash",
        "/bin/bash",
        "bash",
    ] {
        assert_eq!(Layout::from_executable(Path::new(path)), None, "{path}");
    }
}

#[test]
fn only_a_single_dash_c_call_is_a_call() {
    let cases: [(&[&str], Invocation<'_>); 11] = [
        (&["-c", "ls"], Invocation::Call("ls")),
        (&["-lc", "ls"], Invocation::Call("ls")),
        (&["-lx", "ls"], Invocation::Other),
        (&["-l", "-c", "ls"], Invocation::Call("ls")),
        (&["--login", "-i", "-c", "ls"], Invocation::Call("ls")),
        (&["-c", "ls", "name", "argument"], Invocation::Other),
        (&["-c"], Invocation::Other),
        (&[], Invocation::Other),
        (&["script.sh"], Invocation::Other),
        (&["-x", "-c", "ls"], Invocation::Other),
        (&["-c", "-l", "ls"], Invocation::Other),
    ];
    for (arguments, expected) in cases {
        let arguments = words(arguments);
        assert_eq!(invocation(&arguments), expected, "{arguments:?}");
    }
}

#[test]
fn an_invocation_with_no_call_runs_nowhere() {
    let layout = Layout::from_executable(Path::new("/g/shell/omp/bash")).unwrap();
    assert_eq!(run(&layout, &words(&["script.sh"])), REFUSED);
    assert_eq!(run(&layout, &[]), REFUSED);
}

#[test]
fn a_call_without_a_receipt_goes_to_the_sink_with_its_text_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    let temp = root.path().join("temp");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&temp).unwrap();
    let layout = Layout {
        guard_home: root.path().join("guard"),
        harness: "omp".to_owned(),
        shell: "/bin/bash",
    };
    let text = "printf '%s\\n' \"$PWD\" | wc -c";
    let arguments = sink_arguments(&layout, "session-1", &work, text, &temp).unwrap();
    let value = |name: &str| {
        let at = arguments.iter().position(|word| word == name).unwrap();
        arguments[at + 1].clone()
    };
    assert_eq!(value("--harness"), "omp");
    let workspace = std::fs::canonicalize(&work).unwrap();
    assert_eq!(value("--workspace"), workspace.to_str().unwrap());
    let request = PathBuf::from(value("--request-file"));
    assert!(request.starts_with(&temp));
    let bytes = std::fs::read(&request).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        value("--request-sha256")
    );
    let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snapshot["payload"]["tool_input"]["command"], text);
    assert_eq!(snapshot["payload"]["cwd"], workspace.to_str().unwrap());
    assert_eq!(snapshot["payload"]["session_id"], "session-1");
}

#[test]
fn only_the_hooks_exact_sink_text_for_this_runtime_skips_the_box() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("hol-guard-runtime");
    let other = root.path().join("other-runtime");
    std::fs::write(&runtime, b"").unwrap();
    std::fs::write(&other, b"").unwrap();
    let link = root.path().join("bash");
    std::os::unix::fs::symlink(&runtime, &link).unwrap();
    let sink = |program: &Path, tail: &str| {
        format!(
            "{} contained-workspace-sink --harness omp --request-sha256 ab{tail}",
            crate::mcp_proxy_shlex::quote(program.to_str().unwrap())
        )
    };
    assert_eq!(
        rewritten_sink(&sink(&runtime, ""), &link),
        Some(
            ["--harness", "omp", "--request-sha256", "ab"]
                .map(str::to_owned)
                .to_vec()
        )
    );
    for text in [
        sink(&other, ""),
        sink(&runtime, " ; touch marker"),
        sink(&runtime, " && touch marker"),
        sink(&runtime, " $(touch marker)"),
        sink(&runtime, "  "),
        format!("{} other-verb --harness omp", runtime.display()),
        "contained-workspace-sink --harness omp".to_owned(),
    ] {
        assert_eq!(rewritten_sink(&text, &link), None, "{text}");
    }
}
