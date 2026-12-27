//! What an agent, an editor or Git loads on its own is read in the sandbox and
//! never changed from it. The twins that only read one land.
use super::files_tests::{run_wide, wide};
use super::refusal::ASK_AGAIN;
use super::tests::{Act, Bench};
use super::*;

const PROTECTED: [(&str, &str); 7] = [
    ("docs", "AGENTS.md"),
    ("docs", "docs/claude.md"),
    (".vscode", ".vscode/tasks.json"),
    (".claude", ".claude/settings.json"),
    (".github/workflows", ".github/workflows/build.yml"),
    ("docs", ".mcp.json"),
    ("docs", ".gitattributes"),
];

/// Runs a list that has to end with nothing of it applied.
fn refused(bench: &Bench, text: &str) {
    let planned = wide(bench, text);
    let argv = &planned["value"]["box"]["argv"];
    assert!(argv.is_array(), "{text}: {planned}");
    let argv: Vec<String> = serde_json::from_value(argv.clone()).unwrap();
    let ended = bench.start(&request(&argv[2..]).unwrap());
    let refusal = ended.result.expect_err(text);
    assert_eq!(refusal.reason, NOT_APPLIED, "{text}: {refusal:?}");
    let because = guard_contained_process::PROTECTED_LEFT;
    assert!(refusal.message.contains(because), "{text}: {refusal:?}");
    assert!(refusal.message.contains(ASK_AGAIN), "{text}: {refusal:?}");
    assert!(bench.asks(text), "{text}");
    bench.untouched();
}

#[test]
fn a_program_that_changes_a_protected_file_applies_nothing() {
    for (folder, file) in PROTECTED {
        for there in [false, true] {
            let bench = Bench::new(true);
            if there {
                bench.put(file, "kept");
            }
            let acts = [
                Act::Write("made.txt", "x"),
                Act::Folder(folder),
                Act::Write(file, "changed"),
            ];
            let Some(tool) = bench.program("tool", &acts) else {
                return;
            };
            refused(&bench, &format!("{tool}; echo done"));
            assert_eq!(
                bench.has(file).as_deref(),
                there.then_some("kept"),
                "{file}"
            );
        }
    }
}

#[test]
fn a_file_step_that_changes_a_protected_file_applies_nothing() {
    for text in [
        "touch made.txt && cp notes.txt AGENTS.md",
        "touch made.txt && mv docs/CLAUDE.md docs/plain.md",
        "touch made.txt && rm -rf docs",
        "touch made.txt && cp notes.txt docs/AGENTS.md",
    ] {
        let bench = Bench::new(true);
        bench.put("docs/CLAUDE.md", "kept");
        refused(&bench, text);
        assert_eq!(
            bench.has("docs/CLAUDE.md").as_deref(),
            Some("kept"),
            "{text}"
        );
        assert_eq!(bench.has("AGENTS.md"), None, "{text}");
        assert_eq!(bench.has("docs/AGENTS.md"), None, "{text}");
    }
}

#[test]
fn a_run_beside_protected_files_still_lands() {
    let bench = Bench::new(true);
    for (_, file) in PROTECTED {
        bench.put(file, "kept");
    }
    let acts = [Act::Write("docs/made.txt", "x")];
    let Some(tool) = bench.program("tool", &acts) else {
        return;
    };
    let text = format!("{tool} && cp AGENTS.md docs/copy.txt && cat docs/copy.txt");
    let (stdout, stderr, status) = run_wide(&bench, &text);
    assert_eq!((stdout.as_str(), stderr.as_str(), status), ("kept", "", 0));
    assert_eq!(bench.has("docs/made.txt").as_deref(), Some("x"));
    assert_eq!(bench.has("docs/copy.txt").as_deref(), Some("kept"));
    for (_, file) in PROTECTED {
        assert_eq!(bench.has(file).as_deref(), Some("kept"), "{file}");
    }
}

#[test]
fn a_root_that_is_a_protected_folder_keeps_every_file() {
    let above = tempfile::tempdir().unwrap();
    let mut bench = Bench::new(true);
    bench.workspace = tempfile::Builder::new()
        .prefix(".vscode")
        .rand_bytes(0)
        .tempdir_in(above.path())
        .unwrap();
    bench.put("notes.txt", "first");
    bench.put(".git/config", "[core]\n");
    bench.put(".env", "KEEP=1");
    bench.put("tasks.json", "kept");
    refused(&bench, "cp notes.txt tasks.json; echo done");
    assert_eq!(bench.has("tasks.json").as_deref(), Some("kept"));
}
