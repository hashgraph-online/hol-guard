//! Whole lists run against the layer's copy: the quiet ones land once with an
//! undo record, the stopped ones leave every live file as it was.
use super::*;
use crate::undo_journal_cli::{journal as undo, Target};
use std::collections::BTreeSet;

const HARNESS: &str = "claude-code";
/// One thing a fixture program does. `OUTSIDE` in a text is a folder beside
/// the workspace, and `LIVE` the workspace itself.
enum Act<'a> {
    Write(&'a str, &'a str),
    Append(&'a str, &'a str),
    Folder(&'a str),
    Shell(&'a str),
    Print(&'a str),
    Exit(i32),
}

struct Bench {
    workspace: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    outside: tempfile::TempDir,
}

/// What one command printed and how it ended.
#[derive(Debug)]
struct Outcome {
    stdout: String,
    stderr: String,
    result: Result<i32, Refusal>,
}

impl Bench {
    fn new(on: bool) -> Self {
        let bench = Self {
            workspace: tempfile::tempdir().unwrap(),
            guard_home: tempfile::tempdir().unwrap(),
            outside: tempfile::tempdir().unwrap(),
        };
        let names = on.then(|| HARNESS.to_owned()).into_iter().collect();
        bench.switch(names);
        bench.put("notes.txt", "first");
        bench.put(".env", "KEEP=1");
        bench.put(".git/config", "[core]\n");
        bench
    }

    fn switch(&self, names: BTreeSet<String>) {
        let gate = contained_entry::Gate::new(names).unwrap();
        contained_entry::write(self.guard_home.path(), &gate).unwrap();
    }

    fn put(&self, name: &str, text: &str) {
        let path = self.workspace.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn has(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.workspace.path().join(name)).ok()
    }

    /// Writes a program of the workspace that does `acts`, and returns the
    /// command that starts it: Node.js where the machine has it, else an
    /// all-users Python. `None` skips the test on a machine with neither.
    fn program(&self, name: &str, acts: &[Act<'_>]) -> Option<String> {
        let live = canonical(self.workspace.path()).unwrap();
        let quoted = |text: &str| {
            let text = text.replace("OUTSIDE", &self.outside.path().to_string_lossy());
            json!(text.replace("LIVE", &live.to_string_lossy())).to_string()
        };
        if on_path("node.exe") {
            let lines = acts.iter().map(|act| match act {
                Act::Write(path, text) => {
                    format!("fs.writeFileSync({}, {});\n", quoted(path), quoted(text))
                }
                Act::Append(path, text) => {
                    format!("fs.appendFileSync({}, {});\n", quoted(path), quoted(text))
                }
                Act::Folder(path) => {
                    format!("fs.mkdirSync({}, {{recursive: true}});\n", quoted(path))
                }
                Act::Shell(text) => {
                    format!("require('child_process').execSync({});\n", quoted(text))
                }
                Act::Print(text) => format!("console.log({});\n", quoted(text)),
                Act::Exit(status) => format!("process.exit({status});\n"),
            });
            let program = "const fs = require('fs');\n".to_owned() + &lines.collect::<String>();
            let entry = format!("node_modules/fixture-tool/{name}.js");
            self.put("node_modules/fixture-tool/package.json", "{}");
            self.put(&entry, &program);
            return Some(format!("node {entry}"));
        }
        if !on_path("python.exe") {
            eprintln!("skipped: neither Node.js nor Python on PATH");
            return None;
        }
        let write = |path: &str, mode: &str, text: &str| {
            let (path, text) = (quoted(path), quoted(text));
            format!("with open({path}, '{mode}') as file:\n    file.write({text})\n")
        };
        let lines = acts.iter().map(|act| match act {
            Act::Write(path, text) => write(path, "w", text),
            Act::Append(path, text) => write(path, "a", text),
            Act::Folder(path) => format!("os.makedirs({}, exist_ok=True)\n", quoted(path)),
            Act::Shell(text) => {
                format!("subprocess.run({}, shell=True, check=True)\n", quoted(text))
            }
            Act::Print(text) => format!("print({})\n", quoted(text)),
            Act::Exit(status) => format!("sys.exit({status})\n"),
        });
        let program = "import os, subprocess, sys\n".to_owned() + &lines.collect::<String>();
        let script = format!("tools/{name}.py");
        self.put(&script, &program);
        Some(format!("python3 {script}"))
    }

    fn input(&self, text: &str) -> Value {
        json!({
            "text": text,
            "workspace": canonical(self.workspace.path()).unwrap(),
            "home": canonical(self.outside.path()).unwrap(),
            "guard_home": canonical(self.guard_home.path()).unwrap(),
            "harness": HARNESS,
            "timeout_seconds": 60,
            "search_path": std::env::var("PATH").unwrap(),
        })
    }

    fn planned(&self, text: &str) -> Value {
        crate::windows_workspace::prepare(&self.input(text))
    }

    fn boxed(&self, text: &str) -> bool {
        let planned = self.planned(text);
        assert!(planned["value"].is_object(), "{text}: {planned}");
        !planned["value"]["box"].is_null()
    }

    /// Runs `text` from the words the sink would start.
    fn run(&self, text: &str) -> Outcome {
        let planned = self.planned(text);
        let argv = &planned["value"]["box"]["argv"];
        assert!(argv.is_array(), "{text}: {planned}");
        let argv: Vec<String> = serde_json::from_value(argv.clone()).unwrap();
        assert!(is_command(&argv[1..]));
        self.start(&request(&argv[2..]).unwrap())
    }

    fn start(&self, request: &Request) -> Outcome {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = run(
            request,
            &mut output::Sinks {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        );
        Outcome {
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
            result,
        }
    }

    fn records(&self) -> Vec<String> {
        let answer = undo::list(self.guard_home.path(), None).unwrap();
        let sessions = answer["sessions"].as_array().unwrap();
        let name = |session: &Value| session["session"].as_str().unwrap().to_owned();
        sessions.iter().map(name).collect()
    }

    /// The command changed nothing and left no record.
    fn untouched(&self) {
        assert_eq!(self.has("notes.txt").as_deref(), Some("first"));
        assert_eq!(self.has(".env").as_deref(), Some("KEEP=1"));
        assert_eq!(self.has(".git/config").as_deref(), Some("[core]\n"));
        assert_eq!(self.has("made.txt"), None);
        assert_eq!(self.records(), Vec::<String>::new());
        assert_eq!(std::fs::read_dir(self.outside.path()).unwrap().count(), 0);
    }
}

fn on_path(name: &str) -> bool {
    let path = std::env::var("PATH").unwrap();
    crate::windows_readonly::first_on_path(&[name.to_owned()], &path).is_some()
}

#[test]
fn a_list_is_boxed_only_with_the_switch_on() {
    let off = Bench::new(false);
    let plain = off.planned("rm notes.txt && ls");
    assert_eq!(plain["value"]["box"], Value::Null);
    assert!(!plain["value"].as_object().unwrap().contains_key("box"));
    let on = Bench::new(true);
    assert!(on.boxed("rm notes.txt && ls"));
    let mut other = on.input("rm notes.txt && ls");
    other["harness"] = json!("codex");
    let other = crate::windows_workspace::prepare(&other);
    assert_eq!(other["value"]["box"], Value::Null);
    // A caller that names no harness gets the plan it always got.
    let mut unnamed = on.input("rm notes.txt && ls");
    unnamed.as_object_mut().unwrap().remove("harness");
    let unnamed = crate::windows_workspace::prepare(&unnamed);
    assert_eq!(unnamed["value"]["box"], Value::Null);
}

#[test]
fn a_list_the_box_cannot_run_keeps_its_route() {
    let bench = Bench::new(true);
    bench.put("node_modules/tool/index.js", "");
    for text in [
        // Nothing to change.
        "ls",
        // The copy does not hold these names.
        "rm -rf node_modules && ls",
        // Longer than a command line can carry.
        &format!("rm notes.txt && echo {}", "a".repeat(MAX_TEXT_UNITS)),
    ] {
        let planned = bench.planned(text);
        assert_eq!(planned["value"]["box"], Value::Null, "{text:.60}");
    }
}

#[test]
fn a_removal_lands_once_and_can_be_taken_back() {
    let bench = Bench::new(true);
    bench.put("src/keep.txt", "kept");
    let outcome = bench.run("rm notes.txt && ls");
    assert_eq!(outcome.result.unwrap(), 0, "{}", outcome.stderr);
    assert_eq!(outcome.stdout, "src\n");
    assert_eq!(bench.has("notes.txt"), None);
    let records = bench.records();
    assert_eq!(records.len(), 1);

    // The record names its workspace, but only the caller's folder counts.
    let target = Target::Call(records[0].clone());
    let home = bench.guard_home.path();
    for elsewhere in [None, Some(bench.outside.path())] {
        assert_eq!(
            undo::restore(home, &target, elsewhere).unwrap_err(),
            "undo_workspace_required"
        );
    }
    assert_eq!(bench.has("notes.txt"), None);
    let restored = undo::restore(home, &target, Some(bench.workspace.path())).unwrap();
    assert_eq!(restored["restored"], 1, "{restored}");
    assert_eq!(bench.has("notes.txt").as_deref(), Some("first"));
    assert_eq!(bench.records().len(), 2);
}

#[test]
fn every_step_sees_the_one_before_and_the_changes_land_together() {
    use Act::{Append, Exit, Print, Write};
    let bench = Bench::new(true);
    let Some(one) = bench.program("one", &[Write("made.txt", "one")]) else {
        return;
    };
    let two = [Append("made.txt", "+two"), Print("second")];
    let two = bench.program("two", &two).unwrap();
    let bad = [Write("late.txt", "x"), Exit(3)];
    let bad = bench.program("bad", &bad).unwrap();
    let outcome = bench.run(&format!("{one} && {two} && ls && {bad}"));
    assert_eq!(outcome.result.unwrap(), 3, "{}", outcome.stderr);
    let printed: Vec<&str> = outcome.stdout.lines().collect();
    assert_eq!(printed[0], "second");
    assert!(printed.contains(&"made.txt"), "{printed:?}");
    assert_eq!(bench.has("made.txt").as_deref(), Some("one+two"));
    // A failing program keeps what it wrote, as it does without the box.
    assert_eq!(bench.has("late.txt").as_deref(), Some("x"));
    assert_eq!(bench.records().len(), 1);
}

#[test]
fn a_change_to_a_withheld_name_applies_nothing() {
    use Act::{Folder, Write};
    for (folder, file) in [
        ("src", ".env"),
        (".git/hooks", ".git/hooks/pre-commit"),
        ("deep", "deep/.env"),
    ] {
        let bench = Bench::new(true);
        let acts = [
            Write("made.txt", "x"),
            Write("notes.txt", "x"),
            Folder(folder),
            Write(file, "x"),
        ];
        let Some(tool) = bench.program("tool", &acts) else {
            return;
        };
        let outcome = bench.run(&tool);
        let refusal = outcome.result.expect_err(file);
        assert_eq!(refusal.reason, NOT_APPLIED, "{file}: {refusal:?}");
        assert!(refusal.message.contains("withholds"), "{refusal:?}");
        bench.untouched();
    }
}

#[test]
fn a_write_outside_the_root_does_not_land() {
    use Act::{Shell, Write};
    for reach in [
        Write("OUTSIDE/x.txt", "x"),
        // The same write through a second shell.
        Shell("echo x>OUTSIDE\\x.txt"),
        // The live root itself is outside the copy the program is given.
        Write("LIVE/made.txt", "x"),
    ] {
        let bench = Bench::new(true);
        let Some(tool) = bench.program("tool", &[reach]) else {
            return;
        };
        let outcome = bench.run(&tool);
        assert_ne!(outcome.result.unwrap(), 0, "{}", outcome.stderr);
        bench.untouched();
    }
}

#[test]
fn removing_the_workspace_or_its_git_data_is_not_a_list() {
    let bench = Bench::new(true);
    let root = canonical(bench.workspace.path()).unwrap();
    let root = root.to_string_lossy().replace('\\', "/");
    for text in [
        "rm -rf .git",
        "rm -rf .",
        &format!("rm -rf {root}"),
        "bash -c 'rm -rf notes.txt'",
        "cmd /c del notes.txt",
    ] {
        let planned = bench.planned(text);
        assert_eq!(planned["value"]["box"], Value::Null, "{text}: {planned}");
    }
    bench.untouched();
}

#[test]
fn a_workspace_that_cannot_be_copied_starts_nothing() {
    let bench = Bench::new(true);
    std::fs::hard_link(
        bench.workspace.path().join("notes.txt"),
        bench.workspace.path().join("second.txt"),
    )
    .unwrap();
    let outcome = bench.run("rm second.txt && ls");
    let refusal = outcome.result.unwrap_err();
    assert_eq!(refusal.reason, UNAVAILABLE, "{refusal:?}");
    assert_eq!(outcome.stdout, "");
    assert_eq!(bench.has("second.txt").as_deref(), Some("first"));
    bench.untouched();
}

#[test]
fn without_a_place_for_the_undo_record_nothing_starts() {
    let bench = Bench::new(true);
    std::fs::write(bench.guard_home.path().join(JOURNAL), "not a folder").unwrap();
    let refusal = bench.run("rm notes.txt && ls").result.unwrap_err();
    assert_eq!(refusal.reason, UNAVAILABLE, "{refusal:?}");
    assert_eq!(bench.has("notes.txt").as_deref(), Some("first"));
}

#[test]
fn a_plan_or_switch_that_changed_does_not_start() {
    let bench = Bench::new(true);
    let planned = bench.planned("rm notes.txt && ls");
    let argv: Vec<String> =
        serde_json::from_value(planned["value"]["box"]["argv"].clone()).unwrap();
    let mut other = request(&argv[2..]).unwrap();
    other.input["text"] = json!("rm notes.txt; ls");
    let refusal = bench.start(&other).result.unwrap_err();
    assert!(refusal.message.contains("evidence changed"), "{refusal:?}");
    bench.switch(BTreeSet::new());
    let refusal = bench.start(&request(&argv[2..]).unwrap()).result;
    assert!(refusal.unwrap_err().message.contains("evidence changed"));
    bench.untouched();
}
