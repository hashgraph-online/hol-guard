//! Whole lists run against the layer's copy: the quiet ones land once with an
//! undo record, the stopped ones leave every live file as it was.
use super::refusal::{ASK_AGAIN, REFUSED, UNAVAILABLE};
use super::*;
use crate::undo_journal_cli::{journal as undo, Target};
use std::collections::BTreeSet;

const HARNESS: &str = "claude-code";
/// One thing a fixture program does. `OUTSIDE` in a text is a folder beside
/// the workspace, and `LIVE` the workspace itself.
pub(super) enum Act<'a> {
    Write(&'a str, &'a str),
    Append(&'a str, &'a str),
    Folder(&'a str),
    Shell(&'a str),
    Print(&'a str),
    Complain(&'a str), // to the error stream
    Exit(i32),
    /// Removes a folder and all it holds.
    Drop(&'a str),
    Wait(u32), // seconds
}

pub(super) struct Bench {
    pub(super) workspace: tempfile::TempDir,
    pub(super) guard_home: tempfile::TempDir,
    outside: tempfile::TempDir,
}

/// What one command printed and how it ended.
#[derive(Debug)]
pub(super) struct Outcome {
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) result: Result<i32, Refusal>,
}

impl Bench {
    pub(super) fn new(on: bool) -> Self {
        let bench = Self {
            workspace: tempfile::tempdir().unwrap(),
            guard_home: tempfile::tempdir().unwrap(),
            outside: tempfile::tempdir().unwrap(),
        };
        bench.switch(on.then(|| HARNESS.to_owned()).into_iter().collect());
        bench.put("notes.txt", "first");
        bench.put(".env", "KEEP=1");
        bench.put(".git/config", "[core]\n");
        bench
    }

    fn switch(&self, names: BTreeSet<String>) {
        let declined = &BTreeSet::from(["claude-code", "codex"].map(str::to_owned)) - &names;
        let gate = contained_entry::Gate::with_declined(names, declined).unwrap();
        contained_entry::write(self.guard_home.path(), &gate).unwrap();
    }

    pub(super) fn put(&self, name: &str, text: &str) {
        let path = self.workspace.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub(super) fn has(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.workspace.path().join(name)).ok()
    }

    /// Writes a program of the workspace that does `acts`, and returns the
    /// command that starts it: Node.js where the machine has it, else an
    /// all-users Python. `None` skips the test on a machine with neither.
    pub(super) fn program(&self, name: &str, acts: &[Act<'_>]) -> Option<String> {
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
                    let options = "{stdio: 'inherit'}";
                    format!(
                        "require('child_process').execSync({}, {options});\n",
                        quoted(text)
                    )
                }
                Act::Print(text) => format!("console.log({});\n", quoted(text)),
                Act::Complain(text) => format!("console.error({});\n", quoted(text)),
                Act::Exit(status) => format!("process.exit({status});\n"),
                Act::Drop(path) => format!("fs.rmSync({}, {{recursive: true}});\n", quoted(path)),
                Act::Wait(seconds) => format!(
                    "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, {seconds}000);\n"
                ),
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
            Act::Print(text) => format!("print({}, flush=True)\n", quoted(text)),
            Act::Complain(text) => format!("print({}, file=sys.stderr)\n", quoted(text)),
            Act::Exit(status) => format!("sys.exit({status})\n"),
            Act::Drop(path) => format!("shutil.rmtree({})\n", quoted(path)),
            Act::Wait(seconds) => format!("time.sleep({seconds})\n"),
        });
        let program =
            "import os, shutil, subprocess, sys, time\n".to_owned() + &lines.collect::<String>();
        let script = format!("tools/{name}.py");
        self.put(&script, &program);
        Some(format!("python3 {script}"))
    }

    pub(super) fn input(&self, text: &str) -> Value {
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

    pub(super) fn planned(&self, text: &str) -> Value {
        crate::windows_workspace::prepare(&self.input(text))
    }

    /// The answer for a project that holds Guard's own folder.
    fn planned_around_guard(&self, text: &str) -> Value {
        let mut input = self.input(text);
        self.put("state/keep", "");
        let inside = self.workspace.path().join("state");
        input["guard_home"] = json!(canonical(&inside).unwrap());
        crate::windows_workspace::prepare(&input)
    }

    fn boxed(&self, text: &str) -> bool {
        let planned = self.planned(text);
        assert!(planned["value"].is_object(), "{text}: {planned}");
        !planned["value"]["box"].is_null()
    }

    /// Runs `text` from the words the sink would start.
    pub(super) fn run(&self, text: &str) -> Outcome {
        let planned = self.planned(text);
        let argv = &planned["value"]["box"]["argv"];
        assert!(argv.is_array(), "{text}: {planned}");
        let argv: Vec<String> = serde_json::from_value(argv.clone()).unwrap();
        assert!(is_command(&argv[1..]));
        self.start(&request(&argv[2..]).unwrap())
    }

    pub(super) fn start(&self, request: &Request) -> Outcome {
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

    /// Whether a refusal left a note that sends `text` back to its review.
    pub(super) fn asks(&self, text: &str) -> bool {
        let root = canonical(self.workspace.path()).unwrap();
        let guard_home = self.guard_home.path();
        contained_box_refusal::refused(Some(guard_home), &root)
            || contained_box_refusal::refused_command(guard_home, &root, text)
    }

    pub(super) fn records(&self) -> Vec<String> {
        let answer = undo::list(self.guard_home.path(), None).unwrap();
        let sessions = answer["sessions"].as_array().unwrap();
        let name = |session: &Value| session["session"].as_str().unwrap().to_owned();
        sessions.iter().map(name).collect()
    }

    /// The command changed nothing and left no record.
    pub(super) fn untouched(&self) {
        assert_eq!(self.has("notes.txt").as_deref(), Some("first"));
        assert_eq!(self.has(".env").as_deref(), Some("KEEP=1"));
        assert_eq!(self.has(".git/config").as_deref(), Some("[core]\n"));
        assert_eq!(self.has("made.txt"), None);
        assert_eq!(self.records(), Vec::<String>::new());
        assert_eq!(std::fs::read_dir(self.outside.path()).unwrap().count(), 0);
    }
}

pub(super) fn on_path(name: &str) -> bool {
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
        &format!("rm notes.txt && echo {}", "a".repeat(24_000)),
    ] {
        let planned = bench.planned(text);
        assert_eq!(planned["value"]["box"], Value::Null, "{text:.60}");
    }
}

#[test]
fn a_project_that_holds_guards_own_folder_runs_nothing() {
    for on in [false, true] {
        let bench = Bench::new(on);
        for text in ["ls && cat notes.txt", "ls && rm notes.txt"] {
            assert!(bench.planned(text)["value"].is_object(), "{text}");
            let answer = bench.planned_around_guard(text);
            assert_eq!(answer["reason_code"], UNAVAILABLE, "{text}: {answer}");
        }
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
    // A name that can also be the short form of another one.
    let odd = bench.workspace.path().join("second~1.txt");
    std::fs::write(&odd, "second").unwrap();
    let outcome = bench.run("rm notes.txt && ls");
    let refusal = outcome.result.unwrap_err();
    assert_eq!(refusal.reason, UNAVAILABLE, "{refusal:?}");
    // The note holds for the folder, so any list there is asked about next.
    assert!(refusal.message.ends_with(ASK_AGAIN), "{refusal:?}");
    assert!(bench.asks("rm notes.txt"));
    assert_eq!(outcome.stdout, "");
    assert_eq!(bench.has("second~1.txt").as_deref(), Some("second"));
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

/// A list that entered unproven has no other route: it is boxed, or it is
/// refused with a note that brings its review back.
#[test]
fn an_unproven_list_is_never_stepped_on_the_live_tree() {
    let bench = Bench::new(true);
    let plan = |text: &str| {
        let mut input = bench.input(text);
        input["boxed"] = json!(true);
        crate::windows_workspace::prepare(&input)
    };
    assert!(plan("rm notes.txt && ls")["value"]["box"].is_object());
    assert!(!bench.asks("rm notes.txt && ls"));
    let refused = |text: &str| {
        let planned = plan(text);
        assert_eq!(planned["reason_code"], UNAVAILABLE, "{text}: {planned}");
        let message = planned["message"].as_str().unwrap();
        assert!(message.ends_with(ASK_AGAIN), "{text}: {message}");
        assert!(bench.asks(text), "{text}");
    };
    refused("rm -rf node_modules && ls");
    assert!(!bench.asks("rm notes.txt && ls"));
    bench.switch(BTreeSet::new());
    refused("rm notes.txt && ls");
    // Text the reader cannot read never entered, so there is nothing to note.
    let planned = plan("bash -c 'rm notes.txt'");
    assert!(planned["value"].is_null(), "{planned}");
    assert!(!bench.asks("bash -c 'rm notes.txt'"));
    bench.untouched();
}

/// Work that ran but could not be copied back is an ordinary error: asking
/// about it again would not change the answer.
#[test]
fn a_list_that_ran_leaves_no_note() {
    let bench = Bench::new(true);
    let acts = [Act::Write("made.txt", "x"), Act::Write(".env", "x")];
    let Some(tool) = bench.program("tool", &acts) else {
        return;
    };
    let refusal = bench.run(&tool).result.unwrap_err();
    assert_eq!(refusal.reason, NOT_APPLIED, "{refusal:?}");
    assert!(!bench.asks(&tool));
    bench.untouched();
}

/// A refused list is a failed contained run, as on the other systems. No
/// resident runs here, so the record waits in the Guard home for its writer.
#[test]
fn a_refusal_is_recorded_as_a_failed_contained_run() {
    use crate::hook_evidence_writer_op::contained_failure::spool::claim;
    let bench = Bench::new(true);
    let odd = bench.workspace.path().join("second~1.txt");
    std::fs::write(odd, "second").unwrap();
    let planned = bench.planned("rm notes.txt && ls");
    let mut argv: Vec<String> =
        serde_json::from_value(planned["value"]["box"]["argv"].clone()).unwrap();
    let guard_home = bench.guard_home.path();
    let mut saved = Vec::new();
    assert_eq!(main(&argv[1..]), REFUSED);
    claim(guard_home, |failure| {
        saved.push(serde_json::to_value(failure).unwrap());
        true
    });
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert_eq!(saved[0]["harness"], HARNESS);
    assert_eq!(saved[0]["kind"], "workspace-contained-v1");
    assert_eq!(saved[0]["reason_code"], UNAVAILABLE);
    assert_eq!(saved[0]["exit_code"], REFUSED);
    // It carries names and numbers only.
    assert!(!saved[0].to_string().contains("notes.txt"), "{saved:?}");
    argv.truncate(3);
    assert_eq!(main(&argv[1..]), REFUSED);
}
