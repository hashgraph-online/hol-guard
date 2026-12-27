//! File steps and the status an `echo` prints, run whole in the
//! copy. The twins leave every live file as it was.
use super::tests::{Act, Bench};
use super::*;

/// The words the sink would start for a list the hook let in.
pub(super) fn wide(bench: &Bench, text: &str) -> Value {
    let mut input = bench.input(text);
    input["boxed"] = json!(true);
    crate::windows_workspace::prepare(&input)
}

pub(super) fn run_wide(bench: &Bench, text: &str) -> (String, String, i32) {
    let planned = wide(bench, text);
    let argv = &planned["value"]["box"]["argv"];
    assert!(argv.is_array(), "{text}: {planned}");
    let argv: Vec<String> = serde_json::from_value(argv.clone()).unwrap();
    let ended = bench.start(&request(&argv[2..]).unwrap());
    let status = ended
        .result
        .unwrap_or_else(|refusal| panic!("{text}: {} {}", refusal.reason, refusal.message));
    (ended.stdout, ended.stderr, status)
}

#[test]
fn file_steps_land_once_with_an_undo_record() {
    let bench = Bench::new(true);
    bench.put("src/one.ts", "one");
    let text = "mkdir -p out/deep && cp src/one.ts out/deep/ && mv notes.txt out/moved.txt && \
                cp -r out copy && touch copy/new.txt && echo line > out/log.txt && \
                echo more >> out/log.txt && ls out";
    let (stdout, stderr, status) = run_wide(&bench, text);
    assert_eq!((stderr.as_str(), status), ("", 0));
    assert_eq!(stdout, "deep\nlog.txt\nmoved.txt\n");
    assert_eq!(bench.has("out/deep/one.ts").as_deref(), Some("one"));
    assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"));
    assert_eq!(bench.has("notes.txt"), None);
    assert_eq!(bench.has("copy/moved.txt").as_deref(), Some("first"));
    assert_eq!(bench.has("copy/new.txt").as_deref(), Some(""));
    assert_eq!(bench.has("out/log.txt").as_deref(), Some("line\nmore\n"));
    assert_eq!(bench.records().len(), 1);
}

#[test]
fn a_file_step_that_cannot_be_done_ends_like_the_program() {
    let bench = Bench::new(true);
    bench.put("src/one.ts", "one");
    for (text, message) in [
        ("mkdir src", "File exists"),
        ("mkdir a/b", "No such file or directory"),
        ("cp src made", "omitting directory"),
        ("cp -r src src/deep", "inside it"),
        ("mv src src/deep", "inside it"),
        ("cp missing.txt made.txt", "No such file or directory"),
        ("cp notes.txt gone/made.txt", "No such file or directory"),
        ("cp notes.txt gone/", "Not a directory"),
        ("cp notes.txt src/one.ts made", "No such directory"),
        ("echo x > src", "Is a directory"),
        ("echo x > gone/made.txt", "No such file or directory"),
        ("touch gone/made.txt", "No such file or directory"),
    ] {
        let planned = wide(&bench, text);
        if text == "echo x > src" && planned["value"].is_null() {
            continue;
        }
        let (stdout, stderr, status) = run_wide(&bench, text);
        assert_eq!((stdout.as_str(), status), ("", 1), "{text}: {stderr}");
        assert!(stderr.contains(message), "{text}: {stderr}");
    }
    assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"));
    bench.untouched();
}

#[test]
fn an_echo_prints_the_status_of_the_step_before() {
    let bench = Bench::new(true);
    let (stdout, _, status) = run_wide(
        &bench,
        "mkdir src; echo \"rc=$?\"; cp missing.txt a.txt; echo \"rc=$? $?\"",
    );
    assert_eq!((stdout.as_str(), status), ("rc=0\nrc=1 1\n", 0));
}

/// The output of a program is one more change of the copy: later steps read
/// it, it replaces what the file held, and it lands with an undo record.
#[test]
fn a_saved_output_is_read_by_later_steps_and_lands_once() {
    let bench = Bench::new(true);
    bench.put("run.log", "older and longer than the new text");
    let acts = [Act::Print("first line"), Act::Print("last"), Act::Exit(3)];
    let Some(tool) = bench.program("tool", &acts) else {
        return;
    };
    for file in ["run.log", "out/run.log"] {
        let text = format!("mkdir -p out && {tool} > {file} 2>&1; echo \"rc $?\"; tail -1 {file}");
        let (stdout, stderr, status) = run_wide(&bench, &text);
        assert_eq!((stderr.as_str(), status), ("", 0), "{file}");
        assert_eq!(stdout, "rc 3\nlast\n", "{file}");
        assert_eq!(bench.has(file).as_deref(), Some("first line\nlast\n"));
    }
    assert_eq!(bench.records().len(), 2);
}

/// A withheld name, Git's data or a place outside keeps the list out of the
/// box, and the next hook reviews it.
#[test]
fn a_twin_the_copy_cannot_answer_is_refused() {
    let bench = Bench::new(true);
    bench.put("vendor/node_modules/a.js", "a");
    for text in [
        "cp .env made.txt",
        "echo x > .env",
        "mkdir -p .git/hooks",
        "cp notes.txt ../made.txt",
        "cp -r vendor made.txt",
        "mv vendor made.txt",
        "bash -c 'touch made.txt'",
        "touch made.txt && rm -rf .",
    ] {
        let planned = wide(&bench, text);
        assert!(planned["value"].is_null(), "{text}: {planned}");
    }
    bench.untouched();
}

/// Without the hook's word the wider reading is not used at all.
#[test]
fn a_list_the_hook_did_not_let_in_keeps_the_narrow_reading() {
    let bench = Bench::new(true);
    for text in ["mkdir made", "echo x > made.txt"] {
        let planned = bench.planned(text);
        assert!(planned["value"].is_null(), "{text}: {planned}");
    }
    let bench = Bench::new(false);
    assert!(wide(&bench, "mkdir made")["value"].is_null());
    bench.untouched();
}

/// Neither name of a file that has two is in the copy, so a step on one fails
/// there, and the live file keeps both.
#[test]
fn a_file_with_a_second_name_is_missing_in_the_box() {
    let bench = Bench::new(true);
    let first = bench.workspace.path().join("notes.txt");
    std::fs::hard_link(first, bench.workspace.path().join("second.txt")).unwrap();
    let text = "rm second.txt && ls";
    let ended = bench.run(text);
    assert_eq!(ended.result.unwrap(), 1, "{}", ended.stderr);
    assert!(
        ended
            .stderr
            .contains("2 links or files with a second name are missing"),
        "{}",
        ended.stderr
    );
    assert_eq!(ended.stdout, "");
    assert_eq!(bench.has("second.txt").as_deref(), Some("first"));
    assert!(!bench.asks(text));
    bench.untouched();
}
