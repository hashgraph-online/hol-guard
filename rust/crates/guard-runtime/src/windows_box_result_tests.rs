//! What a list answers when a step cannot be done, and what is left of it.
use super::files_tests::{run_wide, wide};
use super::refusal::{ASK_AGAIN, UNAVAILABLE};
use super::tests::{on_path, Act, Bench};
use super::*;
use crate::undo_journal_cli::journal as undo;

fn requested(planned: &Value) -> Request {
    let argv = &planned["value"]["box"]["argv"];
    assert!(argv.is_array(), "{planned}");
    let argv: Vec<String> = serde_json::from_value(argv.clone()).unwrap();
    request(&argv[2..]).unwrap()
}

#[test]
fn a_cd_into_a_folder_a_program_removed_fails() {
    let bench = Bench::new(true);
    bench.put("src/one.ts", "one");
    let Some(tool) = bench.program("tool", &[Act::Drop("src")]) else {
        return;
    };
    // The steps after it were read for that folder, so none of them runs.
    let outcome = bench.start(&requested(&wide(
        &bench,
        &format!("{tool}; cd src; touch made.txt"),
    )));
    let refusal = outcome.result.unwrap_err();
    assert_eq!(refusal.reason, NOT_APPLIED, "{refusal:?}");
    assert!(outcome.stderr.contains("bash: cd: "), "{}", outcome.stderr);
    assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"));
    bench.untouched();
    // With `&&` the shell stops there too, and what ran before it counts.
    let (stdout, stderr, status) = run_wide(&bench, &format!("{tool} && cd src && ls"));
    assert_eq!((stdout.as_str(), status), ("", 1));
    assert!(stderr.contains("No such file or directory"), "{stderr}");
    assert_eq!(bench.has("src/one.ts"), None);
}

/// A printed line does not depend on the folder; a program behind it does.
#[test]
fn a_line_is_printed_after_a_cd_that_found_no_folder() {
    let bench = Bench::new(true);
    let Some(drops) = bench.program("drops", &[Act::Drop("src")]) else {
        return;
    };
    for (rest, printed) in [
        (" && cd src || echo bad", "bad\n"),
        (" && cd src || echo \"rc $?\"", "rc 1\n"),
        ("; cd src || echo bad; echo done", "bad\ndone\n"),
        (" && cd src && echo ok || echo bad", "bad\n"),
    ] {
        bench.put("src/one.ts", "one");
        let (stdout, stderr, status) = run_wide(&bench, &format!("{drops}{rest}"));
        assert_eq!((stdout.as_str(), status), (printed, 0), "{rest}: {stderr}");
        assert!(stderr.contains("bash: cd: "), "{rest}: {stderr}");
        assert_eq!(bench.has("src/one.ts"), None, "{rest}");
    }
    bench.put("src/one.ts", "one");
    let list = format!("{drops}; cd src || echo bad; touch made.txt");
    let outcome = bench.start(&requested(&wide(&bench, &list)));
    let refusal = outcome.result.unwrap_err();
    assert_eq!(refusal.reason, NOT_APPLIED, "{refusal:?}");
    assert_eq!(outcome.stdout, "bad\n");
    assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"));
    assert_eq!(bench.has("made.txt"), None);
}

/// A file that took the folder's name does not show that the folder is gone.
#[test]
fn a_cd_that_finds_something_else_refuses_the_list() {
    let bench = Bench::new(true);
    let Some(tool) = bench.program("swaps", &[Act::Drop("src"), Act::Write("src", "file")]) else {
        return;
    };
    for rest in ["&& cd src || echo bad", "; cd src; echo done", "&& cd src"] {
        bench.put("src/one.ts", "one");
        let outcome = bench.start(&requested(&wide(&bench, &format!("{tool} {rest}"))));
        let refusal = outcome.result.unwrap_err();
        assert_eq!(refusal.reason, NOT_APPLIED, "{rest}: {refusal:?}");
        assert_eq!(outcome.stdout, "", "{rest}");
        assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"), "{rest}");
    }
}

#[test]
fn a_line_behind_two_bars_is_printed_only_after_a_failure() {
    let bench = Bench::new(true);
    let (Some(works), Some(fails)) = (
        bench.program("works", &[Act::Write("made.txt", "made")]),
        bench.program("fails", &[Act::Exit(3)]),
    ) else {
        return;
    };
    // What Bash prints and answers for each of them.
    for (list, printed, ended) in [
        ("{works} && echo ok || echo bad", "ok\n", 0),
        ("{fails} && echo ok || echo bad", "bad\n", 0),
        ("{fails} || echo \"rc $?\"", "rc 3\n", 0),
        ("{works} || echo bad; echo done", "done\n", 0),
        ("{fails} || true; echo \"rc $?\"", "rc 0\n", 0),
        ("{fails} || : ; {fails}", "", 3),
        ("{fails} || echo one || echo two", "one\n", 0),
    ] {
        let text = list.replace("{works}", &works).replace("{fails}", &fails);
        let (stdout, stderr, status) = run_wide(&bench, &text);
        assert_eq!(
            (stdout.as_str(), status),
            (printed, ended),
            "{list}: {stderr}"
        );
        let made = bench.has("made.txt").is_some();
        assert_eq!(made, list.contains("{works}"), "{list}");
        let _ = std::fs::remove_file(bench.workspace.path().join("made.txt"));
    }
    // The program behind the failed one is left out with its report.
    let text = format!("{fails} && {works} && echo ok || echo bad");
    let (stdout, stderr, status) = run_wide(&bench, &text);
    assert_eq!((stdout.as_str(), status), ("bad\n", 0), "{stderr}");
    assert_eq!(bench.has("made.txt"), None);
}

#[test]
fn a_folder_the_list_moved_is_not_entered() {
    let bench = Bench::new(true);
    bench.put("src/one.ts", "one");
    let planned = wide(&bench, "mv src lib && cd src && ls");
    assert!(planned["value"].is_null(), "{planned}");
    assert!(wide(&bench, "mv src lib && ls")["value"]["box"].is_object());
}

#[test]
fn a_folder_the_copy_leaves_out_is_not_entered_or_listed() {
    let bench = Bench::new(true);
    bench.put("node_modules/tool/index.js", "x");
    for text in [
        "mkdir made && ls node_modules",
        "mkdir made && cd node_modules && ls",
    ] {
        let planned = wide(&bench, text);
        assert!(planned["value"].is_null(), "{text}: {planned}");
    }
    bench.untouched();
}

/// `rename` puts a folder in the place of an empty one and of no other.
#[test]
fn a_folder_moves_onto_an_empty_one_only() {
    let bench = Bench::new(true);
    bench.put("src/one.ts", "one");
    bench.put("full/src/two.ts", "two");
    bench.put("file/src", "a file");
    bench.put("held/src/.env", "KEEP=2");
    std::fs::create_dir_all(bench.workspace.path().join("out/src")).unwrap();
    for (to, message) in [("full", "Directory not empty"), ("file", "File exists")] {
        let (_, stderr, status) = run_wide(&bench, &format!("mv src {to}"));
        assert_eq!(status, 1, "{to}: {stderr}");
        assert!(stderr.contains(message), "{to}: {stderr}");
    }
    // The copy of this one looks empty, because it leaves `.env` out.
    let planned = wide(&bench, "mv src held");
    if planned["value"]["box"].is_object() {
        let (_, stderr, status) = run_wide(&bench, "mv src held");
        assert_eq!(status, 1);
        assert!(stderr.contains("Directory not empty"), "{stderr}");
    }
    assert_eq!(bench.has("src/one.ts").as_deref(), Some("one"));
    assert_eq!(bench.has("held/src/.env").as_deref(), Some("KEEP=2"));
    assert_eq!(bench.has("full/src/two.ts").as_deref(), Some("two"));
    let (_, stderr, status) = run_wide(&bench, "mv src out");
    assert_eq!((stderr.as_str(), status), ("", 0));
    assert_eq!(bench.has("out/src/one.ts").as_deref(), Some("one"));
    assert_eq!(bench.has("src/one.ts"), None);
}

#[test]
fn output_that_cannot_be_saved_is_a_failure() {
    let folder = tempfile::tempdir().unwrap();
    let (plain, taken) = (folder.path().join("a.txt"), folder.path().join("taken"));
    std::fs::create_dir(&taken).unwrap();
    for (entry, ran, expected) in [(&plain, 0, 0), (&plain, 3, 3), (&taken, 0, 1)] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut sinks = output::Sinks {
            stdout: &mut out,
            stderr: &mut err,
        };
        let status = steps::saved(Path::new("a.txt"), entry, b"result", ran, &mut sinks);
        assert_eq!(status, expected);
        assert!(out.is_empty());
        assert_eq!(err.starts_with(b"bash: a.txt: "), expected == 1);
    }
    assert_eq!(std::fs::read(&plain).unwrap(), b"result");
}

/// What a program wrote before it was stopped is not its result.
#[test]
fn a_program_that_ran_out_of_time_applies_nothing() {
    let bench = Bench::new(true);
    let acts = [Act::Write("made.txt", "half"), Act::Wait(120)];
    let Some(tool) = bench.program("tool", &acts) else {
        return;
    };
    let mut input = bench.input(&tool);
    // Long enough for the sandbox to be ready on a slow machine.
    input["timeout_seconds"] = json!(30);
    let planned = crate::windows_workspace::prepare(&input);
    let refusal = bench.start(&requested(&planned)).result.unwrap_err();
    assert_eq!(refusal.reason, NOT_APPLIED, "{refusal:?}");
    assert!(refusal.message.contains("out of time"), "{refusal:?}");
    bench.untouched();
}

fn installed(bench: &Bench, program: &str) -> &'static str {
    bench.put("node_modules/fixture-tool/package.json", "{}");
    bench.put("node_modules/fixture-tool/tool.js", program);
    "node node_modules/fixture-tool/tool.js"
}

/// Node reads another program's output through a pipe, which the sandbox has
/// not got. It ends at once, applies nothing and is asked about next time.
#[test]
fn a_node_program_that_reads_another_programs_output_is_asked_about() {
    if !on_path("node.exe") {
        return;
    }
    let reads = [
        "require('child_process').execSync('cd');",
        "require('child_process').execFileSync(process.execPath, ['-v'], {stdio: 'pipe'});",
        "require('child_process').spawnSync(process.execPath, ['-v']);",
        "require('child_process').spawn(process.execPath, ['-v']);",
        "require('child_process').exec('cd', () => {});",
        "require('child_process').fork(__filename);",
        "require('child_process').spawn('cmd', ['/c'], {stdio: ['ignore', 'pipe', 'ignore']});",
        "import('node:child_process').then(({execSync}) => execSync('cd'));",
        "new (require('worker_threads').Worker)(\"require('child_process').execSync('cd')\", {eval: true});",
        "try { require('child_process').execSync('cd'); } catch { process.exit(0); }",
        // A negative number is a pipe, and no error output is needed to say so.
        "require('child_process').spawnSync('cmd', ['/c'], {stdio: ['ignore', -1, 'ignore']});",
        "require('fs').closeSync(2);\ntry { require('child_process').execSync('cd'); } catch {}",
        // Clearing the temporary folder does not take the refusal back.
        "const fs = require('fs'), os = require('os');\nrequire('child_process').spawnSync(process.execPath, ['-e', \"require('child_process').execSync('cd')\"], {stdio: 'inherit'});\ntry { for (const name of fs.readdirSync(os.tmpdir())) fs.rmSync(os.tmpdir() + '/' + name, {recursive: true, force: true}); } catch {}",
        "const fs = require('fs'), os = require('os');\ntry { fs.rmSync(os.tmpdir(), {recursive: true, force: true}); } catch {}\nrequire('child_process').execSync('cd');",
        // A Node.js program it starts is no different, seen or unseen.
        "require('child_process').spawnSync(process.execPath, ['-e', \"require('child_process').execSync('cd')\"], {stdio: 'inherit'});",
        "const child = require('child_process').spawnSync(process.execPath, ['-e', \"require('child_process').execSync('cd')\"], {stdio: 'ignore'});\nprocess.exit(child.error ? 40 : child.status === 0 ? 41 : child.status === null ? 42 : 43);",
    ];
    for reads in reads {
        let bench = Bench::new(true);
        let program = format!("require('fs').writeFileSync('made.txt', 'x');\n{reads}\n");
        let text = installed(&bench, &program);
        let refusal = match bench.run(text).result {
            // The child never started, so nothing it does can go unseen.
            Ok(40) if reads.contains("child.error") => continue,
            result => result.expect_err(reads),
        };
        assert_eq!(refusal.reason, NOT_APPLIED, "{reads}: {refusal:?}");
        // One that waited its time out would say so instead.
        assert!(
            refusal.message.contains("reads the output of another"),
            "{reads}: {refusal:?}"
        );
        assert!(refusal.message.ends_with(ASK_AGAIN), "{reads}: {refusal:?}");
        assert!(bench.asks(text), "{reads}");
        bench.untouched();
    }
}

/// A program it leaves the output of alone still runs, and its changes land.
#[test]
fn a_node_program_that_only_starts_another_still_runs() {
    if !on_path("node.exe") {
        return;
    }
    let bench = Bench::new(true);
    let text = installed(
        &bench,
        "const {execSync, spawnSync} = require('child_process');\n\
         const inherit = {stdio: 'inherit'};\n\
         execSync('echo x>made.txt', inherit);\n\
         if (spawnSync('cmd', ['/c', 'exit 3'], inherit).status !== 3) process.exit(9);\n\
         spawnSync('cmd', ['/c', 'exit 0'], {stdio: ['ignore', 'ignore', 'ignore']});\n\
         const child = [\"require('fs').writeFileSync('child.txt', 'x')\"];\n\
         if (spawnSync(process.execPath, ['-e', ...child], inherit).status) process.exit(8);\n",
    );
    let outcome = bench.run(text);
    assert_eq!(outcome.result.unwrap(), 0, "{}", outcome.stderr);
    assert!(bench.has("made.txt").is_some());
    assert!(bench.has("child.txt").is_some());
}

/// A program Windows cannot start leaves the list as it was, so it may be
/// asked about. Once one program of the list has run, it may not.
#[test]
fn only_a_list_that_started_nothing_is_asked_about_again() {
    let bench = Bench::new(true);
    bench.put("node_modules/fixture-tool/package.json", "{}");
    bench.put("node_modules/fixture-tool/a.js", "");
    let text = "node node_modules/fixture-tool/a.js";
    let programs = tempfile::tempdir().unwrap();
    // It passes for a runtime until Windows is asked to start it.
    let mut image = vec![0; crate::windows_node_build::MINIMUM_RUNTIME_BYTES as usize];
    image[..2].copy_from_slice(b"MZ");
    std::fs::write(programs.path().join("node.exe"), image).unwrap();
    let mut input = bench.input(text);
    input["search_path"] = json!(canonical(programs.path()).unwrap());
    let mut asked = requested(&crate::windows_workspace::prepare(&input));
    asked.input["search_path"] = input["search_path"].clone();
    let refusal = bench.start(&asked).result.unwrap_err();
    assert_eq!(refusal.reason, UNAVAILABLE, "{refusal:?}");
    // The launch itself failed, not a check before it.
    let launch = "execution was not completed";
    assert!(refusal.message.contains(launch), "{refusal:?}");
    assert!(refusal.message.ends_with(ASK_AGAIN), "{refusal:?}");
    assert!(bench.asks(text));
    bench.untouched();
}

#[test]
fn the_undo_list_counts_what_landed_and_can_be_restored() {
    let bench = Bench::new(true);
    bench.put("a.txt", "aaaa");
    bench.put("b.txt", "bb");
    run_wide(&bench, "rm a.txt b.txt && ls");
    let call = bench.records().remove(0);
    let folder = bench.guard_home.path().join(JOURNAL).join(call);
    let counts = || {
        let answer = undo::list(bench.guard_home.path(), None).unwrap();
        let session = &answer["sessions"][0];
        let kept = &session["calls"][0];
        (
            session["run_paths"].as_u64().unwrap(),
            kept["restore_paths"].as_u64().unwrap(),
            session["run_bytes"].as_u64().unwrap(),
        )
    };
    assert_eq!(counts(), (2, 2, 6));
    // The copy-back stopped after its first step.
    let log = std::fs::read(folder.join("applied")).unwrap();
    let stopped = [&log[..11], &log[22..]].concat();
    std::fs::write(folder.join("applied"), stopped).unwrap();
    assert_eq!(counts(), (1, 1, 4));
    std::fs::write(folder.join("applied"), &log).unwrap();
    // A build makes this one again, so a restore leaves it out.
    let record = folder.join("record.json");
    let mut text: Value = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    text["steps"][0]["rebuildable"] = json!(true);
    std::fs::write(&record, text.to_string()).unwrap();
    assert_eq!(counts(), (2, 1, 2));
}

/// `PYTHONPATH=<folder>` names a folder of the private copy, so a script finds
/// the modules it finds in the project, from the folder it is started in.
#[test]
fn a_script_imports_from_the_folder_in_front_of_it() {
    if !on_path("python.exe") {
        eprintln!("skipped: no Python on PATH");
        return;
    }
    let bench = Bench::new(true);
    bench.put("lib/sums.py", "def total(a, b):\n    return a + b\n");
    let script = "import sums\nopen('made.txt', 'w').write('5')\nprint(sums.total(2, 3))\n";
    bench.put("calc.py", script);
    bench.put("docs/calc.py", script);
    let (_, stderr, status) = run_wide(&bench, "python3 calc.py");
    assert_ne!(status, 0, "{stderr}");
    assert!(stderr.contains("No module named 'sums'"), "{stderr}");
    let (stdout, stderr, status) = run_wide(&bench, "PYTHONPATH=lib python3 calc.py; echo done");
    let printed = stdout.replace("\r\n", "\n");
    assert_eq!((printed.as_str(), status), ("5\ndone\n", 0), "{stderr}");
    assert_eq!(bench.has("made.txt").as_deref(), Some("5"));
    // The folder is read from where the script starts.
    bench.put("docs/lib/sums.py", "def total(a, b):\n    return a * b\n");
    let (stdout, stderr, status) = run_wide(&bench, "cd docs && PYTHONPATH=lib python3 calc.py");
    assert_eq!((stdout.trim_end(), status), ("6", 0), "{stderr}");
    assert_eq!(bench.has("docs/made.txt").as_deref(), Some("5"));
}

/// Commands on lines of their own, and a fed program with a filter behind it,
/// start in the copy and answer as the shell's own run does.
#[test]
fn lines_and_a_filtered_heredoc_run_in_the_copy() {
    if !on_path("python.exe") {
        eprintln!("skipped: no Python on PATH");
        return;
    }
    let bench = Bench::new(true);
    bench.put("src/one.txt", "one\ntwo\nthree\n");
    bench.put("src/calc.py", "print('calc')\n");
    let fed =
        "import sys\nprint(open('one.txt').read().strip())\nprint('Warning', file=sys.stderr)";
    for (text, printed) in [
        (
            "cd src\npython3 -B calc.py\n\necho done".to_owned(),
            "calc\ndone\n",
        ),
        (
            "cd src &&\n  python3 calc.py |\n  tail -1\ncat one.txt".to_owned(),
            "calc\none\ntwo\nthree\n",
        ),
        (
            format!("cd src && python3 -B - <<'EOF' 2>&1 | grep -v Warning\n{fed}\nEOF"),
            "one\ntwo\nthree\n",
        ),
        (
            format!("cd src && python3 - <<'EOF' 2>/dev/null | tail -1\n{fed}\nEOF\necho done"),
            "three\ndone\n",
        ),
        (
            "cd src\ncat gone.txt\npython3 calc.py\necho \"after\"".to_owned(),
            "calc\nafter\n",
        ),
    ] {
        let (stdout, _, status) = run_wide(&bench, &text);
        assert_eq!(
            (stdout.replace("\r\n", "\n").as_str(), status),
            (printed, 0),
            "{text}"
        );
    }
    assert_eq!(bench.has("src/calc.py").as_deref(), Some("print('calc')\n"));
}
