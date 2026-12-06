use super::read;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn tree() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    fs::create_dir_all(base.join("src/nested")).unwrap();
    fs::write(base.join("src/a.ts"), "const marker = 1;\nother\n").unwrap();
    fs::write(base.join("src/nested/b.ts"), "nothing here\nmarker again\n").unwrap();
    fs::write(base.join("notes.md"), "one\ntwo\nthree\nfour\n").unwrap();
    root
}

fn run(root: &Path, cwd: &Path, stages: &[&[&str]]) -> Value {
    read(&json!({
        "stages": stages,
        "root": root,
        "cwd": cwd,
    }))
}

fn printed(answer: &Value) -> (String, String, i64) {
    let value = answer.get("value").unwrap_or_else(|| panic!("{answer}"));
    (
        value["stdout"].as_str().unwrap().to_owned(),
        value["stderr"].as_str().unwrap().to_owned(),
        value["status"].as_i64().unwrap(),
    )
}

fn refused(answer: &Value) -> bool {
    answer["reason_code"] == "pytest_restricted_invalid_command"
}

#[test]
fn grep_rg_and_find_print_what_the_tools_print() {
    let root = tree();
    let base = root.path();
    let (out, _, status) = printed(&run(base, base, &[&["grep", "-rn", "marker", "src"]]));
    assert_eq!(status, 0);
    assert!(out.contains("src/a.ts:1:const marker = 1;\n"), "{out}");
    assert!(out.contains("src/nested/b.ts:2:marker again\n"), "{out}");

    let (out, _, status) = printed(&run(base, base, &[&["grep", "-rl", "absent-word", "src"]]));
    assert_eq!((out.as_str(), status), ("", 1));

    let (out, _, status) = printed(&run(base, base, &[&["rg", "-l", "marker"]]));
    assert_eq!(status, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);

    let (out, _, status) = printed(&run(
        base,
        base,
        &[&["find", "src", "-name", "*.ts", "-type", "f"]],
    ));
    assert_eq!(status, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);

    let (out, _, status) = printed(&run(base, base, &[&["sed", "-n", "2,3p", "notes.md"]]));
    assert_eq!((out.as_str(), status), ("two\nthree\n", 0));
}

#[test]
fn a_pipeline_runs_in_order_from_the_working_directory() {
    let root = tree();
    let base = root.path();
    let cwd = base.join("src");
    let (out, _, status) = printed(&run(
        base,
        &cwd,
        &[
            &["grep", "-rl", "marker", "."],
            &["sort"],
            &["head", "-n", "1"],
        ],
    ));
    assert_eq!((out.as_str(), status), ("./a.ts\n", 0));
}

#[test]
fn git_metadata_and_credential_files_are_absent() {
    let root = tree();
    let base = root.path();
    fs::create_dir_all(base.join(".git")).unwrap();
    fs::write(base.join(".git/config"), "marker\n").unwrap();
    fs::write(base.join(".env"), "marker=secret\n").unwrap();
    fs::write(base.join("src/.env.local"), "marker=secret\n").unwrap();
    let (out, _, _) = printed(&run(base, base, &[&["grep", "-rn", "marker", "."]]));
    assert!(!out.contains(".git"), "{out}");
    assert!(!out.contains(".env"), "{out}");
    assert!(!out.contains("secret"), "{out}");
    let (out, _, _) = printed(&run(base, base, &[&["find", ".", "-name", "*env*"]]));
    assert_eq!(out, "");
    for stages in [
        &[&["cat", ".env"][..]][..],
        &[&["cat", ".git/config"][..]][..],
    ] {
        let (out, _, status) = printed(&run(base, base, stages));
        assert!(!out.contains("marker"), "{stages:?}: {out}");
        assert_ne!(status, 0, "{stages:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_root_and_a_hard_link_are_never_read() {
    let root = tree();
    let base = root.path();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), "marker outside\n").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), base.join("linked.txt")).unwrap();
    std::os::unix::fs::symlink(outside.path(), base.join("linked-dir")).unwrap();
    fs::hard_link(outside.path().join("secret.txt"), base.join("hard.txt")).unwrap();

    let (out, _, _) = printed(&run(base, base, &[&["grep", "-rn", "marker", "."]]));
    assert!(!out.contains("outside"), "{out}");
    for name in ["linked.txt", "linked-dir/secret.txt", "hard.txt"] {
        let (out, _, status) = printed(&run(base, base, &[&["cat", name]]));
        assert!(!out.contains("outside"), "{name}: {out}");
        assert_ne!(status, 0, "{name}");
    }
}

#[test]
fn a_plan_that_leaves_the_root_or_the_grammar_is_refused() {
    let root = tree();
    let base = root.path();
    let outside = tempfile::tempdir().unwrap();
    for stages in [
        &[&["cat", "../notes.md"][..]][..],
        &[&["cat", "/etc/hosts"][..]][..],
        &[&["grep", "-rn", "marker", ".."][..]][..],
        &[&["rm", "notes.md"][..]][..],
        &[&["sed", "-i", "s/a/b/", "notes.md"][..]][..],
        &[&["find", ".", "-delete"][..]][..],
        &[&["cat", "notes.md"][..], &["sh"][..]][..],
    ] {
        assert!(refused(&run(base, base, stages)), "{stages:?}");
    }
    // A working directory outside the root is refused whatever it reads.
    assert!(refused(&run(base, outside.path(), &[&["cat", "notes.md"]])));
    assert!(refused(&read(
        &json!({"stages": [["cat", "notes.md"]], "root": base})
    )));
}

#[test]
fn a_listing_of_one_named_file_prints_its_name() {
    let root = tree();
    let base = root.path();
    for program in ["grep", "rg"] {
        let (out, _, status) = printed(&run(base, base, &[&[program, "-l", "two", "notes.md"]]));
        assert_eq!((out.as_str(), status), ("notes.md\n", 0), "{program}");
    }
    let (out, _, _) = printed(&run(base, base, &[&["grep", "-n", "two", "notes.md"]]));
    assert_eq!(out, "2:two\n");
}

#[test]
fn a_numeric_unique_sort_keeps_one_line_per_number() {
    let root = tree();
    let base = root.path();
    fs::write(base.join("n.txt"), "2 b\n1 b\n1 a\n10 c\n").unwrap();
    let (out, _, status) = printed(&run(base, base, &[&["sort", "-nu", "n.txt"]]));
    assert_eq!((out.as_str(), status), ("1 b\n2 b\n10 c\n", 0));
    fs::write(base.join("n.txt"), "2 b\n1 a\n1 b\n10 c\n").unwrap();
    let (out, _, status) = printed(&run(base, base, &[&["sort", "-nur", "n.txt"]]));
    assert_eq!((out.as_str(), status), ("10 c\n2 b\n1 a\n", 0));
}

#[test]
fn numeric_sort_preserves_exact_decimal_keys() {
    let root = tree();
    let base = root.path();
    fs::write(
        base.join("n.txt"),
        concat!(
            "9007199254740993 b\n9007199254740992 a\n",
            "1.0000000000000000002 b\n1.0000000000000000001 a\n",
            "1 a\n01.000 b\n-0 a\n0 b\n",
            "-9007199254740992 a\n-9007199254740993 b\n"
        ),
    )
    .unwrap();
    let (out, _, status) = printed(&run(base, base, &[&["sort", "-nu", "n.txt"]]));
    assert_eq!(
        (out.as_str(), status),
        (
            concat!(
                "-9007199254740993 b\n-9007199254740992 a\n-0 a\n1 a\n",
                "1.0000000000000000001 a\n1.0000000000000000002 b\n",
                "9007199254740992 a\n9007199254740993 b\n"
            ),
            0
        )
    );
    let (out, _, status) = printed(&run(base, base, &[&["sort", "-nur", "n.txt"]]));
    assert_eq!(
        (out.as_str(), status),
        (
            concat!(
                "9007199254740993 b\n9007199254740992 a\n",
                "1.0000000000000000002 b\n1.0000000000000000001 a\n",
                "1 a\n-0 a\n-9007199254740992 a\n-9007199254740993 b\n"
            ),
            0
        )
    );
}

#[test]
fn output_past_the_limit_fails_instead_of_being_cut() {
    let root = tree();
    let base = root.path();
    fs::write(base.join("big.log"), "x".repeat(9 * 1024 * 1024)).unwrap();
    let (_, err, status) = printed(&run(
        base,
        base,
        // A small downstream result cannot mask a clipped intermediate buffer.
        &[&["cat", "big.log"], &["tail", "-c", "1"]],
    ));
    assert_eq!(status, 1);
    assert!(err.contains("larger than Guard reads"), "{err}");
}

/// A name the file system resolved (an 8.3 short name's long form, or the
/// target of a file swapped for a link) is judged by the same rules.
#[test]
fn a_resolved_name_of_a_withheld_file_stays_withheld() {
    let root = tree();
    let canonical = fs::canonicalize(root.path()).unwrap();
    let fs_view = super::Fs::new(root.path()).unwrap();
    for withheld in [".env", ".git/config", "src/.env.local"] {
        assert!(
            fs_view.withheld_resolved(&canonical.join(withheld)),
            "{withheld}"
        );
    }
    assert!(!fs_view.withheld_resolved(&canonical.join("src/a.ts")));
    let outside = tempfile::tempdir().unwrap();
    assert!(fs_view.withheld_resolved(&fs::canonicalize(outside.path()).unwrap().join("a")));
}

#[test]
fn a_short_name_or_a_stream_is_resolved_before_it_is_trusted() {
    for alias in [
        "GIT~1/config",
        "src/ENV~1.LOC",
        ".env::$DATA",
        ".git./config",
        ".env ",
        ".ssh /id",
    ] {
        assert!(super::may_be_alias(Path::new(alias)), "{alias}");
    }
    for plain in ["src/a.ts", "notes.md", "src/nested"] {
        assert!(!super::may_be_alias(Path::new(plain)), "{plain}");
    }
}

#[test]
fn a_parent_ignore_rule_applies_to_a_subfolder_search() {
    let root = tree();
    let base = root.path();
    fs::create_dir_all(base.join(".git")).unwrap();
    fs::write(base.join(".gitignore"), "*.gen.ts\n").unwrap();
    fs::write(base.join("src/nested/c.gen.ts"), "marker generated\n").unwrap();
    let (out, _, status) = printed(&run(base, &base.join("src"), &[&["rg", "-l", "marker"]]));
    assert_eq!(status, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["a.ts", "nested/b.ts"]);
    let (out, _, _) = printed(&run(base, base, &[&["rg", "-l", "marker", "src/nested"]]));
    assert_eq!(out, "src/nested/b.ts\n");
    // `--no-ignore` still finds it.
    let (out, _, _) = printed(&run(
        base,
        base,
        &[&["rg", "-l", "--no-ignore", "marker", "src/nested"]],
    ));
    assert!(out.contains("c.gen.ts"), "{out}");
}

#[test]
fn a_whole_word_search_tries_every_alternative() {
    let root = tree();
    let base = root.path();
    fs::write(base.join("w.txt"), "ab\nxab\nab cd ab\n").unwrap();
    let (out, _, status) = printed(&run(base, base, &[&["rg", "-w", "a|ab", "w.txt"]]));
    assert_eq!((out.as_str(), status), ("ab\nab cd ab\n", 0));
    let (out, _, _) = printed(&run(base, base, &[&["grep", "-Ewc", "a|ab", "w.txt"]]));
    assert_eq!(out, "2\n");
}

#[test]
fn an_answer_too_large_to_send_back_fails_plainly() {
    let root = tree();
    let base = root.path();
    fs::write(base.join("big.txt"), "y\n".repeat(1536 * 1024)).unwrap();
    let (out, err, status) = printed(&run(base, base, &[&["cat", "big.txt"]]));
    assert_eq!((out.as_str(), status), ("", 1));
    assert!(err.contains("larger than Guard reads"), "{err}");
}

#[test]
fn nested_reader_output_retains_overflow_without_rejecting_exact_fit() {
    let root = tree();
    let base = root.path();
    let commands: &[&[&str]] = &[
        &["rg", "Z", "big.log"],
        &["find", "big.log", "-exec", "cat", "{}", ";"],
        &["find", "big.log", "-exec", "cat", "{}", "+"],
    ];

    for size in [super::MAX_OUTPUT, super::MAX_OUTPUT + 1] {
        let mut bytes = vec![b'x'; size];
        bytes[0] = b'Z';
        bytes[size - 1] = b'\n';
        fs::write(base.join("big.log"), bytes).unwrap();

        for command in commands {
            let stage: Vec<String> = command.iter().map(|word| (*word).to_owned()).collect();
            let stages = [stage, vec!["wc".to_owned(), "-c".to_owned()]];
            let output = super::run(&stages, base, base).unwrap();
            if size == super::MAX_OUTPUT {
                assert_eq!(output.status, 0, "{command:?}: {:?}", output.stderr);
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    size.to_string(),
                    "{command:?}"
                );
            } else {
                assert_eq!(output.status, 1, "{command:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains(super::TOO_LARGE),
                    "{command:?}"
                );
            }
        }
    }
}

#[test]
fn aggregate_input_budget_accepts_exact_fit_and_refuses_extra_bytes() {
    let root = tree();
    let base = root.path();
    for name in ["a.log", "b.log"] {
        fs::File::create(base.join(name))
            .unwrap()
            .set_len(super::MAX_FILE_BYTES)
            .unwrap();
    }
    fs::write(base.join("c.log"), b"x").unwrap();
    let fs_view = super::Fs::new(base).unwrap();
    let ctx = super::Ctx {
        fs: &fs_view,
        cwd: base,
    };
    let names = ["a.log".to_owned(), "b.log".to_owned(), "c.log".to_owned()];
    let mut output = super::Output::default();
    let exact = ctx.inputs("wc", &names[..2], b"", &mut output);
    assert_eq!(output.status, 0);
    assert_eq!(exact.len(), 2);
    assert_eq!(
        exact.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(),
        super::MAX_INPUT_TOTAL
    );
    drop(exact);

    let mut output = super::Output::default();
    let excess = ctx.inputs("wc", &names, b"", &mut output);
    assert!(
        excess.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() <= super::MAX_INPUT_TOTAL,
        "the reader retained bytes beyond its aggregate input limit"
    );
    assert_ne!(output.status, 0, "the extra input must not succeed");
    assert!(
        output.overflow,
        "the next stage must not hide the input failure"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains(super::INPUT_TOO_LARGE));
    drop(excess);

    let (_, err, status) = printed(&run(
        base,
        base,
        &[
            &["wc", "-c", "a.log", "b.log", "c.log"],
            &["tail", "-c", "1"],
        ],
    ));
    assert_ne!(status, 0);
    assert!(err.contains(super::INPUT_TOO_LARGE), "{err}");
}

// `icacls` sets the deny entry this needs; it exists only on Windows.
#[cfg(windows)]
#[test]
fn find_empty_on_a_folder_it_cannot_list_fails_instead_of_reading_as_full() {
    let root = tree();
    let base = root.path();
    fs::create_dir_all(base.join("locked/inner")).unwrap();
    fs::create_dir_all(base.join("bare")).unwrap();
    // Deny listing to everyone; the guard below restores it so the temp folder
    // can be removed.
    let locked = base.join("locked");
    let icacls = |args: &[&str]| {
        let status = std::process::Command::new("icacls")
            .arg(&locked)
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    };
    icacls(&["/deny", "*S-1-1-0:(RD)"]);
    struct Restore<F: Fn(&[&str])>(F);
    impl<F: Fn(&[&str])> Drop for Restore<F> {
        fn drop(&mut self) {
            (self.0)(&["/remove:d", "*S-1-1-0"]);
        }
    }
    let _restore = Restore(icacls);
    let (out, err, status) = printed(&run(
        base,
        base,
        &[&["find", "locked", "-maxdepth", "0", "-empty"]],
    ));
    assert_eq!((out.as_str(), status), ("", 1), "{err}");
    assert!(err.starts_with("find: 'locked': "), "{err}");
    // A folder it can list still answers plainly.
    let (out, _, status) = printed(&run(
        base,
        base,
        &[&["find", "bare", "src", "-maxdepth", "0", "-empty"]],
    ));
    assert_eq!((out.as_str(), status), ("bare\n", 0));
}

#[test]
fn an_ignore_whitelist_outranks_a_deeper_gitignore() {
    let root = tree();
    let base = root.path();
    fs::create_dir_all(base.join(".git")).unwrap();
    fs::create_dir_all(base.join("sub")).unwrap();
    fs::write(base.join("sub/report.txt"), "marker\n").unwrap();
    fs::write(base.join("sub/.gitignore"), "report.txt\n").unwrap();
    let listed = || printed(&run(base, base, &[&["rg", "-l", "marker", "sub"]])).0;
    // The nested `.gitignore` alone hides it.
    assert_eq!(listed(), "");
    // A root `.ignore` whitelist is a higher kind of ignore file, so it wins
    // over the closer `.gitignore`, as in ripgrep.
    fs::write(base.join(".ignore"), "!report.txt\n").unwrap();
    assert_eq!(listed(), "sub/report.txt\n");
    // Within one kind the closest folder still decides.
    fs::write(base.join("sub/.ignore"), "report.txt\n").unwrap();
    assert_eq!(listed(), "");
}

#[test]
fn whole_word_searches_select_empty_lines_and_count_each_line_once() {
    let root = tree();
    let base = root.path();
    fs::write(base.join("gaps.txt"), "a\n\nx x x x\n").unwrap();
    let out = |words: &[&str]| printed(&run(base, base, &[words])).0;
    assert_eq!(out(&["grep", "-wc", "^$", "gaps.txt"]), "1\n");
    assert_eq!(out(&["grep", "-wn", "^$", "gaps.txt"]), "2:\n");
    // `-o` still prints no empty match.
    assert_eq!(out(&["grep", "-wo", "^$", "gaps.txt"]), "");
    assert_eq!(out(&["grep", "-wc", "x", "gaps.txt"]), "1\n");
    assert_eq!(out(&["grep", "-wo", "x", "gaps.txt"]), "x\nx\nx\nx\n");
    assert_eq!(out(&["grep", "-wc", "^b$", "gaps.txt"]), "0\n");
}

/// A pattern that matched nothing reaches `rg` as the literal word the shell
/// hands over: it names a missing file, and the rest of the search runs. A
/// pattern before the last part of a path is not a word the reader takes.
#[test]
fn rg_reports_an_unmatched_pattern_as_a_missing_file() {
    let root = tree();
    let base = root.path();
    let (out, err, status) = printed(&run(
        base,
        base,
        &[&["rg", "-ln", "marker", "src", "handlers_*.ts"]],
    ));
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);
    assert!(
        err.contains("rg: handlers_*.ts: No such file or directory (os error 2)"),
        "{err}"
    );
    assert_eq!(status, 2);
    assert!(refused(&run(
        base,
        base,
        &[&["rg", "-l", "marker", "s*/a.ts"]]
    )));
    assert!(refused(&run(
        base,
        base,
        &[&["rg", "-l", "marker", "../x*.ts"]]
    )));
}
