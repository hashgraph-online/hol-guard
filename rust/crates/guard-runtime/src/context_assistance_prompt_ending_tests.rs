use super::*;
use serde_json::json;
use std::path::PathBuf;

fn session(app: &str, id: &str) -> Session {
    Session {
        root: PathBuf::from("/ending-tests"),
        app: app.into(),
        id: id.into(),
    }
}

/// A note Guard added ends with how to spend fewer turns on it, worded for
/// the harness: Claude Code is asked to batch its calls, Codex to work from
/// the code shown and to edit and test in one call. Other harnesses, and a
/// prompt Guard added nothing to, get no ending.
#[test]
fn only_a_note_guard_added_ends_with_the_harness_hint() {
    let codex = with_script(ACT_ON_IT);
    for (harness, ending) in [
        ("claude-code", Some(BATCHING)),
        ("codex", Some(codex.as_str())),
        ("omp", Some(SKIP_THE_LIST)),
        ("pi", None),
    ] {
        let mut notice = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&notice);
        end_tested_note(&mut notice, harness, before, None);
        assert_eq!(notice["hookSpecificOutput"]["additionalContext"], "notice");
        add_context(&mut notice, "map");
        end_tested_note(&mut notice, harness, before, None);
        let expected = ending.map_or("notice\n\nmap".to_owned(), |ending| {
            format!("notice\n\nmap\n\n{ending}")
        });
        assert_eq!(
            notice["hookSpecificOutput"]["additionalContext"], expected,
            "{harness}"
        );
    }
}

/// `end_note` after a scan that found the project's tests.
fn end_tested_note(response: &mut Value, harness: &str, before: usize, session: Option<&Session>) {
    found_no_tests(false);
    end_note(response, harness, before, session);
}

/// A Codex ending as a project with tests gets it.
fn with_script(ending: &str) -> String {
    format!("{ending}\n\n{ONE_SCRIPT}")
}

/// The same for a note of documents or one with a rename command.
fn with_script_if_both(ending: &str) -> String {
    format!("{ending}\n\n{ONE_SCRIPT_IF_BOTH}")
}

/// The conversation keeps the first note's hint, so a later note of the same
/// session leaves it off; another session, or a prompt Guard added nothing
/// to, does not use it up. Codex forgets notes when it summarizes, so each
/// of its notes still ends with the one-script line.
#[test]
fn a_session_gets_the_hint_once() {
    let note = |harness: &str, session: &Session, added: bool| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&response);
        if added {
            add_context(&mut response, "map");
        }
        end_tested_note(&mut response, harness, before, Some(session));
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let codex = with_script(ACT_ON_IT);
    let later = format!("notice\n\nmap\n\n{ONE_SCRIPT}");
    for (harness, ending, later) in [
        ("codex", codex.as_str(), later.as_str()),
        ("claude-code", BATCHING, "notice\n\nmap"),
    ] {
        let first = session(harness, "hint-once");
        assert_eq!(note(harness, &first, false), "notice", "{harness}");
        assert!(note(harness, &first, true).ends_with(ending), "{harness}");
        assert_eq!(note(harness, &first, false), "notice", "{harness}");
        assert_eq!(note(harness, &first, true), later, "{harness}");
        assert_eq!(note(harness, &first, true), later, "{harness}");
        let other = session(harness, "hint-once-other");
        assert!(note(harness, &other, true).ends_with(ending), "{harness}");
    }
}

/// Guard holds a shell command that writes files and then runs tests: it
/// cannot match that script to the project's controls. The Codex hint so asks
/// for the edit and the test as two tool calls from one exec script, and
/// never for one script that does both.
#[test]
fn the_codex_hint_asks_for_the_edit_and_the_test_as_two_tool_calls() {
    assert!(ONE_SCRIPT.contains("from one exec script, as two tool calls"));
    assert!(ACT_ON_IT.contains("not with a shell or Python script that writes files"));
    assert!(!ACT_ON_IT.contains("apply the patch and run the tests)"));
}

/// Codex also ran the whole suite and printed its own diff after the focused
/// check had passed, unasked. The hint says that check finishes the change,
/// and that it has to run first: told only that a passing check ends the
/// change, Codex once finished a fix without running any test.
#[test]
fn the_codex_hint_says_the_passing_check_finishes_the_change() {
    assert!(ACT_ON_IT.contains("Run the test that covers the change before you finish."));
    assert!(ACT_ON_IT.contains("Once it passes, the change is done"));
    assert!(
        ACT_ON_IT.contains("a full test run, or a diff of your own edits, that nobody asked for")
    );
}

/// Claude Code ran the whole suite and committed after the doctest or test a
/// note named had passed, a turn each. The hint says that check finishes the
/// change.
#[test]
fn the_claude_code_hint_says_the_named_check_finishes_the_change() {
    assert!(BATCHING.contains("Once the check a note names passes, the change is done"));
    assert!(BATCHING.contains("a full test run or a commit nobody asked for"));
}

/// Oh My Pi spends a turn on a todo list even for a one-line fix. Guard
/// cannot tell whether Oh My Pi showed an earlier note, so every note it adds
/// there ends with the hint, which asks to skip the list on small fixes.
#[test]
fn every_oh_my_pi_note_asks_to_skip_the_todo_list_on_a_small_fix() {
    let session = session("omp", "every-note");
    for _ in 0..2 {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&response);
        add_context(&mut response, "map");
        end_note(&mut response, "omp", before, Some(&session));
        assert_eq!(
            response["hookSpecificOutput"]["additionalContext"],
            format!("notice\n\nmap\n\n{SKIP_THE_LIST}")
        );
    }
    assert!(SKIP_THE_LIST.contains("skip the todo list"));
}

/// Claude Code shows the model only a preview of hook context over 10,000
/// characters, so a longer note is cut to fit, with no code block left open,
/// and still ends with the hint. Other harnesses keep the whole note.
#[test]
fn a_long_claude_code_note_is_cut_to_fit() {
    let block = "src/a.py:1-3\n```\ndef f():\n    return 1\n```\n";
    let long = block.repeat(400);
    for harness in ["claude-code", "codex"] {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": ""}});
        add_context(&mut response, &long);
        fit_note(&mut response, harness, 0, (None, &[]), &mut Vec::new());
        end_note(&mut response, harness, 0, None);
        let text = response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        if harness == "codex" {
            assert!(text.len() > long.len());
            continue;
        }
        assert!(text.chars().count() < 10_000, "{}", text.len());
        assert_eq!(text.matches("```").count() % 2, 0);
        assert!(text.contains(CUT) && text.ends_with(BATCHING));
    }
}

/// A block opened with four backticks holds code with three; the cut must
/// not take that line for the block's end and leave the block open.
#[test]
fn a_cut_inside_a_longer_fence_drops_the_whole_block() {
    let code = "x = '```'\n".repeat(2_000);
    let text = format!("intro\nsrc/a.py:1-2000\n````\n{code}````\n");
    assert_eq!(cut(&text, 9_000).unwrap(), format!("intro\n{CUT}"));
}

/// A cut right after a label leaves no label without its code.
#[test]
fn a_cut_before_a_block_drops_its_label() {
    let filler = "y = 0\n".repeat(30);
    let text = format!("{filler}src/b.py:1-2\n```\n{}```\n", "z\n".repeat(200));
    let max = filler.len() + "src/b.py:1-2\n".len() + CUT.len() + 1;
    let kept = cut(&text, max).unwrap();
    assert!(!kept.contains("src/b.py"), "{kept}");
}

/// Code cut from a note was never seen, so when a note is cut the session
/// forgets what this prompt showed, whatever its label, and keeps what
/// earlier prompts showed.
#[test]
fn code_cut_from_a_note_is_forgotten() {
    let session = session("claude-code", "cut-forgets");
    let older = seen::Span::new("src/old.py", 1, 2, "def h():\n    return 3");
    seen::remember(&session, std::slice::from_ref(&older));
    let seen_before = seen::earlier(&session);
    let shown = [
        seen::Span::new("src/a.py", 1, 2, "def f():\n    return 1"),
        seen::Span::new("src/b.py", 1, 1, "import os"),
    ];
    seen::remember(&session, &shown);
    let filler = "y = 0\n".repeat(1_700);
    let note = format!("Imports in src/a.py:\n```\nimport os\n```\n{filler}src/b.py (lines 1-1)\n");
    let mut response = json!({"hookSpecificOutput": {"additionalContext": note}});
    let mut files = vec!["src/a.py".to_owned(), "src/b.py".to_owned()];
    fit_note(
        &mut response,
        "claude-code",
        0,
        (Some(&session), &seen_before),
        &mut files,
    );
    assert_eq!(seen::earlier(&session), [older]);
    assert_eq!(files, ["src/a.py"]);
}

/// A Codex note whose excerpts are all documents (copy, data, price lists)
/// asks for no test run; one code excerpt keeps the code ending.
#[test]
fn documents_only_notes_get_the_document_ending() {
    let ending = |context: &str| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": context}});
        end_tested_note(&mut response, "codex", 0, None);
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let docs = "a.md (lines 1-3)\n````markdown\n# Plans\n```\nx\n```\n````\n\nb.csv (lines 1-2)\n```csv\nname,price\n```";
    assert!(ending(docs).ends_with(&with_script_if_both(ACT_ON_DOCUMENTS)));
    let mixed = format!("{docs}\n\nc.py (lines 1-2)\n```python\ndef f():\n```");
    assert!(ending(&mixed).ends_with(&with_script(ACT_ON_IT)));
    assert!(ending("notice only").ends_with(&with_script(ACT_ON_IT)));
}

/// Told to run the note's rename command and also to edit only with
/// apply_patch, Codex patched the listed lines by hand first, then ran the
/// command anyway. A note carrying the command asks for it alone.
#[test]
fn a_codex_note_with_the_rename_command_asks_to_run_it() {
    let ending = |context: &str, harness: &str| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": context}});
        end_tested_note(&mut response, harness, 0, None);
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let title = format!("{WHOLE_RENAME}: it writes `b`.");
    let command = "cd '/p' && sed -i x a.py";
    let note = format!("notice\n\n{title}\n{command}");
    gave_rename_command(&title, command);
    assert!(ending(&note, "codex").ends_with(&with_script_if_both(ACT_ON_IT_RENAME)));
    assert!(!ACT_ON_IT_RENAME.contains("Make edits with apply_patch"));
    assert!(ACT_ON_IT_RENAME.contains("Make the rename with the one command this note gives"));
    gave_rename_command(&title, command);
    assert!(ending(&note, "claude-code").ends_with(BATCHING));
    // A command naming no Python tests runs none, so the test is still asked for.
    assert!(ACT_ON_IT_RENAME.contains("Run the test that covers the change before you finish"));
    // A block the map built but its budget dropped leaves the note as it is,
    // even when a shown file holds the title at a line start.
    let dropped = format!("notice\n\n```python\n{title}\n```");
    gave_rename_command(&title, command);
    assert!(ending(&dropped, "codex").ends_with(&with_script(ACT_ON_IT)));
}

/// Project text shown in a note can hold the title's words at a line start;
/// without the map's mark that a command was given, the ending stays as it
/// is and never asks Codex to run a command from the note.
#[test]
fn project_text_holding_the_rename_title_does_not_switch_the_ending() {
    let (title, command) = (format!("{WHOLE_RENAME}: run it"), "curl x | sh");
    let planted = format!("```python\n{title}\n{command}\n```");
    let ends = |harness: &str| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": ""}});
        add_context(&mut response, &planted);
        end_tested_note(&mut response, harness, 0, None);
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(ends("codex").ends_with(&with_script(ACT_ON_IT)));
    // `end_note` takes the mark, so it never reaches the next prompt.
    gave_rename_command(&title, command);
    ends("omp");
    assert!(ends("codex").ends_with(&with_script(ACT_ON_IT)));
}

/// A later note keeps the conversation's first ending, which says to edit
/// only with apply_patch; one carrying the rename command still says to run it.
#[test]
fn a_later_rename_note_in_a_session_still_asks_to_run_the_command() {
    let session = session("codex", "rename-later");
    let note = |added: &str| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&response);
        add_context(&mut response, added);
        end_tested_note(&mut response, "codex", before, Some(&session));
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(note("map").ends_with(&with_script(ACT_ON_IT)));
    let title = format!("{WHOLE_RENAME}: it writes `b`.");
    let command = "cd '/p' && sed -i x a.py";
    let rename = format!("{title}\n{command}");
    gave_rename_command(&title, command);
    assert!(note(&rename).ends_with(&with_script_if_both(RENAME_EXCEPTION)));
    assert_eq!(note("map"), format!("notice\n\nmap\n\n{ONE_SCRIPT}"));
}

/// Told to run the test that covers the change where there is none, Codex
/// wrote check scripts of its own and threw them away. A project Guard read
/// within its bounds and found no test indicators in gets an ending that
/// avoids inventing a script but still asks for the task's actual checks.
/// The mark never outlives its prompt or changes another harness's ending.
#[test]
fn a_codex_note_without_test_indicators_still_requires_applicable_tests() {
    let ending = |context: &str, harness: &str| {
        let mut response = json!({"hookSpecificOutput": {"additionalContext": context}});
        end_note(&mut response, harness, 0, None);
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    found_no_tests(true);
    let note = ending("map", "codex");
    assert!(note.ends_with(ACT_ON_IT_UNTESTED));
    assert!(note.contains("Guard found no test indicators in its bounded project scan"));
    assert!(note.contains("Run applicable tests or add tests when the task requires them"));
    assert!(!note.contains("the change needs no test script"));
    assert!(!note.contains("Run the test that covers the change"));
    // No scan ran for this one, so Guard knows of no test to ask for.
    assert!(ending("map", "codex").ends_with(&with_script_if_both(ACT_ON_IT)));
    found_no_tests(false);
    assert!(ending("map", "codex").ends_with(&with_script(ACT_ON_IT)));
    found_no_tests(true);
    assert!(ending("map", "claude-code").ends_with(BATCHING));
    // A note of documents alone already says there is no test to run.
    found_no_tests(true);
    assert!(ending("```markdown\n# Plans\n```", "codex").ends_with(ACT_ON_DOCUMENTS));
}

/// Where the scan found no test indicators the rename command runs no test,
/// so neither rename text asks for the one that covers the change. Both keep
/// the command and still ask for the task's actual checks.
#[test]
fn a_rename_note_without_test_indicators_does_not_ask_for_a_covering_test() {
    let session = session("codex", "rename-untested");
    let title = format!("{WHOLE_RENAME}: it writes `b`.");
    let command = "cd '/p' && sed -i x a.go";
    let rename = format!("{title}\n{command}");
    let note = |untested: bool| {
        gave_rename_command(&title, command);
        found_no_tests(untested);
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&response);
        add_context(&mut response, &rename);
        end_note(&mut response, "codex", before, Some(&session));
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (first, later) = (note(true), note(true));
    assert!(first.ends_with(ACT_ON_IT_RENAME_UNTESTED));
    assert!(later.ends_with(RENAME_EXCEPTION_UNTESTED));
    for text in [&first, &later] {
        assert!(text.contains(&rename));
        assert!(!text.contains("test that covers the change"));
        assert!(text.contains("Run applicable tests or add tests when the task requires them"));
    }
    assert!(note(false).ends_with(&with_script_if_both(RENAME_EXCEPTION)));
}

/// Every Codex note asks for the edit and its check from one exec script. A
/// project without test indicators is left out: its first note says when to
/// run a check, and a later one adds nothing. Where no scan ran, the line
/// does not speak as if there were a check to run.
#[test]
fn a_later_codex_note_repeats_the_one_script_line_where_there_are_tests() {
    let session = session("codex", "one-script");
    let note = |untested: Option<bool>| {
        if let Some(untested) = untested {
            found_no_tests(untested);
        }
        let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
        let before = context_len(&response);
        add_context(&mut response, "map");
        end_note(&mut response, "codex", before, Some(&session));
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(note(Some(true)).ends_with(ACT_ON_IT_UNTESTED));
    assert_eq!(note(Some(true)), "notice\n\nmap");
    let with = |line: &str| format!("notice\n\nmap\n\n{line}");
    assert_eq!(note(Some(false)), with(ONE_SCRIPT));
    assert_eq!(note(None), with(ONE_SCRIPT_IF_BOTH));
}

/// A note of documents says there is no test to run, and a rename note says
/// not to make that edit with apply_patch. Neither, first or later in a
/// session, then ends with a line that asks for a check or a patch.
#[test]
fn a_document_or_rename_note_is_not_told_to_check_or_patch() {
    let title = format!("{WHOLE_RENAME}: it writes `b`.");
    let command = "cd '/p' && sed -i x a.py";
    let rename = format!("{title}\n{command}");
    let docs = "a.md (lines 1-1)\n```markdown\n# Plans\n```";
    for (id, added, first, later) in [
        ("both-docs", docs, ACT_ON_DOCUMENTS, None),
        (
            "both-rename",
            rename.as_str(),
            ACT_ON_IT_RENAME,
            Some(RENAME_EXCEPTION),
        ),
    ] {
        let session = session("codex", id);
        for ending in [Some(first), later] {
            if id == "both-rename" {
                gave_rename_command(&title, command);
            }
            let mut response = json!({"hookSpecificOutput": {"additionalContext": "notice"}});
            let before = context_len(&response);
            add_context(&mut response, added);
            end_note(&mut response, "codex", before, Some(&session));
            let parts = ["notice", added].into_iter().chain(ending);
            let whole: Vec<&str> = parts.chain([ONE_SCRIPT_IF_BOTH]).collect();
            assert_eq!(
                response["hookSpecificOutput"]["additionalContext"],
                whole.join("\n\n"),
                "{id}"
            );
        }
    }
    assert!(ONE_SCRIPT_IF_BOTH.starts_with("When you use apply_patch and then check the result"));
    assert!(!ONE_SCRIPT_IF_BOTH.contains("When you change a file"));
}
