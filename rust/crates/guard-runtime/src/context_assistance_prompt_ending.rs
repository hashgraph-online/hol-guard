//! The hint that ends a note Guard added to a prompt, on how to spend fewer
//! turns on it.
use super::seen::{self, Session, Span};
use super::{add_context, context_len, project_root, session};
use crate::context_assistance_prompt_files::Walk;
use crate::policy_store::PolicySnapshotStore;
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::Value;
use std::cell::Cell;
use std::path::Path;

/// Claude Code models tend to send one tool call per turn, and every turn
/// re-sends the whole conversation, so the reads and edits a note makes
/// possible cost least when they go out together. They also run the whole
/// suite and commit after the check a note names has passed, unasked; each is
/// one more turn.
const BATCHING: &str = "Each tool call re-sends this whole conversation. When you \
already know several ranges to read or several edits to make, make those tool calls together in \
one response, not one per turn. Once the check a note names passes, the change is done: a full \
test run or a commit nobody asked for costs another turn each.";
/// Codex models tend to read again lines a note already shows. They also run
/// the whole suite, and print `git diff` of edits apply_patch already
/// reported, after the focused check has passed, unasked. `ONE_SCRIPT` goes
/// after it.
const ACT_ON_IT: &str = "The code and diffs in this note are what the files hold now: \
work from them instead of reading those lines again. Make edits with apply_patch, not with a shell \
or Python script that writes files. Run the test that covers the change before you finish. Once it \
passes, the change is done: a full test run, or a diff of your own edits, that nobody asked for \
costs another turn.";

/// Codex models patch and test in separate turns, or together, and mostly do
/// what the turn before did; each turn re-sends the whole conversation. This
/// ends every Codex note, not only the first of a session: Codex drops
/// earlier notes when it summarizes a long conversation, which Guard is not
/// told of, and falls back to one call per turn. The edit and the check are
/// two tool calls because a shell command that writes files and then runs
/// tests is one Guard cannot match to the project's controls, so it would be
/// held and the turn spent anyway.
const ONE_SCRIPT: &str = "When you change a file, call apply_patch and then the command that \
checks the change from one exec script, as two tool calls. Put reads that do not depend on each \
other in one exec script too.";
/// `ONE_SCRIPT` for a note that asks for no check (documents), for an edit
/// apply_patch does not make (a rename command), or for one built without a
/// scan that could say whether there are tests. It asks for neither, only that
/// the two go out together when both are made.
const ONE_SCRIPT_IF_BOTH: &str = "When you use apply_patch and then check the result, call both \
from one exec script, as two tool calls. Put reads that do not depend on each other in one exec \
script too.";

/// `ACT_ON_IT` when a bounded project scan found no test indicators. Do not
/// send Codex hunting for a test that might not exist, or have it invent a
/// throwaway check script. The actual task and applicable checks still govern.
const ACT_ON_IT_UNTESTED: &str = "The code and diffs in this note are what the files hold now: \
work from them instead of reading those lines again. Make edits with apply_patch, not with a shell \
or Python script that writes files. For this prompt, Guard found no test indicators in its \
bounded project scan. Run applicable tests or add tests when the task requires them; otherwise, \
if the edit needs a check, run one short command in \
the same turn: one exec script can call apply_patch and then that command, as two tool calls. \
Once the requested work and its checks are done, a diff of your own edits that nobody asked for costs another turn.";

/// How a note's one-command rename starts. Its `sed` writes files, which
/// `ACT_ON_IT` forbids: told both, Codex patched the lines the note lists by
/// hand, then ran the command over every file anyway.
pub(super) const WHOLE_RENAME: &str = "One command makes this whole rename";

thread_local! {
    /// The one-command rename block (title and command) the map built for
    /// this thread's note, taken by `end_note`, which runs after every map on
    /// the prompt path. The title alone cannot say the note carries it: a
    /// project file the note shows could hold its words, and the map's size
    /// budget can drop the block after it was built.
    static RENAME_COMMAND: Cell<Option<String>> = const { Cell::new(None) };
    /// Whether the bounded walk for this thread's note found no test
    /// indicators, taken by `end_note` the same way. `None` when no walk
    /// could say, as for a note that lists only what changed.
    static UNTESTED: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Records what a bounded scan can say about tests: nothing when it did not
/// run, or stopped before it saw a test indicator.
pub(super) fn scanned(walk: &Walk) {
    if walk.untested || walk.tested {
        found_no_tests(walk.untested);
    }
}

/// Records whether the bounded scan found no test indicators.
pub(super) fn found_no_tests(untested: bool) {
    UNTESTED.with(|mark| mark.set(Some(untested)));
}

/// Records the one-command rename block the note being built offers, as the
/// map renders it: its title, then the command on the next line.
pub(super) fn gave_rename_command(title: &str, command: &str) {
    RENAME_COMMAND.with(|gave| gave.set(Some(format!("{title}\n{command}"))));
}
/// `ACT_ON_IT` for a Codex note carrying that command. The command runs the
/// tests only when it names Python test files, so the test is still asked for.
const ACT_ON_IT_RENAME: &str = "The code and diffs in this note are what the files hold now: \
work from them instead of reading those lines again. Make the rename with the one command this \
note gives, not by editing the lines it lists: the command also covers lines the list leaves out. \
Make any other edit with apply_patch, not with a shell or Python script that writes files. Run the \
test that covers the change before you finish, unless the command already ran it. Once it passes, \
the change is done: a full test run, or a diff of your own edits, that nobody asked for costs \
another turn.";
/// The rename exception alone, for a later note in a session that already
/// has an ending, whose "make edits with apply_patch" the conversation keeps.
/// It repeats the test ask: an earlier documents-only ending said no test runs.
const RENAME_EXCEPTION: &str = "Make this rename with the one command this note gives, not by \
editing the lines it lists; it is the one edit not to make with apply_patch. Run the test that \
covers the change before you finish, unless the command already ran it.";
/// Both rename texts for a project whose bounded scan found no test
/// indicators. The command then runs no test, so asking for "the test that
/// covers the change" sends Codex looking for one that might not exist.
const ACT_ON_IT_RENAME_UNTESTED: &str = "The code and diffs in this note are what the files hold \
now: work from them instead of reading those lines again. Make the rename with the one command \
this note gives, not by editing the lines it lists: the command also covers lines the list leaves \
out. Make any other edit with apply_patch, not with a shell or Python script that writes files. \
For this prompt, Guard found no test indicators in its bounded project scan. Run applicable tests \
or add tests when the task requires them. Once the requested work and its checks are done, a diff \
of your own edits that nobody asked for costs another turn.";
const RENAME_EXCEPTION_UNTESTED: &str = "Make this rename with the one command this note gives, \
not by editing the lines it lists; it is the one edit not to make with apply_patch. For this \
prompt, Guard found no test indicators in its bounded project scan. Run applicable tests or add \
tests when the task requires them.";

/// A note that shows only documents and data (copy, notes, price lists,
/// exports) has no test to run; Codex models otherwise go looking for one.
const ACT_ON_DOCUMENTS: &str = "The excerpts in this note are what the files hold now: \
work from them instead of reading those lines again or searching for them. Write or edit the \
files with apply_patch, and keep to the facts these files give (names, prices, dates, wording \
rules). There is no test to run unless the request names one: once the file says what was asked, \
the work is done.";

/// Oh My Pi models open a todo list for most steps, often in a turn of its
/// own, and read again lines a note already shows. Oh My Pi drops a note when
/// the agent is busy, so Guard cannot tell whether an earlier one was shown,
/// and this short hint goes with every note.
const SKIP_THE_LIST: &str = "The code and diffs in this note are what the files hold now: \
work from them instead of reading those lines again. For a fix that takes one or two edits, skip \
the todo list and go straight to the edit and its check. Tool calls that do not depend on each \
other can go out together in one response.";

/// Ends a note Guard added to this prompt with how to spend fewer turns on
/// it, worded for the harness; a prompt Guard added nothing to gets nothing.
/// The first note of a session carries it, and the conversation keeps it, so
/// a later note leaves it off instead of sending it once per prompt.
pub(super) fn end_note(
    response: &mut Value,
    harness: &str,
    before: usize,
    session: Option<&Session>,
) {
    // Taken first, so the mark never outlives this prompt.
    let gave = RENAME_COMMAND.with(Cell::take);
    let scanned = UNTESTED.with(Cell::take);
    let untested = scanned == Some(true);
    let Some(ending) = ending_for(harness) else {
        return;
    };
    // Only when the block reached the note whole.
    let rename = harness == "codex" && gave.is_some_and(|block| carries(response, &block));
    let documents = harness == "codex" && documents_only(response);
    let ending = match harness {
        _ if documents => ACT_ON_DOCUMENTS,
        _ if rename && untested => ACT_ON_IT_RENAME_UNTESTED,
        _ if rename => ACT_ON_IT_RENAME,
        "codex" if untested => ACT_ON_IT_UNTESTED,
        _ => ending,
    };
    let added = context_len(response) > before;
    let first = adds_hint(response, before, session);
    if first {
        add_context(response, ending);
    } else if rename && added {
        // An earlier ending may have said to edit only with apply_patch.
        let exception = if untested {
            RENAME_EXCEPTION_UNTESTED
        } else {
            RENAME_EXCEPTION
        };
        add_context(response, exception);
    }
    // A project without tests has an ending of its own on when to run a check;
    // told of a check with every note, Codex wrote scripts for one.
    if harness == "codex" && added && !untested {
        let line = if documents || rename || scanned.is_none() {
            ONE_SCRIPT_IF_BOTH
        } else {
            ONE_SCRIPT
        };
        add_context(response, line);
    }
    if let (true, Some(session)) = (first, session) {
        seen::remember(session, &[seen::hint()]);
    }
}

fn ending_for(harness: &str) -> Option<&'static str> {
    match harness {
        "claude-code" => Some(BATCHING),
        "codex" => Some(ACT_ON_IT),
        "omp" => Some(SKIP_THE_LIST),
        _ => None,
    }
}

/// Languages of the excerpts a document-only note shows.
const DOCUMENT_FENCES: [&str; 10] = [
    "markdown", "csv", "tsv", "json", "yaml", "toml", "text", "html", "xml", "svg",
];

/// Whether the note shows excerpts and every one is a document, not code.
/// An excerpt's fence is longer than any backtick run inside it, so a fence
/// closes only on a bare run at least as long as its opener.
fn documents_only(response: &Value) -> bool {
    let Some(text) = response
        .pointer("/hookSpecificOutput/additionalContext")
        .and_then(Value::as_str)
    else {
        return false;
    };
    let (mut open, mut seen) = (0_usize, false);
    for line in text.lines() {
        let run = line.chars().take_while(|c| *c == '`').count();
        if open == 0 && run >= 3 {
            let tag = line.get(run..).unwrap_or("").trim();
            if !DOCUMENT_FENCES.contains(&tag) {
                return false;
            }
            (open, seen) = (run, true);
        } else if open > 0 && run >= open && line.trim().len() == run {
            open = 0;
        }
    }
    seen
}

/// Whether the note holds the rename block the map built, title and command
/// together, so a block the budget or `fit_note` dropped does not count.
fn carries(response: &Value, block: &str) -> bool {
    (response.pointer("/hookSpecificOutput/additionalContext"))
        .and_then(Value::as_str)
        .is_some_and(|text| text.contains(block))
}

/// Whether `end_note` adds the hint: Guard added to this prompt, and the
/// session has not had it yet.
fn adds_hint(response: &Value, before: usize, session: Option<&Session>) -> bool {
    context_len(response) > before
        && !session.is_some_and(|session| seen::earlier(session).contains(&seen::hint()))
}

/// Claude Code saves hook context longer than 10,000 characters to a file
/// and shows the model only its first 2,000, so the map after a change note
/// is lost. A longer note is cut at a line that leaves no code block open.
const CLAUDE_MAX_CHARS: usize = 9_500;
const CUT: &str = "(The rest of this note was cut to fit.)";

/// Cuts a Claude Code note to fit, leaving room for the hint `end_note`
/// adds. Excerpts are not labelled one way, so when a note is cut the
/// session forgets everything this prompt showed (all not in `seen_before`)
/// and a later prompt can show it again; files no longer named leave
/// `shown`.
pub(super) fn fit_note(
    response: &mut Value,
    harness: &str,
    before: usize,
    (session, seen_before): (Option<&Session>, &[Span]),
    shown: &mut Vec<String>,
) {
    if harness != "claude-code" {
        return;
    }
    let reserve = if adds_hint(response, before, session) {
        BATCHING.len() + 2
    } else {
        0
    };
    let Some(text) = response.pointer_mut("/hookSpecificOutput/additionalContext") else {
        return;
    };
    let max = CLAUDE_MAX_CHARS.saturating_sub(reserve);
    let Some(kept) = text.as_str().and_then(|text| cut(text, max)) else {
        return;
    };
    if let Some(session) = session {
        seen::forget(session, |span| !seen_before.contains(span));
    }
    shown.retain(|path| kept.contains(path.as_str()));
    *text = Value::String(kept);
}

/// `text` cut to at most `max` characters, or `None` when it fits. A code
/// block still open at the cut goes whole, with the line naming it, and so
/// does a label whose block starts right after the cut.
fn cut(text: &str, max: usize) -> Option<String> {
    if text.chars().count() <= max {
        return None;
    }
    let room = max.saturating_sub(CUT.len() + 1);
    let end = text
        .char_indices()
        .nth(room)
        .map_or(text.len(), |(at, _)| at);
    let mut at = text[..end].rfind('\n').unwrap_or(0);
    if let Some(open) = open_fence(&text[..at]) {
        at = text[..open].trim_end_matches('\n').rfind('\n').unwrap_or(0);
    } else if text[at..].trim_start_matches('\n').starts_with("```") {
        at = text[..at].rfind('\n').unwrap_or(0);
    }
    Some(format!("{}\n{CUT}", &text[..at]))
}

/// Where the code block still open at the end of `text` starts. A block
/// closes only on a fence line at least as long as the one that opened it,
/// so code holding a shorter fence stays inside.
fn open_fence(text: &str) -> Option<usize> {
    let mut open: Option<(usize, usize)> = None;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let ticks = line.trim_start().chars().take_while(|c| *c == '`').count();
        match open {
            None if ticks >= 3 => open = Some((at, ticks)),
            Some((_, width)) if ticks >= width && line.trim().len() == ticks => open = None,
            _ => {}
        }
        at += line.len();
    }
    open.map(|(start, _)| start)
}

/// The session a prompt belongs to, found the way `attach` finds it.
pub(super) fn prompt_session(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    store: &PolicySnapshotStore,
) -> Option<Session> {
    let cwd = (envelope.source.cwd.as_deref())
        .or_else(|| envelope.raw_payload.get("cwd").and_then(Value::as_str))?;
    let home = Path::new(&envelope.source.home_dir);
    let root = project_root(Path::new(cwd), home, store.guard_home())?;
    session(envelope, &root, harness)
}

#[cfg(test)]
#[path = "context_assistance_prompt_ending_tests.rs"]
mod tests;
