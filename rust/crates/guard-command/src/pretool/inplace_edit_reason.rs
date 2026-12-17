//! `sed -i` and `perl -i` rewrite files in place, so Guard never proves them
//! (see `sed_workflow_boundaries`). The generic reason told agents only that
//! the command was not read-only; a headless agent then asked a person to
//! approve a one-line rename instead of retrying. Naming the in-place editor
//! and the file edit tool gives the agent a path that Guard can check.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// A review reason for a command with a `sed -i` or `perl -i` step, or `None`.
pub(super) fn inplace_edit_reason(model: &CanonicalCommandV1) -> Option<String> {
    if xargs_inplace_edit(model) {
        return Some(xargs_edit_reason(
            crate::pretool::workspace_contained::sandbox_available(),
        ));
    }
    let editor = model.segments.iter().find_map(inplace_editor)?;
    let rest = if model.segments.len() > 1 {
        ", then run the other steps as separate commands"
    } else {
        ""
    };
    Some(format!(
        "HOL Guard requires review because `{editor} -i` rewrites files in place and Guard cannot check what it changes. Make the change with your file edit tool instead (such as Edit, Write or apply_patch), which Guard checks file by file{rest}."
    ))
}

/// `rg -l old src | xargs sed -i 's/old/new/g'` met the generic reason, which
/// told the agent to split a command that has nothing to split, and in a
/// replayed session the agent gave the rename up. The spellings Guard runs in
/// its workspace sandbox are named instead, where that sandbox exists. The
/// reason chain does not know the harness, and some harnesses cannot route a
/// call into the sandbox, so the promise is qualified rather than made. The
/// examples attach a backup suffix (`-i.bak`) so they also work with BSD sed.
fn xargs_edit_reason(sandboxed: bool) -> String {
    let start = "HOL Guard requires review because `xargs` hands `sed -i` file names Guard cannot check before the edit runs.";
    let tool = "the change with your file edit tool (such as Edit, Write or apply_patch), which Guard checks file by file.";
    if sandboxed {
        format!(
            "{start} List the files NUL-separated from a named folder, such as `rg -l --null OLD src | xargs -0 sed -i.bak 's/OLD/NEW/g'`, or run `find src -type f -name '*.py' -exec sed -i.bak 's/OLD/NEW/g' {{}} +`; where your agent supports Guard's workspace sandbox, both run there without review. You can also make {tool}"
        )
    } else {
        format!("{start} Make {tool}")
    }
}

/// Whether the last pipeline stage is `xargs` running an in-place `sed` with
/// options and literal scripts only. The stage is read from the modelled
/// segments, or from the text when the parser refused the pipeline (names
/// `xargs` would split at blanks are refused, so the model has no segments).
fn xargs_inplace_edit(model: &CanonicalCommandV1) -> bool {
    let modelled = model.segments.iter().any(|segment| {
        crate::xargs_sed_edit(segment.executable.as_deref(), &segment.arguments)
            .is_some_and(sed_words_edit_in_place)
    });
    if modelled || !model.segments.is_empty() {
        return modelled;
    }
    // Agents often check the rename in the same call (`... | xargs sed -i
    // ... && rg -n old`), so each command of the list is read on its own.
    crate::data_flow::split_top_level_commands(&model.normalized_text)
        .iter()
        .any(|command| pipeline_ends_in_xargs_edit(command))
}

/// Whether `command`, one command of a list, is a pipeline whose last stage
/// is `xargs` running an in-place `sed`.
fn pipeline_ends_in_xargs_edit(command: &str) -> bool {
    let stages = crate::data_flow::split_top_level_pipes(command);
    let [_, .., last] = stages.as_slice() else {
        return false;
    };
    let Ok(words) = crate::command_launcher_floors::shlex_split(last) else {
        return false;
    };
    let Some((executable, arguments)) = words.split_first() else {
        return false;
    };
    crate::xargs_sed_edit(Some(executable), arguments).is_some_and(sed_words_edit_in_place)
}

fn sed_words_edit_in_place(words: &[String]) -> bool {
    let Some((program, arguments)) = words.split_first() else {
        return false;
    };
    editor_words(program, arguments).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Editor {
    Sed,
    Perl,
}

enum Cluster {
    InPlace,
    ValueNext,
    Done,
}

/// `"sed"` or `"perl"` when `segment` runs that editor with its in-place
/// switch, or `None`.
pub(super) fn inplace_editor(segment: &CommandSegmentV1) -> Option<&'static str> {
    editor_words(segment.executable.as_deref()?, &segment.arguments)
}

fn editor_words(executable: &str, arguments: &[String]) -> Option<&'static str> {
    let (editor, name) = match executable.rsplit(['/', '\\']).next()? {
        "sed" | "gsed" => (Editor::Sed, "sed"),
        "perl" => (Editor::Perl, "perl"),
        _ => return None,
    };
    let mut value_next = false;
    for argument in arguments {
        if std::mem::take(&mut value_next) {
            continue;
        }
        if argument == "--" {
            break;
        }
        let Some(flags) = argument.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            // An operand. Perl stops reading its own switches at the first one
            // (the script, or an argument after `-e`), so a later `-i` belongs
            // to the script. GNU sed reads options anywhere on the line.
            if editor == Editor::Perl {
                break;
            }
            continue;
        };
        if let Some(long) = flags.strip_prefix('-') {
            if editor == Editor::Sed {
                if long == "in-place" || long.starts_with("in-place=") {
                    return Some(name);
                }
                value_next = matches!(long, "expression" | "file" | "line-length");
            }
            continue;
        }
        match scan_cluster(editor, flags) {
            Cluster::InPlace => return Some(name),
            Cluster::ValueNext => value_next = true,
            Cluster::Done => {}
        }
    }
    None
}

/// Reads one short-flag cluster such as `-pi`, `-Ei.orig` or `-0pi`. A flag
/// that takes a value ends the cluster: the rest, or the next argument when
/// nothing is left, is that value. Perl's `-0` and `-l` take only optional
/// digits, so the switches after those digits still count.
fn scan_cluster(editor: Editor, flags: &str) -> Cluster {
    let mut chars = flags.char_indices().peekable();
    while let Some((index, flag)) = chars.next() {
        let last = index + flag.len_utf8() == flags.len();
        match (editor, flag) {
            (_, 'i') => return Cluster::InPlace,
            (Editor::Sed, 'e' | 'f' | 'l') | (Editor::Perl, 'e' | 'E' | 'I' | 'M' | 'm') => {
                return if last {
                    Cluster::ValueNext
                } else {
                    Cluster::Done
                };
            }
            (Editor::Perl, 'x' | 'C' | 'd' | 'D') => return Cluster::Done,
            (Editor::Perl, '0') if chars.next_if(|(_, c)| *c == 'x').is_some() => {
                while chars.next_if(|(_, c)| c.is_ascii_hexdigit()).is_some() {}
            }
            (Editor::Perl, '0' | 'l') => {
                while chars.next_if(|(_, c)| ('0'..='7').contains(c)).is_some() {}
            }
            _ => {}
        }
    }
    Cluster::Done
}

#[cfg(test)]
#[path = "inplace_edit_reason_tests.rs"]
mod tests;
