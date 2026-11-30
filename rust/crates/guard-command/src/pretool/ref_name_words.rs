//! Branch, tag and refspec names a Git or GitHub command spells.
//!
//! `git checkout -b fix/secret-scan-gate` creates a branch and `gh run list
//! --branch feat/password-reset` lists workflow runs. Neither opens a file,
//! but the credential-word screen reads the whole command text, so the word
//! inside the name sent ordinary branch work to review. A token is set aside
//! only where the command's own grammar fixes it as a ref name: the command
//! stays in one directory, the token carries no `:` (so `git show
//! main:config/secrets.json` keeps its screen), it is not spelled as a path,
//! and nothing of that name exists next to the session.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::collections::BTreeSet;
use std::path::Path;

/// Git verbs whose bare operands are revisions, branches or refspecs rather
/// than files. `checkout` and `clone` are not among them: their operands can
/// name a path, so only their explicit branch options count.
const REF_POSITIONAL_VERBS: &[&str] = &[
    "branch", "fetch", "merge", "pull", "push", "rebase", "switch", "tag",
];

/// Git verbs that read revisions: `git log -1 feat/token-refresh`, `git diff
/// main...feat/token-refresh`, `git rev-parse --verify feat/api-key`. Their
/// bare operands are revisions or ranges, but only before `--`, which starts
/// their paths, so they are listed apart and the walk stops there. A bare
/// operand naming a file that exists still keeps its screen through
/// [`names_no_path`].
const REVISION_VERBS: &[&str] = &[
    "cherry",
    "describe",
    "diff",
    "log",
    "merge-base",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
];

/// Options whose value `gh` reads as a branch or ref name.
const GH_REF_OPTIONS: &[&str] = &["-B", "-H", "-b", "--base", "--branch", "--head", "--ref"];

/// The same options for `gh pr create` and the other create and edit verbs,
/// where `-b` is `--body` and its value is prose the command posts rather
/// than a ref name.
const GH_REF_OPTIONS_BODY_VERBS: &[&str] = &["-B", "-H", "--base", "--branch", "--head", "--ref"];

/// Git's own options, before the verb, that carry no value. Anything else
/// in front of the verb either takes a value or sends git to another
/// directory, so the walk gives up rather than guess which.
const GIT_GLOBAL_FLAGS: &[&str] = &[
    "--bare",
    "--glob-pathspecs",
    "--icase-pathspecs",
    "--literal-pathspecs",
    "--no-optional-locks",
    "--no-pager",
    "--no-replace-objects",
    "--noglob-pathspecs",
    "--paginate",
    "-P",
    "-p",
];

/// Options whose value `git log` reads as something other than a ref: search
/// patterns, formats and counts. Their values are stepped over rather than
/// taken, so an unlisted one only costs a mask.
const LOG_VALUE_OPTIONS: &[&str] = &[
    "--after",
    "--author",
    "--before",
    "--committer",
    "--date",
    "--decorate-refs",
    "--decorate-refs-exclude",
    "--encoding",
    "--exclude",
    "--format",
    "--glob",
    "--grep",
    "--max-count",
    "--output",
    "--pretty",
    "--since",
    "--skip",
    "--until",
    "-G",
    "-L",
    "-S",
    "-n",
];

/// Verbs whose short options carry a message, a file or a strategy, so the
/// walk steps over their values. `branch` and `switch` are left out: there
/// `-m` moves a branch and merges a worktree, and the name follows as an
/// operand.
const MESSAGE_VERBS: &[&str] = &["fetch", "merge", "pull", "push", "rebase", "tag"];

/// Options of the ref-operand verbs whose value is a message, file, strategy
/// or count, so the walk steps over it instead of reading a ref.
const OPERAND_VERB_VALUE_OPTIONS: &[&str] = &[
    "--deepen",
    "--depth",
    "--exec",
    "--file",
    "--format",
    "--jobs",
    "--local-user",
    "--message",
    "--negotiation-tip",
    "--onto",
    "--push-option",
    "--receive-pack",
    "--repo",
    "--server-option",
    "--shallow-exclude",
    "--shallow-since",
    "--sort",
    "--strategy",
    "--strategy-option",
    "--upload-pack",
    "-F",
    "-X",
    "-x",
    "-j",
    "-m",
    "-o",
    "-s",
];

/// A candidate ref name together with the argument word that spells it.
/// The screen that consumes this set matches the words the model split, so
/// `--branch=feat/x` is one word there while the name to prove is only its
/// value.
struct RefWord {
    name: String,
    word: String,
}

impl RefWord {
    /// A ref name spelled as its own operand or as an option's separate
    /// value, where the word and the name are the same text.
    fn operand(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            word: name.to_owned(),
        }
    }

    /// A ref name spelled inside `--option=value`.
    fn attached(name: &str, word: &str) -> Self {
        Self {
            name: name.to_owned(),
            word: word.to_owned(),
        }
    }
}

/// The words `model` spells that carry a ref name, empty when nothing can
/// be proven: the command moves between directories, or there is no working
/// directory to read a candidate name against.
pub(in crate::pretool) fn ref_names(
    model: &CanonicalCommandV1,
    cwd: Option<&str>,
    moves: bool,
) -> BTreeSet<String> {
    let Some(cwd) = cwd.filter(|_| !moves) else {
        return BTreeSet::new();
    };
    let mut names = Vec::new();
    for segment in &model.segments {
        segment_refs(segment, &mut names);
    }
    names
        .into_iter()
        .filter(|candidate| names_no_path(&candidate.name, cwd))
        .map(|candidate| candidate.word)
        .collect()
}

/// Whether `word`, one argument of `segment`, is a ref name that segment's
/// own grammar fixes, proven the way [`ref_names`] proves one for the whole
/// command. The per-argument path screen asks this of a single step, so a
/// word another step of the command spells as a ref proves nothing here.
pub(in crate::pretool) fn segment_ref_word(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    word: &str,
    cwd: Option<&str>,
) -> bool {
    let moves = crate::pretool::search_scope_tracked::names::moves_directory(model);
    let Some(cwd) = cwd.filter(|_| !moves) else {
        return false;
    };
    let mut names = Vec::new();
    segment_refs(segment, &mut names);
    names
        .iter()
        .any(|candidate| candidate.word == word && names_no_path(&candidate.name, cwd))
}

/// Whether the git argument at `index` is a ref name its verb fixes, for the
/// argument screen that sees only one step's words. The caller's `cwd` is
/// the directory the step runs in, or `None` once a hop could not be
/// followed, and nothing the command does may create an entry first.
pub(in crate::pretool) fn git_argument_ref(
    arguments: &[String],
    index: usize,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let (Some(cwd), Some(word)) = (context.cwd, arguments.get(index)) else {
        return false;
    };
    if !context.creates_nothing {
        return false;
    }
    let mut names = Vec::new();
    git_refs(arguments, &mut names);
    names
        .iter()
        .any(|candidate| &candidate.word == word && names_no_path(&candidate.name, cwd))
}

/// Whether `segment` sends no output to a file. Only the quiet spellings
/// that discard output are set aside; any other `>`, even one inside a
/// quoted word, counts as a redirect.
pub(in crate::pretool) fn writes_through_no_redirect(segment: &CommandSegmentV1) -> bool {
    let text = ["2>&1", "2>/dev/null", ">/dev/null"]
        .iter()
        .fold(segment.text.clone(), |text, quiet| text.replace(quiet, ""));
    !text.contains('>') && segment.wrapper_chain.is_empty() && !segment.path_overridden
}

/// Whether no step of `model` other than `segment` can create an entry
/// before it runs, and `segment` itself writes through no redirect. Beside
/// the read-only programs, a git revision read counts as creating nothing
/// when it starts with its verb, inherits no variable from its own prefix,
/// writes through no redirect and names none of the options that write a
/// file or run a program: `git log -1 feat/a; git show feat/b` plants no
/// name for the other step to find.
pub(in crate::pretool) fn no_other_step_creates(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
) -> bool {
    writes_through_no_redirect(segment)
        && model
            .segments
            .iter()
            .filter(|other| other.span != segment.span)
            .all(|other| {
                crate::pretool::search::grep::creates_nothing(other)
                    || git_revision_read_creates_nothing(other)
            })
}

fn git_revision_read_creates_nothing(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|executable| executable == "git")
        && segment.environment_names.is_empty()
        && writes_through_no_redirect(segment)
        && segment
            .arguments
            .first()
            .is_some_and(|verb| REVISION_VERBS.contains(&verb.as_str()))
        && !segment.arguments.iter().any(|argument| {
            ["--output", "--ext-diff", "--textconv"]
                .iter()
                .any(|option| argument == option || argument.starts_with(&format!("{option}=")))
        })
}

/// The ref names one `git` or `gh` step spells.
fn segment_refs(segment: &CommandSegmentV1, names: &mut Vec<RefWord>) {
    let Some(executable) = segment.executable.as_deref() else {
        return;
    };
    match crate::pretool::executable_basename(executable) {
        "git" => git_refs(&segment.arguments, names),
        "gh" => gh_refs(&segment.arguments, names),
        _ => {}
    }
}

/// Whether `name` can be read as a ref alone: it spells no path, holds no
/// `rev:path` separator, carries nothing a ref name may not hold, and
/// nothing of that name sits next to the session.
///
/// Git refuses whitespace and the glob characters in a ref name, so a token
/// carrying one is something else: `git log *secret*` is a pathspec the
/// shell may expand onto a file, and the value of an option the walk failed
/// to recognise can be a whole shell command. Neither is masked.
fn names_no_path(name: &str, cwd: &str) -> bool {
    !name.is_empty()
        && !name.contains(':')
        && !name.contains('\0')
        && !name.starts_with(['/', '~', '.', '-'])
        && !name
            .chars()
            .any(|character| character.is_whitespace() || GLOB_OR_CONTROL.contains(&character))
        && std::fs::symlink_metadata(Path::new(cwd).join(name)).is_err()
}

/// Characters git's own ref-name check refuses, apart from the ones read
/// above: a token holding one names something other than a ref.
const GLOB_OR_CONTROL: &[char] = &['*', '?', '[', ']', '\\'];

/// The ref names a `git` segment's arguments spell.
fn git_refs(arguments: &[String], names: &mut Vec<RefWord>) {
    let mut start = 0;
    while arguments
        .get(start)
        .is_some_and(|word| GIT_GLOBAL_FLAGS.contains(&word.as_str()))
    {
        start += 1;
    }
    let Some(verb) = arguments.get(start).filter(|word| !word.starts_with('-')) else {
        return;
    };
    let verb = verb.as_str();
    let refs: &[&str] = match verb {
        "checkout" => &["-B", "-b"],
        "clone" => &["--branch", "-b"],
        "switch" => &["--create", "--force-create", "-C", "-c"],
        _ => &[],
    };
    let revisions = REVISION_VERBS.contains(&verb);
    // `git diff --no-index` compares two files, so its operands are paths.
    if verb == "diff"
        && arguments[start + 1..]
            .iter()
            .any(|word| word == "--no-index")
    {
        return;
    }
    let values: &[&str] = match verb {
        _ if revisions => LOG_VALUE_OPTIONS,
        _ if MESSAGE_VERBS.contains(&verb) => OPERAND_VERB_VALUE_OPTIONS,
        _ => &[],
    };
    let operands = revisions || REF_POSITIONAL_VERBS.contains(&verb);
    let mut index = start + 1;
    while index < arguments.len() {
        let token = arguments[index].as_str();
        // `git log -- src` and `git checkout -- file` start the path
        // operands. The ref-operand verbs have no path to name, so there
        // `--` only ends the options and `git branch -- feat/x` still
        // creates a branch.
        if token == "--" {
            if !REF_POSITIONAL_VERBS.contains(&verb) {
                return;
            }
            for operand in &arguments[index + 1..] {
                names.push(RefWord::operand(operand));
            }
            return;
        }
        if let Some((option, value)) = token.split_once('=') {
            if refs.contains(&option) {
                names.push(RefWord::attached(value, token));
            }
            index += 1;
            continue;
        }
        if index + 1 < arguments.len() && (refs.contains(&token) || values.contains(&token)) {
            if refs.contains(&token) {
                names.push(RefWord::operand(&arguments[index + 1]));
            }
            index += 2;
            continue;
        }
        if token.starts_with('-') && token != "-" {
            index += 1;
            continue;
        }
        if operands {
            names.push(RefWord::operand(token));
        }
        index += 1;
    }
}

/// The ref names a `gh` segment's arguments spell. The verb decides which
/// options are read: `gh run list -b feat/x` lists a branch's runs, while
/// `gh pr create -b 'password=...'` posts that text as the body.
fn gh_refs(arguments: &[String], names: &mut Vec<RefWord>) {
    let posts_a_body = arguments
        .iter()
        .filter(|word| !word.starts_with('-'))
        .nth(1)
        .is_some_and(|verb| verb == "create" || verb == "edit");
    let options = if posts_a_body {
        GH_REF_OPTIONS_BODY_VERBS
    } else {
        GH_REF_OPTIONS
    };
    option_refs(arguments, options, names);
}

/// The values of `options` in `arguments`, in both the separated and the
/// `--option=value` spelling.
fn option_refs(arguments: &[String], options: &[&str], names: &mut Vec<RefWord>) {
    let mut index = 0;
    while index < arguments.len() {
        let token = arguments[index].as_str();
        if let Some((option, value)) = token.split_once('=') {
            if options.contains(&option) {
                names.push(RefWord::attached(value, token));
            }
            index += 1;
            continue;
        }
        if options.contains(&token) && index + 1 < arguments.len() {
            names.push(RefWord::operand(&arguments[index + 1]));
            index += 2;
            continue;
        }
        index += 1;
    }
}

#[cfg(test)]
#[path = "ref_name_words_tests.rs"]
mod tests;
