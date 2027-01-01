//! A Python program fed on a heredoc, alone or among the steps of a list.
//!
//! A program with a list on one side of it runs from the workspace root. One
//! after a `cd` runs from the folder that `cd` enters ([`among_steps`]), and
//! the hook judges its imports and the paths it opens from there.

use super::{
    admissible, carried_python_setting, commands, directories_follow_the_plan, inline, items, lex,
    listed, one_copy_runs, python_resolved, sandboxed_part, settings, split_in, word, Action,
    Chain, Item, Link, Program, Reading, Run, Stderr, Step, MAX_STEPS,
};
use crate::pretool::sink_peel::Token;
use std::path::{Path, PathBuf};

/// `python3 - <<'TAG' ... TAG` followed by more lines: one Python program fed
/// on a heredoc, then a command list on the lines after its end. Answers the
/// heredoc command and the list, its lines joined by `;` as the shell runs
/// them. Every line of the list must stand on its own, so no quote or
/// continuation carries one line into the next.
pub(super) fn heredoc_before_list(command: &str) -> Option<(&str, String)> {
    let first_line = command.split('\n').next()?;
    let tag = first_line[first_line.find("<<")? + 2..]
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut end = None;
    let mut offset = 0;
    for line in command.split('\n') {
        offset += line.len() + 1;
        if offset > first_line.len() + 1 && line == tag {
            end = Some(offset - 1);
            break;
        }
    }
    let end = end?;
    let heredoc = &command[..end];
    let rest = command.get(end + 1..)?;
    settings::heredoc_argv(heredoc)?;
    let lines = standing_lines(rest)?;
    if lines.is_empty() {
        return None;
    }
    Some((heredoc, lines.join(" ; ")))
}

/// Where the last `;` or `&&` of `text` stands, what it joins and its width.
fn last_joiner(text: &str) -> Option<(usize, Link, usize)> {
    match (text.rfind(';'), text.rfind("&&")) {
        (Some(semi), Some(and)) if and > semi => Some((and, Link::And, 2)),
        (Some(semi), _) => Some((semi, Link::Then, 1)),
        (None, Some(and)) => Some((and, Link::And, 2)),
        (None, None) => None,
    }
}

/// `<list> ; python3 - <<'TAG' ... TAG` (or `&&`): a command list on the
/// first line, then one Python program fed on a heredoc that ends the
/// command. Answers the list, how the program is joined to it, and the
/// heredoc command. The heredoc's own words in front of `<<` are plain, so
/// the last `;` or `&&` before them is the one that joins it to the list; a
/// separator inside a quote leaves a list the lexer refuses.
pub(super) fn heredoc_after_list(command: &str) -> Option<(&str, Link, &str)> {
    let first_line = command.split('\n').next()?;
    let before = &first_line[..first_line.find("<<")?];
    let (at, link, width) = last_joiner(before)?;
    let head = command[..at].trim_end();
    let heredoc = command[at + width..].trim_start();
    (!head.is_empty() && settings::heredoc_argv(heredoc).is_some()).then_some((head, link, heredoc))
}

/// A command list followed by a Python heredoc, as one chain. The Python step
/// runs from the workspace root, so the list before it must be read from that
/// root and must not change directory; it need not run a program itself.
pub(super) fn list_then_python(
    head: &str,
    link: Link,
    heredoc: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
) -> Option<Chain> {
    let python = python_heredoc(settings::heredoc_argv(heredoc)?, workspace, home)?;
    let listed = split_in(head, workspace, home, reading, false)?;
    if listed.root != python.root
        || inline::any(&listed)
        || listed
            .steps
            .iter()
            .any(|step| matches!(step.action, Action::Enter { .. }))
    {
        return None;
    }
    let mut steps = listed.steps;
    steps.extend(python.steps.into_iter().map(|step| Step { link, ..step }));
    (steps.len() <= MAX_STEPS).then_some(Chain {
        root: python.root,
        steps,
    })
}

/// A Python heredoc followed by a command list, as one chain: the reverse of
/// [`list_then_python`], with the same rules for the list. The shell runs the
/// first line of the list after the program whatever its status.
pub(super) fn python_then_list(
    heredoc: &str,
    tail: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
) -> Option<Chain> {
    let python = python_heredoc(settings::heredoc_argv(heredoc)?, workspace, home)?;
    // The pattern check in [`rooted`] reads the workspace as it is before the
    // Python step runs, which may create a name a pattern in the list would
    // match, so a list after the program is read only when every word is exact.
    let (tokens, exact) = lex(tail).ok()?;
    if !exact {
        return None;
    }
    // A `find` removal is the files its walk reaches now, before the Python
    // step runs and perhaps writes a file the walk would have reached, so it
    // is not read after the program.
    if items(&tokens)?
        .iter()
        .any(|item| matches!(item, Item::Command(_, words) if starts_with_find(words)))
    {
        return None;
    }
    let listed = split_in(tail, workspace, home, reading, false)?;
    if listed.root != python.root
        || inline::any(&listed)
        || listed
            .steps
            .iter()
            .any(|step| inline::planned_from_files(&step.action))
    {
        return None;
    }
    let mut steps = python.steps;
    let mut listed = listed.steps.into_iter();
    let first = listed.next()?;
    steps.push(Step {
        link: Link::Then,
        ..first
    });
    steps.extend(listed);
    (steps.len() <= MAX_STEPS).then_some(Chain {
        root: python.root,
        steps,
    })
}

/// A single Python program fed on a heredoc, as a one-step chain run from the
/// workspace. `argv` is `[settings..., interpreter, flags..., "-c", source]`.
pub(super) fn python_heredoc(
    argv: Vec<String>,
    workspace: &Path,
    home: Option<&str>,
) -> Option<Chain> {
    let root = std::fs::canonicalize(workspace).ok()?;
    if !admissible(&root, home) {
        return None;
    }
    let root = python_resolved(&root, root.clone());
    Some(Chain {
        steps: vec![Step {
            link: Link::First,
            action: Action::Run(python_run(argv, root.clone())?),
        }],
        root,
    })
}

/// Whether a fed Python program may ask what it is called. Python names one
/// read from its input `-`, in a file called `<stdin>`, and one given as a word
/// `-c`, in no file. `module.__file__` asks about another file,
/// unless the program can name its own module.
pub(super) fn names_itself(program: &Program) -> bool {
    let Program::Python { source, .. } = program else {
        return false;
    };
    let own_module = source.contains("__main__") || source.contains("__name__");
    source.contains("argv")
        || source
            .match_indices("__file__")
            .any(|(at, _)| own_module || !source[..at].ends_with('.'))
}

/// The Python program of a heredoc, started in `cwd`.
fn python_run(argv: Vec<String>, cwd: PathBuf) -> Option<Run> {
    let at = argv.iter().position(|word| !word.contains('='))?;
    let environment = argv[..at]
        .iter()
        .map(|word| {
            let (name, value) = word.split_once('=')?;
            (carried_python_setting(name, value)
                || (name == "PYTHONPATH" && workspace_relative(value)))
            .then(|| (name.to_owned(), value.to_owned()))
        })
        .collect::<Option<Vec<_>>>()
        .and_then(settings::last_of_each)?;
    let mut command = &argv[at..];
    // `timeout N` with a plain number of seconds, after the settings.
    let mut timeout_seconds = None;
    if command.first().map(String::as_str) == Some("timeout") {
        let seconds = command.get(1)?;
        if !seconds.bytes().all(|byte| byte.is_ascii_digit()) || seconds.starts_with('0') {
            return None;
        }
        timeout_seconds = Some(seconds.parse::<u64>().ok().filter(|n| *n <= 86_400)?);
        command = &command[2..];
    }
    let command = command.to_vec();
    // `python_runtime_args` takes only `-I`, `-S` and `-u` ahead of
    // `-c <source>`. `-u` stays a flag: `-I` makes Python ignore
    // `PYTHONUNBUFFERED`, so the setting would not carry it.
    let runtime_arguments = crate::contained_argv::python_runtime_args(&command)?;
    let [.., flag, source] = command.as_slice() else {
        return None;
    };
    if flag != "-c" || command.len() != runtime_arguments.len() + 3 {
        return None;
    }
    Some(Run {
        cwd,
        program: Program::Python {
            interpreter: command[0].clone(),
            runtime_arguments,
            source: source.clone(),
            environment,
            timeout_seconds,
        },
        arguments: Vec::new(),
        stderr: Stderr::Keep,
        output: None,
        redirect: None,
        scratch_log: false,
    })
}

/// Whether a `PYTHONPATH` value is one directory inside the workspace, named
/// relative to it: the runner resolves it against the run's directory in the
/// private copy, so it can only ever name a folder of that copy.
pub(super) fn workspace_relative(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && value.split('/').all(|part| part != "..")
}

/// The lines of a list that stand on their own, so no quote or continuation
/// carries one into the next. `None` when one does not.
fn standing_lines(text: &str) -> Option<Vec<&str>> {
    // A line may already end in `;`; it is the separator then, not a second
    // one. An escaped `\;` is a word, so such a line keeps its review.
    let lines: Vec<&str> = text
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.strip_suffix(';').map_or(line, str::trim_end))
        .collect();
    lines
        .iter()
        .all(|line| {
            !line.ends_with(['\\', ';', '&', '|'])
                && !line.contains("<<")
                && lex(line).is_ok_and(|(tokens, exact)| exact && !tokens.is_empty())
        })
        .then_some(lines)
}

/// A command whose heredoc program stands after a list, and perhaps before
/// another one.
struct Parts<'a> {
    before: String,
    link: Link,
    heredoc: &'a str,
    after: Option<String>,
}

/// `<lines>` / `<list> && python3 - <<'TAG' ... TAG` / `<lines>`, where the
/// program may also start its own line.
fn parts(command: &str) -> Option<Parts<'_>> {
    let mut start = 0;
    let opening = command.split('\n').find(|line| {
        let found = line.contains("<<");
        if !found {
            start += line.len() + 1;
        }
        found
    })?;
    let mut before = standing_lines(&command[..start])?;
    let rest = &command[start..];
    let (heredoc, link) = match last_joiner(&opening[..opening.find("<<")?]) {
        Some((at, link, width)) => {
            // The joiner is taken off already; a `;` in front of it is a
            // second one, which the shell refuses.
            if opening[..at].trim_end().ends_with(';') {
                return None;
            }
            let [head] = standing_lines(&opening[..at])?[..] else {
                return None;
            };
            before.push(head);
            (rest[at + width..].trim_start(), link)
        }
        None => (rest, Link::Then),
    };
    if before.is_empty() {
        return None;
    }
    // The program ends at its tag; what follows is a list of its own.
    let (heredoc, after) = match heredoc_before_list(heredoc) {
        Some((heredoc, after)) => (heredoc, Some(after)),
        None => (heredoc, None),
    };
    settings::heredoc_argv(heredoc)?;
    Some(Parts {
        before: before.join(" ; "),
        link,
        heredoc,
        after,
    })
}

/// The number of commands in a list without groups.
fn plain_steps(list: &str) -> Option<usize> {
    let (tokens, exact) = lex(list).ok()?;
    if !exact {
        return None;
    }
    commands(&tokens).map(|commands| commands.len())
}

/// A heredoc program after a `cd`, with the steps around it, as one chain.
///
/// The steps are planned without the program, which is then put back where it
/// stood and started in the folder the last `cd` before it entered.
pub(super) fn among_steps(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
) -> Option<Chain> {
    let parts = parts(command)?;
    let before = plain_steps(&parts.before)?;
    let after = match &parts.after {
        Some(list) => plain_steps(list)?,
        None => 0,
    };
    let list = match &parts.after {
        Some(after) => format!("{} ; {after}", parts.before),
        None => parts.before.clone(),
    };
    let Chain { root, mut steps } = listed(&list, workspace, home, reading, false)?;
    if steps.len() != before + after || steps.len() >= MAX_STEPS {
        return None;
    }
    // A chain rooted outside the session's folder starts at its own root, but
    // the shell in the session's folder. A `cd` has to come first there.
    let session = std::fs::canonicalize(workspace).ok()?;
    if root != python_resolved(&session, session.clone())
        && !matches!(steps.first()?.action, Action::Enter { .. })
    {
        return None;
    }
    // The hook has read the code every program loads from the files as they
    // are now. The first of two programs could write what the second loads.
    if steps.iter().any(|step| match &step.action {
        Action::Run(run) => !matches!(run.program, Program::Reader { .. }),
        _ => false,
    }) {
        return None;
    }
    let cwd = steps[..before]
        .iter()
        .rev()
        .find_map(|step| match &step.action {
            Action::Enter { directory, .. } => Some(directory.clone()),
            _ => None,
        })
        // Without a `cd` this is the session's folder, as checked above.
        .or_else(|| (reading == Reading::Boxed).then(|| root.clone()))?;
    // The steps after the program were planned from the files as they are
    // now. A `cd`, a walk or a failure read from a missing file could be
    // another one once the program has run.
    if steps[before..]
        .iter()
        .any(|step| inline::planned_from_files(&step.action))
        || parts.after.as_deref().is_some_and(names_a_find)
    {
        return None;
    }
    let run = python_run(settings::heredoc_argv(parts.heredoc)?, cwd)?;
    // Python calls a program fed to it `-`, and one it is given as a word
    // `-c`. A program that looks at its own name could tell the two apart.
    if names_itself(&run.program) {
        return None;
    }
    steps.insert(
        before,
        Step {
            link: parts.link,
            action: Action::Run(run),
        },
    );
    let ends = vec![steps.len(); steps.len()];
    let chain = Chain { root, steps };
    (directories_follow_the_plan(&chain.steps, &ends) && one_copy_runs(&chain)).then_some(chain)
}

/// Whether the words of one command start with `find`.
pub(super) fn starts_with_find(words: &[Token]) -> bool {
    words.first().is_some_and(|first| word(first) == "find")
}

/// Whether a command of `list` starts with `find`, or `list` is not read.
fn names_a_find(list: &str) -> bool {
    lex(list)
        .ok()
        .and_then(|(tokens, _)| {
            commands(&tokens)
                .map(|commands| commands.iter().any(|(_, tokens)| starts_with_find(tokens)))
        })
        .unwrap_or(true)
}

/// [`super::without_hosts`] for the command [`among_steps`] reads.
pub(super) fn without_hosts(command: &str) -> Option<String> {
    let parts = parts(command)?;
    let before = sandboxed_part(&parts.before)?;
    let mut kept = if before.is_empty() {
        parts.heredoc.to_owned()
    } else {
        let joiner = if parts.link == Link::Then {
            " ; "
        } else {
            " && "
        };
        format!("{before}{joiner}{}", parts.heredoc)
    };
    if let Some(after) = &parts.after {
        let after = sandboxed_part(after)?;
        if !after.is_empty() {
            kept.push('\n');
            kept.push_str(&after);
        }
    }
    Some(kept)
}
