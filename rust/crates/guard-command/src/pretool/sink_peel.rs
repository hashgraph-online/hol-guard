//! The execution sink's peel, read from the command text.
//!
//! The sink used to lex this text a second time in Python, with its own
//! sibling-repository rule. That copy could not read a Windows owner SID, so
//! it peeled checkouts the classifier had refused and handed the sandbox a
//! core no receipt covered. The grammar lives here now, beside the
//! classifier's, and both read the same sibling-repository rule.
//!
//! It reads the raw text rather than the canonical parse because the sink
//! must answer for text the parse cannot model. `pytest -q | xargs rm` carries
//! no segments at all, and the sink's answer there is a refusal - run the
//! whole text in the sandbox - not silence. A grammar over the text gives that
//! answer for every shape, modelled or not.
use super::contained_wrapper;
use super::contained_wrapper::output_filters;
use super::contained_wrapper_plan::{ContainedOutput, ContainedWrapperCore};
use std::path::{Component, Path, PathBuf};

/// A lexed word (`false`) or operator (`true`).
pub(in crate::pretool) type Token = (String, bool);

/// Characters that end a word and lex as an operator run.
const OPERATOR: &str = "();<>|&\n";
/// Characters the shell would expand outside quotes. The peel accepts only an
/// exact reading of the text, so any of them makes the lex inexact.
const UNQUOTED_EXPANSION: &str = "$`*?[{";
const DOUBLE_QUOTED_ESCAPES: &str = "$`\"\\";

/// Whether an unquoted `\` is a path separator rather than an escape, as the
/// classifier reads it (`preserve_unquoted_backslash`). The sink peels only
/// posix-dialect shell strings, so the host decides this alone. Reading it the
/// other way on Windows would peel a different command from the one the
/// classifier admitted: `cd C:\\repo && cargo test` would name `C:repo`.
const PRESERVE_UNQUOTED_BACKSLASH: bool = cfg!(windows);
/// Characters a surviving word may not contain: the core is handed to a
/// sandbox, not to a shell, so a redirection or list operator inside a word
/// would be passed through as text rather than obeyed.
pub(in crate::pretool) const ARGUMENT_REJECT: &str = "<>|&;";
/// [`ARGUMENT_REJECT`] for the words of a peeled core. The lexer ends a word
/// at every `|` the shell would act on, so a `|` still inside one was quoted
/// or escaped and reaches the program as text, as in the title alternation of
/// `vitest run -t "loads|saves"`. The core keeps that text: `shell_quote`
/// quotes such a word back whole. Windows keeps the whole screen: its quoting
/// is not POSIX single quotes, so a rejoined `|` is not shown to survive there.
pub(in crate::pretool) const CORE_ARGUMENT_REJECT: &str = if cfg!(windows) {
    ARGUMENT_REJECT
} else {
    "<>&;"
};
/// The quiet `cd` suffix the peel resolves itself instead of the shell.
const QUIET_SUFFIX: &str = "2>/dev/null";
/// The longest label a final `; echo "<label>$?"` may carry.
const STATUS_LABEL_LIMIT: usize = 32;

/// Package managers that run the rest in a directory named by a flag.
fn directory_flags(manager: &str) -> &'static [&'static str] {
    match manager {
        "bun" | "yarn" => &["--cwd"],
        "npm" => &["--prefix", "-C"],
        "pnpm" => &["--dir", "-C"],
        _ => &[],
    }
}

/// Flags that name the workspace root without spelling a directory, read the
/// way native authority reads them (`package_directory_flags.rs`). Only the
/// two exact spellings, because a boolean flag carries no attached value.
fn workspace_root_flags(manager: &str) -> &'static [&'static str] {
    match manager {
        "pnpm" => &["-w", "--workspace-root"],
        _ => &[],
    }
}

/// The directory `pnpm -w` runs in: the nearest directory at or above `base`
/// holding `pnpm-workspace.yaml`, as pnpm finds its own root. The caller
/// holds the result to the workspace, as it holds a spelled directory.
fn workspace_root(base: &Path) -> Option<PathBuf> {
    let mut directory = std::fs::canonicalize(base).ok()?;
    loop {
        if directory.join("pnpm-workspace.yaml").is_file() {
            return Some(directory);
        }
        if !directory.pop() {
            return None;
        }
    }
}

/// Flags whose value is a program, not a file: the interpreter reads that
/// text, so `;` or `|` inside its quotes is code, not an operator.
fn inline_program_flags(name: &str) -> &'static [&'static str] {
    match name {
        "node" | "nodejs" | "bun" => &["-e", "--eval"],
        "python" | "python3" => &["-c"],
        _ => &[],
    }
}

/// Peel `command` the way the sink runs it.
///
/// `Ok(None)` means nothing is wrapped and the sink runs the command as it
/// stands. `Err` means the shape is wrapped but unsupported, which the sink
/// answers by running the whole text in its sandbox.
pub(super) fn peel(
    command: &str,
    workspace: &str,
    cwd: Option<&str>,
    home_dir: Option<&str>,
    peels_relative_inside: bool,
) -> Result<Option<ContainedWrapperCore>, &'static str> {
    let mut characters: Vec<char> = command.chars().collect();
    let report = trailing_report(&characters);
    if let Some((start, _)) = &report {
        characters.truncate(*start);
        while matches!(characters.last().copied(), Some(' ' | '\t')) {
            characters.pop();
        }
    }
    // A trailing `> <scratch log> 2>&1` is written by the sink itself.
    let log = scratch_log::log_redirect(&characters);
    if let Some((start, _, _)) = &log {
        characters.truncate(*start);
    }
    let quiet = quiet_cd(&characters);
    if let Some((kept, end)) = quiet {
        characters.drain(kept..end);
    }
    let rewritten_home = home_dir.is_some() && home_cd(&characters);
    if rewritten_home {
        // The cd target's leading `~` is the one expansion proved; lex it as `.`.
        let tilde = characters
            .iter()
            .position(|character| *character == '~')
            .ok_or("unsupported wrapper shape")?;
        characters[tilde] = '.';
    }
    let text: String = characters.iter().collect();
    let base = Path::new(cwd.unwrap_or(workspace));
    let globbed = expanded_globs(&text, base, quiet.is_some() || rewritten_home);
    let text = globbed.clone().unwrap_or(text);
    let (mut tokens, exact) = lex(&text)?;
    let mut directory = PathBuf::from(workspace);
    // The text `directory` was resolved from, which decides whether a `\\?\`
    // prefix on it is the caller's or one Windows generated.
    let mut spelled = PathBuf::from(workspace);
    // An expanded glob leaves a core that differs from the text as issued, so
    // it is asked about again as any peeled core is.
    let mut wrapped = report.is_some() || log.is_some() || globbed.is_some();
    let mut output: Option<ContainedOutput> = None;

    if tokens.first().map(word) == Some("cd") {
        if tokens.len() < 4 || tokens[1].1 || !matches!(operator(&tokens[2]), Some("&&" | ";")) {
            return Err("unsupported cd prefix");
        }
        let sequenced = operator(&tokens[2]) == Some(";");
        let target_text = tokens[1].0.clone();
        let target = match home_dir.filter(|_| rewritten_home) {
            // Only an unquoted leading `~` expands, so the rest of the word
            // spells the path from home. `~//x` is home/x: joining a path that
            // starts with a slash would drop home.
            Some(home) => Path::new(home).join(
                target_text
                    .chars()
                    .skip(2)
                    .collect::<String>()
                    .trim_start_matches('/'),
            ),
            None => PathBuf::from(&target_text),
        };
        if !exact {
            return Err("relative cd target");
        }
        let inside =
            std::fs::canonicalize(workspace).map_err(|_| "cd target outside the workspace")?;
        spelled = base.join(&target);
        directory =
            std::fs::canonicalize(&spelled).map_err(|_| "cd target outside the workspace")?;
        let within = directory.starts_with(&inside);
        let root = sibling_root(&directory, home_dir);
        // Only a host with no workspace sandbox peels an `&&`-joined relative
        // `cd` that stays inside the workspace; elsewhere that text stays
        // whole and the sandbox runs it, which is the stronger route.
        let peeled_inside = peels_relative_inside && !sequenced && quiet.is_none() && within;
        // A `cd ../<dir>` climb from a session directory spelled as it
        // resolves, into a repository outside the workspace, reaches the
        // directory it spells: the classifier checks its absolute spelling
        // (`workspace_contained::climb_cd`). The native sink passes no `cwd`:
        // the request it runs is bound to a hook `cwd` equal to its
        // workspace, so the climb is read from the directory `base` names.
        let climb = !within
            && root.is_some()
            && super::directory_targets::sibling::climbed(&target_text, base)
                .is_some_and(|climbed| climbed == directory);
        if !target.is_absolute()
            && !peeled_inside
            && !climb
            && (within || root.as_deref() != Some(directory.as_path()))
        {
            return Err("relative cd target");
        }
        if !directory.is_dir() || !(within || root.is_some()) {
            return Err("cd target outside the workspace");
        }
        // Only a cd into a sibling repository may end in `;` or carry
        // `2>/dev/null`: the directory is resolved here and nothing is peeled
        // when it is gone, so the core never falls back to the session
        // directory the way the shell would after a failed cd.
        if (sequenced || quiet.is_some()) && within {
            return Err("unsupported cd prefix");
        }
        let into_sibling_root = root.as_deref() == Some(directory.as_path()) && !within;
        tokens.drain(..3);
        wrapped = true;
        // A `cd` below a sibling root leaves no single core to peel once a
        // second command follows, and the edge roots that call's sandbox at
        // the repository anyway, so the list is rejoined there as it is after
        // a `cd` to the root itself. A lone command keeps the peel it has.
        // The classifier contains a list joined by `;` as it does one joined
        // by `&&`, so the sink reads both: refusing the `;` here sent the run
        // to the session's sandbox, which cannot follow the `cd`.
        let listed = tokens.iter().any(list_separator);
        if log.is_some() && (listed || into_sibling_root || (root.is_some() && !within)) {
            // The shell writes only the last command's output to the file,
            // and the sibling-root rejoin below runs the list without the
            // peeled redirect, so the file would never be written.
            return Err("unsupported wrapper shape");
        }
        if into_sibling_root || (root.is_some() && !within && listed) {
            // `cd <sibling root> && a && b` is re-authorized whole in that
            // root. A filter after `a && b` would apply to `b` alone, so none
            // is peeled there; it stays in the text the root runs.
            if let Some(joined) = joined_list(&tokens) {
                return Ok(Some(ContainedWrapperCore {
                    core: joined,
                    directory: python_resolved(&spelled, directory),
                    output: report.map(|(_, report)| ContainedOutput {
                        status_label: report.status,
                        status_from_core: report.status_from_core,
                        success_label: report.success,
                        failure_label: report.failure,
                        ..passthrough()
                    }),
                }));
            }
        }
    } else if exact {
        if let Some((rewritten, resolved, joined)) = package_directory(&tokens, base) {
            let inside = std::fs::canonicalize(workspace)
                .map_err(|_| "package directory outside the workspace")?;
            if !(resolved.starts_with(&inside) || sibling_root(&resolved, home_dir).is_some()) {
                return Err("package directory outside the workspace");
            }
            tokens = rewritten;
            spelled = joined;
            directory = resolved;
            wrapped = true;
        }
    }

    if let Some((_, file, merge_stderr)) = log {
        // Any pipe or redirect left in the text is refused below: the file
        // takes the core's output whole.
        output = Some(ContainedOutput {
            merge_stderr,
            file: Some(file),
            ..passthrough()
        });
    } else if let Some(index) = tokens.iter().position(|token| operator(token) == Some("|")) {
        let stages = filter_chain(&tokens[index + 1..])?;
        tokens.truncate(index);
        let merge_stderr = tokens.last().map(operator) == Some(Some("2>&1"));
        if merge_stderr {
            tokens.pop();
        }
        let bounded = match stages.as_slice() {
            [stage] if stage.len() == 2 && matches!(stage[0].as_str(), "head" | "tail") => Some((
                if stage[0] == "head" { "head" } else { "tail" },
                stage[1].parse().unwrap_or(0),
            )),
            _ => None,
        };
        output = Some(match bounded {
            Some((kind, count)) => ContainedOutput {
                kind,
                count,
                merge_stderr,
                ..passthrough()
            },
            None => ContainedOutput {
                kind: "pipe",
                merge_stderr,
                stages,
                ..passthrough()
            },
        });
        wrapped = true;
    } else if tokens.last().map(operator) == Some(Some("2>&1")) {
        tokens.pop();
        output = Some(ContainedOutput {
            merge_stderr: true,
            ..passthrough()
        });
        wrapped = true;
    }
    if let Some((_, report)) = report {
        output = Some(ContainedOutput {
            status_label: report.status,
            status_from_core: report.status_from_core,
            success_label: report.success,
            failure_label: report.failure,
            ..output.unwrap_or_else(passthrough)
        });
    }
    if !wrapped {
        return Ok(None);
    }
    let program = inline_program_index(&tokens);
    let rejected = tokens.iter().enumerate().any(|(index, (value, operator))| {
        *operator
            || (Some(index) != program
                && value
                    .chars()
                    .any(|character| CORE_ARGUMENT_REJECT.contains(character)))
    });
    if !exact || tokens.is_empty() || rejected {
        return Err("unsupported wrapper shape");
    }
    Ok(Some(ContainedWrapperCore {
        core: shlex_join(tokens.iter().map(|(value, _)| value.as_str())),
        directory: python_resolved(&spelled, directory),
        output,
    }))
}

/// The text with each glob word written out as the words the shell hands
/// the program, read from `base`, the directory the shell expands them in. A
/// pattern that matches nothing stays one word, quoted, as the shell passes
/// it. `None` when there is nothing to expand or the expansion is not fully
/// known: any other expansion, a glob word with a quoted part, a pattern in
/// command or redirect position, or a directory change, after which the shell
/// expands the words somewhere else.
fn expanded_globs(text: &str, base: &Path, entered: bool) -> Option<String> {
    let lexed = lex_marked(text).ok()?;
    if entered
        || lexed.exact
        || lexed.inexact_beyond_globs
        || lexed
            .tokens
            .iter()
            .any(|(value, operator)| !operator && matches!(value.as_str(), "cd" | "pushd" | "popd"))
    {
        return None;
    }
    let characters: Vec<char> = text.chars().collect();
    let mut expanded = String::new();
    let mut at = 0;
    for (index, span) in lexed.globs.iter().enumerate() {
        let Some((from, to)) = *span else {
            continue;
        };
        if index == 0 || lexed.tokens[index - 1].1 {
            return None;
        }
        let words =
            super::workspace_contained::links::glob::shell_words(&lexed.tokens[index].0, base)?;
        expanded.extend(&characters[at..from]);
        expanded.push_str(&shlex_join(words.iter().map(String::as_str)));
        at = to;
    }
    expanded.extend(&characters[at..]);
    Some(expanded)
}

/// The directory as Python's `Path.resolve` would spell it.
///
/// The sink compares this directory against its own `workspace.resolve()` and
/// runs the core in it, so the two must be spelled alike. On Windows
/// `canonicalize` keeps the `\\?\` prefix `GetFinalPathNameByHandle` adds and
/// `resolve` strips it, which would leave every peeled directory reading as
/// outside the workspace it is in. A prefix the caller spelled is left alone,
/// as `resolve` leaves it.
pub(in crate::pretool) fn python_resolved(spelled: &Path, resolved: PathBuf) -> PathBuf {
    let _ = spelled;
    #[cfg(windows)]
    let resolved = PathBuf::from(
        crate::launch_identity_common::strip_generated_extended_prefix(
            &spelled.to_string_lossy(),
            resolved
                .into_os_string()
                .into_string()
                .unwrap_or_else(|path| path.to_string_lossy().into_owned()),
        ),
    );
    resolved
}

/// Output passed through untouched, which a merge, a chain or a status label
/// then describes.
pub(in crate::pretool) fn passthrough() -> ContainedOutput {
    ContainedOutput {
        kind: "all",
        count: 0,
        merge_stderr: false,
        status_label: None,
        status_from_core: false,
        success_label: None,
        failure_label: None,
        stages: Vec::new(),
        file: None,
    }
}

pub(in crate::pretool) fn word(token: &Token) -> &str {
    if token.1 {
        ""
    } else {
        token.0.as_str()
    }
}

pub(in crate::pretool) fn operator(token: &Token) -> Option<&str> {
    token.1.then_some(token.0.as_str())
}

/// The project holding `directory`, as native authority finds it. An absent
/// home proves no root, as the Python peel's `home is None` did.
///
/// A project with a manifest and no repository roots a run here, as it does
/// for the package-test route, because the sink peels only a command the
/// classifier already admitted: reading fewer roots than the route that wrote
/// the receipt would leave that receipt unredeemable and send the run to the
/// sandbox whole. Admission stays with the classifier, which still needs a
/// repository for every other route.
pub(in crate::pretool) fn sibling_root(
    directory: &Path,
    home_dir: Option<&str>,
) -> Option<PathBuf> {
    contained_wrapper::project_root(
        directory,
        home_dir?,
        contained_wrapper::ProjectRoots::RepositoryOrPackage,
    )
}

/// Split like a POSIX shell into `(value, is_operator)` pairs, and report
/// whether the text read exactly: no expansion, glob, tilde or comment that
/// the shell would have rewritten before the words reached the program.
///
/// Quoted text is never an operator, so `'|'` or `'print(1)'` stay plain
/// words.
pub(in crate::pretool) fn lex(command: &str) -> Result<(Vec<Token>, bool), &'static str> {
    lex_marked(command).map(|lexed| (lexed.tokens, lexed.exact))
}

/// `lex`, with what a glob expansion needs besides: for each token, the span
/// of the text it came from when it is a word written wholly unquoted whose
/// only expansion is a glob, and whether anything other than such words made
/// the reading inexact.
struct Lexed {
    tokens: Vec<Token>,
    exact: bool,
    globs: Vec<Option<(usize, usize)>>,
    inexact_beyond_globs: bool,
}

fn lex_marked(command: &str) -> Result<Lexed, &'static str> {
    let characters: Vec<char> = command.chars().collect();
    let mut tokens: Vec<Token> = Vec::new();
    let mut word: Option<String> = None;
    let mut exact = true;
    let mut globs: Vec<Option<(usize, usize)>> = Vec::new();
    let mut beyond = false;
    // Where the current word starts, whether any of it was quoted or escaped,
    // and whether an unquoted glob character appeared in it.
    let (mut start, mut quoted_word, mut glob_word) = (0, false, false);
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if word.is_none() {
            (start, quoted_word, glob_word) = (index, false, false);
        }
        if character == ' ' || character == '\t' {
            if let Some(value) = word.take() {
                tokens.push((value, false));
                globs.push((glob_word && !quoted_word).then_some((start, index)));
                beyond |= glob_word && quoted_word;
            }
            index += 1;
        } else if word.is_none() && merge_at(&characters, index) {
            tokens.push(("2>&1".to_owned(), true));
            globs.push(None);
            index += 4;
        } else if word.is_none() && stderr_at(&characters, index) {
            tokens.push(("2>".to_owned(), true));
            globs.push(None);
            index += 2;
        } else if OPERATOR.contains(character) {
            if let Some(value) = word.take() {
                tokens.push((value, false));
                globs.push((glob_word && !quoted_word).then_some((start, index)));
                beyond |= glob_word && quoted_word;
            }
            let mut end = index;
            while end < characters.len() && OPERATOR.contains(characters[end]) {
                end += 1;
            }
            tokens.push((characters[index..end].iter().collect(), true));
            globs.push(None);
            index = end;
        } else if character == '\'' {
            quoted_word = true;
            let end = characters[index + 1..]
                .iter()
                .position(|character| *character == '\'')
                .map(|offset| index + 1 + offset)
                .ok_or("unterminated quote")?;
            word.get_or_insert_with(String::new)
                .extend(characters[index + 1..end].iter());
            index = end + 1;
        } else if character == '"' {
            quoted_word = true;
            let buffer = word.get_or_insert_with(String::new);
            index += 1;
            loop {
                let Some(mut quoted) = characters.get(index).copied() else {
                    return Err("unterminated quote");
                };
                if quoted == '"' {
                    index += 1;
                    break;
                }
                if quoted == '\\'
                    && characters
                        .get(index + 1)
                        .is_some_and(|next| DOUBLE_QUOTED_ESCAPES.contains(*next))
                {
                    index += 1;
                    quoted = characters[index];
                } else if quoted == '\\' && characters.get(index + 1) == Some(&'\n') {
                    return Err("line continuation");
                } else if quoted == '$' || quoted == '`' {
                    exact = false;
                    beyond = true;
                }
                buffer.push(quoted);
                index += 1;
            }
        } else if character == '\\' {
            quoted_word = true;
            if matches!(characters.get(index + 1), None | Some(&'\n')) {
                return Err("unsupported escape");
            }
            if PRESERVE_UNQUOTED_BACKSLASH
                && !crate::command_tokens::windows_backslash_escapes(&characters, index)
            {
                word.get_or_insert_with(String::new).push(character);
                index += 1;
            } else {
                word.get_or_insert_with(String::new)
                    .push(characters[index + 1]);
                index += 2;
            }
        } else if character == '{'
            && word.is_none()
            && characters
                .get(index + 1)
                .is_none_or(|next| *next == ' ' || *next == '\t' || OPERATOR.contains(*next))
        {
            // A lone `{` is the group keyword, not a brace expansion.
            tokens.push(("{".to_owned(), false));
            globs.push(None);
            index += 1;
        } else {
            if matches!(character, '*' | '?' | '[') {
                glob_word = true;
                exact = false;
            } else if (character as u32) < 32
                || UNQUOTED_EXPANSION.contains(character)
                || (word.is_none() && (character == '~' || character == '#'))
            {
                exact = false;
                beyond = true;
            }
            word.get_or_insert_with(String::new).push(character);
            index += 1;
        }
    }
    if let Some(value) = word.take() {
        tokens.push((value, false));
        globs.push((glob_word && !quoted_word).then_some((start, characters.len())));
        beyond |= glob_word && quoted_word;
    }
    Ok(Lexed {
        tokens,
        exact,
        globs,
        inexact_beyond_globs: beyond,
    })
}

/// `2>` as its own operator: a stderr redirect spelled the way the shell
/// reads one, with the digit touching the `>` and no quote between them.
///
/// `cmd 2 >/dev/null` and `cmd '2'>/dev/null` pass `2` to the program and
/// redirect standard output instead. Both leave the digit in the word stream,
/// where the rejoin refuses it rather than writing back a command the shell
/// would read as this redirect. `2>>log` and `2>&2` are not this operator
/// either, so the `>` that follows keeps them out of every rejoin.
fn stderr_at(characters: &[char], index: usize) -> bool {
    characters.get(index..index + 2) == Some(&['2', '>'][..])
        && !matches!(characters.get(index + 2).copied(), Some('&' | '>'))
}

/// `2>&1` as its own operator: the one redirection the sink applies itself.
fn merge_at(characters: &[char], index: usize) -> bool {
    characters.get(index..index + 4) == Some(&['2', '>', '&', '1'][..])
        && matches!(
            characters.get(index + 4).copied(),
            None | Some(' ' | '\t' | '|')
        )
}

/// A word as the shell would have to be given it back.
fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_owned();
    }
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "_@%+=:,./-".contains(character))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn shlex_join<'a>(values: impl Iterator<Item = &'a str>) -> String {
    values.map(shell_quote).collect::<Vec<_>>().join(" ")
}

/// The stages after a core's first `|`, or a refusal for any other shape.
pub(in crate::pretool) fn filter_chain(tokens: &[Token]) -> Result<Vec<Vec<String>>, &'static str> {
    let mut stages: Vec<Vec<String>> = vec![Vec::new()];
    for token in tokens {
        match operator(token) {
            Some("|") => stages.push(Vec::new()),
            Some(_) => return Err("unsupported output filter"),
            None => stages.last_mut().expect("one stage").push(token.0.clone()),
        }
    }
    if stages.len() > output_filters::MAX_FILTERS {
        return Err("unsupported output filter");
    }
    let mut chain = Vec::with_capacity(stages.len());
    for stage in &stages {
        let (program, arguments) = match stage.split_first() {
            Some((program, arguments)) => (program.as_str(), arguments),
            None => ("", &[] as &[String]),
        };
        if matches!(program, "head" | "tail") {
            if let Some((count, bytes)) = output_filters::head_tail_bound(arguments) {
                // A byte bound carries its flag, so the sink that applies the
                // stage reads which unit the count is in. A line bound keeps
                // the two-word spelling the sink has always read.
                chain.push(if bytes {
                    vec![program.to_owned(), "-c".to_owned(), count.to_string()]
                } else {
                    vec![program.to_owned(), count.to_string()]
                });
                continue;
            }
        }
        if output_filters::matcher_stage(program, arguments) {
            let mut argv = Vec::with_capacity(arguments.len() + 1);
            argv.push(program.to_owned());
            argv.extend(arguments.iter().cloned());
            chain.push(argv);
            continue;
        }
        return Err("unsupported output filter");
    }
    Ok(chain)
}

/// `bun --cwd <dir> build` as `bun build` in `<dir>`, as native authority
/// reads it.
///
/// One directory flag, before the verb or right after `run`. Whatever follows
/// the flag is carried over whole, so an implicit script run such as
/// `pnpm build` is read in `<dir>` the way `pnpm run build` already was. The
/// directory is joined to the physical working directory and normalized
/// lexically, as the package manager's `path.resolve` does, then resolved on
/// disk. Other spellings return `None` and keep the unwrapped path.
fn package_directory(tokens: &[Token], base: &Path) -> Option<(Vec<Token>, PathBuf, PathBuf)> {
    // Leading `NAME=value` assignments belong to the manager call, not to the
    // directory flag. Native authority carries them across the same rewrite
    // (`package_directory_flags.rs`), so the sink peels past them here and
    // keeps them ahead of the manager in the rewritten core. Peeling them off
    // instead would hand the sandbox a different command from the one the
    // classifier admitted.
    let assignments = tokens
        .iter()
        .take_while(|token| !token.1 && environment_assignment(word(token)))
        .count();
    let (prefix, tokens) = tokens.split_at(assignments);
    let manager = tokens.first().map(word)?;
    let flags = directory_flags(manager);
    let root_flags = workspace_root_flags(manager);
    if flags.is_empty() && root_flags.is_empty() {
        return None;
    }
    let end = tokens
        .iter()
        .position(|token| token.1)
        .unwrap_or(tokens.len());
    let words: Vec<&str> = tokens[1..end]
        .iter()
        .map(|(value, _)| value.as_str())
        .collect();
    let options = match words.iter().position(|value| *value == "--") {
        Some(index) => &words[..index],
        None => &words[..],
    };
    if options
        .iter()
        .filter(|value| names_directory_flag(value, flags) || root_flags.contains(*value))
        .count()
        != 1
    {
        return None;
    }
    let index = usize::from(
        words
            .first()
            .is_some_and(|word| crate::contained_argv::names_script_run_verb(manager, word)),
    );
    let flag = words.get(index).copied().unwrap_or_default();
    let root = root_flags.contains(&flag);
    let (value, consumed) = if root {
        ("", 1)
    } else if flags.contains(&flag) && index + 1 < words.len() {
        (words[index + 1], 2)
    } else {
        match flag.split_once('=') {
            Some((name, value)) if flags.contains(&name) && name.starts_with("--") => (value, 1),
            _ => return None,
        }
    };
    let mut rest: Vec<&str> = words[..index].to_vec();
    rest.extend_from_slice(&words[index + consumed..]);
    if rest.is_empty()
        || (!root && (value.starts_with(['-', '~']) || value.contains("//") || !plain_word(value)))
    {
        return None;
    }
    // A flag naming a directory that is not there keeps the unwrapped path:
    // native authority reads that text unprojected too, and the package
    // manager is the one that reports the missing directory. The workspace
    // root is already a real directory or there was none to find.
    let (resolved, joined) = if root {
        let found = workspace_root(base)?;
        (found.clone(), found)
    } else {
        let resolved = std::fs::canonicalize(base)
            .ok()
            .and_then(|root| std::fs::canonicalize(lexical(&root.join(value))).ok())
            .filter(|directory| directory.is_dir())?;
        (resolved, lexical(&base.join(value)))
    };
    let mut rewritten = prefix.to_vec();
    rewritten.push(tokens[0].clone());
    rewritten.extend(rest.iter().map(|value| ((*value).to_owned(), false)));
    rewritten.extend_from_slice(&tokens[end..]);
    Some((rewritten, resolved, joined))
}

/// A leading `NAME=value` assignment, read the way the classifier reads one.
/// `PATH` is not one of them: native authority refuses a command that sets it
/// (`path_overridden`), so the sink must not peel past it either.
fn environment_assignment(value: &str) -> bool {
    crate::parser_executables::assignment_name(value).is_some_and(|name| name != "PATH")
}

/// Any spelling of a directory flag: `--cwd`, `--cwd=x`, `-C`, `-Cx`.
fn names_directory_flag(value: &str, flags: &[&str]) -> bool {
    flags.iter().any(|flag| {
        let short = !flag.starts_with("--");
        value
            .strip_prefix(*flag)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('=') || short)
    })
}

/// A directory word the manager passes through unchanged.
fn plain_word(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/._@+=:,-".contains(character))
}

/// `.` and `..` resolved lexically, as every package manager resolves them.
/// A `..` at the root stays at the root, which is where the shell leaves it.
fn lexical(path: &Path) -> PathBuf {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(std::path::MAIN_SEPARATOR_STR),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => resolved.push(part),
        }
    }
    resolved
}

/// `a && b; c` of plain words, rejoined, or `None` for any other shape.
///
/// The commands may be joined by `&&` or `;`, and each separator is written
/// back as it was issued, so a later command runs exactly when the issued
/// text ran it. Each command may send its stderr to stdout or to `/dev/null`,
/// and may bound its output with one `head` or `tail` of a line or byte
/// count. The filter stays in the rejoined text, where the sandbox's shell
/// applies it to that command alone, as the issued text did.
///
/// A lone command is rejoined only when the peel refuses its pipeline, so a
/// shape the peel already reads keeps its narrower sink. Its pipeline may run
/// through any number of readers of standard input whose options name no
/// file, which is what lets a pipeline the peel has no grammar for still run
/// in the root the `cd` named: an ordinary `| cut` or `| sort` reads as the
/// same work as `| head`. In a list each command may pipe through as many
/// such readers as a lone pipeline's peel reads (`MAX_FILTERS`). Each one is
/// screened on its own and written back after the command it followed, so
/// `ls | sort | tail -2; which ls` reads the same as `ls | tail -2; which ls`.
fn joined_list(tokens: &[Token]) -> Option<String> {
    let lone = !tokens.iter().any(list_separator);
    let mut rejoined = String::new();
    let mut commands = 0usize;
    let mut rest = tokens;
    loop {
        let end = rest.iter().position(list_separator).unwrap_or(rest.len());
        let mut stages = rest[..end].split(|token| operator(token) == Some("|"));
        let (words, redirect) = stderr_redirect(stages.next()?);
        rejoined.push_str(&plain_words(words)?);
        if let Some(redirect) = redirect {
            rejoined.push(' ');
            rejoined.push_str(redirect);
        }
        let mut filters = 0usize;
        for stage in stages {
            filters += 1;
            if !lone && filters > output_filters::MAX_FILTERS {
                return None;
            }
            rejoined.push_str(" | ");
            rejoined.push_str(&filter_stage(stage)?);
        }
        if redirect.is_some() && filters == 0 {
            return None;
        }
        commands += 1;
        let Some(separator) = rest.get(end) else {
            break;
        };
        rejoined.push_str(if operator(separator) == Some(";") {
            "; "
        } else {
            " && "
        });
        rest = &rest[end + 1..];
    }
    let piped = tokens.iter().any(|token| operator(token) == Some("|"));
    if commands < 2 && !(piped && peel_declines(tokens)) {
        return None;
    }
    Some(rejoined)
}

/// The `&&` or `;` between two commands of a rejoined list.
fn list_separator(token: &Token) -> bool {
    matches!(operator(token), Some("&&" | ";"))
}

/// One filter stage's text, or `None` when it is not a reader of standard
/// input. A `head` or `tail` is written back from the count this module read,
/// rather than copied, so the rejoined bound is one the peel understood. Any
/// other reader is written back as the words it was issued as, which is what
/// the root's shell then applies to the command before it.
fn filter_stage(tokens: &[Token]) -> Option<String> {
    let (program, arguments) = tokens.split_first()?;
    if tokens.iter().any(|token| token.1) {
        return None;
    }
    let program = word(program);
    let arguments: Vec<String> = arguments.iter().map(|token| token.0.clone()).collect();
    if matches!(program, "head" | "tail") {
        let (count, bytes) = output_filters::head_tail_bound(&arguments)?;
        let unit = if bytes { "-c" } else { "-n" };
        return Some(format!("{program} {unit} {count}"));
    }
    if !output_filters::rejoined_stage(program, &arguments) {
        return None;
    }
    plain_words(tokens)
}

/// One command's words, quoted back into text, or `None` when a word is an
/// operator or carries one inside quotes. A `;`, `|`, `<`, `>` or `&` that the
/// sandbox's shell would read again cannot be rejoined as the word it was.
fn plain_words(tokens: &[Token]) -> Option<String> {
    if tokens.is_empty()
        || tokens.iter().any(|token| {
            token.1
                || token
                    .0
                    .chars()
                    .any(|character| ARGUMENT_REJECT.contains(character))
        })
    {
        return None;
    }
    Some(shlex_join(tokens.iter().map(|token| token.0.as_str())))
}

/// A trailing `2>&1` or `2>/dev/null` split off a command's words, with the
/// text to re-emit after them.
///
/// Both lex as one operator token followed, for the quiet form, by the path,
/// so the digit can never have been a word the program was given.
pub(in crate::pretool) fn stderr_redirect(tokens: &[Token]) -> (&[Token], Option<&'static str>) {
    if let Some((last, rest)) = tokens.split_last() {
        if operator(last) == Some("2>&1") {
            return (rest, Some("2>&1"));
        }
    }
    if let [rest @ .., redirect, target] = tokens {
        if operator(redirect) == Some("2>") && word(target) == "/dev/null" {
            return (rest, Some(QUIET_SUFFIX));
        }
    }
    (tokens, None)
}

/// Whether the filter peel refuses this command's pipeline, leaving the rejoin
/// as the only reading that runs it in the root the `cd` named.
///
/// A `2>/dev/null` before the pipe refuses it as surely as an unreadable
/// filter does: the peel truncates the command at the pipe and then reads the
/// redirect's `>` among the core's words, which it will not run. The rejoin
/// keeps the redirect in the text, where the root's own shell applies it to
/// the same command the issued text did.
fn peel_declines(tokens: &[Token]) -> bool {
    tokens
        .iter()
        .position(|token| operator(token) == Some("|"))
        .is_some_and(|index| {
            filter_chain(&tokens[index + 1..]).is_err()
                || stderr_redirect(&tokens[..index]).1 == Some(QUIET_SUFFIX)
        })
}

/// Where a bare `node -e <program>` or `python3 -c <program>` holds its
/// program, else `None`.
///
/// That word is one argument the sandbox passes to the interpreter, never to
/// a shell, and the peeled core is re-authorized as quoted text.
fn inline_program_index(tokens: &[Token]) -> Option<usize> {
    if tokens.len() != 3 || tokens.iter().any(|token| token.1) {
        return None;
    }
    inline_program_flags(&tokens[0].0)
        .contains(&tokens[1].0.as_str())
        .then_some(2)
}

#[path = "sink_peel_report.rs"]
mod report;

#[path = "sink_peel_log.rs"]
pub(in crate::pretool) mod scratch_log;

use report::trailing_report;

/// `cd <dir> 2>/dev/null; …` only silences a cd this peel resolves itself
/// first. The kept prefix ends at the first returned index, and the dropped
/// suffix at the second.
fn quiet_cd(characters: &[char]) -> Option<(usize, usize)> {
    let start = cd_word(characters)?;
    let mut index = start;
    while characters.get(index).copied().is_some_and(|character| {
        !matches!(
            character,
            ' ' | '\t' | ';' | '&' | '|' | '<' | '>' | '\'' | '"'
        )
    }) {
        index += 1;
    }
    if index == start {
        return None;
    }
    let kept = index;
    index = require_blanks(characters, index)?;
    index = literal(characters, index, QUIET_SUFFIX)?;
    let ahead = skip_blanks(characters, index);
    let sequenced = characters.get(ahead) == Some(&';')
        || (characters.get(ahead) == Some(&'&') && characters.get(ahead + 1) == Some(&'&'));
    sequenced.then_some((kept, index))
}

/// Whether the command opens with `cd ~/…` or `cd ~ …`.
fn home_cd(characters: &[char]) -> bool {
    let Some(index) = cd_word(characters) else {
        return false;
    };
    characters.get(index) == Some(&'~')
        && matches!(characters.get(index + 1).copied(), Some('/' | ' ' | '\t'))
}

/// The index just past a leading `cd` and the blanks after it.
fn cd_word(characters: &[char]) -> Option<usize> {
    let index = literal(characters, skip_blanks(characters, 0), "cd")?;
    require_blanks(characters, index)
}

/// The index just past `expected` at `index`, or `None` when it is not there.
fn literal(characters: &[char], index: usize, expected: &str) -> Option<usize> {
    let mut index = index;
    for character in expected.chars() {
        if characters.get(index) != Some(&character) {
            return None;
        }
        index += 1;
    }
    Some(index)
}

fn skip_blanks(characters: &[char], mut index: usize) -> usize {
    while matches!(characters.get(index).copied(), Some(' ' | '\t')) {
        index += 1;
    }
    index
}

fn require_blanks(characters: &[char], index: usize) -> Option<usize> {
    let end = skip_blanks(characters, index);
    (end > index).then_some(end)
}

// The tests spell the workspace path inside POSIX shell text, and the peel
// itself is Unix-only, so they run where the arm they cover compiles.
#[cfg(all(test, unix))]
#[path = "sink_peel_tests.rs"]
mod tests;
