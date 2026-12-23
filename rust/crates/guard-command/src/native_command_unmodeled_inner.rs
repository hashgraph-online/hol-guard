//! The rules that own the program behind a leading `nohup` or `env`, or
//! around a heredoc or a literal here-string.
//!
//! The parser leaves `nohup` unmodelled on purpose: when its standard output is
//! a terminal it appends the program's output to `nohup.out`, a file the text
//! never names, so the wrapped program's decision cannot stand for the whole
//! command. The unmodelled floor still reads through the prefix to bound the
//! owners, so `nohup ssh web-1 uptime` reached review, but no extension rule
//! ever matched it: the card named no rule, a disabled permission for the
//! program behind the prefix did not block it, and a rule whose floor is
//! stricter than review did not apply.
//!
//! A heredoc leaves the command unmodelled the same way, so
//! `ssh deploy@web-1 'bash -s' <<'EOF'` and `git push --force <<'EOF'` reached
//! that floor with no rule matched either. The body is data on standard input;
//! the command the shell runs is the text around it.
//!
//! An extension rule can only tighten a decision, so this module evaluates the
//! program behind the prefix, or the command without its heredocs, on its own
//! and hands its observations to the floor that is already in place. The command stays unmodelled: its floor
//! is never lowered, and no allow proof reads the inner command.

use guard_contracts::NativeCommandObservationBatchV1;

use super::CompiledNativeCommandControls;
use crate::{parse_command, CanonicalCommandV1, CommandModelRequestV1};

/// Stacked `nohup nohup …` levels read through before giving up.
const MAX_LEVELS: usize = 4;

impl CompiledNativeCommandControls {
    /// The observations the extension rules record for the program a leading
    /// `nohup` runs or the command around its heredocs, or none when the text
    /// has neither or what is left does not parse exactly. A failed or timed-out
    /// evaluation is returned, not dropped, so the card reports a check that
    /// did not finish instead of one that found nothing.
    pub(super) fn inner_program_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<std::time::Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<NativeCommandObservationBatchV1, &'static str> {
        let Some(program) = inner_program(command) else {
            return Ok(NativeCommandObservationBatchV1::default());
        };
        match self.program.observe_in_with_dispatch(
            &program,
            &self.active_extensions,
            deadline,
            context,
            environment,
            Some(&self.candidate_index),
        ) {
            // A program this evaluator does not model leaves the floor
            // already in place to decide, as it did before.
            Err(error) if super::UNMODELED_ERRORS.contains(&error) => {
                Ok(NativeCommandObservationBatchV1::default())
            }
            observed => observed,
        }
    }
}

/// The exact model of the program a leading `nohup` or `env` runs, read from
/// the command without its heredocs or literal here-string, or of that
/// command when no prefix leads it.
///
/// When the heredoc or here-string fed the standard input of a single command,
/// that command is read as `cat | command`, the way a plain `< file` is. Taking
/// the body out without saying something still writes to standard input left
/// `ssh web-1 <<'EOF'` looking like an interactive login, so the rule for a
/// remote shell fed from standard input never matched it, while
/// `cat script | ssh web-1` and `ssh web-1 < script` matched.
pub(super) fn inner_program(command: &CanonicalCommandV1) -> Option<CanonicalCommandV1> {
    // The here-string reader refuses a second line, so leading comments go
    // before either input is looked for.
    let source = without_leading_comments(&command.normalized_text);
    let (without, feeds_input) = match super::heredoc::heredocs_removed(source) {
        Some((text, feeds)) => (Some(text), feeds),
        None => match super::here_string::without_here_string(source) {
            Some(text) => {
                let feeds =
                    super::here_string::here_string_span(source).is_some_and(|(at, end)| {
                        feeds_standard_input(&source[..at])
                            && !super::heredoc::redirects_standard_input(&source[end..])
                    });
                (Some(text), feeds)
            }
            None => (None, false),
        },
    };
    let stripped = without
        .as_deref()
        .map(|text| without_trailing_background(without_leading_comments(text)));
    // The heredoc is read first: its closing line may itself end in `&`.
    let written = source;
    let source = without_trailing_background(written);
    let text = stripped.unwrap_or(source);
    let Some(text) = program_text(text).or(stripped) else {
        return without_output(command, source)
            .or_else(|| substituted(command, source))
            .or_else(|| {
                (source.len() < written.len())
                    .then(|| exact_model(command, source))
                    .flatten()
            });
    };
    // An output redirect left beside the removed heredoc or prefix, as
    // `> out.txt` in `ssh web-1 'bash -s' <<'E' > out.txt`, only says where
    // output goes, so the command is read without it when it is not read
    // with it.
    let kept = super::redirections::without_output_redirections(text);
    let kept = kept.trim();
    // A substitution in the unwrapped command, as in `nohup ssh web-1
    // "tail $(echo app.log)"`, only fills in an argument (see `substituted`).
    let inert = (kept.contains("$(") || kept.contains('`'))
        .then(|| with_substitutions_inert(kept))
        .flatten();
    for (text, substitutes) in [(text, false), (kept, false)]
        .into_iter()
        .chain(inert.as_deref().map(|inert| (inert, true)))
    {
        if feeds_input || (substitutes && fed_from_a_file(text)) {
            let piped = if feeds_input && feeds_the_first_command(written) {
                piped_from_cat(command, text)
            } else {
                fed_from_cat(command, text)
            };
            if piped.is_some() {
                return piped;
            }
        }
        if let Some(model) =
            exact_model(command, text).filter(|model| !substitutes || model.segments.len() == 1)
        {
            return Some(model);
        }
    }
    None
}

/// The exact model of `cat | text` when `text`, without the input redirects
/// the heredoc or here-string replaced, is a single command. A redirect after
/// it has already ruled the pipe out, so each one left in `text`, as
/// `</dev/null` in `ssh web-1 </dev/null <<'E'`, came first and is never read.
/// Kept, it would hide the pipe the shell builds. Those redirects go before
/// `text` is parsed at all, so one the parser does not model exactly cannot
/// stop the pipe from being read.
fn fed_from_cat(command: &CanonicalCommandV1, text: &str) -> Option<CanonicalCommandV1> {
    piped_from_cat(command, text).filter(|model| model.segments.len() == 2)
}

/// `fed_from_cat` for a `text` that may go on past its first command, as
/// `ssh web-1 'bash -s' <<'E' | tail -5` does. `cat |` feeds the first command
/// alone, so the caller proves the input was written there.
fn piped_from_cat(command: &CanonicalCommandV1, text: &str) -> Option<CanonicalCommandV1> {
    let mut text = text.to_owned();
    for (start, end) in super::heredoc::standard_input_redirects(&text)?
        .into_iter()
        .rev()
    {
        text.replace_range(start..end, "");
    }
    exact_model(command, &format!("cat | {}", text.trim()))
}

/// Whether the first heredoc or here-string of `source` is written on its
/// first command: no pipe, separator or line break comes before the `<<`.
fn feeds_the_first_command(source: &str) -> bool {
    source.split_once("<<").is_some_and(|(before, _)| {
        // The splitters drop an empty last piece, so `ssh web-1 | <<EOF sort`
        // needs its own check.
        let before = before.trim_end_matches([' ', '\t']);
        let separated = before
            .strip_suffix(['|', '&', ';', '\n'])
            .is_some_and(|rest| !rest.ends_with('\\'));
        !separated
            && crate::data_flow::split_top_level_commands(before).len() == 1
            && crate::data_flow::split_top_level_pipes(before).len() == 1
    })
}

/// `text` without the `&` that ends it. Running a job in the background
/// changes only whether the shell waits for it, yet the parser leaves the job
/// unmodelled, so the review of `ssh web-1 uptime > out.log 2>&1 &` named no
/// rule. An `&` that is escaped or part of `&&`, `|&` or `>&` is kept, and a
/// comment after the `&` goes with it.
fn without_trailing_background(text: &str) -> &str {
    let code = match super::pieces::logical_line(text) {
        Some(line)
            if text[line.end..].lines().all(|rest| {
                let rest = rest.trim_start();
                rest.is_empty() || rest.starts_with('#')
            }) =>
        {
            &text[..line.code_end]
        }
        _ => text,
    };
    match code.trim_end().strip_suffix('&') {
        Some(job) if !job.ends_with(['&', '|', '>', '<', '\\']) => job.trim_end(),
        _ => text,
    }
}

/// `text` from its first line that is not blank or a comment. Those lines
/// run nothing, but a leading `# note` hid the command after it from the
/// `nohup`/`env` unwrapping and the `cat |` that models a fed standard input.
pub(super) fn without_leading_comments(text: &str) -> &str {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let body = line.trim_start_matches([' ', '\t']);
        if !body.trim().is_empty() && !body.starts_with('#') {
            return &text[offset + (line.len() - body.len())..];
        }
        offset += line.len();
    }
    text
}

/// The exact model of `source` without its redirects, when it has any. Those
/// of output only say where output goes, so the command they leave is what
/// the shell runs: `ssh web-1 'bash -s' < run.sh > out.txt` left unmodelled
/// matched no rule, while `ssh web-1 'bash -s' < run.sh` matched the rule for
/// a remote shell fed from standard input. Only a single command is read
/// this way: each command of a script of several is read on its own by the
/// piece reader, so the redirects stay with the command that has them.
fn without_output(command: &CanonicalCommandV1, source: &str) -> Option<CanonicalCommandV1> {
    let kept = super::redirections::without_output_redirections(source);
    let kept = kept.trim();
    // An input redirect alone counts too: `ssh web-1 'bash -s' < run.sh`
    // after a line that wrote `run.sh` named no rule.
    if kept == source.trim() && !kept.contains('<') {
        return None;
    }
    // A file fed to the command, as `< run.sh`, reaches it the way `cat`
    // piped into it would.
    if fed_from_a_file(kept) {
        if let Some(piped) = fed_from_cat(command, kept) {
            return Some(piped);
        }
    }
    exact_model(command, kept)
        .or_else(|| exact_model(command, &without_empty_input(kept)?))
        .filter(|model| model.segments.len() == 1)
}

/// `text` without the redirects of standard input that feed it nothing, as
/// `</dev/null` in `ssh web-1 uptime </dev/null > out.log`, or `None` when it
/// has none or its last one reads a file.
fn without_empty_input(text: &str) -> Option<String> {
    if fed_from_a_file(text) {
        return None;
    }
    let spans = super::heredoc::standard_input_redirects(text)?;
    let mut kept = text.to_owned();
    for (start, end) in spans.iter().rev() {
        kept.replace_range(*start..*end, "");
    }
    (!spans.is_empty()).then(|| kept.trim().to_owned())
}

/// The exact model of `source` with each command substitution read as one
/// word, and without its output redirects. What a substitution prints only
/// fills in an argument: `ssh web-1 "tail $(echo app.log)"` still runs a
/// remote command, yet the substitution left it unmodelled and it matched no
/// rule, so a disabled permission for remote commands did not block it. The
/// text read here only adds rule matches; the floor still bounds the
/// substitution's own programs.
fn substituted(command: &CanonicalCommandV1, source: &str) -> Option<CanonicalCommandV1> {
    if !source.contains("$(") && !source.contains('`') {
        return None;
    }
    let inert = with_substitutions_inert(source)?;
    let kept = super::redirections::without_output_redirections(&inert);
    let kept = kept.trim();
    // A file fed to the command is its standard input, as in `without_output`.
    if fed_from_a_file(kept) {
        if let Some(piped) = fed_from_cat(command, kept) {
            return Some(piped);
        }
    }
    // A script of several commands is read piece by piece instead.
    exact_model(command, kept).filter(|model| model.segments.len() == 1)
}

/// `text` with every `$(...)` and backtick substitution outside single quotes
/// replaced by one plain word, or `None` when one does not close plainly. An
/// arithmetic `$((` is left as it is.
pub(super) fn with_substitutions_inert(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut inert = String::with_capacity(text.len());
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        index += 1;
        if single {
            single = character != '\'';
        } else if escaped {
            escaped = false;
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                '$' if chars.get(index) == Some(&'(') && chars.get(index + 1) != Some(&'(') => {
                    let close = super::substitution::closing_parenthesis(&chars, index + 1)?;
                    inert.push_str(super::substitution::OUTPUT);
                    index = close + 1;
                    continue;
                }
                '`' => {
                    let close = index + chars[index..].iter().position(|&next| next == '`')?;
                    inert.push_str(super::substitution::OUTPUT);
                    index = close + 1;
                    continue;
                }
                _ => {}
            }
        }
        inert.push(character);
    }
    (!single && !double).then_some(inert)
}

/// Whether the last redirect of standard input in `text` reads a file. The
/// shell applies redirects left to right, so the last one is what the command
/// reads. Closing standard input with `<&-`, or pointing it at `/dev/null`,
/// feeds the command nothing, so neither is a script fed to it.
fn fed_from_a_file(text: &str) -> bool {
    let Some(&(start, end)) = super::heredoc::standard_input_redirects(text)
        .as_deref()
        .and_then(<[_]>::last)
    else {
        return false;
    };
    let redirect = text[start..end].trim_start_matches(|c: char| c.is_ascii_digit());
    // "< -" opens a literal file named "-", whereas "<&-" and "0>&-"
    // close descriptor zero. Preserve the conservative modeling for other
    // descriptor redirects, which may still feed a remote command.
    if let Some(target) = redirect
        .strip_prefix("<&")
        .or_else(|| redirect.strip_prefix(">&"))
    {
        return !matches!(target.trim(), "-" | "/dev/null");
    }
    let target = redirect.trim_start_matches(['<', '>', '&']).trim();
    target != "/dev/null"
}

/// The model of `text`, read the way `command` was.
pub(super) fn model_of(command: &CanonicalCommandV1, text: &str) -> Option<CanonicalCommandV1> {
    parse_command(&CommandModelRequestV1 {
        command: text.to_owned(),
        dialect: command.dialect.clone(),
        transport: command.transport.clone(),
        extraction_provenance: command.extraction_provenance.clone(),
    })
    .ok()
}

fn exact_model(command: &CanonicalCommandV1, text: &str) -> Option<CanonicalCommandV1> {
    let program = model_of(command, text)?;
    (program.confidence == "exact" && !program.segments.is_empty()).then_some(program)
}

/// Whether a redirect written right after `before` writes to standard input:
/// it names no descriptor, or names descriptor 0 in any spelling, since the
/// shell reads `00` as 0 too. `cmd 3<<'EOF'` and `cmd 03<<'EOF'` feed
/// descriptor 3, which the command never reads as its input.
fn feeds_standard_input(before: &str) -> bool {
    let kept = super::heredoc::without_descriptor(before);
    before[kept.len()..].bytes().all(|digit| digit == b'0')
}

/// The text after one or more leading `nohup` words and an optional `--`, or
/// `env` prefixes that only clear or unset names.
///
/// GNU `nohup` takes only `--help` and `--version`, which run no program, so a
/// word starting with `-` after the prefix leaves nothing to read. The prefix
/// itself must be a plain word: a quoted, escaped or expanded spelling is left
/// to the floor alone.
fn program_text(text: &str) -> Option<&str> {
    let mut rest = text.trim_start();
    let mut levels = 0;
    loop {
        let next = match strip_word(rest, is_nohup) {
            Some(after) => Some(strip_word(after, |word| word == "--").unwrap_or(after)),
            None => env_program(rest),
        };
        let Some(after) = next else { break };
        levels += 1;
        if levels > MAX_LEVELS {
            return None;
        }
        rest = after;
    }
    (levels > 0 && !rest.is_empty() && !rest.starts_with('-')).then_some(rest)
}

/// The text after an `env` that only clears the environment or unsets names:
/// `-i`, `-v`, `-u NAME`, `--ignore-environment`, `--unset NAME`, `--debug`
/// and a closing `--`. An assignment, any other option, or a program spelled
/// like an option leaves the prefix to the floor, which keeps its failure for
/// them.
fn env_program(text: &str) -> Option<&str> {
    let mut rest = strip_word(text, |word| is_plain_command(word, "env"))?;
    loop {
        let end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let word = &rest[..end];
        let after = rest[end..].trim_start_matches([' ', '\t']);
        rest = match word {
            "--" => return plain_program(after),
            "-u" | "--unset" => strip_word(after, is_name)?,
            "--ignore-environment" | "--debug" => after,
            _ if word.starts_with("--unset=") && is_name(&word[8..]) => after,
            // A short cluster reads like the launcher grammar: `-i` and `-v`
            // stack, and `u` takes the rest of the cluster or the next word.
            _ if word.len() > 1 && word.starts_with('-') && !word.starts_with("--") => {
                let flags = &word[1..];
                match flags.find(|flag| !matches!(flag, 'i' | 'v')) {
                    None => after,
                    Some(at) if flags[at..].starts_with('u') => match &flags[at + 1..] {
                        "" => strip_word(after, is_name)?,
                        name if is_name(name) => after,
                        _ => return None,
                    },
                    Some(_) => return None,
                }
            }
            _ => return plain_program(rest),
        };
    }
}

fn plain_program(rest: &str) -> Option<&str> {
    let word = rest.split([' ', '\t']).next()?;
    (!word.is_empty() && !word.starts_with('-') && !word.contains('=')).then_some(rest)
}

fn is_name(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_nohup(word: &str) -> bool {
    is_plain_command(word, "nohup")
}

fn is_plain_command(word: &str, name: &str) -> bool {
    word.rsplit('/').next() == Some(name)
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
}

/// `text` without its first word when `accept` takes that word and blank space
/// follows it.
fn strip_word(text: &str, accept: impl Fn(&str) -> bool) -> Option<&str> {
    let end = text.find([' ', '\t'])?;
    accept(&text[..end]).then(|| text[end..].trim_start_matches([' ', '\t']))
}

#[cfg(test)]
#[path = "native_command_unmodeled_inner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "native_command_unmodeled_background_tests.rs"]
mod background_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_comment_tests.rs"]
mod comment_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_substituted_tests.rs"]
mod substituted_tests;
