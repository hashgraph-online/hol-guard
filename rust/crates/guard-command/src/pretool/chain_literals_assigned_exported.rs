//! Whether anything that runs after a kept value could read it from the
//! environment. `J=$(gh run view 5 --json jobs)` under a name the session
//! already exports hands the value to every program the chain starts later.
//! The projection drops the assignment, so it holds only when those programs
//! are ones the name means nothing to.

use super::scan::{assignment_name, listed, words};
use super::ShellCommandSubstitution;

/// Programs that read or print, and take nothing from their environment that
/// chooses what they run but settings [`plain_name`](super::plain_name)
/// refuses. The few forms that start a program, as `rg --pre`, are refused
/// where those programs are judged, and by [`starts_program`] here.
const ENVIRONMENT_BLIND: &str = ": [ [[ basename cat cksum cmp column comm curl cut date df \
    diff dirname du echo egrep false fgrep fold grep head id ls lsof md5 md5sum nl paste pgrep \
    printf ps pwd readlink realpath rev rg seq sha256sum shasum sleep sort stat tac tail test \
    tr true uname uniq wc whoami";

/// Words that stand ahead of a command, or close a loop or a branch.
const LEADING_WORDS: &str = "! do done elif else fi if then until while";

/// Options of `find` that start a program.
const FIND_RUNS: &str = "-exec -execdir -ok -okdir";

/// `gh` groups and the subcommands of each that read from GitHub and start
/// no Git command. `gh` reads `GH_*`, its pager, editor and browser from the
/// environment, and [`plain_name`](super::plain_name) refuses all of them.
const GH_GROUPS: &str = "issue pr release repo run workflow";
const GH_READS: &str = "checks list view";

/// Whether an argument of a listed program has it start another one or read
/// the environment.
fn starts_program(program: &str, arguments: &[String]) -> bool {
    let marks: &[&str] = match program {
        "rg" => &["--pre", "--hostname-bin"],
        "sort" => &["--compress-program"],
        _ => return false,
    };
    arguments
        .iter()
        .any(|word| marks.iter().any(|mark| word.contains(mark)))
}

/// Programs whose first operand is a script of their own.
const SCRIPTED: &str = "awk jq sed";

/// Whether the script handed to one of [`SCRIPTED`] is spelled in the text and
/// neither reads the environment nor starts a program. `raw` holds the words
/// as typed. An option this does not know, as one that loads a script from a
/// file, or a script the shell computes, leaves the program unread.
fn script_unread(program: &str, raw: &[String]) -> bool {
    let words: Vec<(String, bool)> = raw.iter().map(|word| unquoted(word)).collect();
    let mut rest = words.iter();
    let script = loop {
        let Some((word, computed)) = rest.next() else {
            return false;
        };
        if !word.starts_with('-') {
            break (word, computed);
        }
        let known = match (program, word.as_str()) {
            ("awk", "-F" | "-v") => rest.next().is_some(),
            ("sed", _) => word[1..].chars().all(|flag| "nErsu".contains(flag)),
            ("awk", _) => word.starts_with("-F") || word.starts_with("-v"),
            (_, "--raw-output" | "--null-input" | "--compact-output") => true,
            (_, "--exit-status" | "--slurp" | "--sort-keys") => true,
            _ => word[1..].chars().all(|flag| "acejnrsCMS".contains(flag)),
        };
        if !known {
            return false;
        }
    };
    // `jq` and GNU `sed` read options behind the script too.
    if program != "awk" && rest.any(|(word, _)| word.starts_with('-')) {
        return false;
    }
    let (text, computed) = script;
    if *computed {
        return false;
    }
    match program {
        "sed" => prints_or_replaces(text),
        "awk" => !["system", "|", "ENVIRON", "@include", "@load"]
            .iter()
            .any(|mark| text.contains(mark)),
        _ => !jq_reads_environment(text),
    }
}

/// Whether a `sed` script is one command that prints, deletes or replaces
/// lines, as `1,5p`, `/a/,/b/d` and `s/a/b/g` do. GNU `sed` runs a program
/// for the command `e` and for that flag of `s`.
fn prints_or_replaces(script: &str) -> bool {
    let mut rest = script;
    loop {
        rest =
            rest.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '$' | ',' | ' '));
        let Some(pattern) = rest.strip_prefix('/') else {
            break;
        };
        let Some((matched, after)) = pattern.split_once('/') else {
            return false;
        };
        if matched.contains(['\\', '\n']) {
            return false;
        }
        rest = after;
    }
    if matches!(rest, "p" | "d" | "q" | "=") {
        return true;
    }
    let mut parts = rest.split('/');
    parts.next() == Some("s")
        && !rest.contains(['\\', '\n'])
        && parts.clone().count() == 3
        && parts.nth(2).is_some_and(|flags| {
            flags
                .chars()
                .all(|flag| matches!(flag, 'g' | 'p' | 'I' | '0'..='9'))
        })
}

/// Whether a `jq` filter reads the environment or a module: `env` or `$ENV` as
/// a name of its own, `import` or `include`. `.env` and `.environment` are
/// fields.
fn jq_reads_environment(filter: &str) -> bool {
    ["env", "ENV", "import", "include"].iter().any(|name| {
        filter.match_indices(name).any(|(at, _)| {
            !filter[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                && !filter[at + name.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

/// The word without its quotes, each variable the shell expands written as
/// `1`, and whether it holds one.
fn unquoted(raw: &str) -> (String, bool) {
    let (mut single, mut double, mut computed) = (false, false, false);
    let mut word = String::new();
    let mut rest = raw.chars().peekable();
    while let Some(character) = rest.next() {
        match character {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '\\' if !single => word.extend(rest.next()),
            '$' | '`' if !single => {
                computed = true;
                word.push('1');
                if rest.next_if_eq(&'{').is_some() {
                    while rest.next().is_some_and(|inner| inner != '}') {}
                } else {
                    while rest
                        .next_if(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .is_some()
                    {}
                }
            }
            _ => word.push(character),
        }
    }
    (word, computed)
}

/// Whether every command from `start` to the end of the text ignores an
/// exported capitalised name: one of [`ENVIRONMENT_BLIND`], or a Git read
/// that starts no hook or helper. Removing such an assignment from the chain
/// then changes nothing a later program reads. `commit` is set for a value a
/// Git lookup prints: a commit hash chooses no program, option or file, so a
/// Git read that may start the repository's own hook or filter passes too.
pub(super) fn exported_name_unread(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
    commit: bool,
) -> bool {
    body_unread(masked, spans, start, commit, 0)
}

/// The most substitutions inside substitutions [`body_unread`] follows.
const MAX_NESTING: usize = 4;

fn body_unread(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
    commit: bool,
    depth: usize,
) -> bool {
    if start >= masked.len() {
        return true;
    }
    // A later substitution runs its program in a subshell that inherits the
    // exported name, wherever it sits: a word, an argument or a redirect, so
    // its own commands answer to the same test.
    let later_bodies_unread = spans.iter().filter(|span| span.start >= start).all(|span| {
        let Some(body) = masked.get(span.body_start..span.body_end) else {
            return false;
        };
        let text: String = body.iter().collect();
        let inner = crate::shell_structure::extract_command_substitution_spans(&text);
        depth < MAX_NESTING && body_unread(body, &inner, 0, commit, depth + 1)
    });
    if !later_bodies_unread {
        return false;
    }
    // `${NAME}` is no group, so braces do not end a command here; a group
    // opened with `{` is its own first word and refused below.
    let begins = list_begins(masked, spans);
    let mut starts: Vec<usize> = begins[start..].to_vec();
    starts.dedup();
    starts.iter().all(|&begin| {
        let end = begins
            .iter()
            .rposition(|&other| other == begin)
            .map_or(begin, |at| at + 1);
        let Some(words) = words(masked, spans, begin.max(start), end) else {
            return false;
        };
        let plain = |word: &String| word.replace(['"', '\'', '\\'], "");
        let raw: Vec<String> = words
            .into_iter()
            .skip_while(|word| listed(LEADING_WORDS, &plain(word)))
            .skip_while(|word| {
                plain(word)
                    .split_once('=')
                    .is_some_and(|(name, _)| assignment_name(name))
            })
            .collect();
        let words: Vec<String> = raw.iter().map(plain).collect();
        match words.first() {
            Some(program) if listed(SCRIPTED, program) => {
                // The words of a substitution are not in the text.
                !spans
                    .iter()
                    .any(|span| begin <= span.start && span.start < end)
                    && script_unread(program, &raw[1..])
            }
            Some(program) if commit && program == "git" => {
                command_unread(&words)
                    || crate::command_compatibility::git_read_starts_only_repository_programs(
                        &words[1..],
                    )
            }
            _ => command_unread(&words),
        }
    })
}

/// Whether the command `words` spell cannot read an exported name.
fn command_unread(words: &[String]) -> bool {
    let Some((program, arguments)) = words.split_first() else {
        return true;
    };
    match program.as_str() {
        "git" => crate::command_compatibility::git_read_starts_no_user_program(arguments),
        "gh" => match arguments {
            [verb, ..] if verb == "api" => true,
            [group, verb, rest @ ..] => {
                listed(GH_GROUPS, group)
                    && listed(GH_READS, verb)
                    && !opens_browser(group, verb, rest)
            }
            _ => false,
        },
        // The words of a loop, whose body is read as commands of its own.
        "for" => arguments.get(1).is_some_and(|word| word == "in"),
        "find" => !arguments.iter().any(|word| listed(FIND_RUNS, word)),
        "xargs" => xargs_unread(arguments),
        _ => listed(ENVIRONMENT_BLIND, program) && !starts_program(program, arguments),
    }
}

/// Whether a listed `gh` read opens a browser, which inherits the name.
/// `-w` is `--workflow` in `gh run list`.
fn opens_browser(group: &str, verb: &str, options: &[String]) -> bool {
    let short = (group, verb) != ("run", "list");
    options.iter().any(|word| {
        word.starts_with("--web")
            || (short && word.starts_with('-') && !word.starts_with("--") && word.contains('w'))
    })
}

/// Programs that stay blind to the name whatever words `xargs` adds: none has
/// an option that starts a program, or a filter that reads the environment.
const BLIND_TO_ANY_WORD: &str = "basename cat cksum cut dirname du echo egrep fgrep grep head ls \
    md5 md5sum nl readlink realpath rev sha256sum shasum stat tac tail wc";

/// Whether the program `xargs` runs cannot read the name. The words it adds
/// are not in the text, so the program is one no argument changes. Only plain
/// options are read past: a count, attached or as the next word, `-0` and
/// `-r`. Any other option leaves the program unread.
fn xargs_unread(arguments: &[String]) -> bool {
    let mut rest = arguments.iter().map(String::as_str);
    while let Some(word) = rest.next() {
        match word {
            "-0" | "-r" | "--null" | "--no-run-if-empty" => {}
            "-n" | "-P" | "-L" => {
                if !rest.next().is_some_and(is_count) {
                    return false;
                }
            }
            _ if word.starts_with('-') => {
                if !["-n", "-P", "-L"]
                    .iter()
                    .any(|option| word.strip_prefix(option).is_some_and(is_count))
                {
                    return false;
                }
            }
            _ => return listed(BLIND_TO_ANY_WORD, word),
        }
    }
    // With no program named, `xargs` runs `echo`.
    true
}

fn is_count(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// [`command_begins`] without braces: where each command starts, split only
/// at list, pipeline and subshell operators.
fn list_begins(masked: &[char], spans: &[ShellCommandSubstitution]) -> Vec<usize> {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut begin = 0;
    let mut begins = Vec::with_capacity(masked.len());
    for (at, &character) in masked.iter().enumerate() {
        begins.push(begin);
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else {
            match character {
                '\\' => escaped = true,
                '\'' if !double => single = true,
                '"' => double = !double,
                ';' | '&' | '|' | '\n' | '(' | ')' if !double => begin = at + 1,
                _ => {}
            }
        }
    }
    begins
}

#[cfg(test)]
#[path = "chain_literals_assigned_exported_tests.rs"]
mod tests;
