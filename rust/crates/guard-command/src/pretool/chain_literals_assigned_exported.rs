//! Whether anything that runs after a kept value could read it from the
//! environment. `J=$(gh run view 5 --json jobs)` under a name the session
//! already exports hands the value to every program the chain starts later.
//! The projection drops the assignment, so it holds only when those programs
//! are ones the name means nothing to.

use super::scan::{assignment_name, listed, words};
use super::ShellCommandSubstitution;

/// Programs that read or print, and take nothing from their environment that
/// chooses what they run but settings [`plain_name`](super::plain_name)
/// refuses. The few forms that start a program, as `rg --pre` and `system()`
/// in `awk`, are refused where those programs are judged, and by
/// [`starts_program`] here.
const ENVIRONMENT_BLIND: &str = ": [ [[ awk basename cat cksum cmp column comm curl cut date df \
    diff dirname du echo egrep false fgrep fold grep head id jq ls lsof md5 md5sum nl paste pgrep \
    printf ps pwd readlink realpath rev rg sed seq sha256sum shasum sleep sort stat tac tail test \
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
        "awk" => &["system", "|", "ENVIRON", "-f"],
        "jq" if arguments.iter().any(|word| jq_reads_environment(word)) => return true,
        "jq" => &["--from-file", "import", "include"],
        "rg" => &["--pre", "--hostname-bin"],
        "sort" => &["--compress-program"],
        _ => return false,
    };
    arguments
        .iter()
        .any(|word| marks.iter().any(|mark| word.contains(mark)))
}

/// Whether a word of `jq` reads the environment: `env` or `$ENV` as a name of
/// its own, or `-f`, whose file may. `.env` and `.environment` are fields.
fn jq_reads_environment(word: &str) -> bool {
    let file = word.starts_with('-') && !word.starts_with("--") && word.contains('f');
    file || ["env", "ENV"].iter().any(|name| {
        word.match_indices(name).any(|(at, _)| {
            !word[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                && !word[at + name.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

/// Whether every command from `start` to the end of the text ignores an
/// exported capitalised name: one of [`ENVIRONMENT_BLIND`], or a Git read
/// that starts no hook or helper. Removing such an assignment from the chain
/// then changes nothing a later program reads.
pub(super) fn exported_name_unread(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
) -> bool {
    body_unread(masked, spans, start, 0)
}

/// The most substitutions inside substitutions [`body_unread`] follows.
const MAX_NESTING: usize = 4;

fn body_unread(
    masked: &[char],
    spans: &[ShellCommandSubstitution],
    start: usize,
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
        depth < MAX_NESTING && body_unread(body, &inner, 0, depth + 1)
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
        let words: Vec<String> = words
            .iter()
            .map(|word| word.replace(['"', '\'', '\\'], ""))
            .skip_while(|word| listed(LEADING_WORDS, word))
            .skip_while(|word| {
                word.split_once('=')
                    .is_some_and(|(name, _)| assignment_name(name))
            })
            .collect();
        command_unread(&words)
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
