//! `gh run view $(gh run list --limit 1 --json databaseId --jq
//! '.[0].databaseId') --log-failed` hands one GitHub command the id another
//! one looks up. The lookup keeps one numeric field of one listed item, so it
//! prints digits, `null` when the list is empty, or nothing when the call
//! fails. It is a value producer like `date`: its value is written as a fixed
//! numeric stand-in and the outer command is judged on its words.
//!
//! Only this lookup is recognised: `gh run list`, `gh pr list` or `gh issue
//! list` with list filters that take a plain value, `--json` naming exactly
//! the item's numeric id field (`databaseId` for a run, `number` for a pull
//! request or an issue), and a quoted `--jq` / `-q` expression `.[N].field`
//! for that same field. A second output option, `--web`, a search query or a
//! value holding a quote, a `$` or a pattern character keeps the substitution
//! opaque.
//!
//! A longer lookup, with a filter, a pipe or `gh api`, counts as well when
//! everything it can print is an id ([`printed`]).
//!
//! The value is read as the first operand of `gh <noun> <verb>`, as a word of
//! its own. There every value the lookup can print is an id: digits
//! name a run, a pull request or an issue as the stand-in does, `null` names
//! one that does not exist, and no word leaves `gh` to pick the item itself,
//! the same verb on the same kind of item. `--job` and `--commit` of `gh run
//! view` and `gh run list` take an id in the same way, and both commands only
//! read. `for id in $(...)` hands the ids on one at a time, so there each
//! command that uses the name has to be `gh`, `echo` or `printf` ([`loops`]).
//! Anywhere else, another option's value or a word glued to other text, the digits could mean something the stand-in
//! does not, so the substitution stays opaque. The inner command is judged as
//! a command of its own by the caller before the projection is used.

use crate::shell_structure::ShellCommandSubstitution;

#[path = "chain_literals_gh_printed.rs"]
pub(super) mod printed;

#[path = "chain_literals_gh_loops.rs"]
mod loops;

/// Stand-in for the id a lookup prints.
pub(super) const ID_VALUE: &str = "987654321";

const MAX_BODY_CHARS: usize = 256;

/// The stand-in for `body` when it is a `gh` list lookup that prints one id.
pub(super) fn stand_in(body: &str) -> Option<&'static str> {
    if printed::prints_ids(body) {
        return Some(ID_VALUE);
    }
    if body.len() > MAX_BODY_CHARS {
        return None;
    }
    let words: Vec<&str> = body.split(' ').filter(|word| !word.is_empty()).collect();
    let (field, filters, flags): (&str, &[&str], &[&str]) = match words.as_slice() {
        ["gh", "run", "list", ..] => (
            "databaseId",
            &[
                "-b",
                "--branch",
                "-c",
                "--commit",
                "--created",
                "-e",
                "--event",
                "-L",
                "--limit",
                "-s",
                "--status",
                "-u",
                "--user",
                "-w",
                "--workflow",
                "-R",
                "--repo",
            ],
            &["-a", "--all"],
        ),
        ["gh", "pr", "list", ..] => (
            "number",
            &[
                "-a",
                "--assignee",
                "-A",
                "--author",
                "-B",
                "--base",
                "-H",
                "--head",
                "-l",
                "--label",
                "-L",
                "--limit",
                "-s",
                "--state",
                "--app",
                "-R",
                "--repo",
            ],
            &["-d", "--draft"],
        ),
        ["gh", "issue", "list", ..] => (
            "number",
            &[
                "-a",
                "--assignee",
                "-A",
                "--author",
                "-l",
                "--label",
                "-L",
                "--limit",
                "--mention",
                "-m",
                "--milestone",
                "-s",
                "--state",
                "--app",
                "-R",
                "--repo",
            ],
            &[],
        ),
        _ => return None,
    };
    let (mut json, mut jq) = (false, false);
    let mut index = 3;
    while index < words.len() {
        let word = words[index];
        index += 1;
        let (option, attached) = match word.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option, Some(value)),
            _ => (word, None),
        };
        if attached.is_none() && flags.contains(&option) {
            continue;
        }
        let value = match attached {
            Some(value) => value,
            None => {
                let value = *words.get(index)?;
                index += 1;
                value
            }
        };
        match option {
            "--json" if !json && value == field => json = true,
            "--jq" | "-q" if !jq && attached.is_none() && projects(value, field) => jq = true,
            _ if filters.contains(&option) && plain(value) => {}
            _ => return None,
        }
    }
    (json && jq).then_some(ID_VALUE)
}

/// `'.[N].field'` or `".[N].field"`: one item's field and nothing else.
fn projects(word: &str, field: &str) -> bool {
    let Some(expression) = ['\'', '"']
        .into_iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote))
    else {
        return false;
    };
    expression
        .strip_prefix(".[")
        .and_then(|rest| rest.split_once("]."))
        .is_some_and(|(item, name)| {
            !item.is_empty() && item.bytes().all(|byte| byte.is_ascii_digit()) && name == field
        })
}

/// A filter value with no quote, expansion, pattern or option meaning.
fn plain(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '-' | ','))
}

/// Whether `substitution` is a word of its own that is read as an id: the
/// first operand of `gh <noun> <verb>`, the job or commit of a `gh run` read,
/// or the list of a loop over ids.
pub(super) fn id_slot(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let Some(segment) = super::git_value::command_before(chars, spans, substitution.start) else {
        return false;
    };
    let quoted = substitution.start > 0 && chars[substitution.start - 1] == '"';
    let head = if quoted {
        if chars.get(substitution.end) != Some(&'"') {
            return false;
        }
        match segment.strip_suffix('"') {
            Some(head) => head,
            None => return false,
        }
    } else {
        segment.as_str()
    };
    if !head.ends_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let after = chars.get(substitution.end + usize::from(quoted));
    if !after.is_none_or(|c| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | ')')) {
        return false;
    }
    let words: Vec<&str> = head.split_ascii_whitespace().collect();
    let plain_text = !head.contains(['"', '\'', '\\', '<', '>', '$']);
    match words.as_slice() {
        ["for", name, "in"] => {
            return !quoted && loops::ids_only_reach_gh(chars, spans, substitution, name)
        }
        ["gh", "run", "view" | "list", .., "--job" | "-j" | "--commit" | "-c"] => {
            return plain_text
        }
        _ => {}
    }
    matches!(
        words.as_slice(),
        ["gh", "run" | "pr" | "issue", verb]
            // An option such as `--repo` takes a value of its own, not the id.
            if !verb.starts_with('-')
                && !verb.is_empty()
                && verb.chars().all(|c| c.is_ascii_lowercase() || c == '-')
    )
}

#[cfg(test)]
#[path = "chain_literals_gh_id_tests.rs"]
mod tests;
