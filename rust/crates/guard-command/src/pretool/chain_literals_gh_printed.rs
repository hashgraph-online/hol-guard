//! Whether a `gh` lookup prints nothing but ids GitHub assigned.
//!
//! `gh api repos/o/r/actions/jobs/$id/logs` splits an unquoted value into
//! words of its own, so a value with a blank in it could hand `gh` an option.
//! A run id, a pull request number or a commit hash has no blank and does not
//! start with `-`, so it stays part of the word whatever the lookup found.
//!
//! The lookup is `gh run`, `gh pr` or `gh issue` with `list` or `view` and
//! `--json`, or `gh api` on a collection whose ids GitHub assigns. Contents
//! of a file and the payload of a deployment or an event are text someone
//! else wrote, so those endpoints are not read. Its `--jq` expression has to
//! end in one id field, and nothing in it may build a value: no string, no
//! object, no variable and no list of two results. Text inside `select(...)`
//! only picks items and prints nothing. A failed `gh api` call prints GitHub's
//! error message instead, whose words `gh` reads as operands it does not take.

use super::super::line_number;

const MAX_BODY_CHARS: usize = 512;

/// Fields that hold an id: digits, or the hash of a commit.
const ID_FIELDS: &str = "baseRefOid check_suite_id databaseId headRefOid headSha head_sha id \
    merge_commit_sha number oid run_id sha workflow_id";
/// Collections of `repos/OWNER/NAME/` whose items carry no nested document of
/// someone else's making.
const COLLECTIONS: &str = "actions branches check-runs check-suites commits issues pulls releases";
/// Options of the list and view commands that take a value and only filter.
const FILTERS: &str = "-A -B -H -L -R -S -b -c -e -j -l -s -u -w --author --base --branch \
    --commit --created --event --head --job --label --limit --milestone --repo --search --state \
    --status --user --workflow";
const FLAGS: &str = "--all --draft";
/// jq functions that only pick or order what they are given.
const PICKS: &str = "first last map max_by min_by reverse select sort_by unique_by";

fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|entry| entry == word)
}

/// Whether every word `body` can print is one id.
pub(in super::super) fn prints_ids(body: &str) -> bool {
    if body.len() > MAX_BODY_CHARS {
        return false;
    }
    // Dropping the errors leaves the printed value as it is.
    let Some(stages) = line_number::stages(&body.replace(" 2>/dev/null", "")) else {
        return false;
    };
    let Some((lookup, filters)) = stages.split_first() else {
        return false;
    };
    let words: Vec<&str> = lookup.iter().map(String::as_str).collect();
    let expression = match words.as_slice() {
        ["gh", "run" | "pr" | "issue", "list" | "view", rest @ ..] => stored(rest),
        ["gh", "api", rest @ ..] => requested(rest),
        _ => None,
    };
    expression.is_some_and(ids_only) && filters.iter().all(|stage| keeps_lines(stage))
}

/// The expression of a list or view command that prints JSON fields.
fn stored<'a>(words: &[&'a str]) -> Option<&'a str> {
    let (mut json, mut expression) = (false, None);
    let mut words = words.iter();
    while let Some(&word) = words.next() {
        if !word.starts_with('-') {
            // A URL or `HOST/OWNER/NAME` asks another server. Its answer is
            // not an id GitHub assigned.
            if word.contains("://") || word.matches('/').count() > 1 {
                return None;
            }
            continue;
        }
        if listed(FLAGS, word) {
            continue;
        }
        let (option, value) = match word.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option, value),
            _ => (word, *words.next()?),
        };
        if value.starts_with('-') {
            return None;
        }
        match option {
            "--json" if !json => json = true,
            // `HOST/OWNER/NAME` asks another server, whose ids are its own.
            "--repo" | "-R" if value.matches('/').count() != 1 => return None,
            "--jq" | "-q" if expression.is_none() => expression = Some(value),
            _ if listed(FILTERS, option) => {}
            _ => return None,
        }
    }
    expression.filter(|_| json)
}

/// The expression of a plain `gh api` read of one repository collection.
fn requested<'a>(words: &[&'a str]) -> Option<&'a str> {
    let (mut endpoint, mut expression) = (None, None);
    let mut words = words.iter();
    while let Some(&word) = words.next() {
        match word {
            "--paginate" | "--allow-escape-sequences" => {}
            "--jq" | "-q" if expression.is_none() => expression = Some(*words.next()?),
            _ if word.starts_with('-') || endpoint.is_some() => return None,
            _ => endpoint = Some(word),
        }
    }
    let path = endpoint?.split('?').next()?;
    let mut parts = path.trim_start_matches('/').split('/');
    let known = parts.next() == Some("repos")
        && parts.next().is_some_and(plain_segment)
        && parts.next().is_some_and(plain_segment)
        && parts.next().is_some_and(|name| listed(COLLECTIONS, name))
        && parts.all(plain_segment);
    expression.filter(|_| known)
}

/// A path segment the API does not fold into another collection. `.`, `..`
/// and percent-escapes can name a document this proof excludes.
fn plain_segment(segment: &str) -> bool {
    !segment.is_empty() && segment != "." && segment != ".." && !segment.contains(['%', '\\'])
}

/// `head`, `tail`, `sort` and `uniq`, which keep or drop whole lines.
fn keeps_lines(stage: &[String]) -> bool {
    let words: Vec<&str> = stage.iter().map(String::as_str).collect();
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match words.as_slice() {
        ["head" | "tail" | "uniq"] => true,
        ["head" | "tail", "-n", count] => digits(count),
        ["head" | "tail", count] => count
            .strip_prefix("-n")
            .or_else(|| count.strip_prefix('-'))
            .is_some_and(digits),
        ["sort", options @ ..] => options
            .iter()
            .all(|word| listed("-n -r -u -nr -rn -un -nu -ru -ur", word)),
        _ => false,
    }
}

/// Whether a jq expression prints one id field of each item it picks, or
/// `null`, and nothing else.
fn ids_only(expression: &str) -> bool {
    let Some(text) = without_selections(expression) else {
        return false;
    };
    let text = text.trim();
    let text = text.strip_suffix("// empty").unwrap_or(text).trim_end();
    let plain = text.char_indices().all(|(at, c)| match c {
        // An index counted from the end.
        '-' => text[..at].ends_with('['),
        '.' => !text[..at].ends_with('.'),
        _ => c.is_ascii_alphanumeric() || matches!(c, '_' | '[' | ']' | '(' | ')' | '|' | ' '),
    });
    plain && names_known(text) && balanced(text) && ends_in_id(text)
}

/// `[.jobs[] | select(...) | .id][0]`, `[...] | first` or a path that ends in
/// an id field.
fn ends_in_id(text: &str) -> bool {
    let text = text.trim();
    let picked = text
        .strip_suffix("| first")
        .or_else(|| text.strip_suffix("| last"))
        .or_else(|| {
            let (list, index) = text.strip_suffix(']')?.rsplit_once('[')?;
            let digits = index.strip_prefix('-').unwrap_or(index);
            let list = list.trim_end();
            (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| list.strip_suffix("| .").unwrap_or(list))
        })
        .map(str::trim_end);
    if let Some(list) = picked {
        // One list, not `[.name] | [.id]`, whose first bracket closes early.
        return list
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|inner| balanced(inner) && ends_in_id(inner));
    }
    text.rsplit_once('.')
        .is_some_and(|(_, field)| listed(ID_FIELDS, field))
}

/// Whether each bracket closes the one opened last.
fn balanced(text: &str) -> bool {
    let mut open = Vec::new();
    text.chars().all(|c| match c {
        '(' | '[' => {
            open.push(c);
            true
        }
        ')' => open.pop() == Some('('),
        ']' => open.pop() == Some('['),
        _ => true,
    }) && open.is_empty()
}

/// Whether every name that is not a field is a function that only picks.
fn names_known(text: &str) -> bool {
    let mut start = 0;
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .all(|name| {
            let field = text[..start].ends_with('.');
            start += name.len() + 1;
            field
                || name.is_empty()
                || listed(PICKS, name)
                || name.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// `expression` with what each `select(...)` tests taken out.
fn without_selections(expression: &str) -> Option<String> {
    const OPENING: &str = "select(";
    let mut out = String::with_capacity(expression.len());
    let mut rest = expression;
    while let Some(at) = rest.find(OPENING) {
        out.push_str(&rest[..at]);
        out.push_str("select");
        rest = &rest[at + OPENING.len()..];
        let (mut depth, mut quoted, mut close) = (1usize, false, None);
        for (at, c) in rest.char_indices() {
            match c {
                // `"\(...)"` runs an expression of its own inside the string.
                '\\' => return None,
                '"' => quoted = !quoted,
                '(' if !quoted => depth += 1,
                ')' if !quoted => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                close = Some(at);
                break;
            }
        }
        rest = &rest[close? + 1..];
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
#[path = "chain_literals_gh_printed_tests.rs"]
mod tests;
