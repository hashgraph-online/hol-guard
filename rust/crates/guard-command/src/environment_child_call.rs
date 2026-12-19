//! Whether `env=os.environ` in prompt text hands the environment to a child
//! process, which shows nothing, or to something that prints it.
//!
//! The proof reads the text as it was written, with its backslashes, so an
//! escaped quote (`\"`) and a path that ends in a slash (`"/tmp/"`) stay
//! distinct. Callers must run it before turning backslashes into slashes.

use std::borrow::Cow;
use std::sync::LazyLock;

/// Calls that start a child process and take its environment as `env=`, by
/// the module that holds them. A bare name such as `run` could be any
/// function, so a call counts only through its module.
const CHILD_PROCESS_CALLEES: [(&str, &[&str]); 3] = [
    (
        "subprocess",
        &["run", "popen", "call", "check_call", "check_output"],
    ),
    ("os", &["execve", "execvpe", "spawnve", "spawnvpe"]),
    (
        "asyncio",
        &["create_subprocess_exec", "create_subprocess_shell"],
    ),
];

/// Python's escapes of any kind: a JSON string's `\n` or `\"`, or a
/// backslash that continues a line.
static ESCAPE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?s)\\.").expect("bounded escape pattern"));

/// A plain `import a, b.c` statement, which binds each module to its own name.
static IMPORT_LIST: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\bimport[ \t]+[\w.]+(?:[ \t]*,[ \t]*[\w.]+)*")
        .expect("bounded import pattern")
});

/// Text that may bind a child-process module, or one of its calls, to
/// something else, which could then print what it is given:
/// `import json as subprocess`, `subprocess = types`, `def f(os): ...`,
/// `subprocess.run = print`, `setattr(...)`, `sys.modules`, a local
/// `subprocess.py` or `PYTHONPATH` that shadows the module, and the like.
static REBINDING: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?i)(?:^|[^\w.$])\*{0,2}\s*(?:subprocess|os|asyncio)",
        r"(?:\s*(?:[,)\]:]|(?:[-+*/%&|^@<>]|//|\*\*|<<|>>)?=(?:[^=]|$))|\s+(?:in|as)\b)",
        r"|\b(?:as|def|class|for|global|nonlocal|del|lambda)\s+\(?\s*(?:subprocess|os|asyncio)\b",
        r"|\bfrom\s+[\w.]+\s+import\s*(?:\*|\([\w\s,]*?\b(?:subprocess|os|asyncio)\b|[\w \t,]*?\b(?:subprocess|os|asyncio)\b)",
        r"|\b(?:subprocess|os|asyncio)\s*\.\s*\w+\s*(?:[-+*/%&|^@]|//|\*\*|<<|>>)?=(?:[^=]|$)",
        r"|\.\s*(?:run|popen|call|check_call|check_output|execve|execvpe|spawnve|spawnvpe|create_subprocess_exec|create_subprocess_shell)\s*(?:[-+*/%&|^@]|//|\*\*|<<|>>)?=(?:[^=]|$)",
        r"|\b(?:setattr|delattr|globals|locals|vars|exec|eval|compile|__import__)\s*\(",
        r"|\b(?:builtins|importlib|mock|monkeypatch|pythonpath|sitecustomize|usercustomize)\b",
        r"|\bpatch\s*[.(]|\bsys\s*\.\s*(?:modules|path|meta_path)\b|\.pth\b",
        r"|\b(?:subprocess|asyncio)\.py\b",
    ))
    .expect("bounded rebinding pattern")
});

/// A double-underscore name, which reaches past the module's plain calls.
static DUNDER: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"__\w*?__").expect("bounded dunder pattern"));

/// The whole environment handed to a child process as its `env=` keyword argument,
/// alone, copied or spread with more settings: `env=os.environ`,
/// `env=os.environ.copy()`, `env={**os.environ, "SEED": "0"}`. The child gets
/// what the parent already has and nothing is shown; what the child runs is
/// screened on its own. Any other spread, such as `print({**os.environ})` or
/// an `env = {**os.environ}` assignment printed later, stays a dump.
static CHILD_ENVIRONMENT: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)([(,]\s*)env\s*=\s*(?:\{\s*\*\*\s*os\.environ\s*(?:,|\})|os\.environ(?:\s*\.\s*copy\s*\(\s*\))?\s*(?:,|\)))",
    )
    .expect("bounded child environment pattern")
});

/// `text` with each whole environment handed to a child process cut down to
/// a bare `env=`, so it no longer reads as a dump. `text` must still hold its
/// backslashes.
pub fn without_child_environment(text: &str) -> Cow<'_, str> {
    if !CHILD_ENVIRONMENT.is_match(text) || may_rebind_child_process(text) {
        return Cow::Borrowed(text);
    }
    CHILD_ENVIRONMENT.replace_all(text, |captures: &regex::Captures<'_>| {
        let lead = captures.get(1).map_or(0..0, |lead| lead.range());
        let before = &text[..lead.start + 1];
        if child_process_call(before) || quoted_child_process_call(before) {
            format!("{}env=", &text[lead])
        } else {
            captures[0].to_owned()
        }
    })
}

/// Whether the innermost call still open at the end of `before` starts a
/// child process. `print(dict(env=os.environ))` passes the environment to
/// `dict` and prints it, so it is not one. Brackets are read twice, once
/// reading strings, escapes and `#` comments and once as bare brackets, and
/// both readings must find the same call open with no string left open, so a
/// quoted or commented bracket cannot fake or hide a call.
fn child_process_call(before: &str) -> bool {
    let Some(open) = innermost_call(before, true) else {
        return false;
    };
    innermost_call(before, false) == Some(open) && child_process_callee(before[..open].trim_end())
}

/// The same proof for code carried inside one string: a shell `-c '...'`
/// body or an item of a JSON list of commands. The text's first quote must
/// open that body right after `-c`, or open the list's first item right
/// after `[`; each earlier item must close and be followed by `, "`. The body
/// or item still open at the end of `before` is the code. A single-quoted
/// shell body has no escapes; a double-quoted one is read with its JSON
/// escapes undone.
fn quoted_child_process_call(before: &str) -> bool {
    let Some(start) = before.find(['\'', '"', '`']) else {
        return false;
    };
    let quote = before.as_bytes()[start];
    let head = before[..start].trim_end();
    let shell_body = head
        .strip_suffix("-c")
        .is_some_and(|rest| rest.is_empty() || rest.ends_with(char::is_whitespace));
    let opened = match quote {
        b'\'' => shell_body,
        b'"' => shell_body || head.ends_with('['),
        _ => false,
    };
    let body = &before[start + 1..];
    if !opened {
        return false;
    }
    if quote == b'\'' {
        return !body.contains('\'') && child_process_call(body);
    }
    open_item(body, head.ends_with('[') && !shell_body)
        .and_then(unescaped)
        .is_some_and(|code| child_process_call(&code))
}

/// The double-quoted string still open at the end of `body`, which starts
/// just inside an opening quote. In a JSON list, closed items may come first,
/// each followed by a comma and the next item's quote.
fn open_item(mut body: &str, json_list: bool) -> Option<&str> {
    const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    loop {
        let Some(close) = string_end(body) else {
            return Some(body);
        };
        if !json_list {
            return None;
        }
        let next = body[close + 1..]
            .trim_start_matches(SPACE)
            .strip_prefix(',')?;
        body = next.trim_start_matches(SPACE).strip_prefix('"')?;
    }
}

/// Where the double-quoted string whose body starts `body` closes.
fn string_end(body: &str) -> Option<usize> {
    let mut escaped = false;
    for (index, character) in body.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return Some(index),
            _ => {}
        }
    }
    None
}

/// A double-quoted string's body with its escapes undone, or None when the
/// string closes or ends on a lone backslash.
fn unescaped(body: &str) -> Option<String> {
    let mut code = String::with_capacity(body.len());
    let mut characters = body.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => return None,
            '\\' => code.push(match characters.next()? {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            }),
            _ => code.push(character),
        }
    }
    Some(code)
}

/// The index of the innermost `(` still open at the end of `before`. With
/// `syntax` set, quoted text, a backslash-escaped character and a `#` comment
/// are skipped. None when the innermost open bracket is not a call, or, when
/// reading syntax, a string or escape is left open.
fn innermost_call(before: &str, syntax: bool) -> Option<usize> {
    let mut open: Vec<(char, usize)> = Vec::new();
    let mut quote: Option<char> = None;
    let (mut escaped, mut comment) = (false, false);
    for (index, character) in before.char_indices() {
        if syntax {
            if escaped {
                escaped = false;
                continue;
            }
            if comment {
                comment = character != '\n';
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if let Some(q) = quote {
                if character == q {
                    quote = None;
                }
                continue;
            }
            match character {
                '\'' | '"' | '`' => {
                    quote = Some(character);
                    continue;
                }
                '#' => {
                    comment = true;
                    continue;
                }
                _ => {}
            }
        }
        match character {
            '(' | '[' | '{' => open.push((character, index)),
            ')' | ']' | '}' => {
                open.pop();
            }
            _ => {}
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    match open.last() {
        Some(&('(', index)) => Some(index),
        _ => None,
    }
}

/// Whether anything in `text` may bind a child-process module or call to
/// something else. Python folds lookalike letters into an identifier, so
/// text that is not ASCII, or that spells a character as `\u`, stays unproven.
/// Escapes are read as spaces, so `\nos = x` still binds `os`.
fn may_rebind_child_process(text: &str) -> bool {
    if !text.is_ascii() || text.contains("\\u") || text.contains("\\x") {
        return true;
    }
    let code = ESCAPE.replace_all(text, " ");
    if DUNDER
        .find_iter(&code)
        .any(|name| !matches!(name.as_str(), "__name__" | "__main__" | "__file__"))
    {
        return true;
    }
    REBINDING.is_match(&IMPORT_LIST.replace_all(&code, " "))
}

/// Whether `callee`, the text before a call's `(`, is a known child-process
/// call reached through its module, such as `subprocess.run`. The module
/// must be a whole name of its own, so `tool.subprocess.run` and
/// `使用subprocess.run` are not it.
fn child_process_callee(callee: &str) -> bool {
    let Some((qualifier, name)) = callee.rsplit_once('.') else {
        return false;
    };
    let qualifier = qualifier.trim_end();
    let start = qualifier
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_' || *c == '$'))
        .map_or(0, |(found, c)| found + c.len_utf8());
    if qualifier[..start].trim_end().ends_with('.') {
        return false;
    }
    let (module, name) = (&qualifier[start..], name.trim_start());
    CHILD_PROCESS_CALLEES.iter().any(|(known, calls)| {
        known.eq_ignore_ascii_case(module)
            && calls.iter().any(|call| call.eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
#[path = "environment_child_call_tests.rs"]
mod tests;
