//! Process-environment secret reads, including bounded local interpreter files.

use crate::hook_adapter_pytext::{compile_fancy, py_strip};
use crate::runtime_read_paths::{
    canonicalize_text, read_small_runtime_text_file, resolved_runtime_path, runtime_read_roots,
};
use crate::sfrs_gh_bindings::py_pattern;
use crate::sfrs_shell_tokens::{
    iter_shell_command_segments, shell_segment_primary_command, split_shell_parts,
};
use fancy_regex::Regex;
use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

const INVALID: &str = "native_context_component_invalid";
static SENSITIVE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    compile_fancy(
        r"(?i)(?:^|[_-])(?:api[_-]?key|auth|credential|credentials|key|password|private[_-]?key|secret|token)(?:[_-]|$)",
    )
});
static ENV_EXPANSION: LazyLock<Regex> = LazyLock::new(|| {
    compile_fancy(
        r"(?<!\\)\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)[^}]*\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))",
    )
});
static ENV_LOOKUPS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
    r#"(?i)os\.environ\s*\[\s*['"](?P<name>[^'"]+)['"]\s*\]"#,
    r"(?i)os\.environ\s*\[\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\]",
    r#"(?i)os\.environ\.get\(\s*['"](?P<name>[^'"]+)['"]"#,
    r#"(?i)os\.getenv\(\s*['"](?P<name>[^'"]+)['"]"#,
    r#"process\.env(?:\.\s*(?P<dot>[A-Za-z_][A-Za-z0-9_]*)|\[\s*['"](?P<bracket>[^'"]+)['"]\s*\])"#,
    r#"ENV\[\s*['"](?P<name>[^'"]+)['"]\s*\]"#,
    r#"(?i)System\.getenv\(\s*['"](?P<name>[^'"]+)['"]\s*\)"#,
].into_iter().map(compile_python_pattern).collect()
});
static ENV_DUMPS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"\bos\.environ\b(?!\s*(?:\[|\.get\b|\.setdefault\b))",
        r"\bos\.environ\s*\.\s*(?:items|keys|values|copy|update)\s*\(",
        r"\bprocess\.env\b(?!\s*[.\[])",
        r#"\bprocess\.env\s*\[\s*(?!['"])"#,
    ]
    .into_iter()
    .map(compile_python_pattern)
    .collect()
});
/// What follows `process.env` in a dotted read of one port variable, such as
/// `PORT` or `DEV_PORT`, on text that has already been lowercased and had
/// backslashes turned into slashes. A slash, a backslash, or a non-ASCII
/// character continues the identifier: `PORT\u005fTOKEN` arrives as
/// `port/u005ftoken`, and `PORTé` is still one name. Those reads stay reviewed.
static PORT_MEMBER: LazyLock<Regex> =
    LazyLock::new(|| compile_fancy(r"^\s*\.\s*(?:[a-z0-9]+_)*port(?![a-z0-9_$/\\]|[^\x00-\x7f])"));
static PYTHON_NAME: LazyLock<Regex> =
    LazyLock::new(|| compile_fancy(r"^pythonw?(?:\d+(?:\.\d+)*)?(?:\.exe)?$"));
static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| compile_fancy(r"^[A-Za-z_][A-Za-z0-9_]*=.*"));

fn matches(pattern: &Regex, text: &str) -> Result<bool, &'static str> {
    pattern.is_match(text).map_err(|_| INVALID)
}
fn compile_python_pattern(pattern: &str) -> Regex {
    let mut pattern = py_pattern(pattern);
    if pattern.starts_with("(?i)") {
        pattern = pattern
            .replace("environ", r"env[i\u{0130}\u{0131}]ron")
            .replace("[A-Za-z_]", r"[A-Za-z_\u{0130}\u{0131}]")
            .replace("[A-Za-z0-9_]", r"[A-Za-z0-9_\u{0130}\u{0131}]");
    }
    compile_fancy(&pattern)
}
fn sensitive_name(name: &str) -> Result<bool, &'static str> {
    // Python IGNORECASE also folds dotted and dotless I to ASCII i. Rust's
    // Unicode simple folding already covers Python's Kelvin sign and long s.
    let name = py_strip(name);
    if name.contains('\u{0130}') || name.contains('\u{0131}') {
        matches(
            &SENSITIVE_NAME,
            &name.replace(['\u{0130}', '\u{0131}'], "i"),
        )
    } else {
        matches(&SENSITIVE_NAME, name)
    }
}
/// Whether `text` runs `printenv` in a way that could print a secret: with no
/// variable named, with an option, or naming a credential-like variable.
/// `printenv PATH HOME` prints only the values asked for.
pub fn printenv_may_print_secret(text: &str) -> bool {
    text.match_indices("printenv").any(|(start, _)| {
        let mut names = text[start + "printenv".len()..]
            .split([';', '&', '|', '>', '<', '\n', ')', '`'])
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .peekable();
        names.peek().is_none()
            || names.any(|name| {
                !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    || sensitive_name(name).unwrap_or(true)
            })
    })
}

/// Lowercased `text` with each dotted read of a port variable
/// (`process.env.PORT`, `process.env.DEV_PORT`) blanked. A port variable
/// holds a port number, which a dev server reads to choose where to listen:
/// it names no secret, and the `.env` inside it is no dotenv file. The whole
/// object, a computed key and every other variable are left in place.
pub fn without_node_port_reads(text: &str) -> Cow<'_, str> {
    let mut kept = String::new();
    let mut copied = 0;
    for (start, found) in text.match_indices("process.env") {
        let read = start + found.len();
        if let Ok(Some(member)) = PORT_MEMBER.find(&text[read..]) {
            kept.push_str(&text[copied..start]);
            kept.push(' ');
            copied = read + member.end();
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    kept.push_str(&text[copied..]);
    Cow::Owned(kept)
}
fn script_reads_secrets(script: &str) -> Result<bool, &'static str> {
    for pattern in ENV_DUMPS.iter() {
        if matches(pattern, script)? {
            return Ok(true);
        }
    }
    for captures in ENV_EXPANSION.captures_iter(script) {
        let captures = captures.map_err(|_| INVALID)?;
        if sensitive_name(
            captures
                .name("braced")
                .or_else(|| captures.name("plain"))
                .map_or("", |value| value.as_str()),
        )? {
            return Ok(true);
        }
    }
    for pattern in ENV_LOOKUPS.iter() {
        for captures in pattern.captures_iter(script) {
            let captures = captures.map_err(|_| INVALID)?;
            for name in ["name", "dot", "bracket"] {
                if let Some(value) = captures.name(name) {
                    if sensitive_name(value.as_str())? {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}
/// One use of a single process-environment variable named by a literal:
/// `os.environ['PAGER']`, `os.environ.get('HOME')`, `os.environ.pop('LESS')`,
/// `os.environ.setdefault('TERM', ...)`, `os.getenv('LANG')`,
/// `process.env['NODE_ENV']` or `process.env.NODE_ENV`. Text arrives
/// lowercased with backslashes turned into slashes, so an escaped quote reads
/// `/"`, and an escaped line break or tab right before the use reads `/n`,
/// `/r` or `/t`, so `/nos.environ['PAGER']` is still a use. A dotted member
/// continued by a slash or a non-ASCII character is a longer, escaped name
/// and is not matched. A key literal must be the whole first argument, so a
/// computed key such as `get('GITHUB' + '_TOKEN')` is not a use, and nothing
/// invoked (`process.env.valueOf()`) is a variable.
static NAMED_ENVIRONMENT_USE: LazyLock<Regex> = LazyLock::new(|| {
    compile_fancy(
        r#"(?i)(?:\b|(?<=/[nrt]))os\.environb?\s*(?:\[\s*b?/?['"](?P<sub>[a-z_][a-z0-9_]*)/?['"]\s*\](?!(?:\s|/\*(?s:.*?)\*/|//[^\n]*\n|#[^\n]*\n)*(?:\(|\?\.|`))|\.\s*(?:get|pop|setdefault)\s*\(\s*b?/?['"](?P<call>[a-z_][a-z0-9_]*)/?['"](?=\s*[,)]))|(?:\b|(?<=/[nrt]))os\.getenv\s*\(\s*/?['"](?P<getenv>[a-z_][a-z0-9_]*)/?['"](?=\s*[,)])|(?:\b|(?<=/[nrt]))process\.env\s*(?:\[\s*/?['"](?P<bracket>[a-z_][a-z0-9_]*)/?['"]\s*\](?!(?:\s|/\*(?s:.*?)\*/|//[^\n]*\n|#[^\n]*\n)*(?:\(|\?\.|`))|\.\s*(?P<dot>[a-z_][a-z0-9_]*)(?![a-z0-9_$/.]|[^\x00-\x7f]|(?:\s|/\*(?s:.*?)\*/|//[^\n]*\n|#[^\n]*\n)*(?:\(|\?\.|`)))"#,
    )
});

/// `text` with each use of one named, non-credential environment variable
/// blanked, for screening prompt text. A prompt that sets `PAGER` or prints
/// `os.environ['HOME']` asks for no secret, while `os.environ` on its own, a
/// dump such as `os.environ.items()`, a computed key and a credential-like
/// name (`GITHUB_TOKEN`, `API_KEY`) stay in place. Nothing is blanked when a
/// name cannot be checked.
pub fn without_named_environment_uses(text: &str) -> Cow<'_, str> {
    let passed = CHILD_ENVIRONMENT.replace_all(text, |captures: &regex::Captures<'_>| {
        let lead = captures.get(1).map_or(0..0, |lead| lead.range());
        if child_process_call(&text[..lead.start + 1]) {
            format!("{}env=", &text[lead])
        } else {
            captures[0].to_owned()
        }
    });
    let text = match passed {
        Cow::Borrowed(_) => Cow::Borrowed(text),
        Cow::Owned(passed) => Cow::Owned(passed),
    };
    let blanked = match blank_named_uses(&text) {
        Cow::Borrowed(_) => None,
        Cow::Owned(blanked) => Some(blanked),
    };
    blanked.map_or(text, Cow::Owned)
}

/// Calls that start a child process and take its environment as `env=`.
const CHILD_PROCESS_CALLEES: [&str; 11] = [
    "run",
    "popen",
    "call",
    "check_call",
    "check_output",
    "create_subprocess_exec",
    "create_subprocess_shell",
    "execve",
    "execvpe",
    "spawnve",
    "spawnvpe",
];

/// Whether the innermost call still open at the end of `before` starts a
/// child process. `print(dict(env=os.environ))` passes the environment to
/// `dict` and prints it, so it is not one. Brackets are first read as
/// syntax over the whole text to find the call. Quotes are then read as
/// text from the call's own name onward, and that reading must find the
/// same call open with no string left open, so a quoted bracket cannot fake
/// or hide a call. Starting at the name keeps an apostrophe in earlier prose
/// or the shell quotes around a `python3 -c` body from counting as an open
/// string. An escaped quote is read both as a quote and as text, and both
/// readings must agree, so `"run(/""` in a string is no call.
fn child_process_call(before: &str) -> bool {
    let Some(open) = innermost_call(before, false) else {
        return false;
    };
    let callee = before[..open].trim_end();
    if !child_process_callee(callee) {
        return false;
    }
    let name = callee_start(callee);
    let from_name = &before[name..];
    innermost_call(from_name, true) == Some(open - name)
        && innermost_call(&without_escaped_quotes(from_name), true) == Some(open - name)
}

/// `text` with each escaped quote replaced by `__`, keeping byte offsets.
fn without_escaped_quotes(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if matches!(character, '/' | '\\') && matches!(characters.peek(), Some('\'' | '"' | '`')) {
            characters.next();
            plain.push_str("__");
        } else {
            plain.push(character);
        }
    }
    plain
}

/// The index of the innermost `(` still open at the end of `before`,
/// reading quoted text as text when `quotes` is set. None when the innermost
/// open bracket is not a call, or, when reading quotes, a string is open.
fn innermost_call(before: &str, quotes: bool) -> Option<usize> {
    let mut open: Vec<(char, usize)> = Vec::new();
    let mut quote: Option<char> = None;
    for (index, character) in before.char_indices() {
        match (quote, character) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') if quotes => quote = Some(character),
            (None, '(' | '[' | '{') => open.push((character, index)),
            (None, ')' | ']' | '}') => {
                open.pop();
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return None;
    }
    match open.last() {
        Some(&('(', index)) => Some(index),
        _ => None,
    }
}

/// Where `callee`'s last identifier starts; `使用run` is one name.
fn callee_start(callee: &str) -> usize {
    callee
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_' || *c == '$'))
        .map_or(0, |(found, c)| found + c.len_utf8())
}

/// Whether `callee`, the text before a call's `(`, ends in a known
/// child-process call, so `使用run` is not `run`.
fn child_process_callee(callee: &str) -> bool {
    let name = &callee[callee_start(callee)..];
    CHILD_PROCESS_CALLEES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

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

fn blank_named_uses(text: &str) -> Cow<'_, str> {
    let mut kept = String::new();
    let mut copied = 0;
    for found in NAMED_ENVIRONMENT_USE.captures_iter(text) {
        let Ok(captures) = found else {
            return Cow::Borrowed(text);
        };
        let name = ["sub", "call", "getenv", "bracket", "dot"]
            .iter()
            .find_map(|group| captures.name(group))
            .map_or("", |name| name.as_str());
        if name.is_empty() || prompt_credential_name(name) || sensitive_name(name).unwrap_or(true) {
            continue;
        }
        let Some(whole) = captures.get(0) else {
            return Cow::Borrowed(text);
        };
        kept.push_str(&text[copied..whole.start()]);
        kept.push(' ');
        copied = whole.end();
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    kept.push_str(&text[copied..]);
    Cow::Owned(kept)
}

/// Fragments that keep a named variable on the screened path wherever they
/// stand in the name, so `PGPASSWORD`, `GITHUBTOKEN` and `DATABASE_URL`, whose
/// value can carry a password, are never blanked.
const PROMPT_CREDENTIAL_FRAGMENTS: [&str; 14] = [
    "pass", "pwd", "secret", "token", "key", "auth", "cred", "cookie", "session", "private",
    "cert", "sign", "url", "dsn",
];

/// Credential parts that only count as a whole `_`-separated part, since as
/// a fragment they would also match ordinary names (`pat` in `PATH`).
const PROMPT_CREDENTIAL_PARTS: [&str; 3] = ["pat", "uri", "conn"];

fn prompt_credential_name(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    PROMPT_CREDENTIAL_FRAGMENTS
        .iter()
        .any(|fragment| lowered.contains(fragment))
        || lowered
            .split('_')
            .any(|part| PROMPT_CREDENTIAL_PARTS.contains(&part))
}

fn env_utility_dumps_secrets(command: &str, args: &[String]) -> Result<bool, &'static str> {
    let mut leftover = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = &args[index];
        if matches!(token.as_str(), "-u" | "--unset") && index + 1 < args.len() {
            index += 2;
            continue;
        }
        if !token.starts_with('-') && !matches(&ASSIGNMENT, token)? {
            leftover.push(token);
        }
        index += 1;
    }
    if leftover.is_empty() {
        return Ok(true);
    }
    if command == "printenv" {
        for name in leftover {
            if sensitive_name(name)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn inline_script(args: &[String]) -> Option<&str> {
    for (index, token) in args.iter().enumerate() {
        if matches!(token.as_str(), "-c" | "-e") {
            if let Some(next) = args.get(index + 1) {
                return Some(next);
            }
        }
        if (token.starts_with("-c") || token.starts_with("-e")) && token.len() > 2 {
            return Some(&token[2..]);
        }
    }
    None
}
fn file_operand(args: &[String]) -> Option<&str> {
    for token in args {
        if token.starts_with("-c") || token.starts_with("-e") || token == "-m" {
            return None;
        }
        if !token.starts_with('-') {
            return Some(token);
        }
    }
    None
}
/// Whether an `echo` or `printf` segment's text expands a credential-named
/// variable such as `$GITHUB_TOKEN`. Printing one shows the secret to the
/// agent, or writes it where any later command can read it. Fails closed.
pub fn printer_expands_secret(text: &str) -> bool {
    script_reads_secrets(text).unwrap_or(true)
}
fn segment_reads_secrets(
    segment: &[String],
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
    fallback_cwd: Option<&Path>,
) -> Result<bool, &'static str> {
    let (Some(command), Some(index)) = shell_segment_primary_command(segment) else {
        return Ok(false);
    };
    let args = &segment[index + 1..];
    if matches!(command.as_str(), "env" | "printenv") {
        return env_utility_dumps_secrets(&command, args);
    }
    if matches!(command.as_str(), "echo" | "printf") {
        return script_reads_secrets(&args.join(" "));
    }
    let inline_interpreter = command.starts_with("python")
        || matches!(
            command.as_str(),
            "node" | "nodejs" | "perl" | "php" | "ruby"
        );
    if inline_interpreter {
        if let Some(script) = inline_script(args) {
            if script_reads_secrets(script)? {
                return Ok(true);
            }
        } else if args.iter().any(|arg| arg == "-")
            && args.iter().any(|arg| arg.starts_with("<<"))
            && script_reads_secrets(&args.join(" "))?
        {
            return Ok(true);
        }
    }
    if matches(&PYTHON_NAME, &command)? || matches!(command.as_str(), "node" | "nodejs") {
        if let Some(operand) = file_operand(args) {
            let roots = runtime_read_roots(cwd, home_dir);
            // Python resolves the operand before containment, including links
            // whose targets remain inside the allowed roots. The bounded reader
            // still verifies the resolved entry and opens it without following.
            let stripped = py_strip(operand).trim_matches('\'').trim_matches('"');
            let expanded = crate::home_path_text::expand_home(stripped, home_dir);
            let normalized = crate::home_path_text::normalize_path(&expanded, cwd.or(fallback_cwd));
            let canonical = canonicalize_text(Path::new(&normalized)).ok();
            if let Some(path) = canonical.and_then(|path| {
                resolved_runtime_path(&path.to_string_lossy(), cwd, home_dir, Some(&roots))
            }) {
                if let Some(script) = read_small_runtime_text_file(&path, &roots) {
                    return script_reads_secrets(&script);
                }
            }
        }
    }
    Ok(false)
}
/// Rust observes bounded local files itself; callers supply no risk verdicts.
pub fn command_reads_environment_secrets(
    command: &str,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<bool, &'static str> {
    command_reads_environment_secrets_with_caller_cwd(command, cwd, home_dir, None)
}

/// The caller's implicit cwd resolves operands without adding an allowed root.
pub fn command_reads_environment_secrets_with_caller_cwd(
    command: &str,
    cwd: Option<&Path>,
    home_dir: Option<&Path>,
    fallback_cwd: Option<&Path>,
) -> Result<bool, &'static str> {
    for segment in iter_shell_command_segments(&split_shell_parts(command)) {
        if segment_reads_secrets(&segment, cwd, home_dir, fallback_cwd)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "environment_secret_dump_tests.rs"]
mod tests;
