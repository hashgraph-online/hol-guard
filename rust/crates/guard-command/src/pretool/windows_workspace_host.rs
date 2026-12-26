//! Git steps a Windows command list runs outside the sandbox: the words the
//! hook judges and the sink hands Git, and how each step ends its output.

use super::*;

/// How a host step ends its standard error: a trailing `2>/dev/null` or
/// `2>&1`, which open no file, and the words in front of it.
pub(super) fn host_stderr(tokens: &[Token]) -> (&[Token], Stderr) {
    match stderr_redirect(tokens) {
        (rest, Some("2>/dev/null")) => (rest, Stderr::Discard),
        (rest, Some("2>&1")) => (rest, Stderr::Merge),
        _ => (tokens, Stderr::Keep),
    }
}

/// A Git step of plain words only: nothing the sandbox could not read back
/// from its text, and no redirect other than a trailing `2>/dev/null` or
/// `2>&1`. A pipe may follow it only into output filters the sink applies
/// to the text the step printed.
pub(super) fn host(tokens: &[Token], current: &Path, home: Option<&str>) -> Option<Host> {
    let (tokens, filters) = match tokens.iter().position(|token| operator(token) == Some("|")) {
        Some(index) => (&tokens[..index], Some(&tokens[index + 1..])),
        None => (tokens, None),
    };
    let (tokens, stderr) = host_stderr(tokens);
    let output = match filters {
        Some(filters) => Some(run_step::output(
            filter_chain(filters).ok()?,
            stderr == Stderr::Merge,
        )),
        None => None,
    };
    if tokens.len() < 2 || tokens.iter().any(|token| operator(token).is_some()) {
        return None;
    }
    let words: Vec<String> = tokens.iter().skip(1).map(|token| token.0.clone()).collect();
    if !words.iter().all(|word| plain(word)) {
        return None;
    }
    let words = words
        .iter()
        .map(|word| git_host_word(word, home))
        .collect::<Option<Vec<String>>>()?;
    let cwd = python_resolved(current, current.to_path_buf());
    let directory = host_directory(current).to_string_lossy().replace('\\', "/");
    if directory.contains('\'') {
        return None;
    }
    let text = format!("cd '{directory}' && git {}", words.join(" "));
    Some(Host {
        cwd,
        program: "git".to_owned(),
        words,
        text,
        stderr,
        output,
    })
}

/// `word` as Git for Windows receives it from Git Bash. Bash hands a native
/// program a word rooted at `/` -- alone or after `--option=` -- as the drive
/// path its mount table names, so `--output=/tmp/x` reaches Git as the file in
/// the user's temporary folder. The sink starts Git with no shell, where the
/// same word would name `C:\tmp\x` below the drive root. A `/tmp/` word below
/// the profile's temporary folder is therefore spelled as that drive path, with
/// forward slashes so the text Guard judges reads back the same word; any other
/// rooted word, a short option with a path attached, or a rooted value after
/// any other `=`, leaves the step unplanned.
fn git_host_word(word: &str, home: Option<&str>) -> Option<String> {
    let at = if word.starts_with('/') {
        0
    } else if let Some(index) = word.find("=/") {
        if !word.starts_with("--") {
            return None;
        }
        index + 1
    } else if word.starts_with('-') && word.contains('/') {
        return None;
    } else {
        return Some(word.to_owned());
    };
    let (option, value) = word.split_at(at);
    match super::super::chain_temporary::host_temporary_spelling(value, home) {
        std::borrow::Cow::Owned(path) => {
            let spelled = format!("{option}{}", path.replace('\\', "/"));
            plain(&spelled).then_some(spelled)
        }
        std::borrow::Cow::Borrowed(_) => None,
    }
}
