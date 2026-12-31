//! What a Node server starts through `child_process`.
//!
//! Another program could take the port granted to the server, so the only one
//! accepted is a Git read, and each start has to be in plain sight.

use std::sync::LazyLock;

use regex::Regex;

use super::COMPUTED_CALL;

pub(super) static NAMED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bchild_process\b").unwrap());
/// A call that starts another process, up to its first argument.
static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\s*\(\s*").unwrap()
});
/// The same names anywhere. Each is a call; anything else could pass it on.
static STARTERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\b").unwrap()
});
static CALLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\(").unwrap());
/// The two ways a program may take in `child_process`: under one name, or as a
/// list of the calls it uses.
static TAKES_CHILD_PROCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:const|let|var)\s+([A-Za-z_]\w*|\{[\w\s,]*\})\s*=\s*require\s*\(\s*["'](?:node:)?child_process["']\s*\)\s*[;\n]|\bimport\s+(?:\*\s*as\s+)?([A-Za-z_]\w*|\{[\w\s,]*\})\s*from\s*["'](?:node:)?child_process["']"#,
    )
    .unwrap()
});
static CALLS_STARTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\.\s*(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\s*\(").unwrap()
});
/// A Git command that starts no other program, with its words written out. The file
/// another Node process would run is not read, and a package tool runs
/// whatever its script names, so neither is accepted.
static STARTS_GIT_READ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^["'`]git["'`]\s*,\s*\[\s*["'`]rev-parse["'`]"#).unwrap());
static FORKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfork\b|\bshell\b").unwrap());
/// A read of one environment variable. In a program that starts Git, any other
/// use of the environment could choose which program runs.
static READS_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bprocess\s*\.\s*env\s*\.\s*\w+\s*([-+*/%|&?]{0,3}=?=?)").unwrap()
});
static ENVIRONMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\benv\b").unwrap());

/// Whether every process the program starts is a Git command that starts no
/// other program.
pub(super) fn starts_only_git_read(code: &str) -> bool {
    if !NAMED.is_match(code) {
        return true;
    }
    let rest = READS_VARIABLE.replace_all(code, |found: &regex::Captures<'_>| {
        if found[1].ends_with('=') && !found[1].ends_with("==") {
            "env"
        } else {
            ""
        }
    });
    !FORKS.is_match(code)
        && !ENVIRONMENT.is_match(&rest)
        && !COMPUTED_CALL.is_match(code)
        && calls_starters_only(code)
        && STARTS
            .find_iter(code)
            .all(|call| STARTS_GIT_READ.is_match(&code[call.end()..]))
}

/// Whether the program uses `child_process` only to call what starts a
/// process, so each start is seen.
fn calls_starters_only(code: &str) -> bool {
    let taken: Vec<_> = TAKES_CHILD_PROCESS
        .captures_iter(code)
        .filter_map(|found| found.get(1).or(found.get(2)))
        .map(|name| name.as_str())
        .collect();
    let rest = TAKES_CHILD_PROCESS.replace_all(code, "\n");
    !NAMED.is_match(&rest)
        && STARTERS
            .find_iter(&rest)
            .all(|name| CALLED.is_match(&rest[name.end()..]))
        && taken.iter().all(|name| {
            if let Some(list) = name.strip_prefix('{') {
                return list.trim_end_matches('}').split(',').all(|name| {
                    let name = name.trim();
                    name.is_empty()
                        || STARTERS
                            .find(name)
                            .is_some_and(|found| found.as_str() == name)
                });
            }
            Regex::new(&format!(r"\b{name}\b")).is_ok_and(|own| {
                own.find_iter(&rest)
                    .all(|used| CALLS_STARTER.is_match(&rest[used.end()..]))
            })
        })
}
