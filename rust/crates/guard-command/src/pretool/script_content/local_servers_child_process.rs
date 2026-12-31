//! What a Node server starts through `child_process`.
//!
//! Another program could take the port granted to the server, so the only one
//! accepted are a Git read and a Node script of the project that is read as
//! well, and each start has to be in plain sight.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    code_lines, modules, script_sources, sources_stay, writes, Language, PathContext,
    COMPUTED_CALL, COMPUTED_MEMBER, NODE_RELATIVE,
};
use crate::pretool::script_content::{loopback::program_ports, NODE_NETWORK};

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
/// A Git command that starts no other program, with its words written out. A
/// package tool runs whatever its script names, so it is not accepted.
static STARTS_GIT_READ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^["'`]git["'`]\s*,\s*\[\s*["'`]rev-parse["'`]"#).unwrap());
static FORKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfork\b|\bshell\b").unwrap());
/// A read of one environment variable. In a program that starts Git, any other
/// use of the environment could choose which program runs.
static READS_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bprocess\s*\.\s*env\s*\.\s*\w+\s*([-+*/%|&?]{0,3}=?=?)").unwrap()
});
static ENVIRONMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\benv\b").unwrap());

/// Another Node process with one written-out script and nothing that changes how
/// it runs, as `spawn(process.execPath, ["server.js"], { stdio: "inherit" })`.
/// It gets the start-up code with the environment.
static STARTS_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?:(?P<own>process\s*\.\s*execPath)|["']node["'])\s*,\s*\[\s*(?:"([\w@.][\w@./-]*\.[cm]?js)"|'([\w@.][\w@./-]*\.[cm]?js)')\s*,?\s*\]\s*(?:,\s*\{[A-Za-z0-9\s:,"'\[\]]*\}\s*)?,?\s*\)"#,
    )
    .unwrap()
});
static EXEC_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bexecPath\b").unwrap());
/// What could change which file such a start runs, or what `process` is.
static MOVES_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bcwd\b|\bchdir\b|\bprototype\b|__\w+__|\bReflect\b|\bObject\b|\bprocess\s*=[^=]|\b(?:as|function|class)\s+process\b",
    )
    .unwrap()
});

/// What follows the name where it is the `process` Node gives every program,
/// or a word of a message, as in `'the process ended'`.
static USES_PROCESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\s*(?:\?\s*)?\.\s*[A-Za-z]| ([a-z]+)\b)").unwrap());
static PROCESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bprocess\b").unwrap());
static TAKES_PROCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bimport\s+process\s+from\s*["'](?:node:)?process["']"#).unwrap()
});
/// A letter of a name written as its number, as in `pr\u006fcess`.
static SPELLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\u(?:00|\{0*)[67]").unwrap());

/// Whether `process` is Node's own wherever the program names it: a loop, a
/// `catch` or a parameter could give it another value.
fn process_is_nodes(code: &str) -> bool {
    let code = TAKES_PROCESS.replace_all(code, "\n");
    !SPELLED.is_match(&code)
        && PROCESS.find_iter(&code).all(|name| {
            USES_PROCESS
                .captures(&code[name.end()..])
                .is_some_and(|after| {
                    after.get(1).is_none_or(|word| {
                        !matches!(
                            word.as_str(),
                            "of" | "in" | "as" | "is" | "from" | "satisfies" | "instanceof"
                        )
                    })
                })
        })
}

/// Whether the program starts a script of the project.
pub(super) fn starts_script(code: &str) -> bool {
    STARTS_SCRIPT.is_match(code)
}

/// Whether each script the program starts is read, keeps its servers here and
/// starts nothing but a Git read itself. `folder` is where the program runs,
/// `None` when an earlier step may have moved it.
fn scripts_stay(code: &str, folder: Option<PathContext<'_>>) -> bool {
    let starts: Vec<_> = STARTS_SCRIPT.captures_iter(code).collect();
    if starts.is_empty() {
        return true;
    }
    let own = starts
        .iter()
        .filter(|start| start.name("own").is_some())
        .count();
    let Some(folder) = folder.filter(|folder| folder.cwd.is_some()) else {
        return false;
    };
    // A file it loads could hand it a `process` of its own.
    own == EXEC_PATH.find_iter(code).count()
        && (own == 0 || process_is_nodes(code))
        && !MOVES_START.is_match(code)
        && !COMPUTED_MEMBER.is_match(code)
        && !NODE_RELATIVE.is_match(code)
        && modules::all_built_in(code)
        && !writes::may_write_code(&[code.to_owned()])
        && starts
            .iter()
            .filter_map(|start| start.get(2).or(start.get(3)))
            .all(|script| {
                script_sources(script.as_str(), folder).is_some_and(|sources| {
                    !writes::may_write_code(&sources)
                        && sources_stay("node", &sources, None)
                        && (!uses_network(&sources)
                            || program_ports(&sources, folder.home_dir).is_some())
                })
            })
}

fn uses_network(sources: &[String]) -> bool {
    sources
        .iter()
        .any(|source| NODE_NETWORK.is_match(&code_lines(Language::Node, source)))
}

/// The ports the scripts that `sources` start serve and connect to. Whether
/// those scripts may have them is for `starts_only_read` to say.
pub(in super::super) fn started_ports(
    sources: &[String],
    context: PathContext<'_>,
) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for source in sources {
        let code = code_lines(Language::Node, source);
        for start in STARTS_SCRIPT.captures_iter(&code) {
            let read = start
                .get(2)
                .or(start.get(3))
                .and_then(|script| script_sources(script.as_str(), context))
                .filter(|read| uses_network(read));
            ports.extend(
                read.and_then(|read| program_ports(&read, context.home_dir))
                    .into_iter()
                    .flatten(),
            );
        }
    }
    ports
}

/// Whether every process the program starts is a Git command that starts no
/// other program, or a script of the project that keeps its servers here.
pub(super) fn starts_only_read(code: &str, folder: Option<PathContext<'_>>) -> bool {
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
        && STARTS.find_iter(code).all(|call| {
            STARTS_GIT_READ.is_match(&code[call.end()..])
                || STARTS_SCRIPT
                    .find_at(code, call.start())
                    .is_some_and(|script| script.start() == call.start())
        })
        && scripts_stay(code, folder)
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
