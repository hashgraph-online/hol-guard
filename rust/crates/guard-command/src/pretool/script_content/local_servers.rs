//! Keeps the servers a macOS workspace box runs on this machine.
//!
//! Seatbelt cannot do it: a server may only listen under a rule that also
//! matches the machine's other addresses. Node can. The box starts it with
//! [`NODE_START_UP`], which gives every server that names no loopback host the
//! address `127.0.0.1`. The port is granted only when each program that could
//! listen on it runs that code, or names a loopback host itself. Linux gives
//! the box a loopback of its own and needs none of this.

use std::sync::LazyLock;

use base64::Engine as _;
use regex::Regex;

use super::super::executable_basename;
use super::launch::{launched_program, Program};
use super::{code_lines, Language};

/// Runs in each Node process before its program. It is handed over inside the
/// option itself, so no file in the box can replace it.
const NODE_START_UP: &str = r#"import net from "node:net";
const listen = net.Server.prototype.listen;
const near = (host) => host === "localhost" || host === "127.0.0.1" || host === "::1";
const here = (host) => (near(host) ? host : "127.0.0.1");
net.Server.prototype.listen = function (...given) {
  const [first, second, third] = given;
  const done = given.filter((part) => typeof part === "function").slice(-1);
  if (first && typeof first === "object" && "port" in first) {
    return listen.call(this, { ...first, host: here(first.host) }, ...done);
  }
  const port = typeof first === "number" || (typeof first === "string" && first.trim());
  if (port && Number(first) >= 0) {
    const backlog = [second, third].find((part) => typeof part === "number");
    return listen.call(this, { port: first, host: here(second), backlog }, ...done);
  }
  return listen.apply(this, given);
};
"#;

/// The `NODE_OPTIONS` that keep a box's Node servers on this machine.
#[must_use]
pub(crate) fn node_options() -> String {
    format!(
        "--import=data:text/javascript;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(NODE_START_UP)
    )
}

/// Commands that may run beside a server. None listens for connections itself.
/// A package tool or a Git hook may start Node, which runs the start-up code
/// too; one that starts another language's server on this very port is not
/// seen here.
const BESIDE: &[&str] = &[
    "echo", "printf", "true", ":", "false", "pwd", "ls", "cat", "sleep", "test", "[", "cd",
    "pushd", "popd", "curl", "kill", "wait", "trap", "head", "tail", "grep", "rg", "sed", "awk",
    "cut", "tr", "sort", "uniq", "wc", "jq", "diff", "date", "which", "mkdir", "rm", "cp", "mv",
    "git", "npm", "npx", "pnpm", "yarn", "tsc", "node", "nodejs", "tsx",
];
/// Wrappers that hand their environment to the program unchanged.
const WRAPPERS: &[&str] = &["nohup", "nice", "time", "timeout", "command", "env"];

/// `env -i`, `env -u NAME` and every other option `env` takes.
static ENV_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[\s/;&|(])env\s+-").unwrap());
/// Ways a Node program runs a server without the start-up code: a worker
/// thread, an environment it replaced, or the socket binding below `net`.
static LOSES_START_UP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"NODE_OPTIONS|\bworker_threads\b|\bprocess\s*\.\s*(?:binding|_linkedBinding)\b|\bprocess\s*\.\s*env\s*=[^=]|\bprocess\s*\[",
    )
    .unwrap()
});
static CHILD_PROCESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bchild_process\b").unwrap());
/// A call that starts another process, up to its first argument.
static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\s*\(\s*").unwrap()
});
/// The same names anywhere, and the forms in which they keep their meaning: a
/// call, or a place in an import list.
static STARTERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:spawn|spawnSync|execFile|execFileSync|exec|execSync)\b").unwrap()
});
static STARTER_KEPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*[(,}]").unwrap());
/// A first argument that names Node, or a package tool that runs Node.
static STARTS_NODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:process\s*\.\s*(?:execPath|argv0)\s*[,)]|["'`](?:node|npm|npx|pnpm|yarn|git)["'`]\s*[,)])"#,
    )
    .unwrap()
});
/// An `env` option of a started process, and the forms that keep this one's.
static ENV_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[,{\s]["']?env["']?\s*(?::\s*|[,}])"#).unwrap());
static ENV_KEPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\{\s*\.\.\.\s*process\s*\.\s*env\b|process\s*\.\s*env\s*[,}])").unwrap()
});

/// The servers Bun and Deno bring themselves.
static OWN_SERVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bBun\b|\bDeno\b|\bserve\b").unwrap());
/// A call of a method whose name is worked out, as in `server[name](3000)`.
static COMPUTED_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\]\s*(?:\?\.\s*)?\(").unwrap());
static LISTENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blisten\b").unwrap());
/// `.listen(PORT, "127.0.0.1"`, with the port as one plain argument.
static LISTENS_NEAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^listen\s*\(\s*[A-Za-z0-9_$.\s|?]+,\s*(?:"(?:127\.0\.0\.1|localhost)"|'(?:127\.0\.0\.1|localhost)')\s*[,)]"#,
    )
    .unwrap()
});

/// Whether every server the program at `launch` starts on a granted port, and
/// every one the other `segments` could start there, stays on this machine.
/// `sources` are the program's own text and the local modules it imports.
pub(super) fn stay_on_this_machine(
    segments: &[crate::CommandSegmentV1],
    launch: usize,
    sources: &[String],
) -> bool {
    segments.iter().all(keeps_start_up)
        && segments
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != launch)
            .all(|(_, segment)| runs_no_other_server(segment))
        && segments
            .get(launch)
            .is_some_and(|segment| sources_stay(program(segment), sources))
}

fn program(segment: &crate::CommandSegmentV1) -> &str {
    let name = executable_basename(segment.executable.as_deref().unwrap_or_default());
    name.strip_suffix(".exe").unwrap_or(name)
}

fn keeps_start_up(segment: &crate::CommandSegmentV1) -> bool {
    !segment.text.contains("NODE_OPTIONS")
        && !segment
            .environment_names
            .iter()
            .any(|name| name == "NODE_OPTIONS")
        && !ENV_OPTION.is_match(&segment.text)
        && segment
            .wrapper_chain
            .iter()
            .all(|wrapper| WRAPPERS.contains(&executable_basename(wrapper)))
}

/// Whether `segment` starts nothing that could take over the granted port. A
/// Python program in the command's own text is read for its network use where
/// the ports are collected, so it is accepted here.
fn runs_no_other_server(segment: &crate::CommandSegmentV1) -> bool {
    match launched_program(segment) {
        Some((Language::Node, Program::Inline(source), false)) => {
            sources_stay(program(segment), &[source.to_owned()])
        }
        Some((Language::Python, Program::Inline(_), false)) => true,
        _ => BESIDE.contains(&program(segment)),
    }
}

fn sources_stay(program: &str, sources: &[String]) -> bool {
    let runs_start_up = matches!(program, "node" | "nodejs" | "tsx");
    sources.iter().all(|source| {
        let code = code_lines(Language::Node, source);
        if runs_start_up {
            node_source_stays(&code)
        } else {
            names_its_loopback_host(&code)
        }
    })
}

fn node_source_stays(code: &str) -> bool {
    if LOSES_START_UP.is_match(code) {
        return false;
    }
    if !CHILD_PROCESS.is_match(code) {
        return true;
    }
    STARTERS
        .find_iter(code)
        .all(|name| STARTER_KEPT.is_match(&code[name.end()..]))
        && STARTS
            .find_iter(code)
            .all(|call| STARTS_NODE.is_match(&code[call.end()..]))
        && ENV_FIELD
            .find_iter(code)
            .all(|field| ENV_KEPT.is_match(&code[field.end()..]))
}

/// Bun and Deno do not read `NODE_OPTIONS`, so each server names its host and
/// the program starts no other.
fn names_its_loopback_host(code: &str) -> bool {
    // The names are looked for in strings as well, for `server['listen']`.
    !CHILD_PROCESS.is_match(code)
        && !LOSES_START_UP.is_match(code)
        && !OWN_SERVER.is_match(code)
        && !COMPUTED_CALL.is_match(code)
        && LISTENS
            .find_iter(code)
            .all(|call| LISTENS_NEAR.is_match(&code[call.start()..]))
}

#[cfg(test)]
#[path = "local_servers_tests.rs"]
mod tests;
