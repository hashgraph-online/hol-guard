//! Keeps the servers a macOS workspace box runs on this machine.
//!
//! Seatbelt cannot do it: a server may only listen under a rule that also
//! matches the machine's other addresses. Node can. The box starts it with
//! [`NODE_START_UP`], which gives every server that names no loopback host the
//! address `127.0.0.1`, and `::1` beside it when the server asked for every
//! IPv6 address or named none. The port is granted only when each program that could
//! listen on it runs that code, or names a loopback host itself. Linux gives
//! the box a loopback of its own and needs none of this.

use std::sync::LazyLock;

use base64::Engine as _;
use regex::Regex;

use super::super::executable_basename;
use super::launch::{changes_directory, launched_program, Program};
use super::{
    code_lines, read_graph, resolve, Entry, Language, PathContext, NODE_RELATIVE,
    NODE_VALUE_OPTIONS,
};

/// Runs in each Node process before its program. It is handed over inside the
/// option itself, so no file in the box can replace it. A connection to the
/// second listener is counted as the server's own, so closing the server stops
/// both and waits for the connections of both. A server that listens again
/// after a failure drops the second listener it was still waiting to open. The last part holds the sockets
/// below `listen` to the same addresses, however the program reaches them.
const NODE_START_UP: &str = r#"import net from "node:net";
const { apply } = Reflect;
const { listen, close } = net.Server.prototype;
const twins = new WeakMap();
const waiting = new WeakMap();
const near = (host) => host === "localhost" || host === "127.0.0.1" || host === "::1";
const both = (host) => !host || /^\[?[0:]*:[0:]*\]?$/.test(host);
const twin = (server) => {
  const port = server.address()?.port;
  if (!port) return;
  const { allowHalfOpen, pauseOnConnect } = server;
  const other = net.createServer({ allowHalfOpen, pauseOnConnect }, (socket) => {
    other._connections -= 1;
    server._connections += 1;
    socket.server = socket._server = server;
    server.emit("connection", socket);
  });
  other.on("error", () => {}).on("listening", () => server.listening || other.close()).unref();
  twins.set(server, other);
  apply(listen, other, [{ port, host: "::1" }]);
};
const start = (server, options, done) => {
  const open = () => twin(server);
  if (waiting.has(server)) server.off("listening", waiting.get(server));
  waiting.set(server, open);
  if (both(options.host)) server.once("listening", open);
  const host = near(options.host) ? options.host : "127.0.0.1";
  return apply(listen, server, [{ ...options, host }, ...done]);
};
net.Server.prototype.listen = function (...given) {
  const [first, second, third] = given;
  const done = given.filter((part) => typeof part === "function").slice(-1);
  if (first && typeof first === "object" && "port" in first) {
    return start(this, { ...first }, done);
  }
  const port = typeof first === "number" || (typeof first === "string" && first.trim());
  if (port && Number(first) >= 0) {
    const host = typeof second === "string" ? second : undefined;
    const backlog = [second, third].find((part) => typeof part === "number");
    return start(this, { port: first, host, backlog }, done);
  }
  return apply(listen, this, given);
};
net.Server.prototype.close = function (...given) {
  twins.get(this)?.close();
  twins.delete(this);
  return apply(close, this, given);
};
const bindTo = (type, name, near) => {
  const bind = type.prototype[name];
  type.prototype[name] = function (host, ...rest) {
    return apply(bind, this, [near.includes(host) ? host : near[0], ...rest]);
  };
};
try {
  for (const type of [process.binding("tcp_wrap").TCP, process.binding("udp_wrap").UDP]) {
    bindTo(type, "bind", ["127.0.0.1"]);
    bindTo(type, "bind6", ["::1"]);
  }
} catch {}
// This replaces the process, and with it the code above.
if (process.execve) process.execve = undefined;
"#;

/// The `NODE_OPTIONS` that keep a box's Node servers on this machine.
#[must_use]
pub(crate) fn node_options() -> String {
    format!(
        "--import=data:text/javascript;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(NODE_START_UP)
    )
}

/// Commands that may run beside a server. None listens for connections itself
/// or runs another program its words name. `runs_nothing_else` reads the words
/// of those that can.
const BESIDE: &[&str] = &[
    "echo", "printf", "true", ":", "false", "pwd", "ls", "cat", "sleep", "test", "[", "cd",
    "pushd", "popd", "curl", "kill", "wait", "head", "tail", "grep", "cut", "tr", "uniq", "wc",
    "jq", "diff", "date", "which", "mkdir", "rm", "cp", "mv", "tee", "tsc",
];
/// The Git command that starts no other program. A setting of the repository
/// can name one that `status`, `log`, `diff`, `show` or `ls-files` starts.
const GIT_READ: &str = "rev-parse";
/// A `trap` whose handler only stops processes, as `trap 'kill $pid' EXIT`.
static STOPS_ON_EXIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^trap[ \t]+'kill[ \t][^';&|()`<\r\n]*(?:\|\|[ \t]*(?:true|:)[ \t]*)?'(?:[ \t]+[A-Z0-9]+)+[ \t]*$")
        .unwrap()
});
/// What lets a Python program start another one, or run code it is handed.
static PYTHON_STARTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:os|posix|subprocess|pty|multiprocessing|asyncio|runpy|importlib|ctypes|exec|eval|compile|__import__|__builtins__|builtins|globals|modules|timeit|getattr)\b",
    )
    .unwrap()
});
/// Options of Node, Bun and Deno that load no code before the program, open no
/// inspector and read no settings file.
const PLAIN_OPTIONS: &[&str] = &[
    "--test",
    "--test-only",
    "--test-force-exit",
    "--test-reporter=spec",
    "--test-reporter=tap",
    "--test-reporter=dot",
    "--test-reporter=junit",
    "--experimental-test-coverage",
    "--experimental-strip-types",
    "--experimental-transform-types",
    "--experimental-vm-modules",
    "--experimental-sqlite",
    "--enable-source-maps",
    "--expose-gc",
    "--no-warnings",
    "--no-deprecation",
    "--trace-warnings",
    "--trace-deprecation",
    "--trace-uncaught",
    "--watch",
    "--check",
    "-c",
    "--version",
    "-v",
    "--help",
    "-h",
    "--hot",
    "--silent",
    "--quiet",
    "--no-check",
    "--allow-all",
    "-A",
    "--allow-net",
    "--allow-read",
    "--allow-write",
    "--allow-env",
];
/// The same, for options that take a value.
const PLAIN_VALUE_OPTIONS: &[&str] = &[
    "--test-name-pattern",
    "--test-concurrency",
    "--test-timeout",
    "--disable-warning",
    "--unhandled-rejections",
    "--max-old-space-size",
    "--max_old_space_size",
    "--stack-trace-limit",
    "--dns-result-order",
    "--input-type",
    "--conditions",
    "-C",
    "--title",
    "--allow-net",
    "--allow-read",
    "--allow-write",
    "--allow-env",
];
/// Wrappers that hand their environment to the program unchanged.
const WRAPPERS: &[&str] = &["nohup", "nice", "time", "timeout", "command", "env"];

/// `env -i`, `env -u NAME` and every other option `env` takes.
static ENV_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[\s/;&|(])env\s+-").unwrap());
/// Ways a Node program runs a server without the start-up code: a worker
/// thread, a UDP socket, an inspector of its own, a module loaded in a way the network check does not
/// read, an environment or a process it replaced, or what lies below `listen`.
static LOSES_START_UP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"NODE_OPTIONS|\bNODE_PATH\b|\bworker_threads\b|\binspector\b|\bdgram\b|\bgetBuiltinModule\b|\bcreateRequire\b|\b_(?:listen2|createServerHandle|setupListenHandle)\b|\bprocess\s*\.\s*(?:binding|_linkedBinding)\b|\bprocess\s*\.\s*env\s*=[^=]|\bprocess\s*\[|\beval\s*\(|\bnew\s+Function\b|["'](?:node:)?vm["']|\bsetup(?:Primary|Master)\b|\bmain\s*\.\s*require\b|\bmainModule\b|\b_load\b|\bdlopen\b|\bexecve\b"#,
    )
    .unwrap()
});
/// The servers Bun and Deno bring themselves.
static OWN_SERVER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bBun\b|\bDeno\b|\bserve\b").unwrap());
/// A name put together from written-out pieces, as in `'_listen' + '2'`, which
/// the checks for that name do not see. A program can hide a member's name in
/// other ways, and the start-up code holds the sockets reached that way.
static JOINED_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`][\w:$]*["'`]\s*\+\s*["'`][\w:$]*["'`]"#).unwrap());
/// A member whose name is not simply written out, as in `server[name]` or
/// `{ [name]: start }`.
static COMPUTED_MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[\w)\]]\s*(?:\?\.\s*)?\[\s*(?:[^\s\d\]"']|["'][^"'\]]*(?:["']\s*[^\s\]]|\]))|[{,]\s*\[[^\]]*\]\s*:"#)
        .unwrap()
});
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
/// Another script the command runs is read from `context`.
pub(super) fn stay_on_this_machine(
    segments: &[crate::CommandSegmentV1],
    launch: usize,
    sources: &[String],
    context: PathContext<'_>,
) -> bool {
    segments.iter().all(keeps_start_up)
        && (0..segments.len()).all(|at| modules::unchanged(segments, at, launch, sources))
        && modules::inline_stays(segments, launch, context)
        && (0..segments.len()).all(|at| test_files::stay(segments, at, at == launch, context))
        && segments
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != launch)
            .all(|(other, _)| runs_no_other_server(segments, other, context))
        && segments.get(launch).is_some_and(|segment| {
            let folder = unmoved(segments, launch, context);
            sources_stay(program(segment), sources, folder)
        })
}

/// The folder the segment at `at` starts in, `None` when an earlier one may
/// have changed it.
fn unmoved<'a>(
    segments: &[crate::CommandSegmentV1],
    at: usize,
    context: PathContext<'a>,
) -> Option<PathContext<'a>> {
    (!segments[..at].iter().any(changes_directory)).then_some(context)
}

fn program(segment: &crate::CommandSegmentV1) -> &str {
    let name = executable_basename(segment.executable.as_deref().unwrap_or_default());
    name.strip_suffix(".exe").unwrap_or(name)
}

fn keeps_start_up(segment: &crate::CommandSegmentV1) -> bool {
    // `NODE_PATH` makes a file of the project load like an installed package.
    ["NODE_OPTIONS", "NODE_PATH"].iter().all(|setting| {
        !segment.text.contains(setting)
            && !segment.environment_names.iter().any(|name| name == setting)
    }) && !ENV_OPTION.is_match(&segment.text)
        && segment
            .wrapper_chain
            .iter()
            .all(|wrapper| WRAPPERS.contains(&executable_basename(wrapper)))
        && loads_nothing_first(segment)
        && !substitutes(&segment.text)
}

/// Whether the shell runs another command to fill in a word of `text`, as in
/// `echo "$(python3 serve.py)"`.
fn substitutes(text: &str) -> bool {
    let (mut quote, mut rest) = (None, text.chars());
    while let Some(current) = rest.next() {
        let opens = rest.clone().next() == Some('(');
        match (quote, current) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => drop(rest.next()),
            (_, '`') => return true,
            (_, '$') if opens => return true,
            (None, '<' | '>') if opens => return true,
            (None, '\'' | '"') => quote = Some(current),
            _ => {}
        }
    }
    false
}

/// Whether the options of a JavaScript runtime are all plain ones.
/// `--require`, `--import` and `--env-file` run code or change the environment
/// before the program, and `--inspect` opens a port of its own.
fn loads_nothing_first(segment: &crate::CommandSegmentV1) -> bool {
    if !matches!(program(segment), "node" | "nodejs" | "tsx" | "bun" | "deno") {
        return true;
    }
    // These also read options behind the program. For Node and Bun such a word
    // belongs to the program.
    if matches!(program(segment), "tsx" | "deno")
        && segment
            .arguments
            .iter()
            .any(|word| word.starts_with("--inspect"))
    {
        return false;
    }
    let mut words = segment.arguments.iter().map(String::as_str).peekable();
    words.next_if(|word| matches!(*word, "run" | "eval"));
    // Only one program given in the command is read.
    let mut given = false;
    while let Some(word) = words.next() {
        if !word.starts_with('-') || matches!(word, "-" | "--") {
            return true;
        }
        // Options are still read after a program given in the command.
        if matches!(word, "-e" | "--eval" | "-p" | "--print") {
            // In `-p -e SOURCE` the first option takes no value, and the program
            // read would be `-e`.
            let source = words.next_if(|source| !source.starts_with('-'));
            if source.is_none() || std::mem::replace(&mut given, true) {
                return false;
            }
            continue;
        }
        if word.starts_with("--eval=") || word.starts_with("--print=") {
            if std::mem::replace(&mut given, true) {
                return false;
            }
            continue;
        }
        if PLAIN_OPTIONS.contains(&word) {
            continue;
        }
        let (name, joined) = word
            .split_once('=')
            .map_or((word, false), |(name, _)| (name, true));
        if !PLAIN_VALUE_OPTIONS.contains(&name) {
            return false;
        }
        // Only these are known to take the next word as their value.
        if !joined && (!NODE_VALUE_OPTIONS.contains(&name) || words.next().is_none()) {
            return false;
        }
    }
    true
}

/// Whether the segment at `at` starts nothing that could take over the granted
/// port. A Node script is read, and one that cannot be read counts against it. A
/// Python program in the command's own text is read for its network use where
/// the ports are collected, so it is accepted here.
fn runs_no_other_server(
    segments: &[crate::CommandSegmentV1],
    at: usize,
    context: PathContext<'_>,
) -> bool {
    let segment = &segments[at];
    match launched_program(segment) {
        Some((Language::Node, Program::Inline(_), false)) => {
            modules::inline_stays(segments, at, context)
        }
        Some((Language::Node, Program::Script(script), false)) => {
            let folder = unmoved(segments, at, context);
            (folder.is_some() || std::path::Path::new(script).is_absolute())
                && script_sources(script, context)
                    .is_some_and(|sources| sources_stay(program(segment), &sources, folder))
        }
        // Without a file, Node runs a program fed to it unless one of these is
        // given.
        Some((Language::Node, Program::Stdin, false)) => segment.arguments.iter().any(|word| {
            matches!(
                word.as_str(),
                "--test" | "--version" | "-v" | "--help" | "-h"
            )
        }),
        Some((Language::Python, Program::Inline(source), false)) => !PYTHON_STARTS.is_match(source),
        _ => runs_nothing_else(segment),
    }
}

pub(super) fn runs_nothing_else(segment: &crate::CommandSegmentV1) -> bool {
    let words = &segment.arguments;
    match program(segment) {
        "awk" => crate::pretool::awk_reads::prints_only(words),
        "sed" => crate::pretool::safe_reads::sed_writes_nothing(words),
        "sort" => !words.iter().any(|word| word.starts_with("--c")),
        "rg" => !words
            .iter()
            .any(|word| word.starts_with("--pre") || word.starts_with("--hostname-bin")),
        "git" => words.first().is_some_and(|word| word.as_str() == GIT_READ),
        "trap" => STOPS_ON_EXIT.is_match(segment.text.trim()),
        name => BESIDE.contains(&name),
    }
}

/// Whether the program made of `sources` starts no server that leaves this
/// machine. `folder` is where it runs, when that is known.
fn sources_stay(program: &str, sources: &[String], folder: Option<PathContext<'_>>) -> bool {
    // A program that loads no other file has none to replace.
    let loads = sources.len() > 1 || sources.iter().any(|source| NODE_RELATIVE.is_match(source));
    if loads && writes::may_write_code(sources) {
        return false;
    }
    let runs_start_up = matches!(program, "node" | "nodejs" | "tsx");
    sources.iter().all(|source| {
        let code = code_lines(Language::Node, source);
        if runs_start_up {
            node_source_stays(&code, folder)
        } else {
            names_its_loopback_host(&code)
        }
    })
}

fn node_source_stays(code: &str, folder: Option<PathContext<'_>>) -> bool {
    if LOSES_START_UP.is_match(code) || JOINED_NAME.is_match(code) || !modules::named(code) {
        return false;
    }
    child_process::starts_only_read(code, folder)
}

/// Bun and Deno do not read `NODE_OPTIONS`, so each server names its host and
/// the program starts no other.
fn names_its_loopback_host(code: &str) -> bool {
    // The names are looked for in strings as well, for `server['listen']`.
    !child_process::NAMED.is_match(code)
        && !LOSES_START_UP.is_match(code)
        && !JOINED_NAME.is_match(code)
        && !OWN_SERVER.is_match(code)
        && !COMPUTED_CALL.is_match(code)
        && !COMPUTED_MEMBER.is_match(code)
        && modules::named(code)
        && modules::all_built_in(code)
        && LISTENS
            .find_iter(code)
            .all(|call| LISTENS_NEAR.is_match(&code[call.start()..]))
}

/// The text of the script and of the local modules it imports, `None` unless
/// all of it was read.
fn script_sources(script: &str, context: PathContext<'_>) -> Option<Vec<String>> {
    let path = resolve(script, context)?;
    let (sources, complete) = read_graph(Language::Node, Entry::File(path))?;
    complete.then_some(sources)
}

#[path = "local_servers_child_process.rs"]
mod child_process;
pub(super) use child_process::started_ports;
#[cfg(test)]
#[path = "local_servers_child_process_tests.rs"]
mod child_process_tests;
#[path = "local_servers_modules.rs"]
mod modules;
#[path = "local_servers_test_files.rs"]
mod test_files;
#[path = "local_servers_writes.rs"]
mod writes;
pub(super) use writes::may_write_code;

#[cfg(test)]
#[path = "local_servers_loader_tests.rs"]
mod loader_tests;
#[cfg(test)]
#[path = "local_servers_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "local_servers_writes_tests.rs"]
mod writes_tests;
