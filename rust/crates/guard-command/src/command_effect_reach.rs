//! The effect classes a command can reach in enforced mode (GSB-T106).
//!
//! In enforced mode a command runs in the box. Everything it does to the
//! workspace stays contained; only crossings reach a person, and the broker or
//! the outbox names their class from the real request, not from the command
//! text. This module answers the question `hol-guard command explain` asks
//! ahead of time: which classes could this command's crossings land in?
//!
//! The answer is a label and an over-approximation. It never decides anything:
//! a program it does not know, or text it cannot parse, is reported as
//! `per_request` (the broker classifies every request the program sends), and
//! a program it knows only lists the classes its crossings are expected to
//! take. The registry, not this table, owns every tier.

use std::collections::BTreeSet;

use guard_contracts::EffectRegistry;
use serde_json::{json, Value};

use crate::shell_execution_context_support::{ordered_segments, split_shell_tokens};

#[path = "command_effect_reach_programs.rs"]
pub(crate) mod programs;
use programs::{option_value, runs_other_programs};

/// Commands with more segments than this are reported as `per_request`.
const MAX_SEGMENTS: usize = 64;

/// What one segment's program can reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// Runs and writes in the box only. No crossing.
    Contained,
    /// Crossings land in these class prefixes (`git.push` covers every
    /// `git.push.*` class).
    Classes(&'static [&'static str]),
    /// A program Guard has no model for: any class the broker assigns.
    PerRequest,
}

/// Programs whose effects stay in the box.
const LOCAL_PROGRAMS: &[&str] = &[
    "awk",
    "basename",
    "cat",
    "cd",
    "chmod",
    "cmp",
    "comm",
    "cp",
    "cut",
    "date",
    "diff",
    "dirname",
    "du",
    "echo",
    "env",
    "expr",
    "false",
    "file",
    "find",
    "grep",
    "gunzip",
    "gzip",
    "head",
    "jq",
    "less",
    "ln",
    "ls",
    "md5sum",
    "mkdir",
    "mktemp",
    "mv",
    "nl",
    "od",
    "paste",
    "printf",
    "pwd",
    "readlink",
    "realpath",
    "rg",
    "rm",
    "rmdir",
    "sed",
    "seq",
    "sha256sum",
    "shasum",
    "sort",
    "stat",
    "tail",
    "tar",
    "tee",
    "test",
    "touch",
    "tr",
    "tree",
    "true",
    "uniq",
    "unzip",
    "wc",
    "which",
    "xxd",
    "yq",
    "zip",
    "[",
];

/// Wrappers that run the next word as the program, with the options each
/// takes without a value and the ones that take the next word as theirs.
/// Any other option is not modeled, so the program is not known.
const WRAPPERS: &[(&str, &[&str], &[&str])] = &[
    ("command", &["-p"], &[]),
    (
        "env",
        &["-i", "--ignore-environment", "-0", "--null"],
        &["-u", "--unset", "-C", "--chdir"],
    ),
    ("exec", &["-c", "-l"], &["-a"]),
    ("nice", &[], &["-n", "--adjustment"]),
    ("nohup", &[], &[]),
    ("time", &["-p"], &[]),
];
/// Folders whose programs are the system's own, so a path there names the
/// program the model describes. Any other path is a project or user file.
const SYSTEM_FOLDERS: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/opt/homebrew/bin/",
];

/// `git` subcommands that touch nothing outside the repository and run no
/// repository hook.
const GIT_LOCAL: &[&str] = &[
    "add",
    "blame",
    "describe",
    "diff",
    "grep",
    "init",
    "log",
    "mv",
    "reflog",
    "restore",
    "rev-parse",
    "rm",
    "shortlog",
    "show",
    "status",
];
const GIT_FETCH: &[&str] = &["clone", "fetch", "ls-remote", "pull"];

const FETCH: &[&str] = &["git.fetch"];
const PUSH: &[&str] = &["git.push"];
const FETCH_AND_PUSH: &[&str] = &["git.fetch", "git.push"];
const CODE_HOST: &[&str] = &["code-host.api", "git.fetch", "git.push"];
const PACKAGES: &[&str] = &["package.install"];
const PUBLISH: &[&str] = &["package.publish"];
const WEB: &[&str] = &["web.read", "code-host.api", "unknown"];
const CLOUD: &[&str] = &["cloud", "unknown"];
const DATABASE: &[&str] = &["database", "unknown"];

const PACKAGE_MANAGERS: &[&str] = &[
    "bun", "cargo", "composer", "gem", "go", "npm", "pip", "pip3", "pnpm", "poetry", "uv", "yarn",
];
const PUBLISH_VERBS: &[&str] = &["publish", "push", "upload"];
/// Manager subcommands that run project code, which may send anything.
const RUN_VERBS: &[&str] = &["exec", "run", "run-script", "start", "test", "x"];
const CLOUD_CLIS: &[&str] = &["aws", "az", "gcloud", "gsutil", "kubectl", "terraform"];
const DATABASE_CLIS: &[&str] = &["mongosh", "mysql", "psql", "redis-cli"];
const WEB_CLIS: &[&str] = &["curl", "http", "https", "wget", "xh"];

/// What the program in one segment (its words, wrappers included) can reach.
pub fn segment_reach(words: &[String]) -> Reach {
    let mut words = words
        .iter()
        .map(String::as_str)
        .skip_while(|word| is_assignment(word));
    let Some(first) = words.next() else {
        return Reach::Contained;
    };
    let Some(mut program) = program_name(first) else {
        return Reach::PerRequest;
    };
    let mut rest: Vec<&str> = words.collect();
    while let Some((_, flags, valued)) = WRAPPERS.iter().find(|(name, ..)| *name == program) {
        let mut tail = rest.iter().copied();
        let next = loop {
            match tail.next() {
                None => return Reach::Contained,
                Some(word) if flags.contains(&word) || is_assignment(word) => {}
                Some(word) if word.parse::<i64>().is_ok() && program == "nice" => {}
                Some(word) if valued.contains(&word) => {
                    tail.next();
                }
                Some(word) if valued.iter().any(|name| option_value(word, name).is_some()) => {}
                Some(word) if word.starts_with('-') => return Reach::PerRequest,
                Some(word) => break word,
            }
        };
        let Some(next) = program_name(next) else {
            return Reach::PerRequest;
        };
        program = next;
        rest = tail.collect();
    }
    // A manager option before the verb may take the next word as its value,
    // so the verb is known only when it comes first.
    let verb = match rest.first() {
        Some(word) if word.starts_with('-') => None,
        word => word.copied(),
    };
    let options_first = rest.first().is_some_and(|word| word.starts_with('-'));
    match program {
        "git" => git_reach(&rest),
        "gh" | "glab" => Reach::Classes(CODE_HOST),
        "twine" => Reach::Classes(PUBLISH),
        "npx" | "bunx" | "pnpx" | "uvx" | "pipx" => Reach::PerRequest,
        name if PACKAGE_MANAGERS.contains(&name) => match verb {
            _ if options_first => Reach::PerRequest,
            Some(verb) if PUBLISH_VERBS.contains(&verb) => Reach::Classes(PUBLISH),
            Some(verb) if RUN_VERBS.contains(&verb) => Reach::PerRequest,
            _ => Reach::Classes(PACKAGES),
        },
        name if WEB_CLIS.contains(&name) => Reach::Classes(WEB),
        name if CLOUD_CLIS.contains(&name) => Reach::Classes(CLOUD),
        name if DATABASE_CLIS.contains(&name) => Reach::Classes(DATABASE),
        name if LOCAL_PROGRAMS.contains(&name) && !runs_other_programs(name, &rest) => {
            Reach::Contained
        }
        _ => Reach::PerRequest,
    }
}

fn git_reach(args: &[&str]) -> Reach {
    // Global options before the subcommand; the two that take a value are
    // skipped with it. Any `-c` may define an alias or hook, so it is opaque.
    let mut index = 0;
    while let Some(word) = args.get(index) {
        match *word {
            "-c" | "--config-env" => return Reach::PerRequest,
            word if word.starts_with("--config-env=") => return Reach::PerRequest,
            "-C" | "--git-dir" | "--work-tree" | "--namespace" => index += 2,
            word if word.starts_with('-') => index += 1,
            _ => break,
        }
    }
    match args.get(index).copied() {
        None => Reach::Contained,
        Some("push") => Reach::Classes(PUSH),
        Some("lfs") => Reach::Classes(FETCH_AND_PUSH),
        Some("submodule") => Reach::Classes(FETCH),
        Some(verb) if GIT_FETCH.contains(&verb) => Reach::Classes(FETCH),
        Some(verb) if GIT_LOCAL.contains(&verb) => Reach::Contained,
        // Hooks (a commit's, a checkout's, a ref update's), aliases, `remote`
        // helpers and everything else may run a program.
        Some(_) => Reach::PerRequest,
    }
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
                && !name.starts_with(|c: char| c.is_ascii_digit())
        }
        None => false,
    }
}

/// The program a word names: a bare name, or a path in a system folder. A
/// project or user file named like a known program is not that program.
fn program_name(word: &str) -> Option<&str> {
    match word.rsplit_once('/') {
        None => Some(word),
        Some((_, name))
            if SYSTEM_FOLDERS
                .iter()
                .any(|folder| word == format!("{folder}{name}")) =>
        {
            Some(name)
        }
        Some(_) => None,
    }
}

/// The classes in the registry that `prefix` names, with their tiers.
fn expand(registry: &EffectRegistry, prefix: &str, into: &mut BTreeSet<String>) {
    for class in registry.classes() {
        let id = class.id.as_str();
        if id == prefix || id.starts_with(&format!("{prefix}.")) {
            into.insert(id.to_owned());
        }
    }
}

/// The report for one command. It never echoes the command text: only
/// program names, class ids and tiers.
pub fn command_effect_reach(command: &str) -> Value {
    let registry = EffectRegistry::built_in();
    let tokens = match split_shell_tokens(command) {
        Ok(tokens) if !opaque_text(command) => tokens,
        _ => return report(registry, &BTreeSet::new(), &[], true),
    };
    let (segments, _) = ordered_segments(&tokens);
    if segments.len() > MAX_SEGMENTS {
        return report(registry, &BTreeSet::new(), &[], true);
    }
    let mut classes = BTreeSet::new();
    let mut programs = Vec::new();
    let mut per_request = false;
    for (words, _) in &segments {
        let reach = segment_reach(words);
        let name = words
            .iter()
            .find(|word| !is_assignment(word))
            .map(|word| word.rsplit('/').next().unwrap_or(word).to_owned());
        match &reach {
            Reach::Contained => {}
            Reach::Classes(prefixes) => {
                let mut own = BTreeSet::new();
                for prefix in *prefixes {
                    expand(registry, prefix, &mut own);
                }
                classes.extend(own.iter().cloned());
                programs.push(json!({"program": name, "classes": own, "per_request": false}));
            }
            Reach::PerRequest => {
                per_request = true;
                programs.push(json!({"program": name, "classes": [], "per_request": true}));
            }
        }
    }
    report(registry, &classes, &programs, per_request)
}

/// Substitutions, process substitutions and subshell text hide the program
/// that runs, so the whole command is classified per request.
fn opaque_text(command: &str) -> bool {
    command.contains("$(") || command.contains('`') || command.contains("<(")
}

fn report(
    registry: &EffectRegistry,
    classes: &BTreeSet<String>,
    programs: &[Value],
    per_request: bool,
) -> Value {
    let tiers: Vec<Value> = classes
        .iter()
        .map(|id| json!({"class": id, "tier": registry.tier(id)}))
        .collect();
    json!({
        "mode": "enforced",
        "classes": tiers,
        "programs": programs,
        "per_request": per_request,
    })
}

#[cfg(test)]
#[path = "command_effect_reach_tests.rs"]
mod tests;
