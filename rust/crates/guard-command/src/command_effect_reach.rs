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

/// Wrappers that run the next word as the program.
const WRAPPERS: &[&str] = &["command", "exec", "nice", "nohup", "time"];

/// `git` subcommands that touch nothing outside the repository.
const GIT_LOCAL: &[&str] = &[
    "add",
    "bisect",
    "blame",
    "branch",
    "checkout",
    "cherry-pick",
    "commit",
    "describe",
    "diff",
    "grep",
    "init",
    "log",
    "merge",
    "mv",
    "reflog",
    "reset",
    "restore",
    "rev-parse",
    "revert",
    "rm",
    "shortlog",
    "show",
    "stash",
    "status",
    "switch",
    "tag",
    "worktree",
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
    let Some(mut program) = words.next().map(program_name) else {
        return Reach::Contained;
    };
    let mut rest: Vec<&str> = words.collect();
    while WRAPPERS.contains(&program) || (program == "env" && !rest.is_empty()) {
        let mut tail = rest.iter().copied().skip_while(|word| {
            word.starts_with('-') || is_assignment(word) || word.parse::<i64>().is_ok()
        });
        let Some(next) = tail.next() else {
            return Reach::Contained;
        };
        program = program_name(next);
        rest = tail.collect();
    }
    let verb = rest.iter().copied().find(|word| !word.starts_with('-'));
    match program {
        "git" => git_reach(&rest),
        "gh" | "glab" => Reach::Classes(CODE_HOST),
        "twine" => Reach::Classes(PUBLISH),
        "npx" | "bunx" | "pnpx" | "uvx" | "pipx" => Reach::PerRequest,
        name if PACKAGE_MANAGERS.contains(&name) => match verb {
            Some(verb) if PUBLISH_VERBS.contains(&verb) => Reach::Classes(PUBLISH),
            Some(verb) if RUN_VERBS.contains(&verb) => Reach::PerRequest,
            _ => Reach::Classes(PACKAGES),
        },
        name if WEB_CLIS.contains(&name) => Reach::Classes(WEB),
        name if CLOUD_CLIS.contains(&name) => Reach::Classes(CLOUD),
        name if DATABASE_CLIS.contains(&name) => Reach::Classes(DATABASE),
        name if LOCAL_PROGRAMS.contains(&name) => Reach::Contained,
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
        // Aliases, `remote` helpers and everything else may run a program.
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

fn program_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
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
            .map(|word| program_name(word).to_owned());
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
