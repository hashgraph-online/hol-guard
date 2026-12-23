/// `--help` for the launcher or a documented subcommand. The parser prints
/// usage and exits before any subcommand runs. The leading word must name a
/// known subcommand: a frozen launcher treats a leading word naming a package
/// manager as a shim script path, which the working directory could supply.
///
/// A leading `guard` is the launcher's no-op prefix (`hol-guard guard --help`
/// runs `hol-guard --help`), so it is dropped before the same check.
pub(super) fn help_request(words: &[&str]) -> bool {
    let words = match words {
        ["guard", rest @ ..] => rest,
        _ => words,
    };
    match words {
        ["help", rest @ ..] => help_path(rest),
        [rest @ .., "--help" | "-h"] => help_path(rest),
        _ => false,
    }
}

/// The subcommand path a help request names. Only the leading word carries the
/// shim risk the launcher has to rule out, so it is the only one matched
/// against the known names. A subcommand's own verbs are never enumerated here:
/// the list would go stale every time the CLI grows one, and `hol-guard command
/// test --help` would ask for approval while `hol-guard command --help` stays
/// silent. A verb only has to be shaped like one, which keeps out flags, paths
/// and anything a value could carry. Nested verbs are read the same way to the
/// parser's own depth, so `hol-guard command controls patterns --help` prints
/// its usage as quietly as the shallower paths do.
fn help_path(words: &[&str]) -> bool {
    match words {
        [] => true,
        [subcommand] if HELP_ONLY_WHEN_FIRST.contains(subcommand) => true,
        [subcommand, verbs @ ..] => {
            HELP_SUBCOMMANDS.contains(subcommand)
                && verbs.len() <= MAX_HELP_VERBS
                && !verbs
                    .first()
                    .is_some_and(|verb| VERBS_TAKING_A_REMAINDER.contains(&(*subcommand, *verb)))
                && verbs.iter().all(|verb| subcommand_verb(verb))
        }
    }
}

/// Verbs whose parser takes a trailing `argparse.REMAINDER`, named with the
/// subcommand that reaches them. `hol-guard verified-read local cat --help`
/// puts `--help` into that remainder, so the bounded read runs instead of
/// usage printing. The same reason puts `protect`, `pytest-contained` and
/// `run-shim` in [`HELP_ONLY_WHEN_FIRST`] one level up; here only the verb is
/// affected, so `verified-read --help` and `verified-read github-pr --help`
/// still print their usage.
const VERBS_TAKING_A_REMAINDER: &[(&str, &str)] = &[("verified-read", "local")];

/// How deep a help path may go below its subcommand. Guard's deepest nest is
/// two verbs below the subcommand (`command controls patterns`), and a path
/// longer than the parser has is a usage error, not a run.
const MAX_HELP_VERBS: usize = 2;

fn subcommand_verb(word: &str) -> bool {
    word.starts_with(|first: char| first.is_ascii_alphabetic())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Subcommands that run the words after them, through a trailing
/// `argparse.REMAINDER`. A help flag right behind the subcommand is still the
/// launcher's own option and prints usage, but behind any other word it belongs
/// to that word: `hol-guard protect npm --help` runs `npm --help`. So these
/// print help only when nothing stands between the two.
const HELP_ONLY_WHEN_FIRST: &[&str] = &["protect", "pytest-contained", "run-shim"];

/// Launcher words whose `--help` output is safe to print without a review.
///
/// This tracks the launcher's own parser set so an agent reading the CLI never
/// collects an approval row, and `tests/test_guard_help_subcommands.py` fails
/// when a parser is missing here. `browser`, `integrations`, `metrics`,
/// `sandbox` and `undo` hand their words to the native runtime, which reads a
/// help flag before it acts on any verb; `plugin` and `telemetry` have their
/// own parsers in front of this set. A verb one level down can swallow a help
/// flag; [`VERBS_TAKING_A_REMAINDER`] names those.
const HELP_SUBCOMMANDS: &[&str] = &[
    "abom",
    "ack-bound-bash",
    "admin",
    "advisories",
    "aibom",
    "allow",
    "approvals",
    "apps",
    "bootstrap",
    "bridge",
    "browser",
    "cloud",
    "cloud-actions",
    "cloud-review",
    "codebases",
    "command",
    "commands",
    "connect",
    "contained-write",
    "context",
    "ctx",
    "daemon",
    "dashboard",
    "deny",
    "desktop",
    "detect",
    "device",
    "diff",
    "disconnect",
    "doctor",
    "effects",
    "events",
    "exceptions",
    "execute-bound-bash",
    "execute-contained-test",
    "explain",
    "export",
    "extensions",
    "health-leases",
    "history",
    "hook",
    "hooks",
    "import",
    "init",
    "install",
    "integrations",
    "inventory",
    "list",
    "login",
    "mcp",
    "mdm",
    "metrics",
    "network",
    "package-shims",
    "plugin",
    "policies",
    "policy",
    "preflight",
    "receipts",
    "remote-pair",
    "repair",
    "retry-hint",
    "risk-report",
    "run",
    "runtime",
    "sandbox",
    "scan",
    "secrets",
    "security-level",
    "service",
    "set",
    "settings",
    "show",
    "skills",
    "start",
    "status",
    "stop",
    "supply-chain",
    "sync",
    "telemetry",
    "test-eval",
    "trust",
    "undo",
    "uninstall",
    "update",
    "validate",
    "verified-read",
];

#[cfg(test)]
#[path = "guard_diagnostics_help_tests.rs"]
mod tests;
