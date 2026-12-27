//! `hol-guard command controls` reads, split out of [`super`] so each file
//! keeps one job.

/// The four extension-control reads.
///
/// `status` prints the effective controls the daemon already holds. `list`
/// and `show <target>` print the shipped catalog, one extension or permission
/// at a time. `patterns [query] [--tool <extension>]` searches the catalog's
/// command patterns and shows each one's local state. None of them changes a
/// control; `list`, `show` and `patterns` only start the local daemon, which
/// `daemon ensure` already does under no review.
///
/// Every verb that changes a control (`set`, `enable`, `disable`, `reset`,
/// the lockdown pair, `preview` and `apply` payloads, `enroll`,
/// `recover-authority`, `acknowledge-degraded`) and the offline bundle verbs
/// that write files stay under review. Every root override (`--home`,
/// `--guard-home`, `--workspace`) is refused by the exact shapes below.
pub(super) fn controls_inspection(words: &[&str]) -> bool {
    let json_flags = words.iter().filter(|word| **word == "--json").count();
    let rest: Vec<&str> = words
        .iter()
        .copied()
        .filter(|word| *word != "--json")
        .collect();
    json_flags <= 1
        && match rest.as_slice() {
            ["command", "controls", "status" | "list" | "patterns"] => true,
            ["command", "controls", "show", target] => super::extension_id(target),
            ["command", "controls", "patterns", query] => pattern_query(query),
            ["command", "controls", "patterns", "--tool", tool] => super::extension_id(tool),
            ["command", "controls", "patterns", query, "--tool", tool]
            | ["command", "controls", "patterns", "--tool", tool, query] => {
                pattern_query(query) && super::extension_id(tool)
            }
            _ => false,
        }
}

/// The free-text search: one plain word the parser takes as the positional
/// query, held to the extension-id spelling. A leading dash or dot, a
/// backslash a Windows shell keeps, and any `$`, backtick or glob the shell
/// would expand after the decision are all refused.
fn pattern_query(query: &str) -> bool {
    super::extension_id(query)
}

#[cfg(test)]
#[path = "guard_diagnostics_controls_tests.rs"]
mod tests;
