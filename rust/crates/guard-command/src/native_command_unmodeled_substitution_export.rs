//! What a kept substitution's output does when the simple command holding it
//! assigns or exports it.
//!
//! `NAME=$(…)` keeps the output as a value the rest of the text may read.
//! `export NAME=$(…)` also hands it to the environment of every program the
//! rest of the text starts, so the scan records whether every exported name
//! is one no program reads for itself.

use std::collections::BTreeSet;

/// The assignments and exports the scan has seen so far.
pub(super) struct Exports {
    /// The names standalone assignments gave a substitution's output.
    pub(super) assigned: BTreeSet<String>,
    /// Whether an `export` handed a kept value to the environment.
    pub(super) exported: bool,
    /// Whether every name an `export` gave a kept value steers nothing a
    /// program reads.
    pub(super) ordinary: bool,
    /// The kept names whose value is not read here as a number.
    pub(super) unproven: BTreeSet<String>,
}

impl Default for Exports {
    fn default() -> Self {
        Self {
            assigned: BTreeSet::new(),
            exported: false,
            ordinary: true,
            unproven: BTreeSet::new(),
        }
    }
}

impl Exports {
    /// Records the word holding a substitution. `received` is whether a
    /// program of the same simple command receives the word, and `number`
    /// whether the assigned value is wholly one this read knows prints a
    /// number.
    pub(super) fn record(&mut self, words: &[String], word: &str, received: bool, number: bool) {
        let exports = exports_its_words(words);
        if !received {
            let name = word.split_once('=').map(|(name, _)| name);
            if let Some(name) = name {
                self.assigned.insert(name.to_owned());
                if !number {
                    self.unproven.insert(name.to_owned());
                }
            }
            if exports {
                self.exported = true;
                // `export $(cat n.txt)=$(cat v.txt)`: a name another
                // substitution spelled is the placeholder here, not the name
                // the shell exports.
                self.ordinary &= name.is_some_and(|name| {
                    !name.contains(super::OUTPUT) && exported_name_is_ordinary(name)
                });
            }
        } else if exports {
            // `export PATH+=$(cat p.txt)`, a word that is no plain assignment,
            // or `export $(cat env.txt)`, whose output names its own
            // settings: the builtin receives the word, and what it sets still
            // reaches every later program.
            self.exported = true;
            self.ordinary = false;
        }
    }
}

/// Whether the simple command is an export: `export` in command position,
/// or `declare` or `typeset` with an `x` option, which also export
/// (`declare -x NAME=$(…)`). An `export` an earlier program receives as an
/// argument, as in `echo export label:=$(date)`, exports nothing.
fn exports_its_words(words: &[String]) -> bool {
    // `command export …`, `if export …` and `! export …` still export, and
    // so do `command -- export …` and `command -p export …`: an option or
    // the `--` that ends them comes before the builtin's name.
    let mut read = words
        .iter()
        .skip_while(|word| super::SHELL_PREFIXES.contains(&word.as_str()) || word.starts_with('-'));
    match read.next().map(String::as_str) {
        Some("export") => true,
        Some("declare" | "typeset") => read
            .take_while(|word| word.starts_with('-'))
            .any(|word| word.contains('x')),
        _ => false,
    }
}

/// A name an `export` may give a substitution's output without steering a
/// later program: a plain name such as `VERSION` or `SDKROOT`, never one a
/// program reads to choose its code, configuration, host, credentials or
/// trust anchor (`PATH`, `LD_PRELOAD`, `GH_REPO`, `PGHOST`, or a cluster
/// config path).
///
/// The name must pass both the environment-prefix name test and the ordinary
/// setting test: the export reaches every later program as a prefix would,
/// and the value is hidden output, so no endpoint, trust anchor or tool
/// family name passes either. A lowercase scratch name is not enough; it is
/// only safe while nothing exports it.
fn exported_name_is_ordinary(name: &str) -> bool {
    crate::pretool::reviewable_setting_name(name)
        && crate::command_compatibility::environment::ordinary_setting_name(name)
}
