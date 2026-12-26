//! Extension executable-name sets resolved from each admitted rule's matcher.

use std::collections::BTreeSet;

use super::{
    basename, lowercase_for_ascii_comparison, Matcher, NativeCommandProgram, MAX_DEPTH,
};

/// The program names an extension's own rules settle.
#[derive(Debug)]
pub(super) struct ExtensionNameSet {
    /// Its executables and every name a rule's matcher must run.
    known: BTreeSet<String>,
    /// Some rule's matcher can run a program it does not name.
    unbounded: bool,
    /// Some rule has no matcher and stands for the compatibility names.
    compatibility: bool,
}

impl NativeCommandProgram {
    /// Program names one of which every command matching this extension must
    /// run: declared executables and, per rule, the executables its matcher
    /// requires. Compatibility-only rules are attributed by `compatibility`.
    /// `None` means some rule can match without naming a known program.
    pub(crate) fn extension_names(
        &self,
        extension_index: usize,
        compatibility: Option<&[&str]>,
    ) -> Option<BTreeSet<String>> {
        let set = &self.extension_name_sets()[extension_index];
        if set.unbounded || (set.compatibility && compatibility.is_none()) {
            return None;
        }
        Some(self.extension_known_names(extension_index, compatibility))
    }

    /// The names `extension_names` lists, leaving out rules that can match
    /// without naming a known program instead of giving up on the set.
    pub(crate) fn extension_known_names(
        &self,
        extension_index: usize,
        compatibility: Option<&[&str]>,
    ) -> BTreeSet<String> {
        let set = &self.extension_name_sets()[extension_index];
        let mut names = set.known.clone();
        if set.compatibility {
            names.extend(
                compatibility
                    .unwrap_or_default()
                    .iter()
                    .map(|name| (*name).to_owned()),
            );
        }
        names
    }

    fn extension_name_sets(&self) -> &[ExtensionNameSet] {
        self.extension_name_sets.get_or_init(|| {
            (0..self.extensions.len())
                .map(|index| {
                    let mut set = ExtensionNameSet {
                        known: self.extensions[index]
                            .executables
                            .iter()
                            .map(|name| lowercase_for_ascii_comparison(basename(name)))
                            .collect(),
                        unbounded: false,
                        compatibility: false,
                    };
                    for rule in self.extension_rules(index) {
                        match rule.matcher {
                            Some(node) => match self.required_executables(node, 0) {
                                Some(names) => set.known.extend(names),
                                None => set.unbounded = true,
                            },
                            None => set.compatibility = true,
                        }
                    }
                    set
                })
                .collect()
        })
    }

    /// Executables one of which a match of `node` must run. Alternatives need
    /// all of theirs; a conjunction needs any one child's. Matchers without a
    /// declared executable gate have no such set.
    fn required_executables(&self, node: usize, depth: usize) -> Option<BTreeSet<String>> {
        let executables = match &self.nodes.get(node)?.matcher {
            Matcher::Executable(node) => node.contract.executables.clone(),
            Matcher::Arguments(node) => node.executables.clone(),
            Matcher::VersionedPackageSubcommand(node) => node.executables.clone(),
            Matcher::Any(children) if depth < MAX_DEPTH && !children.is_empty() => {
                let mut union = BTreeSet::new();
                for child in children {
                    union.extend(self.required_executables(*child, depth + 1)?);
                }
                union
            }
            Matcher::All(children) if depth < MAX_DEPTH => children
                .iter()
                .filter_map(|child| self.required_executables(*child, depth + 1))
                .min_by_key(BTreeSet::len)?,
            Matcher::Pipeline(producer, consumer) if depth < MAX_DEPTH => [producer, consumer]
                .into_iter()
                .filter_map(|child| self.required_executables(*child, depth + 1))
                .min_by_key(BTreeSet::len)?,
            _ => return None,
        };
        let executables: BTreeSet<String> = executables
            .iter()
            .map(|name| lowercase_for_ascii_comparison(basename(name)))
            .collect();
        (!executables.is_empty()).then_some(executables)
    }
}
