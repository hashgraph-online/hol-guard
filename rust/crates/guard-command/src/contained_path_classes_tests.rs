//! The path-class tables and what the backends compile from them.
use super::{SECRET, TOOLCHAIN_READ};
use crate::credential_patterns::patterns;
use std::collections::BTreeSet;

fn withheld(path: &str) -> bool {
    patterns()
        .iter()
        .any(|pattern| regex::Regex::new(pattern).unwrap().is_match(path))
}

/// Every entry of the secret class is withheld under any letter case, at the
/// workspace root and below it, so the class reaches the box as written.
#[test]
fn every_secret_class_entry_is_withheld_in_any_case() {
    let mut paths = vec![
        SECRET.environment_file.to_owned(),
        format!("{}.local", SECRET.environment_file),
        format!("deploy{}", SECRET.key_suffix),
        format!("{}0", SECRET.ticket_prefix),
    ];
    paths.extend(SECRET.names.iter().map(|name| (*name).to_owned()));
    paths.extend(
        SECRET
            .key_markers
            .iter()
            .map(|marker| format!("{marker}.json")),
    );
    paths.extend(
        SECRET
            .directories
            .iter()
            .map(|directory| format!("{directory}/config")),
    );
    for path in paths {
        for spelled in [path.clone(), path.to_ascii_uppercase()] {
            assert!(withheld(&spelled), "{spelled}");
            assert!(withheld(&format!("sub/{spelled}")), "sub/{spelled}");
        }
    }
}

/// A source file is never withheld for a key-marker name, and an ordinary
/// file that only resembles a class entry stays readable.
#[test]
fn near_misses_stay_readable() {
    for path in [
        "src/environment.ts",
        "keys.md",
        "docs/netrc-format.md",
        "ssh/notes.txt",
        "src/private_key.rs",
    ] {
        assert!(!withheld(path), "{path}");
    }
}

#[test]
fn the_tables_hold_no_duplicates_and_spell_extensions_in_lowercase() {
    for table in [
        SECRET.names,
        SECRET.key_markers,
        SECRET.source_extensions,
        SECRET.directories,
        TOOLCHAIN_READ.developer_links,
        TOOLCHAIN_READ.default_developer_dirs,
        TOOLCHAIN_READ.developer_prefixes,
        TOOLCHAIN_READ.package_siblings,
    ] {
        assert_eq!(table.iter().collect::<BTreeSet<_>>().len(), table.len());
    }
    assert!(SECRET
        .source_extensions
        .iter()
        .all(|extension| *extension == extension.to_ascii_lowercase()));
    assert!(TOOLCHAIN_READ
        .managed_home_prefixes
        .iter()
        .all(|(prefix, _)| !prefix.starts_with('/') && !prefix.contains("..")));
}
