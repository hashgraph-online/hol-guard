//! Rust sources in the host's Cargo caches that the credential denials name.
//!
//! The macOS workspace sandbox withholds every path the credential patterns
//! match, and one of them is any file whose name contains `private_key`. Crate
//! sources use that name for ordinary modules: `pkcs8` declares
//! `mod private_key_info;`, so a contained `cargo test` that compiles it
//! stopped with `E0583 file not found for module`. Linux needs nothing here:
//! it masks credential files only in walked package trees, never in the cache
//! roots.

use std::path::PathBuf;

use super::credentials::seatbelt_string;

/// The cache directories cargo unpacks or checks out sources into, by the
/// cache name [`super::toolchains::host_cargo_caches`] reports.
const SOURCE_TREES: [(&str, &str); 2] = [("registry", "src"), ("git", "checkouts")];

/// Read-only reopens for the Rust source files below the Cargo caches the plan
/// granted. They follow the credential denials so they win, and they name
/// `file-read*` only, so the caches stay unwritable. A run the plan gave no
/// cache to gets no rule, and nothing but a `.rs` file is reopened: a key or
/// an `.env` file shipped beside the sources stays withheld.
pub(super) fn reopen_rules(exec_roots: &[PathBuf]) -> Vec<String> {
    #[cfg(test)]
    if let Some(caches) = TEST_CACHES.with(|caches| caches.borrow().clone()) {
        return rules(&caches, exec_roots);
    }
    rules(&super::toolchains::host_cargo_caches(), exec_roots)
}

#[cfg(test)]
thread_local! {
    static TEST_CACHES: std::cell::RefCell<Option<Vec<(&'static str, PathBuf)>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `body` with `caches` standing in for the host's Cargo caches, so a
/// profile test does not depend on the machine it runs on having any.
#[cfg(test)]
pub(super) fn with_caches<T>(caches: Vec<(&'static str, PathBuf)>, body: impl FnOnce() -> T) -> T {
    TEST_CACHES.with(|slot| *slot.borrow_mut() = Some(caches));
    let result = body();
    TEST_CACHES.with(|slot| *slot.borrow_mut() = None);
    result
}

fn rules(caches: &[(&str, PathBuf)], exec_roots: &[PathBuf]) -> Vec<String> {
    caches
        .iter()
        .filter(|(_, cache)| exec_roots.contains(cache))
        .filter_map(|(name, cache)| {
            let (_, child) = SOURCE_TREES.iter().find(|(tree, _)| tree == name)?;
            let tree = cache.join(child);
            let pattern = format!("^{}/.+\\.rs$", regex::escape(tree.to_str()?));
            Some(format!(
                "(allow file-read* (regex {}))",
                seatbelt_string(&pattern)
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    fn caches() -> Vec<(&'static str, PathBuf)> {
        vec![
            ("registry", PathBuf::from("/Users/example/.cargo/registry")),
            ("git", PathBuf::from("/Users/example/.cargo/git")),
        ]
    }

    fn reopened(rules: &[String]) -> Vec<Regex> {
        rules
            .iter()
            .map(|rule| {
                let quoted = rule
                    .strip_prefix("(allow file-read* (regex \"")
                    .and_then(|rest| rest.strip_suffix("\"))"))
                    .expect("a read-only regex reopen");
                Regex::new(&quoted.replace("\\\\", "\\")).unwrap()
            })
            .collect()
    }

    #[test]
    fn a_key_named_crate_module_is_readable_when_the_registry_is_granted() {
        let granted = vec![PathBuf::from("/Users/example/.cargo/registry")];
        let rules = rules(&caches(), &granted);
        assert_eq!(rules.len(), 1);
        let module = "/Users/example/.cargo/registry/src/index.crates.io-0000/pkcs8-0.10.2/src/private_key_info.rs";
        assert!(crate::credential_patterns::patterns()
            .iter()
            .any(|pattern| Regex::new(pattern).unwrap().is_match(module)));
        assert!(reopened(&rules).iter().any(|rule| rule.is_match(module)));
    }

    #[test]
    fn only_rust_sources_below_a_granted_tree_are_reopened() {
        let granted = vec![
            PathBuf::from("/Users/example/.cargo/registry"),
            PathBuf::from("/Users/example/.cargo/git"),
        ];
        let rules = reopened(&rules(&caches(), &granted));
        assert_eq!(rules.len(), 2);
        for withheld in [
            "/Users/example/.cargo/registry/src/index/crate-1.0.0/tests/private_key.pem",
            "/Users/example/.cargo/registry/src/index/crate-1.0.0/.env",
            "/Users/example/.cargo/registry/cache/index/private_key.rs",
            "/Users/example/.cargo/credentials.toml",
            "/Users/example/.cargo/registry/src.rs",
            "/Users/example/project/src/private_key.rs",
        ] {
            assert!(
                !rules.iter().any(|rule| rule.is_match(withheld)),
                "{withheld}"
            );
        }
        let checkout = "/Users/example/.cargo/git/checkouts/dep-0123/abcdef/src/wallet_key.rs";
        assert!(rules.iter().any(|rule| rule.is_match(checkout)));
    }

    #[test]
    fn a_run_given_no_cargo_cache_gets_no_reopen() {
        assert!(rules(&caches(), &[PathBuf::from("/usr/local/bin")]).is_empty());
        assert!(rules(&caches(), &[]).is_empty());
    }
}
