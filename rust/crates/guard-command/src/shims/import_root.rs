//! A frozen package shim runs Guard from the bundle directory it names in
//! `guard_cli_cwd`. Desktop installs each Guard version in its own bundle
//! directory and later deletes old ones, so a shim written by an earlier
//! version keeps pointing at a directory that may be removed. The integrity
//! comparison normalizes that line away, so this check flags those shims as
//! stale and lets repair rewrite them for the running version.

use std::collections::BTreeSet;

use super::frozen::sidecar_path;
use super::generate::needs_shell_wrapper;
use super::values::{parse_py_str_list, py_splitlines};
use super::{ShimFacts, ShimResult};

/// The string assigned on the first `guard_cli_cwd = '...'` line (or the
/// legacy `guard_cwd = '...'`).
fn guard_cli_cwd(content: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    py_splitlines(text).into_iter().find_map(|line| {
        let literal = line
            .strip_prefix("guard_cli_cwd = ")
            .or_else(|| line.strip_prefix("guard_cwd = "))?;
        let mut values = parse_py_str_list(&format!("[{literal}]"))?;
        (values.len() == 1).then(|| values.remove(0))
    })
}

fn aliases(facts: &ShimFacts, path: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    names.insert(facts.norm(path));
    if let Ok(resolved) = facts.resolve(path) {
        names.insert(resolved);
    }
    names
}

/// `false` only when a frozen shim's source names a Guard import root other
/// than the running build's. A shim without a readable source or without the
/// line is left to the content comparison.
pub(crate) fn import_root_is_current(
    facts: &ShimFacts,
    shim_dir: &str,
    command: &str,
    installed_wrapper: &[u8],
) -> ShimResult<bool> {
    if !facts.frozen {
        return Ok(true);
    }
    let source = if needs_shell_wrapper(facts) {
        let sidecar = sidecar_path(facts, shim_dir, command);
        if facts.is_symlink(&sidecar) || !facts.is_file(&sidecar) {
            return Ok(true);
        }
        facts
            .read_bytes(&sidecar)
            .map_err(|error| error.message(&sidecar))?
    } else {
        installed_wrapper.to_vec()
    };
    let Some(cwd) = guard_cli_cwd(&source) else {
        return Ok(true);
    };
    Ok(!aliases(facts, &cwd).is_disjoint(&aliases(facts, &facts.import_root)))
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::super::frozen::{classify_integrity, shell_wrapper, sidecar_path};
    use super::super::ShimFacts;
    use super::{guard_cli_cwd, import_root_is_current};

    fn frozen_facts(cli: &str, import_root: &str) -> ShimFacts {
        ShimFacts {
            environ: BTreeMap::new(),
            home: "/Users/home".to_owned(),
            cwd: "/Users/work".to_owned(),
            executable: cli.to_owned(),
            frozen: true,
            frozen_cli: cli.to_owned(),
            trusted_frozen_cli_paths: vec![cli.to_owned()],
            python_version: (3, 12),
            import_root: import_root.to_owned(),
            argv0: None,
            windows: false,
            sqlite_connect_timeout_seconds: 30.0,
            now: "2026-01-01T00:00:00+00:00".to_owned(),
            shim_dir_transient: None,
        }
    }

    fn sidecar_source(cli: &str, import_root: &str) -> String {
        format!(
            "#!{cli}\nbase_command = ['{cli}', 'protect']\nguard_cli_cwd = '{import_root}'\nprint('shim')"
        )
    }

    #[test]
    fn reads_current_and_legacy_cwd_lines() {
        assert_eq!(
            guard_cli_cwd(b"x = 1\nguard_cli_cwd = '/a/b'\n").as_deref(),
            Some("/a/b")
        );
        assert_eq!(
            guard_cli_cwd(b"guard_cwd = \"/c\"\n").as_deref(),
            Some("/c")
        );
        assert_eq!(guard_cli_cwd(b"guard_cli_cwd = Path('/a')\n"), None);
    }

    #[test]
    fn frozen_shim_bound_to_an_older_bundle_is_stale() {
        let root = tempfile::tempdir().expect("tempdir");
        let base = root.path().to_str().expect("utf8").to_owned();
        let cli = format!("{base}/current-guard");
        fs::write(&cli, "#!/bin/sh\n").expect("cli");
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).expect("chmod");
        let old_root = format!("{base}/versions/1.0.0/bundle/_internal");
        let new_root = format!("{base}/versions/2.0.0/bundle/_internal");
        fs::create_dir_all(&old_root).expect("old root");
        fs::create_dir_all(&new_root).expect("new root");
        let shim_dir = format!("{base}/shims");
        fs::create_dir_all(&shim_dir).expect("shim dir");

        let facts = frozen_facts(&cli, &new_root);
        let sidecar = sidecar_path(&facts, &shim_dir, "npm");
        let wrapper = shell_wrapper(&facts, &sidecar);
        let expected_source = sidecar_source(&cli, &new_root);

        fs::write(&sidecar, sidecar_source(&cli, &old_root)).expect("old sidecar");
        assert!(!import_root_is_current(&facts, &shim_dir, "npm", wrapper.as_bytes()).unwrap());
        let classified = classify_integrity(
            &facts,
            &expected_source,
            &shim_dir,
            "npm",
            wrapper.as_bytes(),
            None,
        )
        .unwrap();
        assert_eq!(classified, "stale");

        fs::write(&sidecar, &expected_source).expect("current sidecar");
        assert!(import_root_is_current(&facts, &shim_dir, "npm", wrapper.as_bytes()).unwrap());
        let classified = classify_integrity(
            &facts,
            &expected_source,
            &shim_dir,
            "npm",
            wrapper.as_bytes(),
            None,
        )
        .unwrap();
        assert_eq!(classified, "ok");
    }

    #[test]
    fn unfrozen_shims_keep_the_normalized_comparison() {
        let mut facts = frozen_facts("/usr/bin/python3", "/new");
        facts.frozen = false;
        assert!(
            import_root_is_current(&facts, "/shims", "npm", b"guard_cli_cwd = '/old'\n").unwrap()
        );
    }
}
