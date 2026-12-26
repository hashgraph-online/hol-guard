//! Which `[build]` settings a manifest query can leave alone.
//!
//! `cargo metadata` asks `rustc` what the host target supports before it
//! prints anything, so the manifest proof reads the `[build]` table: that is
//! where a configuration file names the compiler, a wrapper around it, or the
//! flags it starts with. The same table also holds settings that start
//! nothing. A home configuration with `jobs = 2` caps parallel builds on a
//! laptop, and `target-dir` moves output to a shared disk. Neither reaches a
//! process, and the inherited environment already passes the same settings
//! as `CARGO_BUILD_JOBS`, `CARGO_TARGET_DIR` and `CARGO_BUILD_TARGET`.
//!
//! Only the keys listed here are read as inert. `rustc`, `rustc-wrapper` and
//! `rustc-workspace-wrapper` name a program. `rustflags` reaches the
//! compiler's own startup: `-Zcodegen-backend` loads a library and
//! `-Cllvm-args=-load=` a plugin while `rustc` answers the target query.
//! `rustdoc` and `rustdocflags` are not read by the query, and they stay
//! reviewed anyway because a key this reading has not been written against
//! is no proof. A `target` given as a spec file path or a `.json` name keeps
//! the review too.
//!
//! A `target` spelled as a triple is read without checking that `rustc`
//! builds it in. For a name it does not build in, `rustc` looks for
//! `<name>.json` only in the directories `RUST_TARGET_PATH` lists and in the
//! toolchain's own sysroot. The environment proof keeps the review whenever
//! `RUST_TARGET_PATH` is set, and the sysroot belongs to the official
//! toolchain the proxy check already selected, so such a name reaches no file
//! the workspace wrote. A name that is not built in at all only makes the
//! query fail.

/// `[build]` keys that set how much of the machine a build uses, where its
/// output goes, or which built-in target it is for.
const INERT_BUILD_KEYS: [&str; 5] = [
    "jobs",
    "target-dir",
    "build-dir",
    "incremental",
    "dep-info-basedir",
];

/// Whether a `[build]` table names no program for the manifest query.
pub(super) fn build_table_inert(build: &toml::Value) -> bool {
    let Some(build) = build.as_table() else {
        return false;
    };
    build.iter().all(|(key, value)| match key.as_str() {
        "target" => names_triples(value),
        key => INERT_BUILD_KEYS.contains(&key),
    })
}

/// `build.target` as one built-in triple name or a list of them.
fn names_triples(value: &toml::Value) -> bool {
    match value {
        toml::Value::String(name) => triple_name(name),
        toml::Value::Array(names) => {
            !names.is_empty()
                && names
                    .iter()
                    .all(|name| name.as_str().is_some_and(triple_name))
        }
        _ => false,
    }
}

/// A name spelled as a target triple, not a path to a target specification
/// file. Whether `rustc` builds it in is not checked; see the module notes.
fn triple_name(name: &str) -> bool {
    name.split('-').count() >= 2
        && !name.to_ascii_lowercase().ends_with(".json")
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
        && !name.starts_with(['-', '.'])
}

#[cfg(test)]
mod tests {
    use super::super::safe_cargo_probe;

    fn words(command: &str) -> Vec<String> {
        command.split_whitespace().map(str::to_owned).collect()
    }

    struct Layout {
        root: std::path::PathBuf,
        home: String,
        cwd: String,
    }

    fn layout(name: &str) -> Layout {
        let root = std::env::temp_dir().join(format!(
            "guard-cargo-build-{name}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos(),
        ));
        let cwd = root.join("workspace");
        std::fs::create_dir_all(cwd.join(".cargo")).unwrap();
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        Layout {
            home: root.to_str().unwrap().to_owned(),
            cwd: cwd.to_str().unwrap().to_owned(),
            root,
        }
    }

    fn admitted(layout: &Layout, command: &str) -> bool {
        safe_cargo_probe(
            &words(command),
            super::super::super::PathContext {
                home_dir: Some(&layout.home),
                cwd: Some(&layout.cwd),
                rustup_override_absent: true,
                cargo_config_inert: true,
                cargo_compiler_inert: true,
                ..Default::default()
            },
        )
    }

    const QUERIES: [&str; 4] = [
        "locate-project",
        "pkgid",
        "metadata --no-deps --format-version 1",
        "metadata --no-deps",
    ];

    #[test]
    fn a_build_table_that_names_no_program_leaves_the_manifest_query_alone() {
        let layout = layout("inert");
        // How many jobs, where output goes and which triple is wanted: the
        // settings a home or workspace file sets as a matter of course, and
        // the same ones the inherited environment already passes as
        // `CARGO_BUILD_JOBS`, `CARGO_TARGET_DIR` and `CARGO_BUILD_TARGET`.
        for contents in [
            "[build]\njobs = 2\n",
            "build.jobs = 4\n",
            "[build]\njobs = \"default\"\ntarget-dir = \"target-local\"\nincremental = false\n",
            "[build]\nbuild-dir = \"out\"\ndep-info-basedir = \".\"\n",
            "[build]\ntarget = \"aarch64-apple-darwin\"\n",
            "[build]\ntarget = [\"wasm32-unknown-unknown\", \"x86_64-unknown-linux-gnu\"]\n",
            "[build]\njobs = 2\n[term]\nquiet = true\n[profile.dev]\nopt-level = 1\n",
        ] {
            for directory in [&layout.home, &layout.cwd] {
                let path = std::path::Path::new(directory).join(".cargo/config.toml");
                std::fs::write(&path, contents).unwrap();
                for query in QUERIES {
                    assert!(admitted(&layout, query), "{directory} {contents} {query}");
                }
                std::fs::remove_file(&path).unwrap();
            }
        }
        std::fs::remove_dir_all(&layout.root).ok();
    }

    #[test]
    fn a_build_table_that_reaches_the_compiler_keeps_the_review() {
        let layout = layout("compiler");
        // A compiler, a wrapper around it, flags `rustc` reads while it
        // answers the host-target question, a target given as a spec file
        // rather than a triple, and settings this reading does not know.
        for contents in [
            "[build]\njobs = 2\nrustc = \"./vendor-rustc\"\n",
            "[build]\nrustc-wrapper = \"sccache\"\n",
            "[build]\nrustc-workspace-wrapper = \"./wrapper\"\n",
            "[build]\nrustflags = [\"-Zcodegen-backend=./backend.so\"]\n",
            "[build]\nrustflags = \"-C llvm-args=-load=./plugin.so\"\n",
            "[build]\nrustdoc = \"./vendor-rustdoc\"\n",
            "[build]\nrustdocflags = [\"--extend-css\", \"x.css\"]\n",
            "[build]\ntarget = \"./specs/board.json\"\n",
            "[build]\ntarget = \"board.json\"\n",
            "[build]\ntarget = [\"x86_64-unknown-linux-gnu\", \"../board.json\"]\n",
            "[build]\ntarget = []\n",
            "[build]\ntarget = 7\n",
            "[build]\nfuture-setting = true\n",
            "build = \"jobs\"\n",
            "[build]\njobs = 2\n[target.x86_64-unknown-linux-gnu]\nrunner = \"./runner\"\n",
        ] {
            for directory in [&layout.home, &layout.cwd] {
                let path = std::path::Path::new(directory).join(".cargo/config.toml");
                std::fs::write(&path, contents).unwrap();
                for query in QUERIES {
                    assert!(!admitted(&layout, query), "{directory} {contents} {query}");
                }
                std::fs::remove_file(&path).unwrap();
            }
        }
        std::fs::remove_dir_all(&layout.root).ok();
    }
}
