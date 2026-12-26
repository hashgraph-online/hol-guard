//! `rustfmt --check` may read plain local child modules; anything that can
//! point a child elsewhere keeps the command reviewed.

use super::check_reads_only_local_children;
use std::path::{Path, PathBuf};

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let nonce = crate::unique_nanos::unique_nanos();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/rustfmt-check-fixtures")
            .join(format!("fixture-{}-{nonce}", std::process::id()));
        for directory in ["home/.rustup", "project/src", "outside"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = std::fs::canonicalize(root).unwrap();
        std::fs::write(
            root.join("home/.rustup/settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable\"\n",
        )
        .unwrap();
        std::fs::write(root.join("outside/notes.rs"), "pub fn notes() {}\n").unwrap();
        Self { root }
    }

    fn write(&self, relative: &str, source: &str) -> PathBuf {
        let path = self.root.join("project/src").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, source).unwrap();
        path
    }

    #[cfg(unix)]
    fn link(&self, relative: &str, target: &Path) {
        let path = self.root.join("project/src").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    fn rustfmt(&self, arguments: &[&str]) -> bool {
        let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
        let home = self.root.join("home").display().to_string();
        let cwd = self.root.join("project").display().to_string();
        super::super::rustfmt_writes::safe_rustfmt_arguments(
            &arguments,
            super::super::PathContext {
                home_dir: Some(&home),
                cwd: Some(&cwd),
                rustup_override_absent: true,
                ..Default::default()
            },
        )
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

#[test]
fn check_reads_plain_children_but_a_format_still_refuses_them() {
    let tree = Tree::new();
    tree.write(
        "lib.rs",
        "mod alpha;\npub mod beta;\n#[cfg(test)]\nmod gamma;\n",
    );
    tree.write("alpha.rs", "mod inner;\n");
    tree.write("alpha/inner.rs", "pub fn inner() {}\n");
    tree.write("beta/mod.rs", "pub fn beta() {}\n");
    for arguments in [
        &["--edition", "2021", "--check", "src/lib.rs"][..],
        &["--check", "--edition=2021", "src/lib.rs", "src/alpha.rs"][..],
    ] {
        assert!(tree.rustfmt(arguments), "{arguments:?}");
    }
    assert!(!tree.rustfmt(&["--edition", "2021", "src/lib.rs"]));
    assert!(!tree.rustfmt(&["-l", "src/lib.rs"]));
}

#[test]
fn a_child_that_can_point_elsewhere_keeps_the_check_reviewed() {
    let tree = Tree::new();
    let redirected = [
        "#[path = \"../../outside/notes.rs\"]\nmod notes;\n",
        "#[ path=\"x.rs\" ] mod notes;\n",
        "#[cfg_attr(unix, path = \"../../outside/notes.rs\")]\nmod notes;\n",
        "#![path = \"x\"]\nmod notes;\n",
        "#[r#path = \"../../outside/notes.rs\"]\nmod notes;\n",
        "#[ r#cfg_attr(unix, path = \"x.rs\")]\nmod notes;\n",
        "#![r#path = \"x\"]\nmod notes;\n",
        "mod tests {\n    mod helper;\n}\n",
        "fn f() {\n    mod helper;\n}\n",
        "mod a {\n    const S: &str = \"}\";\n    mod helper;\n}\n",
        "mod a {\n    const C: char = '}';\n    mod helper;\n}\n",
        "mod a {\n    const S: &str = r#\"}\"#;\n    mod helper;\n}\n",
        "mod a { /* } */ mod helper; }\n",
        "mod a;\nconst S: &str = \"never closed\n",
        "mod a;\n}\n",
        "#!/usr/bin/env \"\nmod child;\nconst S: &str = \"\\\"\";\n",
        "\u{feff}#!/usr/bin/env run-cargo-script\nmod child;\n",
        "fn f() {\n    let s = \u{85}r\"\\\";\n}\nmod child;\nfn g() {\n    let c = '\"';\n}\n",
        "mod r#type;\n",
        "mod ℘;\n",
        "mod /* unterminated",
    ];
    for source in redirected {
        let target = tree.write("lib.rs", source);
        assert!(!check_reads_only_local_children(&target), "{source}");
    }

    let target = tree.write("deep.rs", "mod next;\n");
    tree.write(
        "next.rs",
        "#[path = \"../../outside/notes.rs\"]\nmod far;\n",
    );
    assert!(!check_reads_only_local_children(&target));
}

/// A `main.rs` or `lib.rs` reached as a child is an ordinary module: its own
/// children live in its stem directory, which the walk must read as well.
#[test]
fn a_nested_main_or_lib_module_keeps_its_children_checked() {
    for (root, nested) in [("lib.rs", "main"), ("main.rs", "lib")] {
        let tree = Tree::new();
        let target = tree.write(root, &format!("mod {nested};\n"));
        tree.write(&format!("{nested}.rs"), "mod child;\n");
        tree.write(&format!("{nested}/child.rs"), "pub fn child() {}\n");
        assert!(check_reads_only_local_children(&target), "{root}");
        tree.write(
            &format!("{nested}/child.rs"),
            "#[path = \"../../../outside/notes.rs\"]\nmod far;\n",
        );
        assert!(!check_reads_only_local_children(&target), "{root}");
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_child_keeps_the_check_reviewed() {
    let tree = Tree::new();
    let outside = tree.root.join("outside/notes.rs");
    let target = tree.write("lib.rs", "mod linked;\n");
    tree.link("linked.rs", &outside);
    assert!(!check_reads_only_local_children(&target));
    assert!(!tree.rustfmt(&["--check", "src/lib.rs"]));

    let target = tree.write("wrapper.rs", "mod child;\n");
    tree.link("wrapper", &tree.root.join("outside"));
    std::fs::write(tree.root.join("outside/child.rs"), "pub fn child() {}\n").unwrap();
    assert!(!check_reads_only_local_children(&target));

    let target = tree.write("app.rs", "mod main;\n");
    tree.write("main.rs", "mod child;\n");
    tree.link("main/child.rs", &outside);
    assert!(!check_reads_only_local_children(&target));
}

#[test]
fn absent_and_inline_only_children_read_nothing_else() {
    let tree = Tree::new();
    for source in [
        "mod missing;\n",
        "mod tests {\n    #[test]\n    fn ok() {}\n}\n",
        "pub fn module() {}\n",
        "mod sibling;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        let _ = (\"{\", '{', r#\"}\"#);\n    }\n}\n",
        "// mod commented;\n/// mod documented;\nmod sibling;\n",
        "#![allow(dead_code)]\nmod sibling;\n",
        "#! [allow(dead_code)]\nmod sibling;\n",
        "// #[path = \"x.rs\"]\nconst S: &str = \"#[path]\";\nmod sibling;\n",
        "fn f<'a>(text: &'a str) -> &'a str {\n    text\n}\nmod sibling;\n",
    ] {
        let target = tree.write("solo.rs", source);
        tree.write("solo/sibling.rs", "pub fn sibling() {}\n");
        assert!(check_reads_only_local_children(&target), "{source}");
    }
}

#[test]
fn a_cycle_or_a_wide_tree_stays_bounded() {
    let tree = Tree::new();
    let target = tree.write("lib.rs", "mod a;\n");
    tree.write("a.rs", "mod b;\n");
    tree.write("a/b.rs", "pub fn b() {}\n");
    assert!(check_reads_only_local_children(&target));

    // `cycle.rs` is its own sibling candidate, so the walk reaches it twice.
    let target = tree.write("lib.rs", "mod cycle;\n");
    tree.write("cycle.rs", "mod cycle;\n");
    assert!(check_reads_only_local_children(&target));

    let limit = usize::try_from(super::MAX_SOURCE_BYTES).unwrap();
    let target = tree.write("lib.rs", "mod big;\n");
    let padded = |size: usize| format!("{}\n", "/".repeat(size - 1));
    tree.write("big.rs", &padded(limit));
    assert!(check_reads_only_local_children(&target));
    tree.write("big.rs", &padded(limit + 1));
    assert!(!check_reads_only_local_children(&target));

    // Every `#` sits in one line comment, so the attribute screen stays linear.
    let target = tree.write(
        "lib.rs",
        &format!("mod sibling;\n// {}\n", "# // ".repeat(200_000)),
    );
    tree.write("sibling.rs", "pub fn sibling() {}\n");
    let started = std::time::Instant::now();
    assert!(check_reads_only_local_children(&target));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    let names: Vec<String> = (0..80).map(|index| format!("m{index}")).collect();
    let source: String = names.iter().map(|name| format!("mod {name};\n")).collect();
    for name in &names {
        tree.write(&format!("{name}.rs"), "pub fn f() {}\n");
    }
    let target = tree.write("lib.rs", &source);
    assert!(!check_reads_only_local_children(&target));
}
