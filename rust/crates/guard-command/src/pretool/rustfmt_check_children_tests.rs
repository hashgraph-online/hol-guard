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

    fn link(&self, relative: &str, target: &Path) {
        let path = self.root.join("project/src").join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        #[cfg(unix)]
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
    let outside = tree.root.join("outside/notes.rs");
    let redirected = [
        "#[path = \"../../outside/notes.rs\"]\nmod notes;\n",
        "#[ path=\"x.rs\" ] mod notes;\n",
        "#[cfg_attr(unix, path = \"../../outside/notes.rs\")]\nmod notes;\n",
        "#![path = \"x\"]\nmod notes;\n",
        "mod tests {\n    mod helper;\n}\n",
        "mod r#type;\n",
        "mod ℘;\n",
        "mod /* unterminated",
    ];
    for source in redirected {
        let target = tree.write("lib.rs", source);
        assert!(!check_reads_only_local_children(&target), "{source}");
    }

    let target = tree.write("lib.rs", "mod linked;\n");
    tree.link("linked.rs", &outside);
    assert!(!check_reads_only_local_children(&target));
    assert!(!tree.rustfmt(&["--check", "src/lib.rs"]));

    let target = tree.write("wrapper.rs", "mod child;\n");
    tree.link("wrapper", &tree.root.join("outside"));
    std::fs::write(tree.root.join("outside/child.rs"), "pub fn child() {}\n").unwrap();
    assert!(!check_reads_only_local_children(&target));

    let target = tree.write("deep.rs", "mod next;\n");
    tree.write(
        "next.rs",
        "#[path = \"../../outside/notes.rs\"]\nmod far;\n",
    );
    assert!(!check_reads_only_local_children(&target));
}

#[test]
fn absent_and_inline_only_children_read_nothing_else() {
    let tree = Tree::new();
    for source in [
        "mod missing;\n",
        "mod tests {\n    #[test]\n    fn ok() {}\n}\n",
        "pub fn module() {}\n",
    ] {
        let target = tree.write("solo.rs", source);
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

    let names: Vec<String> = (0..80).map(|index| format!("m{index}")).collect();
    let source: String = names.iter().map(|name| format!("mod {name};\n")).collect();
    for name in &names {
        tree.write(&format!("{name}.rs"), "pub fn f() {}\n");
    }
    let target = tree.write("lib.rs", &source);
    assert!(!check_reads_only_local_children(&target));
}
