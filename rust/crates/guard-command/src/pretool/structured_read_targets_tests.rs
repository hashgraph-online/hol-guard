use super::super::{bounded_file_read_target, bounded_literal_bracket_target};
use super::{bounded_structured_file_read_target, only_route_parameters};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

const ROUTES: &[&str] = &[
    "app/[id]/page.tsx",
    "app/routes/$postId.tsx",
    "app/routes/blog.$slug.edit.tsx",
    "app/routes/files.$.tsx",
    "app/routes/($lang)/about.tsx",
    "app/routes/$user/index.tsx",
];

/// A checkout below the build folder that is removed when the test ends.
struct Checkout(PathBuf);

impl std::ops::Deref for Checkout {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn checkout() -> Checkout {
    let nonce = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-route-read-{}-{nonce}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    Checkout(PathBuf::from(
        root.to_str().unwrap().trim_start_matches(r"\\?\"),
    ))
}

fn write(root: &Path, name: &str) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "export {};\n").unwrap();
}

fn reads(root: &Path, name: &str) -> bool {
    let cwd = root.to_str();
    let absolute = root.join(name);
    let relative = bounded_structured_file_read_target(name, None, cwd);
    assert_eq!(
        relative,
        bounded_structured_file_read_target(absolute.to_str().unwrap(), None, cwd),
        "both spellings of {name} should get the same answer"
    );
    relative
}

#[test]
fn a_structured_read_opens_a_route_file_by_its_exact_name() {
    let root = checkout();
    for name in ROUTES {
        assert!(!reads(&root, name), "{name} does not exist yet");
        write(&root, name);
        assert!(reads(&root, name), "{name}");
    }
}

#[test]
fn a_shell_word_never_reads_a_parameter_as_a_name() {
    let root = checkout();
    for name in ROUTES.iter().filter(|name| name.contains('$')) {
        write(&root, name);
        assert!(
            !bounded_file_read_target(name, None, root.to_str()),
            "{name}"
        );
        assert!(
            !bounded_literal_bracket_target(name, None, root.to_str(), false),
            "{name}"
        );
    }
}

#[test]
fn a_private_file_below_a_route_folder_stays_unproven() {
    let root = checkout();
    for name in [
        "app/$user/.env",
        "app/$user/id_rsa",
        "app/$user/.aws/credentials",
        "app/[id]/.env",
    ] {
        write(&root, name);
        assert!(!reads(&root, name), "{name}");
    }
}

#[test]
fn a_name_that_reads_like_a_variable_or_a_stream_stays_unproven() {
    let root = checkout();
    for name in [
        "app/$HOME/page.tsx",
        "app/$_private.tsx",
        "app/$1.tsx",
        "app/price$usd.tsx",
        "app/$$pair.tsx",
        "app/$postId/../page.tsx",
    ] {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "export {};\n").unwrap();
        assert!(!reads(&root, name), "{name}");
    }
    assert!(!only_route_parameters("notes.txt::$DATA"));
    assert!(!only_route_parameters("$(whoami).tsx"));
}

#[cfg(unix)]
#[test]
fn a_route_name_that_links_out_of_the_project_stays_unproven() {
    let root = checkout();
    write(&root, "private/.env");
    std::fs::create_dir_all(root.join("project/app")).unwrap();
    let project = root.join("project");
    std::os::unix::fs::symlink(root.join("private/.env"), project.join("app/$postId.tsx")).unwrap();
    assert!(!reads(&project, "app/$postId.tsx"));
}

#[test]
fn a_route_name_without_a_folder_to_look_in_stays_unproven() {
    for cwd in [None, Some("project")] {
        for name in ROUTES {
            assert!(
                !bounded_structured_file_read_target(name, None, cwd),
                "{name} in {cwd:?}"
            );
        }
        assert!(bounded_structured_file_read_target(
            "app/page.tsx",
            None,
            cwd
        ));
    }
}
