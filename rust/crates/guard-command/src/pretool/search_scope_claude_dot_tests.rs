use super::super::super::search_scope_filter::SearchFilter;
use super::glob_selector_names_proven;
use std::path::PathBuf;

fn fixture(name: &str) -> (PathBuf, PathBuf) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/glob-selector-dot")
        .join(format!("{}-{name}", std::process::id()));
    let project = root.join("home/project");
    std::fs::create_dir_all(project.join("config")).unwrap();
    std::fs::write(project.join("README.md"), "synthetic fixture\n").unwrap();
    std::fs::write(project.join("config/notes.md"), "synthetic fixture\n").unwrap();
    std::fs::write(project.join(".env"), "APP_SETTING=synthetic\n").unwrap();
    let root = root.canonicalize().unwrap();
    (root.join("home"), root.join("home/project"))
}

/// `.` names the working directory, so a selector with no folder keeps its
/// leading dot, and another folder only ends at a path boundary.
#[test]
fn the_folder_is_stripped_only_at_a_path_boundary() {
    let (home, project) = fixture("boundary");
    let proven = |selector: &str, directory: &str| {
        glob_selector_names_proven(selector, directory, home.to_str(), project.to_str())
    };
    assert!(!proven(".e*", "."));
    assert!(!proven(".env*", "."));
    assert!(!proven("./.e*", "."));
    assert!(proven("*.md", "."));
    assert!(proven("./*.md", "."));
    assert!(proven("config/*.md", "config"));
    assert!(!proven("configs/*.md", "config"));
    assert!(!proven("config.d/*.md", "config"));
    let _ = std::fs::remove_dir_all(home.parent().unwrap());
}

/// A leading `./` names the listed folder; any other `.` or `..` component
/// is refused rather than matched against paths that never hold it.
#[test]
fn dot_components_in_a_glob_are_dropped_or_refused() {
    assert!(SearchFilter::from_glob_tool("./*.md").is_some());
    assert!(SearchFilter::from_glob_tool("./.env*").is_some());
    for pattern in [
        "config/./*.md",
        "config/../.env*",
        "./config/./*.md",
        ".",
        "..",
    ] {
        assert!(SearchFilter::from_glob_tool(pattern).is_none(), "{pattern}");
    }
}
