use super::Project;
use std::path::Path;

fn tree(label: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "guard-workspace-modules-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("project/pkg")).unwrap();
    std::fs::create_dir_all(root.join("project/.git/hooks")).unwrap();
    std::fs::create_dir_all(root.join("outside")).unwrap();
    std::fs::write(root.join("project/pkg/__init__.py"), "").unwrap();
    std::fs::write(root.join("project/.git/hooks/mod.py"), "").unwrap();
    std::fs::write(root.join("outside/mod.py"), "").unwrap();
    root
}

#[test]
fn a_module_inside_the_workspace_is_held_by_it() {
    let root = tree("inside");
    let project = Project::of(Some(&root.join("project")));
    assert!(project.holds(&root.join("project/pkg/__init__.py")));
    assert!(project.holds(&root.join("project/pkg/../pkg/__init__.py")));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_module_outside_the_workspace_or_under_git_is_not() {
    let root = tree("outside");
    let project = Project::of(Some(&root.join("project")));
    assert!(!project.holds(&root.join("outside/mod.py")));
    assert!(!project.holds(&root.join("project/../outside/mod.py")));
    assert!(!project.holds(&root.join("project/.git/hooks/mod.py")));
    assert!(!project.holds(&root.join("project")));
    assert!(!project.holds(&root.join("project/missing.py")));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("outside/mod.py"), root.join("project/link.py"))
            .unwrap();
        assert!(!project.holds(&root.join("project/link.py")));
    }
    assert!(!Project::of(None).holds(&root.join("project/pkg/__init__.py")));
    assert!(
        !Project::of(Some(Path::new("/nonexistent-guard-workspace")))
            .holds(&root.join("project/pkg/__init__.py"))
    );
    let _ = std::fs::remove_dir_all(&root);
}
