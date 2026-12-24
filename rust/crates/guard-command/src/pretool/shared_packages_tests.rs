use super::unreadable;
use std::fs::{create_dir_all, hard_link, write};
use std::os::unix::fs::symlink;
use std::path::Path;

const TEST: &str = "native_package_test_readonly_containment_required";

fn hidden(command: &str, cwd: &Path) -> bool {
    unreadable(Some(TEST), Some(command), cwd.to_str())
}

/// A package as its manager leaves it: its files are the store's when `store`
/// names one, else the project's own.
fn install(folder: &Path, store: Option<&Path>) {
    create_dir_all(folder).unwrap();
    let manifest = folder.join("package.json");
    match store {
        Some(store) => {
            create_dir_all(store).unwrap();
            let kept = store.join(folder.to_str().unwrap().replace('/', "+"));
            write(&kept, "{}").unwrap();
            hard_link(&kept, &manifest).unwrap();
        }
        None => write(&manifest, "{}").unwrap(),
    }
}

#[test]
fn packages_linked_from_a_store_are_told_from_copied_ones() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("app"));
    create_dir_all(&root).unwrap();
    assert!(!hidden("pnpm test", &root), "nothing installed");
    // npm copies.
    install(&root.join("node_modules/left"), None);
    install(&root.join("node_modules/@scope/right"), None);
    assert!(!hidden("npm test", &root));
    // Bun links the files into a folder of the project's own.
    let bun = root.with_file_name("bun");
    install(&bun.join("node_modules/@scope/right"), Some(&store));
    assert!(hidden("bun test", &bun));
    // pnpm names a folder that holds the links.
    let pnpm = root.with_file_name("pnpm");
    let kept = pnpm.join("node_modules/.pnpm/uvu@1.0.0/node_modules/uvu");
    install(&kept, Some(&store));
    symlink(&kept, pnpm.join("node_modules/uvu")).unwrap();
    for command in ["pnpm test", "pnpm test 2>&1 | tail -5", "npx tsc --noEmit"] {
        assert!(hidden(command, &pnpm), "{command}");
    }
}

#[test]
fn the_packages_are_those_of_the_folder_the_command_runs_in() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    install(&root.join("node_modules/uvu"), Some(&store));
    // A package of a workspace finds what is installed above it, and its own
    // sibling, which is no copy of a manager's.
    let member = root.join("packages/one");
    install(&member, None);
    create_dir_all(member.join("node_modules")).unwrap();
    symlink(&member, member.join("node_modules/one")).unwrap();
    assert!(hidden("pnpm test", &member));
    let beside = root.with_file_name("beside");
    install(&beside.join("node_modules/left"), None);
    assert!(!hidden("npm test", &beside));
    assert!(hidden("cd ../all/packages/one && pnpm test", &beside));
    assert!(hidden("cd \"../all\" && pnpm test", &beside));
    assert!(!hidden("cd ../beside && npm test", &root));
}

#[test]
fn only_a_profile_that_loads_packages_asks() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("store");
    install(&root.path().join("node_modules/uvu"), Some(&store));
    let ask = |reason| unreadable(reason, Some("x"), root.path().to_str());
    assert!(ask(Some("native_node_eval_readonly_containment_required")));
    assert!(ask(Some("native_vitest_readonly_containment_required")));
    for reason in [
        None,
        Some("native_python_eval_readonly_containment_required"),
        Some("native_pytest_readonly_containment_required"),
        Some("native_git_readonly_containment_required"),
    ] {
        assert!(!ask(reason), "{reason:?}");
    }
    assert!(!unreadable(Some(TEST), Some("pnpm test"), None));
}
