use super::{any_linked, unreadable, MAX_ENTRIES};
use std::cell::Cell;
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

#[test]
fn the_folders_a_command_names_are_looked_in_too() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    let member = root.join("packages/one");
    install(&member.join("node_modules/uvu"), Some(&store));
    create_dir_all(member.join("test")).unwrap();
    write(member.join("test/a.test.mjs"), "").unwrap();
    // Nothing is installed at the root itself.
    assert!(!hidden("pnpm test", &root));
    for command in [
        "pnpm -C packages/one test",
        "pnpm --dir=packages/one test",
        "bun --cwd 'packages/one' test",
        "node --test packages/one/test/a.test.mjs",
        "cd packages && pnpm -C one test",
        "cd\tpackages/one && node --test",
        "cd packages/one; pnpm test",
        "cd packages/one&&pnpm test",
    ] {
        assert!(hidden(command, &root), "{command}");
    }
    // A path outside the session's folder says nothing about its packages.
    let other = root.join("packages/two");
    create_dir_all(&other).unwrap();
    assert!(!hidden("node --test ../one/test/a.test.mjs", &other));
}

#[test]
fn a_pattern_names_the_folder_its_literal_part_ends_in() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    install(&root.join("web/node_modules/uvu"), Some(&store));
    create_dir_all(root.join("web/test")).unwrap();
    for command in [
        "node --test 'web/test/*.mjs'",
        "node --test web/test/*.mjs",
        "node --test 'web/**/*.test.mjs'",
        "node --test 'web/{test,src}/a.mjs'",
        "npx vitest run --root=web",
        "npx vitest run -t adds web/test",
    ] {
        assert!(hidden(command, &root), "{command}");
    }
    // The pattern itself starts at the root, where nothing is installed.
    assert!(!hidden("node --test '*.mjs'", &root));
    // Text to find in a test's name is no folder, though one is called that.
    for command in [
        "bun test --test-name-pattern=web test/root.test.ts",
        "bun test --test-name-pattern web test/root.test.ts",
        "npx vitest run -t web",
    ] {
        assert!(!hidden(command, &root), "{command}");
    }
}

#[test]
fn a_folder_named_like_a_pattern_is_looked_up_by_its_name() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    install(&root.join("web/[slug]/node_modules/uvu"), Some(&store));
    std::fs::write(root.join("web/[slug]/check.test.mjs"), "").unwrap();
    assert!(hidden("node 'web/[slug]/check.test.mjs'", &root));
    // As a pattern it stands for `web`, where nothing is installed.
    assert!(!hidden("node --test 'web/[abc]/check.test.mjs'", &root));
}

#[test]
fn an_option_that_takes_a_name_names_a_folder_only_as_a_path() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    install(&root.join("web/node_modules/uvu"), Some(&store));
    std::fs::write(root.join("web/lines.mjs"), "").unwrap();
    for command in [
        "npx vitest run --reporter web",
        "npx vitest run --reporter=web",
        "npx vitest run --environment web",
        "npx vitest run --environment=web",
        "npx vitest run --pool web",
        "npx vitest run --environment nowhere/lines.mjs",
        "npx vitest run --mode web",
        "npx vitest run --mode web/lines.mjs",
        "npx vitest run --mode=./web/lines.mjs",
        "node --test --test-reporter web",
        "node --test --test-reporter=web",
        "node --test --test-reporter web/lines.mjs",
        "node --test --test-reporter=web/lines.mjs",
    ] {
        assert!(!hidden(command, &root), "{command}");
    }
    for command in [
        "node --test --test-reporter=./web/lines.mjs",
        "node --test --test-reporter ./web/lines.mjs",
        "npx vitest run --reporter ./web/lines.mjs",
        "npx mocha --reporter web/lines.mjs",
        "npx vitest run --environment web/lines.mjs",
        "npx vitest run --environment=web/lines.mjs",
        "npx vitest run --pool web/lines.mjs",
        "npx vitest run --pool=web/lines.mjs",
        // The word after an option that takes no value is a path of its own.
        "node --test web/lines.mjs",
        "npx vitest run --coverage web",
        "pnpm -C web test",
        "npx vitest run --reporter dot web",
    ] {
        assert!(hidden(command, &root), "{command}");
    }
}

#[test]
fn the_folder_a_cd_names_is_read_as_the_shell_reads_it() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    let app = root.join("app");
    create_dir_all(&app).unwrap();
    for name in ["web&docs", "a;b", "it's", "two words"] {
        install(&root.join(name).join("node_modules/uvu"), Some(&store));
    }
    for command in [
        "cd '../web&docs' && node --test",
        "cd \"../web&docs\"&&node --test",
        "cd ../web\\&docs && node --test",
        "cd \"../a;b\"; node --test",
        "cd \"../it's\" && node --test",
        "cd ../it\\'s && node --test",
        "cd '../two words'\nnode --test",
        "cd ../two\\ words && node --test",
    ] {
        assert!(hidden(command, &app), "{command}");
    }
    // What follows the step is not part of the folder's name.
    assert!(!hidden("cd ../web && node --test", &app));
    assert!(
        !hidden("cd '../web&docs", &app),
        "an open quote names nothing"
    );
}

#[test]
fn a_workspace_root_answers_for_its_members() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("all"));
    // Only the members ask for packages, so the root lists none by name.
    for kept in [".pnpm", ".bun"] {
        let modules = root.join(kept).join("node_modules");
        let package = modules.join(kept).join("uvu@1.0.0/node_modules/uvu");
        assert!(!hidden("pnpm --filter one test", &root.join(kept)));
        install(&package, Some(&store));
        assert!(hidden("pnpm --filter one test", &root.join(kept)), "{kept}");
    }
}

#[test]
fn a_crowded_folder_is_not_read_to_its_end() {
    let root = tempfile::tempdir().unwrap();
    let (store, root) = (root.path().join("store"), root.path().join("app"));
    let modules = root.join("node_modules");
    // Hidden names, scope folders and what they hold count like a package.
    for index in 0..40 {
        create_dir_all(modules.join(format!(".hidden-{index}"))).unwrap();
        create_dir_all(modules.join(format!("@scope-{index}/{index}"))).unwrap();
    }
    let left = Cell::new(MAX_ENTRIES);
    assert!(!any_linked(&modules, &left));
    assert_eq!(left.get(), 0);
    // A scope folder that leads back to its parent is not followed around.
    let circle = root.join("circle/node_modules");
    create_dir_all(&circle).unwrap();
    for scope in ["@a", "@b"] {
        symlink(&circle, circle.join(scope)).unwrap();
    }
    let left = Cell::new(MAX_ENTRIES);
    assert!(!any_linked(&circle, &left));
    // Its two names, and the same two once more behind each of them.
    assert_eq!(left.get(), MAX_ENTRIES - 6);
    install(&circle.join("left"), Some(&store));
    assert!(any_linked(&circle, &Cell::new(MAX_ENTRIES)));
}
