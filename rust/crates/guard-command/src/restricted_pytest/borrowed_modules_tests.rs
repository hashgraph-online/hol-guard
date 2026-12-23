use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

/// A linked worktree and the main checkout it was added from.
struct Checkout {
    _directory: tempfile::TempDir,
    root: PathBuf,
    worktree: PathBuf,
    main: PathBuf,
}

fn checkout() -> Checkout {
    checkout_named("main")
}

fn checkout_named(name: &str) -> Checkout {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (worktree, main) = (root.join("feature"), root.join(name));
    let admin = main.join(".git/worktrees/feature");
    fs::create_dir_all(&admin).unwrap();
    fs::create_dir_all(worktree.join("bin")).unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", worktree.join(".git").display()),
    )
    .unwrap();
    fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", admin.display()),
    )
    .unwrap();
    fs::write(worktree.join("package.json"), "{}").unwrap();
    fs::write(worktree.join("sum.test.ts"), "").unwrap();
    let node = worktree.join("bin/node");
    fs::write(&node, b"\x7fELFnative-fixture").unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    Checkout {
        _directory: directory,
        root,
        worktree,
        main,
    }
}

/// Installs the test runners below `modules`.
fn install(modules: &Path) {
    for entry in [
        "vitest/vitest.mjs",
        "jest/bin/jest.js",
        "tsx/dist/loader.mjs",
        "tsx/dist/cli.mjs",
        "eslint/bin/eslint.js",
    ] {
        let entry = modules.join(entry);
        fs::create_dir_all(entry.parent().unwrap()).unwrap();
        fs::write(entry, "").unwrap();
    }
}

fn plan(operation: &str, command: &[&str], checkout: &Checkout, cwd: &Path) -> Value {
    let reply = authority::evaluate(
        operation,
        &json!({
            "command": command,
            "workspace": checkout.worktree,
            "cwd": cwd,
            "home": null,
            "platform": "darwin",
            "backend_executable": "/usr/bin/true",
            "search_path": checkout.worktree.join("bin"),
        }),
    );
    assert!(reply["value"].is_object(), "{command:?} {reply}");
    reply["value"].clone()
}

/// Every contained run that loads packages, with the operation planning it.
const RUNS: &[(&str, &[&str])] = &[
    ("prepare_vitest", &["vitest", "run"]),
    ("prepare_vitest", &["npx", "vitest", "run"]),
    ("prepare_vitest", &["jest"]),
    ("prepare_vitest", &["tsx", "--test", "sum.test.ts"]),
    ("prepare_node", &["node", "--test"]),
    ("prepare_inline", &["node", "-e", "require('eslint')"]),
    ("prepare_node_tool", &["eslint", "."]),
];

#[test]
fn a_run_reads_the_packages_its_linked_worktree_borrows() {
    let checkout = checkout();
    let modules = checkout.main.join("node_modules");
    install(&modules);
    symlink(&modules, checkout.worktree.join("node_modules")).unwrap();
    for (operation, command) in RUNS {
        let plan = plan(operation, command, &checkout, &checkout.worktree);
        assert_eq!(plan["read_only_roots"], json!([modules]), "{command:?}");
    }
}

#[test]
fn a_package_below_the_worktree_reads_every_level_it_borrows() {
    let checkout = checkout();
    let app = checkout.worktree.join("web");
    fs::create_dir(&app).unwrap();
    let (own, shared) = (
        checkout.main.join("web/node_modules"),
        checkout.main.join("node_modules"),
    );
    install(&own);
    install(&shared);
    symlink(&own, app.join("node_modules")).unwrap();
    symlink(&shared, checkout.worktree.join("node_modules")).unwrap();
    let below = plan("prepare_vitest", &["vitest", "run"], &checkout, &app);
    assert_eq!(below["read_only_roots"], json!([own, shared]));
    // From the top, only the top level is on the way.
    let top = plan(
        "prepare_vitest",
        &["vitest", "run"],
        &checkout,
        &checkout.worktree,
    );
    assert_eq!(top["read_only_roots"], json!([shared]));
}

#[test]
fn packages_linked_from_anywhere_else_are_not_granted() {
    let checkout = checkout();
    let link = checkout.worktree.join("node_modules");
    let elsewhere = checkout.root.join("elsewhere/node_modules");
    let hidden = checkout.main.join(".git/node_modules");
    // A folder of the main checkout that holds no packages by name.
    let renamed = checkout.main.join("secrets");
    for modules in [&elsewhere, &hidden, &renamed] {
        install(modules);
        symlink(modules, &link).unwrap();
        for (operation, command) in RUNS {
            let plan = plan(operation, command, &checkout, &checkout.worktree);
            assert!(plan.get("read_only_roots").is_none(), "{command:?} {plan}");
        }
        fs::remove_file(&link).unwrap();
    }
    // An installed copy of its own needs no grant either.
    install(&link);
    for (operation, command) in RUNS {
        let plan = plan(operation, command, &checkout, &checkout.worktree);
        assert!(plan.get("read_only_roots").is_none(), "{command:?} {plan}");
    }
}

#[test]
fn a_package_link_cannot_grant_a_checkout_named_node_modules() {
    let checkout = checkout_named("node_modules");
    let link = checkout.worktree.join("node_modules");
    symlink(&checkout.main, &link).unwrap();
    assert!(borrowed(&link, &checkout.worktree, None).is_none());
    fs::remove_file(&link).unwrap();
    // A package directory below that same checkout remains a valid grant.
    let modules = checkout.main.join("app/node_modules");
    install(&modules);
    symlink(&modules, &link).unwrap();
    assert_eq!(borrowed(&link, &checkout.worktree, None), Some(modules));
}

#[test]
fn a_checkout_that_does_not_know_the_worktree_grants_nothing() {
    let checkout = checkout();
    let modules = checkout.main.join("node_modules");
    install(&modules);
    symlink(&modules, checkout.worktree.join("node_modules")).unwrap();
    // The pointer in the workspace names the checkout, but the entry it
    // names belongs to another worktree.
    fs::write(
        checkout.main.join(".git/worktrees/feature/gitdir"),
        format!("{}\n", checkout.root.join("other/.git").display()),
    )
    .unwrap();
    for (operation, command) in RUNS {
        let plan = plan(operation, command, &checkout, &checkout.worktree);
        assert!(plan.get("read_only_roots").is_none(), "{command:?} {plan}");
    }
}

#[test]
fn a_python_plan_is_returned_unchanged() {
    let checkout = checkout();
    let modules = checkout.main.join("node_modules");
    install(&modules);
    symlink(&modules, checkout.worktree.join("node_modules")).unwrap();
    let plan = json!({
        "profile_version": "python-eval-readonly-v1",
        "workspace": checkout.worktree,
        "cwd": checkout.worktree,
    });
    assert_eq!(granted(plan.clone(), None), plan);
}
