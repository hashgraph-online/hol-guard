use super::*;
use std::fs;
use std::time::Duration;

fn prefix() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for file in [
        "local/bin/tool",
        "local/lib/addon/a.node",
        "local/toolkit/lib/big.so",
        "share/data.txt",
        "app/bin/run",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "content").unwrap();
    }
    (directory, root)
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn a_shared_prefix_offers_modules_only_from_its_library_folders() {
    let (_directory, root) = prefix();
    let local = root.join("local");
    let system = [local.join("lib"), root.join("share")];
    assert_eq!(
        module_roots(&[local.clone(), root.join("app")], &system),
        [local.join("lib"), root.join("app")],
        "the toolkit beside the library folder offers nothing; a program's own folder still does"
    );
    assert_eq!(
        module_roots(&[local.join("toolkit")], &system),
        [local.join("toolkit")],
        "a program that lives in the toolkit keeps the toolkit"
    );
    assert_eq!(
        module_roots(&[local.join("lib")], &system),
        [local.join("lib")]
    );
}

#[test]
fn a_library_folder_that_links_out_of_the_prefix_offers_nothing() {
    let (_directory, root) = prefix();
    let local = root.join("local");
    let system = [local.join("lib")];
    std::os::unix::fs::symlink(root.join("app"), local.join("lib64")).unwrap();
    assert_eq!(
        module_roots(std::slice::from_ref(&local), &system),
        [local.join("lib")]
    );
}

#[test]
fn a_folder_inside_the_workspace_or_another_walk_is_not_walked_again() {
    let (_directory, root) = prefix();
    let local = root.join("local");
    let system = [local.join("lib"), root.join("share")];
    let planned = walks(
        vec![
            local.join("lib"),
            local.clone(),
            root.join("share"),
            root.join("app"),
            root.join("work/inside"),
        ],
        &root.join("work"),
        &system,
    );
    let walk = |name: &str, lenient_depth| Walk {
        root: root.join(name),
        lenient_depth,
    };
    assert_eq!(
        planned,
        [walk("app", 0), walk("local", 2), walk("share", 1)]
    );
}

#[test]
fn walks_run_together_return_what_each_returns_alone() {
    let (_directory, root) = prefix();
    let system = [root.join("local/lib"), root.join("share")];
    let planned = walks(
        vec![root.join("local"), root.join("share"), root.join("app")],
        &root.join("work"),
        &system,
    );
    let alone: Vec<_> = planned
        .iter()
        .map(|walk| collect_one(walk, &[], &Mutex::default(), soon()).unwrap())
        .collect();
    assert_eq!(
        collect(&planned, &[], &Mutex::default(), soon()).unwrap(),
        alone
    );
    assert_eq!(alone.iter().map(|found| found.0.len()).sum::<usize>(), 5);
}

#[test]
fn one_failed_walk_or_a_spent_deadline_fails_the_whole_index() {
    let (_directory, root) = prefix();
    let mut planned = walks(vec![root.join("app")], &root.join("work"), &[]);
    assert!(collect(&planned, &[], &Mutex::default(), Instant::now()).is_err());
    planned.push(Walk {
        root: root.join("missing"),
        lenient_depth: 1,
    });
    assert!(collect(&planned, &[], &Mutex::default(), soon()).is_err());
}

#[test]
fn more_walks_than_threads_all_run_in_order() {
    let (_directory, root) = prefix();
    let names: Vec<_> = (0..WALKERS * 3)
        .map(|index| format!("many/{index:02}"))
        .collect();
    for name in &names {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("file"), "content").unwrap();
    }
    let planned = walks(
        names.iter().map(|name| root.join(name)).collect(),
        &root.join("work"),
        &[],
    );
    let found = collect(&planned, &[], &Mutex::default(), soon()).unwrap();
    assert_eq!(found.len(), names.len());
    for ((grants, _), name) in found.iter().zip(&names) {
        assert!(grants
            .iter()
            .any(|(path, ..)| *path == root.join(name).join("file")));
    }
}
