//! The box runs the app's own `rg` and nothing else from its bundle.
use super::toolchains::TEST_APPLICATIONS;
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

const SYSTEM: &str = "/usr/bin:/bin";

/// A made-up applications folder holding the bundle's layout, plus a folder of
/// other tools and a workspace.
pub(super) struct Apps {
    pub(super) root: PathBuf,
}

impl Drop for Apps {
    fn drop(&mut self) {
        TEST_APPLICATIONS.with(|folder| *folder.borrow_mut() = None);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn script(path: &Path, says: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\necho {says}\n")).unwrap();
    mode(path, 0o755);
}

impl Apps {
    pub(super) fn new(name: &str) -> Self {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = base.join(format!(".guard-app-rg-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("ws")).unwrap();
        let apps = Self { root };
        let resources = apps.resources();
        script(&resources.join("codex-cli/codex-path/rg"), "bundled");
        symlink("codex-cli/codex-path/rg", resources.join("rg")).unwrap();
        script(&resources.join("helper"), "bundled-helper");
        script(&apps.root.join("tools/helper"), "other-helper");
        TEST_APPLICATIONS.with(|folder| *folder.borrow_mut() = Some(apps.root.join("apps")));
        apps
    }

    pub(super) fn resources(&self) -> PathBuf {
        self.root.join("apps/ChatGPT.app/Contents/Resources")
    }

    pub(super) fn workspace(&self) -> PathBuf {
        self.root.join("ws")
    }

    pub(super) fn search_path(&self, first: &Path) -> String {
        let tools = self.root.join("tools");
        format!("{}:{}:{SYSTEM}", first.display(), tools.display())
    }

    fn outside(&self, program: &str, search_path: &str) -> bool {
        let workspace = self.workspace();
        launches_outside_exec_roots(
            [(program, vec![Some(workspace.clone())])],
            search_path,
            None,
            &workspace,
        )
    }
}

#[test]
fn the_apps_rg_runs_in_the_box_from_either_folder() {
    let apps = Apps::new("quiet");
    for folder in [
        apps.resources(),
        apps.resources().join("codex-cli/codex-path"),
    ] {
        let path = apps.search_path(&folder);
        assert!(!apps.outside("rg", &path), "{path}");
    }
}

#[test]
fn another_file_in_the_bundle_stays_reviewed() {
    let apps = Apps::new("other");
    let path = apps.search_path(&apps.resources());
    assert!(apps.outside("helper", &path));
    let spelled = apps.resources().join("helper");
    assert!(apps.outside(spelled.to_str().unwrap(), &path));
}

#[test]
fn a_look_alike_bundle_elsewhere_stays_reviewed() {
    let apps = Apps::new("lookalike");
    let planted = |base: &str| {
        let folder = apps.root.join(base).join("ChatGPT.app/Contents/Resources");
        script(&folder.join("rg"), "planted");
        apps.search_path(&folder)
    };
    assert!(apps.outside("rg", &planted("copy")));
    // One inside the workspace gets nothing from the bundle rule. It starts as
    // any program the workspace holds does, with the box around it.
    assert!(!apps.outside("rg", &planted("ws")));
}

#[test]
fn a_link_leading_elsewhere_or_a_file_others_can_write_stays_reviewed() {
    let apps = Apps::new("link");
    let path = apps.search_path(&apps.resources());
    let link = apps.resources().join("rg");
    let planted = apps.root.join("planted/rg");
    script(&planted, "planted");
    for target in [planted.as_path(), Path::new("helper")] {
        fs::remove_file(&link).unwrap();
        symlink(target, &link).unwrap();
        assert!(apps.outside("rg", &path), "{target:?}");
    }
    fs::remove_file(&link).unwrap();
    symlink("codex-cli/codex-path/rg", &link).unwrap();
    assert!(!apps.outside("rg", &path));
    mode(&apps.resources().join("codex-cli/codex-path/rg"), 0o777);
    assert!(apps.outside("rg", &path));
}

#[test]
fn a_machine_with_no_rg_keeps_the_review() {
    let apps = Apps::new("absent");
    // Only folders this test made, so the machine's own `rg` cannot answer.
    let tools = apps.root.join("tools");
    assert!(apps.outside("rg", tools.to_str().unwrap()));
}
