use super::super::app_bundle_rg_tests::Apps;
use super::super::*;
use super::*;

/// In a real box the app's `rg` runs, its neighbor does not answer for a tool
/// found further along, and the program cannot be written.
#[test]
fn a_box_runs_the_apps_rg_and_nothing_else_from_the_bundle() {
    let apps = Apps::new("run");
    let workspace = apps.workspace();
    let search_path = apps.search_path(&apps.resources());
    let (exec_roots, sandbox_path) = super::super::toolchains::workspace_exec_roots(
        &search_path,
        None,
        &workspace,
        None,
        false,
        false,
        false,
    );
    fs::create_dir_all(apps.root.join("private/tmp")).unwrap();
    // The tools folder is granted here so the box has somewhere to fall back.
    let mut exec_roots = exec_roots;
    let tools = apps.root.join("tools");
    exec_roots.push(tools.clone());
    let sandbox_path = format!("{sandbox_path}:{}", tools.display());
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace.clone(),
        private_root: apps.root.join("private"),
        command: vec!["/bin/sh".into(), "-c".into(), "rg".into()],
        exec_roots,
        ..Input::default()
    };
    let profile =
        workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let run = |command: &str| {
        let output = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", command])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", &sandbox_path)
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )
    };
    assert_eq!(run("rg"), (true, "bundled".to_owned()), "{profile}");
    assert_eq!(
        run("helper"),
        (true, "other-helper".to_owned()),
        "{profile}"
    );
    let neighbor = apps.resources().join("helper");
    assert!(!run(&format!("'{}'", neighbor.display())).0);
    let program = apps.resources().join("codex-cli/codex-path/rg");
    assert!(!run(&format!("echo x >> '{}'", program.display())).0);
}
