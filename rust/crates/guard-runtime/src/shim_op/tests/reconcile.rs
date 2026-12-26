use std::collections::BTreeMap;

use serde_json::json;

use super::{decode, request};

#[test]
fn reconcile_only_repairs_enrolled_package_shims() {
    let base = tempfile::tempdir().expect("temporary home");
    let guard_home = base.path().join("guard");
    let mut repair = request("reconcile");
    repair.guard_home = guard_home.to_string_lossy().into_owned();
    repair.facts.home = base.path().to_string_lossy().into_owned();
    repair.facts.cwd = repair.facts.home.clone();
    let interpreter = base.path().join(if cfg!(windows) {
        "python.exe"
    } else {
        "python3"
    });
    std::fs::write(&interpreter, "interpreter fixture").expect("interpreter file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&interpreter, std::fs::Permissions::from_mode(0o700))
            .expect("runnable interpreter fixture");
    }
    repair.facts.executable = interpreter.to_string_lossy().into_owned();
    repair.facts.environ = BTreeMap::from([
        ("PATH".to_owned(), String::new()),
        ("HOME".to_owned(), repair.facts.home.clone()),
        ("USERPROFILE".to_owned(), repair.facts.home.clone()),
    ]);
    repair.home_dir = Some(repair.facts.home.clone());
    // A caller-supplied manager list cannot enroll a package manager.
    repair.managers = Some(vec!["npm".to_owned(), "yarn".to_owned()]);
    let empty = decode(&repair).result.expect("empty report");
    assert_eq!(
        empty,
        json!({"initial": {"manifest_state": "absent", "installed_managers": []}})
    );
    let bin = guard_home.join("package-shims").join("bin");
    assert!(!bin.exists());

    let mut install = repair.clone();
    install.subop = "install".to_owned();
    install.managers = Some(vec!["npm".to_owned()]);
    let installed = decode(&install);
    assert_eq!(installed.status, "ok", "{:?}", installed.detail);
    std::fs::remove_file(bin.join("npm")).expect("installed package shim");

    let repaired = decode(&repair).result.expect("repair result");
    assert_eq!(repaired["initial"]["installed_managers"], json!(["npm"]));
    assert_eq!(repaired["repaired"], json!(["npm"]));
    assert_eq!(
        repaired["verified"]["manager_details"][0]["integrity"],
        "ok"
    );
    assert!(!bin.join("yarn").exists());

    #[cfg(unix)]
    {
        assert_eq!(
            repaired["verified"]["manager_details"][0]["path_active"],
            false
        );
        repair.facts.shim_dir_transient = Some(false);
        let mut profile = repair.clone();
        profile.subop = "ensure_package_shim_profile".to_owned();
        let profile = decode(&profile);
        assert_eq!(profile.status, "ok", "{:?}", profile.detail);
        let healthy = decode(&repair).result.expect("profile-aware report");
        assert_eq!(
            healthy["verified"]["manager_details"][0]["path_active"],
            true
        );
        assert_eq!(healthy["repaired"], json!([]));
    }
}
