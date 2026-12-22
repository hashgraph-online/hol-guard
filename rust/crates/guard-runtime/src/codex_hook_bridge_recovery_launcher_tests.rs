use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn scratch(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("guard-launch-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("project")).unwrap();
    base.canonicalize().unwrap()
}

fn program(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A tool install: the launcher and its interpreter share `venv/bin`, and a
/// link to the launcher sits in the folder on `PATH`.
fn tool_install(base: &Path, venv: &str) -> (Launchers, PathBuf) {
    let venv = base.join(venv);
    program(&venv.join("bin/python"), "#!/bin/sh\n");
    program(&venv.join("bin/hol-guard"), "#!/bin/sh\n");
    let shared = base.join("local/bin");
    std::fs::create_dir_all(&shared).unwrap();
    symlink(venv.join("bin/hol-guard"), shared.join("hol-guard")).unwrap();
    let python = venv.join("bin/python").to_string_lossy().into_owned();
    (Launchers::from_start_command(&[python]), shared)
}

fn judge(launchers: &Launchers, program: &str, base: &Path, search: &[&Path]) -> Launch {
    let search = std::env::join_paths(search).unwrap();
    let shell = Shell {
        workdir: Some(&base.join("project")),
        search_path: search.to_str().unwrap(),
        home: Some(base),
    };
    launchers.judge(program, &shell)
}

#[test]
fn a_pipx_and_a_uv_install_run_by_name() {
    for (name, venv) in [
        ("pipx", "share/pipx/venvs/hol-guard"),
        ("uv", "share/uv/tools/hol-guard"),
    ] {
        let base = scratch(name);
        let (launchers, shared) = tool_install(&base, venv);
        let found = judge(&launchers, "hol-guard", &base, &[&shared]);
        assert_eq!(found, Launch::Installed, "{name}");
    }
}

#[test]
fn a_program_planted_under_the_name_is_refused_with_the_real_path() {
    for (name, planted) in [
        ("bin", "project/bin/hol-guard"),
        ("venv", "project/.venv/bin/hol-guard"),
        ("node", "project/node_modules/.bin/hol-guard"),
        ("here", "project/hol-guard"),
    ] {
        let base = scratch(name);
        let (launchers, shared) = tool_install(&base, "venv");
        program(&base.join(planted), "#!/bin/sh\n");
        let real = base.join("venv/bin/hol-guard");
        let refused = Launch::Other(Some(real.to_string_lossy().into_owned()));
        // Whether or not this hook's `PATH` names the folder.
        let folder = base.join(planted);
        let folder = folder.parent().unwrap();
        for search in [vec![folder, shared.as_path()], vec![shared.as_path()]] {
            assert_eq!(
                judge(&launchers, "hol-guard", &base, &search),
                refused,
                "{name}"
            );
        }
        let spelled = real.to_string_lossy().into_owned();
        assert_eq!(judge(&launchers, &spelled, &base, &[]), Launch::Installed);
        let other = base.join(planted).to_string_lossy().into_owned();
        assert_eq!(judge(&launchers, &other, &base, &[]), refused);
    }
}

#[test]
fn a_link_is_judged_by_where_it_leads() {
    let base = scratch("link");
    let (launchers, shared) = tool_install(&base, "venv");
    program(&base.join("elsewhere/tool"), "#!/bin/sh\n");
    std::fs::create_dir_all(base.join("project/bin")).unwrap();
    let link = base.join("project/bin/hol-guard");
    symlink(base.join("elsewhere/tool"), &link).unwrap();
    assert_ne!(
        judge(&launchers, "hol-guard", &base, &[&shared]),
        Launch::Installed
    );
    std::fs::remove_file(&link).unwrap();
    symlink(base.join("venv/bin/hol-guard"), &link).unwrap();
    assert_eq!(
        judge(&launchers, "hol-guard", &base, &[&shared]),
        Launch::Installed
    );
}

#[test]
fn a_relative_search_entry_is_read_from_the_working_folder() {
    let base = scratch("relative");
    let (launchers, shared) = tool_install(&base, "venv");
    program(&base.join("project/tools/hol-guard"), "#!/bin/sh\n");
    let search = [Path::new("tools"), shared.as_path()];
    assert_ne!(
        judge(&launchers, "hol-guard", &base, &search),
        Launch::Installed
    );
}

#[test]
fn a_user_install_and_the_desktop_wrapper_are_recognized() {
    let base = scratch("user");
    program(&base.join("system/python3"), "#!/bin/sh\n");
    program(&base.join(".local/bin/hol-guard"), "#!/bin/sh\n");
    let start = [
        base.join("system/python3").to_string_lossy().into_owned(),
        "-c".to_owned(),
        format!(
            "import sys;sys.path.insert(0, '{}');",
            base.join(".local/lib/python3.12/site-packages").display()
        ),
    ];
    let launchers = Launchers::from_start_command(&start);
    let bin = base.join(".local/bin");
    assert_eq!(
        judge(&launchers, "hol-guard", &base, &[&bin]),
        Launch::Installed
    );

    let core = base.join("core/current-hol-guard");
    program(&core, "#!/bin/sh\n");
    let launchers = Launchers::from_start_command(&[core.to_string_lossy().into_owned()]);
    let wrapper = base.join("shim/hol-guard");
    let text = format!(
        "#!/bin/sh\n# {DESKTOP_WRAPPER_MARKER}\nset -eu\nexec '{}' \"$@\"\n",
        core.display()
    );
    program(&wrapper, &text);
    let shim = base.join("shim");
    assert_eq!(
        judge(&launchers, "hol-guard", &base, &[&shim]),
        Launch::Installed
    );
    program(&wrapper, &format!("{text}true\n"));
    assert_ne!(
        judge(&launchers, "hol-guard", &base, &[&shim]),
        Launch::Installed
    );
}
