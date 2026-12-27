use super::*;

#[test]
fn the_text_is_read_back_from_the_argv_and_from_no_other() {
    let argv = workspace_shell_argv("echo hi").expect("a shell");
    assert_eq!(workspace_shell_script(&argv), Some("echo hi"));
    let mut longer = argv.clone();
    longer.push("x".to_owned());
    assert_eq!(workspace_shell_script(&longer), None);
    let mut other = argv.clone();
    other[0] = "/bin/zsh".to_owned();
    assert_eq!(workspace_shell_script(&other), None);
    assert_eq!(workspace_shell_script(&argv[..argv.len() - 1]), None);
    assert_eq!(workspace_shell_script(&[]), None);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn another_system_keeps_its_own_shell() {
    assert_eq!(workspace_shell(), Some(["/bin/sh", "-c"].as_slice()));
    assert!(!changes_the_shell("BASH_FUNC_git%%"));
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const BIN: &[&str] = &["/bin/bash", "--posix", "-c"];
    const USR_BIN: &[&str] = &["/usr/bin/bash", "--posix", "-c"];

    fn only(name: &'static str) -> impl Fn(&Path) -> Option<PathBuf> {
        move |path| (path == Path::new(name)).then(|| path.to_path_buf())
    }

    #[test]
    fn the_first_trusted_bash_is_taken_and_never_another_shell() {
        assert_eq!(choose(|path| Some(path.to_path_buf())), Some(BIN));
        assert_eq!(choose(only("/usr/bin/bash")), Some(USR_BIN));
        assert_eq!(choose(only("/bin/sh")), None);
        assert_eq!(choose(|_| None), None);
    }

    #[test]
    fn dash_is_not_the_boxes_shell() {
        let dash = ["/bin/sh", "-c", "true"].map(str::to_owned);
        assert_eq!(workspace_shell_script(&dash), None);
        // Without POSIX mode bash runs the file BASH_ENV names.
        let plain = ["/bin/bash", "-c", "true"].map(str::to_owned);
        assert_eq!(workspace_shell_script(&plain), None);
    }

    #[test]
    fn a_bash_others_can_change_is_not_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let bash = root.path().join("bash");
        std::fs::copy("/bin/bash", &bash).unwrap();
        std::fs::set_permissions(&bash, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(choose(|_| trusted_backend_executable(&bash)), None);
    }

    #[test]
    fn only_what_bash_imports_is_dropped() {
        for name in ["BASH_FUNC_git%%", "SHELLOPTS", "BASHOPTS"] {
            assert!(changes_the_shell(name), "{name}");
        }
        for name in ["PATH", "BASH_ENV", "SHELL", "GIT_AUTHOR_NAME"] {
            assert!(!changes_the_shell(name), "{name}");
        }
    }
}
