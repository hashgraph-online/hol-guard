use super::*;

#[test]
fn verbatim_disk_prefix_matches_drive_prefix() {
    let path = Path::new(r"\\?\C:\Work\Example\Data\Local\Temp\home\native-runtime");
    let prefix = Path::new(r"C:\Work\Example\Data\Local\Temp\home");
    assert!(path_has_prefix(path, prefix));
    assert!(path_has_prefix(
        prefix,
        Path::new(r"\\?\C:\Work\Example\Data\Local\Temp\home")
    ));
}

#[test]
fn windows_prefix_compare_is_case_insensitive_and_rejects_siblings() {
    let path = Path::new(r"\\?\C:\Work\EXAMPLE\Data\Local\Temp\Home");
    let prefix = Path::new(r"c:\work\example\data\local\temp\home");
    assert!(path_has_prefix(path, prefix));
    assert!(!path_has_prefix(
        Path::new(r"\\?\C:\Work\Example\Data\Local\Temp\other"),
        Path::new(r"C:\Work\Example\Data\Local\Temp\home")
    ));
}

#[test]
fn verbatim_unc_prefix_matches_unc_prefix() {
    let path = Path::new(r"\\?\UNC\server\share\home\native-runtime");
    let prefix = Path::new(r"\\server\share\home");
    assert!(path_has_prefix(path, prefix));
    assert!(!path_has_prefix(path, Path::new(r"\\other\share\home")));
}
#[test]
fn win32_child_is_within_verbatim_root() {
    let root = Path::new(r"\\?\C:\Work\Example\Data\Local\Temp\home");
    let child = Path::new(r"C:\Work\Example\Data\Local\Temp\home\native-runtime");
    assert!(path_is_within(child, root));
    assert!(!path_is_within(
        Path::new(r"C:\Work\Example\Data\Local\Temp\other"),
        root
    ));
}

#[test]
fn verbatim_existing_directory_binds() {
    let directory = std::env::temp_dir().join(format!("hg-bind-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let display = directory.display().to_string();
    let verbatim = PathBuf::from(format!(r"\\?\{display}"));
    let binding = bind_directory(&verbatim, &directory, &directory, |_, _, _, _| Ok(()));
    let _ = std::fs::remove_dir_all(&directory);
    binding.expect("verbatim spelling of an existing directory opens");
}
