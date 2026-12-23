//! Git Bash mounts the user's temporary folder as `/tmp`.

use std::path::PathBuf;

/// The home whose `AppData\Local\Temp` is this process's `TEMP` and `TMP`, or
/// `None` on a machine whose temporary folder is somewhere else.
fn home_of_temporary_folder() -> Option<PathBuf> {
    let temporary = std::fs::canonicalize(std::env::var_os("TEMP")?).ok()?;
    let tmp = std::fs::canonicalize(std::env::var_os("TMP")?).ok()?;
    if temporary != tmp {
        return None;
    }
    let home = temporary.ancestors().nth(3)?.to_path_buf();
    let tail = temporary.strip_prefix(&home).ok()?;
    let expected: PathBuf = ["AppData", "Local", "Temp"].iter().collect();
    tail.to_string_lossy()
        .eq_ignore_ascii_case(&expected.to_string_lossy())
        .then_some(home)
}

#[test]
fn slash_tmp_names_the_users_temporary_folder() {
    let Some(home) = home_of_temporary_folder() else {
        return;
    };
    let home_text = home.to_string_lossy().into_owned();
    let context = crate::pretool::PathContext {
        home_dir: Some(&home_text),
        ..Default::default()
    };
    assert_eq!(
        super::git_bash_temporary_path("/tmp", context),
        Some(home.join("AppData").join("Local").join("Temp"))
    );
    assert_eq!(
        super::git_bash_temporary_path("/tmp/.s.PGSQL.5432", context),
        Some(
            home.join("AppData")
                .join("Local")
                .join("Temp")
                .join(".s.PGSQL.5432")
        )
    );
    assert_eq!(super::git_bash_temporary_path("/tmp/../etc", context), None);
    assert_eq!(super::git_bash_temporary_path("/tmpfile", context), None);
    assert_eq!(super::git_bash_temporary_path("/var/tmp", context), None);
}
