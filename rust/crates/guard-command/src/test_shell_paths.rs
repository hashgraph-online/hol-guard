//! How a test writes a folder of its own into a shell command.
use std::path::Path;

/// `path` as a shell word. Windows agents write `/`, because the shell there
/// takes an unquoted `\\` as an escape; elsewhere the path stays as it is.
pub(crate) fn shell_word(path: &Path) -> String {
    let text = path.to_str().expect("a test path is text");
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.to_owned()
    }
}

/// The long, link-free name of a folder that exists, as a shell word. A
/// Windows temporary folder is often named by its short 8.3 form.
pub(crate) fn real_shell_word(path: &Path) -> String {
    shell_word(&crate::runtime_read_paths::canonicalize_text(path).unwrap())
}
