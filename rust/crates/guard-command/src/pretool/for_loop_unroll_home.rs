//! The home directory a written-out loop header may name.

/// The home directory as the loop's shell spells it, or `None` when the
/// written-out text cannot carry it. A Windows home is a drive path such as
/// `C:\Users\dev`, and the request's POSIX shell reads a backslash as an
/// escape, so the text writes the forward-slash spelling of the same
/// directory, `C:/Users/dev`, which Windows opens unchanged. A drive spelling
/// counts only where the host reads it as absolute: elsewhere `C:/Users`
/// names a relative directory, and the review stays.
pub(super) fn header_home(home: &str) -> Option<String> {
    let bytes = home.as_bytes();
    let drive = bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let spelled = if drive {
        home.replace('\\', "/")
    } else {
        home.to_owned()
    };
    let spelled = spelled.trim_end_matches('/');
    let body = if drive { &spelled[2..] } else { spelled };
    (body.starts_with('/')
        && body.len() > 1
        && super::safe_value(spelled)
        && (!drive || std::path::Path::new(spelled).is_absolute()))
    .then(|| spelled.to_owned())
}
