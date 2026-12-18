//! Lexical authoring metadata only. This function neither resolves nor opens a URL.
use crate::python_url::urlsplit;

pub(crate) fn valid_homepage(raw: &str) -> bool {
    if !raw.is_ascii()
        || raw.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
        || raw.contains(['\\', '"', '<', '>', '{', '}', '`'])
    {
        return false;
    }
    let Ok(parts) = urlsplit(raw) else {
        return false;
    };
    parts.scheme == "https"
        && !parts.netloc.contains('@')
        && parts.hostname().is_some()
        && parts.query.is_empty()
        && matches!(parts.port(), Ok(None | Some(443)))
}
