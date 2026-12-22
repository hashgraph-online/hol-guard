//! Display-only spelling of an already saved Cloud Actions issuer.
//!
//! Kept separate from the shared sync transport: the build-time catalog
//! compiler reuses that transport, but does not render saved pairing data.

use crate::guard_sync_transport::{
    DOCKER_LAB_GUARD_HOSTS, LOOPBACK_GUARD_HOSTS, PRODUCTION_GUARD_ORIGINS, STAGING_GUARD_ORIGINS,
};

/// Preserve the legacy issuer spelling for the offline status display only.
/// Never use this projection to construct an OAuth request or grant access.
/// The staging setting is the calling CLI's existing setting, not a runtime
/// environment lookup. Do not display authority user information.
pub fn saved_pairing_display_origin(issuer: &str, staging_setting: &str) -> Option<String> {
    let url = crate::python_url::urlsplit(issuer).ok()?;
    if !matches!(url.scheme.as_str(), "http" | "https")
        || url.netloc.is_empty()
        || url.netloc.contains('@')
        || url.netloc.chars().any(char::is_control)
    {
        return None;
    }
    let origin = format!("{}://{}", url.scheme, url.netloc);
    let permitted = PRODUCTION_GUARD_ORIGINS.contains(&origin.as_str())
        || STAGING_GUARD_ORIGINS.contains(&origin.as_str())
        || staging_setting
            .split(',')
            .map(|entry| entry.split_once('|').map_or(entry, |(origin, _)| origin))
            .any(|configured| crate::codex_output_py::py_strip(configured) == origin)
        || url.hostname().is_some_and(|host| {
            LOOPBACK_GUARD_HOSTS.contains(&host.as_str())
                || DOCKER_LAB_GUARD_HOSTS.contains(&host.as_str())
        });
    permitted.then_some(origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_origin_keeps_caller_spelling_and_the_existing_allowlist() {
        let staging = " https://placeholder.example:443 | /points ";
        for (issuer, expected) in [
            ("https://hol.org/guard", Some("https://hol.org")),
            ("https://HOL.ORG/guard", None),
            ("HTTP://LOCALHOST:80/docs", Some("http://LOCALHOST:80")),
            ("http://[::1]:80/docs", Some("http://[::1]:80")),
            (
                "https://placeholder.example:443/status",
                Some("https://placeholder.example:443"),
            ),
            ("https://placeholder.example/status", None),
            ("https://different.example/status", None),
        ] {
            assert_eq!(
                saved_pairing_display_origin(issuer, staging).as_deref(),
                expected
            );
        }
    }
}
