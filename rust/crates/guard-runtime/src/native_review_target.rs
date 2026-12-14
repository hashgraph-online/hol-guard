//! Select an ephemeral approval target using only the resident's verified home.
use std::path::Path;

use serde_json::{json, Value};
use url::form_urlencoded;

use super::{
    approval_link, handoff_url, maybe_loopback, now_micros, session_token, APPROVAL_CENTER_SURFACE,
};
use crate::daemon_policy_authority::load_guard_daemon_auth_token;
use crate::desktop_review_link as desktop;
use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(crate) fn review_target(args: &Value, home: &str) -> KindResult {
    let home = Path::new(home);
    let mode = args["mode"].as_str().ok_or(ERR_INVALID)?;
    match mode {
        "desktop" => {
            let installed = desktop::desktop_opens_requests(home);
            let target = args["request_id"]
                .as_str()
                .filter(|id| installed && desktop::valid_request_id(id))
                .map(desktop::desktop_request_url);
            return Ok(json!({"installed": installed, "url": target}));
        }
        "browser" | "share" | "live" | "protect" => {}
        _ => return Err(ERR_INVALID),
    }
    let url = args["url"].as_str().ok_or(ERR_INVALID)?;
    let target = select(
        url,
        mode,
        || load_guard_daemon_auth_token(home),
        now_micros(),
    );
    let desktop = if mode == "protect"
        && target.as_deref().is_some_and(|s| s != url)
        && !url.contains(['?', '#'])
    {
        desktop::desktop_review_url(home, url)
    } else {
        None
    };
    Ok(json!({"url": target, "desktop": desktop}))
}

fn select(
    url: &str,
    mode: &str,
    token: impl FnOnce() -> Option<String>,
    now: Option<i64>,
) -> Option<String> {
    if !maybe_loopback(url) {
        return (mode != "share").then(|| url.to_owned());
    }
    // Check the original authority before allowing any browser normalization.
    // Never attach a session to credentials, ambiguous hosts or invalid ports.
    if url.contains('\\') || url.chars().any(|c| c.is_ascii_control()) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let origin = format!("{}://{authority}", scheme.to_ascii_lowercase());
    if !approval_link(&origin)?.loopback || url::Url::parse(&origin).is_err() {
        return None;
    }
    let Some(token) = token() else {
        return (mode == "live").then(|| url.to_owned());
    };
    let now = now?;
    let normalized = format!("{}://{rest}", scheme.to_ascii_lowercase());
    let short = handoff_url(&normalized, &token, now);
    if mode == "share" || short.is_some() {
        return short;
    }
    let (base, fragment) = normalized.split_once('#').unwrap_or((&normalized, ""));
    let mut pairs = form_urlencoded::Serializer::new(String::new());
    for (key, value) in form_urlencoded::parse(fragment.as_bytes()) {
        if key != "guard-token" {
            pairs.append_pair(&key, &value);
        }
    }
    pairs.append_pair(
        "guard-token",
        &session_token(&token, APPROVAL_CENTER_SURFACE, now)?,
    );
    Some(format!("{base}#{}", pairs.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_and_ambiguous_links_never_read_the_key() {
        for url in [
            "https://localhost.example/a",
            "http://localhost@elsewhere.test/a",
        ] {
            assert_eq!(
                select(url, "browser", || panic!(), None).as_deref(),
                Some(url)
            );
            assert_eq!(select(url, "share", || panic!(), None), None);
        }
        for url in [
            "http://user@localhost/a",
            "http://host\\@localhost/a",
            "http://[::1]bad/a",
            "http://localhost:99999/a",
        ] {
            assert_eq!(select(url, "browser", || panic!(), None), None);
        }
    }

    #[test]
    fn sessions_are_never_shareable_and_replace_prior_tokens() {
        let url = "HTTP://[::1]:8080/requests?q=1#k=v&guard%2Dtoken=old&guard-token=other";
        let token = || Some("local-key".to_owned());
        let now = Some(1_800_000_000_000_000);
        let signed = select(url, "browser", token, now).unwrap();
        assert!(signed.starts_with("http://[::1]:8080/requests?q=1#k=v&guard-token=gld1."));
        assert_eq!(signed.matches("guard-token").count(), 1);
        assert_eq!(select(url, "share", token, now), None);
        assert_eq!(select(url, "browser", || None, now), None);
        assert_eq!(select(url, "live", || None, now).as_deref(), Some(url));
    }
}
