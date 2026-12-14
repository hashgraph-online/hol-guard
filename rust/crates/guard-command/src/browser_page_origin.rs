//! BP-T062: the origin of a page URL, computed the way a normalized browser
//! intent computes `target_origin` for a URL argument, so a page origin and a
//! destination origin name the same site by the same text.

use crate::cloud_audit_sync::urlsplit;

/// `scheme://netloc` of `url`, or `None` when either part is empty, as for
/// `about:blank`, `data:` and `blob:` pages, which name no site.
pub fn browser_url_origin(url: &str) -> Option<String> {
    let parts = urlsplit(url).ok()?;
    (!parts.scheme.is_empty() && !parts.netloc.is_empty())
        .then(|| format!("{}://{}", parts.scheme, parts.netloc))
}

#[cfg(test)]
mod tests {
    use super::browser_url_origin;

    #[test]
    fn a_page_url_names_its_origin_and_a_blank_page_names_none() {
        assert_eq!(
            browser_url_origin("https://shop.example.test/cart?step=2").as_deref(),
            Some("https://shop.example.test")
        );
        assert_eq!(
            browser_url_origin("http://localhost:5173/").as_deref(),
            Some("http://localhost:5173")
        );
        assert_eq!(browser_url_origin("about:blank"), None);
        assert_eq!(browser_url_origin("data:text/html,hi"), None);
        assert_eq!(browser_url_origin(""), None);
    }
}
