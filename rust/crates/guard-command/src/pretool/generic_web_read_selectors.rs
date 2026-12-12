//! Oh My Pi's `read` peels trailing `:<selector>` chunks off a web URL before
//! it fetches the page: `:raw`, a `-N` tail, or a line list such as `1-80` or
//! `5-10,20-30`. `https://docs.example.test/guide:1-80` fetches
//! `https://docs.example.test/guide`. Network checks must see the fetched URL,
//! so every peelable prefix is returned beside the path as written. Extra
//! candidates can only add a match, never remove one.

/// The path as written, then each URL left after peeling one more trailing
/// selector-shaped chunk.
pub(super) fn fetched_url_candidates(path: &str) -> Vec<String> {
    let mut out = vec![path.to_string()];
    let mut rest = path;
    while let Some((head, tail)) = rest.rsplit_once(':') {
        if !selector_token(tail) || !names_a_host(head) {
            break;
        }
        out.push(head.to_string());
        rest = head;
    }
    out
}

fn selector_token(token: &str) -> bool {
    token.eq_ignore_ascii_case("raw")
        || (token.starts_with(|c: char| c.is_ascii_digit() || c == '-')
            && token
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | ',')))
}

fn names_a_host(head: &str) -> bool {
    let lower = head.get(..8).unwrap_or(head).to_ascii_lowercase();
    let after = if lower.starts_with("https://") {
        &head[8..]
    } else if lower.starts_with("http://") {
        &head[7..]
    } else {
        return false;
    };
    !after.is_empty() && !after.starts_with(['/', ':'])
}

#[cfg(test)]
mod tests {
    use super::fetched_url_candidates;

    #[test]
    fn selector_chunks_peel_down_to_the_fetched_page() {
        let base = "https://docs.example.test/guide";
        for suffix in [
            ":1-80",
            ":raw",
            ":-40:raw",
            ":raw:-40",
            ":5-10,20-30",
            ":12+5",
        ] {
            let path = format!("{base}{suffix}");
            assert!(
                fetched_url_candidates(&path).iter().any(|c| c == base),
                "{path}"
            );
        }
        assert_eq!(fetched_url_candidates(base), vec![base.to_string()]);
        assert_eq!(
            fetched_url_candidates("https://:1-5"),
            vec!["https://:1-5".to_string()]
        );
        assert_eq!(
            fetched_url_candidates("https://docs.example.test/a:b"),
            vec!["https://docs.example.test/a:b".to_string()]
        );
    }
}
