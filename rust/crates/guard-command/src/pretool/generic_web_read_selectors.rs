//! Oh My Pi's `read` peels trailing `:<selector>` chunks off a web URL before
//! it fetches the page: `:raw`, a `-N` tail, or a line list such as `1-80` or
//! `5-10,20-30`, written with an optional `L` and either `-` or `..` between
//! the ends. `https://docs.example.test/guide:1-80` fetches
//! `https://docs.example.test/guide`. Network checks must see the fetched URL,
//! so every peelable prefix is returned beside the path as written. Extra
//! candidates can only add a match, never remove one.
//!
//! Each candidate borrows a prefix of the path, so a long chain of chunks
//! costs one slice per chunk rather than a copy of the whole URL.

/// The path as written, then each URL left after peeling one more trailing
/// selector-shaped chunk.
pub(super) fn fetched_url_candidates(path: &str) -> Vec<&str> {
    let mut out = vec![path];
    let mut rest = path;
    while let Some((head, tail)) = rest.rsplit_once(':') {
        if !selector_token(tail) || !names_a_host(head) {
            break;
        }
        out.push(head);
        rest = head;
    }
    out
}

fn selector_token(token: &str) -> bool {
    if token.eq_ignore_ascii_case("raw") {
        return true;
    }
    // The host lets `L` lead every endpoint: `L5-L9`, `L5..L9`, `L5-9,L20-30`.
    let bytes = token.as_bytes();
    let joint = |b: u8| matches!(b, b'-' | b'+' | b',' | b'.');
    bytes
        .first()
        .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'-' | b'L' | b'l'))
        && bytes.iter().enumerate().all(|(at, &b)| match b {
            b'L' | b'l' => {
                (at == 0 || joint(bytes[at - 1]))
                    && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)
            }
            _ => b.is_ascii_digit() || joint(b),
        })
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
            ":L40-50",
            ":40..60",
            ":L5..9:raw",
            ":L5-L9",
            ":L5..L9",
            ":L5-9,L20-30",
        ] {
            let path = format!("{base}{suffix}");
            assert!(fetched_url_candidates(&path).contains(&base), "{path}");
        }
        assert_eq!(fetched_url_candidates(base), vec![base]);
        assert_eq!(fetched_url_candidates("https://:1-5"), vec!["https://:1-5"]);
        assert_eq!(
            fetched_url_candidates("https://docs.example.test/a:b"),
            vec!["https://docs.example.test/a:b"]
        );
    }

    #[test]
    fn a_long_chunk_chain_borrows_every_prefix() {
        let path = format!("https://docs.example.test/guide{}", ":1".repeat(4096));
        let candidates = fetched_url_candidates(&path);
        assert_eq!(candidates.len(), 4097);
        assert_eq!(candidates.last(), Some(&"https://docs.example.test/guide"));
        assert!(candidates
            .iter()
            .all(|c| path.as_ptr() == c.as_ptr() && path.starts_with(c)));
    }
}
