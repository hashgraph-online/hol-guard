//! Stand-in tokens that spell out a token's parts.
//!
//! Tests that exercise token handling often write a signed token as its
//! parts in words, such as `tok.retention-check.sig` or
//! `header.payload.signature`. The value names a token's layout and holds
//! nothing a signer produced: every part is a lowercase word, and the first
//! and last parts say which part they stand for.

/// First parts that name a token or its header.
const OPENERS: &[&str] = &["tok", "token", "jwt", "header"];

/// Last parts that name a signature.
const CLOSERS: &[&str] = &["sig", "signature"];

/// The longest middle part read as words rather than as data.
const MAX_MIDDLE: usize = 32;

/// Whether a value is a three-part stand-in such as `tok.<words>.sig`, whose
/// middle is lowercase words joined by hyphens.
pub(crate) fn is_fixture_token(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(first), Some(middle), Some(last), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    OPENERS.contains(&first)
        && CLOSERS.contains(&last)
        && middle.len() <= MAX_MIDDLE
        && middle
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
}

/// Whether the text after a match ends the value there: a rule's match can
/// stop short of characters a token may still hold, such as `=` padding, and
/// then only a prefix of the value would have been read. Any other character,
/// such as a closing quote, backtick or bracket, ends the value.
pub(crate) fn ends_the_value(rest_of_line: &str) -> bool {
    rest_of_line.chars().next().is_none_or(|character| {
        !(character.is_alphanumeric()
            || matches!(character, '.' | '_' | '~' | '+' | '/' | '=' | '-'))
    })
}

#[cfg(test)]
mod tests {
    use super::is_fixture_token;
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn flagged(text: &str, local_content: bool) -> bool {
        !scan_text(text, local_content, true, MAX_SCAN_BYTES, None)
            .matches
            .is_empty()
    }

    #[test]
    fn a_token_spelled_as_its_parts_is_a_stand_in() {
        for value in [
            "tok.retention-check.sig",
            "token.payload.signature",
            "jwt.claims.sig",
            "header.payload.signature",
        ] {
            assert!(is_fixture_token(value), "{value}");
        }
        for value in [
            "tok.retention-check",
            "tok.retention.check.sig",
            "tok.Retention-check.sig",
            "tok.retention2check.sig",
            "tok.retention--check.sig",
            "tok..sig",
            "tok.retention-check.sigs",
            "abc.retention-check.sig",
            "tok.retentioncheckretentioncheckretention.sig",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl",
        ] {
            assert!(!is_fixture_token(value), "{value}");
        }
    }

    #[test]
    fn a_test_file_holding_a_spelled_out_token_reads() {
        for line in [
            "  const INITIAL_TOKEN = 'tok.retention-check.sig';\n",
            "  const SESSION_TOKEN = \"header.payload.signature\";\n",
            "Authorization: Bearer tok.retention-check.sig\n",
            "Send `Authorization: Bearer tok.retention-check.sig` with each call.\n",
            "  headers: [`Bearer tok.retention-check.sig`],\n",
            "  <code>Authorization: Bearer tok.retention-check.sig</code>\n",
        ] {
            assert!(!flagged(line, false), "{line}");
        }
    }

    #[test]
    fn a_token_shaped_value_with_data_in_it_stays_flagged() {
        let data_middle = format!(
            "  const INITIAL_TOKEN = 'tok.{}.sig';\n",
            "Kq7vR2xT9m".repeat(2)
        );
        assert!(flagged(&data_middle, false), "{data_middle}");
        for line in [
            "  const INITIAL_TOKEN = 'tok.retention-check.sig.extra-part';\n",
            "Authorization: Bearer tok.retention-check.sig==\n",
            "Authorization: Bearer tok.retention-check.sig/Kq7v\n",
            "Authorization: Bearer tok.retention-check.sig~Kq7v\n",
            "Authorization: Bearer tok.retention-check.sig+Kq7v\n",
            "  const INITIAL_TOKEN = tok.retention-check.sig==\n",
            "  const INITIAL_TOKEN = 'retention-check-words';\n",
        ] {
            assert!(flagged(line, false), "{line}");
        }
    }

    #[test]
    fn local_content_reads_the_stand_in_strictly() {
        assert!(flagged(
            "  const INITIAL_TOKEN = 'tok.retention-check.sig';\n",
            true
        ));
    }
}
