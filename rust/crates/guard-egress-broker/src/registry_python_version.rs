//! Python versions as the index compares them (PEP 440).
//!
//! `1.0`, `1.0.0`, `1.0.0.0` and `v1.0` name the same release, and so do
//! `1.0a1`, `1.0-alpha.1` and `1.0.0A1`. A verdict, a pin and a fetched file
//! are matched on one comparison key, so an equivalent spelling of a version
//! with a bad verdict meets that verdict.

/// The comparison key of a Python version: the normalized form with the
/// release's trailing zeros dropped. `None` when the text is not a PEP 440
/// version; such a file names no artifact and is refused as one.
pub fn python_version(text: &str) -> Option<String> {
    let lower = text.trim().to_ascii_lowercase();
    let mut rest = lower.strip_prefix('v').unwrap_or(&lower);
    let mut out = String::new();
    if let Some((epoch, after)) = rest.split_once('!') {
        let epoch = number(epoch)?;
        if epoch != "0" {
            out.push_str(&epoch);
            out.push('!');
        }
        rest = after;
    }
    let (public, local) = match rest.split_once('+') {
        Some((public, local)) => (public, Some(local)),
        None => (rest, None),
    };
    let mut cursor = Cursor { text: public };
    let mut release = vec![cursor.digits()?];
    while let Some(part) = cursor.after(".", Cursor::digits) {
        release.push(part);
    }
    while release.len() > 1 && release.last().is_some_and(|part| part == "0") {
        release.pop();
    }
    out.push_str(&release.join("."));
    let pre = [
        ("alpha", "a"),
        ("beta", "b"),
        ("preview", "rc"),
        ("pre", "rc"),
        ("rc", "rc"),
        ("a", "a"),
        ("b", "b"),
        ("c", "rc"),
    ];
    if let Some(label) = cursor.label(&pre) {
        out.push_str(label);
        out.push_str(&cursor.label_number());
    }
    let post = [("post", "post"), ("rev", "post"), ("r", "post")];
    if let Some(implicit) = cursor.after("-", Cursor::digits) {
        out.push_str(".post");
        out.push_str(&implicit);
    } else if cursor.label(&post).is_some() {
        out.push_str(".post");
        out.push_str(&cursor.label_number());
    }
    if cursor.label(&[("dev", "dev")]).is_some() {
        out.push_str(".dev");
        out.push_str(&cursor.label_number());
    }
    if !cursor.text.is_empty() {
        return None;
    }
    if let Some(local) = local {
        let parts = local
            .split(['.', '-', '_'])
            .map(|part| {
                let fine = !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric());
                fine.then(|| number(part).unwrap_or_else(|| part.to_owned()))
            })
            .collect::<Option<Vec<_>>>()?;
        out.push('+');
        out.push_str(&parts.join("."));
    }
    Some(out)
}

/// A run of ASCII digits without its leading zeros.
fn number(text: &str) -> Option<String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let trimmed = text.trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed }.to_owned())
}

struct Cursor<'a> {
    text: &'a str,
}

impl<'a> Cursor<'a> {
    fn digits(&mut self) -> Option<String> {
        let end = self
            .text
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(self.text.len());
        let found = number(&self.text[..end])?;
        self.text = &self.text[end..];
        Some(found)
    }

    /// `read` after `prefix`, consuming both only when `read` succeeds.
    fn after(&mut self, prefix: &str, read: fn(&mut Self) -> Option<String>) -> Option<String> {
        let saved = self.text;
        self.text = self.text.strip_prefix(prefix)?;
        let found = read(self);
        if found.is_none() {
            self.text = saved;
        }
        found
    }

    /// One of `labels`, after an optional separator, as its normal form.
    fn label(&mut self, labels: &[(&str, &'static str)]) -> Option<&'static str> {
        let body = self.text.strip_prefix(['.', '-', '_']).unwrap_or(self.text);
        let &(spelling, normal) = labels
            .iter()
            .find(|(spelling, _)| body.starts_with(*spelling))?;
        self.text = &body[spelling.len()..];
        Some(normal)
    }

    /// The number after a label, after an optional separator; `0` when none.
    fn label_number(&mut self) -> String {
        let body = self.text.strip_prefix(['.', '-', '_']).unwrap_or(self.text);
        let saved = self.text;
        self.text = body;
        self.digits().unwrap_or_else(|| {
            self.text = saved;
            "0".to_owned()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::python_version;

    #[test]
    fn equivalent_spellings_share_one_key() {
        for (spelling, key) in [
            ("1.0", "1"),
            ("1.0.0", "1"),
            ("v1.0.0.0", "1"),
            ("01.02", "1.2"),
            ("0!1.0", "1"),
            ("2!1.0", "2!1"),
            ("1.0a1", "1a1"),
            ("1.0-alpha.1", "1a1"),
            ("1.0.0A1", "1a1"),
            ("1.0c2", "1rc2"),
            ("1.0rc", "1rc0"),
            ("1.0-1", "1.post1"),
            ("1.0.post1", "1.post1"),
            ("1.0_rev_1", "1.post1"),
            ("1.0.dev3", "1.dev3"),
            ("1.0+Local.01", "1+local.1"),
        ] {
            assert_eq!(python_version(spelling).as_deref(), Some(key), "{spelling}");
        }
    }

    #[test]
    fn text_outside_the_grammar_has_no_key() {
        for spelling in ["", "x1", "1.0x", "1..0", "1.0+", "1.0+a..b", "1!", "1.0-"] {
            assert_eq!(python_version(spelling), None, "{spelling}");
        }
    }
}
