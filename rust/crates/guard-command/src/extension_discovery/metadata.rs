//! Offline authoring metadata validation. No resolution or target access.
use crate::extension_discovery::authoring_homepage::valid_homepage;
use crate::extension_discovery::grammar;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

type Result<T> = std::result::Result<T, &'static str>;

fn text(value: &Value, max: usize, allow_empty: bool) -> Result<&str> {
    printable_text(value.as_str(), max, allow_empty)
}

pub(crate) fn printable_text(s: Option<&str>, max: usize, allow_empty: bool) -> Result<&str> {
    let s = s.ok_or("invalid_text")?;
    if (!allow_empty && s.is_empty())
        || s.chars().count() > max
        || s != s.trim()
        || s.chars().any(|c| {
            c < ' '
                || ('\u{7f}'..='\u{9f}').contains(&c)
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{202d}' | '\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Err("invalid_text");
    }
    Ok(s)
}

fn homepage(value: &Value) -> Result<()> {
    let s = text(value, 512, false)?;
    if !valid_homepage(s) {
        return Err("invalid_reference");
    }
    Ok(())
}

fn license(value: &Value) -> Result<()> {
    static CHARACTERS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9.+\-() ]+\z").unwrap());
    static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[()]|[^\s()]+").unwrap());
    let license = text(value, 64, false)?;
    if !CHARACTERS.is_match(license) {
        return Err("invalid_license");
    }
    let tokens: Vec<_> = WORDS.find_iter(license).map(|x| x.as_str()).collect();
    fn id(tokens: &[&str], i: &mut usize, plus: bool) -> Result<()> {
        let word = *tokens.get(*i).ok_or("invalid_license")?;
        let letters = if plus {
            word.strip_suffix('+').unwrap_or(word)
        } else {
            word
        };
        if matches!(word, "AND" | "OR" | "WITH") || !grammar(letters, 64, b".-") {
            return Err("invalid_license");
        }
        *i += 1;
        Ok(())
    }
    fn term(tokens: &[&str], i: &mut usize) -> Result<()> {
        if tokens.get(*i) == Some(&"(") {
            *i += 1;
            expression(tokens, i)?;
            if tokens.get(*i) != Some(&")") {
                return Err("invalid_license");
            }
            *i += 1;
        } else {
            id(tokens, i, true)?;
            if tokens.get(*i) == Some(&"WITH") {
                *i += 1;
                id(tokens, i, false)?;
            }
        }
        Ok(())
    }
    fn expression(tokens: &[&str], i: &mut usize) -> Result<()> {
        term(tokens, i)?;
        while matches!(tokens.get(*i), Some(&"AND") | Some(&"OR")) {
            *i += 1;
            term(tokens, i)?;
        }
        Ok(())
    }
    let mut i = 0;
    expression(&tokens, &mut i)?;
    if i != tokens.len() {
        return Err("invalid_license");
    }
    Ok(())
}

pub fn validate(meta: &Value) -> Result<()> {
    static SLUG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z").unwrap());
    static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*\z").unwrap()
    });
    let slug = text(&meta["slug"], 40, false)?;
    if !SLUG.is_match(slug) {
        return Err("invalid_identifier");
    }
    if matches!(slug, "con" | "prn" | "aux" | "nul")
        || (slug.len() == 4
            && matches!(&slug[..3], "com" | "lpt")
            && matches!(slug.as_bytes()[3], b'1'..=b'9'))
    {
        return Err("invalid_slug");
    }
    text(&meta["name"], 128, false)?;
    text(&meta["publisher"]["displayName"], 128, false)?;
    let publisher = text(&meta["publisher"]["id"], 128, false)?;
    if !grammar(publisher, 128, b"._-") {
        return Err("invalid_identifier");
    }
    homepage(&meta["homepage"])?;
    text(&meta["upstreamVersion"], 64, false)?;
    if let Some(value) = meta.get("license") {
        license(value)?;
    }
    if let Some(value) = meta.get("description") {
        text(value, 512, true)?;
    }
    match meta["kind"].as_str() {
        Some("cli") => {
            if !grammar(text(&meta["executable"], 64, false)?, 64, b"_.+-") {
                return Err("invalid_identifier");
            }
            if slug.starts_with("mcp-") || meta["launcher"] != "" || meta["package"] != "" {
                return Err("invalid_metadata");
            }
        }
        Some("mcp") => {
            let launcher = meta["launcher"].as_str().ok_or("invalid_metadata")?;
            if meta["executable"] != ""
                || !matches!(
                    launcher,
                    "npx" | "uvx" | "bunx" | "pnpm" | "npm" | "yarn" | "pipx"
                )
            {
                return Err("invalid_metadata");
            }
            let package = text(&meta["package"], 256, false)?;
            let valid = if matches!(launcher, "uvx" | "pipx") {
                grammar(package, 256, b"._-")
            } else {
                PACKAGE.is_match(package)
            };
            if !valid || package.ends_with(['.', '-', '_']) {
                return Err("invalid_package");
            }
        }
        _ => return Err("invalid_metadata"),
    }
    Ok(())
}
