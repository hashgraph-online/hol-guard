//! Static credential-value classification, retaining the historical scanner semantics.
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}
pub fn normalize(value: &str) -> &str {
    let v = value.trim_matches(ws).trim_matches(['"', '\'', '`']);
    if v.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
    {
        v[7..].trim_matches(ws)
    } else {
        v
    }
}
fn identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
pub fn interpolated(value: &str) -> bool {
    let v = normalize(value);
    if let Some(inner) = v.strip_prefix("{{").and_then(|v| v.strip_suffix("}}")) {
        return !inner.is_empty() && !inner.contains('}');
    }
    let Some(inner) = v.strip_prefix("${").and_then(|v| v.strip_suffix('}')) else {
        return false;
    };
    let p = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(inner.len());
    if !identifier(&inner[..p]) {
        return false;
    }
    let tail = &inner[p..];
    if tail.is_empty() {
        return true;
    }
    let Some(rest) = [":-", "-", ":=", "=", ":?", "?", ":+", "+"]
        .iter()
        .find_map(|x| tail.strip_prefix(x))
    else {
        return false;
    };
    rest.is_empty()
        || rest
            .strip_prefix("${")
            .and_then(|v| v.strip_suffix('}'))
            .is_some_and(identifier)
        || rest.strip_prefix('$').is_some_and(identifier)
}
pub fn bracketed(v: &str) -> bool {
    let (inner, max) = if let Some(s) = v.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        (s, 81)
    } else if let Some(s) = v.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        (s, 121)
    } else {
        return false;
    };
    if inner.is_empty()
        || inner.len() > max
        || !inner.as_bytes()[0].is_ascii_alphabetic()
        || !inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _.,:()/-".contains(c))
    {
        return false;
    }
    let segments: Vec<_> = inner
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    !segments.iter().any(|s| {
        s.bytes().any(|c| c.is_ascii_digit())
            && (segments.len() == 1
                || (s.bytes().any(|c| c.is_ascii_lowercase())
                    && s.bytes().any(|c| c.is_ascii_uppercase())))
    })
}
pub fn placeholder(value: &str) -> bool {
    let v = normalize(value);
    let l = v.to_lowercase();
    v.is_empty()
        || interpolated(v)
        || bracketed(v)
        || v.contains("...")
        || v.contains('…')
        || ["your-", "your_", "your", "example-", "sample-", "demo-"]
            .iter()
            .any(|p| l.starts_with(p))
        || ["-here", "_here", "example", "sample"]
            .iter()
            .any(|p| l.ends_with(p))
        || ["redacted", "changeme", "set-at-runtime", "set_at_runtime"].contains(&l.as_str())
        || l.split(['-', '_']).any(|s| {
            (s.len() >= 4 && s.bytes().all(|c| c == b'x'))
                || (s.len() >= 3 && s.bytes().all(|c| c == b'*'))
        })
}
type ProviderGroup = (&'static [&'static str], usize, fn(char) -> bool);

pub fn provider(value: &str) -> Option<(&str, usize)> {
    let v = normalize(value);
    let groups: &[ProviderGroup] = &[
        (&["AKIA"], 16, |c| {
            c.is_ascii_digit() || c.is_ascii_uppercase()
        }),
        (&["ghp_", "gho_", "ghu_", "ghs_"], 36, |c| {
            c.is_ascii_alphanumeric()
        }),
        (&["github_pat_"], 20, |c| {
            c.is_ascii_alphanumeric() || c == '_'
        }),
        (&["glpat-"], 20, |c| c.is_ascii_alphanumeric() || c == '-'),
        (
            &[
                "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxe-", "xoxr-", "xapp-",
            ],
            10,
            |c| c.is_ascii_alphanumeric() || c == '-',
        ),
        (&["sk-proj-", "sk-ant-", "sk-"], 20, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
        }),
    ];
    groups.iter().find_map(|(prefixes, n, valid)| {
        prefixes.iter().find_map(|p| {
            v.strip_prefix(p)
                .filter(|s| !s.is_empty() && s.chars().all(valid))
                .map(|s| (s, *n))
        })
    })
}
fn alnum(v: &str) -> Vec<u8> {
    normalize(v)
        .to_lowercase()
        .bytes()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect()
}
pub fn incomplete(v: &str) -> bool {
    provider(v).is_some_and(|(p, n)| alnum(p).len() < n)
}
pub fn synthetic(v: &str) -> bool {
    let Some((p, _)) = provider(v) else {
        return false;
    };
    let n = alnum(p);
    if n.len() < 8 {
        return false;
    }
    let (mut longest, mut run, mut covered) = (1, 1, 0);
    for w in n.windows(2) {
        if w[0].checked_add(1) == Some(w[1]) {
            run += 1;
            longest = longest.max(run);
        } else {
            if run >= 4 {
                covered += run
            }
            run = 1;
        }
    }
    if run >= 4 {
        covered += run
    }
    longest >= 8 && covered as f64 / n.len() as f64 >= 0.6
}
pub fn generic_example(v: &str) -> bool {
    [
        "admin123",
        "adminpass123",
        "mypassword123",
        "password123",
        "secret-value",
        "secure123",
        "securep@ss1",
        "testpass123",
    ]
    .contains(&normalize(v).to_lowercase().as_str())
}

#[test]
fn bracketed_placeholders_retain_exact_historical_boundaries() {
    for input in [
        "<password>",
        "<your-token-here>",
        "<path/to/file>",
        "[redacted - call the reveal tool for appToken]",
        "[key: value]",
        "[sha256-of-file]",
        "<YOUR_API_KEY>",
    ] {
        assert!(bracketed(input), "{input}");
    }
    for input in [
        "[Xk9q2mZ7]",
        "[hunter2hunter2]",
        "[Xk9q-2mZ7]",
        "<Prod_Db.Pass2024>",
        "[unclosed",
    ] {
        assert!(!bracketed(input), "{input}");
    }
}
