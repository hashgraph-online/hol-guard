use super::pyjson::PyVal;
fn splitlines(s: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if matches!(
            c,
            '\n' | '\r'
                | '\u{b}'
                | '\u{c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        ) {
            rows.push(&s[start..i]);
            start = i + c.len_utf8();
            if c == '\r' && it.peek().is_some_and(|(_, c)| *c == '\n') {
                let (i, _) = it.next().unwrap();
                start = i + 1;
            }
        }
    }
    if start < s.len() {
        rows.push(&s[start..]);
    }
    rows
}
pub fn parse_raw(s: &str) -> Result<PyVal, ()> {
    let lines = splitlines(s);
    if lines
        .first()
        .is_none_or(|s| s.trim_end_matches([' ', '\t']) != "---")
    {
        return Ok(PyVal::Dict(Vec::new()));
    }
    let Some(end) = lines
        .iter()
        .skip(1)
        .position(|s| s.trim_end_matches([' ', '\t']) == "---")
        .map(|i| i + 1)
    else {
        return Ok(PyVal::Dict(Vec::new()));
    };
    let text = lines[1..end].join("\n");
    if text.chars().count() > 32768 {
        return Ok(PyVal::Dict(Vec::new()));
    }
    match super::hermes_yaml::load_skill(&text) {
        Ok(Ok(v)) => Ok(if v.as_dict().is_some() {
            v
        } else {
            PyVal::Dict(Vec::new())
        }),
        Ok(Err(
            super::hermes_yaml::Failure::Alias
            | super::hermes_yaml::Failure::Depth
            | super::hermes_yaml::Failure::Nodes,
        ))
        | Err(_) => Err(()),
        Ok(Err(_)) => Ok(PyVal::Dict(Vec::new())),
    }
}

