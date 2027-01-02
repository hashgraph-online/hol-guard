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
    let selected = ["name", "description", "license"]
        .into_iter()
        .chain(super::other::CAPABILITIES.iter().copied())
        .collect::<Vec<_>>();
    match super::hermes_yaml::load_skill(&text, &selected) {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tagged_skill_containers_keep_duplicate_rules_and_refuse_merges() {
        let selected = "name: demo\ntools: [read]\n";
        for extra in [
            "!!set {a: {x: 1, x: 2}}",
            "!!set {=: null}",
            "!!pairs [{a: {x: 1, x: 2}}]",
            "!!omap [{a: {x: 1, x: 2}}]",
        ] {
            let input = format!("---\n{selected}extra: {extra}\n---\n");
            let result = parse_raw(&input).unwrap();
            assert_eq!(result.get("name").unwrap().as_str(), Some("demo"));
            assert_eq!(
                result.get("tools").unwrap().as_list().unwrap()[0].as_str(),
                Some("read")
            );
            assert!(result.get("extra").is_none());
        }
        for extra in [
            "!!set {<<: {a: null}}",
            "!!pairs [{a: {<<: {x: 1}}}]",
            "!!omap [{a: {<<: {x: 1}}}]",
        ] {
            let input = format!("---\n{selected}extra: {extra}\n---\n");
            assert!(parse_raw(&input).unwrap().as_dict().unwrap().is_empty());
        }
    }
    #[test]
    fn actual_quoted_surrogates_and_literal_text_are_distinct() {
        use super::super::pyjson::escaped_code_points;
        let controls = [
            (r#""\uD800""#, vec![0xd800]),
            (r#""\uD83D\uDE00""#, vec![0xd83d, 0xde00]),
            (r#""\U0000D800""#, vec![0xd800]),
            (
                r#""\\uD800""#,
                r"\uD800".chars().map(|c| c as u32).collect(),
            ),
            (r#"'\uD800'"#, r"\uD800".chars().map(|c| c as u32).collect()),
            (r"\uD800", r"\uD800".chars().map(|c| c as u32).collect()),
            (
                r#""\U000F0800\U00100000\uD800""#,
                vec![0xf0800, 0x100000, 0xd800],
            ),
        ];
        for (source, expected) in controls {
            let input = format!("---\nname: {source}\ntools: [read]\nextra: \"\\uD800\"\n---\n");
            let result = parse_raw(&input).unwrap();
            let value = result.get("name").unwrap().as_str().unwrap();
            assert_eq!(
                escaped_code_points(value).collect::<Vec<_>>(),
                expected,
                "{source}"
            );
            assert!(result.get("extra").is_none());
        }
        let input = "---\nname: demo\ntools: [read]\nextra: \"\\uD800\"\n---\n";
        let result = parse_raw(input).unwrap();
        assert_eq!(result.get("name").unwrap().as_str(), Some("demo"));
        assert_eq!(
            result.get("tools").unwrap().as_list().unwrap()[0].as_str(),
            Some("read")
        );
    }
    #[test]
    fn non_json_capabilities_have_a_typed_receipt_instead_of_erasing_metadata() {
        let result = parse_raw(
            "---\nname: demo\ntools: 2026-01-01\nenv: {1: x}\npermissions: {on: push}\n---\n",
        )
        .unwrap();
        assert_eq!(result.get("name").unwrap().as_str(), Some("demo"));
        assert!(result.get("tools").is_none());
        let typed = result.get("__hol_skill_typed_v1").unwrap();
        assert_eq!(
            typed.get("tools").unwrap().as_list().unwrap()[0].as_str(),
            Some("timestamp")
        );
        for key in ["env", "permissions"] {
            assert_eq!(
                typed.get(key).unwrap().as_list().unwrap()[0].as_str(),
                Some("dict")
            );
        }
    }
    #[test]
    fn unused_yaml_fields_and_markers_preserve_selected_values() {
        let text="---\nname: a\u{f0800}b\ndescription: good\n1: unused\nupdated: 2026-01-01\ntools: [read]\n---\n";
        let result = parse_raw(text).unwrap();
        assert_eq!(
            result.get("name").unwrap().as_str(),
            Some("a\u{f0800}\u{f0800}b")
        );
        assert!(result.get("updated").is_none());
        assert_eq!(
            result.get("tools").unwrap().as_list().unwrap()[0].as_str(),
            Some("read")
        );
    }
    #[test]
    fn recursive_unselected_metadata_is_ignored_but_selected_capability_refuses() {
        let result =
            parse_raw("---\nname: ok\nextra: &recur [*recur]\ntools: [read]\n---\n").unwrap();
        assert_eq!(result.get("name").unwrap().as_str(), Some("ok"));
        assert!(result.get("extra").is_none());
        assert!(parse_raw("---\nname: ok\ntools: &recur [*recur]\n---\n").is_err());
    }
    #[test]
    fn small_aliases_use_actual_expansion_budget_not_arbitrary_count() {
        let values = std::iter::repeat_n("*safe", 257)
            .collect::<Vec<_>>()
            .join(",");
        let input = format!("---\nname: ok\nsource: &safe read\ntools: [{values}]\n---\n");
        let parsed = parse_raw(&input).unwrap();
        let tools = parsed.get("tools").unwrap().as_list().unwrap();
        assert_eq!(tools.len(), 257);
        assert!(tools.iter().all(|v| v.as_str() == Some("read")));
    }

    #[test]
    fn alias_depth_is_bounded_even_when_events_are_shallow() {
        let mut input = "---\nname: ok\na0: &a0 read\n".to_owned();
        for i in 1..=40 {
            let j = i - 1;
            input.push_str(&format!("a{i}: &a{i} [*a{j}]\n"));
        }
        input.push_str("---\n");
        assert!(parse_raw(&input).is_err());
    }

    #[test]
    fn alias_scalar_bytes_are_bounded_before_cloning() {
        let scalar = "𐀀".repeat(30000);
        let mut text = format!("---\nname: ok\na0: &a0 {scalar}\n");
        for i in 1..=12 {
            let j = i - 1;
            text.push_str(&format!("a{i}: &a{i} [*a{j}, *a{j}]\n"));
        }
        text.push_str("---\n");
        assert!(parse_raw(&text).is_err());
    }
    #[test]
    fn undefined_alias_keeps_malformed_frontmatter_empty() {
        let result = parse_raw("---\nname: *missing\n---\n").unwrap();
        assert!(result.as_dict().unwrap().is_empty());
    }
}
