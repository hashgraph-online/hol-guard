const DECIMAL: &[(u32, u32)] = &[
    (48, 57),
    (1632, 1641),
    (1776, 1785),
    (1984, 1993),
    (2406, 2415),
    (2534, 2543),
    (2662, 2671),
    (2790, 2799),
    (2918, 2927),
    (3046, 3055),
    (3174, 3183),
    (3302, 3311),
    (3430, 3439),
    (3558, 3567),
    (3664, 3673),
    (3792, 3801),
    (3872, 3881),
    (4160, 4169),
    (4240, 4249),
    (6112, 6121),
    (6160, 6169),
    (6470, 6479),
    (6608, 6617),
    (6784, 6793),
    (6800, 6809),
    (6992, 7001),
    (7088, 7097),
    (7232, 7241),
    (7248, 7257),
    (42528, 42537),
    (43216, 43225),
    (43264, 43273),
    (43472, 43481),
    (43504, 43513),
    (43600, 43609),
    (44016, 44025),
    (65296, 65305),
    (66720, 66729),
    (68912, 68921),
    (69734, 69743),
    (69872, 69881),
    (69942, 69951),
    (70096, 70105),
    (70384, 70393),
    (70736, 70745),
    (70864, 70873),
    (71248, 71257),
    (71360, 71369),
    (71472, 71481),
    (71904, 71913),
    (72016, 72025),
    (72784, 72793),
    (73040, 73049),
    (73120, 73129),
    (73552, 73561),
    (92768, 92777),
    (92864, 92873),
    (93008, 93017),
    (120782, 120831),
    (123200, 123209),
    (123632, 123641),
    (124144, 124153),
    (125264, 125273),
    (130032, 130041),
];

use serde_json::Value;
fn kebab(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    !s.is_empty()
        && s.split('-').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}
fn semver(s: &str) -> bool {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let parts = s.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| {
                    DECIMAL
                        .iter()
                        .any(|(a, b)| *a <= c as u32 && c as u32 <= *b)
                })
        })
}
pub fn kind(d: &Value) -> &'static str {
    let Some(m) = d["manifest"].as_object() else {
        return "authored";
    };
    if m.is_empty()
        || m.keys()
            .any(|k| !["name", "version", "description", "skills"].contains(&k.as_str()))
    {
        return "authored";
    }
    let skill = m.get("skills");
    if skill
        .and_then(Value::as_str)
        .is_some_and(|s| !["./skills", "./skills/"].contains(&s))
        && d["custom_safe"] == true
    {
        return "authored";
    }
    if !m.get("name").and_then(Value::as_str).is_some_and(kebab)
        || !m.get("version").and_then(Value::as_str).is_some_and(semver)
        || !m
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    {
        return "invalid";
    }
    if skill.is_none() {
        return "compatible";
    }
    if skill
        .and_then(Value::as_str)
        .is_some_and(|s| ["./skills", "./skills/"].contains(&s))
        && d["default_safe_existing"] == true
        && d["default_dir"] == true
        && d["default_symlink"] != true
    {
        "compatible"
    } else {
        "invalid"
    }
}
