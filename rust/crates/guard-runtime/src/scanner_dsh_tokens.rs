//! Conservative lexical recognition of the existing Cordis apply contract.
use super::CharacterFacts;

fn regex_can_start(tokens: &[String]) -> bool {
    tokens.last().is_none_or(|token| {
        matches!(
            token.as_str(),
            "(" | "["
                | "{"
                | "="
                | ":"
                | ","
                | ";"
                | "!"
                | "?"
                | "&&"
                | "||"
                | "=>"
                | "case"
                | "delete"
                | "do"
                | "else"
                | "in"
                | "instanceof"
                | "new"
                | "of"
                | "return"
                | "throw"
                | "typeof"
                | "void"
                | "yield"
                | "await"
        )
    })
}

fn skip_quoted(source: &[char], mut index: usize, quote: char) -> usize {
    index += 1;
    while index < source.len() {
        let c = source[index];
        if c == '\\' {
            index += 2;
            continue;
        }
        index += 1;
        if c == quote {
            break;
        }
    }
    index
}

fn skip_regex(source: &[char], mut index: usize, chars: &CharacterFacts) -> usize {
    index += 1;
    let mut in_class = false;
    while index < source.len() {
        let c = source[index];
        if c == '\\' {
            index += 2;
            continue;
        }
        match c {
            '[' => in_class = true,
            ']' => in_class = false,
            '/' if !in_class => {
                index += 1;
                while index < source.len() && chars.alpha(source[index]) {
                    index += 1;
                }
                break;
            }
            '\r' | '\n' => break,
            _ => {}
        }
        index += 1;
    }
    index
}

fn javascript_tokens(source: &str, chars: &CharacterFacts) -> Vec<String> {
    let source: Vec<_> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < source.len() {
        let c = source[index];
        let next = source.get(index + 1).copied();
        if c == '/' && next == Some('/') {
            index += 2;
            while index < source.len() && !matches!(source[index], '\r' | '\n') {
                index += 1;
            }
            continue;
        }
        if c == '/' && next == Some('*') {
            index += 2;
            while index + 1 < source.len() && !(source[index] == '*' && source[index + 1] == '/') {
                index += 1;
            }
            // An unterminated comment consumes every remaining character.
            index = if index + 1 < source.len() {
                index + 2
            } else {
                source.len()
            };
            continue;
        }
        if c == '/' && regex_can_start(&tokens) {
            index = skip_regex(&source, index, chars);
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            index = skip_quoted(&source, index, c);
            continue;
        }
        if chars.alpha(c) || matches!(c, '_' | '$') {
            let mut end = index + 1;
            while end < source.len()
                && (chars.alnum(source[end]) || matches!(source[end], '_' | '$'))
            {
                end += 1;
            }
            tokens.push(source[index..end].iter().collect());
            index = end;
            continue;
        }
        if matches!(
            (c, next),
            ('=', Some('>')) | ('&', Some('&')) | ('|', Some('|'))
        ) {
            tokens.push(source[index..index + 2].iter().collect());
            index += 2;
            continue;
        }
        if !chars.space(c) {
            tokens.push(c.to_string());
        }
        index += 1;
    }
    tokens
}

// The original checks only same-kind braces. Index matching curly braces
// once, so malformed repeated export declarations do not rescan suffixes.
fn curly_closures(tokens: &[String]) -> Vec<Option<usize>> {
    let mut stack = Vec::new();
    let mut result = vec![None; tokens.len()];
    for (index, token) in tokens.iter().enumerate() {
        match token.as_str() {
            "{" => stack.push(index),
            "}" => {
                if let Some(open) = stack.pop() {
                    result[open] = Some(index);
                }
            }
            _ => {}
        }
    }
    result
}

fn export_list_has_apply(entries: &[String]) -> bool {
    entries.split(|token| token == ",").any(|clause| {
        if clause.first().is_none_or(|name| name == "type") {
            return false;
        }
        (clause.len() == 1 && clause[0] == "apply")
            || (clause.len() >= 3
                && clause[clause.len() - 2] == "as"
                && clause[clause.len() - 1] == "apply")
    })
}

fn commonjs_object_has_apply(tokens: &[String], start: usize, end: usize) -> bool {
    let mut depth = 0i64;
    let mut clause_start = start + 1;
    for index in start + 1..=end {
        let token = if index < end {
            tokens[index].as_str()
        } else {
            ","
        };
        match token {
            "{" | "[" | "(" => depth += 1,
            "}" | "]" | ")" => depth -= 1,
            "," if depth == 0 => {
                let clause = &tokens[clause_start..index];
                let property_index = usize::from(clause.first().is_some_and(|s| s == "async"));
                let property = &clause[property_index..];
                if property.first().is_some_and(|s| s == "apply")
                    && (property.len() == 1 || matches!(property[1].as_str(), ":" | "("))
                {
                    return true;
                }
                clause_start = index + 1;
            }
            _ => {}
        }
    }
    false
}

fn prefix(tokens: &[String], expected: &[&str]) -> bool {
    tokens.len() >= expected.len() && tokens.iter().zip(expected).all(|(a, b)| a == b)
}

pub(super) fn exports_apply(source: &str, chars: &CharacterFacts) -> bool {
    let tokens = javascript_tokens(source, chars);
    let braces = curly_closures(&tokens);
    for (index, token) in tokens.iter().enumerate() {
        let tail = &tokens[index..];
        if token == "export" {
            let declaration = if tail.get(1).is_some_and(|s| s == "async") {
                2
            } else {
                1
            };
            if tail.get(declaration).is_some_and(|s| {
                matches!(s.as_str(), "function" | "const" | "let" | "var" | "class")
            }) && tail.get(declaration + 1).is_some_and(|s| s == "apply")
            {
                return true;
            }
            if tail.get(1).is_some_and(|s| s == "{")
                && braces[index + 1]
                    .is_some_and(|close| export_list_has_apply(&tokens[index + 2..close]))
            {
                return true;
            }
        }
        if prefix(tail, &["exports", ".", "apply", "="])
            || prefix(tail, &["module", ".", "exports", ".", "apply", "="])
        {
            return true;
        }
        if prefix(tail, &["module", ".", "exports", "=", "{"])
            && braces[index + 4]
                .is_some_and(|close| commonjs_object_has_apply(&tokens, index + 4, close))
        {
            return true;
        }
    }
    false
}
