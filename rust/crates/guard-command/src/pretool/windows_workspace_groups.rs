//! Tokenized command-list grouping and joins.

use super::{operator, word, Link, Token, MAX_STEPS};

/// Whether every `{` and `}` word the lexer read is a bare word in the
/// command text. The lexer drops quotes, so `"{"` reads as the group keyword
/// a shell would run as a command name; such a command is not read.
pub(super) fn braces_unquoted(command: &str, tokens: &[Token]) -> bool {
    let lexed = tokens
        .iter()
        .filter(|token| matches!(word(token), "{" | "}"))
        .count();
    let mut bare = 0usize;
    let mut current = String::new();
    let mut marked = false;
    let mut quote: Option<char> = None;
    let mut characters = command.chars();
    let mut finish = |current: &mut String, marked: &mut bool| {
        if !*marked && matches!(current.as_str(), "{" | "}") {
            bare += 1;
        }
        current.clear();
        *marked = false;
    };
    while let Some(character) = characters.next() {
        match quote {
            Some(open) if character == open => quote = None,
            Some('"') if character == '\\' => {
                current.push(character);
                if let Some(next) = characters.next() {
                    current.push(next);
                }
            }
            Some(_) => current.push(character),
            None if character == '\\' => {
                marked = true;
                current.push(character);
                if let Some(next) = characters.next() {
                    current.push(next);
                }
            }
            None if character == '\'' || character == '"' => {
                marked = true;
                quote = Some(character);
            }
            None if character == ' ' || character == '\t' || "();<>|&\n".contains(character) => {
                finish(&mut current, &mut marked);
            }
            None => current.push(character),
        }
    }
    finish(&mut current, &mut marked);
    bare == lexed
}

/// One element of a command list: a command with the operator that joined
/// it, or the edge of a group. The first command inside a group carries the
/// operator that joined the group.
#[derive(Debug, Clone, Copy)]
pub(super) enum Item<'a> {
    Command(Link, &'a [Token]),
    /// `(` when `subshell`, else `{`.
    Open {
        subshell: bool,
    },
    Close,
}

/// The deepest group nesting a list may hold.
const MAX_GROUP_DEPTH: usize = 4;

/// The commands of a list, each with the operator that joined it, and the
/// groups around them.
///
/// A group is read as the commands it holds. That keeps the shell's meaning
/// except for a group joined by `&&` that holds a `;`: `a && { b; c; }`
/// leaves `c` out when `a` fails, while the flat list would run it. Such a
/// group is not read.
pub(super) fn items(tokens: &[Token]) -> Option<Vec<Item<'_>>> {
    items_joined(tokens, false)
}

/// [`items`], and with `fallbacks` also `<command> || <printed line>`.
///
/// The shell goes through such a list from left to right, as the sink does. A
/// group is read as the commands it holds, so `a && { b || echo c; }` would
/// print `c` when `a` failed: a list with both is not read.
pub(super) fn items_joined(tokens: &[Token], fallbacks: bool) -> Option<Vec<Item<'_>>> {
    let mut found = Vec::new();
    let mut link = Link::First;
    // Each open group: whether it is a subshell, the operator that joined
    // it, and whether a `;` inside it joins two commands.
    let mut groups: Vec<(bool, Link, bool)> = Vec::new();
    let mut commands = 0usize;
    let mut index = 0;
    // `true` while the next token must start a command.
    let mut expect = true;
    while index < tokens.len() {
        let token = &tokens[index];
        if expect {
            let open = match (operator(token), word(token)) {
                (Some("("), _) => Some(true),
                (None, "{") => Some(false),
                _ => None,
            };
            if let Some(subshell) = open {
                if groups.len() >= MAX_GROUP_DEPTH {
                    return None;
                }
                groups.push((subshell, link, false));
                found.push(Item::Open { subshell });
                index += 1;
                continue;
            }
            // `{ a; }` and `( a; )`: a `;` ends the last command.
            let close = match (operator(token), word(token)) {
                (Some(")"), _) => Some(true),
                (None, "}") => Some(false),
                _ => None,
            };
            if let Some(subshell) = close {
                if link != Link::Then || !close_group(&mut groups, &mut found, subshell)? {
                    return None;
                }
                index += 1;
                expect = false;
                continue;
            }
            if operator(token).is_some() {
                return None;
            }
            let start = index;
            while index < tokens.len()
                && !matches!(
                    operator(&tokens[index]),
                    Some("&&" | "||" | ";" | "(" | ")")
                )
            {
                index += 1;
            }
            commands += 1;
            found.push(Item::Command(link, &tokens[start..index]));
            expect = false;
            continue;
        }
        match operator(token) {
            Some("&&") => {
                link = Link::And;
                expect = true;
            }
            Some("||") if fallbacks => {
                link = Link::Or;
                expect = true;
            }
            Some(";") => {
                link = Link::Then;
                expect = true;
                // A `;` right before a group's end only ends its last command.
                let ends_group = tokens.get(index + 1).is_some_and(|next| {
                    operator(next) == Some(")") || (operator(next).is_none() && word(next) == "}")
                });
                if !ends_group {
                    if let Some(group) = groups.last_mut() {
                        group.2 = true;
                    }
                }
            }
            Some(")") => {
                if !close_group(&mut groups, &mut found, true)? {
                    return None;
                }
            }
            _ => return None,
        }
        index += 1;
    }
    // A trailing `;` ends the list; a trailing `&&` waits for a command.
    if !groups.is_empty() || (expect && link != Link::Then) || commands == 0 {
        return None;
    }
    let falls_back = |item: &Item<'_>| matches!(item, Item::Command(Link::Or, _));
    if found.iter().any(falls_back) && found.iter().any(|item| matches!(item, Item::Close)) {
        return None;
    }
    (commands <= MAX_STEPS).then_some(found)
}

/// Close the innermost group, which must be a `subshell` one. A group joined
/// by `&&` may not hold a joining `;`, and its parent learns of one inside it.
fn close_group(
    groups: &mut Vec<(bool, Link, bool)>,
    found: &mut Vec<Item<'_>>,
    subshell: bool,
) -> Option<bool> {
    let (kind, link, joins) = groups.pop()?;
    if kind != subshell || matches!(found.last(), Some(Item::Open { .. })) {
        return Some(false);
    }
    if joins && link == Link::And {
        return Some(false);
    }
    if joins {
        if let Some(parent) = groups.last_mut() {
            parent.2 = true;
        }
    }
    found.push(Item::Close);
    Some(true)
}

/// The commands of a list without groups, each with the operator that
/// joined it.
pub(super) fn commands(tokens: &[Token]) -> Option<Vec<(Link, &[Token])>> {
    items(tokens)?
        .into_iter()
        .map(|item| match item {
            Item::Command(link, tokens) => Some((link, tokens)),
            Item::Open { .. } | Item::Close => None,
        })
        .collect()
}

