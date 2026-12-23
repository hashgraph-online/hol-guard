//! Inspect the OMP browser helper without driving a page.
//! Both native admission and action projection use this exact grammar. Never admit
//! the facade itself as a general expression, even inside an output call.

use super::lex::RESERVED;
use super::Token::{self, Ident, Punct, Str};

impl Token {
    pub(crate) fn browser_inventory(tokens: &[Self]) -> bool {
        tokens.len() <= 96 && probe(tokens).is_some()
    }
}

fn probe(mut input: &[Token]) -> Option<()> {
    let flag = if let [Ident(decl), Ident(name), Punct('='), rest @ ..] = input {
        if decl != "const" || name == "Object" || RESERVED.contains(&name.as_str()) {
            return None;
        }
        input = available(rest)?.strip_prefix(&[Punct(';')])?;
        Some(name.as_str())
    } else {
        None
    };
    // At most one unconditional report and one conditional report.
    if !matches!(input.first(), Some(Ident(word)) if word == "if") {
        input = report(input, flag)?;
        if input.is_empty() {
            return Some(());
        }
        input = input.strip_prefix(&[Punct(';')])?;
        if input.is_empty() {
            return Some(());
        }
    }
    let [Ident(word), Punct('('), condition @ ..] = input else {
        return None;
    };
    if word != "if" {
        return None;
    }
    let rest = match condition {
        [Ident(name), rest @ ..] if Some(name.as_str()) == flag => rest,
        _ => available(condition)?,
    };
    let body = rest.strip_prefix(&[Punct(')')])?;
    let tail = if let [Punct('{'), inner @ ..] = body {
        let after = report(inner, flag)?;
        after
            .strip_prefix(&[Punct(';')])
            .unwrap_or(after)
            .strip_prefix(&[Punct('}')])?
    } else {
        report(body, flag)?
    };
    matches!(tail, [] | [Punct(';')]).then_some(())
}

fn available(input: &[Token]) -> Option<&[Token]> {
    match input {
        [Ident(op), Ident(target), Punct('!'), Punct('='), Punct('='), Str(value), rest @ ..]
            if op == "typeof" && target == "browser" && value == "undefined" =>
        {
            Some(rest)
        }
        _ => None,
    }
}

fn report<'a>(input: &'a [Token], flag: Option<&str>) -> Option<&'a [Token]> {
    let args = match input {
        [Ident(out), Punct('('), rest @ ..]
            if matches!(out.as_str(), "print" | "display" | "log") =>
        {
            rest
        }
        [Ident(obj), Punct('.'), Ident(method), Punct('('), rest @ ..]
            if obj == "console" && method == "log" =>
        {
            rest
        }
        _ => return None,
    };
    let value = match args {
        [Punct('{'), Ident(key), Punct(':'), rest @ ..] if key != "__proto__" => rest,
        [Punct('{'), Ident(name), Punct('}'), ..] if Some(name.as_str()) == flag => &args[1..],
        _ => args,
    };
    let rest = match value {
        [Ident(obj), Punct('.'), Ident(keys), Punct('('), Ident(target), Punct(')'), rest @ ..]
            if obj == "Object" && keys == "keys" && target == "browser" =>
        {
            rest
        }
        [Ident(op), Ident(target), Punct(')' | '}'), ..]
            if op == "typeof" && target == "browser" =>
        {
            &value[2..]
        }
        [Ident(name), rest @ ..] if Some(name.as_str()) == flag => rest,
        _ => available(value)?,
    };
    let rest = if matches!(args.first(), Some(Punct('{'))) {
        rest.strip_prefix(&[Punct('}')])?
    } else {
        rest
    };
    rest.strip_prefix(&[Punct(')')])
}
