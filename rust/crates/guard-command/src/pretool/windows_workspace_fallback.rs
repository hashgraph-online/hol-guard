//! `<command> || <printed line>` in a list the workspace sandbox runs. The
//! shell goes through such a list from left to right, as the sink does.
use super::{print, status, Action, Chain, Item, Link, Token};

/// Whether the proofs over the steps still hold when the list has a `||`.
pub(super) fn readable(chain: &Chain) -> bool {
    !goes_on(chain) && !saves(chain)
}

/// Whether a list with a `||` saves a program's output. Nothing binds the
/// saved file until the run ends, so the list keeps its review.
fn saves(chain: &Chain) -> bool {
    chain.steps.iter().any(|step| step.link == Link::Or)
        && chain
            .steps
            .iter()
            .any(|step| matches!(&step.action, Action::Run(run) if run.redirect.is_some()))
}

/// Whether a `&&` follows a `||`. In `a || echo b && c` the last step runs
/// after a failure too, and the proofs over the steps read `&&` as "only when
/// everything before it succeeded".
fn goes_on(chain: &Chain) -> bool {
    chain
        .steps
        .windows(2)
        .any(|pair| pair[0].link == Link::Or && pair[1].link == Link::And)
}

/// Whether a list has both a `||` and a group. A group is read as the commands
/// it holds, so `a && { b || echo c; }` would print `c` when `a` failed.
pub(super) fn beside_a_group(items: &[Item<'_>]) -> bool {
    items
        .iter()
        .any(|item| matches!(item, Item::Command(Link::Or, _)))
        && items.iter().any(|item| matches!(item, Item::Close))
}

/// What may stand behind a `||`: a printed line, `true` or `:`.
pub(super) fn action(tokens: &[Token], wide: bool) -> Option<Action> {
    match (tokens.first()?.0.as_str(), tokens.len()) {
        ("true" | ":", 1) => Some(Action::Print {
            text: String::new(),
        }),
        ("echo", _) => printed(tokens, wide),
        _ => None,
    }
}

/// What an `echo` prints. `$?` in it is read when the reading is `wide`.
pub(super) fn printed(tokens: &[Token], wide: bool) -> Option<Action> {
    let text = print(tokens)?;
    Some(match wide.then(|| status::parts(&text)).flatten() {
        Some(parts) => Action::PrintStatus { parts },
        None => Action::Print { text },
    })
}
