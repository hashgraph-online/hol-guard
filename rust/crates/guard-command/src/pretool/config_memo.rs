//! What one evaluation has already read out of a large Git configuration.
//!
//! A decision asks many questions of the same configuration, and each reader
//! parses the text again. A repository with thousands of branches has close
//! to a megabyte of it, and reading that dozens of times outlasts the hook,
//! which then asks about a command it would have allowed.
//!
//! An answer is kept by the exact text it was read from, never by a path, so
//! a configuration that changes is parsed again. Files are still read every
//! time. Nothing is kept once the evaluation ends.

use std::any::Any;
use std::cell::RefCell;

/// A shorter text costs less to parse than to remember.
const LARGE: usize = 16 * 1024;
/// Texts remembered at once: a repository's own, its worktree's and the
/// user's, once for each reader. A later one is parsed every time.
const MAX_ANSWERS: usize = 24;

struct Answer {
    reader: &'static str,
    text: String,
    value: Box<dyn Any>,
}

thread_local! {
    /// None outside an evaluation, where every question parses.
    static ANSWERS: RefCell<Option<Vec<Answer>>> = const { RefCell::new(None) };
}

/// Run `evaluate` remembering what its readers parse. An evaluation inside
/// another one shares what the outer one has parsed.
pub(super) fn scoped<T>(evaluate: impl FnOnce() -> T) -> T {
    struct End(bool);
    impl Drop for End {
        fn drop(&mut self) {
            if self.0 {
                ANSWERS.with(|answers| *answers.borrow_mut() = None);
            }
        }
    }
    let _end = ANSWERS.with(|answers| {
        let mut answers = answers.borrow_mut();
        let outermost = answers.is_none();
        answers.get_or_insert_with(Vec::new);
        End(outermost)
    });
    evaluate()
}

/// What `parse` makes of `text`. `parse` must depend on nothing else, and
/// `reader` must name it alone.
pub(super) fn parsed<T: Clone + 'static>(
    reader: &'static str,
    text: &str,
    parse: impl FnOnce(&str) -> T,
) -> T {
    if text.len() < LARGE {
        return parse(text);
    }
    let known = ANSWERS.with(|answers| {
        let answers = answers.borrow();
        let answer = answers
            .iter()
            .flatten()
            .find(|answer| answer.reader == reader && answer.text == text)?;
        answer.value.downcast_ref::<T>().cloned()
    });
    if let Some(value) = known {
        return value;
    }
    let value = parse(text);
    ANSWERS.with(|answers| {
        if let Some(answers) = answers.borrow_mut().as_mut() {
            if answers.len() < MAX_ANSWERS {
                answers.push(Answer {
                    reader,
                    text: text.to_owned(),
                    value: Box::new(value.clone()),
                });
            }
        }
    });
    value
}

#[cfg(test)]
mod tests {
    use super::{parsed, scoped, LARGE};
    use std::cell::Cell;

    #[test]
    fn a_large_text_is_parsed_once_in_an_evaluation_and_again_when_it_changes() {
        let runs = Cell::new(0);
        let count = |text: &str| {
            runs.set(runs.get() + 1);
            text.len()
        };
        let text = "x".repeat(LARGE);
        let changed = format!("{}y", &text[1..]);
        let asked = || {
            assert_eq!(parsed("a", &text, count), LARGE);
            assert_eq!(parsed("a", &text, count), LARGE);
        };
        scoped(|| {
            asked();
            scoped(asked);
            assert_eq!(runs.get(), 1);
            // The same length and a different byte is another text.
            parsed("a", &changed, count);
            assert_eq!(runs.get(), 2);
            // Another reader does not get this one's answer.
            assert!(parsed("b", &text, |_| true));
        });
        // Nothing outlives the evaluation, and nothing is kept outside one.
        scoped(asked);
        assert_eq!(runs.get(), 3);
        asked();
        assert_eq!(runs.get(), 5);
    }

    #[test]
    fn a_short_text_is_parsed_every_time() {
        let runs = Cell::new(0);
        scoped(|| {
            for _ in 0..2 {
                parsed("a", "[core]\n", |_| runs.set(runs.get() + 1));
            }
        });
        assert_eq!(runs.get(), 2);
    }
}
