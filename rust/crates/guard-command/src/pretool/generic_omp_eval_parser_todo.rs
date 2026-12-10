//! Oh My Pi's `todo` list update spelled inside an eval cell.
//!
//! Models that know the `todo` tool sometimes call it from code mode as
//! `await todo({...})` or `await tool.todo({...})`. The argument is one object
//! literal built only from strings, numbers, booleans, `null`, arrays and
//! nested object literals, so evaluating it runs nothing. The call is then
//! judged as the standalone `todo` tool with that exact input: a path-free
//! list update is a harness control call, and anything else keeps the
//! standalone tool's verdict.

use super::{Call, Lit, Parser, MAX_CALLS};
use serde_json::Value;

impl Parser {
    /// `todo(LITERAL_OBJECT)`, with the cursor just after `todo`.
    pub(super) fn todo_call(&mut self, depth: usize) -> Option<()> {
        // A program that bound its own `todo` is not calling the tool.
        if self.declared.contains("todo") {
            return None;
        }
        self.eat('(')?;
        // The commit prelude's literal grammar: keys are plain names or
        // strings written once each, with no shorthand, spread or computed key.
        if !self.at('{') {
            return None;
        }
        let Value::Object(input) = self.literal(depth + 1)? else {
            return None;
        };
        self.eat(')')?;
        if self.calls.len() >= MAX_CALLS {
            return None;
        }
        self.calls.push(Call {
            tool: "todo".to_owned(),
            args: input
                .into_iter()
                .map(|(key, value)| (key, Lit::Scalar(value)))
                .collect(),
            sdk_read_helper: false,
            shell_helper: false,
        });
        Some(())
    }
}
