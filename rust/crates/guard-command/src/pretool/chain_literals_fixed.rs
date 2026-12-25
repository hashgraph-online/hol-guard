//! Settings a command fixes once, written out where it uses them.
//!
//! `substitute` reads a plain list of simple commands. Agents write the same
//! settings above a loop, a heredoc or a command substitution too:
//! `T=/opt/tools/rig; for h in a b; do $T run $h; done`. The extension
//! controls could not tell which program `$T` starts there, so the command
//! failed evaluation and was blocked with no approval left to give it, while
//! the same loop with the path typed out was reviewed.
//!
//! For a command that failed evaluation this pass writes each such value in
//! place and judges that text with the whole evaluator, so every rule that
//! owns the program, and every floor that blocks it, applies as if the name
//! had been typed out. The answer is never quieter than a review.
//!
//! A command that already asks for approval is read the same way, but only a
//! block for a danger found counts there: `D=~/Documents; rm -rf $D` stays
//! stopped whatever else the command holds.
//!
//! A value counts as fixed when a single top-level assignment that always runs
//! sets it to literal text, and nothing else in the command can change it.
//! Anything this reader does not follow leaves the command as it was.

use super::{identifier, listed, names_variable, ordinary_name, reviewed};
use super::{EVALUATION_FAILED, KEYWORDS, MAX_VALUE_CHARS};
use guard_contracts::PreToolResultV1;
use serde_json::Value;

#[path = "chain_literals_fixed_scan.rs"]
mod scan;
use scan::{binds, ends_statement, name_char, Kind, Scan};
#[path = "chain_literals_plain_checks.rs"]
mod plain_checks;
#[path = "chain_literals_plain_names.rs"]
mod plain_names;
#[path = "chain_literals_plain_steps.rs"]
mod plain_steps;
#[path = "chain_literals_spelled.rs"]
mod spelled;

const MAX_COMMAND_CHARS: usize = 32_768;
/// A setting may be built from an earlier one: `D=/opt/x; T=$D/bin/rig`.
const MAX_PASSES: usize = 4;

/// A setting and where its assignment starts and ends.
struct Setting {
    name: String,
    value: String,
    /// The value starts at the home directory; `value` holds the rest.
    home: bool,
    start: usize,
    end: usize,
}

/// `raw`, or the verdict for the command in its plain spelling (`spelled`)
/// with its fixed settings written out, when only those kept it from being
/// evaluated, or when that text is one Guard blocks.
pub(in crate::pretool) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    home: Option<&str>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let failed = raw.reason_code == EVALUATION_FAILED;
    let asks = matches!(raw.minimum_action.as_str(), "review" | "require-reapproval");
    if !failed && !asks {
        return raw;
    }
    let Some(command) = crate::pretool::generic::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let spelled = spelled::plainly(&command);
    let text = spelled.as_deref().unwrap_or(&command);
    // A command that already asks changes its answer only for a danger found.
    let counts = |judged: &PreToolResultV1| failed || names_a_danger(judged);
    // The second reader follows settings past constructs the first stops at.
    let judged = written_out(text)
        .or_else(|| spelled.clone())
        .and_then(|written| judged_as(payload, &command, &written, &judge))
        .filter(counts)
        .or_else(|| {
            let written = plain_names::written_out(text, home)?;
            let judged = judged_as(payload, &command, &written, &judge)?;
            // Credentials and Guard's own settings keep the stop they had.
            (judged.minimum_action == "block"
                || !crate::native_command_controls::writes_out_a_protected_path(text, &written))
            .then_some(judged)
            .filter(counts)
        });
    let Some(judged) = judged else {
        return raw;
    };
    // The launch reader declined the text for a protected path in a variable.
    // Written out, only a block may answer for it.
    if judged.minimum_action != "block"
        && crate::native_command_controls::launch_text_hides_a_protected_path(&command)
    {
        return raw;
    }
    match judged.minimum_action.as_str() {
        "block" | "review" | "require-reapproval" => judged,
        "allow" | "warn" | "sandbox-required" => reviewed(judged),
        _ => raw,
    }
}

/// The verdict for `written` in place of `command`, or `None` when that text
/// could not be evaluated either.
fn judged_as(
    payload: &Value,
    command: &str,
    written: &str,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> Option<PreToolResultV1> {
    let projected = crate::pretool::generic::payload_with_command(payload, command, written);
    if projected == *payload {
        return None;
    }
    let judged = judge(&projected);
    (judged.reason_code != EVALUATION_FAILED).then_some(judged)
}

/// Whether `judged` stops the command for something it found. A block that
/// only says a rule could not be read is no reason to take an approval away.
fn names_a_danger(judged: &PreToolResultV1) -> bool {
    judged.minimum_action == "block" && judged.reason_code != "native_command_extension_uncertain"
}

/// The command with every fixed setting written out where it is used, or
/// `None` when nothing is. What one pass writes can spell a builtin the next
/// one refuses (`E=re; ${E}ad "$N"`), so a refusal in any pass, or one still
/// writing after the last, drops what the earlier ones wrote.
pub(super) fn written_out(command: &str) -> Option<String> {
    if !has_settings_to_write(command) {
        return None;
    }
    let mut text = command.to_owned();
    for _ in 0..=MAX_PASSES {
        let Some(next) = one_pass(&text)? else {
            return (text != command).then_some(text);
        };
        text = next;
    }
    None
}

fn has_settings_to_write(command: &str) -> bool {
    command.contains('$') && command.contains('=')
}

/// The text with the settings it fixes written out, the inner `None` when it
/// holds nothing to write, and the outer one when it is not to be followed.
#[allow(clippy::option_option)]
fn one_pass(command: &str) -> Option<Option<String>> {
    if command.len() > MAX_COMMAND_CHARS || names_variable(command, |name| name == "IFS") {
        return None;
    }
    let scan = Scan::read(command)?;
    if scan.rebinds() || !scan.dollar_quotes.is_empty() {
        return None;
    }
    // An already changed command still needs this validation when its final
    // expansion leaves no more settings to write.
    if !has_settings_to_write(command) {
        return Some(None);
    }
    let settings = scan.settings();
    let mut edits: Vec<(usize, usize, String)> = settings
        .iter()
        .filter_map(|setting| scan.uses(setting))
        .flatten()
        .collect();
    if edits.is_empty() {
        return Some(None);
    }
    edits.sort_by_key(|edit| edit.0);
    let mut out = String::with_capacity(command.len());
    let mut from = 0;
    for (start, end, value) in edits {
        out.extend(&scan.chars[from..start]);
        out.push_str(&value);
        from = end;
    }
    out.extend(&scan.chars[from..]);
    (out.len() <= MAX_COMMAND_CHARS).then_some(Some(out))
}

impl Scan {
    /// The settings a top-level assignment that always runs fixes to literal
    /// text. Reading stops at the first word that could open a construct:
    /// whether a later assignment stands inside it is not this reader's to
    /// tell, since an argument may be spelled `done` as well. In
    /// `Y=1 && true & echo $Y` the closing `&` sends the whole list to a child
    /// shell, so what the list sets counts only once it is known not to end so.
    fn settings(&self) -> Vec<Setting> {
        let mut settings = Vec::new();
        let mut listed = Vec::new();
        let mut start = 0;
        let mut always = true;
        while start < self.chars.len() {
            let end = (start..self.chars.len())
                .find(|&at| self.separates(at))
                .unwrap_or(self.chars.len());
            let mut after = end;
            while after < self.chars.len() && self.separates(after) {
                after += 1;
            }
            let separator = self.text(end, after);
            let words = self.words(start, end);
            let opens = |&(from, to): &(usize, usize)| {
                // `f(){ :; T=rm; }` sets nothing until something calls it.
                let header = (from..to).any(|at| {
                    at > 0
                        && self.bare(at)
                        && ((self.chars[at] == '(' && name_char(self.chars[at - 1]))
                            || (self.chars[at] == '{' && self.chars[at - 1] == ')'))
                });
                header
                    || matches!(
                        self.text(from, to).as_str(),
                        "if" | "for"
                            | "foreach"
                            | "while"
                            | "until"
                            | "case"
                            | "select"
                            | "repeat"
                            | "{"
                    )
            };
            if words.iter().any(opens) {
                if self.backgrounds_after(start) {
                    listed.clear();
                }
                break;
            }
            start = after.max(start + 1);
            // A blank line, a comment or a heredoc body leaves an open `&&` or
            // `|` open.
            let Some(&(first, _)) = words.first() else {
                continue;
            };
            if self.kinds[first] == Kind::Closed
                && (self.chars[first] == '#' || self.bodies.contains(&first))
            {
                continue;
            }
            let operator = separator.trim_matches([' ', '\n']);
            if always && matches!(operator, "" | ";" | "&&") {
                listed.extend(self.assigned(&words));
            }
            always = matches!(operator, "" | ";");
            if always {
                settings.append(&mut listed);
            } else if !matches!(operator, "&&" | "||" | "|" | "|&") {
                listed.clear();
            }
        }
        settings.append(&mut listed);
        settings
    }

    /// Whether a lone `&` ends a top-level statement at or after `from`.
    fn backgrounds_after(&self, from: usize) -> bool {
        let ampersand = |at: usize| at < self.chars.len() && self.chars[at] == '&';
        (from..self.chars.len()).any(|at| {
            ampersand(at)
                && self.separates(at)
                && !ampersand(at + 1)
                && !(at > 0 && matches!(self.chars[at - 1], '&' | '|'))
        })
    }

    /// Whether a top-level statement ends at `at`. The `&` of `2>&1` and
    /// `&>` belongs to a redirect.
    fn separates(&self, at: usize) -> bool {
        self.bare(at)
            && self.nested[at] == 0
            && ends_statement(self.chars[at])
            && !(self.chars[at] == '&'
                && ((at > 0 && matches!(self.chars[at - 1], '<' | '>'))
                    || self.chars.get(at + 1) == Some(&'>')))
    }

    /// The settings of a statement that holds only assignments.
    fn assigned(&self, words: &[(usize, usize)]) -> Vec<Setting> {
        let words = match words {
            [(start, end), rest @ ..] if self.text(*start, *end) == "export" => rest,
            words => words,
        };
        let mut settings = Vec::new();
        for &(start, end) in words {
            // A trailing comment ends the statement.
            if self.kinds[start] == Kind::Closed && self.chars[start] == '#' {
                break;
            }
            let word = self.text(start, end);
            let Some((name, _)) = word.split_once('=') else {
                return Vec::new();
            };
            if !identifier(name) {
                return Vec::new();
            }
            let from = start + name.len() + 1;
            if let Some((value, home)) = self.literal(from, end).filter(|_| ordinary_name(name)) {
                settings.push(Setting {
                    name: name.to_owned(),
                    value,
                    home,
                    start,
                    end,
                });
            }
        }
        settings
    }

    /// The literal text a value holds, and whether it starts at the home
    /// directory.
    fn literal(&self, start: usize, end: usize) -> Option<(String, bool)> {
        let raw = self.text(start, end);
        let quote = raw.chars().next().filter(|c| matches!(c, '\'' | '"'));
        let inner = match quote {
            Some(quote) => raw.strip_prefix(quote)?.strip_suffix(quote)?,
            None => raw.as_str(),
        };
        let rest = match quote {
            Some('\'') => None,
            Some(_) => inner
                .strip_prefix("$HOME/")
                .or_else(|| inner.strip_prefix("${HOME}/")),
            None => inner
                .strip_prefix("~/")
                .or_else(|| inner.strip_prefix("$HOME/"))
                .or_else(|| inner.strip_prefix("${HOME}/")),
        };
        let home = rest.is_some();
        let value = rest.unwrap_or(inner);
        let plain = |c: char| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | ':' | '@' | '%' | '+' | ',' | '-')
                || (c == ' ' && quote.is_some())
        };
        (!value.trim().is_empty()
            && value.trim() == value
            && value.len() <= MAX_VALUE_CHARS
            && value.chars().all(plain)
            && !(home && (value.contains(' ') || self.sets_home()))
            && !value
                .split(' ')
                .any(|word| listed(KEYWORDS, word) || binds(word)))
        .then(|| (value.to_owned(), home))
    }

    fn sets_home(&self) -> bool {
        let text: String = self.chars.iter().collect();
        text.replace("$HOME", "")
            .replace("${HOME}", "")
            .contains("HOME")
    }

    /// Each place that uses the setting with the text to write there, or
    /// `None` when something else in the command could change the name.
    fn uses(&self, setting: &Setting) -> Option<Vec<(usize, usize, String)>> {
        let name: Vec<char> = setting.name.chars().collect();
        let mut edits = Vec::new();
        let mut at = 0;
        while at + name.len() <= self.chars.len() {
            let end = at + name.len();
            let before = at.checked_sub(1).map(|index| self.chars[index]);
            let after = self.chars.get(end).copied();
            if self.chars[at..end] != name[..]
                || before.is_some_and(name_char)
                || after.is_some_and(name_char)
            {
                at += 1;
                continue;
            }
            let braced = before == Some('{') && at > 1 && self.chars[at - 2] == '$';
            let kind = self.kinds[at];
            let dollar = at.checked_sub(if braced { 2 } else { 1 });
            let escaped = dollar
                .is_some_and(|index| self.chars[index] == '$' && self.kinds[index] == Kind::Closed);
            if at == setting.start || escaped {
                // The assignment itself, or the plain text `\$T` or `\${T}`.
            } else if kind == Kind::Closed {
                // Quoted text and heredoc bodies set nothing here, unless the
                // quotes hold the name alone, as in `read 'T'`.
                if matches!(before, Some('\'' | '\\')) {
                    return None;
                }
            } else if braced || before == Some('$') {
                if at < setting.end {
                    return None;
                }
                if let Some(edit) = self.written(setting, at, end, braced)? {
                    edits.push(edit);
                }
            } else if kind == Kind::Bare
                || before == Some('"')
                || (before != Some('#') && self.in_parameter(at))
            {
                // `"${X:T=3}"` sets the name inside its quotes too.
                return None;
            }
            at = end;
        }
        Some(edits)
    }

    /// The text to write for the use whose name spans `at..end`. The inner
    /// `None` keeps a use that has an operator of its own.
    #[allow(clippy::type_complexity)]
    fn written(
        &self,
        setting: &Setting,
        at: usize,
        end: usize,
        braced: bool,
    ) -> Option<Option<(usize, usize, String)>> {
        let after = self.chars.get(end).copied();
        let (start, end) = if braced {
            match after {
                Some('}') => (at - 2, end + 1),
                // `${T=x}` and `${T:=x}` assign.
                Some('=') => return None,
                Some(':') if self.chars.get(end + 1) == Some(&'=') => return None,
                _ => return Some(None),
            }
        } else {
            // zsh reads `$T:h` and `$T[1]` as more than the name, and a letter
            // outside ASCII as part of it.
            if after.is_some_and(|c| matches!(c, ':' | '[') || !c.is_ascii()) {
                return None;
            }
            (at - 1, end)
        };
        // In `${X/$T/}` the value would be read as part of the operator.
        if self.in_parameter(start) || self.delimits_heredoc(start) {
            return None;
        }
        let quoted = self.kinds[at] == Kind::Double;
        let previous = start.checked_sub(1);
        let leads = previous.is_none_or(|index| {
            self.blank(index)
                || (self.bare(index)
                    && (ends_statement(self.chars[index]) || self.chars[index] == '('))
        });
        if self.would_assign(start, end) {
            return None;
        }
        let split = !quoted && setting.value.contains(' ');
        let target = (0..start)
            .rev()
            .find(|&index| !self.blank(index))
            .is_some_and(|index| self.bare(index) && matches!(self.chars[index], '<' | '>'));
        // Only a word of its own splits into several.
        if split && (!leads || target) {
            return None;
        }
        // Unquoted, `$HOME` splits where the value does and `~` does not.
        let value = if setting.home {
            format!("$HOME/{}", setting.value)
        } else {
            setting.value.clone()
        };
        if self.changes_braces(start, end, &value) {
            return None;
        }
        Some(Some((start, end, value)))
    }

    /// Whether the word around the use at `start..end` would read as an
    /// assignment once written out. `$T=3`, `${T}_X=3` and `$T+=3` run a
    /// program of that name; `x=3` in their place would set a variable.
    fn would_assign(&self, start: usize, end: usize) -> bool {
        let leads = (0..start)
            .rev()
            .find(|&index| !(self.bare(index) && name_char(self.chars[index])))
            .is_none_or(|index| {
                self.blank(index)
                    || (self.bare(index)
                        && (ends_statement(self.chars[index]) || self.chars[index] == '('))
            });
        let mut rest = (end..self.chars.len())
            .filter(|&index| self.kinds[index] != Kind::Joined)
            .map(|index| self.chars[index])
            .skip_while(|&c| name_char(c));
        leads
            && match rest.next() {
                Some('=' | '[') => true,
                Some('+') => rest.next() == Some('='),
                _ => false,
            }
    }
}

#[cfg(test)]
#[path = "chain_literals_fixed_tests.rs"]
mod tests;
