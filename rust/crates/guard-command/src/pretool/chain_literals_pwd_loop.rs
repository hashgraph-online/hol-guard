//! A plain `for` loop around a working-directory use.
//!
//! `for f in index about; do chromium --headless --dump-dom
//! file://$PWD/public/$f.html; done` checks a list of pages a session just
//! wrote. The loop runs its body once per word, so a step after the last use
//! still runs before the next pass reads `$PWD`. The pass therefore reads
//! every step of a command with a loop, not only those before the last use,
//! and lets no `cd` stand in one.
//!
//! Only the plain shape is read: `for NAME in WORD...`, a body whose steps
//! start with `do` or a command, and a `done` alone or followed only by
//! `2>/dev/null`, `>/dev/null` or `2>&1`. A word list with an
//! expansion, a quote, a glob, a redirection or a subshell, an arithmetic
//! `for ((...))`, and any other keyword keep the command opaque.

/// What the pass reads at a step's command word.
pub(super) enum LoopStage {
    /// Not a loop word: the command word is read as it is.
    Plain,
    /// The `for NAME in WORD...` header, which runs no command.
    Header,
    /// The lone `done` closing the loop.
    Done,
    /// A body step opened by `do`; its command word is the word at this index.
    Body(usize),
}

/// The loop role of the step whose command word is at `leading`, or `None`
/// when the step uses a loop word outside the plain shape. The loop may not
/// name the projected `variable`, `PWD` or `IFS`.
pub(super) fn loop_stage(
    stage: &[(usize, usize)],
    leading: usize,
    chars: &[char],
    variable: &str,
) -> Option<LoopStage> {
    let word = |index: usize| stage.get(index).map(|&(from, to)| &chars[from..to]);
    let Some(command) = word(leading) else {
        return Some(LoopStage::Plain);
    };
    let is = |text: &[char], expected: &str| text.iter().copied().eq(expected.chars());
    if is(command, "for") {
        let name = word(leading + 1)?;
        let plain_name = name
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
            && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == '_')
            && !is(name, variable)
            && !is(name, "PWD")
            && !is(name, "IFS");
        let listed = word(leading + 2).is_some_and(|text| is(text, "in"));
        let plain_words = (leading + 3..stage.len()).all(|index| {
            word(index).is_some_and(|text| {
                text.iter().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '_' | '-' | '/' | ':' | '+' | ',')
                })
            })
        });
        return (leading == 0 && plain_name && listed && stage.len() > 3 && plain_words)
            .then_some(LoopStage::Header);
    }
    if is(command, "done") {
        // `done 2>/dev/null` only hides or merges what the loop prints.
        let quiet = stage.len() == 2
            && word(1).is_some_and(|text| {
                ["2>/dev/null", ">/dev/null", "2>&1"]
                    .iter()
                    .any(|redirect| is(text, redirect))
            });
        return (leading == 0 && (stage.len() == 1 || quiet)).then_some(LoopStage::Done);
    }
    if is(command, "do") {
        return (leading == 0 && stage.len() > 1).then_some(LoopStage::Body(1));
    }
    Some(LoopStage::Plain)
}

/// One step's stages, each a list of word spans.
type Stages = Vec<Vec<(usize, usize)>>;

/// Whether any step of the command is a `for` header.
pub(super) fn has_loop<T>(list: &[(Stages, T)], chars: &[char]) -> bool {
    list.iter().flat_map(|(stages, _)| stages).any(|stage| {
        stage
            .first()
            .is_some_and(|&(from, to)| chars[from..to].iter().copied().eq("for".chars()))
    })
}
