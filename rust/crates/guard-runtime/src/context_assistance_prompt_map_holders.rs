//! The files a rename reads: the walk keeps only a few test files for the
//! map, so in a project whose tests call the renamed name from many files
//! the note read some and could only say the others also need the rename.
//! Without every file holding the name read, it gave no command making the
//! rename, and Codex edited the lines it was shown and stopped short.
use crate::context_assistance_prompt_files::Walk;
use crate::context_assistance_prompt_words::renames;

/// `picked`, then, when the prompt renames a name everywhere, each file the
/// walk counted holding the old name as a word that `picked` lacks. The walk
/// keeps those paths only when it read every project file, and at most a
/// few dozen; they are read through the same checks as the rest.
pub(super) fn with_holders(
    walk: &Walk,
    prompt: &str,
    everywhere: bool,
    mut picked: Vec<String>,
) -> Vec<String> {
    if !everywhere {
        return picked;
    }
    for (old, _) in renames(prompt) {
        let Some(at) = (walk.exact.iter()).position(|(held, _)| *held == old) else {
            continue;
        };
        for path in walk.exact_in.get(at).into_iter().flatten() {
            if !picked.contains(path) {
                picked.push(path.clone());
            }
        }
    }
    picked
}
