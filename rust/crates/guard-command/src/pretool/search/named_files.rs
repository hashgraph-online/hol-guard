use super::{grep, rg, ReadContext};

/// Whether `grep` or `rg` with `arguments`, each file written as a full path,
/// is proved to read only those files. `text` is the step as it was spelled.
pub(in crate::pretool) fn safe_named_file_search(
    rg: bool,
    arguments: &[String],
    text: &str,
    context: ReadContext<'_>,
) -> bool {
    let words = crate::pretool::listing_reads::literal_words(text);
    let context = ReadContext {
        literal_words: &words,
        ..context
    };
    if rg {
        rg::safe_named_files(arguments, context)
    } else {
        grep::safe_named_files(arguments, context)
    }
}
