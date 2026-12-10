//! Reader words that are unmatched shell patterns.
use super::inside;

/// [`inside`], or a pattern such as `handlers_*.ts` with `*` or `?` only in
/// its last part. The reader takes such a word as the literal name the shell
/// hands over when the pattern matches nothing, and no Windows file name
/// holds `*` or `?`, so it names a missing file and reads nothing. The
/// planner admits an unquoted pattern only once it has seen it match nothing.
pub fn inside_or_pattern(word: &str, depth: usize) -> bool {
    let (directory, last) = word.rsplit_once('/').unwrap_or(("", word));
    if inside(word, depth) {
        return true;
    }
    !directory.contains(['*', '?'])
        && last.contains(['*', '?'])
        && !last.contains(['[', ']'])
        && inside(&word.replace(['*', '?'], "x"), depth)
}
