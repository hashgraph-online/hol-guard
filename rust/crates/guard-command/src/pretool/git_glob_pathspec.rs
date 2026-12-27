//! A glob pathspec after `--` that only narrows a tracked read.

/// A plain glob pathspec after `--`, such as `'scripts/*deploy*'`,
/// `'src/*.ts'` or `'rust/**/*.rs'`, whose only concern is that it might
/// match a credential file name. A `git grep` pathspec only narrows the files
/// the search reads: the same search with no pathspec reads every one of
/// them, and the screens already let it run. A glob that spells a credential
/// name once its wildcards are filled in (`.env*` names `.envx`) or that some
/// filling turns into one (`id_r?a` matches `id_rsa`, `.ss?/*` a file below
/// `.ssh`), one that asks for key files by extension (`keys/*.pem`) or leaves
/// the extension open (`config/*.*`), a character class, a magic pathspec, an
/// absolute path, a `..` step and a word before `--` keep the review.
///
/// A component made only of `*` (`rust/*`, `**/x.rs`) aims at no name: it
/// stands for every file or directory there, which the read without the
/// pathspec covers too. The name screens run on the other components, so
/// `**/.env` and `*/id_rsa` still keep the review.
pub(super) fn glob_pathspec(arguments: &[String], index: usize) -> bool {
    let value = &arguments[index];
    let aimed = aimed_components(value);
    arguments[..index].iter().any(|argument| argument == "--")
        && value.contains(['*', '?'])
        && !value.contains(['[', ']', '\\'])
        && super::log_names::listed_pathspec(value)
        && (aimed.is_empty()
            || (!super::super::sensitive_read_path_argument(&aimed.replace(['*', '?'], "x"))
                && !super::super::search::literal_glob_names_sensitive_path(&aimed)))
        && !glob_names_key_files(value)
}

/// The pathspec without its components that are only `*`.
fn aimed_components(value: &str) -> String {
    value
        .split('/')
        .filter(|component| !component.bytes().all(|byte| byte == b'*'))
        .collect::<Vec<_>>()
        .join("/")
}

/// The last component of a glob pathspec names key files by extension
/// (`*.pem`) or leaves the extension to a wildcard (`*.*`, `x.p*`).
fn glob_names_key_files(value: &str) -> bool {
    let name = value.rsplit('/').next().unwrap_or(value);
    name.rsplit_once('.').is_some_and(|(_, extension)| {
        extension.contains(['*', '?']) || super::super::search::key_file_name(name)
    })
}
