//! Command lookups (`type`, `command -v`) that only report how names resolve.
//!
//! Neither builtin runs the program it names. Operands are plain command
//! names, so a path or expansion is never treated as a lookup.

/// Whether a `type` or `command` segment is a lookup of plain names.
///
/// Unqualified `type NAME`, `type -a NAME`, and `command -V NAME` can
/// print a Bash function body. `type -f NAME` and `command -v NAME` can
/// print alias definitions. Neither syntax executes the named command, but
/// neither is a bounded metadata read: a synthetic marker in a function or
/// alias is copied into the output. This classifier does not know the caller's
/// live shell definitions, so those forms must retain review.
///
/// `type -t`, `type -p`, and `type -P` produce only type labels or
/// executable paths. Keep these limited lookup forms proven read-only.
/// `command` with no lookup flags still executes its operand.
pub(super) fn safe_lookup_arguments(executable: &str, arguments: &[String]) -> bool {
    if executable != "type" {
        return false;
    }
    let mut names = 0;
    let mut options = true;
    let mut bounded_output = false;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.len() > 1 && argument.starts_with('-') {
            if !argument[1..]
                .chars()
                .all(|letter| matches!(letter, 't' | 'p' | 'P'))
            {
                return false;
            }
            bounded_output = true;
        } else if plain_name(argument) {
            options = false;
            names += 1;
        } else {
            return false;
        }
    }
    names > 0 && bounded_output
}

/// A path-only lookup. zsh's `which` is a shell builtin that can print
/// a function body or alias expansion, even with `-a` or `-s`. A lexical
/// proof cannot know the caller's active shell definitions, so `which` is
/// never an unconditional Allow. `whence -p` restricts resolution to PATH
/// executables; `whence` without `-p` can expose definitions. The other
/// handled lookups use their own narrowly scoped proofs above.
pub(super) fn safe_path_lookup(executable: &str, arguments: &[String]) -> bool {
    let letters = match executable {
        // zsh runs on Windows too (MSYS2, Cygwin), and nothing in the hook
        // proves which shell the harness started. Windows has no sandboxed
        // shell to answer the lookup, so only names that resolve to a
        // program on the session's `PATH` pass there; elsewhere the
        // workspace sandbox answers it.
        "which" => return super::which_on_path::program_lookup(arguments, plain_name),
        "whence" => "ap",
        _ => return safe_lookup_arguments(executable, arguments),
    };
    let mut names = 0;
    let mut options = true;
    let mut path_only = false;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument.len() > 1 && argument.starts_with('-') {
            if !argument[1..].chars().all(|letter| letters.contains(letter)) {
                return false;
            }
            path_only |= argument.contains('p');
        } else if plain_name(argument) {
            options = false;
            names += 1;
        } else {
            return false;
        }
    }
    names > 0 && path_only
}

fn plain_name(argument: &str) -> bool {
    !argument.starts_with('-')
        && argument
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || "._+-".contains(letter))
}

#[cfg(test)]
mod tests {
    use super::safe_path_lookup;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    /// `which` may be zsh's builtin, which prints function bodies and alias
    /// expansions, on every platform. A Windows host does not prove the
    /// shell is Git Bash, so a name no `PATH` directory holds, or a flag
    /// other than `-a`, is never a path-only lookup there either. `whence -p`
    /// stays one.
    #[test]
    fn which_of_a_session_definition_is_never_a_path_only_lookup() {
        for arguments in [
            "hol_probe_func",
            "-a hol_probe_func",
            "-- hol_probe_func",
            "-s hol_probe_func",
            "-i ls",
        ] {
            assert!(!safe_path_lookup("which", &words(arguments)), "{arguments}");
        }
        assert!(safe_path_lookup("whence", &words("-p ls")));
    }
}
