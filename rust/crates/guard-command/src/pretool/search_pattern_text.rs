//! Every search pattern one command writes: Git's own (`git grep`,
//! `git log -S`), a stdin-only pipeline filter's (`… | rg -n password`), and
//! a name pattern (`find -name "*password*"`, `pytest -k password`).
//! Both kinds make the same claim about a word -- it selects lines of text
//! the command already produced, and names nothing the command opens -- and a
//! single command can hold both, so the whole-command screen sets them aside
//! together. A mask taken over one kind alone leaves the other kind's pattern
//! in view, which is what made `git diff -- src | rg -n password` ask for
//! review while `git diff -- src` and `rg -n password src` each ran.

use super::search_scope_tracked::names;
use crate::CanonicalCommandV1;

/// The command's text with every search pattern left out, or `None` when no
/// segment holds one. A segment is read as a Git search first, since that
/// mask keeps the subcommand and its pathspecs, and as a pipeline filter
/// otherwise.
pub(super) fn command_without_patterns(model: &CanonicalCommandV1) -> Option<String> {
    let mut masked = false;
    let parts = model
        .segments
        .iter()
        .enumerate()
        .map(|(index, segment)| {
            match super::git_search_text::segment_without_patterns(segment)
                .or_else(|| super::git_message_text::segment_without_messages(segment))
                .or_else(|| super::filter_pattern_text::segment_without_patterns(segment))
                .or_else(|| super::name_pattern_text::segment_without_patterns(model, index))
                .or_else(|| super::literal_text_args::segment_without_text(model, index))
                .or_else(|| super::sqlite_reads::segment_without_query_literals(segment))
                .or_else(|| super::guard_catalog_names::segment_without_catalog_names(segment))
            {
                Some(text) => {
                    masked = true;
                    text
                }
                None => segment.text.clone(),
            }
        })
        .collect::<Vec<_>>();
    masked.then(|| parts.join(" ; "))
}

/// Whether the whole command trips the sensitive-text floor once its search
/// patterns are set aside, reading `text` without heredoc data bodies and
/// without the words that name tracked documents.
pub(super) fn command_sensitive(model: &CanonicalCommandV1, text: &str, cwd: Option<&str>) -> bool {
    // A file redirect keeps the parser from modelling the command, so its
    // printed text is set aside on the command with the redirect projected
    // out, and the projected-out target still meets the screen.
    let rest = command_without_patterns(model)
        .or_else(|| super::literal_text_args::redirected_command_rest(text))
        .map(|rest| names::screened(model, rest, names::command_words(model), cwd));
    super::git_search_text::sensitive_beyond_patterns(
        &names::command_screen_text(model, text, cwd),
        rest,
    )
}

#[cfg(test)]
mod tests {
    use super::command_sensitive;

    fn sensitive(command: &str) -> bool {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .expect("the command parses");
        command_sensitive(&model, command, None)
    }

    /// The two kinds of pattern are set aside in the same pass, so a Git
    /// search piped into a filter sheds both. Reading one kind alone left the
    /// other in view and sent ordinary review work to the approval center.
    #[test]
    fn both_kinds_of_search_pattern_are_set_aside_together() {
        for command in [
            "git diff -- src | rg -n password",
            "git diff --stat | grep -i api_key",
            "ls -R src | grep -i secret",
            "git grep -n password -- src",
            "git log -S aws_secret_access_key --oneline",
            "git log -S secret -- src | rg -n password",
        ] {
            assert!(!sensitive(command), "{command} still reads as sensitive");
        }
    }

    /// Only the patterns are set aside. A producer that opens a secret, a
    /// pathspec that names one, a home credential path and an environment
    /// dump each name something the command reads, so the mask leaves every
    /// one of them in view.
    #[test]
    fn everything_outside_the_patterns_keeps_its_screen() {
        for command in [
            "cat .env | rg -n password",
            "git grep -n foo -- .env",
            "git log -p -- ~/.aws/credentials | rg -n token",
            "printenv | grep -i token",
            "printf '%s\\n' 'note' >> .env",
            "echo 'note' > ~/.ssh/authorized_keys",
            "echo \"$API_SECRET\" >> scan-log.txt",
        ] {
            assert!(sensitive(command), "{command} lost a signal to the mask");
        }
    }

    #[test]
    fn sqlite_comparison_values_are_data_but_paths_and_column_names_still_count() {
        for command in [
            r#"sqlite3 -readonly catalog.db "select count(*) from rows where label like '%secret%';""#,
            r#"sqlite3 catalog.db "select * from rows where label = 'secret\$'""#,
            r#"sqlite3 -json catalog.db "select * from rows where label = 'owner''s password'"; echo done"#,
        ] {
            assert!(!sensitive(command), "{command}");
        }
        for command in [
            r#"sqlite3 -readonly private_key.db "select 'secret'""#,
            r#"sqlite3 -readonly catalog.db "select password from rows where label = 'secret'""#,
            r#"sqlite3 catalog.db "select * from 'passwords' where label like '%secret%'""#,
            r#"sqlite3 catalog.db "select * from rows join 'passwords' using (id)""#,
            r#"sqlite3 catalog.db "select rows.'password' from rows""#,
            r#"sqlite3 catalog.db "select payload -> 'password' from rows""#,
            r#"sqlite3 catalog.db "select payload->>'secret' from rows where label = 'item'""#,
            r#"sqlite3 catalog.db "select * from like 'password'""#,
            r#"sqlite3 catalog.db "select 'secret'; update rows set value = 'sample'""#,
            r#"sqlite3 catalog.db "select '$PASSWORD'""#,
            r#"sqlite3 catalog.db "select * from rows where label = 'secret$VALUE'""#,
            r#"sqlite3 catalog.db "select * from rows where label = 'secret\\$VALUE'""#,
            r#"sqlite3 catalog.db "select * from rows where label = '"$((API_SECRET))"'""#,
        ] {
            assert!(sensitive(command), "{command}");
        }
    }

    /// A file redirect keeps the parser from modelling the command. Printed
    /// text is still set aside on the projected command, while the target
    /// meets the screen.
    #[test]
    fn printed_text_written_to_a_file_is_set_aside() {
        for command in [
            "printf '%s\\n' 'update the secret-scan ignore list' >> scan-log.txt",
            "echo 'rotate the token cache' > notes/todo.txt",
        ] {
            assert!(!sensitive(command), "{command} still reads as sensitive");
        }
    }
}
