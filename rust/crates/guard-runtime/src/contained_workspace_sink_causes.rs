//! The refusal sites that share the one authorization reason code, each with the sentence the
//! agent is shown for it (GSR-T039). The site is a fixed identifier recorded on the failure
//! event, so a run the sink refused can be told apart from the others without a path or any
//! text from the call.

/// Every site `Failure::unauthorized_at` names, with a sentence that says what to do.
pub(super) const SITES: [(&str, &str); 21] = [
    ("cli_publisher_unavailable", "Guard could not start the command review. Check that Guard is running and try again."),
    ("workspace_not_a_folder", "The workspace folder could not be opened; start the agent from the project folder."),
    ("first_authorize", "Guard could not obtain a live decision. Check the review status before retrying."),
    ("path_not_text", "A path in the command is not readable text; use a plain path."),
    ("request_no_parent", "The reviewed command's record is missing; run the command again."),
    ("request_file_shape", "The reviewed command's record is not the one Guard wrote; run the command again."),
    ("request_unreadable", "The reviewed command's record could not be read; run the command again."),
    ("request_digest_or_workspace", "The reviewed command changed after it was approved; run it again to get a fresh review."),
    ("directory_receipt_not_contained", "The command was not reviewed to run in a folder of its own; run it without changing folder."),
    ("directory_authorize", "Guard did not answer for the command in its own folder; run it again."),
    ("grant_action_unexpected", "The command's grant did not match its review; run it again to get a fresh review."),
    ("wrapper_no_receipt", "The command's outer shell was not reviewed; run its parts as separate commands."),
    ("wrapper_projected_authorize", "Guard did not answer for the inner command; run it on its own."),
    ("wrapper_refused_unmatched", "The wrapped command does not match what was reviewed; run it on its own."),
    ("plain_receipt_mismatch", "The command does not match what was reviewed; run it again to get a fresh review."),
    ("peeled_no_receipt", "The command inside the wrapper was not reviewed; run it on its own."),
    ("peeled_authorize", "Guard did not answer for the command inside the wrapper; run it on its own."),
    ("cd_receipt_mismatch", "A command after a folder change does not match what was reviewed; run it from the folder."),
    ("nested_tool_receipt", "Guard could not verify the tool in both folders. Check the project and workspace policies."),
    ("cd_authorize", "Guard did not answer for the command after the folder change; run it from the folder."),
    ("output_nested", "A command that redirects output cannot be wrapped again; run it without the extra wrapper."),
];
/// Sites that only the worktree chain, the scratch log and the Windows sink raise.
pub(super) const MORE: [(&str, &str); 3] = [
    (
        "receipt_not_boxed",
        "Guard's answer for this command no longer names its sandbox; run the command again.",
    ),
    (
        "worktree_chain_authorize",
        "Guard did not answer for the rest of the chain; run the rest as its own command.",
    ),
    (
        "output_log_open",
        "The output log could not be opened; use a log path inside the workspace.",
    ),
];

/// The sentence for `site`, when it is one of the sites named above.
pub(super) fn sentence(site: &str) -> Option<&'static str> {
    SITES
        .iter()
        .chain(MORE.iter())
        .find(|(name, _)| *name == site)
        .map(|(_, text)| *text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every literal handed to `unauthorized_at` in the sink has a sentence, and every sentence is
    /// one plain line with no path in it.
    #[test]
    fn every_site_the_sink_names_has_one_clear_sentence() {
        let sources = [
            include_str!("contained_workspace_sink.rs"),
            include_str!("contained_readonly_nested.rs"),
            include_str!("contained_workspace_sink_call.rs"),
            include_str!("contained_workspace_sink_directory.rs"),
            include_str!("contained_workspace_sink_grant.rs"),
            include_str!("contained_workspace_sink_request.rs"),
            include_str!("contained_workspace_sink_windows.rs"),
            include_str!("contained_workspace_sink_worktree.rs"),
            include_str!("contained_workspace_sink_wrapper.rs"),
        ];
        let mut found = 0;
        for source in sources {
            for part in source.split("unauthorized_at(\"").skip(1) {
                let site = part.split('"').next().unwrap();
                if site == "x" || site.is_empty() {
                    continue;
                }
                found += 1;
                assert!(sentence(site).is_some(), "no sentence for {site}");
            }
        }
        assert!(found >= 20, "expected the sink's sites, found {found}");
        for (site, text) in SITES.iter().chain(MORE.iter()) {
            assert!(site.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(!text.contains('/') && !text.contains('\\') && !text.contains('\n'));
            assert!(text.len() <= 120, "{site} sentence is too long");
        }
    }
}
