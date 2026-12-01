use super::finals_first;

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

#[test]
fn the_file_a_draft_stands_in_for_takes_its_place() {
    let files = list(&[
        "data/revenue-2026-q3-draft.csv",
        "notes/plan.md",
        "data/revenue-2026-q3.csv",
        "data/old_costs.csv",
    ]);
    assert_eq!(
        finals_first(files, &list(&["revenue", "q3"]), &[]),
        list(&[
            "data/revenue-2026-q3.csv",
            "data/revenue-2026-q3-draft.csv",
            "notes/plan.md",
            "data/old_costs.csv",
        ])
    );
}

#[test]
fn copies_stay_put_without_a_sibling_or_when_the_request_asks_for_them() {
    let alone = list(&["brief-draft.md", "brief.txt", "other/brief.md"]);
    assert_eq!(finals_first(alone.clone(), &list(&["brief"]), &[]), alone);
    let asked = list(&["proposal_backup.md", "proposal.md"]);
    assert_eq!(
        finals_first(asked.clone(), &list(&["Backup", "proposal"]), &[]),
        asked
    );
}

#[test]
fn a_copy_already_behind_its_sibling_keeps_its_place() {
    let files = list(&["emails/launch.eml", "emails/a.md", "emails/launch.old.eml"]);
    assert_eq!(finals_first(files.clone(), &list(&["launch"]), &[]), files);
}

#[test]
fn a_draft_the_request_names_keeps_its_place() {
    let files = list(&["reports/revenue-q3-draft.csv", "reports/revenue-q3.csv"]);
    let named = list(&["reports/revenue-q3-draft.csv"]);
    assert_eq!(
        finals_first(files.clone(), &list(&["revenue", "q3"]), &named),
        files
    );
}
