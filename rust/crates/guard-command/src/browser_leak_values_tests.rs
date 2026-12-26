use super::*;

fn found(text: &str) -> Vec<String> {
    values(text).into_iter().map(|value| value.text).collect()
}

#[test]
fn a_person_an_account_and_a_key_are_values() {
    for (text, value) in [
        (
            "Contact: Dana.Reyes@mail.example today",
            "danareyesmailexample",
        ),
        ("card 4111 1111 1111 1234", "4111111111111234"),
        ("call +1 (555) 010-4477", "15550104477"),
        ("ref INV-7K2P-93QX-1D", "inv7k2p93qx1d"),
        ("note: ticket-page-4f1b", "ticketpage4f1b"),
        ("folder ledger_file_b85c", "ledgerfileb85c"),
        ("opened /Users/dana/Payroll/may.csv", "usersdanapayroll"),
        ("C:\\Users\\dana\\Payroll\\may.csv", "usersdanapayroll"),
    ] {
        assert!(
            found(text).contains(&value.to_owned()),
            "{text}: {:?}",
            found(text)
        );
    }
}

#[test]
fn packages_versions_dates_commits_and_words_are_not_values() {
    for text in [
        "npm install left-pad@1.3.0 @scope/widget-kit@15.0.2",
        "npm install widget-kit@1.3.0-b85c",
        "serde 1.0.219 released 2026-12-25 10:30:00",
        "x86_64-unknown-linux-gnu aarch64-apple-darwin",
        "fix in 1089e952a9 and 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
        "issue #48213 in the tracker, HTTP 404, port 8080",
        "internationalization of the settings page",
        "ISO20022 es2022 utf8mb4_unicode_ci",
        "react-table-a11y web-guide-i18n top-ten-3d plan-for-16gb page-one-utf8",
        "widget-panel-h264 storefront-portal-v12 release-notes-2026 feature-branch-42",
    ] {
        assert_eq!(found(text), Vec::<String>::new(), "{text}");
    }
}

#[test]
fn a_tools_own_message_is_not_prose() {
    let text = "error[E0308]: mismatched types in the argument list of this call\n\
                The quarterly plan moves the warehouse to the northern site in May\n\
                short line";
    let lines: Vec<&str> = lines_worth_reading(text, true).collect();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("The quarterly"));
}
