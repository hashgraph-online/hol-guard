use super::*;

#[test]
fn an_entry_the_person_wrote_is_left_alone_where_files_cannot_be_swapped() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("settings.json");
    let temporary = home.path().join("settings.json.new");
    for (must_swap, kept) in [(true, "before"), (false, "after")] {
        fs::write(&path, "before").unwrap();
        fs::write(&temporary, "after").unwrap();
        let write = Write {
            path: &path,
            guard_home: home.path(),
            harness: "claude-code",
            before: Some(b"before"),
            after: b"after",
            must_swap,
        };
        let published = publish(&write, &temporary, |_, _| Ok(false));
        let refused = published.err().map(|failed| failed.into_failure().code);
        assert_eq!(refused, must_swap.then_some("settings_unwritable"));
        assert_eq!(fs::read_to_string(&path).unwrap(), kept);
    }
}
