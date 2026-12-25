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

/// Another program saved a file too large for Guard to read just before the swap.
#[test]
fn a_save_guard_cannot_read_is_given_back_or_kept() {
    fn swap(left: &Path, right: &Path) -> std::io::Result<bool> {
        let aside = left.with_extension("aside");
        fs::rename(left, &aside)?;
        fs::rename(right, left)?;
        fs::rename(aside, right)?;
        Ok(true)
    }
    fn save_then_swap(temporary: &Path, path: &Path) -> std::io::Result<bool> {
        if fs::read(path)? == b"before" {
            fs::File::create(path)?.set_len(files::MAX_SETTINGS_BYTES + 1)?;
        }
        swap(temporary, path)
    }
    fn save_then_swap_once(temporary: &Path, path: &Path) -> std::io::Result<bool> {
        Ok(fs::read(path)? == b"before" && save_then_swap(temporary, path)?)
    }
    type Exchange = fn(&Path, &Path) -> std::io::Result<bool>;
    for (exchange, given_back) in [
        (save_then_swap as Exchange, true),
        (save_then_swap_once as Exchange, false),
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("settings.json");
        let temporary = home.path().join("settings.json.new");
        fs::write(&path, "before").unwrap();
        fs::write(&temporary, "after").unwrap();
        let write = Write {
            path: &path,
            guard_home: home.path(),
            harness: "claude-code",
            before: Some(b"before"),
            after: b"after",
            must_swap: true,
        };
        let failed = publish(&write, &temporary, exchange).err().unwrap();
        assert_eq!(matches!(failed, Kept(_)), !given_back);
        let theirs = if given_back { &path } else { &temporary };
        let length = fs::metadata(theirs).unwrap().len();
        assert_eq!(length, files::MAX_SETTINGS_BYTES + 1);
    }
}
