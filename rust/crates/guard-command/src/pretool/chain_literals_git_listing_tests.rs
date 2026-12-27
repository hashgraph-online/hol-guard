use super::{commit_listing, CommitListing};

#[test]
fn a_listing_of_one_commit_is_one_hash() {
    for text in [
        "git log --format=%h -1",
        "git log -n 1 --pretty=format:%H -- src/lib.rs",
        "git log --format=%h --grep='two words' | tail -1",
        "git log --format=%h | head -n 1",
        "git rev-list -n1 --before='2026-01-02 10:00' HEAD",
        "git rev-list --max-parents=0 HEAD 2>/dev/null | tail -1",
        "git -C ../app log --format=%h -1",
    ] {
        assert_eq!(commit_listing(text), Some(CommitListing::One), "{text}");
    }
}

#[test]
fn a_longer_listing_is_any_number_of_hashes() {
    for text in [
        "git log --format=%h -3",
        "git log --format=%h -S'limit' main..HEAD",
        "git rev-list --reverse --no-merges main..HEAD",
        "git rev-list HEAD | head -5 | sort -u",
        "git log --format=%h | tail -n +1",
    ] {
        let found = commit_listing(text);
        let expected = if text.ends_with("+1") {
            None
        } else {
            Some(CommitListing::Several)
        };
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn a_listing_that_prints_anything_else_is_refused() {
    for text in [
        "git log --oneline -3",
        "git log --format='%h %s' -3",
        "git log --format=%s -1",
        "git log --format=%h --format=%s -1",
        "git log --format=%h --graph -3",
        "git log --format=%h -p -1",
        "git log --format=%h --stat -1",
        "git log --format=%h --output=/tmp/a -1",
        "git log --format=%h -1 > /tmp/a",
        "git log --format=%h -1 2>/tmp/a",
        "git log --format=%h -1 HEAD2>/dev/null",
        "git log --format=%h -1 2>/dev/nullx",
        "git log --format=%h -1 --no-index",
        "git rev-list --objects HEAD",
        "git rev-list --parents HEAD",
        "git rev-list --format=%s HEAD",
        "git -c core.pager=less log --format=%h -1",
        "git log --format=%h -1 $(id)",
        "git log --format=%h --grep=\"$(id)\" -1",
        "git log --format=%h -1; id",
        "git log --format=%h -1 & id",
        "git log --format=%h | xargs echo",
        "git log --format=%h | sort -o /tmp/a",
        "git log --format=%h | tail -f",
        "git log --format=%h |",
        "git branch",
        "gitk log --format=%h",
        "",
    ] {
        assert_eq!(commit_listing(text), None, "{text}");
    }
}
