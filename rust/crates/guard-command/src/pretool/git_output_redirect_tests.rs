use super::as_redirects;

#[test]
fn rewrites_each_diff_output_spelling_as_a_redirect() {
    for (raw, expected) in [
        (
            "git diff --output=/tmp/lane.patch",
            "git diff > /tmp/lane.patch",
        ),
        (
            "git diff --output /tmp/lane.patch --stat",
            "git diff --stat > /tmp/lane.patch",
        ),
        (
            "cd app && git diff --output=/tmp/lane.patch && wc -l /tmp/lane.patch",
            "cd app && git diff > /tmp/lane.patch && wc -l /tmp/lane.patch",
        ),
        (
            "git diff HEAD~1 --output=lane.patch -- src",
            "git diff HEAD~1 -- src > lane.patch",
        ),
        (
            "git log -p -3 --output=history.txt; tail -5 history.txt",
            "git log -p -3 > history.txt; tail -5 history.txt",
        ),
        (
            "git show HEAD --output=out/show.txt",
            "git show HEAD > out/show.txt",
        ),
        (
            "git diff-tree -p HEAD --output=tree.patch",
            "git diff-tree -p HEAD > tree.patch",
        ),
        (
            "git --no-pager diff --cached --output=staged.patch",
            "git --no-pager diff --cached > staged.patch",
        ),
        (
            "git -C app diff --output=/tmp/app.patch",
            "git -C app diff > /tmp/app.patch",
        ),
        (
            "git diff --output=a.patch | head -1",
            "git diff > a.patch | head -1",
        ),
    ] {
        assert_eq!(as_redirects(raw).as_deref(), Some(expected), "{raw}");
    }
}

#[test]
fn leaves_every_shape_it_cannot_read_exactly() {
    for raw in [
        "git diff --stat",
        "git diff > /tmp/lane.patch",
        "git format-patch --output-directory=out HEAD~1",
        "git archive --output=tree.zip HEAD",
        "git diff --out=lane.patch",
        "git diff --output-indicator-new=+ --stat",
        "git diff --output=a.patch --output=b.patch",
        "git diff --output=a.patch > b.txt",
        "git diff --output=a.patch 2>err.txt",
        "git diff --output=$OUT",
        "git diff --output=\"lane.patch\"",
        "git diff --output='lane patch'",
        "git diff --output=~/lane.patch",
        "git diff --output=*.patch",
        "git diff --output=.git/hooks/pre-commit # note",
        "git diff --output=lane.patch #c",
        "git diff --output=lane{a,b}.patch",
        "git diff --output",
        "git diff --output --",
        "git -C app diff --output=lane.patch",
        "git -Capp diff --output=lane.patch",
        "git log --format='%h %s' --output=log.txt",
        "git diff --output=`echo x`",
        "git diff --output=x <<EOF",
    ] {
        assert_eq!(as_redirects(raw), None, "{raw}");
    }
}

#[test]
fn pattern_bearing_git_history_keeps_its_original_screen() {
    for raw in [
        "git log -p --output out -S .env",
        "git log -p --output=out -G.env",
        "git log -pSfoo --output=out",
        "git log --find-object=HEAD --output=out",
        "git log --pickaxe-regex -Sfoo --output=out",
        "git log --grep=foo --output=out",
        "git log --author=dev --output=out",
        "git log --committer=dev --output=out",
        "git log --gre=foo --output=out",
    ] {
        assert_eq!(as_redirects(raw), None, "{raw}");
    }
}

#[test]
fn a_word_after_the_separator_is_a_pathspec() {
    assert_eq!(as_redirects("git diff -- --output=lane.patch"), None);
}
