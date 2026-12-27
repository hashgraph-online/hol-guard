use super::super::project;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_looked_up_value_that_narrows_a_read_takes_a_stand_in() {
    for (command, expected) in [
        (
            "gh run list --branch \"$(git branch --show-current)\" --limit 3",
            "gh run list --branch \"current-branch\" --limit 3",
        ),
        (
            "gh run list --limit 5 --web --branch=$(git branch --show-current)",
            "gh run list --limit 5 --web --branch=current-branch",
        ),
        (
            "gh run list -b $(git rev-parse --abbrev-ref HEAD)",
            "gh run list -b current-branch",
        ),
        (
            "gh run list --commit $(git rev-parse HEAD) --limit 3",
            "gh run list --commit current-branch --limit 3",
        ),
        (
            "gh pr list --head=$(git symbolic-ref --short HEAD 2>/dev/null)",
            "gh pr list --head=current-branch",
        ),
        (
            "gh pr checks $(git rev-parse HEAD)",
            "gh pr checks current-branch",
        ),
        (
            "branch=$(git branch --show-current); gh run list --branch \"$branch\"",
            "git branch --show-current; gh run list --branch \"current-branch\"",
        ),
        (
            "git log --author \"$(git config user.name)\" --oneline -3",
            "git log --author \"hol-guard-filter\" --oneline -3",
        ),
        (
            "git log --oneline --since=\"$(git log -1 --format=%cI)\"",
            "git log --oneline --since=\"hol-guard-filter\"",
        ),
        (
            "n=$(git rev-list --count HEAD); git log --oneline -n \"$n\"",
            "git rev-list --count HEAD; git log --oneline -n \"12\"",
        ),
        (
            "n=$(wc -l < notes.md | tr -d ' '); git log --oneline -$n",
            "wc -l < notes.md | tr -d ' '; git log --oneline -12",
        ),
        (
            "head -n $(wc -l < notes.md) README.md",
            "head -n 12 README.md",
        ),
        (
            "git log --oneline origin/$(git branch --show-current)..HEAD",
            "git log --oneline origin/current-branch..HEAD",
        ),
        (
            "b=$(git branch --show-current); git diff --stat origin/main...\"$b\"",
            "git branch --show-current; git diff --stat origin/main...\"current-branch\"",
        ),
        (
            "git --no-pager log --oneline main..origin/$(git branch --show-current)",
            "git --no-pager log --oneline main..origin/current-branch",
        ),
    ] {
        assert_eq!(projected(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn a_value_that_could_do_more_than_narrow_a_read_stays_opaque() {
    for command in [
        // Text of a file is not a name to send to GitHub.
        "gh run list --branch \"$(cat notes.md)\"",
        "gh pr list --head \"$(git config user.name)\"",
        "gh pr list --search \"$(git branch --show-current)\"",
        // A command that writes.
        "gh pr merge $(git branch --show-current)",
        "gh pr create --head $(git branch --show-current)",
        // A branch may be named `--web`, and an operand would read it as
        // that option.
        "gh pr view \"$(git branch --show-current)\"",
        "gh pr checks $(git branch --show-current)",
        // A count for each line, unquoted, is several words.
        "head -n $(awk '{print int($1)}' counts.txt) README.md",
        "git log --oneline -n $(awk '{print int($1)}' counts.txt)",
        "git push origin $(git branch --show-current)",
        "git branch -D $(git branch --show-current)",
        "git reset --hard origin/$(git branch --show-current)",
        // A ref may start with `-`, so it could spell an option.
        "git log $(git branch --show-current)",
        "git diff \"$(git branch --show-current)\"",
        // The second word of a name would be a revision.
        "git log --author $(git config user.name)",
        // The option ahead takes this one as its value, and the looked-up
        // text is then an option of its own.
        "git log --author --grep \"$(echo --output=x)\"",
        "git log --date --grep \"$(echo --output=x)\"",
        "git log --author --grep=\"$(echo x)\" -S",
        "git log --oneline \"$(echo --output=x)\"",
        // A count that could hold other text.
        "git log -n \"$(cat notes.md)\"",
        "git log -$(cat notes.md)",
        "head -n $(cat notes.md) README.md",
        // A path, whatever the branch is called.
        "git show origin/$(git branch --show-current):notes.md",
        "git diff config/$(git branch --show-current)",
        "git log -- origin/$(git branch --show-current)",
        "git log --output=$(git branch --show-current)",
        // An option waiting for a value takes the range as a file to write.
        "git log --output origin/$(git branch --show-current)..HEAD",
        "git diff --output main..origin/$(git branch --show-current)",
        // A longer word around a filter's value.
        "gh run list --branch \"$(git branch --show-current)-old\"",
        // An earlier option takes the filter option as its value.
        "gh pr list --search --head \"$(git branch --show-current)\"",
        "gh run list --limit --branch=\"$(git branch --show-current)\"",
        // After `--`, `-n` and the count are files.
        "head -- -n $(git rev-list --count HEAD)",
        "tail -n 3 -- $(git rev-list --count HEAD)",
        // A per-line count spelled with blanks.
        "head -n $(awk '{print int( $1)}' counts.txt) README.md",
        "head -n $(awk '{ print int ( $1 ) }' counts.txt) README.md",
        // `--left-right` prints two counts, and unquoted the second is a file.
        "head -n $(git rev-list --left-right --count main...HEAD) README.md",
        "head -n $(git rev-list --left-''right --count main...HEAD) README.md",
        "head -n $(git rev-list --count --cherry-mark HEAD~1...HEAD) README.md",
        // Without a range, a missing remote ref is read as a path.
        "git log origin/$(git branch --show-current)",
        "git diff upstream/$(git branch --show-current)",
        "git log --author \"$(git config user.name)\" > \"$(git config user.name)\"",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn a_refused_lookup_refuses_the_read() {
    let command = "git log --grep \"$(cat .env)\"";
    assert_eq!(project(command, |text| !text.contains(".env")), None);
}
