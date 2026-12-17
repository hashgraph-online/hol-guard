use super::super::super::project;
use super::super::DISPLAY_VALUE;
use std::cell::RefCell;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_value_inside_a_quoted_gh_api_endpoint_takes_the_stand_in() {
    for (command, expected) in [
        (
            "gh api \"repos/example-org/example-repo/activity?ref=refs/heads/$(gh pr view 12 --repo example-org/example-repo --json headRefName --jq .headRefName)&per_page=8\" --jq '.[].activity_type'",
            "gh api \"repos/example-org/example-repo/activity?ref=refs/heads/{v}&per_page=8\" --jq '.[].activity_type'",
        ),
        (
            "gh api \"repos/example-org/example-repo/commits/$(git rev-parse HEAD)/check-runs\" --jq '.check_runs[].name'",
            "gh api \"repos/example-org/example-repo/commits/{v}/check-runs\" --jq '.check_runs[].name'",
        ),
        (
            "gh api \"repos/example-org/example-repo/pulls/$(gh pr view --json number --jq .number)/comments\"",
            "gh api \"repos/example-org/example-repo/pulls/{v}/comments\"",
        ),
        (
            // The call after the endpoint is kept as written, so its method
            // and fields are judged on the projected text.
            "gh api \"repos/example-org/example-repo/git/refs/heads/$(git branch --show-current)\" -X DELETE",
            "gh api \"repos/example-org/example-repo/git/refs/heads/{v}\" -X DELETE",
        ),
        (
            "gh api --paginate \"repos/example-org/example-repo/pulls/$(gh pr view --json number --jq .number)/comments\"",
            "gh api --paginate \"repos/example-org/example-repo/pulls/{v}/comments\"",
        ),
        (
            // Ids need no quotes: none has a blank or opens with a dash.
            "gh api --allow-escape-sequences repos/example-org/example-repo/actions/jobs/$(gh run view 12 --json jobs --jq '.jobs[] | select(.conclusion==\"failure\") | .databaseId' | head -1)/logs | tail -20",
            "gh api --allow-escape-sequences repos/example-org/example-repo/actions/jobs/{v}/logs | tail -20",
        ),
        (
            "gh api repos/example-org/example-repo/commits/$(gh pr view 5 --json headRefOid --jq .headRefOid)",
            "gh api repos/example-org/example-repo/commits/{v}",
        ),
        (
            "git fetch -q && gh api \"repos/example-org/example-repo/compare/main...$(git rev-parse HEAD)\" | head -5",
            "git fetch -q && gh api \"repos/example-org/example-repo/compare/main...{v}\" | head -5",
        ),
    ] {
        let expected = expected.replace("{v}", DISPLAY_VALUE);
        assert_eq!(
            projected(command).as_deref(),
            Some(expected.as_str()),
            "{command}"
        );
    }
}

#[test]
fn the_inner_command_is_judged_on_its_own() {
    let seen = RefCell::new(Vec::new());
    let refused = project(
        "gh api \"repos/example-org/example-repo/pulls/$(cat ~/.ssh/id_rsa)/comments\"",
        |body| {
            seen.borrow_mut().push(body.to_owned());
            false
        },
    );
    assert_eq!(refused, None);
    assert_eq!(seen.into_inner(), vec!["cat ~/.ssh/id_rsa".to_owned()]);
}

#[test]
fn a_value_that_could_be_more_than_part_of_the_endpoint_stays_opaque() {
    for command in [
        // Unquoted, the value splits into words of its own, options among them.
        "gh api repos/example-org/example-repo/pulls/$(cat n)/comments",
        // With no literal segment ahead, the value could be an option,
        // `graphql` or a full URL.
        "gh api \"$(cat endpoint)\"",
        "gh api \"$(cat endpoint)/comments\"",
        "gh api \"/$(cat endpoint)\"",
        "gh api \"https://$(cat host)/repos\"",
        "gh api \"api.example.com:443/$(cat path)\"",
        // A segment that opens with a dash is an option with an attached
        // value: `-q.a/…` is a jq filter whose tail is the substituted text,
        // and the next word becomes the endpoint.
        "gh api \"-q.a/$(gh pr view 12 --json title --jq .title)\" repos/example-org/example-repo/pulls",
        "gh api \"-Xrepos/$(cat n)\"",
        "gh api \".a/$(cat n)\"",
        "gh api \"_x/$(cat n)\"",
        // Not the first word after `gh api`, so maybe not the endpoint.
        "gh api -X DELETE \"repos/example-org/example-repo/git/refs/heads/$(cat b)\"",
        "gh api --paginate -X DELETE \"repos/example-org/example-repo/pulls/$(cat n)/comments\"",
        "gh api --jq --paginate \"repos/example-org/example-repo/pulls/$(cat n)/comments\"",
        // Unquoted with ids, where a pattern or a list operator follows.
        "gh api repos/example-org/example-repo/actions/runs/$(gh run list --json databaseId --jq '.[0].databaseId')/jobs?per_page=5",
        "gh api repos/example-org/example-repo/actions/runs/$(gh run list --json databaseId --jq '.[0].databaseId')*",
        "gh api $(gh run list --json databaseId --jq '.[0].databaseId')/jobs",
        "gh api repos/example-org/example-repo/git/refs/heads/$(gh pr view 5 --json headRefName --jq .headRefName)",
        "gh api repos/example-org/example-repo \"x/$(cat n)\"",
        // Not `gh api`.
        "gh pr merge \"12/$(cat n)\"",
        "curl \"https/$(cat host)\"",
        "command gh api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        "\"gh\" api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        // Another expansion or a character no static endpoint holds.
        "gh api \"repos/$(cat owner)/$(cat repo)/pulls\"",
        "gh api \"repos/$OWNER/example-repo/pulls/$(cat n)\"",
        "gh api \"repos/example-org/example-repo/pulls/$(cat n) x\"",
        "gh api \"repos/example-org/example-repo/{owner}/$(cat n)\"",
        "gh api \"repos/example-org/example-repo/pulls/$(cat n)\"x",
        "gh api \"repos/example-org/example-repo/pulls/$(cat n)\"*",
        // The inner command expands a variable of its own.
        "gh api \"repos/example-org/example-repo/pulls/$(gh pr view $N --json number)\"",
        // The chain could change what the inner command reads.
        "pwd && cd /tmp && gh api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        "GH_HOST=example.com gh api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        "export GH_HOST=example.com; gh api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        "for d in a b; do gh api \"repos/example-org/example-repo/pulls/$(cat n)\"; cd $d; done",
        // Grouping, a subshell or a redirection ahead of the slot.
        "(gh api \"repos/example-org/example-repo/pulls/$(cat n)\")",
        "{ gh api \"repos/example-org/example-repo/pulls/$(cat n)\"; }",
        // Quoting this scan does not read as the shell does.
        "echo $'\\'' && gh api \"repos/example-org/example-repo/pulls/$(cat n)\"",
        "gh api \"repos/example-org/example-repo/pulls/$(cat n)\" # note",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}
