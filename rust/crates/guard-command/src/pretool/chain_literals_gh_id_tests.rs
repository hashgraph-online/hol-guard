use super::super::project;
use super::{stand_in, ID_VALUE};

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn an_id_lookup_fills_the_first_operand_of_a_gh_verb() {
    let v = ID_VALUE;
    for (command, expected) in [
        (
            "gh run view $(gh run list --limit 1 --json databaseId --jq '.[0].databaseId') --log-failed"
                .to_owned(),
            format!("gh run view {v} --log-failed"),
        ),
        (
            "gh run view \"$(gh run list -L 1 -b main --json databaseId -q '.[0].databaseId')\" --log"
                .to_owned(),
            format!("gh run view \"{v}\" --log"),
        ),
        (
            "gh pr view $(gh pr list --author app/example-bot --json number --jq \".[0].number\") --json state"
                .to_owned(),
            format!("gh pr view {v} --json state"),
        ),
        (
            "gh issue view $(gh issue list --state open --label bug --json=number --jq '.[2].number')"
                .to_owned(),
            format!("gh issue view {v}"),
        ),
        (
            "gh run list -L 3; gh run view $(gh run list -w ci.yml -s failure --json databaseId --jq '.[0].databaseId') --log-failed | tail -50"
                .to_owned(),
            format!("gh run list -L 3; gh run view {v} --log-failed | tail -50"),
        ),
    ] {
        assert_eq!(projected(&command).as_deref(), Some(expected.as_str()), "{command}");
    }
}

#[test]
fn an_id_lookup_anywhere_else_stays_opaque() {
    for command in [
        // An option value of a command that does not read, or inside quotes.
        "gh run rerun --job $(gh run list --json databaseId --jq '.[0].databaseId')",
        "gh run view \"x --job $(gh run list --json databaseId --jq '.[0].databaseId')\"",
        "gh run view --web $(gh run list --json databaseId --jq '.[0].databaseId')",
        // An option where the verb stands takes a value, not the id.
        "gh run --repo $(gh run list --json databaseId --jq '.[0].databaseId') view",
        "gh pr -R $(gh pr list --json number --jq '.[0].number') view",
        "gh run view 12 $(gh run list --json databaseId --jq '.[0].databaseId')",
        "gh pr list --limit $(gh pr list --json number --jq '.[0].number')",
        // Glued to other text.
        "gh run view x$(gh run list --json databaseId --jq '.[0].databaseId')",
        "gh run view $(gh run list --json databaseId --jq '.[0].databaseId')x",
        "gh run view \"#$(gh run list --json databaseId --jq '.[0].databaseId')\"",
        // Not a `gh <noun> <verb>` command, or one with an option ahead.
        "rm $(gh run list --json databaseId --jq '.[0].databaseId')",
        "gh api $(gh run list --json databaseId --jq '.[0].databaseId')",
        "gh -R example-org/widgets run view $(gh run list --json databaseId --jq '.[0].databaseId')",
        "GH_REPO=example-org/widgets gh run view $(gh run list --json databaseId --jq '.[0].databaseId')",
        "timeout 30 gh run view $(gh run list --json databaseId --jq '.[0].databaseId')",
        "xargs gh run view $(gh run list --json databaseId --jq '.[0].databaseId')",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn only_a_lookup_that_prints_one_id_takes_the_stand_in() {
    for body in [
        "gh run list --limit 1 --json databaseId --jq '.[0].databaseId'",
        "gh run list --all --commit abc123 --json databaseId -q '.[0].databaseId'",
        "gh run list --json=databaseId --event=push --jq \".[10].databaseId\"",
        "gh pr list --draft -H feature/x --json number --jq '.[0].number'",
        "gh issue list -R example-org/widgets -m v1.2 --json number --jq '.[0].number'",
    ] {
        assert_eq!(stand_in(body), Some(ID_VALUE), "{body}");
    }
    for body in [
        // A field that is not the item's numeric id, or two of them.
        "gh run list --json name --jq '.[0].name'",
        "gh pr list --json number --jq '.[0].title'",
        // An expression that keeps more than one field of one item.
        "gh run list --json databaseId --jq '.[0]'",
        "gh run list --json databaseId --jq '.[0].databaseId, .[1].databaseId'",
        "gh run list --json databaseId --jq '.[x].databaseId'",
        // Unquoted, the expression is a pattern the shell can expand.
        "gh run list --json databaseId --jq .[0].databaseId",
        // Missing the field list or the expression, or giving either twice.
        "gh run list --jq '.[0].databaseId'",
        "gh run list --json databaseId",
        "gh run list --json databaseId --json databaseId --jq '.[0].databaseId'",
        "gh run list --json databaseId --jq '.[0].databaseId' -q '.[0].databaseId'",
        // Another output form or an option this lookup does not read.
        "gh run list --json databaseId --jq '.[0].databaseId' --template x",
        "gh pr list --web --json number --jq '.[0].number'",
        "gh pr list -w --json number --jq '.[0].number'",
        // A filter value that expands, quotes or reads as an option.
        "gh run list -b $BRANCH --json databaseId --jq '.[0].databaseId'",
        "gh run list -b --json --json databaseId --jq '.[0].databaseId'",
        "gh run list -b ma* --json databaseId --jq '.[0].databaseId'",
        "gh run list -b",
        // Not a list lookup.
        "gh api repos/example-org/widgets/contents/ids.json --jq '.[0].databaseId'",
        "gh release list --json number --jq '.[0].number'",
    ] {
        assert_eq!(stand_in(body), None, "{body}");
    }
}

#[test]
fn a_job_or_a_commit_of_a_run_read_takes_an_id() {
    let lookup = "$(gh api repos/example-org/widgets/pulls/5 --jq .head.sha)";
    for command in [
        "gh run view --job {v} --log | tail -20",
        "gh run view --repo example-org/widgets --job \"{v}\" --log-failed",
        "gh run list --commit {v} --limit 5",
        "gh run list --repo example-org/widgets -c \"{v}\"",
    ] {
        assert_eq!(
            projected(&command.replace("{v}", lookup)),
            Some(command.replace("{v}", ID_VALUE)),
            "{command}"
        );
    }
}

#[test]
fn a_loop_hands_each_id_to_gh() {
    let lookup = "$(gh run list --limit 3 --json databaseId --jq '.[].databaseId')";
    for command in [
        "for id in {v}; do gh run view $id --json conclusion; done",
        "for id in {v}; do echo \"== $id\"; gh api repos/example-org/widgets/actions/runs/${id}/jobs | head -5; done",
        "for id in {v}\ndo\n  printf '%s\\n' \"$id\"\n  gh run view \"$id\" > /tmp/run.txt\ndone",
    ] {
        assert_eq!(
            projected(&command.replace("{v}", lookup)),
            Some(command.replace("{v}", ID_VALUE)),
            "{command}"
        );
    }
    for command in [
        // A path or a script named by the id is not the one the stand-in names.
        "for id in {v}; do cat $id; done",
        "for id in {v}; do gh run view $id; bash \"$id\"; done",
        "for id in {v}; do gh run view $id | xargs -I{} rm $id; done",
        "for id in {v}; do gh run view 5 > $id; done",
        "for id in {v}; do gh run view 5 >\"out/$id\"; done",
        "for id in {v}; do eval \"gh run view $id\"; done",
        "for id in {v}; do X=$id gh run view 5; done",
        "for id in {v}; do echo $(cat $id); done",
        "for id in {v}; do gh run view 5 # '\ncat $id\n# '\ndone",
        "for id in {v}; do gh run view 5; done; rm -f \"$id\"",
        // Quoted, every id is one word.
        "for id in \"{v}\"; do gh run view $id; done",
        "for id in 5 {v}; do gh run view $id; done",
    ] {
        assert_eq!(
            projected(&command.replace("{v}", lookup)),
            None,
            "{command}"
        );
    }
}
