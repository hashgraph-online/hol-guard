use super::prints_ids;

#[test]
fn a_lookup_of_an_id_field_prints_ids() {
    for body in [
        "gh run list --limit 3 --json databaseId --jq '.[].databaseId'",
        "gh run list --repo example-org/widgets -w ci.yml --json databaseId,status --jq '.[0].databaseId'",
        "gh run list --json databaseId,headBranch --jq '[.[] | select(.headBranch==\"fix/a b\")][0].databaseId'",
        "gh run view 12 --json jobs --jq '.jobs[] | select(.conclusion==\"failure\") | .databaseId'",
        "gh run view 12 --json jobs --jq '.jobs[] | select(.name | test(\"unit (linux)\")) | .databaseId' | head -1",
        "gh pr view 5 --repo example-org/widgets --json headRefOid --jq .headRefOid",
        "gh pr view 5 --json commits --jq '.commits[-1].oid'",
        "gh pr list --search 'is:open label:bug' --json number --jq '.[].number' | sort -u",
        "gh issue view 5 --json number -q .number",
        "gh api repos/example-org/widgets/pulls/5 --jq .head.sha",
        "gh api \"repos/example-org/widgets/actions/runs?per_page=5\" --jq '.workflow_runs[0].id' 2>/dev/null",
        "gh api --paginate repos/example-org/widgets/actions/runs/12/jobs --jq '.jobs[] | select(.name==\"build\") | .id' | tail -n 1",
        "gh api repos/example-org/widgets/actions/runs/12/jobs --jq '[.jobs[] | select(.conclusion==\"failure\") | .id] | first'",
        "gh api repos/example-org/widgets/actions/runs/12/jobs --jq '[.jobs[] | select(.conclusion==\"failure\") | .id][0]'",
        "gh api repos/example-org/widgets/actions/runs/12/jobs --jq '[.jobs[].id] | .[0]'",
        "gh api repos/example-org/widgets/actions/runs/12/jobs --jq '.jobs | sort_by(.started_at) | last | .id // empty'",
    ] {
        assert!(prints_ids(body), "{body}");
    }
}

#[test]
fn a_lookup_that_could_print_other_text_does_not() {
    for body in [
        // Text someone else chose.
        "gh run list --json headBranch --jq '.[0].headBranch'",
        "gh pr view 5 --json title --jq .title",
        "gh api repos/example-org/widgets/pulls/5 --jq .head.ref",
        "gh api repos/example-org/widgets/pulls/5 --jq .user.login",
        // An expression that builds a value, or prints more than the field.
        "gh pr view 5 --json title --jq '{id: .title} | .id'",
        "gh pr view 5 --json title,number --jq '.title, .number'",
        "gh pr view 5 --json title,number --jq '[.title, .number][0]'",
        "gh pr view 5 --json title,number --jq '.title // .number'",
        "gh pr view 5 --json title,number --jq '[.title] | [.number]'",
        "gh pr view 5 --json title --jq '[.title][0]'",
        "gh pr view 5 --json title --jq '[.title] | first'",
        "gh pr view 5 --json title --jq '.title as $id | $id'",
        "gh run list --json databaseId --jq '.[] | \"-X DELETE \\(.databaseId)\"'",
        "gh run view 12 --json jobs --jq '.jobs[] | select(.name==\"\\(env.id)\") | .databaseId'",
        "gh pr view 5 --json number --jq 'env | .id'",
        "gh pr view 5 --json number --jq '.. | .id'",
        "gh pr view 5 --json number --jq 'if .number then .title else .id end | .id'",
        "gh pr view 5 --json number --jq '.number)'",
        // A field no id is kept in, or none.
        "gh run list --json name --jq '.[0].name'",
        "gh run list --json databaseId --jq '.[0]'",
        "gh run list --json databaseId",
        "gh run list --jq '.[0].databaseId'",
        // Another server.
        "gh run list --repo git.example.com/example-org/widgets --json databaseId --jq '.[0].databaseId'",
        "gh api --hostname git.example.com repos/example-org/widgets/pulls/5 --jq .id",
        "gh pr view https://git.example.com/example-org/widgets/pull/1 --json headRefOid --jq .headRefOid",
        "gh issue view https://git.example.com/example-org/widgets/issues/1 --json number --jq .number",
        "gh pr view git.example.com/example-org/widgets --json number --jq .number",
        // Another output form.
        "gh run list --json databaseId --template '{{.}}' --jq '.[0].databaseId'",
        "gh api -i repos/example-org/widgets/pulls/5 --jq .id",
        "gh api -X POST repos/example-org/widgets/pulls/5 --jq .id",
        "gh api -H 'Accept: application/vnd.github.raw' repos/example-org/widgets/pulls/5 --jq .id",
        // A document someone else wrote.
        "gh api repos/example-org/widgets/contents/package.json --jq .id",
        "gh api repos/example-org/widgets/deployments --jq '.[0].payload.id'",
        "gh api repos/example-org/widgets/actions/../deployments --jq '.[0].payload.id'",
        "gh api repos/example-org/widgets/actions/%2e%2e/contents/package.json --jq .id",
        "gh api repos/example-org/widgets/events --jq '.[0].payload.id'",
        "gh api graphql --jq .id",
        "gh api gists/12 --jq .id",
        // A filter that cuts, joins or rewrites a line.
        "gh run list --json databaseId --jq '.[].databaseId' | sed 's/^/-X /'",
        "gh run list --json databaseId --jq '.[].databaseId' | xargs echo -X",
        "gh run list --json databaseId --jq '.[].databaseId' | sort -o out",
        // Not a lookup.
        "echo 12",
        "gh release view --json id --jq .id",
        "gh run list --json databaseId --jq '.[0].databaseId'; echo x",
        "gh run view $(echo 1) --json databaseId --jq .databaseId",
    ] {
        assert!(!prints_ids(body), "{body}");
    }
}
