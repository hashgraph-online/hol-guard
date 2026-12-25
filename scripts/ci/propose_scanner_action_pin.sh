#!/usr/bin/env bash
# Open a pull request that moves the scanner workflow this repository hands out
# (README and `plugin-scanner` CI setup) to the newest Action release, and close
# the ones it replaces. The commit is made through the API so GitHub signs it.
set -euo pipefail

: "${ACTION_PIN:?}" "${ACTION_TAG:?}" "${GH_TOKEN:?}" "${SOURCE_REPOSITORY:?}" "${TOKEN_SOURCE:?}"

prefix="automation/scanner-action-"
branch="${prefix}${ACTION_TAG}"
title="chore(scanner): pin the copied workflow to action ${ACTION_TAG}"

is_older() { # is_older A B: true when version A sorts before version B
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="$(gh api "repos/${SOURCE_REPOSITORY}/git/ref/heads/main" --jq .object.sha)"
echo '[]' > "$work/additions.json"
for file in README.md src/codex_plugin_scanner/ci_scaffold.py; do
  gh api -H "Accept: application/vnd.github.raw+json" "repos/${SOURCE_REPOSITORY}/contents/${file}?ref=${base}" > "$work/current"
  while read -r current_tag; do
    if is_older "$ACTION_TAG" "$current_tag"; then
      echo "${file} already uses the newer ${current_tag}."
      exit 0
    fi
  done < <(sed -nE 's|.*hashgraph-online/ai-plugin-scanner-action@[0-9a-f]{40} # (v[0-9]+\.[0-9]+\.[0-9]+).*|\1|p' "$work/current")
  sed -E "s|(hashgraph-online/ai-plugin-scanner-action@)[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+|\1${ACTION_PIN}|g" \
    "$work/current" > "$work/updated"
  if ! grep -Fq "ai-plugin-scanner-action@${ACTION_PIN}" "$work/updated"; then
    echo "::error::${file} no longer contains a pinned scanner workflow." >&2
    exit 1
  fi
  if ! cmp -s "$work/current" "$work/updated"; then
    base64 < "$work/updated" | tr -d '\n' > "$work/encoded"
    jq --arg path "$file" --rawfile contents "$work/encoded" '. + [{path: $path, contents: $contents}]' \
      "$work/additions.json" > "$work/next.json"
    mv "$work/next.json" "$work/additions.json"
  fi
done
behind="$(jq length "$work/additions.json")"

if [[ "$TOKEN_SOURCE" != "app" ]]; then
  if [[ "$behind" -eq 0 ]]; then
    echo "The copied workflows already use ${ACTION_TAG}."
    exit 0
  fi
  echo "::error::The copied workflows are behind ${ACTION_TAG}. Configure the release App so this job can propose the update, or update the pins by hand." >&2
  exit 1
fi

# Fork branches can carry any name, so only this repository's own branches count.
gh pr list --repo "$SOURCE_REPOSITORY" --base main --state open --limit 1000 \
  --json number,headRefName,isCrossRepository \
  --jq ".[] | select((.isCrossRepository | not) and (.headRefName | test(\"^${prefix}v[0-9]+[.][0-9]+[.][0-9]+\$\"))) | \"\(.number) \(.headRefName)\"" \
  > "$work/open"

already_open=false
while read -r _ name; do
  if is_older "$ACTION_TAG" "${name#"$prefix"}"; then
    echo "A pull request for the newer ${name#"$prefix"} is already open."
    exit 0
  fi
  if [[ "$name" == "$branch" ]]; then
    already_open=true
  fi
done < "$work/open"

if [[ "$behind" -eq 0 ]]; then
  echo "The copied workflows already use ${ACTION_TAG}."
elif [[ "$already_open" == true ]]; then
  echo "A pull request for ${ACTION_TAG} is already open."
else
  if gh api "repos/${SOURCE_REPOSITORY}/git/ref/heads/${branch}" >/dev/null 2>&1; then
    gh api -X PATCH "repos/${SOURCE_REPOSITORY}/git/refs/heads/${branch}" -f sha="$base" -F force=true >/dev/null
  else
    gh api "repos/${SOURCE_REPOSITORY}/git/refs" -f ref="refs/heads/${branch}" -f sha="$base" >/dev/null
  fi
  jq -n --arg repo "$SOURCE_REPOSITORY" --arg branch "$branch" --arg head "$base" --arg title "$title" \
    --slurpfile additions "$work/additions.json" '{
      query: "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
      variables: {input: {
        branch: {repositoryNameWithOwner: $repo, branchName: $branch},
        expectedHeadOid: $head,
        message: {headline: $title},
        fileChanges: {additions: $additions[0]}
      }}
    }' > "$work/request.json"
  gh api graphql --input "$work/request.json" --jq .data.createCommitOnBranch.commit.oid
  gh pr create --repo "$SOURCE_REPOSITORY" --head "$branch" --base main --title "$title" \
    --body "Moves the scanner workflow in the README and in the generated CI setup to the newest Action release."
fi

while read -r number name; do
  if is_older "${name#"$prefix"}" "$ACTION_TAG"; then
    gh pr close "$number" --repo "$SOURCE_REPOSITORY" --delete-branch
  fi
done < "$work/open"
