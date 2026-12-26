#!/usr/bin/env bash
# Land the refreshed scanner guides in the awesome-codex-plugins checkout that is
# the current directory. Its main branch only takes commits that carry the star
# status, so the update goes through a pull request instead of a direct push.
set -euo pipefail

: "${AWESOME_CODEX_PLUGINS_REPOSITORY:?}" "${GH_TOKEN:?}" "${SCANNER_VERSION:?}"

branch="automation/scanner-guides"
title="docs: refresh plugin scanner submission guide (${SCANNER_VERSION})"
status_context="Repository Star Requirement"

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git checkout -q -b "$branch"
git add CONTRIBUTING.md README.md SCANNER_GUIDE.md .agents/skills/list-my-plugin/SKILL.md
git commit -q -m "$title"
head_sha="$(git rev-parse HEAD)"

pr="$(gh pr list --repo "$AWESOME_CODEX_PLUGINS_REPOSITORY" --head "$branch" --base main --state open \
  --json number,isCrossRepository --jq '[.[] | select(.isCrossRepository | not)][0].number // ""')"

# A retry with the same content keeps the commit that already has its status.
if [[ -n "$pr" ]] && git fetch -q --depth 1 origin "refs/heads/${branch}" && git diff --quiet FETCH_HEAD HEAD; then
  head_sha="$(git rev-parse FETCH_HEAD)"
  echo "Pull request ${pr} already carries this update."
else
  git push --force origin "HEAD:refs/heads/${branch}"
fi

if [[ -z "$pr" ]]; then
  pr_url="$(gh pr create --repo "$AWESOME_CODEX_PLUGINS_REPOSITORY" --head "$branch" --base main --title "$title" \
    --body "Moves the scanner version, wheel digest and Action pins in the guides to the newest release.")"
  pr="${pr_url##*/}"
else
  gh pr edit "$pr" --repo "$AWESOME_CODEX_PLUGINS_REPOSITORY" --title "$title"
fi

state="pending"
for _ in $(seq 1 40); do
  state="$(gh api "repos/${AWESOME_CODEX_PLUGINS_REPOSITORY}/commits/${head_sha}/status" \
    --jq "[.statuses[] | select(.context == \"${status_context}\") | .state][0] // \"pending\"")"
  if [[ "$state" == "success" ]]; then
    gh pr merge "$pr" --repo "$AWESOME_CODEX_PLUGINS_REPOSITORY" --squash --delete-branch \
      --match-head-commit "$head_sha" --subject "$title" --body ""
    exit 0
  fi
  [[ "$state" == "pending" ]] || break
  sleep "${STATUS_POLL_SECONDS:-30}"
done
echo "::error::The awesome-codex-plugins guide update is waiting in pull request ${pr}; its star status is ${state}." >&2
exit 1
