#!/usr/bin/env bash
# Notarize the Core onefile and onedir archives; both must be accepted.
# Usage: notarize_core_archives.sh ONEFILE_ZIP ONEFILE_RESULT ONEDIR_ZIP ONEDIR_RESULT
# The archives are independent, so Apple reviews both at once.
# When one is not accepted, Apple's own reasons for it are printed.
set -euo pipefail
ONEFILE_ZIP="${1:?onefile archive}"
ONEFILE_RESULT="${2:?onefile result path}"
ONEDIR_ZIP="${3:?onedir archive}"
ONEDIR_RESULT="${4:?onedir result path}"
: "${APPLE_ID:?}"
: "${APPLE_PASSWORD:?}"
: "${APPLE_TEAM_ID:?}"
# Leaves the job 40 of its 90 minutes for the builds before this and the publishing after it,
# so a slow review fails here instead of cancelling the job.
NOTARY_WAIT="50m"
notarize() {
  xcrun notarytool submit "$1" \
    --apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID" \
    --wait --timeout "$NOTARY_WAIT" --output-format json > "$2"
}
explain() {
  local submission
  cat "$1" >&2
  submission="$(jq -r '.id // empty' "$1" 2>/dev/null)" || submission=""
  if [[ -z "$submission" ]]; then
    echo "Apple returned no submission to look up." >&2
    return 0
  fi
  xcrun notarytool log "$submission" \
    --apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID" >&2 ||
    echo "Apple has no log for this submission yet." >&2
}
notarize "$ONEFILE_ZIP" "$ONEFILE_RESULT" &
ONEFILE_NOTARY=$!
notarize "$ONEDIR_ZIP" "$ONEDIR_RESULT" &
ONEDIR_NOTARY=$!
ONEFILE_STATUS=0
wait "$ONEFILE_NOTARY" || ONEFILE_STATUS=$?
ONEDIR_STATUS=0
wait "$ONEDIR_NOTARY" || ONEDIR_STATUS=$?
REJECTED=0
for result in "$ONEFILE_RESULT" "$ONEDIR_RESULT"; do
  # Compared as text: jq 1.6 reports success for an empty result file.
  if [[ "$(jq -r '.status // empty' "$result" 2>/dev/null)" != "Accepted" ]]; then
    explain "$result"
    REJECTED=1
  fi
done
if [[ "$REJECTED" -ne 0 || "$ONEFILE_STATUS" -ne 0 || "$ONEDIR_STATUS" -ne 0 ]]; then
  echo "notarytool failed: onefile=$ONEFILE_STATUS onedir=$ONEDIR_STATUS" >&2
  exit 1
fi
