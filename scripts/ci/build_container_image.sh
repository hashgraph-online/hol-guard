#!/usr/bin/env bash
# Build the source-bound Linux x86_64 native wheel, then its scanner image.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]]; then
    echo "Build the container on Linux x86_64, or provide the matching sealed Linux wheel." >&2
    exit 2
fi
if ! git diff --quiet HEAD -- || [[ -n "$(git ls-files --others --exclude-standard -- src rust scripts contracts)" ]]; then
    echo "Build from a clean committed checkout so the wheel source identity is accurate." >&2
    exit 2
fi
source_sha="$(git rev-parse HEAD)"
bash scripts/ci/build_installed_wheel_at_sha.sh "$PWD" "$source_sha"
version="$(.venv/bin/python scripts/sync_repo_version.py --check)"
docker build --build-arg "GUARD_SOURCE_SHA=$source_sha" --build-arg "GUARD_VERSION=$version" "$@" .
