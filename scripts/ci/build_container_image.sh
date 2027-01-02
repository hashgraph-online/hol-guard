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
# Build into a new private directory on every attempt. Existing wheel files
# in the checkout are not removed or reused, and failed Docker builds can
# be retried without colliding with the wheel writer's no-overwrite rule.
build_context="$(mktemp -d)"
trap 'rm -rf -- "$build_context"' EXIT
bash scripts/ci/build_installed_wheel_at_sha.sh "$PWD" "$source_sha" "$build_context"
mkdir -p "$build_context/scripts/ci"
cp Dockerfile docker-requirements.txt LICENSE README.md "$build_context/"
cp scripts/ci/verify_container_native_wheel.py "$build_context/scripts/ci/"
# The image only needs the sealed native wheel and these build inputs.
# The pure wheel is a build intermediate, not part of the image context.
rm -rf -- "$build_context/pure-dist"
version="$(.venv/bin/python scripts/sync_repo_version.py --check)"
docker build --build-arg "GUARD_SOURCE_SHA=$source_sha" --build-arg "GUARD_VERSION=$version" "$@" "$build_context"
