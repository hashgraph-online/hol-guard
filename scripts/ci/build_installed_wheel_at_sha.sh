#!/usr/bin/env bash
# Build the native wheel of this system (static on Linux) for one checked-out revision and install it
# into that checkout's .venv, following the linux-build recipe of the nightly
# native workflow. Measurement support only; it changes no product behavior.
#
# usage: build_installed_wheel_at_sha.sh <source-dir> <full-sha> [artifact-dir]
# env:   CARGO_TARGET_DIR (optional) shares dependency builds between revisions.
set -euo pipefail

source_dir=${1:?source directory}
source_sha=${2:?full source sha}
artifact_dir=${3:-.}
bin=.venv/bin exe=
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-musl platform_tag=manylinux_2_17_x86_64 ;;
  Darwin-arm64) target=aarch64-apple-darwin platform_tag=macosx_11_0_arm64 ;;
  # Git Bash. The interpreter and every program sit elsewhere and carry a suffix there.
  MINGW*-x86_64 | MSYS*-x86_64)
    target=x86_64-pc-windows-msvc platform_tag=win_amd64
    bin=.venv/Scripts exe=.exe
    ;;
  *) echo "no native wheel recipe for $(uname -s) $(uname -m)" >&2; exit 2 ;;
esac

cd "$source_dir"
export HOL_GUARD_BUILD_SHA="$source_sha"

uv sync --frozen --no-dev --group ci-test --python 3.12
export HOL_GUARD_PACKAGE_VERSION
HOL_GUARD_PACKAGE_VERSION=$("$bin/python$exe" scripts/sync_repo_version.py --check)
HOL_GUARD_PACKAGE_VERSION=${HOL_GUARD_PACKAGE_VERSION%$'\r'}
version=$HOL_GUARD_PACKAGE_VERSION
target_root=${CARGO_TARGET_DIR:-rust/target}
# Workspace crates must be rebuilt for this revision even in a shared target directory.
cargo clean --manifest-path rust/Cargo.toml --release --target "$target" -p hol-guard-runtime -p guard-command || true
cargo build --manifest-path rust/Cargo.toml --locked --release --target "$target" \
  -p hol-guard-runtime -p guard-command --bin hol-guard-runtime --bin guard-command-source
release_dir="$target_root/$target/release"
mkdir -p native-build
cp "$release_dir/hol-guard-runtime$exe" "$release_dir/guard-command-source$exe" native-build/
runtime=native-build/hol-guard-runtime$exe
compiler=native-build/guard-command-source$exe
# The wheel build compiles this revision's command pack. Without this the
# builder falls back to a debug binary in the shared target directory, which
# belongs to the workspace rather than the revision being measured.
export HOL_GUARD_BUILD_SOURCE_COMPILER="$PWD/$compiler"
if [[ -n "$exe" ]]; then HOL_GUARD_BUILD_SOURCE_COMPILER=$(cygpath -m "$PWD/$compiler"); fi
"$runtime" self-test --json > /dev/null

# Derive the packaged command program the same way the container proof does, without the container.
# Older revisions have no export-trust command and ship the trust map as a tracked file.
trust=contracts/extensions/trust-class-map.v1.json
if "$compiler" export-trust > native-build/trust-class-map.json 2> /dev/null; then
  trust=native-build/trust-class-map.json
  cp "$trust" contracts/extensions/build-trust-class-map.v1.json
fi
# Revisions that reject packaged-base authoring without a global validation
# context need the catalog this binary embeds, with no installed packs; earlier
# ones reject the field outright, so only send it when the revision requires it
# and its compiler can export the embedded build.
validation_arguments=()
validation_filter='{}'
if grep -q 'command_source_global_validation_required' rust/crates/guard-command/src/native_command_source.rs \
  && "$compiler" export-built > native-build/exported-build.json 2> /dev/null; then
  validation_arguments=(--slurpfile built native-build/exported-build.json)
  validation_filter='{validation_base:{catalog:$built[0].catalog,programs:[]}}'
fi
jq -n --slurpfile source rust/crates/guard-command/tests/fixtures/command-source-example.v1.json \
  --slurpfile trust "$trust" \
  ${validation_arguments[@]+"${validation_arguments[@]}"} \
  '{schema:"guard.command-extension-build.v1",sources:$source,mcp_sources:[],trust:$trust[0],base:"packaged"} + '"$validation_filter" \
  > source-build.json
# Revisions whose wheel builder still embeds a standalone compiler predate the
# runtime-hosted compiler; their runtime cannot answer `compile`.
compiler_arguments=()
identity_binary=$runtime
if grep -q -- '--source-compiler' scripts/build_native_hol_guard_wheel.py; then
  compiler_arguments=(--source-compiler "$compiler")
  identity_binary=$compiler
fi
"$identity_binary" compile < source-build.json > source-compiled.json

uv build --wheel --out-dir "$artifact_dir/pure-dist"
rule_digest=$("$runtime" capabilities --json | "$bin/python$exe" -c 'import json,sys; print(json.load(sys.stdin)["rule_digest"])' | tr -d '\r')
"$bin/python$exe" scripts/build_native_hol_guard_wheel.py \
  --wheel "$artifact_dir/pure-dist/hol_guard-${version}-py3-none-any.whl" \
  --runtime "$runtime" \
  --output-dir "$artifact_dir/native-dist" \
  --version "$version" \
  --platform-tag "$platform_tag" \
  --target "$target" \
  --source-sha "$source_sha" \
  --rule-digest "$rule_digest" \
  ${compiler_arguments[@]+"${compiler_arguments[@]}"} \
  --implementation-digest "$(jq -r '.implementation_digest' source-compiled.json | tr -d '\r')" \
  --base-program-digest "$(jq -r '.base_program_digest' source-compiled.json | tr -d '\r')"

uv pip uninstall --python "$bin/python$exe" hol-guard
uv pip install --python "$bin/python$exe" --no-deps --force-reinstall "$artifact_dir"/native-dist/*.whl
"$bin/python$exe" -c 'from codex_plugin_scanner.guard.native_runtime import native_runtime_status; status = native_runtime_status(); assert status.identity is not None, "installed wheel has no native runtime"; print("native runtime:", status.identity.path)'
echo "built and installed hol-guard ${version} at ${source_sha}"
