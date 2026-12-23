#!/usr/bin/env bash
# sccache reports a crate's metadata only once the whole crate is compiled, so
# every crate that depends on it waits. A pull request that rebuilds the Linux
# evaluators has changed one of the two large crates or something below them, so
# compile those two directly: the runtime then starts as soon as the command
# crate's metadata is ready. Also skip the per-crate link-time pass for them.
# Optimization level and every other flag stay as Cargo set them, and all other
# crates still come from main's cached objects.
set -euo pipefail
if [ "${HOL_GUARD_CI_FAST_NATIVE:-false}" = true ]; then
    previous=
    for argument do
        case "$previous:$argument" in
            --crate-name:guard_command|--crate-name:hol_guard_runtime) exec "$@" -C lto=off ;;
        esac
        previous="$argument"
    done
fi
exec sccache "$@"
