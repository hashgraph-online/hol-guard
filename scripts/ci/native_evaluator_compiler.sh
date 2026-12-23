#!/usr/bin/env bash
# sccache reports a crate's metadata only once the whole crate is compiled, so
# every crate that depends on it waits. A pull request that rebuilds the Linux
# evaluators has changed one of the two large crates or something below them, so
# compile those two directly: the runtime then starts as soon as the command
# crate's metadata is ready. Every optimization flag stays as Cargo set it: the
# gates review real commands against the hook's time limit, and a build that
# skipped the per-crate link-time pass missed that limit on a folder search.
# All other crates still come from main's cached objects.
set -euo pipefail
if [ "${HOL_GUARD_CI_FAST_NATIVE:-false}" = true ]; then
    previous=
    for argument do
        case "$previous:$argument" in
            --crate-name:guard_command|--crate-name:hol_guard_runtime)
                # Type checking is single-threaded by default and takes minutes
                # here. The parallel mode is still experimental, so a failure
                # falls back to the ordinary compiler, which has the last word.
                RUSTC_BOOTSTRAP=1 "$@" -Z threads=4 && exit 0
                exec "$@"
                ;;
        esac
        previous="$argument"
    done
fi
exec sccache "$@"
