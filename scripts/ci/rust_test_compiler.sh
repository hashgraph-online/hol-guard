#!/usr/bin/env bash
# Keep production/dependency optimization unchanged. Only test harnesses pay
# cheaper codegen and linking; sccache still validates actual rustc args.
# Bash preserves Cargo variables containing hyphens (CARGO_BIN_EXE_<name>).
# POSIX sh drops those names before invoking rustc, breaking integration tests.
set -euo pipefail
compiler=(sccache "$@")
if [ "${HOL_GUARD_CI_SCCACHE:-on}" = off ]; then
    compiler=("$@")
fi
crate_name=
crate_type=
previous=
for argument do
    if [ "$argument" = --test ]; then
        exec "${compiler[@]}" -C opt-level=0 -C link-arg=-fuse-ld=lld
    fi
    case "$previous" in
        --crate-name) crate_name="$argument" ;;
        --crate-type) crate_type="$argument" ;;
    esac
    previous="$argument"
done
if [ "$crate_name" = hol_guard_runtime ] && [ "$crate_type" = bin ]; then
    # The integration-test executable must fit the resident's byte limit.
    # Keep line tables on the test harnesses that print assertion backtraces.
    exec "${compiler[@]}" -C strip=debuginfo
fi
exec "${compiler[@]}"
