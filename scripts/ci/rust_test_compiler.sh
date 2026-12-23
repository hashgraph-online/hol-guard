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
# Type checking the two crates that dominate a pull-request build takes minutes
# on one thread. The parallel mode is still experimental, so a failure falls
# back to the ordinary compiler, which has the last word.
compile_large_crate() {
    RUSTC_BOOTSTRAP=1 "$@" -Z threads=4 && exit 0
    exec "$@"
}
crate_name=
crate_type=
is_test=false
previous=
for argument do
    if [ "$argument" = --test ]; then is_test=true; fi
    case "$previous" in
        --crate-name) crate_name="$argument" ;;
        --crate-type) crate_type="$argument" ;;
    esac
    previous="$argument"
done
fast="${HOL_GUARD_CI_FAST_NATIVE:-false}"
if [ "$is_test" = true ]; then
    case "$fast:$crate_name" in
        true:hol_guard_runtime|true:guard_command)
            compile_large_crate "$@" -C opt-level=0 -C link-arg=-fuse-ld=lld ;;
    esac
    exec "${compiler[@]}" -C opt-level=0 -C link-arg=-fuse-ld=lld
fi
if [ "$fast" = true ]; then
    # Pull requests also skip optimizing the two crates that dominate this
    # build. Smaller crates keep the flags main's cached objects were built
    # with, and debug assertions and overflow checks stay on. main never caches
    # these unoptimized objects, so sccache could only miss, and it would hold
    # each crate's metadata back until the whole crate is compiled.
    case "$crate_name:$crate_type" in
        hol_guard_runtime:bin) compile_large_crate "$@" -C opt-level=0 -C strip=symbols ;;
        hol_guard_runtime:*|guard_command:*) compile_large_crate "$@" -C opt-level=0 ;;
    esac
fi
if [ "$crate_name" = hol_guard_runtime ] && [ "$crate_type" = bin ]; then
    # The integration-test executable must fit the resident's byte limit.
    # Keep line tables on the test harnesses that print assertion backtraces.
    exec "${compiler[@]}" -C strip=debuginfo
fi
exec "${compiler[@]}"
