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
# Type checking the two largest crates takes minutes on one thread. The parallel
# mode is still experimental, so a failure falls back to the ordinary compiler,
# which has the last word. The runtime crate gets more threads only from
# rust_test_state.py, which never compiles its library and its test harness
# together: side by side they exhaust the runner's memory.
compile_with_threads() {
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
runtime_threads="${HOL_GUARD_CI_RUNTIME_THREADS:-false}"
command_library="${HOL_GUARD_CI_COMMAND_LIBRARY:-unoptimized}"
# Optimized builds of the runtime library and its test harness each need most of
# a standard runner's memory. The two take turns, so Cargo can still build every
# other crate in parallel. Neither one waits for the other's output, and the
# lock ends with the compiler process.
if [ "$fast" != true ] && [ "$crate_name" = hol_guard_runtime ] && [ "$crate_type" != bin ] &&
    [ -n "${RUNNER_TEMP:-}" ] && command -v flock >/dev/null 2>&1; then
    compiler=(flock "$RUNNER_TEMP/runtime-crate.lock" "${compiler[@]}")
fi
if [ "$is_test" = true ]; then
    case "$fast:$crate_name:$runtime_threads" in
        true:guard_command:*|true:hol_guard_runtime:true)
            compile_with_threads "$@" -C opt-level=0 -C link-arg=-fuse-ld=lld ;;
    esac
    exec "${compiler[@]}" -C opt-level=0 -C link-arg=-fuse-ld=lld
fi
if [ "$fast" = true ]; then
    # Pull requests also skip optimizing the two crates that dominate this
    # build. Smaller crates keep the flags main's cached objects were built
    # with, and debug assertions and overflow checks stay on. main never caches
    # these unoptimized objects, so sccache could only miss, and it would hold
    # each crate's metadata back until the whole crate is compiled.
    case "$crate_name:$crate_type:$runtime_threads:$command_library" in
        hol_guard_runtime:bin:*) exec "$@" -C opt-level=0 -C strip=symbols ;;
        hol_guard_runtime:*:true:*) compile_with_threads "$@" -C opt-level=0 ;;
        hol_guard_runtime:*) exec "$@" -C opt-level=0 ;;
        # The command crate's integration tests spend their time in its library,
        # so it keeps its optimization level. Without link-time optimization
        # rustc can reuse the parts a change did not touch.
        guard_command:*:optimized) compile_with_threads "$@" -C lto=off ;;
        guard_command:*) compile_with_threads "$@" -C opt-level=0 ;;
        # The smaller crates come one after another before the two large ones,
        # so extra threads shorten the wait. sccache is off in this mode.
        [a-z]*:lib:true:*) compile_with_threads "$@" ;;
    esac
fi
if [ "$crate_name" = hol_guard_runtime ] && [ "$crate_type" = bin ]; then
    # The integration-test executable must fit the resident's byte limit.
    # Keep line tables on the test harnesses that print assertion backtraces.
    exec "${compiler[@]}" -C strip=debuginfo
fi
if [ "$crate_name" = hol_guard_runtime ]; then
    # Link-time optimization between the parts of this one crate keeps all of
    # them in memory at once, which stopped runners in the middle of the build.
    exec "${compiler[@]}" -C lto=off
fi
exec "${compiler[@]}"
