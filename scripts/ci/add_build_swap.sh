#!/usr/bin/env bash
# Give a Linux runner swap space before the largest optimized Rust builds.
# Compiling the runtime crate can briefly need more memory than a standard
# runner has, and the runner is then stopped in the middle of the job. Swap is
# only a margin, so a runner that cannot add it still builds.
set -euo pipefail

size_gb="${1:-12}"
spare_gb=25
swapfile=/hol-guard-build.swap

# Ordinary pull requests leave these crates unoptimized, which fits in memory.
if [[ "$(uname -s)" != Linux || "${HOL_GUARD_CI_FAST_NATIVE:-false}" == true || -e "$swapfile" ]]; then
    exit 0
fi
free_gb="$(df --output=avail --block-size=1G / | tail -n 1 | tr -d ' ')"
if ((free_gb < size_gb + spare_gb)); then
    echo "::notice::Only ${free_gb} GB of disk is free; building without extra swap."
    exit 0
fi
if sudo fallocate -l "${size_gb}G" "$swapfile" &&
    sudo chmod 600 "$swapfile" &&
    sudo mkswap "$swapfile" >/dev/null &&
    sudo swapon "$swapfile"; then
    free -m
else
    sudo rm -f -- "$swapfile"
    echo "::warning::Could not add swap space; building without it."
fi
