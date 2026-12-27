#!/usr/bin/env bash
# Install the runner distribution's own ripgrep package. The runner image has
# none, and refreshing the package index for this one file can take two minutes
# on a slow mirror, so an exact copy that trusted main saved is reused.
set -euo pipefail

cache_dir="${RIPGREP_PACKAGE_CACHE_DIR:?}"
package="$cache_dir/ripgrep.deb"
test ! -L "$cache_dir"

if [[ "${RIPGREP_PACKAGE_CACHE_HIT:-false}" == true ]]; then
  # Exact entries are immutable: an incomplete or changed one must not pass.
  test -f "$package" && test ! -L "$package"
  test -f "$package.sha256" && test ! -L "$package.sha256"
  expected="$(<"$package.sha256")"
  [[ "$expected" =~ ^[a-f0-9]{64}$ ]]
  actual="$(sha256sum "$package")"
  test "${actual%% *}" = "$expected"
else
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  sudo apt-get update -qq
  # apt checks the signed index before it accepts the download.
  (cd "$work" && apt-get download -qq ripgrep)
  mkdir -p "$cache_dir"
  install -m 0644 "$work"/ripgrep_*.deb "$package"
  digest="$(sha256sum "$package")"
  printf '%s\n' "${digest%% *}" > "$package.sha256"
fi

sudo dpkg --install "$package"
version="$(rg --version)"
printf '%s\n' "${version%%$'\n'*}"
