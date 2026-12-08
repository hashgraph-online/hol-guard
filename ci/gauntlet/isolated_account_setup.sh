#!/bin/sh
# Prepare a disposable Linux host for the Gauntlet isolated-account lane.
#
# Guard proves `git push` exact-safe only when HOME is the account's own passwd
# home. This script creates a dedicated system account whose passwd home is a
# symlink the lane points at one case's fixture home at a time, and a local
# GitHub stand-in: `github.com` resolves to loopback and a certificate authority
# made here (its key is destroyed once the certificate is signed) is trusted.
#
# Both changes are host-wide, so the script runs only on a throwaway machine:
#   sudo sh ci/gauntlet/isolated_account_setup.sh --disposable-host [LANE_ROOT]
# It never stores a credential; the account owns nothing but its lane folders.
set -eu

if [ "${1:-}" != "--disposable-host" ]; then
	echo "usage: $0 --disposable-host [LANE_ROOT]" >&2
	echo "changes /etc/hosts and the system trust store; run it only on a throwaway host" >&2
	exit 2
fi
ROOT="${2:-/var/lib/hol-guard-gauntlet-account}"
ACCOUNT="${GUARD_GAUNTLET_ACCOUNT:-hol-gauntlet}"
MARK="# hol-guard-gauntlet-account"

[ "$(uname -s)" = Linux ] || { echo "the isolated-account lane is Linux-only" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
case "$ROOT" in
/tmp/* | /private/tmp/* | /home/* | /root/*) echo "lane root must not be under /tmp or a home" >&2; exit 2 ;;
/*) ;;
*) echo "lane root must be absolute" >&2; exit 2 ;;
esac

if ! id "$ACCOUNT" >/dev/null 2>&1; then
	useradd --system --user-group --no-create-home --home-dir "$ROOT/account/home" --shell /bin/bash "$ACCOUNT"
fi
[ "$(getent passwd "$ACCOUNT" | cut -d: -f6)" = "$ROOT/account/home" ] || {
	echo "existing account $ACCOUNT has another home; remove it or pick another name" >&2
	exit 2
}

refuse_link() {
	if [ -L "$1" ]; then
		echo "$1 is a symlink; remove the lane root and run setup again" >&2
		exit 2
	fi
}

# The account owns `account` between runs, so it could plant a link in place of
# `idle`. Root takes the directory back first: once it is root-owned the account
# cannot change its entries, and nothing below follows an account-made link.
install -d -o root -g root -m 0755 "$ROOT"
refuse_link "$ROOT/account"
refuse_link "$ROOT/work"
install -d -o root -g root -m 0700 "$ROOT/account"
refuse_link "$ROOT/account/idle"
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$ROOT/account/idle" "$ROOT/work"
install -d -o root -g root -m 0755 "$ROOT/tls"
ln -sfn "$ROOT/account/idle" "$ROOT/account/home.next"
mv -T "$ROOT/account/home.next" "$ROOT/account/home"
chown -h "$ACCOUNT:$ACCOUNT" "$ROOT/account/home"
chown -h "$ACCOUNT:$ACCOUNT" "$ROOT/account"

pair_matches() {
	cert_key="$(openssl x509 -noout -pubkey -in "$ROOT/tls/github.pem" 2>/dev/null)" || return 1
	private_key="$(openssl pkey -pubout -in "$ROOT/tls/github.key" 2>/dev/null)" || return 1
	[ -n "$cert_key" ] && [ "$cert_key" = "$private_key" ]
}

# Sign a new pair when either half is missing, the halves do not match (an
# interrupted renewal), or the certificate expires within a day.
if [ ! -s "$ROOT/tls/github.pem" ] || [ ! -s "$ROOT/tls/github.key" ] || ! pair_matches ||
	! openssl x509 -checkend 86400 -noout -in "$ROOT/tls/github.pem" >/dev/null 2>&1; then
	scratch="$(mktemp -d)"
	trap 'rm -rf "$scratch"' EXIT
	openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=HOL Guard Gauntlet lane CA" \
		-keyout "$scratch/ca.key" -out "$scratch/ca.pem" 2>/dev/null
	openssl req -newkey rsa:2048 -nodes -subj "/CN=github.com" \
		-keyout "$scratch/github.key" -out "$scratch/github.csr" 2>/dev/null
	printf 'subjectAltName=DNS:github.com\nextendedKeyUsage=serverAuth\n' >"$scratch/ext"
	openssl x509 -req -in "$scratch/github.csr" -CA "$scratch/ca.pem" -CAkey "$scratch/ca.key" \
		-CAcreateserial -days 30 -extfile "$scratch/ext" -out "$scratch/github.pem" 2>/dev/null
	install -o root -g root -m 0644 "$scratch/ca.pem" /usr/local/share/ca-certificates/hol-guard-gauntlet-lane.crt
	update-ca-certificates >/dev/null
	install -o root -g root -m 0644 "$scratch/github.pem" "$ROOT/tls/github.pem"
	install -o root -g "$ACCOUNT" -m 0640 "$scratch/github.key" "$ROOT/tls/github.key"
fi

grep -q "$MARK" /etc/hosts || printf '127.0.0.1 github.com %s\n' "$MARK" >>/etc/hosts
# The stand-in listens on 443 as the unprivileged account.
sysctl -q -w net.ipv4.ip_unprivileged_port_start=443

echo "lane ready: run Gauntlet as $ACCOUNT with --profile isolated-account"
