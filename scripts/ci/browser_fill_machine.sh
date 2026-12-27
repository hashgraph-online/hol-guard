#!/usr/bin/env bash
# Prepare a throwaway Linux or macOS runner for scripts/browser_live_fill.py: a certificate for the two
# fixture hosts that the machine's Chrome trusts, and an open system keychain.
#
# Usage: browser_fill_machine.sh FOLDER
#   FOLDER/shop.pem holds the key and the certificate when it is done.
set -euo pipefail

folder=${1:?name a folder for the certificate}
if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
  echo "this changes which certificates the machine's Chrome trusts; run it on a throwaway runner only" >&2
  exit 2
fi

system=$(uname -s)
if [[ "$system" == Linux ]]; then
  sudo apt-get install --yes --no-install-recommends dbus gnome-keyring libglib2.0-bin libsecret-tools openssl
fi
umask 077
mkdir -p "$folder"

names=$(python3 scripts/browser_live_session.py --hosts | awk '{printf "%sDNS:%s", sep, $2; sep=","}')
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Synthetic fixture authority" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout "$folder/authority.key" -out "$folder/authority.crt" 2> /dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=Synthetic fixture shop" \
  -keyout "$folder/shop.key" -out "$folder/shop.csr" 2> /dev/null
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$names" > "$folder/shop.ext"
openssl x509 -req -days 2 -in "$folder/shop.csr" -extfile "$folder/shop.ext" \
  -CA "$folder/authority.crt" -CAkey "$folder/authority.key" -CAcreateserial -out "$folder/shop.crt" 2> /dev/null
cat "$folder/shop.key" "$folder/shop.crt" > "$folder/shop.pem"
# The authority can sign for any host, so its key does not outlive this step.
rm "$folder/authority.key"

if [[ "$system" == Darwin ]]; then
  # The machine's own trust settings, because the lane gives every browser a home of its own.
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$folder/authority.crt"
  exit 0
fi

# A machine policy, because the lane gives every browser a home of its own.
sudo mkdir -p /etc/opt/chrome/policies/managed
openssl x509 -in "$folder/authority.crt" -outform DER | base64 -w0 \
  | python3 -c 'import json, sys; print(json.dumps({"CACertificates": [sys.stdin.read()]}))' \
  | sudo tee /etc/opt/chrome/policies/managed/browser-live-fill.json > /dev/null
sudo chmod 0644 /etc/opt/chrome/policies/managed/browser-live-fill.json

# A message bus of our own. The runner's bus may start a second keychain service, and that one is locked.
# It stands at the system's place for this user's bus, because Guard's background service looks nowhere else.
runtime=/run/user/$(id -u)
sudo mkdir -p "$runtime"
sudo chown "$(id -u):$(id -g)" "$runtime"
chmod 0700 "$runtime"
rm -f "$runtime/bus"
export XDG_RUNTIME_DIR=$runtime DBUS_SESSION_BUS_ADDRESS=unix:path=$runtime/bus
dbus-daemon --session --address="$DBUS_SESSION_BUS_ADDRESS" --fork --nopidfile
# A fresh keyring for this runner, opened with a throwaway word.
printf 'synthetic' | gnome-keyring-daemon --unlock --components=secrets > /dev/null
gdbus wait --session --timeout 20 org.freedesktop.secrets
# Guard keeps a value only in an open default keyring, so prove that here and not in the middle of a job.
printf 'synthetic' | timeout 20 secret-tool store --label=probe fixture probe
[[ "$(timeout 20 secret-tool lookup fixture probe)" == synthetic ]] \
  || { echo "the test keyring did not open" >&2; exit 1; }
secret-tool clear fixture probe
printf 'XDG_RUNTIME_DIR=%s\nDBUS_SESSION_BUS_ADDRESS=%s\n' "$XDG_RUNTIME_DIR" "$DBUS_SESSION_BUS_ADDRESS" >> "$GITHUB_ENV"
