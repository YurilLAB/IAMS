#!/bin/bash
# Checks an installed iams.service with its master key kept by systemd, as
# described in iams.service. For CI and test machines: it changes the
# installation. Expects IAMS on port 8080.
#
#   deploy/test-credential.sh [KIND]
#
# KIND is what the key is encrypted with, "tpm2" on machines with such a chip.
set -euo pipefail

kind=${1:-host}
config=/etc/iams/iams.toml
key=/var/lib/iams/data/master.key
credential=/etc/iams/master-key.cred
with_key() {
  sudo systemd-run -q --wait --pipe -p User=iams \
    -p "LoadCredentialEncrypted=iams.master-key:$credential" /usr/local/bin/iams "$@" -c "$config"
}
ready() {
  for _ in $(seq 60); do
    if curl -fsS http://localhost:8080/readyz 2>/dev/null; then echo; return; fi
    sleep 0.5
  done
  echo "IAMS is not ready" >&2
  exit 1
}
fails() {
  if "$@"; then echo "this should have failed: $*" >&2; exit 1; fi
}

sudo systemctl stop iams
sudo systemd-creds encrypt --with-key="$kind" --name=iams.master-key "$key" "$credential"
sudo sed -i 's/^#LoadCredentialEncrypted/LoadCredentialEncrypted/' /etc/systemd/system/iams.service
sudo sed -i 's/^data_dir.*/&\nmaster_key = "credential"/' "$config"
sudo systemctl daemon-reload
sudo rm "$key"
sudo systemctl start iams
ready
# Whoever takes over the server doesn't get at it here either.
with_key check-isolation | tee /dev/stderr | grep -c 'refused   read the master key' | grep -x 3
# Without it, nothing works, and nobody makes up a new one.
fails sudo -u iams /usr/local/bin/iams audit verify -c "$config"
sudo systemctl stop iams
with_key audit verify
sudo sed -i 's/^LoadCredentialEncrypted/#&/' /etc/systemd/system/iams.service
sudo sed -i '/^master_key/d' "$config"
sudo systemctl daemon-reload
fails sudo -u iams /usr/local/bin/iams audit verify -c "$config"
sudo test ! -e "$key"
echo "The master key can be left to systemd."
