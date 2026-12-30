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
sudo sed -i 's/^#\(LoadCredentialEncrypted=iams.master-key\)/\1/' /etc/systemd/system/iams.service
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

# The identity of a key keeper, for several instances with one database.
other=/etc/iams/several.toml
identity=/etc/iams/keeper-key.cred
as_keeper() {
  sudo systemd-run -q --wait --pipe -p User=iams \
    -p "LoadCredentialEncrypted=iams.keeper-key:$identity" "$@"
}
new=$(sudo mktemp -d)
public=$(sudo /usr/local/bin/iams keeper-key "$new/keeper.key")
operator=$(sudo /usr/local/bin/iams operator new-key --no-passphrase "$new/operator.key" | grep -o 'iams_operator_[A-Za-z0-9_-]*' | head -1)
sudo systemd-creds encrypt --with-key="$kind" --name=iams.keeper-key "$new/keeper.key" "$identity"
sudo rm -r "$new"
sudo install -m 640 -g iams /dev/stdin "$other" <<TOML
[server]
issuer = "http://localhost:8080"
data_dir = "/var/lib/iams/several"
keeper_key = "credential"
[storage]
backend = "postgres"
[operators]
keys = ["$operator"]
keepers = ["$public"]
[[tenants]]
slug = "main"
name = "Main"
TOML
fails sudo -u iams /usr/local/bin/iams check-config -c "$other"
as_keeper /usr/local/bin/iams check-config -c "$other" | grep -F "keeper identity: $public"
# Voters can have theirs from there as well.
sudo install -d -m 700 -o iams -g iams /var/lib/iams/voter
sudo install -m 600 -o iams -g iams /dev/null /var/lib/iams/voter/journal
# shellcheck disable=SC2016 # Only systemd knows the folder.
as_keeper /bin/sh -c 'exec /usr/local/bin/iams quorum-journal /var/lib/iams/voter/journal \
  --key "$CREDENTIALS_DIRECTORY/iams.keeper-key"' | grep '"count":1,'
sudo rm -r "$other" "$identity" /var/lib/iams/voter
echo "The identity of a key keeper can be left to systemd."
