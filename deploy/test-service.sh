#!/bin/bash
# Checks an installed iams.service: that it runs isolated, comes back when one of
# its processes dies, and stops in order. For CI and test machines: it kills
# and stops the service. Expects IAMS on port 8080.
set -euo pipefail

config=/etc/iams/iams.toml
# Small systems do without sudo.
if ! command -v sudo >/dev/null; then
  sudo() { if [ "$1" = -u ]; then runuser -u "$2" -- "${@:3}"; else "$@"; fi; }
fi
as_iams() { sudo -u iams /usr/local/bin/iams "$@" -c "$config"; }
server() { systemctl show -p MainPID --value iams; }
# The keeper or the porter.
other() { pgrep -P "$(server)" "^iams-$1\$"; }
ready() {
  for _ in $(seq 60); do
    if curl -fsS http://localhost:8080/readyz; then return; fi
    sleep 0.5
  done
  echo "IAMS is not ready" >&2
  exit 1
}
# The service manager starts all of them again, with a new server.
comes_back() {
  for _ in $(seq 150); do
    if [ "$(server)" != 0 ] && [ "$(server)" != "$1" ]; then ready; return; fi
    sleep 0.5
  done
  echo "IAMS did not come back" >&2
  exit 1
}

ready
as_iams check-isolation

# In most containers, the service manager may not raise this limit.
may_raise_limits=$((0x$(awk '/^CapEff/ {print $2}' /proc/1/status) >> 24 & 1))
for process in "$(server)" "$(other keeper)" "$(other porter)"; do
  status=/proc/$process/status
  for line in 'CapEff:\s+0+' 'NoNewPrivs:\s+1' 'Seccomp:\s+2'; do
    sudo grep -E "^$line\$" "$status"
  done
  # Passwords and keys can't end up in swap space.
  if [ "$may_raise_limits" = 1 ]; then
    sudo grep -E '^VmLck:\s+[1-9]' "$status"
  else
    echo "not checked: whether memory is locked"
  fi
done

# Passwords come with the environment. The porter has it, the others have not.
has_seen() { sudo grep -ac INVOCATION_ID "/proc/$1/environ" || true; }
[ "$(has_seen "$(other porter)")" = 1 ]
[ "$(has_seen "$(server)")" = 0 ]
[ "$(has_seen "$(other keeper)")" = 0 ]

for process in keeper porter; do
  pid=$(server)
  sudo kill -KILL "$(other "$process")"
  comes_back "$pid"
done
pid=$(server)
sudo kill -KILL "$pid"
comes_back "$pid"

# They are still there, and do nothing. The others notice, and whatever is left of them is gone
# before the next one starts.
for name in keeper server; do
  pid=$(server)
  process=$pid
  if [ "$name" = keeper ]; then process=$(other keeper); fi
  sudo kill -STOP "$process"
  comes_back "$pid"
  if [ -d "/proc/$process" ]; then echo "it is still there" >&2; exit 1; fi
done

sudo systemctl stop iams
[ "$(systemctl show -p Result --value iams)" = success ]
if pgrep '^iams'; then echo "something is still running" >&2; exit 1; fi
as_iams audit verify
# One server was killed, one lost its porter, one was ended because it did nothing any more, and
# one was stopped. The one whose keeper was killed had nobody to tell. The keeper that did
# nothing for a while has noticed afterwards that its server was gone.
log=/var/lib/iams/data/audit.jsonl
stops() { sudo grep '"system.stop"' "$log" | grep -c "\"outcome\":\"$1\"" || true; }
[ "$(stops failure)" = 4 ]
[ "$(stops success)" = 1 ]
sudo grep -c '"system.restarted"' "$log"
echo "The service works."
