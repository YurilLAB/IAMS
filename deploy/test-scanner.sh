#!/bin/bash
# For a disposable service test after test-service.sh, before test-credential.sh.
# The service is stopped, with its original file-backed key and default config.
set -euo pipefail
shopt -s inherit_errexit

config=/etc/iams/iams.toml
if systemctl is-active --quiet iams || sudo grep -Eq '^[[:space:]]*scan_errands' "$config"; then
    echo "Expected the stopped, default service fixture" >&2
    exit 1
fi
service_pid() { systemctl show -p MainPID --value iams; }
cleanup() {
    sudo systemctl stop iams
    sudo sed -i '/^scan_errands = true$/d' "$config"
}
wait_for_scanner() {
    local previous=$1 server scanner
    for _ in $(seq 80); do
        server=$(service_pid)
        if [[ $server =~ ^[1-9][0-9]*$ && $server != "$previous" ]] &&
            curl -fs --max-time 2 http://localhost:8080/readyz >/dev/null &&
            scanner=$(pgrep -x -P "$server" iams-scanner) &&
            [[ $scanner =~ ^[1-9][0-9]*$ ]]; then
            sudo grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$scanner/status"
            sudo grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$scanner/status"
            sudo grep -Eq '^CapEff:[[:space:]]+0+$' "/proc/$scanner/status"
            # An empty environment, including no systemd credentials or SQL settings.
            test "$(sudo wc -c "/proc/$scanner/environ" | awk '{print $1}')" = 0
            printf '%s\n' "$scanner"
            return
        fi
        sleep 0.5
    done
    echo "Expected a new ready server with its own confined scanner" >&2
    return 1
}

sudo sed -i '/^\[server\]$/a scan_errands = true' "$config"
trap cleanup EXIT
status=$(sudo -u iams /usr/local/bin/iams quorum-status -c "$config")
[[ $status == *scanner_configured=true* && $status == *quorum_enforced=false* ]]
sudo systemctl start iams
first=$(wait_for_scanner 0)
parent=$(service_pid)
log=/var/lib/iams/data/audit.jsonl
stops() { sudo grep '"system.stop"' "$log" | grep -c "\"outcome\":\"$1\"" || true; }
clean=$(stops success)
failed=$(stops failure)
sudo kill -KILL "$first"
second=$(wait_for_scanner "$parent")
test "$second" != "$first"
test "$(stops failure)" -eq "$((failed + 1))"
# TERM to private processes must leave them available while the server drains.
restarted=$(service_pid)
sudo kill -TERM "$second"
test "$(wait_for_scanner 0)" = "$second"
test "$(service_pid)" = "$restarted"
sudo systemctl stop iams
test "$(systemctl show -p Result --value iams)" = success
test "$(stops success)" -eq "$((clean + 1))"
test "$(stops failure)" -eq "$((failed + 1))"
sudo -u iams /usr/local/bin/iams audit verify -c "$config"
echo "Scanner loss stopped the server, and systemd restored a screened service."
