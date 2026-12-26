#!/bin/bash
# Installs iams.service, as described in it, on other Linux systems with their own
# version of systemd, and tests it there. For CI and test machines.
#
#   deploy/test-containers.sh PROGRAM IMAGE...
#
# PROGRAM is a static build (cargo build --target x86_64-unknown-linux-musl),
# IMAGE a container that starts systemd, such as docker.io/almalinux/8-init.
set -euo pipefail

program=$1
shift
deploy=$(cd "$(dirname "$0")" && pwd)
name=iams-test-$$
trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT

for image in "$@"; do
  echo "== $image"
  docker run -d --name "$name" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup --tmpfs /run --tmpfs /tmp "$image" >/dev/null
  docker exec "$name" mkdir -p /iams/target/release /iams/deploy
  docker cp -q "$program" "$name:/iams/target/release/iams"
  docker cp -q "$deploy/iams.service" "$name:/iams/deploy/"
  docker cp -q "$deploy/test-service.sh" "$name:/iams/deploy/"
  docker exec -i -w /iams "$name" bash -euo pipefail <<'END'
    for _ in $(seq 60); do
      state=$(systemctl is-system-running 2>/dev/null || true)
      if [ "$state" = running ] || [ "$state" = degraded ]; then break; fi
      sleep 0.5
    done
    systemctl --version | head -n 1
    cat > iams.toml <<'TOML'
[server]
issuer = "http://localhost:8080"
bind = "127.0.0.1:8080"
data_dir = "/var/lib/iams/data"
isolation = "require"
[[tenants]]
slug = "acme"
name = "Acme"
TOML
    sed -n 's/^#   sudo //p' deploy/iams.service > install.sh
    bash -e install.sh
    bash deploy/test-service.sh || { journalctl -u iams --no-pager -o cat; exit 1; }
END
  docker rm -f "$name" >/dev/null
done
