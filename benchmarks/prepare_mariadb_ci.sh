#!/usr/bin/env bash
# Extract a private target without replacing the runner's MySQL installation.
set -euo pipefail
: "${RUNNER_TEMP:?}"
: "${GITHUB_ENV:?}"
sudo apt-get update
root=$(mktemp -d "$RUNNER_TEMP/maria.XXXXXXXX")
mkdir "$root/packages"
(
  cd "$root/packages"
  apt-get download mariadb-server-core mariadb-client-core mariadb-server mariadb-client libmariadb3 liburing2 libaio1t64
  for pkg in *.deb; do dpkg-deb -x "$pkg" ..; rm -- "$pkg"; done
)
prefix="$root/usr"
ln -s lib/x86_64-linux-gnu "$prefix/lib64"
echo "BB_MARIADB_PREFIX=$prefix" >> "$GITHUB_ENV"
