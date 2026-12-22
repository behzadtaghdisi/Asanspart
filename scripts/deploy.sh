#!/usr/bin/env bash
# Builds this Asanspart copy and installs it on the panel and the nodes, in
# one go. Run it on a Linux machine that can reach the internet (outside
# Iran), from the project folder:
#
#   PANEL=1.2.3.4 NODES="5.6.7.8 9.9.9.9" bash scripts/deploy.sh
#
# PANEL and NODES are reached as root over SSH. Before anything changes it
# backs up the panel's database and program to /root on the panel, and prints
# how to go back. SKIP_TESTS=1 skips the tests.
set -Eeuo pipefail

PANEL="${PANEL:?set PANEL=panel-server-ip}"
NODES="${NODES:-}"
GO_VERSION="1.26.12"
SSH="ssh -o StrictHostKeyChecking=accept-new"
SCP="scp -o StrictHostKeyChecking=accept-new"

step() { printf '\n\e[1m==> %s\e[0m\n' "$*"; }
cd "$(dirname "$0")/.."
[[ -f go.mod && -f install.sh ]] || { echo "run this inside the asanspart folder"; exit 1; }

# 1. Go
if ! command -v go >/dev/null || [[ "$(go env GOVERSION 2>/dev/null)" != "go$GO_VERSION" ]]; then
  step "installing Go $GO_VERSION"
  arch=amd64; [[ "$(uname -m)" =~ ^(aarch64|arm64)$ ]] && arch=arm64
  curl -fsSL "https://go.dev/dl/go$GO_VERSION.linux-$arch.tar.gz" -o /tmp/go.tgz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
  export PATH="/usr/local/go/bin:$PATH"
fi
go version

# 2. Build and test
step "building"
go build ./...
go vet ./...
if [[ "${SKIP_TESTS:-0}" != 1 ]]; then
  step "testing"
  go test ./...
fi
GOOS=linux GOARCH=amd64 make build
ls -lh bin/asanspart

# 3. Panel: back up, then update
step "panel $PANEL: backup"
$SSH "root@$PANEL" 'set -e
  cp /usr/local/bin/asanspart /root/asanspart-old
  sudo -u postgres pg_dump asanspart > /root/asanspart-before.sql
  ls -lh /root/asanspart-old /root/asanspart-before.sql'
step "panel $PANEL: update"
$SCP bin/asanspart "root@$PANEL:/root/asanspart-new"
$SCP install.sh "root@$PANEL:/root/install.sh"
$SSH "root@$PANEL" 'bash /root/install.sh update --binary /root/asanspart-new --yes && sleep 3 && asp status'

# 4. Nodes
for n in $NODES; do
  step "node $n: update"
  $SCP bin/asanspart "root@$n:/root/asanspart-new"
  $SCP install.sh "root@$n:/root/install.sh"
  $SSH "root@$n" 'bash /root/install.sh update node --binary /root/asanspart-new --yes'
done

step "done"
cat <<EOF
To go back on the panel ($PANEL):
  systemctl stop asanspart
  sudo -u postgres psql -c "DROP DATABASE asanspart" -c "CREATE DATABASE asanspart OWNER asanspart"
  sudo -u postgres psql asanspart < /root/asanspart-before.sql
  install -m 0755 /root/asanspart-old /usr/local/bin/asanspart && systemctl start asanspart
EOF
