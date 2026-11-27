#!/usr/bin/env bash
# Asanspart installer: panel or node, on Debian or Ubuntu.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh)
#
# Run with --help for the options. Everything it asks can also be given as an
# option, so it works unattended with --yes.
set -Eeuo pipefail

REPO="behzadtaghdisi/Asanspart"
BIN="/usr/local/bin/asanspart"
CONF_DIR="/etc/asanspart"
PANEL_CONF="$CONF_DIR/panel.json"
PANEL_DATA="/var/lib/asanspart"
NODE_DATA="/var/lib/asanspart-node"
UNIT_DIR="/etc/systemd/system"
SERVICE_USER="asanspart"

# --- output ------------------------------------------------------------------
if [[ -t 1 ]]; then
  B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'
else
  B=""; G=""; Y=""; R=""; D=""; N=""
fi
say()  { printf '%s\n' "$*"; }
step() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%sخطا / error:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
trap 'die "the installer stopped at line $LINENO (command: $BASH_COMMAND)"' ERR

usage() {
  cat <<'EOF'
Asanspart installer

Usage: install.sh [command] [options]

Commands:
  panel        install the panel (default when you pick it from the menu)
  node         install a node on this server
  update       replace the program with a newer version and restart
  uninstall    remove the services and the program (data stays unless --purge)

Options for everything:
  --version TAG      install this release, such as v0.2.0 (default: the latest)
  --binary FILE      use this file instead of downloading (for servers that
                     cannot reach GitHub)
  --url URL          download the program from this address instead
  --no-service       do not create or start systemd services
  -y, --yes          do not ask; use the options and defaults
  -h, --help         this help

Panel options:
  --domain NAME      domain pointing at this server; gets a free Let's Encrypt
                     certificate (ports 80 and the panel port must be open)
  --email ADDRESS    email for Let's Encrypt notices (optional)
  --port N           panel port (default: 443 with a domain, otherwise 2053)
  --ip-only          no domain: HTTPS with a self-signed certificate
  --http             no domain: plain HTTP (only for use behind your own proxy)
  --public-ip IP     this server's public address, when it cannot be detected
  --sub-port N       port that serves subscription links without HTTPS, used
                     with --ip-only (default: 8080)
  --db-url URL       use this PostgreSQL instead of installing one
  --owner NAME       name of the first account (default: admin)
  --owner-password P password of the first account (default: generated)

Node options:
  --panel-ip IP      address of the panel; only it may control the node
  --api-port N       node API port (default: 62050)

Uninstall options:
  --purge            also delete the configuration and data
EOF
}

# --- arguments ---------------------------------------------------------------
CMD=""; VERSION=""; BINARY=""; URL=""; NO_SERVICE=0; YES=0
DOMAIN=""; EMAIL=""; PORT=""; MODE=""; SUB_PORT=""; DB_URL=""; OWNER=""; OWNER_PW=""
PANEL_IP=""; API_PORT=""; PURGE=0; PUBLIC_IP=""

while (($#)); do
  case "$1" in
    panel|node|update|uninstall) CMD="$1" ;;
    --version) VERSION="${2:?}"; shift ;;
    --binary) BINARY="${2:?}"; shift ;;
    --url) URL="${2:?}"; shift ;;
    --no-service) NO_SERVICE=1 ;;
    -y|--yes) YES=1 ;;
    --domain) DOMAIN="${2:?}"; shift ;;
    --email) EMAIL="${2:?}"; shift ;;
    --port) PORT="${2:?}"; shift ;;
    --ip-only) MODE="selfsigned" ;;
    --http) MODE="http" ;;
    --public-ip) PUBLIC_IP="${2:?}"; shift ;;
    --sub-port) SUB_PORT="${2:?}"; shift ;;
    --db-url) DB_URL="${2:?}"; shift ;;
    --owner) OWNER="${2:?}"; shift ;;
    --owner-password) OWNER_PW="${2:?}"; shift ;;
    --panel-ip) PANEL_IP="${2:?}"; shift ;;
    --api-port) API_PORT="${2:?}"; shift ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

# --- helpers -----------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "run this as root (use: sudo bash install.sh)"

TTY=""
if [[ $YES -eq 0 ]]; then
  if [[ -t 0 ]]; then TTY=/dev/stdin
  elif [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; then TTY=/dev/tty; fi
fi

# ask PROMPT DEFAULT -> sets REPLY
ask() {
  local prompt="$1" def="${2:-}"
  REPLY="$def"
  [[ -n "$TTY" ]] || return 0
  local shown=""; [[ -n "$def" ]] && shown=" [$def]"
  printf '%s%s: ' "$prompt" "$shown" >&2
  local line=""; IFS= read -r line <"$TTY" || true
  [[ -n "$line" ]] && REPLY="$line"
  return 0
}

have() { command -v "$1" >/dev/null 2>&1; }
systemd_ok() { [[ $NO_SERVICE -eq 0 && -d /run/systemd/system ]]; }
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-24}" || true; }
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (("$1" >= 1 && "$1" <= 65535)); }

public_ip() {
  [[ -n "$PUBLIC_IP" ]] && { printf '%s' "$PUBLIC_IP"; return; }
  local ip=""
  for u in https://api.ipify.org https://ifconfig.me https://icanhazip.com; do
    ip="$(curl -fsS -m 4 "$u" 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "$ip" =~ ^[0-9a-fA-F.:]+$ ]] && { printf '%s' "$ip"; return; }
  done
  ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true
}

fetch() { # fetch URL DEST
  if have curl; then curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif have wget; then wget -q -O "$2" "$1"
  else die "curl or wget is needed"; fi
}

apt_install() {
  have apt-get || die "this installer supports Debian and Ubuntu; install $* yourself and use --db-url"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
}

# --- the program -------------------------------------------------------------
install_binary() {
  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported processor: $(uname -m) (amd64 and arm64 are supported)" ;;
  esac
  [[ "$(uname -s)" == Linux ]] || die "only Linux is supported"

  local tmp; tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'; trap - EXIT" EXIT
  local file="$tmp/asanspart"

  if [[ -n "$BINARY" ]]; then
    [[ -f "$BINARY" ]] || die "file not found: $BINARY"
    cp "$BINARY" "$file"
    ok "using $BINARY"
  else
    local name="asanspart-linux-$arch" base
    if [[ -n "${ASANSPART_RELEASE_BASE:-}" ]]; then base="$ASANSPART_RELEASE_BASE"
    elif [[ -n "$VERSION" ]]; then base="https://github.com/$REPO/releases/download/$VERSION"
    else base="https://github.com/$REPO/releases/latest/download"; fi
    step "downloading ${VERSION:-the latest version} ($arch)"
    if [[ -n "$URL" ]]; then
      fetch "$URL" "$file" || die "download failed: $URL"
    else
      fetch "$base/$name" "$file" || die "download failed: $base/$name
  If this server cannot reach GitHub, download the file elsewhere, copy it here and use: --binary FILE"
      # The release publishes checksums; refuse a file that does not match.
      if fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" 2>/dev/null; then
        local want got
        want="$(awk -v n="$name" '$2==n || $2=="*"n {print $1; exit}' "$tmp/SHA256SUMS")"
        got="$(sha256sum "$file" | awk '{print $1}')"
        [[ -n "$want" && "$want" == "$got" ]] || die "the downloaded file does not match its checksum; not installing it"
        ok "checksum verified"
      else
        warn "no checksum file found; skipping the checksum check"
      fi
    fi
  fi
  chmod 0755 "$file"
  "$file" version >/dev/null 2>&1 || die "the downloaded file does not run on this server"
  install -m 0755 "$file" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  ok "installed $BIN ($("$BIN" version 2>/dev/null | head -1))"
}

# --- systemd -----------------------------------------------------------------
write_unit() { # write_unit NAME  (unit text on stdin)
  cat >"$UNIT_DIR/$1.service"
}

enable_service() {
  systemd_ok || { warn "systemd is not available here; start it yourself (see below)"; return 1; }
  systemctl daemon-reload
  systemctl enable "$1" >/dev/null 2>&1
  systemctl restart "$1"
}

wait_for() { # wait_for PORT SECONDS
  local i
  for ((i = 0; i < $2 * 5; i++)); do
    (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}

open_firewall() { # open_firewall PORT [from-IP]
  have ufw && ufw status 2>/dev/null | grep -q "Status: active" || return 0
  if [[ -n "${2:-}" ]]; then ufw allow from "$2" to any port "$1" proto tcp >/dev/null
  else ufw allow "$1/tcp" >/dev/null; fi
  ok "firewall (ufw): opened port $1"
}

# --- panel -------------------------------------------------------------------
setup_database() {
  [[ -n "$DB_URL" ]] && { ok "using the database you gave"; return; }
  step "setting up PostgreSQL"
  if ! have psql || ! { systemctl is-active --quiet postgresql 2>/dev/null || pg_isready -q 2>/dev/null; }; then
    apt_install postgresql
    systemd_ok && systemctl enable --now postgresql >/dev/null 2>&1 || true
  fi
  local pw; pw="$(rand 28)"
  local psql=(su postgres -c)
  if "${psql[@]}" "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='asanspart'\"" | grep -q 1; then
    "${psql[@]}" "psql -qc \"ALTER ROLE asanspart WITH LOGIN PASSWORD '$pw'\""
  else
    "${psql[@]}" "psql -qc \"CREATE ROLE asanspart LOGIN PASSWORD '$pw'\""
  fi
  if ! "${psql[@]}" "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='asanspart'\"" | grep -q 1; then
    "${psql[@]}" "psql -qc \"CREATE DATABASE asanspart OWNER asanspart\""
  fi
  DB_URL="postgres://asanspart:$pw@127.0.0.1:5432/asanspart?sslmode=disable"
  ok "database ready"
}

install_panel() {
  local existing=0
  [[ -f "$PANEL_CONF" ]] && existing=1

  if [[ $existing -eq 0 ]]; then
    # --- questions
    if [[ -z "$DOMAIN" && -z "$MODE" ]]; then
      say ""
      say "${B}آدرس پنل / Panel address${N}"
      say "  دامنه‌ای که به این سرور وصل است را بنویس تا گواهی رایگان بگیرد."
      say "  Enter a domain that points at this server for a free certificate."
      ask "Domain (empty = use the IP address)" ""
      DOMAIN="$REPLY"
    fi
    if [[ -z "$DOMAIN" && -z "$MODE" ]]; then
      say ""
      say "  1) HTTPS با گواهی خودامضا / HTTPS, self-signed certificate (recommended)"
      say "     مرورگر یک‌بار هشدار می‌دهد؛ رمز شما رمزنگاری می‌شود."
      say "  2) HTTP ساده / plain HTTP (only behind your own reverse proxy)"
      ask "Choose" "1"
      [[ "$REPLY" == 2 ]] && MODE=http || MODE=selfsigned
    fi
    [[ -n "$DOMAIN" ]] && MODE="acme"
    [[ -n "$MODE" ]] || MODE=selfsigned
    if [[ "$MODE" == acme && -z "$EMAIL" ]]; then
      ask "Email for Let's Encrypt notices (optional)" ""
      EMAIL="$REPLY"
    fi
    if [[ -z "$PORT" ]]; then
      local def=2053; [[ "$MODE" == acme ]] && def=443
      ask "Panel port" "$def"
      PORT="$REPLY"
    fi
    if [[ "$MODE" == selfsigned && -z "$SUB_PORT" ]]; then
      ask "Port for subscription links (plain HTTP; apps cannot use a self-signed certificate)" "8080"
      SUB_PORT="$REPLY"
    fi
    if [[ -z "$OWNER" ]]; then
      ask "Name of the first account" "admin"
      OWNER="$REPLY"
    fi
    valid_port "$PORT" || die "invalid port: $PORT"
    [[ -z "$SUB_PORT" ]] || valid_port "$SUB_PORT" || die "invalid port: $SUB_PORT"
    [[ "$MODE" != selfsigned ]] || [[ "$SUB_PORT" != "$PORT" ]] || die "the subscription port must differ from the panel port"
  fi

  install_binary

  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$PANEL_DATA" --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
  mkdir -p "$PANEL_DATA" "$CONF_DIR"

  local ip=""
  if [[ $existing -eq 1 ]]; then
    step "the panel is already installed: updating the program only"
  else
    setup_database
    step "writing the configuration"
    local args=(panel init -config "$PANEL_CONF" -database-url "$DB_URL" -listen ":$PORT" -data-dir "$PANEL_DATA")
    ip="$(public_ip)"
    case "$MODE" in
      acme) args+=(-acme-domain "$DOMAIN"); [[ -n "$EMAIL" ]] && args+=(-acme-email "$EMAIL") ;;
      selfsigned)
        [[ -n "$ip" ]] || die "could not find this server's IP address"
        args+=(-self-signed "$ip" -sub-listen ":$SUB_PORT" -sub-base-url "http://$ip:$SUB_PORT")
        ;;
      http) ;;
    esac
    "$BIN" "${args[@]}" >/dev/null
    chown -R "$SERVICE_USER:$SERVICE_USER" "$PANEL_DATA"
    chown "$SERVICE_USER:$SERVICE_USER" "$PANEL_CONF"
    chmod 0750 "$CONF_DIR"; chown "root:$SERVICE_USER" "$CONF_DIR"

    step "creating the first account"
    local out; out="$("$BIN" admin create-owner -config "$PANEL_CONF" -username "${OWNER:-admin}" ${OWNER_PW:+-password "$OWNER_PW"})"
    OWNER_PW="$(printf '%s\n' "$out" | awk -F': ' '/^Password:/ {print $2; exit}')"
    ok "account ready"
  fi

  local started=0
  if systemd_ok; then
    write_unit asanspart <<EOF
[Unit]
Description=Asanspart panel
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$BIN panel run -config $PANEL_CONF
Restart=always
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    step "starting the panel"
    enable_service asanspart && started=1
  fi

  if [[ $existing -eq 1 ]]; then
    ok "updated"
    return
  fi

  local port_now="$PORT"
  if [[ $started -eq 1 ]]; then
    if wait_for "$port_now" 25; then ok "the panel is running"
    else
      journalctl -u asanspart -n 25 --no-pager 2>/dev/null || true
      die "the panel did not start; see the log above"
    fi
  fi
  open_firewall "$PORT"
  [[ "$MODE" == acme ]] && open_firewall 80
  [[ "$MODE" == selfsigned ]] && open_firewall "$SUB_PORT"

  local url; url="$("$BIN" panel url -config "$PANEL_CONF" -host "${DOMAIN:-${ip:-SERVER-IP}}" 2>/dev/null || true)"
  say ""
  say "${B}${G}نصب تمام شد / Installed${N}"
  say "  ${B}Panel:${N}    ${url:-see $PANEL_CONF}"
  say "  ${B}Username:${N} ${OWNER:-admin}"
  say "  ${B}Password:${N} ${OWNER_PW:-"(the one you gave)"}"
  say ""
  say "  رمز را همین حالا جایی ذخیره کن؛ دوباره نمایش داده نمی‌شود."
  say "  Save the password now; it is not shown again."
  [[ "$MODE" == selfsigned ]] && say "  ${D}The browser warns about the certificate once; that is expected.${N}"
  [[ "$MODE" == http ]] && warn "plain HTTP sends the password unencrypted; put a TLS proxy in front"
  if [[ $started -eq 0 ]]; then
    say ""
    say "Start the panel yourself:  $BIN panel run -config $PANEL_CONF"
  fi
}

# --- node --------------------------------------------------------------------
install_node() {
  local existing=0
  [[ -f "$UNIT_DIR/asanspart-node.service" || -f "$NODE_DATA/secret" ]] && existing=1

  if [[ $existing -eq 0 ]]; then
    if [[ -z "$PANEL_IP" ]]; then
      say ""
      say "${B}آدرس پنل / Panel address${N}"
      say "  فقط این آدرس اجازه‌ی کنترل نود را دارد. خالی = همه (ناامن‌تر)."
      say "  Only this address may control the node. Empty = anyone with the key."
      ask "Panel server IP" ""
      PANEL_IP="$REPLY"
    fi
    [[ -n "$API_PORT" ]] || { ask "Node API port" "62050"; API_PORT="$REPLY"; }
    valid_port "$API_PORT" || die "invalid port: $API_PORT"
    [[ -n "$PANEL_IP" ]] || warn "no panel IP given: the node answers anyone who has its key"
  fi

  install_binary

  if [[ $existing -eq 1 && -f "$UNIT_DIR/asanspart-node.service" ]]; then
    step "the node is already installed: updating the program only"
    systemd_ok && systemctl restart asanspart-node
    ok "updated"
    return
  fi

  mkdir -p "$NODE_DATA"
  chmod 0700 "$NODE_DATA"
  local key
  key="$("$BIN" node init -data-dir "$NODE_DATA" -port "$API_PORT" | awk 'NF {l=$0} END {print l}')"
  [[ "$key" == asnode1.* ]] || die "could not create the node key"

  local started=0
  if systemd_ok; then
    local ipflag=""; [[ -n "$PANEL_IP" ]] && ipflag=" -panel-ip $PANEL_IP"
    write_unit asanspart-node <<EOF
[Unit]
Description=Asanspart node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN node run -data-dir $NODE_DATA -listen :$API_PORT$ipflag
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    step "starting the node"
    enable_service asanspart-node && started=1
    if [[ $started -eq 1 ]]; then
      wait_for "$API_PORT" 15 || { journalctl -u asanspart-node -n 25 --no-pager 2>/dev/null || true; die "the node did not start"; }
      ok "the node is running"
    fi
  fi
  open_firewall "$API_PORT" "$PANEL_IP"

  say ""
  say "${B}${G}نود نصب شد / Node installed${N}"
  say "  ${B}Node key${N} (در پنل: نودها ← نود جدید / Panel: Nodes → New node):"
  say ""
  say "  $key"
  say ""
  say "  آدرس این سرور را هم در پنل وارد کن / Use this server's address in the panel: $(public_ip)"
  say "  پورت‌های اینباندهایی که در پروفایل گذاشتی باید روی این سرور باز باشند."
  say "  The inbound ports you use in the profile must be open on this server."
  if [[ $started -eq 0 ]]; then
    say ""
    say "Start the node yourself:  $BIN node run -data-dir $NODE_DATA -listen :$API_PORT${PANEL_IP:+ -panel-ip $PANEL_IP}"
  fi
}

# --- update and uninstall ----------------------------------------------------
do_update() {
  [[ -x "$BIN" ]] || die "nothing is installed (no $BIN)"
  install_binary
  if systemd_ok; then
    for s in asanspart asanspart-node; do
      [[ -f "$UNIT_DIR/$s.service" ]] && { systemctl restart "$s"; ok "restarted $s"; }
    done
  fi
}

do_uninstall() {
  if [[ $YES -eq 0 && -n "$TTY" ]]; then
    ask "Remove Asanspart$([[ $PURGE -eq 1 ]] && echo ' AND ITS DATA') from this server? Type yes" "no"
    [[ "$REPLY" == yes ]] || die "cancelled"
  fi
  for s in asanspart asanspart-node; do
    if [[ -f "$UNIT_DIR/$s.service" ]]; then
      systemd_ok && { systemctl disable --now "$s" >/dev/null 2>&1 || true; }
      rm -f "$UNIT_DIR/$s.service"
      ok "removed service $s"
    fi
  done
  systemd_ok && systemctl daemon-reload || true
  rm -f "$BIN"
  if [[ $PURGE -eq 1 ]]; then
    rm -rf "$CONF_DIR" "$PANEL_DATA" "$NODE_DATA"
    ok "deleted the configuration and data"
    say "The PostgreSQL database 'asanspart' was left alone. To delete it:"
    say "  su postgres -c \"psql -c 'DROP DATABASE asanspart' -c 'DROP ROLE asanspart'\""
  else
    say "Configuration and data were kept ($CONF_DIR, $PANEL_DATA, $NODE_DATA). Use --purge to delete them."
  fi
}

# --- main --------------------------------------------------------------------
if [[ -z "$CMD" ]]; then
  if [[ -n "$TTY" ]]; then
    say "${B}Asanspart${N}"
    say "  1) نصب پنل / Install the panel"
    say "  2) نصب نود / Install a node"
    ask "Choose" "1"
    [[ "$REPLY" == 2 ]] && CMD=node || CMD=panel
  else
    die "say what to install: panel or node (try --help)"
  fi
fi

case "$CMD" in
  panel) install_panel ;;
  node) install_node ;;
  update) do_update ;;
  uninstall) do_uninstall ;;
esac
